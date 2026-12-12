//! The server: parse each query, answer the poll and control forms, reassemble
//! the data stream, and batch the KCP downlink into as few answers as the
//! query's own EDNS budget allows.

use std::collections::VecDeque;
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use super::dns::{Message, TYPE_OPT};
use super::frag::FragManager;
use super::resp::Resp;
use super::send::SendManager;
use super::{ClientId, Domain, XdnsConfig, type_from_code};

const REC_BACKLOG: usize = 255;
const READ_BACKLOG: usize = 4096;
const READ_TIMEOUT: Duration = Duration::from_millis(50);
const RESPONSE_DELAY: Duration = Duration::from_secs(1);
const WRITE_MAX: usize = 4096;

struct Rec {
    resp: Resp,
    client: ClientId,
    addr: SocketAddr,
}

struct State {
    recs: VecDeque<Rec>,
    reads: VecDeque<(Vec<u8>, SocketAddr)>,
    closed: bool,
}

struct Shared {
    sock: Arc<UdpSocket>,
    domains: Vec<Arc<Domain>>,
    frag: FragManager,
    send: SendManager,
    state: Mutex<State>,
    cv: Condvar,
    closed: AtomicBool,
}

pub struct XdnsServer {
    shared: Arc<Shared>,
    handles: Mutex<Vec<JoinHandle<()>>>,
}

impl XdnsServer {
    /// Wrap the bound UDP socket and start the query reader and answer batcher.
    ///
    /// # Errors
    ///
    /// Empty domains, a domain the reference refuses, or a thread that cannot start.
    pub fn open(sock: UdpSocket, config: &XdnsConfig) -> io::Result<Arc<Self>> {
        if config.domains.is_empty() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty domains"));
        }
        let domains = config
            .server_domains()
            .map_err(|why| io::Error::new(io::ErrorKind::InvalidInput, why))?;
        sock.set_read_timeout(Some(READ_TIMEOUT))?;
        sock.set_write_timeout(Some(READ_TIMEOUT))?;
        let shared = Arc::new(Shared {
            sock: Arc::new(sock),
            domains,
            frag: FragManager::new(),
            send: SendManager::new(),
            state: Mutex::new(State {
                recs: VecDeque::new(),
                reads: VecDeque::new(),
                closed: false,
            }),
            cv: Condvar::new(),
            closed: AtomicBool::new(false),
        });
        let mut handles = Vec::with_capacity(2);
        let reader = Arc::clone(&shared);
        handles.push(
            thread::Builder::new()
                .name("xdns-server-read".to_owned())
                .spawn(move || reader.recv_loop())
                .map_err(|error| io::Error::other(format!("xdns server read thread: {error}")))?,
        );
        let writer = Arc::clone(&shared);
        handles.push(
            thread::Builder::new()
                .name("xdns-server-send".to_owned())
                .spawn(move || writer.send_loop())
                .map_err(|error| io::Error::other(format!("xdns server send thread: {error}")))?,
        );
        Ok(Arc::new(Self {
            shared,
            handles: Mutex::new(handles),
        }))
    }

    /// Block for one reassembled datagram. Times out so the KCP feed can notice a
    /// closed listener.
    ///
    /// # Errors
    ///
    /// The server is closed, or the read timed out.
    pub fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let mut state = self
            .shared
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        loop {
            if let Some((packet, addr)) = state.reads.pop_front() {
                let len = packet.len().min(buf.len());
                buf[..len].copy_from_slice(&packet[..len]);
                return Ok((len, addr));
            }
            if state.closed {
                return Err(io::Error::from(io::ErrorKind::BrokenPipe));
            }
            let (guard, timeout) = self.shared.cv.wait_timeout(state, READ_TIMEOUT).unwrap();
            state = guard;
            if timeout.timed_out() && state.reads.is_empty() {
                return Err(io::Error::from(io::ErrorKind::WouldBlock));
            }
        }
    }

    /// Queue one KCP datagram for `addr`'s client and wake the batcher.
    ///
    /// # Errors
    ///
    /// The server is closed, the datagram is empty or above the wire bound, or
    /// the address is not one of the server's synthetic client addresses.
    pub fn send_to(&self, data: &[u8], addr: SocketAddr) -> io::Result<usize> {
        if self.shared.closed.load(Ordering::SeqCst) {
            return Err(io::Error::from(io::ErrorKind::BrokenPipe));
        }
        if data.is_empty() || data.len() > WRITE_MAX {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "xdns datagram size",
            ));
        }
        let Some(client) = ClientId::from_addr(addr) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "xdns reply address is not a client id",
            ));
        };
        self.shared.send.push(client, data);
        self.shared.cv.notify_all();
        Ok(data.len())
    }

    /// Stop both threads and release the socket.
    pub fn close(&self) {
        self.shared.closed.store(true, Ordering::SeqCst);
        {
            let mut state = self
                .shared
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.closed = true;
            state.recs.clear();
            state.reads.clear();
            self.shared.cv.notify_all();
        }
        self.shared.frag.close();
        self.shared.send.clear();
        let mut handles = self
            .handles
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for handle in handles.drain(..) {
            let _ = handle.join();
        }
    }
}

impl Drop for XdnsServer {
    fn drop(&mut self) {
        self.close();
    }
}

impl Shared {
    fn recv_loop(&self) {
        let mut buf = vec![0u8; 512];
        loop {
            if self.closed.load(Ordering::SeqCst) {
                return;
            }
            match self.sock.recv_from(&mut buf) {
                Ok((amount, addr)) => {
                    if amount > 0 {
                        self.handle(&buf[..amount], addr);
                    }
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) => {}
                Err(_) => return,
            }
        }
    }

    fn reply(&self, message: &Message, addr: SocketAddr) {
        let _ = self.sock.send_to(&message.pack(), addr);
    }

    fn push_rec(&self, rec: Rec) -> bool {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.closed || state.recs.len() >= REC_BACKLOG {
            return false;
        }
        state.recs.push_back(rec);
        self.cv.notify_all();
        true
    }

    #[allow(clippy::too_many_lines)]
    fn handle(&self, buf: &[u8], addr: SocketAddr) {
        let Ok(mut message) = Message::unpack(buf) else {
            return;
        };
        if message.header.response() {
            return;
        }
        if message.header.opcode() != 0 {
            message.header.set_response(true);
            message.header.set_rcode(4);
            self.reply(&message, addr);
            return;
        }
        if message.questions.len() != 1 {
            message.header.set_response(true);
            message.header.set_rcode(1);
            self.reply(&message, addr);
            return;
        }
        let mut opt = false;
        let mut edns0 = 0u16;
        let mut duplicate = false;
        let mut bad_version = false;
        for addition in &message.additionals {
            if addition.rtype != TYPE_OPT {
                continue;
            }
            if opt {
                duplicate = true;
                break;
            }
            opt = true;
            edns0 = addition.class;
            if (addition.ttl >> 16) & 0xFF != 0 {
                bad_version = true;
                break;
            }
        }
        if duplicate {
            message.header.set_rcode(1);
            self.reply(&message, addr);
            return;
        }
        if bad_version {
            message.header.set_rcode(0);
            if let Some(addition) = message
                .additionals
                .iter_mut()
                .find(|addition| addition.rtype == TYPE_OPT)
            {
                addition.ttl = 1 << 24;
            }
            self.reply(&message, addr);
            return;
        }
        if opt {
            edns0 = edns0.clamp(512, 4096);
        }
        let question = &message.questions[0];
        let Some(domain) = self
            .domains
            .iter()
            .find(|domain| domain.is_domain(&question.name))
            .cloned()
        else {
            message.header.set_response(true);
            message.header.set_rcode(3);
            self.reply(&message, addr);
            return;
        };
        if !domain.has_type(question.qtype) {
            message.header.set_response(true);
            message.header.set_authoritative(true);
            message.header.set_rcode(0);
            self.reply(&message, addr);
            return;
        }
        let mut decoded = [0u8; 255];
        let n = domain.decode(&mut decoded, &question.name);
        let kind = decoded[8] & 0x3F;
        if n < 9
            || type_from_code(decoded[0] & 3) != question.qtype
            || (kind != 3 && kind != 8)
            || (kind == 3 && n < 13)
            || (kind == 8 && n != 17)
        {
            message.header.set_response(true);
            message.header.set_authoritative(true);
            message.header.set_rcode(0);
            self.reply(&message, addr);
            return;
        }
        let mut id = [0u8; 8];
        id.copy_from_slice(&decoded[..8]);
        let client = ClientId::from_raw(id);
        let resp = Resp::new(&message, Arc::clone(&domain), edns0);
        if !self.push_rec(Rec { resp, client, addr }) {
            message.header.set_response(true);
            message.header.set_authoritative(true);
            message.header.set_rcode(0);
            self.reply(&message, addr);
        }
        if kind == 8 {
            return;
        }
        let mut packet = Vec::new();
        if decoded[8] & 0xC0 == 0xC0 {
            let mut out = Vec::with_capacity(4096);
            let len = self.frag.feed(
                &mut out,
                client,
                decoded[12],
                decoded[13],
                decoded[14],
                &decoded[15..n],
            );
            if len == 0 {
                return;
            }
            packet = out;
        } else {
            packet.extend_from_slice(&decoded[12..n]);
        }
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.closed {
            return;
        }
        if state.reads.len() < READ_BACKLOG {
            state.reads.push_back((packet, client.addr()));
            self.cv.notify_all();
        }
    }

    fn send_loop(&self) {
        let mut next: Option<Rec> = None;
        loop {
            let rec = if let Some(rec) = next.take() {
                rec
            } else {
                let mut state = self
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                while state.recs.is_empty() && !state.closed {
                    state = self.cv.wait(state).unwrap();
                }
                if state.closed {
                    return;
                }
                state.recs.pop_front().unwrap()
            };
            let mut left = rec.resp.cap();
            let deadline = Instant::now() + RESPONSE_DELAY;
            let mut packets: Vec<Vec<u8>> = Vec::new();
            let mut first = true;
            loop {
                if let Some(packet) = self.send.pop(rec.client) {
                    first = false;
                    left -= 2 + i64::try_from(packet.len()).unwrap_or(i64::MAX);
                    if left < 0 {
                        if packets.is_empty() {
                            break;
                        }
                        self.send.stash(rec.client, packet);
                        break;
                    }
                    packets.push(packet);
                    continue;
                }
                if !first {
                    break;
                }
                let mut preempted = false;
                let mut woke = false;
                let mut state = self
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                loop {
                    if state.closed {
                        return;
                    }
                    if !state.recs.is_empty() {
                        next = state.recs.pop_front();
                        preempted = true;
                        break;
                    }
                    if self.send.ready(rec.client) {
                        woke = true;
                        break;
                    }
                    let now = Instant::now();
                    if now >= deadline {
                        break;
                    }
                    state = self.cv.wait_timeout(state, deadline - now).unwrap().0;
                }
                drop(state);
                if preempted {
                    break;
                }
                if woke {
                    continue;
                }
                break;
            }
            let mut d = Vec::new();
            for (index, packet) in packets.iter().enumerate() {
                let mut length = packet.len();
                if index + 1 == packets.len() {
                    length |= 0xC000;
                }
                d.extend_from_slice(&(length as u16).to_be_bytes());
                d.extend_from_slice(packet);
            }
            let _ = self.sock.send_to(&rec.resp.encode(&d), rec.addr);
        }
    }
}
