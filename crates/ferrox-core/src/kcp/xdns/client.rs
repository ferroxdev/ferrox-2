//! The client: one id, a domain and record type per query, least-loaded
//! resolver selection, the poll schedule, and answer framing back to KCP.

use std::collections::VecDeque;
use std::io;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rand::RngExt as _;

use super::dns::{CLASS_INET, Header, Message, Name, Question, RData, Resource, TYPE_OPT};
use super::resp::Resp;
use super::{ClientId, Domain, Resolver, XdnsConfig, type_code};

const INIT_POLL: Duration = Duration::from_millis(500);
const MAX_POLL: Duration = Duration::from_secs(10);
const POLL_LIMIT: usize = 16;
const WRITE_MAX: usize = 4096;

struct State {
    read: VecDeque<Vec<u8>>,
    pooled: usize,
    closed: bool,
}

struct Shared {
    client: ClientId,
    domains: Vec<Arc<Domain>>,
    extra_poll: u8,
    resolvers: Vec<Box<dyn Resolver>>,
    sends: Vec<AtomicU32>,
    index: AtomicU32,
    frag: AtomicU32,
    state: Mutex<State>,
    cv: Condvar,
}

pub struct XdnsClient {
    shared: Arc<Shared>,
    handles: Mutex<Vec<JoinHandle<()>>>,
}

impl XdnsClient {
    /// Build a client over the resolvers the caller opened. The reference draws
    /// one id per client and starts one read thread per resolver plus one poll
    /// thread.
    ///
    /// # Errors
    ///
    /// An empty resolver list, a domain the reference refuses, or a thread that
    /// cannot start.
    pub fn new(config: &XdnsConfig, resolvers: Vec<Box<dyn Resolver>>) -> io::Result<Arc<Self>> {
        if config.domains.is_empty() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty domains"));
        }
        if resolvers.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "xdns needs one resolver",
            ));
        }
        if config.extra_poll > 3 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "c.ExtraPoll < 0 || c.ExtraPoll > 3",
            ));
        }
        let domains = config
            .client_domains()
            .map_err(|why| io::Error::new(io::ErrorKind::InvalidInput, why))?;
        let shared = Arc::new(Shared {
            client: ClientId::random()?,
            domains,
            extra_poll: config.extra_poll.min(3),
            sends: (0..resolvers.len()).map(|_| AtomicU32::new(0)).collect(),
            resolvers,
            index: AtomicU32::new(0),
            frag: AtomicU32::new(0),
            state: Mutex::new(State {
                read: VecDeque::new(),
                pooled: 0,
                closed: false,
            }),
            cv: Condvar::new(),
        });
        let mut handles = Vec::with_capacity(shared.resolvers.len() + 1);
        for index in 0..shared.resolvers.len() {
            let shared = Arc::clone(&shared);
            handles.push(
                thread::Builder::new()
                    .name("xdns-recv".to_owned())
                    .spawn(move || shared.recv_loop(index))
                    .map_err(|error| io::Error::other(format!("xdns recv thread: {error}")))?,
            );
        }
        let poll = Arc::clone(&shared);
        handles.push(
            thread::Builder::new()
                .name("xdns-poll".to_owned())
                .spawn(move || poll.poll_loop())
                .map_err(|error| io::Error::other(format!("xdns poll thread: {error}")))?,
        );
        Ok(Arc::new(Self {
            shared,
            handles: Mutex::new(handles),
        }))
    }

    /// Queue one KCP datagram as DNS queries.
    ///
    /// # Errors
    ///
    /// The client is closed, or the datagram is empty or above the wire bound.
    pub fn send(&self, data: &[u8]) -> io::Result<()> {
        if data.is_empty() || data.len() > WRITE_MAX {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "xdns datagram size",
            ));
        }
        let sent = self.shared.send(data);
        for _ in 0..self.shared.extra_poll {
            let _ = self.shared.send(&[]);
        }
        sent
    }

    /// Block until one reassembled KCP datagram is available.
    ///
    /// # Errors
    ///
    /// The client is closed.
    pub fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.shared.recv(buf)
    }

    /// Stop the threads and close every resolver.
    pub fn close(&self) {
        self.shared.close();
        let mut handles = self
            .handles
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for handle in handles.drain(..) {
            let _ = handle.join();
        }
    }
}

impl Drop for XdnsClient {
    fn drop(&mut self) {
        self.close();
    }
}

impl Shared {
    fn pick(len: usize) -> usize {
        if len <= 1 {
            0
        } else {
            rand::random_range(0..len)
        }
    }

    fn send(&self, data: &[u8]) -> io::Result<()> {
        if self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .closed
        {
            return Err(io::Error::from(io::ErrorKind::BrokenPipe));
        }
        let domain = Arc::clone(&self.domains[Self::pick(self.domains.len())]);
        let qtype = domain.types[Self::pick(domain.types.len())];
        let code = type_code(qtype).unwrap_or(0);
        let mut packet = [0u8; 255];
        packet[..8].copy_from_slice(&self.client.0);
        packet[0] |= code;
        if data.is_empty() {
            packet[8] = 8;
            Self::fill_random(&mut packet[9..17]);
            self.query(&domain, qtype, &packet[..17]);
            return Ok(());
        }
        if data.len() <= domain.cap.saturating_sub(12) {
            packet[8] = 3;
            Self::fill_random(&mut packet[9..12]);
            packet[12..12 + data.len()].copy_from_slice(data);
            self.query(&domain, qtype, &packet[..12 + data.len()]);
            return Ok(());
        }
        let step = domain.cap.saturating_sub(15);
        if step == 0 || data.len() > 255 * step {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "xdns datagram too large",
            ));
        }
        packet[8] = 3 | 0xC0;
        let frag = self.frag.fetch_add(1, Ordering::Relaxed) as u8;
        let count = data.len().div_ceil(step);
        let mut rest = data;
        for index in 0..count {
            Self::fill_random(&mut packet[9..12]);
            packet[12] = frag;
            packet[13] = index as u8;
            packet[14] = count as u8;
            let take = rest.len().min(step);
            packet[15..15 + take].copy_from_slice(&rest[..take]);
            self.query(&domain, qtype, &packet[..15 + take]);
            rest = &rest[take..];
        }
        Ok(())
    }

    fn fill_random(out: &mut [u8]) {
        rand::rng().fill(out);
    }

    fn query(&self, domain: &Domain, qtype: u16, payload: &[u8]) {
        let Some(name) = domain.encode(payload) else {
            return;
        };
        let mut message = Message {
            header: Header {
                id: rand::random::<u16>(),
                bits: Header::RD,
            },
            questions: vec![Question {
                name,
                qtype,
                qclass: CLASS_INET,
            }],
            answers: Vec::new(),
            authorities: Vec::new(),
            additionals: Vec::new(),
        };
        if domain.edns0 > 0 {
            message.additionals.push(Resource {
                name: Name::root(),
                rtype: TYPE_OPT,
                class: domain.edns0,
                ttl: 0,
                rdata: RData::Opt(Vec::new()),
            });
        }
        let packed = message.pack();
        let index = self.index.load(Ordering::SeqCst) as usize;
        let current = self.sends[index].fetch_add(1, Ordering::SeqCst) + 1;
        let mut next = index;
        loop {
            next = (next + 1) % self.resolvers.len();
            if next == index {
                break;
            }
            if current > self.sends[next].load(Ordering::SeqCst) {
                break;
            }
        }
        self.index.store(next as u32, Ordering::SeqCst);
        self.resolvers[index].send(&packed);
    }

    fn recv_loop(&self, index: usize) {
        let mut buf = vec![0u8; WRITE_MAX];
        loop {
            let Ok(amount) = self.resolvers[index].recv(&mut buf) else {
                return;
            };
            if let Some(packet) = buf.get(..amount)
                && self.read(packet)
            {
                self.sends[index].store(0, Ordering::SeqCst);
                let mut state = self
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if !state.closed && state.pooled < POLL_LIMIT {
                    state.pooled += 1;
                    self.cv.notify_all();
                }
            }
        }
    }

    fn read(&self, buf: &[u8]) -> bool {
        let Ok(message) = Message::unpack(buf) else {
            return false;
        };
        if !message.header.response()
            || message.header.truncated()
            || message.header.rcode() != 0
            || message.questions.len() != 1
        {
            return false;
        }
        let question = &message.questions[0];
        let Some(domain) = self
            .domains
            .iter()
            .find(|domain| domain.is_domain(&question.name) && domain.has_type(question.qtype))
        else {
            return false;
        };
        let decoded = Resp::decode(&message, domain);
        let mut rest = decoded.as_slice();
        let mut packets = Vec::new();
        while rest.len() > 1 {
            let last = rest[0] & 0xC0 == 0xC0;
            let length = (usize::from(rest[0] & 0x3F) << 8) | usize::from(rest[1]);
            rest = &rest[2..];
            if length > rest.len() {
                packets.clear();
                break;
            }
            if length == 0 && !last {
                break;
            }
            packets.push(rest[..length].to_vec());
            if last {
                break;
            }
            rest = &rest[length..];
            if rest.len() < 2 {
                packets.clear();
            }
        }
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for packet in &packets {
            if state.closed {
                return true;
            }
            state.read.push_back(packet.clone());
            self.cv.notify_all();
        }
        !packets.is_empty()
    }

    fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        loop {
            if let Some(packet) = state.read.pop_front() {
                let len = packet.len().min(buf.len());
                buf[..len].copy_from_slice(&packet[..len]);
                return Ok(len);
            }
            if state.closed {
                return Err(io::Error::from(io::ErrorKind::BrokenPipe));
            }
            state = self.cv.wait(state).unwrap();
        }
    }

    fn poll_loop(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while !state.closed && state.pooled == 0 {
            state = self.cv.wait(state).unwrap();
        }
        if state.closed {
            return;
        }
        state.pooled -= 1;
        drop(state);
        let mut delay = INIT_POLL;
        loop {
            let deadline = Instant::now() + delay;
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            while !state.closed && state.pooled == 0 {
                let now = Instant::now();
                if now >= deadline {
                    break;
                }
                state = self.cv.wait_timeout(state, deadline - now).unwrap().0;
            }
            if state.closed {
                return;
            }
            if state.pooled > 0 {
                state.pooled -= 1;
                delay = INIT_POLL;
            } else {
                delay = (delay * 2).min(MAX_POLL);
            }
            drop(state);
            let _ = self.send(&[]);
            for _ in 0..self.extra_poll {
                let _ = self.send(&[]);
            }
        }
    }

    fn close(&self) {
        {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if state.closed {
                return;
            }
            state.closed = true;
            self.cv.notify_all();
        }
        for resolver in &self.resolvers {
            resolver.close();
        }
    }
}
