//! The server role: answers queries under the zone and dials each stream's destination.

use std::collections::{HashMap, VecDeque};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, UdpSocket};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use super::crypto::{server_hello, sign, unknown_session_msg};
use super::dns::{self, Query, Zone};
use super::session::Session;
use super::{Res, SoarDial};
use crate::conn::Connection;

enum Dest {
    Idle,
    Pending(std::sync::mpsc::Receiver<Option<Connection>>),
    Ready(Connection),
    Failed,
}

struct Entry {
    session: Arc<Mutex<Session>>,
    dest: Dest,
    write_closed: bool,
    hello_key: [u8; 32],
    sid: u16,
    held: VecDeque<Held>,
    last_seen: Instant,
}

struct Held {
    sid: u16,
    q: Query,
    addr: SocketAddr,
    up: u64,
    limit: usize,
    at: Instant,
    due: Instant,
}

enum Reply {
    Sent,
    Hold(Held),
}

const MAX_SESSIONS: usize = 8192;
const MAX_INFLIGHT: usize = 32;
const MAX_HOLD: Duration = Duration::from_millis(1500);
const TICK: Duration = Duration::from_millis(10);
const IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_PREFIXES: usize = 1 << 16;
const ANSWER_RATE: f64 = 8.0 * (1 << 20) as f64;
const ANSWER_BURST: f64 = ANSWER_RATE / 2.0;
const SIGN_RATE: f64 = 200.0;
const HELLO_RATE: f64 = 512.0;
const HELLO_BURST: f64 = 1024.0;

struct Bucket {
    tokens: f64,
    last: Instant,
}

impl Bucket {
    fn full(tokens: f64) -> Self {
        Bucket {
            tokens,
            last: Instant::now(),
        }
    }

    fn take(&mut self, now: Instant, rate: f64, burst: f64, cost: f64) -> bool {
        self.tokens = (self.tokens + now.saturating_duration_since(self.last).as_secs_f64() * rate)
            .min(burst);
        self.last = now;
        if self.tokens < cost {
            return false;
        }
        self.tokens -= cost;
        true
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Prefix {
    six: bool,
    net: [u8; 16],
}

impl Prefix {
    fn of(addr: SocketAddr) -> Self {
        let mut net = [0u8; 16];
        match addr.ip() {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                net[..3].copy_from_slice(&o[..3]);
                Prefix { six: false, net }
            }
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => {
                    let o = v4.octets();
                    net[..3].copy_from_slice(&o[..3]);
                    Prefix { six: false, net }
                }
                None => {
                    let o = v6.octets();
                    net[..6].copy_from_slice(&o[..6]);
                    Prefix { six: true, net }
                }
            },
        }
    }
}

struct Limiter {
    answers: HashMap<Prefix, Bucket>,
    overflow: Bucket,
    sign: Bucket,
    hello: Bucket,
}

impl Limiter {
    fn new() -> Self {
        Limiter {
            answers: HashMap::new(),
            overflow: Bucket::full(ANSWER_BURST),
            sign: Bucket::full(SIGN_RATE),
            hello: Bucket::full(HELLO_BURST),
        }
    }

    fn answer(&mut self, addr: SocketAddr, bytes: usize) -> bool {
        let key = Prefix::of(addr);
        if !self.answers.contains_key(&key) && self.answers.len() < MAX_PREFIXES {
            self.answers.insert(key, Bucket::full(ANSWER_BURST));
        }
        match self.answers.get_mut(&key) {
            Some(bucket) => bucket.take(Instant::now(), ANSWER_RATE, ANSWER_BURST, bytes as f64),
            None => self
                .overflow
                .take(Instant::now(), ANSWER_RATE, ANSWER_BURST, bytes as f64),
        }
    }

    fn sign(&mut self) -> bool {
        self.sign.take(Instant::now(), SIGN_RATE, SIGN_RATE, 1.0)
    }

    fn hello(&mut self) -> bool {
        self.hello
            .take(Instant::now(), HELLO_RATE, HELLO_BURST, 1.0)
    }
}

pub(crate) struct SoarServer {
    zone: Zone,
    seed: [u8; 32],
    socket: UdpSocket,
    sessions: HashMap<u16, Entry>,
    hellos: HashMap<[u8; 32], (u16, Vec<u8>)>,
    dial: SoarDial,
    limit: Limiter,
    ticks: u64,
}

impl SoarServer {
    pub(crate) fn bind(zone: &str, seed: [u8; 32], addr: &str, dial: SoarDial) -> Res<Self> {
        let zone = Zone::parse(zone)?;
        let socket = UdpSocket::bind(addr).map_err(io_string)?;
        Ok(SoarServer {
            zone,
            seed,
            socket,
            sessions: HashMap::new(),
            hellos: HashMap::new(),
            dial,
            limit: Limiter::new(),
            ticks: 0,
        })
    }

    pub(crate) fn local_addr(&self) -> Res<SocketAddr> {
        self.socket.local_addr().map_err(io_string)
    }

    pub(crate) fn run(&mut self) -> Res<()> {
        self.socket
            .set_read_timeout(Some(TICK))
            .map_err(io_string)?;
        let mut buf = [0u8; 4096];
        let mut ticks = 0usize;
        loop {
            let (n, addr) = match self.socket.recv_from(&mut buf) {
                Ok(pair) => pair,
                Err(error)
                    if error.kind() == io::ErrorKind::Interrupted
                        || error.kind() == io::ErrorKind::WouldBlock
                        || error.kind() == io::ErrorKind::TimedOut =>
                {
                    self.tick();
                    continue;
                }
                Err(error) => return Err(io_string(error)),
            };
            let message = buf[..n].to_vec();
            self.handle(&message, addr);
            ticks += 1;
            if ticks.is_multiple_of(1024) {
                self.sweep();
            }
        }
    }

    fn handle(&mut self, message: &[u8], addr: SocketAddr) {
        let Ok(q) = dns::parse_query(message, &self.zone) else {
            return;
        };
        if !q.in_zone {
            reply(&self.socket, &mut self.limit, &q, addr, 5, None);
            return;
        }
        if q.qtype != dns::TYPE_TXT && q.qtype != dns::TYPE_AAAA {
            no_data(&self.socket, &mut self.limit, &q, &self.zone, addr);
            return;
        }
        let Some(payload) = q.payload.clone() else {
            no_data(&self.socket, &mut self.limit, &q, &self.zone, addr);
            return;
        };
        if payload.len() < 2 {
            no_data(&self.socket, &mut self.limit, &q, &self.zone, addr);
            return;
        }
        let sid = u16::from_be_bytes([payload[0], payload[1]]);
        if sid == 0 {
            self.hello(&q, addr, &payload[2..]);
            return;
        }
        let Some(entry) = self.sessions.get_mut(&sid) else {
            if !self.limit.sign() {
                no_data(&self.socket, &mut self.limit, &q, &self.zone, addr);
                return;
            }
            let signature = sign(&self.seed, &unknown_session_msg(&q.question)).ok();
            reply(
                &self.socket,
                &mut self.limit,
                &q,
                addr,
                3,
                signature.as_ref().map(|s| s.as_slice()),
            );
            return;
        };
        if payload.len() < 16 {
            no_data(&self.socket, &mut self.limit, &q, &self.zone, addr);
            return;
        }
        let answer = Self::data(
            &self.socket,
            &mut self.limit,
            &self.dial,
            q,
            addr,
            &payload,
            entry,
        );
        let Reply::Hold(mut held) = answer else {
            return;
        };
        held.q.payload = None;
        let overflow = {
            let Some(entry) = self.sessions.get_mut(&held.sid) else {
                return;
            };
            let overflow = if entry.held.len() >= MAX_INFLIGHT {
                entry.held.pop_front()
            } else {
                None
            };
            entry.held.push_back(held);
            overflow
        };
        if let Some(old) = overflow {
            self.answer(old);
        }
    }

    fn hello(&mut self, q: &Query, addr: SocketAddr, eph: &[u8]) {
        if eph.len() < 32 {
            no_data(&self.socket, &mut self.limit, q, &self.zone, addr);
            return;
        }
        let mut client_eph = [0u8; 32];
        client_eph.copy_from_slice(&eph[..32]);
        if let Some((sid, cached)) = self.hellos.get(&client_eph)
            && self.sessions.contains_key(sid)
        {
            let cached = cached.clone();
            reply(&self.socket, &mut self.limit, q, addr, 0, Some(&cached));
            return;
        }
        if !self.limit.hello() {
            reply(&self.socket, &mut self.limit, q, addr, 5, None);
            return;
        }
        if self.sessions.len() >= MAX_SESSIONS {
            let idle = self
                .sessions
                .iter()
                .filter(|(_, entry)| matches!(&entry.dest, Dest::Idle))
                .min_by_key(|(_, entry)| entry.last_seen)
                .map(|(&sid, _)| sid);
            match idle {
                Some(sid) => self.drop_session(sid),
                None => {
                    reply(&self.socket, &mut self.limit, q, addr, 5, None);
                    return;
                }
            }
        }
        let mut sid = 0;
        for _ in 0..8 {
            let candidate = u16::from_be_bytes(crate::psiphon_ssh::random::<2>());
            if candidate != 0 && !self.sessions.contains_key(&candidate) {
                sid = candidate;
                break;
            }
        }
        if sid == 0 {
            reply(&self.socket, &mut self.limit, q, addr, 5, None);
            return;
        }
        match server_hello(&self.seed, &client_eph, sid) {
            Ok((reply_bytes, keys)) => {
                self.sessions.insert(
                    sid,
                    Entry {
                        session: Arc::new(Mutex::new(Session::server(sid, keys))),
                        dest: Dest::Idle,
                        write_closed: false,
                        hello_key: client_eph,
                        sid,
                        held: VecDeque::new(),
                        last_seen: Instant::now(),
                    },
                );
                self.hellos.insert(client_eph, (sid, reply_bytes.clone()));
                reply(
                    &self.socket,
                    &mut self.limit,
                    q,
                    addr,
                    0,
                    Some(&reply_bytes),
                );
            }
            Err(_) => no_data(&self.socket, &mut self.limit, q, &self.zone, addr),
        }
    }

    fn data(
        socket: &UdpSocket,
        limit: &mut Limiter,
        dial: &SoarDial,
        q: Query,
        addr: SocketAddr,
        payload: &[u8],
        entry: &mut Entry,
    ) -> Reply {
        entry.last_seen = Instant::now();
        let shared = Arc::clone(&entry.session);
        let mut session = shared
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some((up, eliciting, head)) = session.receive(payload, 0, 1) else {
            return Reply::Sent;
        };
        if !session.has_dest()
            && let Some(dest) = session.take_dest()
        {
            let (tx, rx) = std::sync::mpsc::channel();
            let dial = Arc::clone(dial);
            thread::spawn(move || {
                let _ = tx.send(dial(&dest));
            });
            entry.dest = Dest::Pending(rx);
        }
        let dialed = if let Dest::Pending(rx) = &entry.dest {
            match rx.try_recv() {
                Ok(Some(stream)) => Some(Ok(stream)),
                Ok(None) | Err(std::sync::mpsc::TryRecvError::Disconnected) => Some(Err(())),
                Err(std::sync::mpsc::TryRecvError::Empty) => None,
            }
        } else {
            None
        };
        match dialed {
            Some(Ok(stream)) => {
                session.opened_frame(0);
                if let Ok(reader) = stream.try_clone() {
                    let shared = Arc::clone(&shared);
                    thread::spawn(move || pump_read(shared, reader));
                }
                entry.dest = Dest::Ready(stream);
            }
            Some(Err(())) => {
                session.reset_stream(1);
                entry.dest = Dest::Failed;
            }
            None => {}
        }
        let ready = matches!(&entry.dest, Dest::Ready(_));
        let inbound = if ready {
            session.take_read()
        } else {
            Vec::new()
        };
        let fin = ready && session.peer_fin() && !entry.write_closed;
        if fin {
            entry.write_closed = true;
        }
        session.expire(Instant::now(), Duration::from_millis(800));
        let limit_opt = (512 + 48 * usize::from(head & 0x0F)).min(q.edns);
        let hold = Duration::from_millis(u64::from(head >> 4) * 100).min(MAX_HOLD);
        if !eliciting
            && !hold.is_zero()
            && !matches!(&entry.dest, Dest::Pending(_))
            && !session.has_outgoing()
            && !session.blocked()
            && session.reset.is_none()
        {
            let now = Instant::now();
            return Reply::Hold(Held {
                sid: entry.sid,
                q,
                addr,
                up,
                limit: limit_opt,
                at: now,
                due: now + hold,
            });
        }
        let capacity = dns::capacity(&q, limit_opt);
        let frames = capacity.saturating_sub(2 + super::TAG + 2);
        let backlog = if capacity > 2 + super::TAG {
            (session.pending_bytes() / (capacity - 2 - super::TAG)).min(255) as u8
        } else {
            0
        };
        let (_, wire) = session.build(&[0, backlog], frames, Instant::now(), up);
        drop(session);
        if let Dest::Ready(dest) = &mut entry.dest {
            if !inbound.is_empty() {
                let _ = dest.write_all(&inbound);
            }
            if fin {
                let _ = dest.shutdown(Shutdown::Write);
            }
        }
        reply(socket, limit, &q, addr, 0, Some(&wire));
        Reply::Sent
    }

    fn drop_session(&mut self, sid: u16) {
        if let Some(entry) = self.sessions.remove(&sid) {
            self.hellos.remove(&entry.hello_key);
            retire(entry);
        }
    }

    fn tick(&mut self) {
        self.ticks += 1;
        if self.ticks.is_multiple_of(100) {
            self.sweep();
        }
        let sids: Vec<u16> = self
            .sessions
            .iter()
            .filter(|(_, entry)| !entry.held.is_empty())
            .map(|(&sid, _)| sid)
            .collect();
        for sid in sids {
            self.flush_session(sid);
        }
    }

    fn flush_session(&mut self, sid: u16) {
        loop {
            let (due, shared) = {
                let Some(entry) = self.sessions.get(&sid) else {
                    return;
                };
                let Some(front) = entry.held.front() else {
                    return;
                };
                (front.due <= Instant::now(), Arc::clone(&entry.session))
            };
            let outgoing = if due {
                false
            } else {
                let mut session = shared
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                session.expire(Instant::now(), Duration::from_millis(800));
                session.has_outgoing()
            };
            if !due && !outgoing {
                return;
            }
            let held = self
                .sessions
                .get_mut(&sid)
                .and_then(|entry| entry.held.pop_front());
            let Some(held) = held else {
                return;
            };
            self.answer(held);
        }
    }

    fn answer(&mut self, held: Held) {
        let shared = match self.sessions.get(&held.sid) {
            Some(entry) => Arc::clone(&entry.session),
            None => return,
        };
        let mut session = shared
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        session.expire(Instant::now(), Duration::from_millis(800));
        let capacity = dns::capacity(&held.q, held.limit);
        let frames = capacity.saturating_sub(2 + super::TAG + 2);
        let backlog = if capacity > 2 + super::TAG {
            (session.pending_bytes() / (capacity - 2 - super::TAG)).min(255) as u8
        } else {
            0
        };
        let age = held.at.elapsed().as_millis() / 10;
        let head = [u8::try_from(age).unwrap_or(255), backlog];
        let (_, wire) = session.build(&head, frames, Instant::now(), held.up);
        drop(session);
        reply(
            &self.socket,
            &mut self.limit,
            &held.q,
            held.addr,
            0,
            Some(&wire),
        );
    }

    fn sweep(&mut self) {
        let now = Instant::now();
        let stale: Vec<u16> = self
            .sessions
            .iter()
            .filter(|(_, entry)| now.saturating_duration_since(entry.last_seen) > IDLE_TIMEOUT)
            .map(|(&sid, _)| sid)
            .collect();
        for sid in stale {
            self.drop_session(sid);
        }
    }
}

fn retire(entry: Entry) {
    if let Dest::Ready(dest) = &entry.dest {
        let _ = dest.shutdown(Shutdown::Both);
    }
}

fn pump_read(shared: Arc<Mutex<Session>>, mut reader: Connection) {
    let mut buf = [0u8; 16384];
    loop {
        let full = match shared.lock() {
            Ok(session) => session.buffered() > 1 << 20,
            Err(_) => return,
        };
        if full {
            thread::sleep(Duration::from_millis(5));
            continue;
        }
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => match shared.lock() {
                Ok(mut session) => session.write(&buf[..n]),
                Err(_) => return,
            },
            Err(_) => break,
        }
    }
    if let Ok(mut session) = shared.lock() {
        session.finish();
    }
}

fn reply(
    socket: &UdpSocket,
    limit: &mut Limiter,
    q: &Query,
    addr: SocketAddr,
    rcode: u8,
    payload: Option<&[u8]>,
) {
    let mut message = Vec::with_capacity(512);
    dns::append_answer(&mut message, q, rcode, payload);
    if message.len() > q.size && !limit.answer(addr, message.len() - q.size) {
        return;
    }
    let _ = socket.send_to(&message, addr);
}

fn no_data(socket: &UdpSocket, limit: &mut Limiter, q: &Query, zone: &Zone, addr: SocketAddr) {
    let mut message = Vec::with_capacity(256);
    dns::append_no_data(&mut message, q, zone);
    if message.len() > q.size && !limit.answer(addr, message.len() - q.size) {
        return;
    }
    let _ = socket.send_to(&message, addr);
}

fn io_string(error: io::Error) -> String {
    error.to_string()
}
