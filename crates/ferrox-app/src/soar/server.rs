//! The server role: answers queries under the zone and dials each stream's destination.

use std::collections::{HashMap, VecDeque};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use super::crypto::{server_hello, sign, unknown_session_msg};
use super::dns::{self, Query, Zone};
use super::session::Session;
use super::{Res, SoarDial};
use crate::conn::Connection;

#[cfg(unix)]
type WakeHandle = Arc<super::wake::Wake>;
#[cfg(not(unix))]
type WakeHandle = (UdpSocket, SocketAddr);

enum WriteCmd {
    Data(Vec<u8>),
    Fin,
    Close,
}

struct Out {
    tx: Sender<WriteCmd>,
    queued: Arc<AtomicUsize>,
    control: Option<Connection>,
}

enum Dest {
    Pending,
    Ready(Out),
    Failed,
}

struct Lane {
    dest: Dest,
    name: Option<String>,
    write_closed: bool,
}

struct Entry {
    session: Arc<Mutex<Session>>,
    lanes: Arc<Mutex<HashMap<u64, Lane>>>,
    hello_key: [u8; 32],
    sid: u16,
    held: Arc<Mutex<VecDeque<Held>>>,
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
    NoData(Query),
}

const MAX_SESSIONS: usize = 8192;
const MAX_STREAMS: usize = 4096;
const MAX_HELD: usize = 128;
const MAX_HOLD: Duration = Duration::from_millis(1500);
const TICK: Duration = Duration::from_millis(20);
const IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const LOSS_TIMEOUT: Duration = Duration::from_secs(3);
const SEND_BUFFER: usize = 1 << 20;
const RECORD_FRESH: Duration = Duration::from_secs(1);
const RECORD_WAIT: Duration = Duration::from_secs(60);
const MAX_TLS_RECORD: usize = 1 << 14;
const TLS_PORT: u16 = 443;
const WRITE_CAP: usize = 256 << 10;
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

struct Wire {
    socket: UdpSocket,
    limit: Mutex<Limiter>,
}

impl Wire {
    fn new(socket: &UdpSocket) -> io::Result<Self> {
        Ok(Wire {
            socket: socket.try_clone()?,
            limit: Mutex::new(Limiter::new()),
        })
    }

    fn reply(&self, q: &Query, addr: SocketAddr, rcode: u8, payload: Option<&[u8]>) {
        let cap = 256
            + q.question.len()
            + match payload {
                Some(payload) if q.qtype == dns::TYPE_AAAA => payload.len() * 2 + 32,
                Some(payload) => payload.len() + 16,
                None => 0,
            };
        let mut message = Vec::with_capacity(cap);
        dns::append_answer(&mut message, q, rcode, payload);
        if message.len() > q.size
            && !self
                .limit
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .answer(addr, message.len() - q.size)
        {
            return;
        }
        let _ = self.socket.send_to(&message, addr);
    }

    fn no_data(&self, q: &Query, zone: &Zone, addr: SocketAddr) {
        let mut message = Vec::with_capacity(256);
        dns::append_no_data(&mut message, q, zone);
        if message.len() > q.size
            && !self
                .limit
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .answer(addr, message.len() - q.size)
        {
            return;
        }
        let _ = self.socket.send_to(&message, addr);
    }

    fn sign(&self) -> bool {
        self.limit
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .sign()
    }

    fn hello(&self) -> bool {
        self.limit
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .hello()
    }
}

pub(crate) struct SoarServer {
    zone: Zone,
    seed: [u8; 32],
    socket: UdpSocket,
    sender: Arc<Wire>,
    sessions: HashMap<u16, Entry>,
    hellos: HashMap<[u8; 32], (u16, Vec<u8>)>,
    dial: SoarDial,
    ticks: u64,
    streams: usize,
    wake: Option<WakeHandle>,
    pub(crate) tls_port: u16,
    pub(crate) record_wait: Duration,
}

impl SoarServer {
    pub(crate) fn bind(zone: &str, seed: [u8; 32], addr: &str, dial: SoarDial) -> Res<Self> {
        let zone = Zone::parse(zone)?;
        let socket = UdpSocket::bind(addr).map_err(io_string)?;
        let wake = make_wake(&socket)?;
        let sender = Arc::new(Wire::new(&socket).map_err(io_string)?);
        Ok(SoarServer {
            zone,
            seed,
            socket,
            sender,
            sessions: HashMap::new(),
            hellos: HashMap::new(),
            dial,
            ticks: 0,
            streams: 0,
            wake,
            tls_port: TLS_PORT,
            record_wait: RECORD_WAIT,
        })
    }

    pub(crate) fn local_addr(&self) -> Res<SocketAddr> {
        self.socket.local_addr().map_err(io_string)
    }

    pub(crate) fn run(&mut self) -> Res<()> {
        #[cfg(unix)]
        self.socket.set_nonblocking(true).map_err(io_string)?;
        #[cfg(not(unix))]
        self.socket
            .set_read_timeout(Some(TICK))
            .map_err(io_string)?;
        let mut buf = [0u8; 4096];
        let mut ticks = 0usize;
        let mut last_tick = Instant::now();
        loop {
            #[cfg(unix)]
            {
                let wake = self
                    .wake
                    .as_ref()
                    .ok_or_else(|| "soar: server wake unavailable".to_owned())?;
                match wake.wait(&self.socket, TICK) {
                    Ok(super::wake::Ready::Wake | super::wake::Ready::Timeout) => {
                        self.tick();
                        last_tick = Instant::now();
                        continue;
                    }
                    Ok(super::wake::Ready::Tunnel) => {}
                    Err(error) => return Err(io_string(error)),
                }
            }
            let (n, addr) = match self.socket.recv_from(&mut buf) {
                Ok(pair) => pair,
                Err(error)
                    if error.kind() == io::ErrorKind::Interrupted
                        || error.kind() == io::ErrorKind::WouldBlock
                        || error.kind() == io::ErrorKind::TimedOut =>
                {
                    self.tick();
                    last_tick = Instant::now();
                    continue;
                }
                Err(error) => return Err(io_string(error)),
            };
            if n == 12 && buf[..12].iter().all(|&byte| byte == 0) {
                self.tick();
                last_tick = Instant::now();
                continue;
            }
            self.handle(&buf[..n], addr);
            if last_tick.elapsed() >= TICK {
                self.tick();
                last_tick = Instant::now();
            }
            ticks += 1;
            if ticks.is_multiple_of(1024) {
                self.sweep();
            }
        }
    }

    fn handle(&mut self, message: &[u8], addr: SocketAddr) {
        let Ok(mut q) = dns::parse_query(message, &self.zone) else {
            return;
        };
        if !q.in_zone {
            self.sender.reply(&q, addr, 5, None);
            return;
        }
        if q.qtype != dns::TYPE_TXT && q.qtype != dns::TYPE_AAAA {
            self.sender.no_data(&q, &self.zone, addr);
            return;
        }
        let Some(mut payload) = q.payload.take() else {
            self.sender.no_data(&q, &self.zone, addr);
            return;
        };
        if payload.len() < 2 {
            self.sender.no_data(&q, &self.zone, addr);
            return;
        }
        let sid = u16::from_be_bytes([payload[0], payload[1]]);
        if sid == 0 {
            self.hello(&q, addr, &payload[2..]);
            return;
        }
        let Some(entry) = self.sessions.get_mut(&sid) else {
            if !self.sender.sign() {
                self.sender.no_data(&q, &self.zone, addr);
                return;
            }
            let signature = sign(&self.seed, &unknown_session_msg(&q.question)).ok();
            self.sender
                .reply(&q, addr, 3, signature.as_ref().map(|s| s.as_slice()));
            return;
        };
        if payload.len() < 16 {
            self.sender.no_data(&q, &self.zone, addr);
            return;
        }
        let answer = Self::data(
            &self.sender,
            &self.dial,
            self.tls_port,
            self.record_wait,
            &mut self.streams,
            q,
            addr,
            &mut payload,
            entry,
            self.wake.as_ref(),
        );
        match answer {
            Reply::Hold(held) => {
                let sid = held.sid;
                let overflow = {
                    let Some(entry) = self.sessions.get_mut(&sid) else {
                        return;
                    };
                    let mut queue = entry
                        .held
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let overflow = if queue.len() >= MAX_HELD {
                        queue.pop_front()
                    } else {
                        None
                    };
                    queue.push_back(held);
                    overflow
                };
                if let Some(old) = overflow {
                    self.answer(old);
                }
                self.flush_session(sid);
            }
            Reply::NoData(q) => self.sender.no_data(&q, &self.zone, addr),
            Reply::Sent => {}
        }
    }

    fn hello(&mut self, q: &Query, addr: SocketAddr, eph: &[u8]) {
        if eph.len() < 32 {
            self.sender.no_data(q, &self.zone, addr);
            return;
        }
        let mut client_eph = [0u8; 32];
        client_eph.copy_from_slice(&eph[..32]);
        if let Some((sid, cached)) = self.hellos.get(&client_eph)
            && self.sessions.contains_key(sid)
        {
            let cached = cached.clone();
            self.sender.reply(q, addr, 0, Some(&cached));
            return;
        }
        if !self.sender.hello() {
            self.sender.reply(q, addr, 5, None);
            return;
        }
        if self.sessions.len() >= MAX_SESSIONS {
            let idle = self
                .sessions
                .iter()
                .filter(|(_, entry)| {
                    entry
                        .lanes
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .is_empty()
                })
                .min_by_key(|(_, entry)| entry.last_seen)
                .map(|(&sid, _)| sid);
            match idle {
                Some(sid) => self.drop_session(sid),
                None => {
                    self.sender.reply(q, addr, 5, None);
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
            self.sender.reply(q, addr, 5, None);
            return;
        }
        match server_hello(&self.seed, &client_eph, sid) {
            Ok((reply_bytes, keys)) => {
                self.sessions.insert(
                    sid,
                    Entry {
                        session: Arc::new(Mutex::new(Session::server(sid, keys))),
                        lanes: Arc::new(Mutex::new(HashMap::new())),
                        hello_key: client_eph,
                        sid,
                        held: Arc::new(Mutex::new(VecDeque::new())),
                        last_seen: Instant::now(),
                    },
                );
                self.hellos.insert(client_eph, (sid, reply_bytes.clone()));
                self.sender.reply(q, addr, 0, Some(&reply_bytes));
            }
            Err(_) => self.sender.no_data(q, &self.zone, addr),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn data(
        sender: &Arc<Wire>,
        dial: &SoarDial,
        tls_port: u16,
        record_wait: Duration,
        active: &mut usize,
        q: Query,
        addr: SocketAddr,
        payload: &mut [u8],
        entry: &mut Entry,
        wake: Option<&WakeHandle>,
    ) -> Reply {
        let shared = Arc::clone(&entry.session);
        let mut session = shared
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some((up, fresh, data, head, _)) = session.receive(payload, 0, 1) else {
            drop(session);
            return Reply::NoData(q);
        };
        if fresh {
            entry.last_seen = Instant::now();
        }
        if session.abandoned(up) {
            let (_, wire) = session.empty(up);
            drop(session);
            sender.reply(&q, addr, 0, Some(&wire));
            return Reply::Sent;
        }
        let (ids, pumped) = advance(
            dial,
            tls_port,
            record_wait,
            active,
            entry,
            &mut session,
            wake,
            sender,
        );
        let limit_opt = (512 + 48 * usize::from(head & 0x0F)).min(q.edns);
        let hold = Duration::from_millis(u64::from(head >> 4) * 100).min(MAX_HOLD);
        if !data && !pumped && !hold.is_zero() && !session.closed() && !ids.is_empty() {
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
        retire_finished(entry, &shared, &ids, active);
        sender.reply(&q, addr, 0, Some(&wire));
        Reply::Sent
    }

    fn service(&mut self, sid: u16) {
        let Some(entry) = self.sessions.get_mut(&sid) else {
            return;
        };
        let shared = Arc::clone(&entry.session);
        let mut session = shared
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (ids, _) = advance(
            &self.dial,
            self.tls_port,
            self.record_wait,
            &mut self.streams,
            entry,
            &mut session,
            self.wake.as_ref(),
            &self.sender,
        );
        drop(session);
        retire_finished(entry, &shared, &ids, &mut self.streams);
    }

    fn drop_session(&mut self, sid: u16) {
        if let Some(entry) = self.sessions.remove(&sid) {
            self.hellos.remove(&entry.hello_key);
            retire(entry, &mut self.streams);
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
            .filter(|(_, entry)| {
                !entry
                    .held
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .is_empty()
                    || !entry
                        .lanes
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .is_empty()
            })
            .map(|(&sid, _)| sid)
            .collect();
        for sid in sids {
            self.service(sid);
            self.flush_session(sid);
        }
    }

    fn flush_session(&mut self, sid: u16) {
        let Some(entry) = self.sessions.get(&sid) else {
            return;
        };
        let shared = Arc::clone(&entry.session);
        let held = Arc::clone(&entry.held);
        flush_held(&shared, &held, &self.sender);
    }

    fn answer(&mut self, held: Held) {
        let shared = match self.sessions.get(&held.sid) {
            Some(entry) => Arc::clone(&entry.session),
            None => return,
        };
        let mut session = shared
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        session.expire(Instant::now(), LOSS_TIMEOUT);
        answer_held(&self.sender, &mut session, held);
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

fn retire(entry: Entry, active: &mut usize) {
    let lanes = entry
        .lanes
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    *active = active.saturating_sub(lanes.len());
    for lane in lanes.values() {
        if let Dest::Ready(out) = &lane.dest {
            if let Some(control) = &out.control {
                let _ = control.shutdown(Shutdown::Both);
            }
            let _ = out.tx.send(WriteCmd::Close);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn advance(
    dial: &SoarDial,
    tls_port: u16,
    record_wait: Duration,
    active: &mut usize,
    entry: &mut Entry,
    session: &mut Session,
    wake: Option<&WakeHandle>,
    sender: &Arc<Wire>,
) -> (Vec<u64>, bool) {
    let ids = session.ids();
    for &id in &ids {
        if !session.has_dest(id)
            && let Some(dest) = session.take_dest(id)
        {
            if *active >= MAX_STREAMS {
                session.reset_stream(id, 3);
                continue;
            }
            *active += 1;
            let lanes = Arc::clone(&entry.lanes);
            lanes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(
                    id,
                    Lane {
                        dest: Dest::Pending,
                        name: Some(dest.clone()),
                        write_closed: false,
                    },
                );
            let dial = Arc::clone(dial);
            let shared = Arc::clone(&entry.session);
            let held = Arc::clone(&entry.held);
            let sender = Arc::clone(sender);
            let wake = clone_wake(wake);
            thread::spawn(move || {
                if let Some(stream) = dial(&dest) {
                    complete_lane(
                        id,
                        stream,
                        shared,
                        lanes,
                        held,
                        sender,
                        dial,
                        tls_port,
                        record_wait,
                    );
                } else {
                    if let Ok(mut session) = shared.lock() {
                        session.reset_stream(id, 1);
                    }
                    if let Ok(mut lanes) = lanes.lock()
                        && let Some(lane) = lanes.get_mut(&id)
                    {
                        lane.dest = Dest::Failed;
                    }
                    flush_held(&shared, &held, &sender);
                    nudge(&wake);
                }
            });
        }
    }
    entry
        .held
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .retain(|held| !session.abandoned(held.up));
    let mut inbound = Vec::new();
    let mut finishing = Vec::new();
    for &id in &ids {
        let lanes = entry
            .lanes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(lane) = lanes.get(&id) else {
            continue;
        };
        if !matches!(&lane.dest, Dest::Ready(_)) {
            continue;
        }
        let room = matches!(&lane.dest, Dest::Ready(out) if out.queued.load(Ordering::Relaxed) < WRITE_CAP);
        if room && !session.aborted(id) {
            let chunk = session.take_read(id);
            if !chunk.is_empty() {
                inbound.push((id, chunk));
            }
        }
        if !lane.write_closed && session.eof(id) {
            finishing.push(id);
        }
    }
    session.expire(Instant::now(), LOSS_TIMEOUT);
    let pumped = !inbound.is_empty() || !finishing.is_empty();
    let mut lanes = entry
        .lanes
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for (id, chunk) in inbound {
        if let Some(Dest::Ready(out)) = lanes.get_mut(&id).map(|lane| &mut lane.dest) {
            out.queued.fetch_add(chunk.len(), Ordering::Relaxed);
            let _ = out.tx.send(WriteCmd::Data(chunk));
        }
    }
    for id in finishing {
        if let Some(lane) = lanes.get_mut(&id)
            && !lane.write_closed
        {
            lane.write_closed = true;
            if let Dest::Ready(out) = &lane.dest {
                let _ = out.tx.send(WriteCmd::Fin);
            }
        }
    }
    (ids, pumped)
}

#[allow(clippy::too_many_arguments)]
fn complete_lane(
    id: u64,
    stream: Connection,
    shared: Arc<Mutex<Session>>,
    lanes: Arc<Mutex<HashMap<u64, Lane>>>,
    held: Arc<Mutex<VecDeque<Held>>>,
    sender: Arc<Wire>,
    dial: SoarDial,
    tls_port: u16,
    record_wait: Duration,
) {
    let mut session = shared
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut lanes_guard = lanes
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(lane) = lanes_guard.get_mut(&id) else {
        return;
    };
    let holds = lane
        .name
        .as_deref()
        .is_some_and(|dest| holds_first_record(dest, tls_port));
    let target = lane.name.clone().unwrap_or_default();
    let control = stream.try_clone().ok();
    let (tx, rx) = mpsc::channel();
    let queued = Arc::new(AtomicUsize::new(0));
    let writer = Arc::clone(&shared);
    let count = Arc::clone(&queued);
    let send_tx = tx.clone();
    let first = holds.then(|| First {
        record: FirstRecord {
            dialed: Instant::now(),
            wait: record_wait,
            buf: Vec::new(),
        },
        dial: Arc::clone(&dial),
        target,
    });
    let relay_held = Arc::clone(&held);
    let relay_sender = Arc::clone(&sender);
    lane.dest = Dest::Ready(Out {
        tx,
        queued: Arc::clone(&queued),
        control,
    });
    session.opened_frame(id);
    if !session.aborted(id) {
        let chunk = session.take_read(id);
        if !chunk.is_empty() {
            queued.fetch_add(chunk.len(), Ordering::Relaxed);
            let _ = send_tx.send(WriteCmd::Data(chunk));
        }
        if session.eof(id)
            && let Some(lane) = lanes_guard.get_mut(&id)
            && !lane.write_closed
        {
            lane.write_closed = true;
            let _ = send_tx.send(WriteCmd::Fin);
        }
    }
    thread::spawn(move || {
        relay(
            writer,
            stream,
            rx,
            count,
            first,
            id,
            relay_held,
            relay_sender,
        )
    });
    drop(lanes_guard);
    drop(session);
    flush_held(&shared, &held, &sender);
}

fn retire_finished(
    entry: &mut Entry,
    shared: &Arc<Mutex<Session>>,
    ids: &[u64],
    active: &mut usize,
) {
    let mut retired = Vec::new();
    if let Ok(mut session) = shared.lock() {
        for &id in ids {
            if session.finished(id) {
                session.remove(id);
                retired.push(id);
            }
        }
    }
    let mut lanes = entry
        .lanes
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for id in retired {
        if lanes.remove(&id).is_some() {
            *active = active.saturating_sub(1);
        }
    }
}

#[cfg(unix)]
fn make_wake(_socket: &UdpSocket) -> Res<Option<WakeHandle>> {
    Ok(Some(Arc::new(super::wake::Wake::new().map_err(io_string)?)))
}

#[cfg(not(unix))]
fn make_wake(socket: &UdpSocket) -> Res<Option<WakeHandle>> {
    Ok(wake_handle(socket))
}

#[cfg(not(unix))]
fn wake_handle(socket: &UdpSocket) -> Option<WakeHandle> {
    let local = socket.local_addr().ok()?;
    let target = match local {
        SocketAddr::V4(addr) if addr.ip().is_unspecified() => {
            SocketAddr::from(([127, 0, 0, 1], addr.port()))
        }
        SocketAddr::V6(addr) if addr.ip().is_unspecified() => {
            SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], addr.port()))
        }
        other => other,
    };
    Some((socket.try_clone().ok()?, target))
}

#[cfg(unix)]
fn clone_wake(wake: Option<&WakeHandle>) -> Option<WakeHandle> {
    wake.cloned()
}

#[cfg(not(unix))]
fn clone_wake(wake: Option<&WakeHandle>) -> Option<WakeHandle> {
    wake.and_then(|(socket, target)| socket.try_clone().ok().map(|copy| (copy, *target)))
}

#[cfg(unix)]
fn nudge(wake: &Option<WakeHandle>) {
    if let Some(wake) = wake {
        wake.notify();
    }
}

#[cfg(not(unix))]
fn nudge(wake: &Option<WakeHandle>) {
    if let Some((socket, target)) = wake {
        let _ = socket.send_to(&[0u8; 12], *target);
    }
}

fn pump_read(
    shared: Arc<Mutex<Session>>,
    mut reader: Connection,
    id: u64,
    held: Arc<Mutex<VecDeque<Held>>>,
    sender: Arc<Wire>,
) {
    let mut buf = [0u8; 16384];
    loop {
        let full = match shared.lock() {
            Ok(session) => {
                if session.aborted(id) {
                    return;
                }
                session.buffered(id) > SEND_BUFFER
            }
            Err(_) => return,
        };
        if full {
            thread::sleep(Duration::from_millis(5));
            continue;
        }
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                match shared.lock() {
                    Ok(mut session) => session.write(id, &buf[..n]),
                    Err(_) => return,
                }
                flush_held(&shared, &held, &sender);
            }
            Err(_) => break,
        }
    }
    if let Ok(mut session) = shared.lock() {
        session.finish(id);
    }
    flush_held(&shared, &held, &sender);
}

fn flush_held(shared: &Arc<Mutex<Session>>, held: &Mutex<VecDeque<Held>>, sender: &Wire) {
    loop {
        let mut session = shared
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = Instant::now();
        session.expire(now, LOSS_TIMEOUT);
        let mut queue = held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(front) = queue.front() else {
            return;
        };
        let due = front.due <= now;
        let live = session.any_unfinished();
        if !due && live && !session.has_data() {
            return;
        }
        let held = queue.pop_front().expect("a queued poll");
        drop(queue);
        answer_held(sender, &mut session, held);
    }
}

fn answer_held(sender: &Wire, session: &mut Session, held: Held) {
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
    sender.reply(&held.q, held.addr, 0, Some(&wire));
}

struct FirstRecord {
    dialed: Instant,
    wait: Duration,
    buf: Vec<u8>,
}

struct First {
    record: FirstRecord,
    dial: SoarDial,
    target: String,
}

#[derive(Clone, Copy)]
enum Step {
    More,
    Relay,
    Whole,
}

fn holds_first_record(dest: &str, port: u16) -> bool {
    dest.rsplit_once(':')
        .is_some_and(|(_, tail)| tail.parse::<u16>().is_ok_and(|found| found == port))
}

fn record_step(buf: &[u8]) -> Step {
    let Some(&kind) = buf.first() else {
        return Step::More;
    };
    if kind != 0x16 {
        return Step::Relay;
    }
    if buf.len() < 2 {
        return Step::More;
    }
    if buf[1] != 3 {
        return Step::Relay;
    }
    if buf.len() < 5 {
        return Step::More;
    }
    let size = usize::from(u16::from_be_bytes([buf[3], buf[4]]));
    if size > MAX_TLS_RECORD {
        return Step::Relay;
    }
    if buf.len() < 5 + size {
        return Step::More;
    }
    Step::Whole
}

#[allow(clippy::too_many_arguments)]
fn relay(
    shared: Arc<Mutex<Session>>,
    mut dest: Connection,
    cmds: Receiver<WriteCmd>,
    queued: Arc<AtomicUsize>,
    mut first: Option<First>,
    id: u64,
    held: Arc<Mutex<VecDeque<Held>>>,
    sender: Arc<Wire>,
) {
    let mut fin = false;
    if let Some(first) = first.as_mut() {
        loop {
            let left = first
                .record
                .wait
                .saturating_sub(first.record.dialed.elapsed());
            let Ok(cmd) = cmds.recv_timeout(left) else {
                if let Ok(mut session) = shared.lock() {
                    session.finish(id);
                }
                let _ = dest.shutdown(Shutdown::Both);
                return;
            };
            let (data, done) = match cmd {
                WriteCmd::Data(data) => (data, false),
                WriteCmd::Fin => (Vec::new(), true),
                WriteCmd::Close => {
                    let _ = dest.shutdown(Shutdown::Both);
                    return;
                }
            };
            first.record.buf.extend_from_slice(&data);
            let step = record_step(&first.record.buf);
            if !done && matches!(step, Step::More) {
                continue;
            }
            if matches!(step, Step::Whole)
                && first.record.dialed.elapsed() > RECORD_FRESH
                && let Some(fresh) = (first.dial)(&first.target)
            {
                let _ = dest.shutdown(Shutdown::Both);
                dest = fresh;
            }
            let held = std::mem::take(&mut first.record.buf);
            if dest.write_all(&held).is_err() {
                if let Ok(mut session) = shared.lock() {
                    session.reset_stream(id, 2);
                }
                let _ = dest.shutdown(Shutdown::Both);
                return;
            }
            queued.fetch_sub(held.len(), Ordering::Relaxed);
            fin = done;
            break;
        }
    }
    if let Ok(reader) = dest.try_clone() {
        let shared = Arc::clone(&shared);
        thread::spawn(move || pump_read(shared, reader, id, held, sender));
    }
    if fin {
        let _ = dest.shutdown(Shutdown::Write);
    }
    while let Ok(cmd) = cmds.recv() {
        match cmd {
            WriteCmd::Data(data) => {
                if dest.write_all(&data).is_err() {
                    if let Ok(mut session) = shared.lock() {
                        session.reset_stream(id, 2);
                    }
                    break;
                }
                queued.fetch_sub(data.len(), Ordering::Relaxed);
            }
            WriteCmd::Fin => {
                let _ = dest.shutdown(Shutdown::Write);
            }
            WriteCmd::Close => break,
        }
    }
    let _ = dest.shutdown(Shutdown::Both);
}

fn io_string(error: io::Error) -> String {
    error.to_string()
}

#[cfg(test)]
mod tests {
    use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use ring::signature::KeyPair as _;
    use x25519_dalek::StaticSecret;

    use super::{Dest, MAX_HELD, SoarServer};
    use crate::conn::Connection;
    use crate::soar::SoarDial;
    use crate::soar::crypto::{client_finish, public};
    use crate::soar::dns::{self, Zone};
    use crate::soar::session::Session;

    const CLIENT_HEAD: u8 = (5 << 4) | 15;
    const ZONE: &str = "h.example.com";
    const BUDGET: usize = 1200;

    fn held() -> (SoarServer, UdpSocket, SocketAddr, Zone, Session) {
        let seed = [9u8; 32];
        let pair = ring::signature::Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
        let mut server_key = [0u8; 32];
        server_key.copy_from_slice(pair.public_key().as_ref());
        let listener = Box::leak(Box::new(TcpListener::bind("127.0.0.1:0").unwrap()));
        let dest = listener.local_addr().unwrap().to_string();
        let dial: SoarDial =
            Arc::new(|dest: &str| TcpStream::connect(dest).ok().map(Connection::from));
        let mut server = SoarServer::bind(ZONE, seed, "127.0.0.1:0", dial).unwrap();
        let zone = Zone::parse(ZONE).unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        let addr = socket.local_addr().unwrap();
        let secret = StaticSecret::from([3u8; 32]);
        let mut hello = vec![0u8, 0];
        hello.extend_from_slice(public(&secret).as_bytes());
        let query = dns::append_query(1, &hello, &zone, dns::TYPE_TXT, 1232);
        server.handle(&query, addr);
        let mut buf = [0u8; 4096];
        let (n, _) = socket.recv_from(&mut buf).unwrap();
        let answer = dns::parse_answer(&buf[..n]).unwrap();
        let (sid, keys) = client_finish(&server_key, &secret, &answer.txt).unwrap();
        let mut session = Session::client(sid, keys);
        session.open(&dest).unwrap();
        let (_, wire) = session.build(&[CLIENT_HEAD], BUDGET, Instant::now(), 0);
        let query = dns::append_query(2, &wire, &zone, dns::TYPE_TXT, 1232);
        server.handle(&query, addr);
        for _ in 0..200 {
            if server.sessions.get(&sid).is_some_and(|entry| {
                entry.lanes.lock().ok().is_some_and(|lanes| {
                    lanes
                        .values()
                        .any(|lane| matches!(&lane.dest, Dest::Ready(_)))
                })
            }) {
                break;
            }
            server.handle(&query, addr);
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(server.sessions.get(&sid).is_some_and(|entry| {
            entry.lanes.lock().ok().is_some_and(|lanes| {
                lanes
                    .values()
                    .any(|lane| matches!(&lane.dest, Dest::Ready(_)))
            })
        }));
        // Drop the setup poll before draining any reply its dial already sent.
        if let Some(entry) = server.sessions.get(&sid) {
            let _session = entry.session.lock().unwrap();
            entry.held.lock().unwrap().clear();
        }
        socket.set_nonblocking(true).unwrap();
        while socket.recv_from(&mut buf).is_ok() {}
        socket.set_nonblocking(false).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        (server, socket, addr, zone, session)
    }

    #[test]
    fn held_polls_answer_oldest_first_and_stay_bounded() {
        let (mut server, socket, addr, zone, mut session) = held();
        let mut buf = [0u8; 4096];
        let sid = *server.sessions.keys().next().unwrap();

        let mut first = Vec::new();
        for txn in 10..13u16 {
            let (_, wire) = session.build(&[CLIENT_HEAD], BUDGET, Instant::now(), 0);
            let query = dns::append_query(txn, &wire, &zone, dns::TYPE_TXT, 1232);
            server.handle(&query, addr);
            first.push(txn);
        }
        let mut queue = server.sessions.get_mut(&sid).unwrap().held.lock().unwrap();
        for held in queue.iter_mut() {
            held.due = Instant::now();
        }
        drop(queue);
        server.tick();
        let mut got = Vec::new();
        for _ in 0..first.len() {
            let (n, _) = socket.recv_from(&mut buf).unwrap();
            got.push(dns::parse_answer(&buf[..n]).unwrap().txn);
        }
        assert_eq!(got, first);

        let mut last = Vec::new();
        for txn in 20..(20 + MAX_HELD as u16 + 2) {
            let (_, wire) = session.build(&[CLIENT_HEAD], BUDGET, Instant::now(), 0);
            let query = dns::append_query(txn, &wire, &zone, dns::TYPE_TXT, 1232);
            server.handle(&query, addr);
            last.push(txn);
        }
        assert_eq!(server.sessions[&sid].held.lock().unwrap().len(), MAX_HELD);
        let mut overflow = Vec::new();
        socket.set_nonblocking(true).unwrap();
        while let Ok((n, _)) = socket.recv_from(&mut buf) {
            overflow.push(dns::parse_answer(&buf[..n]).unwrap().txn);
        }
        socket.set_nonblocking(false).unwrap();
        assert_eq!(overflow, last[..2].to_vec());
    }

    #[test]
    fn a_dial_finishing_after_the_data_still_reaches_the_destination() {
        use std::io::Read as _;

        let seed = [9u8; 32];
        let pair = ring::signature::Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
        let mut server_key = [0u8; 32];
        server_key.copy_from_slice(pair.public_key().as_ref());
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let dest = listener.local_addr().unwrap().to_string();
        let gate = Arc::new(std::sync::Barrier::new(2));
        let gated = Arc::clone(&gate);
        let dial: SoarDial = Arc::new(move |dest: &str| {
            gated.wait();
            TcpStream::connect(dest).ok().map(Connection::from)
        });
        let mut server = SoarServer::bind(ZONE, seed, "127.0.0.1:0", dial).unwrap();
        let zone = Zone::parse(ZONE).unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = client.local_addr().unwrap();
        let secret = StaticSecret::from([3u8; 32]);
        let mut hello = vec![0u8, 0];
        hello.extend_from_slice(public(&secret).as_bytes());
        server.handle(
            &dns::append_query(1, &hello, &zone, dns::TYPE_TXT, 1232),
            addr,
        );
        let mut buf = [0u8; 4096];
        let (n, _) = client.recv_from(&mut buf).unwrap();
        let answer = dns::parse_answer(&buf[..n]).unwrap();
        let (sid, keys) = client_finish(&server_key, &secret, &answer.txt).unwrap();
        let mut session = Session::client(sid, keys);
        let id = session.open(&dest).unwrap();
        let (_, wire) = session.build(&[CLIENT_HEAD], BUDGET, Instant::now(), 0);
        let open = dns::append_query(2, &wire, &zone, dns::TYPE_TXT, 1232);
        server.handle(&open, addr);
        session.write(id, b"GET\n");
        let (_, wire) = session.build(&[CLIENT_HEAD], BUDGET, Instant::now(), 0);
        server.handle(
            &dns::append_query(3, &wire, &zone, dns::TYPE_TXT, 1232),
            addr,
        );
        gate.wait();
        let (mut origin, _) = listener.accept().unwrap();
        origin
            .set_read_timeout(Some(Duration::from_millis(10)))
            .unwrap();
        let mut got = Vec::new();
        for _ in 0..200 {
            server.tick();
            match origin.read(&mut buf) {
                Ok(n) if n > 0 => {
                    got.extend_from_slice(&buf[..n]);
                    if got.len() >= 4 {
                        break;
                    }
                }
                _ => {}
            }
        }
        assert_eq!(got, b"GET\n");
    }
}
