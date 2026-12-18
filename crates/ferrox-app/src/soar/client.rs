//! The client role: handshake through a resolver, then streams over the tunnel.

use std::collections::HashMap;
use std::io::{self, Read, Write};
#[cfg(not(unix))]
use std::net::{IpAddr, Ipv4Addr};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::sync::Arc;
#[cfg(not(unix))]
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use x25519_dalek::StaticSecret;

use super::Res;
use super::crypto::{Keys, client_finish, public};
use super::dns::{self, Zone};
use super::session::Session;

const TIMEOUT: Duration = Duration::from_millis(800);
const INITIAL_RTO: Duration = Duration::from_secs(1);
const MIN_RTO: Duration = Duration::from_millis(200);
const MAX_RTO: Duration = Duration::from_secs(6);
const MIN_VAR: Duration = Duration::from_millis(50);
const HOLD: Duration = Duration::from_millis((HEAD as u64 >> 4) * 100);
const POLL: Duration = Duration::from_millis(50);
const IDLE: Duration = Duration::from_millis(500);
const IDLE_POLL: Duration = Duration::from_millis(100);
const IDLE_POLLS: usize = 4;
const SEND_CAP: usize = 256 << 10;
const MAX_INFLIGHT: usize = 32;
const LATE_GRACE: Duration = Duration::from_secs(3);
const MAX_LATE: usize = 512;
const DEAD_SESSION: Duration = Duration::from_secs(15);
const LIVE_POLLS: usize = 2;
const FLOW_QUOTA: usize = 64;
const HEAD: u8 = (5 << 4) | 15;

pub(crate) struct SoarClient {
    zone: Zone,
    resolver: SocketAddr,
    socket: UdpSocket,
    txn: u16,
    qtype: u16,
    srtt: Option<Duration>,
    rttvar: Duration,
    inflight: HashMap<u16, (u64, Instant, bool, Vec<u8>)>,
    late: HashMap<u16, (u64, Instant, Instant, Vec<u8>)>,
    server_key: [u8; 32],
    dead: bool,
    tcp: Option<TcpStream>,
    tcp_buf: Vec<u8>,
    session: Session,
    recv: HashMap<u64, Vec<u8>>,
    last_data: Instant,
    last_auth: Instant,
    last_poll: Instant,
    backlog: usize,
    #[cfg(unix)]
    wake: Arc<super::wake::Wake>,
    #[cfg(not(unix))]
    wake: Arc<AtomicBool>,
}

#[cfg(unix)]
pub(crate) struct Waker(Arc<super::wake::Wake>);

#[cfg(unix)]
impl Waker {
    pub(crate) fn wake(&self) {
        self.0.notify();
    }
}

#[cfg(not(unix))]
pub(crate) struct Waker {
    socket: UdpSocket,
    target: SocketAddr,
    flag: Arc<AtomicBool>,
}

#[cfg(not(unix))]
impl Waker {
    pub(crate) fn wake(&self) {
        self.flag.store(true, Ordering::SeqCst);
        let _ = self.socket.send_to(&[0u8; 1], self.target);
    }
}

impl SoarClient {
    pub(crate) fn session(zone: &str, server_key: [u8; 32], resolver: SocketAddr) -> Res<Self> {
        let zone = Zone::parse(zone)?;
        let socket = UdpSocket::bind(("0.0.0.0", 0)).map_err(io_string)?;
        socket.set_read_timeout(Some(TIMEOUT)).map_err(io_string)?;
        let secret = StaticSecret::from(crate::psiphon_ssh::random::<32>());
        let mut hello = vec![0u8, 0];
        hello.extend_from_slice(public(&secret).as_bytes());
        let mut qtype = dns::TYPE_TXT;
        let (sid, keys) = handshake(
            &socket,
            &zone,
            resolver,
            &hello,
            &server_key,
            &secret,
            &mut qtype,
        )?;
        let session = Session::client(sid, keys);
        #[cfg(unix)]
        socket.set_nonblocking(true).map_err(io_string)?;
        #[cfg(not(unix))]
        socket.set_read_timeout(Some(POLL)).map_err(io_string)?;
        Ok(SoarClient {
            zone,
            resolver,
            socket,
            txn: 1,
            qtype,
            srtt: None,
            rttvar: Duration::ZERO,
            inflight: HashMap::new(),
            late: HashMap::new(),
            server_key,
            dead: false,
            tcp: None,
            tcp_buf: Vec::new(),
            session,
            recv: HashMap::new(),
            last_data: Instant::now(),
            last_auth: Instant::now(),
            last_poll: Instant::now() - IDLE_POLL,
            backlog: 0,
            #[cfg(unix)]
            wake: Arc::new(super::wake::Wake::new().map_err(io_string)?),
            #[cfg(not(unix))]
            wake: Arc::new(AtomicBool::new(false)),
        })
    }

    pub(crate) fn connect(
        zone: &str,
        server_key: [u8; 32],
        resolver: SocketAddr,
        dest: &str,
    ) -> Res<Self> {
        let mut client = Self::session(zone, server_key, resolver)?;
        client.open(dest)?;
        Ok(client)
    }

    pub(crate) fn open_queued(&mut self, dest: &str) -> Res<u64> {
        self.session.open(dest)
    }

    pub(crate) fn open(&mut self, dest: &str) -> Res<u64> {
        let id = self.session.open(dest)?;
        match self.await_open(id) {
            Ok(()) => Ok(id),
            Err(error) => {
                self.session.remove(id);
                self.recv.remove(&id);
                Err(error)
            }
        }
    }

    fn await_open(&mut self, id: u64) -> Res<()> {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            if let Some(code) = self.session.opened(id) {
                if code == 0 {
                    return Ok(());
                }
                return Err(format!("soar: destination dial failed (code {code})"));
            }
            if let Some(error) = self.take_reset(id) {
                return Err(error);
            }
            if self.session.closed() {
                return Err("soar: session closed".to_owned());
            }
            if Instant::now() > deadline {
                return Err("soar: connect timeout".to_owned());
            }
            self.pump(deadline.min(Instant::now() + POLL))?;
        }
    }

    pub(crate) fn flush(&mut self, id: u64, data: &[u8]) -> Res<()> {
        self.session.write(id, data);
        self.fill(Instant::now())?;
        let deadline = Instant::now() + Duration::from_secs(60);
        while self.session.buffered(id) > SEND_CAP {
            if Instant::now() > deadline {
                return Err("soar: write timeout".to_owned());
            }
            if let Some(error) = self.take_reset(id) {
                return Err(error);
            }
            if self.session.closed() {
                return Err("soar: session closed".to_owned());
            }
            self.pump(deadline.min(Instant::now() + POLL))?;
        }
        Ok(())
    }

    pub(crate) fn read(&mut self, id: u64, out: &mut [u8]) -> Res<usize> {
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            if let Some(pending) = self.recv.get_mut(&id)
                && !pending.is_empty()
            {
                let n = out.len().min(pending.len());
                out[..n].copy_from_slice(&pending[..n]);
                pending.drain(..n);
                return Ok(n);
            }
            if self.session.eof(id) {
                return Ok(0);
            }
            if let Some(error) = self.take_reset(id) {
                return Err(error);
            }
            if self.session.closed() {
                return Err("soar: session closed".to_owned());
            }
            if Instant::now() > deadline {
                return Err("soar: read timeout".to_owned());
            }
            self.pump(deadline.min(Instant::now() + POLL))?;
        }
    }

    pub(crate) fn read_timeout(
        &mut self,
        id: u64,
        out: &mut [u8],
        timeout: Duration,
    ) -> Res<usize> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(pending) = self.recv.get_mut(&id)
                && !pending.is_empty()
            {
                let n = out.len().min(pending.len());
                out[..n].copy_from_slice(&pending[..n]);
                pending.drain(..n);
                return Ok(n);
            }
            if self.session.eof(id) {
                return Ok(0);
            }
            if let Some(error) = self.take_reset(id) {
                return Err(error);
            }
            if self.session.closed() {
                return Err("soar: session closed".to_owned());
            }
            if Instant::now() >= deadline {
                return Ok(0);
            }
            #[cfg(unix)]
            if self.wake.take() {
                return Ok(0);
            }
            #[cfg(not(unix))]
            if self.wake.swap(false, Ordering::SeqCst) {
                return Ok(0);
            }
            self.pump(deadline.min(Instant::now() + POLL))?;
        }
    }

    pub(crate) fn eof(&self, id: u64) -> bool {
        self.session.eof(id)
    }

    #[cfg(unix)]
    pub(crate) fn waker(&self) -> Option<Waker> {
        Some(Waker(Arc::clone(&self.wake)))
    }

    #[cfg(not(unix))]
    pub(crate) fn waker(&self) -> Option<Waker> {
        let socket = self.socket.try_clone().ok()?;
        let local = self.socket.local_addr().ok()?;
        let target = if local.ip().is_unspecified() {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), local.port())
        } else {
            local
        };
        Some(Waker {
            socket,
            target,
            flag: Arc::clone(&self.wake),
        })
    }

    pub(crate) fn close_write(&mut self, id: u64) -> Res<()> {
        self.session.finish(id);
        let deadline = Instant::now() + Duration::from_secs(30);
        while self.session.pending_data_of(id) {
            if Instant::now() > deadline {
                return Err("soar: write timeout".to_owned());
            }
            if let Some(error) = self.take_reset(id) {
                return Err(error);
            }
            if self.session.closed() {
                return Err("soar: session closed".to_owned());
            }
            self.pump(deadline.min(Instant::now() + POLL))?;
        }
        Ok(())
    }

    pub(crate) fn reset(&mut self, id: u64) {
        self.session.reset_stream(id, 0);
        let _ = self.pump(Instant::now() + POLL);
    }

    pub(crate) fn close(&mut self) {
        for id in self.session.ids() {
            let _ = self.close_write(id);
        }
    }

    fn take_reset(&mut self, id: u64) -> Option<String> {
        let error = self.session.reset_of(id)?;
        self.session.remove(id);
        self.recv.remove(&id);
        Some(error)
    }

    fn next_txn(&mut self) -> u16 {
        loop {
            self.txn = self.txn.wrapping_add(1);
            if !self.inflight.contains_key(&self.txn) && !self.late.contains_key(&self.txn) {
                return self.txn;
            }
        }
    }

    fn rto(&self) -> Duration {
        let Some(srtt) = self.srtt else {
            return INITIAL_RTO;
        };
        (srtt + (4 * self.rttvar).max(MIN_VAR)).clamp(MIN_RTO, MAX_RTO)
    }

    fn sample_rtt(&mut self, rtt: Duration) {
        if rtt.is_zero() {
            return;
        }
        let Some(srtt) = self.srtt else {
            self.srtt = Some(rtt);
            self.rttvar = rtt / 2;
            return;
        };
        self.rttvar = (3 * self.rttvar + srtt.abs_diff(rtt)) / 4;
        self.srtt = Some((7 * srtt + rtt) / 8);
    }

    fn timeout(&self, poll: bool) -> Duration {
        self.rto() + if poll { HOLD } else { Duration::ZERO }
    }

    fn send(&mut self, budget: usize) -> Res<()> {
        if self.dead {
            return Err("soar: session expired".to_owned());
        }
        let poll = !self.session.has_data();
        let (pn, wire) = self.session.build(&[HEAD], budget, Instant::now(), 0);
        let txn = self.next_txn();
        let message = dns::append_query(txn, &wire, &self.zone, self.qtype, 1232);
        let mut failed = false;
        if let Some(tcp) = self.tcp.as_mut() {
            let mut frame = Vec::with_capacity(2 + message.len());
            frame.extend_from_slice(&(message.len() as u16).to_be_bytes());
            frame.extend_from_slice(&message);
            failed = tcp.write_all(&frame).is_err();
        }
        if failed {
            self.tcp = None;
            self.tcp_buf.clear();
        }
        if self.tcp.is_none() {
            self.socket
                .send_to(&message, self.resolver)
                .map_err(io_string)?;
        }
        let question = dns::question(&message).unwrap_or_default();
        self.inflight
            .insert(txn, (pn, Instant::now(), poll, question));
        Ok(())
    }

    fn use_tcp(&mut self) {
        let Ok(tcp) = TcpStream::connect_timeout(&self.resolver, self.timeout(false)) else {
            return;
        };
        let _ = tcp.set_nonblocking(true);
        self.tcp_buf.clear();
        self.tcp = Some(tcp);
    }

    fn take_tcp_messages(&mut self) -> Vec<Vec<u8>> {
        let Some(tcp) = self.tcp.as_mut() else {
            return Vec::new();
        };
        let mut buf = [0u8; 4096];
        let mut closed = false;
        loop {
            match tcp.read(&mut buf) {
                Ok(0) => {
                    closed = true;
                    break;
                }
                Ok(n) => self.tcp_buf.extend_from_slice(&buf[..n]),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => {
                    closed = true;
                    break;
                }
            }
        }
        if closed {
            self.tcp = None;
            self.tcp_buf.clear();
            return Vec::new();
        }
        let mut messages = Vec::new();
        loop {
            if self.tcp_buf.len() < 2 {
                break;
            }
            let len = usize::from(u16::from_be_bytes([self.tcp_buf[0], self.tcp_buf[1]]));
            if self.tcp_buf.len() < 2 + len {
                break;
            }
            messages.push(self.tcp_buf[2..2 + len].to_vec());
            self.tcp_buf.drain(..2 + len);
        }
        messages
    }

    fn answer(&mut self, bytes: &[u8]) -> bool {
        if self.dead {
            return false;
        }
        let Ok(mut answer) = dns::parse_answer(bytes) else {
            return false;
        };
        let (pn, sent) = if let Some((pn, sent, _, expected)) = self.inflight.get(&answer.txn) {
                if !answer.question.eq_ignore_ascii_case(expected.as_slice()) {
                    return false;
                }
                (*pn, *sent)
            } else if let Some((pn, sent, _, expected)) = self.late.get(&answer.txn) {
                if !answer.question.eq_ignore_ascii_case(expected.as_slice()) {
                    return false;
                }
                (*pn, *sent)
            } else {
                return false;
            };
        if answer.rcode == 3 {
            if answer.has_txt
                && answer.txt.len() == super::SIG
                && super::crypto::verify(
                    &self.server_key,
                    &super::crypto::unknown_session_msg(&answer.question),
                    &answer.txt,
                )
            {
                self.dead = true;
            }
            return false;
        }
        if answer.rcode == 5 && self.qtype == dns::TYPE_TXT {
            self.qtype = dns::TYPE_AAAA;
            self.inflight.remove(&answer.txn);
            self.late.remove(&answer.txn);
            self.session.declare_lost(pn);
            return false;
        }
        if answer.truncated {
            if self.tcp.is_none() {
                self.use_tcp();
                self.inflight.remove(&answer.txn);
                self.late.remove(&answer.txn);
                self.session.declare_lost(pn);
            }
            return false;
        }
        if !answer.has_txt || answer.txt.len() <= 2 + super::TAG {
            return false;
        }
        let Some((_, fresh, _, age, backlog)) = self.session.receive(&mut answer.txt, pn, 2) else {
            return false;
        };
        self.backlog = usize::from(backlog);
        let rtt = Instant::now().saturating_duration_since(sent);
        self.sample_rtt(rtt.saturating_sub(Duration::from_millis(u64::from(age) * 10)));
        self.inflight.remove(&answer.txn);
        self.late.remove(&answer.txn);
        if fresh {
            self.last_auth = Instant::now();
        }
        self.session.ack_upstream(pn);
        let mut progress = false;
        for id in self.session.ids() {
            let data = self.session.take_read(id);
            if !data.is_empty() {
                self.recv.entry(id).or_default().extend(data);
                self.last_data = Instant::now();
                progress = true;
            }
        }
        progress
    }

    /// Sends ready frames without waiting for an answer.
    fn fill(&mut self, deadline: Instant) -> Res<bool> {
        let budget = self
            .zone
            .max_payload(253)
            .saturating_sub(4 + super::TAG + 1);
        let mut progress = false;
        let mut built = 0usize;
        let now = Instant::now();
        if !self.inflight.is_empty() && now.duration_since(self.last_auth) >= DEAD_SESSION {
            self.dead = true;
            return Err("soar: session expired".to_owned());
        }
        let rto = self.timeout(false);
        let polled = self.timeout(true);
        let mut stale = Vec::new();
        self.inflight.retain(|txn, (pn, at, poll, question)| {
            let timeout = if *poll { polled } else { rto };
            if now.duration_since(*at) < timeout {
                true
            } else {
                stale.push((*txn, *pn, *at, question.clone()));
                false
            }
        });
        for (txn, pn, at, question) in stale {
            self.session.declare_lost(pn);
            if self.late.len() >= MAX_LATE {
                self.late.clear();
            }
            self.late.insert(txn, (pn, at, now + LATE_GRACE, question));
        }
        self.late.retain(|_, (_, _, until, _)| *until > now);
        self.session.expire(now, polled);
        let finished: Vec<u64> = self
            .session
            .ids()
            .into_iter()
            .filter(|&id| {
                self.session.finished(id)
                    && self.session.reset_of(id).is_none()
                    && self.recv.get(&id).is_none_or(|pending| pending.is_empty())
            })
            .collect();
        for id in finished {
            self.session.remove(id);
            self.recv.remove(&id);
        }
        for message in self.take_tcp_messages() {
            progress |= self.answer(&message);
        }
        if self.dead {
            return Err("soar: session expired".to_owned());
        }
        let active = self.session.pending_data()
            || self.recv.values().any(|pending| !pending.is_empty())
            || self.session.any_read_len() > 0
            || self
                .session
                .ids()
                .iter()
                .any(|&id| !self.session.finished(id));
        if !active {
            self.backlog = 0;
        }
        let flowing = active || now.duration_since(self.last_data) < IDLE;
        if flowing {
            loop {
                if built >= FLOW_QUOTA || self.inflight.len() >= MAX_INFLIGHT {
                    break;
                }
                if !self.session.has_data() {
                    let cap = if active {
                        (LIVE_POLLS + self.backlog).min(MAX_INFLIGHT)
                    } else {
                        0
                    };
                    if self.inflight.len() >= cap {
                        break;
                    }
                }
                self.send(budget)?;
                built += 1;
            }
            if self.inflight.is_empty() && built >= FLOW_QUOTA {
                return Ok(progress);
            }
        } else if self.inflight.len() < IDLE_POLLS {
            if now < self.last_poll + IDLE_POLL {
                let wait = (self.last_poll + IDLE_POLL).saturating_duration_since(now);
                let wait = wait.min(deadline.saturating_duration_since(now));
                if !wait.is_zero() {
                    std::thread::sleep(wait);
                }
            }
            if Instant::now() < deadline {
                self.send(budget)?;
                self.last_poll = Instant::now();
            }
        }
        Ok(progress)
    }

    /// Pipelines queries while data moves and paces an idle poll otherwise.
    fn pump(&mut self, deadline: Instant) -> Res<bool> {
        let progress = self.fill(deadline)?;
        if self.session.closed() {
            return Ok(progress);
        }
        if Instant::now() >= deadline {
            return Ok(progress);
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Ok(progress);
        }
        #[cfg(unix)]
        {
            match self.wake.wait(&self.socket, left) {
                Ok(super::wake::Ready::Tunnel) => self.receive(progress),
                Ok(super::wake::Ready::Wake | super::wake::Ready::Timeout) => Ok(progress),
                Err(error) => Err(io_string(error)),
            }
        }
        #[cfg(not(unix))]
        {
            let _ = self
                .socket
                .set_read_timeout(Some(left.max(Duration::from_millis(1))));
            self.receive(progress)
        }
    }

    fn receive(&mut self, progress: bool) -> Res<bool> {
        let mut buf = [0u8; 4096];
        match self.socket.recv_from(&mut buf) {
            Ok((n, from)) => {
                let mut progress = progress;
                if from == self.resolver {
                    progress |= self.answer(&buf[..n]);
                }
                if self.dead {
                    return Err("soar: session expired".to_owned());
                }
                Ok(progress)
            }
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock
                    || error.kind() == io::ErrorKind::TimedOut =>
            {
                Ok(progress)
            }
            Err(error) => Err(io_string(error)),
        }
    }
}

fn handshake(
    socket: &UdpSocket,
    zone: &Zone,
    resolver: SocketAddr,
    payload: &[u8],
    server_key: &[u8; 32],
    secret: &StaticSecret,
    qtype: &mut u16,
) -> Res<(u16, Keys)> {
    let deadline = Instant::now() + 3 * TIMEOUT;
    loop {
        let message = dns::append_query(1, payload, zone, *qtype, 1232);
        socket.send_to(&message, resolver).map_err(io_string)?;
        let attempt = Instant::now() + TIMEOUT;
        let mut buf = [0u8; 4096];
        loop {
            if Instant::now() > attempt {
                break;
            }
            match socket.recv_from(&mut buf) {
                Ok((n, from)) => {
                    if from != resolver {
                        continue;
                    }
                    let Ok(answer) = dns::parse_answer(&buf[..n]) else {
                        continue;
                    };
                    if answer.rcode == 5 && *qtype == dns::TYPE_TXT {
                        *qtype = dns::TYPE_AAAA;
                        break;
                    }
                    if answer.txn != 1 || answer.truncated || !answer.has_txt {
                        continue;
                    }
                    if let Ok(finished) = client_finish(server_key, secret, &answer.txt) {
                        return Ok(finished);
                    }
                }
                Err(error)
                    if error.kind() == io::ErrorKind::WouldBlock
                        || error.kind() == io::ErrorKind::TimedOut =>
                {
                    break;
                }
                Err(error) => return Err(io_string(error)),
            }
        }
        if Instant::now() > deadline {
            return Err("soar: no hello reply".to_owned());
        }
    }
}

fn io_string(error: io::Error) -> String {
    error.to_string()
}

#[cfg(test)]
mod tests {
    use ring::signature::KeyPair as _;
    use x25519_dalek::StaticSecret;

    use super::*;
    use crate::soar::crypto::{client_finish, public, server_hello};

    fn keys() -> (u16, Keys, Keys) {
        let seed = [7u8; 32];
        let signer = ring::signature::Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
        let mut server_key = [0u8; 32];
        server_key.copy_from_slice(signer.public_key().as_ref());
        let secret = StaticSecret::from([3u8; 32]);
        let (reply, server_keys) = server_hello(&seed, public(&secret).as_bytes(), 7).unwrap();
        let (sid, client_keys) = client_finish(&server_key, &secret, &reply).unwrap();
        (sid, client_keys, server_keys)
    }

    fn dial(sid: u16, keys: Keys, resolver: SocketAddr) -> SoarClient {
        SoarClient {
            zone: Zone::parse("h.example.com").unwrap(),
            resolver,
            socket: UdpSocket::bind("127.0.0.1:0").unwrap(),
            txn: 1,
            qtype: dns::TYPE_TXT,
            srtt: None,
            rttvar: Duration::ZERO,
            inflight: HashMap::new(),
            late: HashMap::new(),
            server_key: [0u8; 32],
            dead: false,
            tcp: None,
            tcp_buf: Vec::new(),
            session: Session::client(sid, keys),
            recv: HashMap::new(),
            last_data: Instant::now() - IDLE,
            last_auth: Instant::now(),
            last_poll: Instant::now() - IDLE_POLL,
            backlog: 0,
            #[cfg(unix)]
            wake: Arc::new(crate::soar::wake::Wake::new().unwrap()),
            #[cfg(not(unix))]
            wake: Arc::new(AtomicBool::new(false)),
        }
    }

    #[test]
    fn an_abandoned_poll_travels_as_lost() {
        let (sid, client_keys, server_keys) = keys();
        let zone = Zone::parse("h.example.com").unwrap();
        let resolver = UdpSocket::bind("127.0.0.1:0").unwrap();
        resolver
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let mut client = dial(sid, client_keys, resolver.local_addr().unwrap());
        client.socket.set_nonblocking(true).unwrap();
        client
            .inflight
            .insert(9, (41, Instant::now() - 3 * INITIAL_RTO, true, Vec::new()));
        client
            .pump(Instant::now() + Duration::from_millis(50))
            .unwrap();
        let mut buf = [0u8; 4096];
        let (n, _) = resolver.recv_from(&mut buf).unwrap();
        let mut query = dns::parse_query(&buf[..n], &zone).unwrap();
        let mut observer = Session::server(sid, server_keys);
        assert!(
            observer
                .receive(query.payload.as_mut().unwrap(), 0, 1)
                .is_some()
        );
        assert!(observer.abandoned(41));
    }

    #[test]
    fn an_expired_query_waits_for_a_late_answer() {
        let (sid, client_keys, _) = keys();
        let resolver = UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut client = dial(sid, client_keys, resolver.local_addr().unwrap());
        client.socket.set_nonblocking(true).unwrap();
        client
            .inflight
            .insert(9, (41, Instant::now() - 3 * INITIAL_RTO, false, Vec::new()));
        client
            .pump(Instant::now() + Duration::from_millis(50))
            .unwrap();
        assert!(!client.inflight.contains_key(&9));
        assert!(client.late.contains_key(&9));
    }

    #[test]
    fn a_signed_unknown_session_ends_the_client() {
        let (sid, client_keys, _) = keys();
        let seed = [7u8; 32];
        let signer = ring::signature::Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
        let mut server_key = [0u8; 32];
        server_key.copy_from_slice(signer.public_key().as_ref());
        let zone = Zone::parse("h.example.com").unwrap();
        let resolver = UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut client = dial(sid, client_keys, resolver.local_addr().unwrap());
        client.server_key = server_key;
        let question = dns::parse_query(
            &dns::append_query(9, &[], &zone, dns::TYPE_TXT, 1232),
            &zone,
        )
        .unwrap();
        let signature = crate::soar::crypto::sign(
            &seed,
            &crate::soar::crypto::unknown_session_msg(&question.question),
        )
        .unwrap();
        client
            .inflight
            .insert(9, (1, Instant::now(), false, question.question.clone()));
        let mut answer = Vec::new();
        dns::append_answer(&mut answer, &question, 3, Some(&signature));
        assert!(!client.answer(&answer));
        assert!(client.dead);
    }

    #[test]
    fn rto_follows_rfc6298_and_clamps() {
        let (sid, client_keys, _) = keys();
        let resolver = UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut client = dial(sid, client_keys, resolver.local_addr().unwrap());
        assert_eq!(client.rto(), INITIAL_RTO);
        client.sample_rtt(Duration::ZERO);
        assert_eq!(client.rto(), INITIAL_RTO);
        client.sample_rtt(Duration::from_millis(300));
        assert_eq!(client.rto(), Duration::from_millis(900));
        client.sample_rtt(Duration::from_millis(500));
        assert_eq!(client.rto(), Duration::from_millis(975));
        assert_eq!(client.timeout(false), Duration::from_millis(975));
        assert_eq!(client.timeout(true), Duration::from_millis(975) + HOLD);

        let (sid, client_keys, _) = keys();
        let resolver = UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut low = dial(sid, client_keys, resolver.local_addr().unwrap());
        low.sample_rtt(Duration::from_millis(10));
        assert_eq!(low.rto(), MIN_RTO);

        let (sid, client_keys, _) = keys();
        let resolver = UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut high = dial(sid, client_keys, resolver.local_addr().unwrap());
        high.sample_rtt(Duration::from_secs(10));
        assert_eq!(high.rto(), MAX_RTO);
    }

    #[test]
    fn a_held_answer_samples_the_round_trip_net_of_the_hold() {
        let (sid, client_keys, server_keys) = keys();
        let zone = Zone::parse("h.example.com").unwrap();
        let resolver = UdpSocket::bind("127.0.0.1:0").unwrap();
        resolver
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let mut client = dial(sid, client_keys, resolver.local_addr().unwrap());
        client.socket.set_nonblocking(true).unwrap();
        let mut observer = Session::server(sid, server_keys);
        let mut buf = [0u8; 4096];

        client.last_poll = Instant::now() - IDLE_POLL;
        client
            .pump(Instant::now() + Duration::from_millis(50))
            .unwrap();
        let (n, _) = resolver.recv_from(&mut buf).unwrap();
        let mut query = dns::parse_query(&buf[..n], &zone).unwrap();
        let (up, _, _, _, _) = observer
            .receive(query.payload.as_mut().unwrap(), 0, 1)
            .unwrap();
        let (_, down) = observer.build(&[255, 0], 1200, Instant::now(), up);
        let mut out = Vec::new();
        dns::append_answer(&mut out, &query, 0, Some(&down));
        resolver
            .send_to(&out, client.socket.local_addr().unwrap())
            .unwrap();
        client.last_poll = Instant::now() - IDLE_POLL;
        client
            .pump(Instant::now() + Duration::from_millis(50))
            .unwrap();
        assert!(client.srtt.is_none());

        client.last_poll = Instant::now() - IDLE_POLL;
        client
            .pump(Instant::now() + Duration::from_millis(50))
            .unwrap();
        let (n, _) = resolver.recv_from(&mut buf).unwrap();
        let mut query = dns::parse_query(&buf[..n], &zone).unwrap();
        let (up, _, _, _, _) = observer
            .receive(query.payload.as_mut().unwrap(), 0, 1)
            .unwrap();
        let (_, down) = observer.build(&[0, 0], 1200, Instant::now(), up);
        let mut out = Vec::new();
        dns::append_answer(&mut out, &query, 0, Some(&down));
        resolver
            .send_to(&out, client.socket.local_addr().unwrap())
            .unwrap();
        client.last_poll = Instant::now() - IDLE_POLL;
        client
            .pump(Instant::now() + Duration::from_millis(50))
            .unwrap();
        assert!(client.srtt.is_some());
    }
}
