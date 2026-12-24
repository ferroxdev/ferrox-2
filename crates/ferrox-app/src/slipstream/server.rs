//! The server side: DNS questions feed one small-packet QUIC connection and each stream dials the
//! configured target.

use std::collections::{HashMap, VecDeque};
use std::hash::{BuildHasherDefault, Hasher};
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, mpsc};
use std::time::{Duration, Instant};

use rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer,
};

use super::dns::{self, Query, Zone};
use super::engine::{self, Engine};
use super::{ALPN, Res, SlipstreamDial};
use crate::conn::Connection;

const SERVER_SEND_LIMIT: usize = 900;
const TICK: Duration = Duration::from_millis(10);
const IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_CONNS: usize = 4096;
const MAX_PENDING: usize = 256;
const STREAM_QUEUE_ROOM: usize = 32 * 1024;
const WRITE_BACKLOG: usize = 256 * 1024;
const COMPACT_FLOOR: usize = 32 * 1024;
const DEDUP_TTL: Duration = Duration::from_secs(2);
const DEDUP_MAX_ENTRIES: usize = 64;
const DEDUP_MAX_BYTES: usize = 64 * 1024;
const TCP_MAX_CONNS: usize = 1024;
const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(15);
const TCP_MAX_BUFFER: usize = 1 << 20;
const TCP_RESPONSE_BUDGET: usize = 26_000;
const TCP_RESPONSE_PACKETS: usize = 20;
const TCP_BATCH_FLUSH_BUDGET: usize = 4096;
const RECENT_TC_TTL: Duration = Duration::from_secs(3);
const BIG_DL_HOLD: Duration = Duration::from_millis(1500);
const BIG_DL_MAX_QUERY: usize = 120;

#[derive(Default)]
struct IdHasher(u64);

impl Hasher for IdHasher {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        let mut hash = 0xcbf2_9ce4_8422_2325u64;
        for &byte in bytes {
            hash = (hash ^ u64::from(byte)).wrapping_mul(0x100_0000_01b3);
        }
        self.0 = hash;
    }

    fn write_u64(&mut self, value: u64) {
        self.0 = value.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    }
}

type BridgeMap = HashMap<u64, Bridge, BuildHasherDefault<IdHasher>>;

struct PendingStream {
    buf: Vec<u8>,
}

struct Bridge {
    stream: Connection,
    pending_write: Vec<u8>,
    write_start: usize,
    pending_read: Vec<u8>,
    read_start: usize,
    read_closed: bool,
    local_closed: bool,
    prime: bool,
    failed: bool,
    done: bool,
}

impl Bridge {
    fn new(stream: Connection) -> Self {
        Bridge {
            stream,
            pending_write: Vec::new(),
            write_start: 0,
            pending_read: Vec::new(),
            read_start: 0,
            read_closed: false,
            local_closed: false,
            prime: true,
            failed: false,
            done: false,
        }
    }

    fn pending_write_len(&self) -> usize {
        self.pending_write.len() - self.write_start
    }

    fn pending_read_len(&self) -> usize {
        self.pending_read.len() - self.read_start
    }

    fn compact_write(&mut self) {
        let start = self.write_start;
        if start == self.pending_write.len() {
            self.pending_write.clear();
            self.write_start = 0;
        } else if start >= COMPACT_FLOOR && start * 2 >= self.pending_write.len() {
            self.pending_write.copy_within(start.., 0);
            let remaining = self.pending_write.len() - start;
            self.pending_write.truncate(remaining);
            self.write_start = 0;
        }
    }

    fn compact_read(&mut self) {
        let start = self.read_start;
        if start == self.pending_read.len() {
            self.pending_read.clear();
            self.read_start = 0;
        } else if start >= COMPACT_FLOOR && start * 2 >= self.pending_read.len() {
            self.pending_read.copy_within(start.., 0);
            let remaining = self.pending_read.len() - start;
            self.pending_read.truncate(remaining);
            self.read_start = 0;
        }
    }

    fn clear_pending(&mut self) {
        self.pending_write.clear();
        self.write_start = 0;
        self.pending_read.clear();
        self.read_start = 0;
    }
}

struct Conn {
    engine: Engine,
    pending: VecDeque<(u64, Vec<u8>)>,
    bridges: BridgeMap,
    waiting: HashMap<u64, PendingStream>,
    ids: Vec<u64>,
    last_seen: Instant,
    big_dl_until: Option<Instant>,
}

struct TcpRequest {
    frame: Vec<u8>,
    peer: SocketAddr,
    reply: mpsc::SyncSender<Vec<u8>>,
}

fn take_packets(pending: &mut VecDeque<(u64, Vec<u8>)>, path: u64, limit: usize) -> Vec<Vec<u8>> {
    let mut packets = Vec::with_capacity(limit);
    while packets.len() < limit {
        if let Some(position) = pending
            .iter()
            .position(|(pending_path, _)| *pending_path == path)
        {
            if let Some((_, packet)) = pending.remove(position) {
                packets.push(packet);
            }
        } else if packets.is_empty() {
            if let Some((_, packet)) = pending.pop_front() {
                packets.push(packet);
            } else {
                break;
            }
        } else {
            break;
        }
    }
    packets
}

fn apply_flush(
    pending: &mut VecDeque<(u64, Vec<u8>)>,
    path: u64,
    max_packets: usize,
    flushed: Res<Vec<(u64, Vec<u8>)>>,
) -> Res<Vec<Vec<u8>>> {
    let packets = flushed?;
    pending.extend(packets);
    while pending.len() > MAX_PENDING {
        pending.pop_front();
    }
    Ok(take_packets(pending, path, max_packets))
}

struct DedupEntry {
    at: Instant,
    response: Vec<u8>,
}

struct DedupCache {
    entries: HashMap<(u64, u64), DedupEntry>,
    order: VecDeque<((u64, u64), Instant)>,
    bytes: usize,
}

impl DedupCache {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            bytes: 0,
        }
    }

    fn get(&mut self, key: (u64, u64), now: Instant) -> Option<Vec<u8>> {
        let entry = self.entries.get(&key)?;
        if now.saturating_duration_since(entry.at) >= DEDUP_TTL {
            if let Some(removed) = self.entries.remove(&key) {
                self.bytes = self.bytes.saturating_sub(removed.response.len());
            }
            return None;
        }
        Some(entry.response.clone())
    }

    fn insert(&mut self, key: (u64, u64), response: Vec<u8>, now: Instant) {
        if let Some(old) = self.entries.remove(&key) {
            self.bytes = self.bytes.saturating_sub(old.response.len());
        }
        while let Some(&(oldest, at)) = self.order.front() {
            if now.saturating_duration_since(at) < DEDUP_TTL {
                break;
            }
            self.order.pop_front();
            if self
                .entries
                .get(&oldest)
                .is_some_and(|entry| entry.at == at)
                && let Some(removed) = self.entries.remove(&oldest)
            {
                self.bytes = self.bytes.saturating_sub(removed.response.len());
            }
        }
        self.bytes += response.len();
        self.entries.insert(key, DedupEntry { at: now, response });
        self.order.push_back((key, now));
        while self.entries.len() > DEDUP_MAX_ENTRIES || self.bytes > DEDUP_MAX_BYTES {
            let Some((oldest, at)) = self.order.pop_front() else {
                break;
            };
            let stale = self
                .entries
                .get(&oldest)
                .is_some_and(|entry| entry.at == at);
            if stale && let Some(removed) = self.entries.remove(&oldest) {
                self.bytes = self.bytes.saturating_sub(removed.response.len());
            }
        }
    }
}

fn dedup_key(payload: &[u8], batch: bool, tcp_batch: bool, is_tcp: bool) -> (u64, u64) {
    let mut first = 0xcbf2_9ce4_8422_2325u64;
    let mut second = 0x9e37_79b9_7f4a_7c15u64;
    let flags = u64::from(batch) | (u64::from(tcp_batch) << 1) | (u64::from(is_tcp) << 2);
    first ^= flags;
    first = first.wrapping_mul(0x100_0000_01b3);
    second ^= flags.rotate_left(32) ^ payload.len() as u64;
    second = second.wrapping_mul(0x517c_c1b7_2722_0a95);
    for (index, &byte) in payload.iter().enumerate() {
        first ^= u64::from(byte);
        first = first.wrapping_mul(0x100_0000_01b3);
        second ^= u64::from(byte).wrapping_add((index as u64).wrapping_mul(0x9e37));
        second = second.wrapping_mul(0x517c_c1b7_2722_0a95);
    }
    (first, second)
}

pub(crate) struct SlipstreamServer {
    zones: Vec<Zone>,
    config: Arc<rustls::ServerConfig>,
    target: String,
    dial: SlipstreamDial,
    per_stream: bool,
    socket: UdpSocket,
    tcp: Option<TcpListener>,
    tcp_enabled: bool,
    conns: Vec<Option<Conn>>,
    max_connections: usize,
    idle_timeout: Duration,
    routes: HashMap<Vec<u8>, usize>,
    fallback: Option<SocketAddr>,
    fallback_sessions: Arc<Mutex<HashMap<SocketAddr, UdpSocket>>>,
    recent_tc: HashMap<(u64, u64), (usize, u64, Instant)>,
    ticks: u64,
    response: Vec<u8>,
    dedup: DedupCache,
}

impl SlipstreamServer {
    pub(crate) fn bind(
        zone: &str,
        certificate: &[u8],
        private_key: &[u8],
        address: &str,
        target: &str,
        dial: SlipstreamDial,
    ) -> Res<Self> {
        let entry = ferrox_core::tls::parse_pem_entry(certificate, private_key)
            .map_err(|error| format!("slipstream: certificate: {error:?}"))?;
        Self::bind_entry(zone, entry, address, target, dial)
    }

    pub(crate) fn bind_entry(
        zone: &str,
        entry: ferrox_core::tls::CertEntry,
        address: &str,
        target: &str,
        dial: SlipstreamDial,
    ) -> Res<Self> {
        Self::bind_entry_with(zone, entry, address, target, dial, true)
    }

    pub(crate) fn bind_entry_with(
        zone: &str,
        entry: ferrox_core::tls::CertEntry,
        address: &str,
        target: &str,
        dial: SlipstreamDial,
        per_stream: bool,
    ) -> Res<Self> {
        let zones = Zone::parse_list(zone)?;
        let config = server_config(entry)?;
        let socket = UdpSocket::bind(address).map_err(io_string)?;
        let local = socket.local_addr().map_err(io_string)?;
        let tcp = TcpListener::bind(local).ok();
        let tcp_enabled = tcp.is_some();
        Ok(SlipstreamServer {
            zones,
            config,
            target: target.to_owned(),
            dial,
            per_stream,
            socket,
            tcp,
            tcp_enabled,
            conns: Vec::new(),
            max_connections: MAX_CONNS,
            idle_timeout: IDLE_TIMEOUT,
            routes: HashMap::new(),
            fallback: None,
            fallback_sessions: Arc::new(Mutex::new(HashMap::new())),
            recent_tc: HashMap::new(),
            ticks: 0,
            response: Vec::new(),
            dedup: DedupCache::new(),
        })
    }

    pub(crate) fn set_limits(&mut self, max_connections: usize, idle_timeout: Duration) {
        self.max_connections = max_connections.max(1);
        self.idle_timeout = idle_timeout.max(Duration::from_millis(100));
    }

    pub(crate) fn set_fallback(&mut self, target: SocketAddr) {
        self.fallback = Some(target);
    }

    pub(crate) fn run(&mut self) -> Res<()> {
        let (tcp_tx, tcp_rx) = mpsc::channel();
        if let Some(listener) = self.tcp.take() {
            drop(
                std::thread::Builder::new()
                    .name("ferrox-slipstream-tcp".to_owned())
                    .spawn(move || tcp_accept_loop(listener, tcp_tx))
                    .map_err(io_string)?,
            );
        }
        self.socket
            .set_read_timeout(Some(Duration::from_millis(2)))
            .map_err(io_string)?;
        let mut buf = [0u8; 4096];
        let mut last_tick = Instant::now();
        loop {
            match self.socket.recv_from(&mut buf) {
                Ok((count, address)) => self.handle(&buf[..count], address)?,
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::Interrupted
                            | io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                    ) => {}
                Err(error) => return Err(io_string(error)),
            }
            while let Ok(request) = tcp_rx.try_recv() {
                self.handle_tcp(request)?;
            }
            if last_tick.elapsed() >= TICK {
                self.tick()?;
                last_tick = Instant::now();
            }
        }
    }

    fn handle(&mut self, message: &[u8], address: SocketAddr) -> Res<()> {
        if self.fallback.is_some() && dns::parse_query_zones(message, &self.zones).is_none() {
            return self.forward_fallback(message, address);
        }
        self.process_message(message, address, false)?;
        if !self.response.is_empty() {
            let _ = self.socket.send_to(&self.response, address);
        }
        Ok(())
    }

    fn forward_fallback(&mut self, message: &[u8], peer: SocketAddr) -> Res<()> {
        let Some(target) = self.fallback else {
            return Ok(());
        };
        let mut sessions = self
            .fallback_sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(socket) = sessions.get(&peer) {
            let _ = socket.send(message);
            return Ok(());
        }
        let socket = UdpSocket::bind(if target.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        })
        .map_err(io_string)?;
        socket.connect(target).map_err(io_string)?;
        socket
            .set_read_timeout(Some(Duration::from_secs(180)))
            .map_err(io_string)?;
        socket.send(message).map_err(io_string)?;
        let receiver = socket.try_clone().map_err(io_string)?;
        let front = self.socket.try_clone().map_err(io_string)?;
        let fallback_sessions = Arc::clone(&self.fallback_sessions);
        std::thread::Builder::new()
            .name("ferrox-slipstream-fallback".to_owned())
            .spawn(move || {
                let mut buf = [0u8; 65535];
                loop {
                    match receiver.recv(&mut buf) {
                        Ok(0) => {}
                        Ok(count) => {
                            if front.send_to(&buf[..count], peer).is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                fallback_sessions
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(&peer);
            })
            .map_err(io_string)?;
        sessions.insert(peer, socket);
        Ok(())
    }

    fn handle_tcp(&mut self, request: TcpRequest) -> Res<()> {
        self.process_message(&request.frame, request.peer, true)?;
        if !self.response.is_empty() {
            let _ = request.reply.try_send(self.response.clone());
        }
        Ok(())
    }

    fn process_message(&mut self, message: &[u8], address: SocketAddr, is_tcp: bool) -> Res<()> {
        self.response.clear();
        let Some(incoming) = dns::parse_query_zones(message, &self.zones) else {
            return Ok(());
        };
        match incoming {
            dns::Incoming::Rejected(rejected) => self.respond_error(&rejected),
            dns::Incoming::Probe(probe) => self.respond_probe(&probe, is_tcp)?,
            dns::Incoming::Query(mut query) => {
                self.process_query(address, &mut query, is_tcp)?;
            }
        }
        Ok(())
    }

    fn process_query(
        &mut self,
        address: SocketAddr,
        query: &mut Query<'_>,
        is_tcp: bool,
    ) -> Res<()> {
        let now = Instant::now();
        let flags = u8::from(query.rd) | (u8::from(query.cd) << 1);
        let key = (!query.payload.is_empty())
            .then(|| dedup_key(&query.payload, query.batch, query.tcp_batch, is_tcp));
        if let Some(key) = key
            && let Some(mut cached) = self.dedup.get(key, now)
        {
            if cached.len() >= 2 {
                cached[..2].copy_from_slice(&query.txn.to_be_bytes());
            }
            self.response = cached;
            return Ok(());
        }
        if query.payload.is_empty() {
            dns::append_response_into(
                query.txn,
                query.question,
                flags,
                0,
                &[],
                1232,
                &mut self.response,
            );
            return Ok(());
        }
        let Some(dcid) = engine::destination_cid(&query.payload) else {
            dns::append_response_into(
                query.txn,
                query.question,
                flags,
                0,
                &[],
                1232,
                &mut self.response,
            );
            return Ok(());
        };
        let tc_key = dedup_key(&query.payload, query.batch, query.tcp_batch, false);
        let mut forced_tc = None;
        if is_tcp
            && query.tcp_batch
            && let Some((index, path, at)) = self.recent_tc.remove(&tc_key)
            && now.saturating_duration_since(at) < RECENT_TC_TTL
            && self.conns.get(index).is_some_and(Option::is_some)
        {
            forced_tc = Some((index, path));
        }
        let index = match forced_tc {
            Some((index, _)) => index,
            None => match self.routes.get(dcid).copied() {
                Some(index) if self.conns.get(index).is_some_and(Option::is_some) => index,
                _ => match self.accept(&query.payload) {
                    Some(index) => index,
                    None => {
                        dns::append_response_into(
                            query.txn,
                            query.question,
                            flags,
                            0,
                            &[],
                            1232,
                            &mut self.response,
                        );
                        return Ok(());
                    }
                },
            },
        };
        let is_v6 = !is_tcp
            && matches!(address, SocketAddr::V6(peer) if peer.ip().to_ipv4_mapped().is_none());
        let (budget, max_packets) = if is_tcp {
            if query.batch || query.tcp_batch {
                (TCP_RESPONSE_BUDGET, TCP_RESPONSE_PACKETS)
            } else {
                (TCP_BATCH_FLUSH_BUDGET, 1)
            }
        } else {
            dns::response_budget(query.batch, query.tcp_batch, query.udp_size, is_v6)
        };
        let target = self.target.clone();
        let dial = Arc::clone(&self.dial);
        let mut fatal = false;
        let mut new_cids = Vec::new();
        let mut packets = Vec::new();
        let mut tc_triggered = false;
        let mut resolved_path = forced_tc.map(|(_, path)| path).unwrap_or(0);
        if let Some(conn) = self.conns.get_mut(index).and_then(Option::as_mut) {
            conn.last_seen = now;
            if forced_tc.is_none() {
                resolved_path = conn.engine.path_for_datagram(&query.payload);
                if conn.engine.receive_mut(&mut query.payload, now).is_err() {
                    conn.pending.clear();
                    conn.bridges.clear();
                    conn.waiting.clear();
                    fatal = true;
                } else {
                    let fresh = conn.engine.take_new_streams();
                    if !fresh.is_empty() {
                        let dynamic = conn.engine.peer_stream_dest();
                        for id in fresh {
                            if dynamic {
                                conn.waiting.insert(id, PendingStream { buf: Vec::new() });
                                continue;
                            }
                            let stream =
                                dial(&target).filter(|stream| stream.set_nonblocking(true).is_ok());
                            match stream {
                                Some(stream) => {
                                    conn.bridges.insert(id, Bridge::new(stream));
                                }
                                None => conn.engine.reset_stream(id),
                            }
                        }
                    }
                }
            }
            if !fatal {
                pump_conn(conn, &dial);
                if forced_tc.is_none() {
                    new_cids = conn.engine.local_cids();
                }
                let path = resolved_path;
                let trigger_tc = forced_tc.is_none()
                    && !is_tcp
                    && self.tcp_enabled
                    && query.tcp_batch
                    && query.payload.len() <= BIG_DL_MAX_QUERY
                    && conn.big_dl_until.is_some_and(|until| now < until);
                if trigger_tc {
                    tc_triggered = true;
                } else {
                    let pending_on_path = conn
                        .pending
                        .iter()
                        .filter(|(pending_path, _)| *pending_path == path)
                        .count();
                    let room = MAX_PENDING.saturating_sub(conn.pending.len());
                    if pending_on_path < max_packets && room > 0 {
                        let capacity = dns::response_capacity(query.question.len(), budget);
                        let per_packet = if max_packets > 1 {
                            ((capacity.saturating_sub(3 + 2 * max_packets) / max_packets)
                                .saturating_sub(2))
                            .min(1360)
                        } else {
                            capacity
                        };
                        let limit = max_packets.min(room);
                        conn.engine.set_send_limit(per_packet);
                        let flushed = if conn.engine.is_ready() {
                            conn.engine.flush_on_path(path, limit, now)
                        } else {
                            conn.engine.flush_limit(now, limit)
                        };
                        match apply_flush(&mut conn.pending, path, max_packets, flushed) {
                            Ok(taken) => packets = taken,
                            Err(_) => fatal = true,
                        }
                    } else {
                        packets = take_packets(&mut conn.pending, path, max_packets);
                    }
                    if packets.len() >= 2 {
                        conn.big_dl_until = Some(now + BIG_DL_HOLD);
                    }
                }
            }
        }
        if !fatal {
            for cid in new_cids {
                self.routes.insert(cid, index);
            }
        }
        if fatal {
            self.drop_conn(index);
        }
        if tc_triggered {
            self.recent_tc.insert(tc_key, (index, resolved_path, now));
            dns::append_truncated_response_into(
                query.txn,
                query.question,
                flags,
                &mut self.response,
            );
            if let Some(key) = key {
                self.dedup.insert(key, self.response.clone(), now);
            }
            return Ok(());
        }
        if packets.is_empty() {
            dns::append_response_into(
                query.txn,
                query.question,
                flags,
                0,
                &[],
                budget,
                &mut self.response,
            );
        } else if query.batch {
            let refs: Vec<&[u8]> = packets.iter().map(Vec::as_slice).collect();
            let payload = dns::batch_payload(&refs);
            dns::append_response_into(
                query.txn,
                query.question,
                flags,
                0,
                &payload,
                budget,
                &mut self.response,
            );
        } else {
            dns::append_response_into(
                query.txn,
                query.question,
                flags,
                0,
                &packets[0],
                budget,
                &mut self.response,
            );
        }
        if let Some(key) = key {
            self.dedup.insert(key, self.response.clone(), now);
        }
        Ok(())
    }

    fn respond_probe(&mut self, probe: &dns::Probe<'_>, is_tcp: bool) -> Res<()> {
        let flags = u8::from(probe.rd) | (u8::from(probe.cd) << 1);
        if probe.size > 0 {
            if !is_tcp {
                dns::append_truncated_response_into(
                    probe.txn,
                    probe.question,
                    flags,
                    &mut self.response,
                );
                return Ok(());
            }
            let mut payload = Vec::with_capacity(probe.size);
            payload.extend_from_slice(b"SLIPTCP:");
            payload.resize(probe.size, b'T');
            dns::append_response_into(
                probe.txn,
                probe.question,
                flags,
                0,
                &payload,
                probe.size + 512,
                &mut self.response,
            );
            return Ok(());
        }
        dns::append_response_into(
            probe.txn,
            probe.question,
            flags,
            0,
            &probe.payload,
            probe.udp_size.max(512),
            &mut self.response,
        );
        Ok(())
    }

    fn accept(&mut self, packet: &[u8]) -> Option<usize> {
        let (initial_dcid, client_scid, ptype) = engine::long_cids(packet)?;
        if ptype != 0 {
            return None;
        }
        self.evict();
        let engine = Engine::server(
            &initial_dcid,
            client_scid,
            Arc::clone(&self.config),
            SERVER_SEND_LIMIT,
            self.per_stream,
        )
        .ok()?;
        let server_scid = engine.scid().to_vec();
        let index = self
            .conns
            .iter()
            .position(Option::is_none)
            .unwrap_or_else(|| {
                self.conns.push(None);
                self.conns.len() - 1
            });
        self.conns[index] = Some(Conn {
            engine,
            pending: VecDeque::new(),
            bridges: BridgeMap::default(),
            waiting: HashMap::new(),
            ids: Vec::new(),
            last_seen: Instant::now(),
            big_dl_until: None,
        });
        self.routes.insert(initial_dcid, index);
        self.routes.insert(server_scid, index);
        Some(index)
    }

    fn evict(&mut self) {
        if self.conns.iter().filter(|conn| conn.is_some()).count() < self.max_connections {
            return;
        }
        let oldest = self
            .conns
            .iter()
            .enumerate()
            .filter_map(|(index, conn)| conn.as_ref().map(|conn| (index, conn.last_seen)))
            .min_by_key(|(_, at)| *at)
            .map(|(index, _)| index);
        if let Some(index) = oldest {
            self.drop_conn(index);
        }
    }

    fn drop_conn(&mut self, index: usize) {
        if let Some(mut conn) = self.conns[index].take() {
            for (_, bridge) in conn.bridges.drain() {
                let _ = bridge.stream.shutdown(Shutdown::Both);
            }
        }
        self.routes.retain(|_, route| *route != index);
    }

    fn tick(&mut self) -> Res<()> {
        self.ticks = self.ticks.wrapping_add(1);
        let now = Instant::now();
        let dial = Arc::clone(&self.dial);
        for slot in &mut self.conns {
            if let Some(conn) = slot.as_mut() {
                pump_conn(conn, &dial);
            }
        }
        if self.ticks.is_multiple_of(100) {
            let idle_timeout = self.idle_timeout;
            let stale: Vec<usize> = self
                .conns
                .iter()
                .enumerate()
                .filter_map(|(index, conn)| {
                    conn.as_ref().and_then(|conn| {
                        (now.saturating_duration_since(conn.last_seen) > idle_timeout)
                            .then_some(index)
                    })
                })
                .collect();
            for index in stale {
                self.drop_conn(index);
            }
            let conns = &self.conns;
            self.recent_tc.retain(|_, (index, _, at)| {
                now.saturating_duration_since(*at) < RECENT_TC_TTL
                    && conns.get(*index).is_some_and(Option::is_some)
            });
        }
        Ok(())
    }

    fn respond_error(&mut self, rejected: &dns::Rejected<'_>) {
        let flags = u8::from(rejected.rd) | (u8::from(rejected.cd) << 1);
        dns::append_response_into(
            rejected.txn,
            rejected.question,
            flags,
            rejected.rcode,
            &[],
            1232,
            &mut self.response,
        );
    }
}

fn tcp_accept_loop(listener: TcpListener, tx: mpsc::Sender<TcpRequest>) {
    let active = Arc::new(AtomicUsize::new(0));
    loop {
        match listener.accept() {
            Ok((stream, peer)) => {
                if active.load(Ordering::Relaxed) >= TCP_MAX_CONNS {
                    continue;
                }
                active.fetch_add(1, Ordering::Relaxed);
                let tx = tx.clone();
                let worker_active = Arc::clone(&active);
                let spawned = std::thread::Builder::new()
                    .name("ferrox-slipstream-dns".to_owned())
                    .spawn(move || {
                        serve_tcp_conn(stream, peer, tx);
                        worker_active.fetch_sub(1, Ordering::Relaxed);
                    });
                if spawned.is_err() {
                    active.fetch_sub(1, Ordering::Relaxed);
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => std::thread::sleep(Duration::from_millis(50)),
        }
    }
}

fn serve_tcp_conn(mut stream: TcpStream, peer: SocketAddr, tx: mpsc::Sender<TcpRequest>) {
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(TCP_IDLE_TIMEOUT));
    let _ = stream.set_write_timeout(Some(TCP_IDLE_TIMEOUT));
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => return,
            Ok(count) => {
                if buf.len() + count > TCP_MAX_BUFFER {
                    return;
                }
                buf.extend_from_slice(&chunk[..count]);
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return,
        }
        loop {
            if buf.len() < 2 {
                break;
            }
            let len = usize::from(u16::from_be_bytes([buf[0], buf[1]]));
            if len == 0 {
                return;
            }
            if buf.len() < 2 + len {
                break;
            }
            let frame = buf[2..2 + len].to_vec();
            buf.drain(..2 + len);
            let (reply_tx, reply_rx) = mpsc::sync_channel::<Vec<u8>>(1);
            if tx
                .send(TcpRequest {
                    frame,
                    peer,
                    reply: reply_tx,
                })
                .is_err()
            {
                return;
            }
            let Ok(response) = reply_rx.recv_timeout(TCP_IDLE_TIMEOUT) else {
                return;
            };
            let Ok(len) = u16::try_from(response.len()) else {
                return;
            };
            if stream.write_all(&len.to_be_bytes()).is_err() || stream.write_all(&response).is_err()
            {
                return;
            }
        }
    }
}

fn pump_conn(conn: &mut Conn, dial: &SlipstreamDial) {
    let Conn {
        engine,
        bridges,
        waiting,
        ids,
        ..
    } = conn;
    let mut buf = [0u8; 8192];
    let waiting_ids: Vec<u64> = waiting.keys().copied().collect();
    for id in waiting_ids {
        if engine.stream_reset(id) {
            waiting.remove(&id);
            engine.reset_stream(id);
            continue;
        }
        let mut failed = false;
        let mut parsed: Option<(usize, String)> = None;
        {
            let Some(pending) = waiting.get_mut(&id) else {
                continue;
            };
            let mut scratch = [0u8; 256];
            loop {
                match parse_stream_dest(&pending.buf) {
                    Ok(Some(parsed_dest)) => {
                        parsed = Some(parsed_dest);
                        break;
                    }
                    Ok(None) => {}
                    Err(()) => {
                        failed = true;
                        break;
                    }
                }
                match engine.read_stream(id, &mut scratch) {
                    Ok(0) => {
                        if engine.stream_eof(id) {
                            failed = true;
                        }
                        break;
                    }
                    Ok(count) => {
                        pending.buf.extend_from_slice(&scratch[..count]);
                        if pending.buf.len() > 4096 {
                            failed = true;
                            break;
                        }
                    }
                    Err(_) => {
                        failed = true;
                        break;
                    }
                }
            }
        }
        if failed {
            waiting.remove(&id);
            engine.reset_stream(id);
            continue;
        }
        let Some((used, dest)) = parsed else {
            continue;
        };
        let leftover = waiting
            .remove(&id)
            .map(|pending| {
                let mut rest = pending.buf;
                rest.drain(..used);
                rest
            })
            .unwrap_or_default();
        let stream = dial(&dest).filter(|stream| stream.set_nonblocking(true).is_ok());
        match stream {
            Some(stream) => {
                let mut bridge = Bridge::new(stream);
                bridge.pending_write.extend_from_slice(&leftover);
                bridges.insert(id, bridge);
            }
            None => engine.reset_stream(id),
        }
    }
    ids.clear();
    ids.extend(bridges.keys().copied());
    let mut index = 0;
    while index < ids.len() {
        let id = ids[index];
        index += 1;
        let Some(bridge) = bridges.get_mut(&id) else {
            continue;
        };
        if bridge.failed {
            continue;
        }
        if engine.stream_reset(id) {
            bridge.failed = true;
            bridge.clear_pending();
            engine.reset_stream(id);
            let _ = bridge.stream.shutdown(Shutdown::Both);
            continue;
        }
        if bridge.pending_read_len() > 0 {
            match engine.write_stream(id, &bridge.pending_read[bridge.read_start..]) {
                Ok(count) => {
                    bridge.read_start += count;
                    bridge.compact_read();
                }
                Err(_) => {
                    bridge.failed = true;
                    engine.reset_stream(id);
                    continue;
                }
            }
        }
        if bridge.pending_write_len() > 0 {
            flush_writes(bridge);
        }
        if bridge.failed {
            bridge.clear_pending();
            engine.reset_stream(id);
            continue;
        }
        if bridge.pending_write_len() < WRITE_BACKLOG {
            for _ in 0..4 {
                if bridge.pending_write_len() >= WRITE_BACKLOG {
                    break;
                }
                match engine.read_stream(id, &mut buf) {
                    Ok(0) => break,
                    Ok(count) => {
                        bridge.pending_write.extend_from_slice(&buf[..count]);
                        if count < buf.len() {
                            break;
                        }
                    }
                    Err(_) => {
                        bridge.failed = true;
                        break;
                    }
                }
            }
        }
        let wrote = if bridge.pending_write_len() > 0 {
            flush_writes(bridge)
        } else {
            false
        };
        if bridge.failed {
            bridge.clear_pending();
            engine.reset_stream(id);
            continue;
        }
        if bridge.prime && wrote {
            bridge.prime = false;
            wait_origin(&bridge.stream);
        }
        if !bridge.read_closed && bridge.pending_read_len() == 0 {
            while engine.stream_send_buffered(id) + buf.len() <= STREAM_QUEUE_ROOM {
                match bridge.stream.read(&mut buf) {
                    Ok(0) => {
                        if engine.close_write(id).is_err() {
                            bridge.failed = true;
                        }
                        bridge.read_closed = true;
                        break;
                    }
                    Ok(count) => match engine.write_stream(id, &buf[..count]) {
                        Ok(written) => {
                            if written < count {
                                bridge.pending_read.extend_from_slice(&buf[written..count]);
                                break;
                            }
                        }
                        Err(_) => {
                            bridge.failed = true;
                            engine.reset_stream(id);
                            break;
                        }
                    },
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                    Err(_) => {
                        bridge.failed = true;
                        break;
                    }
                }
            }
        }
        if bridge.pending_read_len() > 0 {
            match engine.write_stream(id, &bridge.pending_read[bridge.read_start..]) {
                Ok(count) => {
                    bridge.read_start += count;
                    bridge.compact_read();
                }
                Err(_) => {
                    bridge.failed = true;
                    engine.reset_stream(id);
                    continue;
                }
            }
        }
        if bridge.failed {
            bridge.clear_pending();
            engine.reset_stream(id);
            continue;
        }
        if engine.stream_eof(id) && bridge.pending_write_len() == 0 && !bridge.local_closed {
            let _ = bridge.stream.shutdown(Shutdown::Write);
            bridge.local_closed = true;
        }
        if bridge.read_closed
            && bridge.local_closed
            && bridge.pending_write_len() == 0
            && bridge.pending_read_len() == 0
            && engine.stream_write_done(id)
        {
            bridge.done = true;
            engine.retire_stream(id);
            let _ = bridge.stream.shutdown(Shutdown::Both);
        }
    }
    bridges.retain(|_, bridge| !bridge.failed && !bridge.done);
}

fn parse_stream_dest(buf: &[u8]) -> Result<Option<(usize, String)>, ()> {
    let Some(&first) = buf.first() else {
        return Ok(None);
    };
    let width = 1usize << (first >> 6);
    if buf.len() < width {
        return Ok(None);
    }
    let mut value = u64::from(first & 0x3f);
    for &byte in &buf[1..width] {
        value = (value << 8) | u64::from(byte);
    }
    let len = usize::try_from(value).map_err(|_| ())?;
    if len == 0 || len > 1024 {
        return Err(());
    }
    let total = width.checked_add(len).ok_or(())?;
    if buf.len() < total {
        return Ok(None);
    }
    let dest = std::str::from_utf8(&buf[width..total]).map_err(|_| ())?;
    if dest.is_empty() || dest.contains('\0') {
        return Err(());
    }
    Ok(Some((total, dest.to_owned())))
}

fn flush_writes(bridge: &mut Bridge) -> bool {
    let mut wrote = false;
    while bridge.pending_write_len() > 0 {
        let data = &bridge.pending_write[bridge.write_start..];
        match bridge.stream.write(data) {
            Ok(0) => {
                bridge.failed = true;
                return wrote;
            }
            Ok(count) => {
                wrote = true;
                bridge.write_start += count;
                bridge.compact_write();
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return wrote,
            Err(_) => {
                bridge.failed = true;
                return wrote;
            }
        }
    }
    wrote
}

#[cfg(unix)]
fn wait_origin(stream: &Connection) -> bool {
    use std::os::fd::AsRawFd;
    let mut row = libc::pollfd {
        fd: stream.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    loop {
        // SAFETY: `row` is one valid pollfd for the duration of the call.
        let ready = unsafe { libc::poll(&mut row, 1, 1) };
        if ready < 0 && std::io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return ready > 0;
    }
}

#[cfg(not(unix))]
fn wait_origin(_stream: &Connection) -> bool {
    false
}

fn server_config(entry: ferrox_core::tls::CertEntry) -> Res<Arc<rustls::ServerConfig>> {
    let chain: Vec<CertificateDer<'static>> = entry
        .cert_chain
        .into_iter()
        .map(CertificateDer::from)
        .collect();
    let key = match entry.key_kind {
        ferrox_core::tls::ServerKeyKind::Pkcs8 => {
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(entry.key_der))
        }
        ferrox_core::tls::ServerKeyKind::Sec1 => {
            PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(entry.key_der))
        }
        ferrox_core::tls::ServerKeyKind::Pkcs1 => {
            PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(entry.key_der))
        }
    };
    let provider = rustls::crypto::ring::default_provider();
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|error| format!("slipstream: tls config: {error}"))?
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .map_err(|error| format!("slipstream: tls certificate: {error}"))?;
    config.alpn_protocols = vec![ALPN.to_vec()];
    config.max_early_data_size = 0xffff_ffff;
    config.send_tls13_tickets = 4;
    Ok(Arc::new(config))
}

fn io_string(error: io::Error) -> String {
    format!("slipstream: {error}")
}

#[cfg(test)]
mod tests {
    use super::{MAX_PENDING, apply_flush, parse_stream_dest};
    use std::collections::VecDeque;

    #[test]
    fn flush_error_keeps_pending_packets_out_of_the_response() {
        let mut pending = VecDeque::from([(0, vec![1, 2, 3])]);
        assert!(apply_flush(&mut pending, 0, 1, Err("flush failed".to_owned())).is_err());
        assert_eq!(pending.len(), 1);
        let packets = apply_flush(&mut pending, 0, 1, Ok(Vec::new())).expect("flush");
        assert_eq!(packets, vec![vec![1, 2, 3]]);
        assert!(pending.is_empty());
    }

    #[test]
    fn flush_keeps_pending_at_its_cap() {
        let mut pending = VecDeque::new();
        for value in 0..MAX_PENDING {
            pending.push_back((0, vec![value as u8]));
        }
        let packets = apply_flush(&mut pending, 0, 0, Ok(vec![(0, vec![0xff])])).expect("flush");
        assert!(packets.is_empty());
        assert_eq!(pending.len(), MAX_PENDING);
        assert_eq!(pending.back(), Some(&(0, vec![0xff])));
    }

    #[test]
    fn stream_destination_prefix_roundtrips() {
        let mut buf = vec![3];
        buf.extend_from_slice(b"a:1");
        assert_eq!(parse_stream_dest(&buf), Ok(Some((4, "a:1".to_owned()))));
        assert_eq!(parse_stream_dest(&buf[..3]), Ok(None));

        let name = "x".repeat(200);
        let mut wide = vec![0x40, 200];
        wide.extend_from_slice(name.as_bytes());
        assert_eq!(parse_stream_dest(&wide), Ok(Some((202, name))));
    }

    #[test]
    fn stream_destination_prefix_rejects_bad_frames() {
        assert_eq!(parse_stream_dest(&[0]), Err(()));
        assert_eq!(parse_stream_dest(&[1, b'\0']), Err(()));
        assert_eq!(parse_stream_dest(&[1, 0xff]), Err(()));
        assert_eq!(parse_stream_dest(&[0x44, 0x01]), Err(()));
    }
}
