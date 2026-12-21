//! The server side: DNS questions feed one small-packet QUIC connection and each stream dials the
//! configured target.

use std::collections::{HashMap, VecDeque};
use std::hash::{BuildHasherDefault, Hasher};
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, UdpSocket};
use std::sync::Arc;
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
    buf: Vec<u8>,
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
            buf: vec![0u8; 8192],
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
}

impl Conn {
    fn take_packet(&mut self, path: u64) -> Option<Vec<u8>> {
        if let Some(position) = self
            .pending
            .iter()
            .position(|(pending_path, _)| *pending_path == path)
        {
            return self.pending.remove(position).map(|(_, packet)| packet);
        }
        self.pending.pop_front().map(|(_, packet)| packet)
    }
}

pub(crate) struct SlipstreamServer {
    zone: Zone,
    config: Arc<rustls::ServerConfig>,
    target: String,
    dial: SlipstreamDial,
    per_stream: bool,
    socket: UdpSocket,
    conns: Vec<Option<Conn>>,
    routes: HashMap<Vec<u8>, usize>,
    ticks: u64,
    response: Vec<u8>,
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
        let zone = Zone::parse(zone)?;
        let config = server_config(entry)?;
        let socket = UdpSocket::bind(address).map_err(io_string)?;
        Ok(SlipstreamServer {
            zone,
            config,
            target: target.to_owned(),
            dial,
            per_stream,
            socket,
            conns: Vec::new(),
            routes: HashMap::new(),
            ticks: 0,
            response: Vec::new(),
        })
    }

    pub(crate) fn run(&mut self) -> Res<()> {
        let mut buf = [0u8; 4096];
        let mut last_tick = Instant::now();
        loop {
            match self.socket.recv_from(&mut buf) {
                Ok((count, address)) => self.handle(&buf[..count], address)?,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(io_string(error)),
            }
            if last_tick.elapsed() >= TICK {
                self.tick()?;
                last_tick = Instant::now();
            }
        }
    }

    fn handle(&mut self, message: &[u8], address: SocketAddr) -> Res<()> {
        let Some(incoming) = dns::parse_query(message, &self.zone) else {
            return Ok(());
        };
        let mut query = match incoming {
            dns::Incoming::Query(query) => query,
            dns::Incoming::Rejected(rejected) => {
                self.respond_error(address, &rejected);
                return Ok(());
            }
        };
        if query.payload.is_empty() {
            self.respond(address, &query, None);
            return Ok(());
        }
        let Some(dcid) = engine::destination_cid(&query.payload) else {
            self.respond(address, &query, None);
            return Ok(());
        };
        let index = match self.routes.get(dcid).copied() {
            Some(index) if self.conns.get(index).is_some_and(Option::is_some) => index,
            _ => match self.accept(&query.payload) {
                Some(index) => index,
                None => {
                    self.respond(address, &query, None);
                    return Ok(());
                }
            },
        };
        let target = self.target.clone();
        let dial = Arc::clone(&self.dial);
        let mut fatal = false;
        let mut new_cids = Vec::new();
        let packet = if let Some(conn) = self.conns.get_mut(index).and_then(Option::as_mut) {
            conn.last_seen = Instant::now();
            let path = conn.engine.path_for_datagram(&query.payload);
            if conn
                .engine
                .receive_mut(&mut query.payload, Instant::now())
                .is_err()
            {
                conn.pending.clear();
                conn.bridges.clear();
                conn.waiting.clear();
                fatal = true;
                None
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
                pump_conn(conn, &dial);
                new_cids = conn.engine.local_cids();
                if !conn
                    .pending
                    .iter()
                    .any(|(pending_path, _)| *pending_path == path)
                {
                    let packets = if conn.engine.is_ready() {
                        let capacity = dns::response_capacity(query.question.len(), 1232);
                        conn.engine.set_send_limit(capacity);
                        conn.engine.flush_one_on_path(path, Instant::now())
                    } else {
                        conn.engine.flush(Instant::now())
                    };
                    enqueue_packets(&mut conn.pending, packets.unwrap_or_default());
                }
                conn.take_packet(path)
            }
        } else {
            None
        };
        if !fatal {
            for cid in new_cids {
                self.routes.insert(cid, index);
            }
        }
        if fatal {
            self.drop_conn(index);
        }
        self.respond(address, &query, packet.as_deref());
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
        });
        self.routes.insert(initial_dcid, index);
        self.routes.insert(server_scid, index);
        Some(index)
    }

    fn evict(&mut self) {
        if self.conns.iter().filter(|conn| conn.is_some()).count() < MAX_CONNS {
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
            let stale: Vec<usize> = self
                .conns
                .iter()
                .enumerate()
                .filter_map(|(index, conn)| {
                    conn.as_ref().and_then(|conn| {
                        (now.saturating_duration_since(conn.last_seen) > IDLE_TIMEOUT)
                            .then_some(index)
                    })
                })
                .collect();
            for index in stale {
                self.drop_conn(index);
            }
        }
        Ok(())
    }

    fn respond(&mut self, address: SocketAddr, query: &Query<'_>, payload: Option<&[u8]>) {
        let payload = payload.unwrap_or(&[]);
        let flags = u8::from(query.rd) | (u8::from(query.cd) << 1);
        dns::append_response_into(
            query.txn,
            query.question,
            flags,
            0,
            payload,
            1232,
            &mut self.response,
        );
        let _ = self.socket.send_to(&self.response, address);
    }

    fn respond_error(&mut self, address: SocketAddr, rejected: &dns::Rejected<'_>) {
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
        let _ = self.socket.send_to(&self.response, address);
    }
}

fn enqueue_packets(pending: &mut VecDeque<(u64, Vec<u8>)>, packets: Vec<(u64, Vec<u8>)>) {
    for packet in packets {
        if pending.len() >= MAX_PENDING {
            pending.pop_front();
        }
        pending.push_back(packet);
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
    let waiting_ids: Vec<u64> = waiting.keys().copied().collect();
    for id in waiting_ids {
        if engine.stream_reset(id) {
            waiting.remove(&id);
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
                match engine.read_stream(id, &mut bridge.buf) {
                    Ok(0) => break,
                    Ok(count) => {
                        bridge.pending_write.extend_from_slice(&bridge.buf[..count]);
                        if count < bridge.buf.len() {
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
            while engine.stream_send_buffered(id) + bridge.buf.len() <= STREAM_QUEUE_ROOM {
                match bridge.stream.read(&mut bridge.buf) {
                    Ok(0) => {
                        if engine.close_write(id).is_err() {
                            bridge.failed = true;
                        }
                        bridge.read_closed = true;
                        break;
                    }
                    Ok(count) => match engine.write_stream(id, &bridge.buf[..count]) {
                        Ok(written) => {
                            if written < count {
                                bridge
                                    .pending_read
                                    .extend_from_slice(&bridge.buf[written..count]);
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
        {
            bridge.done = true;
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
    use super::parse_stream_dest;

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
