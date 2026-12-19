//! The server side: DNS questions feed one small-packet QUIC connection and each stream dials the
//! configured target.

use std::collections::{HashMap, VecDeque};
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
const STREAM_QUEUE_ROOM: usize = 3 * 1024 * 1024;
const WRITE_BACKLOG: usize = 256 * 1024;

struct Bridge {
    stream: Connection,
    pending_write: Vec<u8>,
    pending_read: Vec<u8>,
    read_closed: bool,
    local_closed: bool,
    failed: bool,
    done: bool,
}

impl Bridge {
    fn new(stream: Connection) -> Self {
        Bridge {
            stream,
            pending_write: Vec::new(),
            pending_read: Vec::new(),
            read_closed: false,
            local_closed: false,
            failed: false,
            done: false,
        }
    }
}

struct Conn {
    engine: Engine,
    pending: VecDeque<Vec<u8>>,
    bridges: HashMap<u64, Bridge>,
    last_seen: Instant,
}

pub(crate) struct SlipstreamServer {
    zone: Zone,
    config: Arc<rustls::ServerConfig>,
    target: String,
    dial: SlipstreamDial,
    socket: UdpSocket,
    conns: Vec<Option<Conn>>,
    routes: HashMap<Vec<u8>, usize>,
    ticks: u64,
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
        let zone = Zone::parse(zone)?;
        let config = server_config(entry)?;
        let socket = UdpSocket::bind(address).map_err(io_string)?;
        socket.set_read_timeout(Some(TICK)).map_err(io_string)?;
        Ok(SlipstreamServer {
            zone,
            config,
            target: target.to_owned(),
            dial,
            socket,
            conns: Vec::new(),
            routes: HashMap::new(),
            ticks: 0,
        })
    }

    pub(crate) fn run(&mut self) -> Res<()> {
        let mut buf = [0u8; 4096];
        loop {
            match self.socket.recv_from(&mut buf) {
                Ok((count, address)) => self.handle(&buf[..count], address)?,
                Err(error)
                    if error.kind() == io::ErrorKind::WouldBlock
                        || error.kind() == io::ErrorKind::TimedOut => {}
                Err(error) => return Err(io_string(error)),
            }
            self.tick()?;
        }
    }

    fn handle(&mut self, message: &[u8], address: SocketAddr) -> Res<()> {
        let Some(incoming) = dns::parse_query(message, &self.zone) else {
            eprintln!("slipstream: unparsed query {} bytes", message.len());
            return Ok(());
        };
        let query = match incoming {
            dns::Incoming::Query(query) => query,
            dns::Incoming::Rejected(rejected) => {
                eprintln!("slipstream: rejected query rcode {}", rejected.rcode);
                self.respond_error(address, &rejected);
                return Ok(());
            }
        };
        if query.payload.is_empty() {
            eprintln!("slipstream: empty payload");
            self.respond(address, &query, None);
            return Ok(());
        }
        let Some(dcid) = engine::destination_cid(&query.payload) else {
            eprintln!("slipstream: no destination cid ({} bytes)", query.payload.len());
            self.respond(address, &query, None);
            return Ok(());
        };
        let index = match self.routes.get(&dcid).copied() {
            Some(index) if self.conns.get(index).is_some_and(Option::is_some) => index,
            _ => match self.accept(&query.payload) {
                Some(index) => index,
                None => {
                    self.respond(address, &query, None);
                    return Ok(());
                }
            },
        };
        let dial = Arc::clone(&self.dial);
        let target = self.target.clone();
        let packet = if let Some(conn) = self.conns.get_mut(index).and_then(Option::as_mut) {
            conn.last_seen = Instant::now();
            if let Err(error) = conn.engine.receive(&query.payload, Instant::now()) {
                eprintln!("slipstream: receive: {error}");
                conn.pending.clear();
                conn.bridges.clear();
            }
            let fresh = conn.engine.take_new_streams();
            for id in fresh {
                let stream = dial(&target).filter(|stream| stream.set_nonblocking(true).is_ok());
                match stream {
                    Some(stream) => {
                        conn.bridges.insert(id, Bridge::new(stream));
                    }
                    None => conn.engine.reset_stream(id),
                }
            }
            pump_conn(conn);
            let packets = conn.engine.flush(Instant::now()).unwrap_or_default();
            enqueue_packets(&mut conn.pending, packets);
            let packet = conn.pending.pop_front();
            eprintln!(
                "slipstream: reply ready={} pending={} packet={:?}",
                conn.engine.is_ready(),
                conn.pending.len(),
                packet.as_ref().map(Vec::len)
            );
            packet
        } else {
            None
        };
        self.respond(address, &query, packet.as_deref());
        Ok(())
    }

    fn accept(&mut self, packet: &[u8]) -> Option<usize> {
        let Some((initial_dcid, client_scid, ptype)) = engine::long_cids(packet) else {
            eprintln!("slipstream: no long header");
            return None;
        };
        if ptype != 0 {
            eprintln!("slipstream: not initial: {ptype}");
            return None;
        }
        eprintln!(
            "slipstream: accept dcid len {} scid len {}",
            initial_dcid.len(),
            client_scid.len()
        );
        self.evict();
        let engine = match Engine::server(
            &initial_dcid,
            client_scid.clone(),
            Arc::clone(&self.config),
            SERVER_SEND_LIMIT,
        ) {
            Ok(engine) => engine,
            Err(error) => {
                eprintln!("slipstream: accept {initial_dcid:?} {client_scid:?}: {error}");
                return None;
            }
        };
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
            bridges: HashMap::new(),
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
        let mut failed = Vec::new();
        for (index, slot) in self.conns.iter_mut().enumerate() {
            let Some(conn) = slot.as_mut() else {
                continue;
            };
            pump_conn(conn);
            match conn.engine.flush(now) {
                Ok(flushed) => enqueue_packets(&mut conn.pending, flushed),
                Err(_) => failed.push(index),
            }
        }
        for index in failed {
            self.drop_conn(index);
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

    fn respond(&self, address: SocketAddr, query: &Query, payload: Option<&[u8]>) {
        let payload = payload.unwrap_or(&[]);
        let response = dns::append_response(
            query.txn,
            &query.question,
            query.rd,
            query.cd,
            0,
            payload,
            1232,
        );
        let _ = self.socket.send_to(&response, address);
    }

    fn respond_error(&self, address: SocketAddr, rejected: &dns::Rejected) {
        let response = dns::append_response(
            rejected.txn,
            &rejected.question,
            rejected.rd,
            rejected.cd,
            rejected.rcode,
            &[],
            1232,
        );
        let _ = self.socket.send_to(&response, address);
    }
}

fn enqueue_packets(pending: &mut VecDeque<Vec<u8>>, packets: Vec<Vec<u8>>) {
    for packet in packets {
        if pending.len() >= MAX_PENDING {
            pending.pop_front();
        }
        pending.push_back(packet);
    }
}

fn pump_conn(conn: &mut Conn) {
    let Conn {
        engine, bridges, ..
    } = conn;
    let ids: Vec<u64> = bridges.keys().copied().collect();
    for id in ids {
        let Some(bridge) = bridges.get_mut(&id) else {
            continue;
        };
        if bridge.failed {
            continue;
        }
        if engine.stream_reset(id) {
            bridge.failed = true;
            bridge.pending_write.clear();
            bridge.pending_read.clear();
            let _ = bridge.stream.shutdown(Shutdown::Both);
            continue;
        }
        if !bridge.pending_read.is_empty() {
            match engine.write_stream(id, &bridge.pending_read) {
                Ok(count) => {
                    bridge.pending_read.drain(..count);
                }
                Err(_) => {
                    bridge.failed = true;
                    engine.reset_stream(id);
                    continue;
                }
            }
        }
        flush_writes(bridge);
        if bridge.failed {
            bridge.pending_write.clear();
            bridge.pending_read.clear();
            engine.reset_stream(id);
            continue;
        }
        if !bridge.read_closed
            && bridge.pending_read.is_empty()
            && engine.stream_send_buffered(id) < STREAM_QUEUE_ROOM
        {
            let mut buf = [0u8; 8192];
            match bridge.stream.read(&mut buf) {
                Ok(0) => {
                    if engine.close_write(id).is_err() {
                        bridge.failed = true;
                    }
                    bridge.read_closed = true;
                }
                Ok(count) => bridge.pending_read.extend_from_slice(&buf[..count]),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(_) => {
                    bridge.failed = true;
                }
            }
        }
        if !bridge.pending_read.is_empty() {
            match engine.write_stream(id, &bridge.pending_read) {
                Ok(count) => {
                    bridge.pending_read.drain(..count);
                }
                Err(_) => {
                    bridge.failed = true;
                    engine.reset_stream(id);
                    continue;
                }
            }
        }
        if bridge.failed {
            bridge.pending_write.clear();
            bridge.pending_read.clear();
            engine.reset_stream(id);
            continue;
        }
        if bridge.pending_write.len() < WRITE_BACKLOG {
            let mut buf = [0u8; 8192];
            for _ in 0..4 {
                if bridge.pending_write.len() >= WRITE_BACKLOG {
                    break;
                }
                match engine.read_stream(id, &mut buf) {
                    Ok(0) => break,
                    Ok(count) => bridge.pending_write.extend_from_slice(&buf[..count]),
                    Err(_) => {
                        bridge.failed = true;
                        break;
                    }
                }
            }
        }
        flush_writes(bridge);
        if bridge.failed {
            bridge.pending_write.clear();
            bridge.pending_read.clear();
            engine.reset_stream(id);
            continue;
        }
        if engine.stream_eof(id) && bridge.pending_write.is_empty() && !bridge.local_closed {
            let _ = bridge.stream.shutdown(Shutdown::Write);
            bridge.local_closed = true;
        }
        if bridge.read_closed
            && bridge.local_closed
            && bridge.pending_write.is_empty()
            && bridge.pending_read.is_empty()
        {
            bridge.done = true;
            let _ = bridge.stream.shutdown(Shutdown::Both);
        }
    }
    bridges.retain(|_, bridge| !bridge.failed && !bridge.done);
}

fn flush_writes(bridge: &mut Bridge) {
    while !bridge.pending_write.is_empty() {
        match bridge.stream.write(&bridge.pending_write) {
            Ok(0) => {
                bridge.failed = true;
                return;
            }
            Ok(count) => {
                bridge.pending_write.drain(..count);
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return,
            Err(_) => {
                bridge.failed = true;
                return;
            }
        }
    }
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
    Ok(Arc::new(config))
}

fn io_string(error: io::Error) -> String {
    format!("slipstream: {error}")
}
