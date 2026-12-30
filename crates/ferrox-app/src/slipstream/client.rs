//! The DNS side of the client: the QUIC engine rides queries to a resolver and answers in TXT.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use rustls::DigitallySignedStruct;
use rustls::SignatureScheme;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};

use super::dns::{self, QueryFormat, Zone};
use super::engine::{Engine, put_varint};
use super::{ALPN, Res, SNI, SlipstreamOptions};

struct Pending {
    txn: u16,
    at: Instant,
    probe: bool,
    wire: Option<Vec<u8>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Transport {
    Udp,
    Tcp,
    Tls,
    Https,
}

#[derive(Clone)]
struct Endpoint {
    address: SocketAddr,
    host: String,
    transport: Transport,
    path: String,
}

pub(crate) struct SlipstreamClient {
    zone: Zone,
    endpoints: Vec<Endpoint>,
    socket: Arc<UdpSocket>,
    wake_target: SocketAddr,
    engine: Engine,
    txn: u16,
    pending: Vec<Pending>,
    incoming: std::collections::VecDeque<(SocketAddr, Vec<u8>)>,
    tls_dot: Option<Arc<rustls::ClientConfig>>,
    tls_doh: Option<Arc<rustls::ClientConfig>>,
    last_send: Instant,
    last_payload: Option<Instant>,
    empty_polls: u8,
    pending_polls: u8,
    wake: Arc<AtomicBool>,
    packet: Vec<u8>,
    query: Vec<u8>,
    format: QueryFormat,
    rx_scratch: Vec<u8>,
    read_wait: Option<Duration>,
}

const RECV_POLL: Duration = Duration::from_millis(10);
const IDLE_POLL: Duration = Duration::from_millis(50);
const PENDING_TIMEOUT: Duration = Duration::from_secs(4);
const EMPTY_RETRY_WINDOW: Duration = Duration::from_millis(25);
const MAX_PENDING: usize = 256;
const PIPELINE: u8 = 8;
const PIPELINE_MIN_RESPONSE: usize = 900;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
const IO_TIMEOUT: Duration = Duration::from_secs(60);

pub(crate) struct Waker {
    socket: Arc<UdpSocket>,
    target: SocketAddr,
    flag: Arc<AtomicBool>,
}

impl Waker {
    pub(crate) fn wake(&self) {
        self.flag.store(true, Ordering::SeqCst);
        let _ = self.socket.send_to(&[0], self.target);
    }
}

impl SlipstreamClient {
    pub(crate) fn session(zone: &str, resolver: SocketAddr) -> Res<Self> {
        let options = SlipstreamOptions::default();
        let config = client_config(&options)?;
        Self::session_with(zone, &[resolver], &options, config, false)
    }

    pub(crate) fn session_with(
        zone: &str,
        resolvers: &[SocketAddr],
        options: &SlipstreamOptions,
        config: Arc<rustls::ClientConfig>,
        remembered_stream_dest: bool,
    ) -> Res<Self> {
        let endpoints: Vec<Endpoint> = resolvers
            .iter()
            .copied()
            .map(|address| Endpoint {
                address,
                host: address.ip().to_string(),
                transport: Transport::Udp,
                path: String::new(),
            })
            .collect();
        Self::session_endpoints(zone, &endpoints, options, config, remembered_stream_dest)
    }

    fn session_endpoints(
        zone: &str,
        endpoints: &[Endpoint],
        options: &SlipstreamOptions,
        config: Arc<rustls::ClientConfig>,
        remembered_stream_dest: bool,
    ) -> Res<Self> {
        let zone = Zone::parse(zone)?;
        let Some(primary) = endpoints.iter().map(|endpoint| endpoint.address).next() else {
            return Err("slipstream: no resolver".to_owned());
        };
        let endpoints: Vec<Endpoint> = endpoints
            .iter()
            .filter(|endpoint| endpoint.address.is_ipv4() == primary.is_ipv4())
            .cloned()
            .collect();
        let bind: SocketAddr = if primary.is_ipv4() {
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, options.source_port))
        } else {
            SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, options.source_port))
        };
        let socket = UdpSocket::bind(bind).map_err(|error| {
            format!(
                "slipstream: bind local port {}: {error}",
                options.source_port
            )
        })?;
        socket
            .set_read_timeout(Some(RECV_POLL))
            .map_err(io_string)?;
        let local = socket.local_addr().map_err(io_string)?;
        let wake_target = if local.ip().is_unspecified() {
            let host = if local.is_ipv4() {
                IpAddr::V4(Ipv4Addr::LOCALHOST)
            } else {
                IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
            };
            SocketAddr::new(host, local.port())
        } else {
            local
        };
        let socket = Arc::new(socket);
        let name = ServerName::try_from(options.server_name.as_deref().unwrap_or(SNI))
            .map_err(|error| format!("slipstream: server name: {error}"))?
            .to_owned();
        let format = QueryFormat {
            encoding: options.encoding,
            batch: options.batch || options.tcp_batch || options.encoding == dns::Encoding::Cobs255,
            tcp_batch: options.tcp_batch,
        };
        let mut engine = Engine::client(
            config,
            name,
            zone.max_packet_for(format),
            options.congestion,
            options.per_stream_destinations,
            remembered_stream_dest,
        )?;
        engine.set_path_count(if options.multipath {
            endpoints.len()
        } else {
            1
        })?;
        let tls_dot = endpoints
            .iter()
            .any(|endpoint| endpoint.transport == Transport::Tls)
            .then(|| resolver_tls_config(options, false))
            .transpose()?;
        let tls_doh = endpoints
            .iter()
            .any(|endpoint| endpoint.transport == Transport::Https)
            .then(|| resolver_tls_config(options, true))
            .transpose()?;
        let mut client = SlipstreamClient {
            zone,
            endpoints,
            socket,
            wake_target,
            engine,
            txn: u16::from_be_bytes(crate::psiphon_ssh::random::<2>()),
            pending: Vec::with_capacity(4),
            incoming: std::collections::VecDeque::new(),
            tls_dot,
            tls_doh,
            last_send: Instant::now(),
            last_payload: None,
            empty_polls: 0,
            pending_polls: 0,
            wake: Arc::new(AtomicBool::new(false)),
            packet: vec![0u8; 4096],
            query: Vec::new(),
            format,
            rx_scratch: vec![0u8; 2048],
            read_wait: Some(RECV_POLL),
        };
        let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
        while !client.engine.is_ready() {
            if client.engine.early_send_available() {
                client.emit(false)?;
                break;
            }
            if Instant::now() >= deadline {
                return Err("slipstream: handshake timeout".to_owned());
            }
            client.pump(deadline, true)?;
        }
        Ok(client)
    }

    pub(crate) fn connect(zone: &str, resolver: SocketAddr, dest: &str) -> Res<(Self, u64)> {
        let mut client = Self::session(zone, resolver)?;
        let id = client.open(dest)?;
        Ok((client, id))
    }

    pub(crate) fn open_queued(&mut self, dest: &str) -> Res<u64> {
        if !self.engine.is_ready() && !self.engine.early_send_available() {
            return Err("slipstream: session is not ready".to_owned());
        }
        let peer_stream_dest = self.engine.peer_stream_dest();
        if peer_stream_dest && (dest.is_empty() || dest.contains('\0') || dest.len() > 1024) {
            return Err("slipstream: invalid stream destination".to_owned());
        }
        let id = self.engine.open_stream()?;
        if peer_stream_dest {
            let mut prefix = Vec::with_capacity(dest.len() + 3);
            put_varint(&mut prefix, dest.len() as u64);
            prefix.extend_from_slice(dest.as_bytes());
            let mut offset = 0usize;
            while offset < prefix.len() {
                let written = self.engine.write_stream(id, &prefix[offset..])?;
                if written == 0 {
                    return Err("slipstream: stream header queue full".to_owned());
                }
                offset += written;
            }
        }
        self.last_send = Instant::now();
        Ok(id)
    }

    pub(crate) fn open(&mut self, dest: &str) -> Res<u64> {
        let id = self.open_queued(dest)?;
        self.emit(false)?;
        Ok(id)
    }

    pub(crate) fn flush(&mut self, id: u64, mut data: &[u8]) -> Res<()> {
        let deadline = Instant::now() + IO_TIMEOUT;
        while !data.is_empty() {
            let count = self.engine.write_stream(id, data)?;
            data = &data[count..];
            self.emit(false)?;
            if count == 0 {
                if Instant::now() >= deadline {
                    return Err("slipstream: write timeout".to_owned());
                }
                self.pump(deadline, false)?;
            }
        }
        Ok(())
    }

    #[cfg_attr(unix, allow(dead_code))]
    pub(crate) fn read(&mut self, id: u64, out: &mut [u8]) -> Res<usize> {
        self.read_timeout(id, out, IO_TIMEOUT)
    }

    #[cfg_attr(unix, allow(dead_code))]
    pub(crate) fn read_timeout(
        &mut self,
        id: u64,
        out: &mut [u8],
        timeout: Duration,
    ) -> Res<usize> {
        let deadline = Instant::now() + timeout;
        loop {
            let count = self.engine.read_stream(id, out)?;
            if count > 0 {
                return Ok(count);
            }
            if self.engine.stream_eof(id) {
                return Ok(0);
            }
            if self.wake.swap(false, Ordering::SeqCst) {
                return Ok(0);
            }
            let now = Instant::now();
            if now >= deadline {
                return Ok(0);
            }
            self.pump(deadline, false)?;
        }
    }

    pub(crate) fn eof(&self, id: u64) -> bool {
        self.engine.stream_eof(id)
    }

    pub(crate) fn close_write(&mut self, id: u64) -> Res<()> {
        self.engine.close_write(id)?;
        self.emit(false)?;
        let deadline = Instant::now() + IO_TIMEOUT;
        while !self.engine.stream_write_done(id) {
            if Instant::now() >= deadline {
                return Err("slipstream: write timeout".to_owned());
            }
            self.pump(deadline, false)?;
        }
        Ok(())
    }

    pub(crate) fn reset(&mut self, id: u64) {
        self.engine.reset_stream(id);
        let _ = self.emit(false);
    }

    pub(crate) fn finish(&mut self, id: u64) {
        if self.engine.retire_stream(id) {
            let _ = self.emit(false);
        }
    }

    #[cfg_attr(unix, allow(dead_code))]
    pub(crate) fn waker(&self) -> Option<Waker> {
        Some(Waker {
            socket: Arc::clone(&self.socket),
            target: self.wake_target,
            flag: Arc::clone(&self.wake),
        })
    }

    pub(crate) fn socket(&self) -> Arc<UdpSocket> {
        Arc::clone(&self.socket)
    }

    pub(crate) fn waiting(&self) -> bool {
        !self.pending.is_empty() || self.pending_polls > 0
    }

    pub(crate) fn receive(
        &mut self,
        id: u64,
        out: &mut [u8],
        timeout: Duration,
    ) -> Res<Option<usize>> {
        let deadline = Instant::now() + timeout;
        let count = self.engine.read_stream(id, out)?;
        if count > 0 {
            return Ok(Some(count));
        }
        if self.engine.stream_eof(id) {
            return Ok(Some(0));
        }
        self.prepare_pump(false)?;
        let _ = self.recv_packet(deadline)?;
        let count = self.engine.read_stream(id, out)?;
        if count > 0 {
            return Ok(Some(count));
        }
        if self.engine.stream_eof(id) {
            return Ok(Some(0));
        }
        Ok(None)
    }

    pub(crate) fn poll_read(
        &mut self,
        id: u64,
        out: &mut [u8],
        network: bool,
    ) -> Res<Option<usize>> {
        let count = self.engine.read_stream(id, out)?;
        if count > 0 {
            return Ok(Some(count));
        }
        if self.engine.stream_eof(id) {
            return Ok(Some(0));
        }
        self.prepare_pump(false)?;
        if network || !self.incoming.is_empty() {
            self.drain_responses()?;
        }
        let count = self.engine.read_stream(id, out)?;
        if count > 0 {
            return Ok(Some(count));
        }
        if self.engine.stream_eof(id) {
            return Ok(Some(0));
        }
        Ok(None)
    }

    fn emit(&mut self, probe: bool) -> Res<usize> {
        let now = Instant::now();
        self.prune_pending(now);
        let room = MAX_PENDING.saturating_sub(self.pending.len());
        if room == 0 {
            return Ok(0);
        }
        let packets = self.engine.flush_limit(now, room.min(12))?;
        let sent = packets.len();
        for (path, packet) in packets {
            let txn = self.txn;
            self.txn = self.txn.wrapping_add(1);
            dns::append_query_with(txn, &packet, &self.zone, self.format, &mut self.query)?;
            self.emit_query(txn, probe, now, path)?;
        }
        Ok(sent)
    }

    fn emit_query(&mut self, txn: u16, probe: bool, now: Instant, path: u64) -> Res<()> {
        self.prune_pending(now);
        if self.pending.len() >= MAX_PENDING {
            return Err("slipstream: query queue full".to_owned());
        }
        let index = usize::try_from(path).unwrap_or(0) % self.endpoints.len();
        let endpoint = self.endpoints[index].clone();
        let wire = self.format.tcp_batch.then(|| self.query.clone());
        if endpoint.transport == Transport::Udp {
            self.socket
                .send_to(&self.query, endpoint.address)
                .map_err(io_string)?;
        } else {
            let response = self.exchange(&endpoint, &self.query)?;
            self.incoming.push_back((endpoint.address, response));
        }
        self.pending.push(Pending {
            txn,
            at: now,
            probe,
            wire,
        });
        self.last_send = now;
        Ok(())
    }

    fn exchange(&self, endpoint: &Endpoint, wire: &[u8]) -> Res<Vec<u8>> {
        match endpoint.transport {
            Transport::Udp => Err("slipstream: UDP endpoint in non-UDP exchange".to_owned()),
            Transport::Tcp => tcp_exchange(endpoint.address, wire),
            Transport::Tls => {
                let config = self
                    .tls_dot
                    .clone()
                    .ok_or("slipstream: DoT config unavailable")?;
                tls_exchange(config, endpoint, wire, true)
            }
            Transport::Https => {
                let config = self
                    .tls_doh
                    .clone()
                    .ok_or("slipstream: DoH config unavailable")?;
                tls_exchange(config, endpoint, wire, false)
            }
        }
    }

    fn prune_pending(&mut self, now: Instant) {
        self.pending
            .retain(|pending| now.saturating_duration_since(pending.at) <= PENDING_TIMEOUT);
    }

    fn prepare_pump(&mut self, initial: bool) -> Res<()> {
        let polls = std::mem::take(&mut self.pending_polls);
        if polls == 0 {
            if initial {
                self.emit(false)?;
            }
        } else {
            for _ in 0..polls {
                self.engine.queue_poll();
                self.emit(false)?;
            }
        }
        let now = Instant::now();
        if now.saturating_duration_since(self.last_send) >= IDLE_POLL {
            self.engine.queue_poll();
            self.empty_polls = 0;
            self.last_send = now;
            self.emit(false)?;
        }
        Ok(())
    }

    fn pump(&mut self, deadline: Instant, initial: bool) -> Res<()> {
        self.prepare_pump(initial)?;
        let _ = self.recv_packet(deadline)?;
        Ok(())
    }

    fn recv_packet(&mut self, deadline: Instant) -> Res<bool> {
        if let Some((from, response)) = self.incoming.pop_front() {
            if response.len() > self.packet.len() {
                self.packet.resize(response.len(), 0);
            }
            self.packet[..response.len()].copy_from_slice(&response);
            self.handle_response(response.len(), from)?;
            return Ok(true);
        }
        let now = Instant::now();
        if now >= deadline {
            return Ok(false);
        }
        if !self
            .endpoints
            .iter()
            .any(|endpoint| endpoint.transport == Transport::Udp)
        {
            std::thread::sleep(deadline.saturating_duration_since(now).min(RECV_POLL));
            return Ok(false);
        }
        let wait = deadline.saturating_duration_since(now);
        let wait = if wait >= RECV_POLL {
            RECV_POLL
        } else {
            wait.max(Duration::from_millis(1))
        };
        if self.read_wait != Some(wait) {
            self.socket
                .set_read_timeout(Some(wait))
                .map_err(io_string)?;
            self.read_wait = Some(wait);
        }
        let had_more = self.pending.len() > 1;
        let mut got = false;
        match self.socket.recv_from(&mut self.packet) {
            Ok((count, from))
                if self
                    .endpoints
                    .iter()
                    .any(|endpoint| endpoint.address == from)
                    && count >= 2 =>
            {
                self.handle_response(count, from)?;
                got = true;
            }
            Ok(_) => {}
            Err(error)
                if error.kind() == std::io::ErrorKind::WouldBlock
                    || error.kind() == std::io::ErrorKind::TimedOut => {}
            Err(error) => return Err(io_string(error)),
        }
        if got && had_more {
            self.drain_responses()?;
        }
        Ok(got)
    }

    fn handle_response(&mut self, mut count: usize, from: SocketAddr) -> Res<()> {
        if count < 2 {
            return Ok(());
        }
        let txn = u16::from_be_bytes([self.packet[0], self.packet[1]]);
        let pending = self
            .pending
            .iter()
            .position(|pending| pending.txn == txn)
            .map(|index| self.pending.swap_remove(index));
        let expected = pending.is_some();
        let probed = pending.as_ref().is_some_and(|pending| pending.probe);
        let wire = pending.and_then(|pending| pending.wire);
        let truncated = count >= 4 && self.packet[2] & 0x02 != 0;
        if truncated
            && let Some(wire) = wire
            && let Some(endpoint) = self
                .endpoints
                .iter()
                .find(|endpoint| endpoint.address == from)
                .cloned()
        {
            let response = if endpoint.transport == Transport::Udp {
                tcp_exchange(from, &wire)?
            } else {
                self.exchange(&endpoint, &wire)?
            };
            if response.len() > self.packet.len() {
                self.packet.resize(response.len(), 0);
            }
            self.packet[..response.len()].copy_from_slice(&response);
            count = response.len();
        }
        let payload = expected
            .then(|| dns::parse_response_in_place(&mut self.packet[..count], txn))
            .flatten();
        if let Some(len) = payload {
            self.last_payload = Some(Instant::now());
            self.empty_polls = 0;
            let now = Instant::now();
            let batched = self.format.batch && self.packet[..len].starts_with(b"SB");
            if batched {
                let ranges = dns::parse_batch_ranges(&self.packet[..len]);
                if let Some(ranges) = ranges {
                    for (start, end) in ranges {
                        let packet_len = end.saturating_sub(start);
                        if packet_len > self.rx_scratch.len() {
                            self.rx_scratch.resize(packet_len, 0);
                        }
                        self.rx_scratch[..packet_len].copy_from_slice(&self.packet[start..end]);
                        self.engine
                            .receive_mut(&mut self.rx_scratch[..packet_len], now)?;
                    }
                }
            } else {
                self.engine.receive_mut(&mut self.packet[..len], now)?;
            }
            let sent = self.emit(false)?;
            if len >= PIPELINE_MIN_RESPONSE {
                let target = usize::from(PIPELINE);
                let inflight = self
                    .pending
                    .len()
                    .saturating_add(usize::from(self.pending_polls));
                if inflight < target {
                    self.pending_polls = self
                        .pending_polls
                        .saturating_add(u8::try_from(target - inflight).unwrap_or(0));
                }
            } else if sent == 0 {
                self.engine.queue_poll();
                self.emit(true)?;
            }
        } else if probed
            && self.empty_polls < 128
            && self
                .last_payload
                .is_some_and(|at| at.elapsed() < EMPTY_RETRY_WINDOW)
        {
            self.empty_polls += 1;
            self.engine.queue_poll();
            self.emit(true)?;
        } else if expected {
            self.empty_polls = 0;
        }
        Ok(())
    }

    #[cfg(unix)]
    fn drain_responses(&mut self) -> Res<()> {
        while let Some((from, response)) = self.incoming.pop_front() {
            if response.len() > self.packet.len() {
                self.packet.resize(response.len(), 0);
            }
            self.packet[..response.len()].copy_from_slice(&response);
            self.handle_response(response.len(), from)?;
        }
        if !self
            .endpoints
            .iter()
            .any(|endpoint| endpoint.transport == Transport::Udp)
        {
            return Ok(());
        }
        for _ in 0..8 {
            if self.pending.is_empty() && self.pending_polls == 0 {
                break;
            }
            let mut raw = [std::mem::MaybeUninit::<u8>::uninit(); 4096];
            let received = socket2::SockRef::from(&*self.socket)
                .recv_from_with_flags(&mut raw, libc::MSG_DONTWAIT);
            match received {
                Ok((count, from)) => {
                    let Some(from) = from.as_socket() else {
                        continue;
                    };
                    if !self
                        .endpoints
                        .iter()
                        .any(|endpoint| endpoint.address == from)
                    {
                        continue;
                    }
                    if count >= 2 {
                        let count = count.min(self.packet.len());
                        for (dst, src) in self.packet[..count].iter_mut().zip(&raw[..count]) {
                            // SAFETY: the kernel initialized `count` bytes of `raw`.
                            *dst = unsafe { (*src).assume_init() };
                        }
                        self.handle_response(count, from)?;
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(error) => return Err(io_string(error)),
            }
        }
        Ok(())
    }

    #[cfg(not(unix))]
    fn drain_responses(&mut self) -> Res<()> {
        while let Some((from, response)) = self.incoming.pop_front() {
            if response.len() > self.packet.len() {
                self.packet.resize(response.len(), 0);
            }
            self.packet[..response.len()].copy_from_slice(&response);
            self.handle_response(response.len(), from)?;
        }
        Ok(())
    }
}

fn io_string(error: std::io::Error) -> String {
    format!("slipstream: {error}")
}

fn tcp_exchange(address: SocketAddr, wire: &[u8]) -> Res<Vec<u8>> {
    let timeout = Duration::from_secs(5);
    let mut stream = ferrox_core::tcp::connect_timeout(&address, timeout).map_err(io_string)?;
    let _ = stream.set_nodelay(true);
    stream.set_read_timeout(Some(timeout)).map_err(io_string)?;
    stream.set_write_timeout(Some(timeout)).map_err(io_string)?;
    let len = u16::try_from(wire.len())
        .map_err(|_| "slipstream: TCP DNS query exceeds 65535 bytes".to_owned())?;
    stream.write_all(&len.to_be_bytes()).map_err(io_string)?;
    stream.write_all(wire).map_err(io_string)?;
    let mut prefix = [0u8; 2];
    stream.read_exact(&mut prefix).map_err(io_string)?;
    let len = usize::from(u16::from_be_bytes(prefix));
    let mut response = vec![0u8; len];
    stream.read_exact(&mut response).map_err(io_string)?;
    Ok(response)
}

fn tls_exchange(
    config: Arc<rustls::ClientConfig>,
    endpoint: &Endpoint,
    wire: &[u8],
    dot: bool,
) -> Res<Vec<u8>> {
    let timeout = Duration::from_secs(5);
    let stream =
        ferrox_core::tcp::connect_timeout(&endpoint.address, timeout).map_err(io_string)?;
    let _ = stream.set_nodelay(true);
    stream.set_read_timeout(Some(timeout)).map_err(io_string)?;
    stream.set_write_timeout(Some(timeout)).map_err(io_string)?;
    let name = ServerName::try_from(endpoint.host.as_str())
        .map_err(|error| format!("slipstream: resolver server name: {error}"))?
        .to_owned();
    let connection = rustls::ClientConnection::new(config, name)
        .map_err(|error| format!("slipstream: resolver TLS: {error}"))?;
    let mut stream = rustls::StreamOwned::new(connection, stream);
    if dot {
        let len = u16::try_from(wire.len())
            .map_err(|_| "slipstream: TCP DNS query exceeds 65535 bytes".to_owned())?;
        stream.write_all(&len.to_be_bytes()).map_err(io_string)?;
        stream.write_all(wire).map_err(io_string)?;
        stream.flush().map_err(io_string)?;
        let mut prefix = [0u8; 2];
        stream.read_exact(&mut prefix).map_err(io_string)?;
        let len = usize::from(u16::from_be_bytes(prefix));
        let mut response = vec![0u8; len];
        stream.read_exact(&mut response).map_err(io_string)?;
        return Ok(response);
    }
    let path = if endpoint.path.is_empty() {
        "/dns-query"
    } else {
        endpoint.path.as_str()
    };
    let host = if endpoint.host.contains(':') {
        format!("[{}]", endpoint.host)
    } else {
        endpoint.host.clone()
    };
    let header = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        wire.len()
    );
    stream.write_all(header.as_bytes()).map_err(io_string)?;
    stream.write_all(wire).map_err(io_string)?;
    stream.flush().map_err(io_string)?;
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(count) => {
                raw.extend_from_slice(&buf[..count]);
                if http_response_complete(&raw) {
                    break;
                }
            }
            Err(error)
                if (error.kind() == std::io::ErrorKind::WouldBlock
                    || error.kind() == std::io::ErrorKind::TimedOut)
                    && !raw.is_empty() =>
            {
                break;
            }
            Err(error) => return Err(io_string(error)),
        }
    }
    parse_http_body(&raw)
}

fn http_response_complete(raw: &[u8]) -> bool {
    let Some(header_end) = ferrox_core::foxy::head_end(raw) else {
        return false;
    };
    let headers = &raw[..header_end];
    let body = &raw[header_end + 4..];
    if let Some(length) = header_value(headers, b"content-length")
        .and_then(|value| std::str::from_utf8(value).ok())
        .and_then(|value| value.trim().parse::<usize>().ok())
    {
        return body.len() >= length;
    }
    if header_value(headers, b"transfer-encoding")
        .is_some_and(|value| contains_ignore_ascii_case(value, b"chunked"))
    {
        return has_zero_chunk(body);
    }
    false
}

fn has_zero_chunk(body: &[u8]) -> bool {
    let mut from = 0;
    while let Some(at) = ferrox_core::foxy::octet_in(body, from, b'0') {
        if body[at..].starts_with(b"0\r\n\r\n") {
            return true;
        }
        from = at + 1;
    }
    false
}

fn parse_http_body(raw: &[u8]) -> Res<Vec<u8>> {
    let Some(header_end) = ferrox_core::foxy::head_end(raw) else {
        return Err("slipstream: DoH response has no headers".to_owned());
    };
    let headers = &raw[..header_end];
    let status = headers
        .split(|byte| *byte == b'\n')
        .next()
        .and_then(|line| {
            line.strip_suffix(b"\r")
                .unwrap_or(line)
                .split(|byte| byte.is_ascii_whitespace())
                .filter(|piece| !piece.is_empty())
                .nth(1)
        })
        .and_then(|code| std::str::from_utf8(code).ok())
        .and_then(|code| code.parse::<u16>().ok());
    if !status.is_some_and(|code| (200..300).contains(&code)) {
        return Err(format!(
            "slipstream: DoH response status {}",
            status.unwrap_or(0)
        ));
    }
    let body = &raw[header_end + 4..];
    if header_value(headers, b"transfer-encoding")
        .is_some_and(|value| contains_ignore_ascii_case(value, b"chunked"))
    {
        return decode_chunked(body);
    }
    if let Some(length) = header_value(headers, b"content-length")
        .and_then(|value| std::str::from_utf8(value).ok())
        .and_then(|value| value.trim().parse::<usize>().ok())
    {
        if body.len() < length {
            return Err("slipstream: DoH response is incomplete".to_owned());
        }
        return Ok(body[..length].to_vec());
    }
    Ok(body.to_vec())
}

fn header_value<'a>(headers: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    headers.split(|byte| *byte == b'\n').find_map(|line| {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let colon = ferrox_core::foxy::octet_in(line, 0, b':')?;
        let key = line[..colon].trim_ascii();
        key.eq_ignore_ascii_case(name)
            .then(|| line[colon + 1..].trim_ascii())
    })
}

fn contains_ignore_ascii_case(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.len() >= needle.len()
        && haystack
            .windows(needle.len())
            .any(|window| window.eq_ignore_ascii_case(needle))
}

fn decode_chunked(mut body: &[u8]) -> Res<Vec<u8>> {
    let mut out = Vec::with_capacity(body.len());
    loop {
        let Some(line_end) = ferrox_core::foxy::line_end(body) else {
            return Err("slipstream: DoH chunked response is incomplete".to_owned());
        };
        let size = std::str::from_utf8(&body[..line_end])
            .ok()
            .and_then(|line| line.split(';').next())
            .and_then(|size| usize::from_str_radix(size.trim(), 16).ok())
            .ok_or("slipstream: DoH chunk size is invalid")?;
        body = &body[line_end + 2..];
        if size == 0 {
            return Ok(out);
        }
        if body.len() < size + 2 {
            return Err("slipstream: DoH chunked response is incomplete".to_owned());
        }
        out.extend_from_slice(&body[..size]);
        body = &body[size + 2..];
    }
}

fn tls_config(
    options: &SlipstreamOptions,
    alpn: Vec<Vec<u8>>,
    early_data: bool,
    tls13_only: bool,
) -> Res<Arc<rustls::ClientConfig>> {
    let provider = ferrox_core::tls::ring_provider();
    let builder = if tls13_only {
        rustls::ClientConfig::builder_with_provider(Arc::new(provider.clone()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|error| format!("slipstream: tls config: {error}"))?
    } else {
        rustls::ClientConfig::builder_with_provider(Arc::new(provider.clone()))
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .map_err(|error| format!("slipstream: tls config: {error}"))?
    };
    let mut config = if let Some(pem) = options.ca_cert.as_deref() {
        let mut roots = rustls::RootCertStore::empty();
        let certificates = ferrox_core::tls::parse_pem_certificates(pem);
        if certificates.is_empty() {
            return Err("slipstream: ca certificate holds no CERTIFICATE block".to_owned());
        }
        for certificate in certificates {
            roots
                .add(CertificateDer::from(certificate))
                .map_err(|error| format!("slipstream: ca certificate: {error}"))?;
        }
        builder.with_root_certificates(roots).with_no_client_auth()
    } else {
        let verifier: Arc<dyn ServerCertVerifier> = Arc::new(AcceptServer {
            schemes: provider
                .signature_verification_algorithms
                .supported_schemes(),
        });
        builder
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth()
    };
    config.alpn_protocols = alpn;
    config.enable_early_data = early_data;
    Ok(Arc::new(config))
}

fn client_config(options: &SlipstreamOptions) -> Res<Arc<rustls::ClientConfig>> {
    tls_config(options, vec![ALPN.to_vec()], options.zero_rtt, true)
}

fn resolver_tls_config(options: &SlipstreamOptions, https: bool) -> Res<Arc<rustls::ClientConfig>> {
    let alpn = if https {
        vec![b"http/1.1".to_vec()]
    } else {
        Vec::new()
    };
    tls_config(options, alpn, false, false)
}

#[derive(Debug)]
struct AcceptServer {
    schemes: Vec<SignatureScheme>,
}

impl ServerCertVerifier for AcceptServer {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes.clone()
    }
}

pub(crate) struct SlipstreamLink {
    zone: String,
    candidates: Vec<String>,
    options: SlipstreamOptions,
    config: Option<Arc<rustls::ClientConfig>>,
    config_error: Option<String>,
    state: std::sync::Mutex<Option<(usize, Arc<std::sync::Mutex<SlipstreamClient>>)>>,
    remembered_stream_dest: AtomicBool,
    connects: AtomicUsize,
}

impl SlipstreamLink {
    pub(crate) fn new(zone: &str, candidates: Vec<String>) -> Self {
        Self::with_options(zone, candidates, SlipstreamOptions::default())
    }

    pub(crate) fn with_options(
        zone: &str,
        candidates: Vec<String>,
        options: SlipstreamOptions,
    ) -> Self {
        debug_assert!(!candidates.is_empty(), "a link needs one candidate");
        let (config, config_error) = match client_config(&options) {
            Ok(config) => (Some(config), None),
            Err(error) => (None, Some(error)),
        };
        SlipstreamLink {
            zone: zone.to_owned(),
            candidates,
            options,
            config,
            config_error,
            state: std::sync::Mutex::new(None),
            remembered_stream_dest: AtomicBool::new(false),
            connects: AtomicUsize::new(0),
        }
    }

    pub(crate) fn open(&self, dest: &str) -> Res<(Arc<std::sync::Mutex<SlipstreamClient>>, u64)> {
        self.open_inner(dest, false)
    }

    pub(crate) fn open_queued(
        &self,
        dest: &str,
    ) -> Res<(Arc<std::sync::Mutex<SlipstreamClient>>, u64)> {
        self.open_inner(dest, true)
    }

    fn open_inner(
        &self,
        dest: &str,
        queued: bool,
    ) -> Res<(Arc<std::sync::Mutex<SlipstreamClient>>, u64)> {
        let Some(config) = self.config.as_ref().cloned() else {
            return Err(self
                .config_error
                .clone()
                .unwrap_or_else(|| "slipstream: tls config unavailable".to_owned()));
        };
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (start, reused) = match state.as_ref() {
            Some((index, client)) => (index + 1, Some(Arc::clone(client))),
            None => (0, None),
        };
        let mut last = None;
        if let Some(client) = reused {
            let opened = {
                let mut guard = client
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if queued {
                    guard.open_queued(dest)
                } else {
                    guard.open(dest)
                }
            };
            match opened {
                Ok(id) => return Ok((client, id)),
                Err(error) => {
                    *state = None;
                    last = Some(error);
                }
            }
        }
        let len = self.candidates.len();
        let all: Vec<(usize, Endpoint)> = (0..len)
            .filter_map(|index| {
                parse_endpoint(&self.candidates[index]).map(|endpoint| (index, endpoint))
            })
            .collect();
        let mut attempts: Vec<Vec<(usize, Endpoint)>> = Vec::new();
        if self.options.multipath && all.len() > 1 {
            attempts.push(all.clone());
        }
        for offset in 0..len {
            let index = (start + offset) % len;
            if let Some(endpoint) = parse_endpoint(&self.candidates[index]) {
                attempts.push(vec![(index, endpoint)]);
            }
        }
        for group in attempts {
            let endpoints: Vec<Endpoint> =
                group.iter().map(|(_, endpoint)| endpoint.clone()).collect();
            let session = match SlipstreamClient::session_endpoints(
                &self.zone,
                &endpoints,
                &self.options,
                Arc::clone(&config),
                self.remembered_stream_dest.load(Ordering::Relaxed),
            ) {
                Ok(session) => session,
                Err(error) => {
                    last = Some(error);
                    continue;
                }
            };
            if session.engine.is_ready() {
                self.remembered_stream_dest
                    .store(session.engine.peer_stream_dest(), Ordering::Relaxed);
            }
            self.connects.fetch_add(1, Ordering::Relaxed);
            let client = Arc::new(std::sync::Mutex::new(session));
            let opened = {
                let mut guard = client
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if queued {
                    guard.open_queued(dest)
                } else {
                    guard.open(dest)
                }
            };
            match opened {
                Ok(id) => {
                    *state = Some((group[0].0, Arc::clone(&client)));
                    return Ok((client, id));
                }
                Err(error) => last = Some(error),
            }
        }
        Err(match last {
            Some(error) => format!("slipstream: no resolver answered ({error})"),
            None => "slipstream: no resolver answered".to_owned(),
        })
    }

    pub(crate) fn edges(&self) -> Vec<SocketAddr> {
        self.candidates
            .iter()
            .filter_map(|candidate| parse_endpoint(candidate).map(|endpoint| endpoint.address))
            .collect()
    }

    pub(crate) fn invalidate(&self, client: &Arc<std::sync::Mutex<SlipstreamClient>>) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state
            .as_ref()
            .is_some_and(|(_, current)| Arc::ptr_eq(current, client))
        {
            *state = None;
        }
    }

    #[cfg(test)]
    pub(crate) fn candidates(&self) -> &[String] {
        &self.candidates
    }

    #[cfg(test)]
    pub(crate) fn connects(&self) -> usize {
        self.connects.load(Ordering::Relaxed)
    }
}

impl std::fmt::Debug for SlipstreamLink {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SlipstreamLink")
            .field("zone", &self.zone)
            .field("candidates", &self.candidates)
            .finish_non_exhaustive()
    }
}

fn parse_endpoint(candidate: &str) -> Option<Endpoint> {
    let value = candidate.trim();
    if value.is_empty() {
        return None;
    }
    let (transport, rest, scheme_port) = if let Some((scheme, rest)) = value.split_once("://") {
        match scheme.to_ascii_lowercase().as_str() {
            "udp" => (Transport::Udp, rest, Some(53)),
            "tcp" => (Transport::Tcp, rest, Some(53)),
            "tls" | "dot" | "dns+tls" => (Transport::Tls, rest, Some(853)),
            "https" | "doh" => (Transport::Https, rest, Some(443)),
            _ => return None,
        }
    } else {
        (Transport::Udp, value, None)
    };
    let (authority, path) = if transport == Transport::Https {
        match rest.split_once('/') {
            Some((authority, path)) => (authority, format!("/{path}")),
            None => (rest, String::new()),
        }
    } else {
        if rest.contains('/') {
            return None;
        }
        (rest, String::new())
    };
    let (host, port) = split_authority(authority)?;
    let port = port.or(scheme_port)?;
    if port == 0 || host.is_empty() {
        return None;
    }
    let address = (host.as_str(), port).to_socket_addrs().ok()?.next()?;
    Some(Endpoint {
        address,
        host,
        transport,
        path,
    })
}

fn split_authority(authority: &str) -> Option<(String, Option<u16>)> {
    if let Ok(address) = authority.parse::<SocketAddr>() {
        return Some((address.ip().to_string(), Some(address.port())));
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        let port = match tail {
            "" => None,
            tail => Some(tail.strip_prefix(':')?.parse::<u16>().ok()?),
        };
        return (!host.is_empty()).then(|| (host.to_owned(), port));
    }
    if authority.parse::<std::net::Ipv6Addr>().is_ok() {
        return Some((authority.to_owned(), None));
    }
    if let Some((host, port)) = authority.rsplit_once(':') {
        if host.is_empty() || host.contains(':') {
            return None;
        }
        return Some((host.to_owned(), Some(port.parse::<u16>().ok()?)));
    }
    (!authority.is_empty()).then(|| (authority.to_owned(), None))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_client() -> SlipstreamClient {
        let options = SlipstreamOptions::default();
        let config = client_config(&options).expect("config");
        let name = ServerName::try_from(SNI).expect("name").to_owned();
        let engine = Engine::client(
            config,
            name,
            1200,
            crate::slipstream::Congestion::Dcubic,
            false,
            false,
        )
        .expect("engine");
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").expect("bind"));
        let wake_target = socket.local_addr().expect("addr");
        SlipstreamClient {
            zone: Zone::parse("resolver.test").expect("zone"),
            endpoints: Vec::new(),
            socket,
            wake_target,
            engine,
            txn: 1,
            pending: Vec::new(),
            incoming: std::collections::VecDeque::new(),
            tls_dot: None,
            tls_doh: None,
            last_send: Instant::now(),
            last_payload: None,
            empty_polls: 0,
            pending_polls: 0,
            wake: Arc::new(AtomicBool::new(false)),
            packet: vec![0u8; 4096],
            query: Vec::new(),
            format: QueryFormat::default(),
            rx_scratch: vec![0u8; 2048],
            read_wait: None,
        }
    }

    #[test]
    fn short_response_keeps_pending() {
        let mut client = test_client();
        client.packet[0] = 0x02;
        client.packet[1] = 0x03;
        client.pending.push(Pending {
            txn: 0x0203,
            at: Instant::now(),
            probe: false,
            wire: None,
        });
        let from = client.wake_target;
        client.handle_response(1, from).expect("short response");
        assert_eq!(client.pending.len(), 1);
    }

    #[test]
    fn query_queue_full_keeps_pending_entries() {
        let mut client = test_client();
        client.endpoints.push(Endpoint {
            address: client.wake_target,
            host: "127.0.0.1".to_owned(),
            transport: Transport::Udp,
            path: String::new(),
        });
        let now = Instant::now();
        for txn in 0..MAX_PENDING {
            client.pending.push(Pending {
                txn: txn as u16,
                at: now,
                probe: false,
                wire: None,
            });
        }
        let before: Vec<u16> = client.pending.iter().map(|pending| pending.txn).collect();
        let error = client
            .emit_query(0xffff, false, now, 0)
            .expect_err("queue full");
        assert!(error.contains("query queue full"));
        assert_eq!(client.pending.len(), MAX_PENDING);
        assert_eq!(
            client
                .pending
                .iter()
                .map(|pending| pending.txn)
                .collect::<Vec<_>>(),
            before
        );
    }
}

#[cfg(test)]
mod http_cost {
    fn old_header_value<'a>(headers: &'a str, name: &str) -> Option<&'a str> {
        headers.lines().find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.trim().eq_ignore_ascii_case(name).then(|| value.trim())
        })
    }

    fn old_http_response_complete(raw: &[u8]) -> bool {
        let Some(header_end) = raw.windows(4).position(|window| window == b"\r\n\r\n") else {
            return false;
        };
        let headers = String::from_utf8_lossy(&raw[..header_end]).to_ascii_lowercase();
        let body = &raw[header_end + 4..];
        if let Some(length) = old_header_value(&headers, "content-length")
            .and_then(|value| value.trim().parse::<usize>().ok())
        {
            return body.len() >= length;
        }
        if old_header_value(&headers, "transfer-encoding")
            .is_some_and(|value| value.to_ascii_lowercase().contains("chunked"))
        {
            return body.windows(5).any(|window| window == b"0\r\n\r\n");
        }
        false
    }

    fn old_parse_http_body(raw: &[u8]) -> Result<Vec<u8>, String> {
        let Some(header_end) = raw.windows(4).position(|window| window == b"\r\n\r\n") else {
            return Err("slipstream: DoH response has no headers".to_owned());
        };
        let headers = String::from_utf8_lossy(&raw[..header_end]);
        let status = headers
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|code| code.parse::<u16>().ok());
        if !status.is_some_and(|code| (200..300).contains(&code)) {
            return Err(format!(
                "slipstream: DoH response status {}",
                status.unwrap_or(0)
            ));
        }
        let lower = headers.to_ascii_lowercase();
        let body = &raw[header_end + 4..];
        if old_header_value(&lower, "transfer-encoding")
            .is_some_and(|value| value.to_ascii_lowercase().contains("chunked"))
        {
            return old_decode_chunked(body)
                .ok_or_else(|| "slipstream: DoH chunked response is incomplete".to_owned());
        }
        if let Some(length) = old_header_value(&lower, "content-length")
            .and_then(|value| value.trim().parse::<usize>().ok())
        {
            if body.len() < length {
                return Err("slipstream: DoH response is incomplete".to_owned());
            }
            return Ok(body[..length].to_vec());
        }
        Ok(body.to_vec())
    }

    #[inline(never)]
    fn complete_old(raw: &[u8], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total += usize::from(old_http_response_complete(std::hint::black_box(raw)));
        }
        total
    }

    #[inline(never)]
    fn complete_new(raw: &[u8], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total += usize::from(super::http_response_complete(std::hint::black_box(raw)));
        }
        total
    }

    fn old_decode_chunked(mut body: &[u8]) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        loop {
            let line_end = body.windows(2).position(|window| window == b"\r\n")?;
            let size = std::str::from_utf8(&body[..line_end])
                .ok()
                .and_then(|line| line.split(';').next())
                .and_then(|size| usize::from_str_radix(size.trim(), 16).ok())?;
            body = &body[line_end + 2..];
            if size == 0 {
                return Some(out);
            }
            if body.len() < size + 2 {
                return None;
            }
            out.extend_from_slice(&body[..size]);
            body = &body[size + 2..];
        }
    }

    #[inline(never)]
    fn chunked_old(body: &[u8], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total += old_decode_chunked(std::hint::black_box(body)).map_or(0, |v| v.len());
        }
        total
    }

    #[inline(never)]
    fn chunked_new(body: &[u8], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total += super::decode_chunked(std::hint::black_box(body)).map_or(0, |v| v.len());
        }
        total
    }

    #[inline(never)]
    fn parse_old(raw: &[u8], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total += old_parse_http_body(std::hint::black_box(raw)).map_or(0, |v| v.len());
        }
        total
    }

    #[inline(never)]
    fn parse_new(raw: &[u8], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total += super::parse_http_body(std::hint::black_box(raw)).map_or(0, |v| v.len());
        }
        total
    }

    #[test]
    fn the_http_complete_scan_costs_the_word_scan() {
        let response = b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\nCache-Control: no-store\r\nServer: rfc8484\r\nX-Request-Id: 0123456789abcdef\r\n\r\n1a\r\n0123456789abcdef0123456789\r\n0\r\n\r\n";
        assert_eq!(complete_old(response, 4), complete_new(response, 4));
        for length in 0..response.len() {
            assert_eq!(
                complete_old(&response[..length], 1),
                complete_new(&response[..length], 1),
                "{length}"
            );
        }
        assert_eq!(complete_old(response, 64), complete_new(response, 64));
    }

    #[test]
    fn the_chunked_decode_scan_costs_the_word_scan() {
        let body = b"1a\r\n0123456789abcdef0123456789\r\n20;ext=1\r\n0123456789abcdef0123456789abcdef\r\n7\r\npayload\r\n0\r\n\r\n";
        assert_eq!(chunked_old(body, 4), chunked_new(body, 4));
        for length in 0..body.len() {
            assert_eq!(
                chunked_old(&body[..length], 1),
                chunked_new(&body[..length], 1)
            );
        }
        assert_eq!(chunked_old(body, 64), chunked_new(body, 64));
    }

    #[test]
    fn the_http_body_parse_costs_the_header_walk() {
        let chunked = b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\nCache-Control: no-store\r\nServer: rfc8484\r\nX-Request-Id: 0123456789abcdef\r\n\r\n1a\r\n0123456789abcdef0123456789\r\n20;ext=1\r\n0123456789abcdef0123456789abcdef\r\n0\r\n\r\n";
        assert_eq!(parse_old(chunked, 4), parse_new(chunked, 4));
        let sized = b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: 12\r\nCache-Control: no-store\r\n\r\nhello world!";
        assert_eq!(parse_old(sized, 4), parse_new(sized, 4));
        assert_eq!(
            super::parse_http_body(chunked).expect("chunked body"),
            b"0123456789abcdef01234567890123456789abcdef0123456789abcdef"
        );
        assert_eq!(
            super::parse_http_body(sized).expect("sized body"),
            b"hello world!"
        );
        assert_eq!(parse_old(chunked, 64), parse_new(chunked, 64));
        assert_eq!(parse_old(sized, 64), parse_new(sized, 64));
        for bad in [
            b"HTTP/1.1 500 Nope\r\n\r\n".as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\nshort",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n",
        ] {
            assert_eq!(parse_old(bad, 1), parse_new(bad, 1));
        }
    }
}
