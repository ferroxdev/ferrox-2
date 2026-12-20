//! The DNS side of the client: the QUIC engine rides queries to a resolver and answers in TXT.

use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use rustls::DigitallySignedStruct;
use rustls::SignatureScheme;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};

use super::dns::{self, Zone};
use super::engine::Engine;
use super::{ALPN, Res, SNI};

struct Pending {
    txn: u16,
    at: Instant,
    probe: bool,
}

pub(crate) struct SlipstreamClient {
    zone: Zone,
    resolver: SocketAddr,
    socket: Arc<UdpSocket>,
    wake_target: SocketAddr,
    engine: Engine,
    txn: u16,
    pending: Vec<Pending>,
    last_send: Instant,
    last_payload: Option<Instant>,
    empty_polls: u8,
    pipeline: u8,
    pending_polls: u8,
    wake: Arc<AtomicBool>,
    packet: Vec<u8>,
    query: Vec<u8>,
    read_wait: Option<Duration>,
}

const RECV_POLL: Duration = Duration::from_millis(10);
const IDLE_POLL: Duration = Duration::from_millis(50);
const PENDING_TIMEOUT: Duration = Duration::from_secs(4);
const EMPTY_RETRY_WINDOW: Duration = Duration::from_millis(25);
const MAX_PENDING: usize = 256;
const PIPELINE: u8 = 3;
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
        let zone = Zone::parse(zone)?;
        let bind: SocketAddr = if resolver.is_ipv4() {
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
        } else {
            SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 0))
        };
        let socket = UdpSocket::bind(bind).map_err(io_string)?;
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
        let config = client_config()?;
        let name = ServerName::try_from(SNI)
            .map_err(|error| format!("slipstream: server name: {error}"))?
            .to_owned();
        let engine = Engine::client(config, name, zone.max_packet())?;
        let mut client = SlipstreamClient {
            zone,
            resolver,
            socket,
            wake_target,
            engine,
            txn: u16::from_be_bytes(crate::psiphon_ssh::random::<2>()),
            pending: Vec::with_capacity(4),
            last_send: Instant::now(),
            last_payload: None,
            empty_polls: 0,
            pipeline: 0,
            pending_polls: 0,
            wake: Arc::new(AtomicBool::new(false)),
            packet: vec![0u8; 4096],
            query: Vec::new(),
            read_wait: Some(RECV_POLL),
        };
        let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
        while !client.engine.is_ready() {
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

    pub(crate) fn open_queued(&mut self, _dest: &str) -> Res<u64> {
        if !self.engine.is_ready() {
            return Err("slipstream: session is not ready".to_owned());
        }
        let id = self.engine.open_stream()?;
        self.pipeline = PIPELINE;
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
        loop {
            let count = self.engine.read_stream(id, out)?;
            if count > 0 {
                return Ok(Some(count));
            }
            if self.engine.stream_eof(id) {
                return Ok(Some(0));
            }
            self.prepare_pump(false)?;
            if !self.recv_packet(deadline)? {
                return Ok(None);
            }
            let count = self.engine.read_stream(id, out)?;
            if count > 0 {
                return Ok(Some(count));
            }
            if self.engine.stream_eof(id) {
                return Ok(Some(0));
            }
        }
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
        if network {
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
        let packets = self.engine.flush(now)?;
        let sent = packets.len();
        for packet in packets {
            let txn = self.txn;
            self.txn = self.txn.wrapping_add(1);
            dns::append_query_into(txn, &packet, &self.zone, &mut self.query)?;
            self.emit_query(txn, probe, now)?;
        }
        Ok(sent)
    }

    fn emit_query(&mut self, txn: u16, probe: bool, now: Instant) -> Res<()> {
        self.prune_pending(now);
        while self.pending.len() >= MAX_PENDING {
            let Some(oldest) = self
                .pending
                .iter()
                .enumerate()
                .min_by_key(|(_, pending)| pending.at)
                .map(|(index, _)| index)
            else {
                break;
            };
            self.pending.swap_remove(oldest);
        }
        self.socket
            .send_to(&self.query, self.resolver)
            .map_err(io_string)?;
        self.pending.push(Pending {
            txn,
            at: now,
            probe,
        });
        self.last_send = now;
        Ok(())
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
        if self.pending.is_empty() && now.saturating_duration_since(self.last_send) >= IDLE_POLL {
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
        let now = Instant::now();
        if now >= deadline {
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
            Ok((count, from)) if from == self.resolver && count >= 2 => {
                self.handle_response(count)?;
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

    fn handle_response(&mut self, count: usize) -> Res<()> {
        let txn = u16::from_be_bytes([self.packet[0], self.packet[1]]);
        let pending = self
            .pending
            .iter()
            .position(|pending| pending.txn == txn)
            .map(|index| self.pending.swap_remove(index));
        let expected = pending.is_some();
        let probed = pending.is_some_and(|pending| pending.probe);
        let payload = expected
            .then(|| dns::parse_response_in_place(&mut self.packet[..count], txn))
            .flatten();
        if let Some(len) = payload {
            self.last_payload = Some(Instant::now());
            self.empty_polls = 0;
            self.engine
                .receive_mut(&mut self.packet[..len], Instant::now())?;
            let sent = self.emit(false)?;
            if len >= PIPELINE_MIN_RESPONSE {
                self.pending_polls += self.pipeline;
            } else if len <= 64 && sent == 0 {
                self.engine.queue_poll();
                self.emit(true)?;
            }
            self.pipeline = 0;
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
        for _ in 0..8 {
            if self.pending.is_empty() && self.pending_polls == 0 {
                break;
            }
            let mut raw = [std::mem::MaybeUninit::<u8>::uninit(); 4096];
            let received = socket2::SockRef::from(&*self.socket)
                .recv_from_with_flags(&mut raw, libc::MSG_DONTWAIT);
            match received {
                Ok((count, from)) if from.as_socket() == Some(self.resolver) => {
                    if count >= 2 {
                        let count = count.min(self.packet.len());
                        for (dst, src) in self.packet[..count].iter_mut().zip(&raw[..count]) {
                            // SAFETY: the kernel initialized `count` bytes of `raw`.
                            *dst = unsafe { (*src).assume_init() };
                        }
                        self.handle_response(count)?;
                    }
                }
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(error) => return Err(io_string(error)),
            }
        }
        Ok(())
    }

    #[cfg(not(unix))]
    fn drain_responses(&mut self) -> Res<()> {
        Ok(())
    }
}

fn io_string(error: std::io::Error) -> String {
    format!("slipstream: {error}")
}

fn client_config() -> Res<Arc<rustls::ClientConfig>> {
    let provider = rustls::crypto::ring::default_provider();
    let verifier: Arc<dyn ServerCertVerifier> = Arc::new(AcceptServer {
        schemes: provider
            .signature_verification_algorithms
            .supported_schemes(),
    });
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|error| format!("slipstream: tls config: {error}"))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    config.alpn_protocols = vec![ALPN.to_vec()];
    Ok(Arc::new(config))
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
    state: std::sync::Mutex<Option<(usize, Arc<std::sync::Mutex<SlipstreamClient>>)>>,
    connects: AtomicUsize,
}

impl SlipstreamLink {
    pub(crate) fn new(zone: &str, candidates: Vec<String>) -> Self {
        debug_assert!(!candidates.is_empty(), "a link needs one candidate");
        SlipstreamLink {
            zone: zone.to_owned(),
            candidates,
            state: std::sync::Mutex::new(None),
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
        for index in (0..len).map(|offset| (start + offset) % len) {
            let Some(address) = resolve(&self.candidates[index]) else {
                continue;
            };
            let session = match SlipstreamClient::session(&self.zone, address) {
                Ok(session) => session,
                Err(error) => {
                    last = Some(error);
                    continue;
                }
            };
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
                    *state = Some((index, Arc::clone(&client)));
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
        self.candidates.iter().filter_map(|c| resolve(c)).collect()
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

fn resolve(candidate: &str) -> Option<SocketAddr> {
    if let Ok(address) = candidate.parse::<SocketAddr>() {
        return Some(address);
    }
    candidate.to_socket_addrs().ok()?.next()
}
