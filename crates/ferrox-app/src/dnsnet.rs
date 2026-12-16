//! The transports a DNS query rides: one datagram, one length-framed stream,
//! that stream under TLS, the same bytes as an HTTP/2 POST, or one QUIC
//! bidirectional stream. The wire message is the caller's; this module only
//! moves it and returns the answer bytes whole.

use crate::conn::Connection;
use crate::h2::{
    Decoder, F_ACK, F_END, F_END_HEADERS, F_PADDED, F_PRIORITY, T_CONT, T_DATA, T_GOAWAY,
    T_HEADERS, T_PING, T_RST, T_SETTINGS, block_encode, frame_head, read_head_bounded,
};
use crate::sockopt::SocketOptions;
use ferrox_core::tls::TlsProvider as _;
use std::borrow::Cow;
use std::io::{Read, Write};
use std::net::{SocketAddr, UdpSocket};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const H2_FRAME_MAX: usize = 16_384;

#[allow(clippy::too_many_arguments)]
pub(crate) fn udp(
    host: &str,
    port: u16,
    query: &[u8],
    tag: Option<&str>,
    options: Option<&SocketOptions>,
    timeout: Duration,
    local: bool,
) -> Result<Vec<u8>, String> {
    if !local {
        match crate::proxy::dns_udp(host, port, tag, query, timeout) {
            Ok(Some(response)) => return Ok(response),
            Ok(None) => {}
            Err(error) => return Err(error),
        }
    }
    let mut session = UdpSession::open(host, port, options, timeout)?;
    session.exchange(query, timeout)
}

/// One connected resolver socket reused by every query a worker sends. A DNS
/// answer is matched by the resolver address the socket is connected to and the
/// transaction id the client wrote, so a late answer cannot cross a query.
pub(crate) struct UdpSession {
    socket: UdpSocket,
    response: Vec<u8>,
}

impl UdpSession {
    pub(crate) fn open(
        host: &str,
        port: u16,
        options: Option<&SocketOptions>,
        timeout: Duration,
    ) -> Result<Self, String> {
        let dial = if crate::dnsapp::installed().is_some() && !crate::dnsapp::in_lookup() {
            dial_host_checked(host).ok_or_else(|| {
                format!("dns server {host} has no bootstrap peer or hosts pin; refusing the system resolver for it")
            })?
        } else {
            dial_host(host)
        };
        let addr = crate::sockopt::resolve_datagram(options, &dial, port)?;
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        let routes = crate::tun_route::route_read();
        crate::tun_route::force_underlay();
        let socket = crate::sockopt::datagram_at(options, addr, timeout)?;
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        drop(routes);
        Ok(Self {
            socket,
            response: vec![0u8; ferrox_core::dns::MESSAGE_MAX],
        })
    }

    pub(crate) fn exchange(&mut self, query: &[u8], timeout: Duration) -> Result<Vec<u8>, String> {
        let wanted = query.get(..2).map(|id| [id[0], id[1]]);
        self.socket
            .send(query)
            .map_err(|error| format!("dns udp send: {error}"))?;
        let deadline = Instant::now() + timeout;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err("dns udp deadline".to_owned());
            }
            self.socket
                .set_read_timeout(Some(left))
                .map_err(|error| format!("dns udp timeout: {error}"))?;
            let read = self
                .socket
                .recv(&mut self.response)
                .map_err(|error| format!("dns udp receive: {error}"))?;
            let answer = &self.response[..read];
            if wanted.is_none()
                || answer
                    .get(..2)
                    .is_some_and(|id| Some([id[0], id[1]]) == wanted)
            {
                return Ok(answer.to_vec());
            }
        }
    }
}

pub(crate) fn udp_target(
    target: SocketAddr,
    query: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>, String> {
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    let routes = crate::tun_route::route_read();
    crate::tun_route::force_underlay();
    let socket = crate::sockopt::datagram_target(target, timeout)?;
    socket
        .send(query)
        .map_err(|error| format!("dns udp send: {error}"))?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    drop(routes);
    let mut response = vec![0u8; ferrox_core::dns::MESSAGE_MAX];
    let read = socket
        .recv(&mut response)
        .map_err(|error| format!("dns udp receive: {error}"))?;
    response.truncate(read);
    Ok(response)
}

pub(crate) fn tcp(
    host: &str,
    port: u16,
    query: &[u8],
    tag: Option<&str>,
    options: Option<&SocketOptions>,
    timeout: Duration,
    local: bool,
) -> Result<Vec<u8>, String> {
    let mut session = TcpSession::open(host, port, tag, options, timeout, local)?;
    session.exchange(query, timeout)
}

/// One length-framed resolver stream reused by every query a worker sends. A
/// failed write or read drops the stream, so the next query reconnects instead
/// of reading a stale frame.
pub(crate) struct TcpSession {
    stream: Connection,
}

impl TcpSession {
    pub(crate) fn open(
        host: &str,
        port: u16,
        tag: Option<&str>,
        options: Option<&SocketOptions>,
        timeout: Duration,
        local: bool,
    ) -> Result<Self, String> {
        let deadline = Instant::now() + timeout;
        let stream = connect(host, port, tag, options, deadline, local)?;
        Ok(Self { stream })
    }

    pub(crate) fn exchange(&mut self, query: &[u8], timeout: Duration) -> Result<Vec<u8>, String> {
        let deadline = Instant::now() + timeout;
        self.stream
            .set_read_timeout(Some(timeout))
            .map_err(|error| format!("dns stream timeout: {error}"))?;
        self.stream
            .set_write_timeout(Some(timeout))
            .map_err(|error| format!("dns stream write timeout: {error}"))?;
        write_frame(&mut self.stream, query)?;
        let reply = read_frame(&mut self.stream)?;
        if Instant::now() >= deadline {
            return Err("dns deadline".to_owned());
        }
        Ok(reply)
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn tls(
    host: &str,
    port: u16,
    query: &[u8],
    tag: Option<&str>,
    options: Option<&SocketOptions>,
    timeout: Duration,
    local: bool,
) -> Result<Vec<u8>, String> {
    tls_named(host, host, port, query, tag, options, timeout, local)
}

/// A TLS resolver query dialled at `host` but authenticated as `server_name`, so an
/// address-literal bootstrap can present the resolver's own name instead of its IP.
#[allow(clippy::too_many_arguments)]
pub(crate) fn tls_named(
    host: &str,
    server_name: &str,
    port: u16,
    query: &[u8],
    tag: Option<&str>,
    options: Option<&SocketOptions>,
    timeout: Duration,
    local: bool,
) -> Result<Vec<u8>, String> {
    let deadline = Instant::now() + timeout;
    let stream = Timed::new(
        connect(host, port, tag, options, deadline, local)?,
        deadline,
    );
    let config = std::sync::Arc::new(ferrox_core::tls::TlsConfig {
        server_name: server_name.to_owned(),
        alpn: Vec::new().into(),
        roots: crate::quic::system_roots(),
        cert_pins: std::sync::Arc::default(),
        verify_names: std::sync::Arc::default(),
        pins: ferrox_core::foxy::pin::Pins::default(),
        cipher_suites: std::sync::Arc::default(),
        curves: std::sync::Arc::default(),
        insecure: false,
        resumption: true,
        fingerprint: None,
        ech_config_list: None,
        websocket: false,
        master_key_log: None,
        client_cert: None,
        client_random: None,
        padding: None,
        ..Default::default()
    });
    let mut stream = ferrox_core::tls::RustlsProvider::connect(&config, stream)
        .map_err(|error| format!("dns tls: {error}"))?;
    stream
        .handshake()
        .map_err(|error| format!("dns tls handshake: {error}"))?;
    write_frame(&mut stream, query)?;
    let reply = read_frame(&mut stream)?;
    if Instant::now() >= deadline {
        return Err("dns deadline".to_owned());
    }
    Ok(reply)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn doh(
    host: &str,
    port: u16,
    path: &str,
    cleartext: bool,
    query: &[u8],
    tag: Option<&str>,
    options: Option<&SocketOptions>,
    timeout: Duration,
    local: bool,
) -> Result<Vec<u8>, String> {
    doh_named(
        host, host, port, path, cleartext, query, tag, options, timeout, local,
    )
}

/// A `DoH` query dialled at `host` but authenticated and addressed as `server_name`, so an
/// address-literal bootstrap can present the resolver's own name instead of its IP.
#[allow(clippy::too_many_arguments)]
pub(crate) fn doh_named(
    host: &str,
    server_name: &str,
    port: u16,
    path: &str,
    cleartext: bool,
    query: &[u8],
    tag: Option<&str>,
    options: Option<&SocketOptions>,
    timeout: Duration,
    local: bool,
) -> Result<Vec<u8>, String> {
    let default_port = if cleartext { 80 } else { 443 };
    let authority = doh_authority(server_name, port, default_port);
    let scheme = if cleartext { "http" } else { "https" };
    let deadline = Instant::now() + timeout;
    let stream = connect(host, port, tag, options, deadline, local)?;
    if cleartext {
        return exchange(
            Timed::new(stream, deadline),
            &authority,
            scheme,
            path,
            query,
            deadline,
        );
    }
    let config = std::sync::Arc::new(ferrox_core::tls::TlsConfig {
        server_name: server_name.to_owned(),
        alpn: vec![b"h2".to_vec()].into(),
        roots: crate::quic::system_roots(),
        cert_pins: std::sync::Arc::default(),
        verify_names: std::sync::Arc::default(),
        pins: ferrox_core::foxy::pin::Pins::default(),
        cipher_suites: std::sync::Arc::default(),
        curves: std::sync::Arc::default(),
        insecure: false,
        resumption: true,
        fingerprint: None,
        ech_config_list: None,
        websocket: false,
        master_key_log: None,
        client_cert: None,
        client_random: None,
        padding: None,
        ..Default::default()
    });
    let mut tls = ferrox_core::tls::RustlsProvider::connect(&config, Timed::new(stream, deadline))
        .map_err(|error| format!("dns doh tls: {error}"))?;
    tls.handshake()
        .map_err(|error| format!("dns doh handshake: {error}"))?;
    exchange(Unbounded(tls), &authority, scheme, path, query, deadline)
}

/// One TLS-authenticated HTTP/2 resolver connection a worker keeps across
/// queries. A protocol or timeout error closes it; the next query reconnects.
pub(crate) struct DohTlsSession {
    inner: H2Session<Unbounded<ferrox_core::tls::RustlsProvider<Timed>>>,
    deadline: Arc<Mutex<Instant>>,
}

impl DohTlsSession {
    pub(crate) fn open(
        host: &str,
        port: u16,
        path: &str,
        tls: Option<&ferrox_core::tls::TlsConfig>,
        timeout: Duration,
    ) -> Result<Self, String> {
        let authority = doh_authority(host, port, 443);
        let deadline = Instant::now() + timeout;
        let stream = connect(host, port, None, None, deadline, true)?;
        let config = match tls {
            Some(tls) => {
                let mut tls = tls.clone();
                if tls.alpn.is_empty() {
                    tls.alpn = vec![b"h2".to_vec()].into();
                }
                std::sync::Arc::new(tls)
            }
            None => std::sync::Arc::new(ferrox_core::tls::TlsConfig {
                server_name: host.to_owned(),
                alpn: vec![b"h2".to_vec()].into(),
                roots: crate::quic::system_roots(),
                resumption: true,
                ..Default::default()
            }),
        };
        let (stream, shared) = Timed::shared(stream, deadline);
        let mut tls = ferrox_core::tls::RustlsProvider::connect(&config, stream)
            .map_err(|error| format!("dns doh tls: {error}"))?;
        tls.handshake()
            .map_err(|error| format!("dns doh handshake: {error}"))?;
        let inner = H2Session::open(Unbounded(tls), &authority, "https", path, deadline)?;
        Ok(Self {
            inner,
            deadline: shared,
        })
    }

    pub(crate) fn exchange_status(
        &mut self,
        query: &[u8],
        timeout: Duration,
    ) -> Result<(u16, Vec<u8>), String> {
        let deadline = Instant::now() + timeout;
        *self.deadline.lock().unwrap() = deadline;
        self.inner.exchange_status(query, deadline)
    }

    #[must_use]
    pub(crate) fn reusable(&self) -> bool {
        self.inner.reusable()
    }
}

pub(crate) fn doq(
    host: &str,
    port: u16,
    query: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>, String> {
    let (socket, peer, local) =
        crate::quic::udp_to_server(host, port).ok_or_else(|| "dns doq: no route".to_owned())?;
    let socket = crate::quic::Datagram::plain(socket);
    let roots = crate::quic::system_roots();
    let mut scid = [0u8; 16];
    crate::entropy::fill(&mut scid).ok_or_else(|| "dns doq: no randomness".to_owned())?;
    let cid = quiche::ConnectionId::from_ref(&scid);
    let mut config = crate::quic::quiche_config_alpn(&roots, None, &[b"doq"])
        .ok_or_else(|| "dns doq: no trust roots".to_owned())?;
    let mut conn = quiche::connect_with_buffer_factory::<crate::quic::BytesBufFactory>(
        Some(host),
        &cid,
        local,
        peer,
        &mut config,
    )
    .map_err(|error| format!("dns doq connect: {error}"))?;
    crate::quic::drive_handshake_by(&mut conn, &socket, local, timeout)
        .ok_or_else(|| "dns doq handshake".to_owned())?;
    let deadline = Instant::now() + timeout;
    let mut framed = Vec::with_capacity(2 + query.len());
    framed.extend_from_slice(&(query.len() as u16).to_be_bytes());
    framed.extend_from_slice(query);
    if !crate::quic::stream_send_all(&mut conn, &socket, 0, &framed, true, deadline) {
        return Err("dns doq send".to_owned());
    }
    let head = crate::quic::stream_recv_exact(&mut conn, &socket, local, 0, 2, deadline)
        .ok_or_else(|| "dns doq length".to_owned())?;
    let length = usize::from(u16::from_be_bytes([head[0], head[1]]));
    if length > ferrox_core::dns::MESSAGE_MAX {
        return Err("dns doq answer over the message bound".to_owned());
    }
    crate::quic::stream_recv_exact(&mut conn, &socket, local, 0, length, deadline)
        .ok_or_else(|| "dns doq answer".to_owned())
}

fn connect(
    host: &str,
    port: u16,
    tag: Option<&str>,
    options: Option<&SocketOptions>,
    deadline: Instant,
    local: bool,
) -> Result<Connection, String> {
    let left = |deadline: Instant| {
        deadline
            .saturating_duration_since(Instant::now())
            .max(std::time::Duration::from_millis(1))
    };
    let deadline = crate::dnsapp::system_deadline().map_or(deadline, |system| deadline.min(system));
    let timeout = left(deadline);
    if !local {
        match crate::proxy::dns_stream(host, port, tag, timeout) {
            Ok(Some(stream)) => return Ok(stream),
            Ok(None) => {}
            Err(error) => return Err(error),
        }
    }
    let timeout = left(deadline);
    let dial = if crate::dnsapp::installed().is_some() && !crate::dnsapp::in_lookup() {
        dial_host_checked(host).ok_or_else(|| {
            format!("dns server {host} has no bootstrap peer or hosts pin; refusing the system resolver for it")
        })?
    } else {
        dial_host(host)
    };
    crate::tun_route::force_underlay();
    let stream = crate::dnsapp::with_system_deadline(deadline, || {
        crate::sockopt::connect(options, &dial, port, timeout)
    })?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|error| format!("dns stream timeout: {error}"))?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|error| format!("dns stream write timeout: {error}"))?;
    Ok(Connection::Tcp(stream))
}

/// Dial a configured resolver's name at a well-known address: its own lookup
/// must not ride the system resolver a hijacked network answers with a private
/// address. The name still authenticates the TLS transport above.
fn dial_host(host: &str) -> Cow<'_, str> {
    dial_host_checked(host).unwrap_or(Cow::Borrowed(host))
}

/// Fail-closed twin: a public resolver hostname with an installed resolver configured must reach a bootstrap peer, never fall back to the system stub (which would leak the name and could poison the resolver address). Returns `None` exactly when the borrowed fallback would have been taken for a public name.
fn dial_host_checked(host: &str) -> Option<Cow<'_, str>> {
    if host.parse::<std::net::IpAddr>().is_ok() || !crate::proxy::is_public_hostname(host) {
        return Some(Cow::Borrowed(host));
    }
    if let Some(ip) = crate::dnsapp::bootstrap_peer(host) {
        return Some(Cow::Owned(ip.to_string()));
    }
    // An operator hosts pin is the resolution: return its first address (pins stand even when private) instead of failing closed behind a bootstrap miss. Pin-only lookup is cycle-safe when nested.
    if let Some(ip) = crate::dnsapp::installed()
        .and_then(|resolver| resolver.hosts_ips(host))
        .and_then(|ips| ips.into_iter().next())
    {
        return Some(Cow::Owned(ip.to_string()));
    }
    crate::dnsapp::Resolver::bootstrap_lookup(host)
        .and_then(|(ips, _)| ips.into_iter().find(|ip| crate::proxy::is_global_ip(*ip)))
        .map(|ip| Cow::Owned(ip.to_string()))
}

fn write_frame(stream: &mut impl Write, query: &[u8]) -> Result<(), String> {
    stream
        .write_all(&(query.len() as u16).to_be_bytes())
        .and_then(|()| stream.write_all(query))
        .map_err(|error| format!("dns stream send: {error}"))
}

fn read_frame(stream: &mut impl Read) -> Result<Vec<u8>, String> {
    let mut head = [0u8; 2];
    stream
        .read_exact(&mut head)
        .map_err(|error| format!("dns stream length: {error}"))?;
    let length = usize::from(u16::from_be_bytes(head));
    if length > ferrox_core::dns::MESSAGE_MAX {
        return Err("dns answer over the message bound".to_owned());
    }
    let mut body = vec![0u8; length];
    stream
        .read_exact(&mut body)
        .map_err(|error| format!("dns stream answer: {error}"))?;
    Ok(body)
}

/// Arm a stream's next read with the time left before the exchange deadline.
trait ReadDeadline {
    fn arm(&mut self, remaining: Duration) -> std::io::Result<()>;
}

impl ReadDeadline for Connection {
    fn arm(&mut self, remaining: Duration) -> std::io::Result<()> {
        self.set_read_timeout(Some(remaining))
    }
}

/// A stream whose transport has no settable read timeout; the exchange still checks the deadline between reads.
struct Unbounded<S>(S);

impl<S> ReadDeadline for Unbounded<S> {
    fn arm(&mut self, _remaining: Duration) -> std::io::Result<()> {
        Ok(())
    }
}

impl<S: Read> Read for Unbounded<S> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.0.read(buf)
    }
}

impl<S: Write> Write for Unbounded<S> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

struct Bounded<S> {
    inner: S,
    deadline: Instant,
    expired: bool,
}

impl<S: Read + ReadDeadline> Read for Bounded<S> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            self.expired = true;
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "dns doh deadline",
            ));
        }
        self.inner.arm(left)?;
        match self.inner.read(buf) {
            Ok(read) => Ok(read),
            Err(error) => {
                if error.kind() == std::io::ErrorKind::TimedOut {
                    self.expired = true;
                }
                Err(error)
            }
        }
    }
}

impl<S: Write> Write for Bounded<S> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.inner.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

fn decimal_len(mut value: usize) -> usize {
    let mut len = 1;
    while value >= 10 {
        value /= 10;
        len += 1;
    }
    len
}

fn decimal(buffer: &mut [u8; 20], mut value: usize) -> &str {
    const PAIRS: &[u8; 200] = b"0001020304050607080910111213141516171819\
2021222324252627282930313233343536373839\
4041424344454647484950515253545556575859\
6061626364656667686970717273747576777879\
8081828384858687888990919293949596979899";
    let mut at = buffer.len();
    while value >= 100 {
        let pair = (value % 100) * 2;
        at -= 2;
        buffer[at] = PAIRS[pair];
        buffer[at + 1] = PAIRS[pair + 1];
        value /= 100;
    }
    if value >= 10 {
        let pair = value * 2;
        at -= 2;
        buffer[at] = PAIRS[pair];
        buffer[at + 1] = PAIRS[pair + 1];
    } else {
        at -= 1;
        buffer[at] = b'0' + value as u8;
    }
    std::str::from_utf8(&buffer[at..]).expect("decimal digits are ascii")
}

fn doh_authority(host: &str, port: u16, default_port: u16) -> String {
    let bracketed = host.contains(':') && !host.starts_with('[');
    let suffix = if port == default_port {
        0
    } else {
        1 + decimal_len(usize::from(port))
    };
    let mut out = String::with_capacity(host.len() + bracketed as usize * 2 + suffix);
    if bracketed {
        out.push('[');
    }
    out.push_str(host);
    if bracketed {
        out.push(']');
    }
    if port != default_port {
        out.push(':');
        let mut digits = [0u8; 20];
        out.push_str(decimal(&mut digits, usize::from(port)));
    }
    out
}

fn send_preface(stream: &mut impl Write) -> Result<(), String> {
    const ENABLE_PUSH_OFF: [u8; 6] = [0, 2, 0, 0, 0, 0];
    stream
        .write_all(crate::h2::MAGIC)
        .map_err(|error| format!("dns doh preface: {error}"))?;
    frame(stream, T_SETTINGS, 0, 0, &ENABLE_PUSH_OFF)?;
    stream
        .flush()
        .map_err(|error| format!("dns doh flush: {error}"))
}

fn send_request(
    stream: &mut impl Write,
    authority: &str,
    scheme: &str,
    path: &str,
    query: &[u8],
    id: u32,
) -> Result<(), String> {
    let path = if path.is_empty() { "/" } else { path };
    let mut digits = [0u8; 20];
    let length = decimal(&mut digits, query.len());
    let headers = [
        (":method", "POST"),
        (":scheme", scheme),
        (":path", path),
        (":authority", authority),
        ("content-type", "application/dns-message"),
        ("accept", "application/dns-message"),
        ("content-length", length),
    ];
    frame(
        stream,
        T_HEADERS,
        F_END_HEADERS,
        id,
        &block_encode(&headers),
    )?;
    frame(stream, T_DATA, F_END, id, query)?;
    stream
        .flush()
        .map_err(|error| format!("dns doh flush: {error}"))
}

fn read_doh_frame<S: Read + ReadDeadline>(
    stream: &mut Bounded<S>,
) -> Result<(u8, u8, Vec<u8>, u32), String> {
    let Some((len, kind, flags, id)) = read_head_bounded(stream) else {
        return Err(if stream.expired {
            "dns doh deadline".to_owned()
        } else {
            "dns doh closed".to_owned()
        });
    };
    if len > H2_FRAME_MAX {
        return Err("dns doh frame over the frame bound".to_owned());
    }
    let mut payload = vec![0u8; len];
    if let Err(error) = stream.read_exact(&mut payload) {
        return Err(if stream.expired {
            "dns doh deadline".to_owned()
        } else {
            format!("dns doh read: {error}")
        });
    }
    Ok((kind, flags, payload, id))
}

/// A connection that re-arms its socket timeout from one absolute deadline before every read and write, so a TLS handshake and the exchange behind it cannot each spend the whole budget.
struct Timed {
    inner: Connection,
    deadline: Arc<Mutex<Instant>>,
}

impl Timed {
    fn new(inner: Connection, deadline: Instant) -> Self {
        Self {
            inner,
            deadline: Arc::new(Mutex::new(deadline)),
        }
    }

    fn shared(inner: Connection, deadline: Instant) -> (Self, Arc<Mutex<Instant>>) {
        let shared = Arc::new(Mutex::new(deadline));
        (
            Self {
                inner,
                deadline: Arc::clone(&shared),
            },
            shared,
        )
    }

    fn set_deadline(&self, deadline: Instant) {
        *self.deadline.lock().unwrap() = deadline;
    }

    fn left(&self) -> std::io::Result<Duration> {
        let deadline = *self.deadline.lock().unwrap();
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "dns deadline",
            ));
        }
        Ok(left)
    }
}

impl Read for Timed {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.inner.set_read_timeout(Some(self.left()?))?;
        self.inner.read(buf)
    }
}

impl Write for Timed {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.inner.set_write_timeout(Some(self.left()?))?;
        self.inner.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.set_write_timeout(Some(self.left()?))?;
        self.inner.flush()
    }
}

impl ReadDeadline for Timed {
    fn arm(&mut self, remaining: Duration) -> std::io::Result<()> {
        self.set_deadline(Instant::now() + remaining);
        Ok(())
    }
}

fn exchange(
    stream: impl Read + Write + ReadDeadline,
    authority: &str,
    scheme: &str,
    path: &str,
    query: &[u8],
    deadline: Instant,
) -> Result<Vec<u8>, String> {
    let mut session = H2Session::open(stream, authority, scheme, path, deadline)?;
    session.exchange(query, deadline)
}

/// One HTTP/2 connection reused by every DNS query a worker sends. The HPACK
/// decoder and the odd stream ids move with the connection; a protocol or
/// timeout error closes it so the next query opens a fresh connection instead
/// of reading a stale frame.
struct H2Session<S> {
    stream: Bounded<S>,
    decoder: Decoder,
    next_id: u32,
    goaway: u32,
    authority: String,
    scheme: String,
    path: String,
    open: bool,
}

impl<S: Read + Write + ReadDeadline> H2Session<S> {
    pub(crate) fn open(
        stream: S,
        authority: &str,
        scheme: &str,
        path: &str,
        deadline: Instant,
    ) -> Result<Self, String> {
        let mut stream = Bounded {
            inner: stream,
            deadline,
            expired: false,
        };
        send_preface(&mut stream)?;
        Ok(Self {
            stream,
            decoder: Decoder::default(),
            next_id: 1,
            goaway: u32::MAX,
            authority: authority.to_owned(),
            scheme: scheme.to_owned(),
            path: path.to_owned(),
            open: true,
        })
    }

    #[must_use]
    pub(crate) fn reusable(&self) -> bool {
        self.open
    }

    pub(crate) fn exchange(&mut self, query: &[u8], deadline: Instant) -> Result<Vec<u8>, String> {
        let (status, body) = self.exchange_status(query, deadline)?;
        if status == 200 {
            Ok(body)
        } else {
            Err(format!("dns doh answered {status}"))
        }
    }

    pub(crate) fn exchange_status(
        &mut self,
        query: &[u8],
        deadline: Instant,
    ) -> Result<(u16, Vec<u8>), String> {
        if !self.open || self.next_id > 0x7fff_ffff {
            self.open = false;
            return Err("dns doh session closed".to_owned());
        }
        if self.next_id > self.goaway {
            self.open = false;
            return Err("dns doh goaway excludes the query stream".to_owned());
        }
        self.stream.deadline = deadline;
        self.stream.expired = false;
        let result = self.exchange_inner(query, deadline);
        if result.is_err() {
            self.open = false;
        }
        result
    }

    fn exchange_inner(
        &mut self,
        query: &[u8],
        deadline: Instant,
    ) -> Result<(u16, Vec<u8>), String> {
        let id = self.next_id;
        self.next_id = id.saturating_add(2);
        send_request(
            &mut self.stream,
            &self.authority,
            &self.scheme,
            &self.path,
            query,
            id,
        )?;
        let mut block = Vec::new();
        let mut body = Vec::new();
        let mut status: Option<Result<u16, ()>> = None;
        let mut headers_open = false;
        let mut end_stream = false;
        loop {
            if Instant::now() >= deadline {
                return Err("dns doh deadline".to_owned());
            }
            let (kind, flags, payload, frame_id) = read_doh_frame(&mut self.stream)?;
            match kind {
                T_SETTINGS => {
                    if flags & F_ACK == 0 {
                        frame(&mut self.stream, T_SETTINGS, F_ACK, 0, &[])?;
                    }
                }
                T_PING => {
                    if flags & F_ACK == 0 {
                        frame(&mut self.stream, T_PING, F_ACK, 0, &payload)?;
                    }
                }
                T_HEADERS | T_CONT => {
                    if frame_id != id {
                        return Err(format!("dns doh unexpected stream {frame_id}"));
                    }
                    let payload = if kind == T_HEADERS {
                        unframe(flags, &payload, true)?
                    } else {
                        &payload
                    };
                    if block.len() + payload.len() > ferrox_core::dns::MESSAGE_MAX {
                        return Err("dns doh headers over the message bound".to_owned());
                    }
                    block.extend_from_slice(payload);
                    if flags & F_END_HEADERS != 0 {
                        if let Some(found) = headers_status(&mut self.decoder, &block)? {
                            status = Some(found);
                        }
                        block.clear();
                        headers_open = false;
                    } else {
                        headers_open = true;
                    }
                    if kind == T_HEADERS && flags & F_END != 0 {
                        end_stream = true;
                    }
                    if end_stream && !headers_open {
                        break;
                    }
                }
                T_DATA => {
                    if frame_id != id {
                        return Err(format!("dns doh unexpected stream {frame_id}"));
                    }
                    let payload = unframe(flags, &payload, false)?;
                    if body.len() + payload.len() > ferrox_core::dns::MESSAGE_MAX {
                        return Err("dns doh answer over the message bound".to_owned());
                    }
                    body.extend_from_slice(payload);
                    if flags & F_END != 0 {
                        end_stream = true;
                    }
                    if end_stream && !headers_open {
                        break;
                    }
                }
                T_RST => {
                    if frame_id != id {
                        return Err(format!("dns doh unexpected stream {frame_id}"));
                    }
                    return Err("dns doh stream reset".to_owned());
                }
                0x05 => return Err("dns doh server push is refused".to_owned()),
                T_GOAWAY => {
                    let last = goaway_last(&payload);
                    self.goaway = self.goaway.min(last);
                    if last < id {
                        return Err("dns doh goaway excludes the query stream".to_owned());
                    }
                }
                _ => {}
            }
        }
        if Instant::now() >= deadline {
            return Err("dns doh deadline".to_owned());
        }
        Ok((parse_status(status)?, body))
    }
}

fn parse_status(status: Option<Result<u16, ()>>) -> Result<u16, String> {
    match status {
        Some(Ok(status)) => Ok(status),
        Some(Err(())) => Err("dns doh answered an invalid status".to_owned()),
        None => Err("dns doh answered no status".to_owned()),
    }
}

fn goaway_last(payload: &[u8]) -> u32 {
    payload.get(..4).map_or(0, |bytes| {
        u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) & 0x7fff_ffff
    })
}

fn headers_status(decoder: &mut Decoder, block: &[u8]) -> Result<Option<Result<u16, ()>>, String> {
    let mut status = None;
    decoder
        .decode(block, &mut |name, value| {
            if name == b":status" {
                status = Some(parse_status_value(value));
            }
        })
        .ok_or_else(|| "dns doh headers".to_owned())?;
    Ok(status)
}

fn parse_status_value(value: &[u8]) -> Result<u16, ()> {
    std::str::from_utf8(value)
        .map_err(|_| ())?
        .parse::<u16>()
        .map_err(|_| ())
}

/// The payload without the padding and priority fields a frame's flags announce, so a valid
/// padded answer is decoded rather than handed to the DNS reader as damaged bytes.
fn unframe(flags: u8, payload: &[u8], priority: bool) -> Result<&[u8], String> {
    let mut body = payload;
    if flags & F_PADDED != 0 {
        let Some((&padding, rest)) = body.split_first() else {
            return Err("dns doh padded frame is empty".to_owned());
        };
        let padding = usize::from(padding);
        if padding > rest.len() {
            return Err("dns doh padding overruns its frame".to_owned());
        }
        body = &rest[..rest.len() - padding];
    }
    if priority && flags & F_PRIORITY != 0 {
        if body.len() < 5 {
            return Err("dns doh priority field is short".to_owned());
        }
        body = &body[5..];
    }
    Ok(body)
}

fn frame(stream: &mut impl Write, kind: u8, flags: u8, id: u32, body: &[u8]) -> Result<(), String> {
    stream
        .write_all(&frame_head(body.len(), kind, flags, id))
        .and_then(|()| stream.write_all(body))
        .map_err(|error| format!("dns doh write: {error}"))
}

#[cfg(test)]
mod tests {
    use super::{
        H2Session, TcpSession, UdpSession, dial_host, doh_authority, exchange, read_frame,
    };
    use crate::h2::{
        F_END, F_END_HEADERS, F_PADDED, T_CONT, T_DATA, T_GOAWAY, T_HEADERS, T_SETTINGS,
        block_encode, frame_head,
    };
    use std::io::{Cursor, Read, Write};
    use std::net::{TcpListener, UdpSocket};
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    fn h2_response_status(id: u32, code: &str, body: &[u8]) -> Vec<u8> {
        let status = block_encode(&[(":status", code)]);
        let mut wire = Vec::new();
        wire.extend_from_slice(&frame_head(status.len(), T_HEADERS, F_END_HEADERS, id));
        wire.extend_from_slice(&status);
        wire.extend_from_slice(&frame_head(body.len(), T_DATA, F_END, id));
        wire.extend_from_slice(body);
        wire
    }

    fn h2_response(id: u32, body: &[u8]) -> Vec<u8> {
        h2_response_status(id, "200", body)
    }

    #[test]
    fn a_non_200_answer_keeps_the_session_for_the_next_query() {
        let mut wire = Vec::new();
        wire.extend_from_slice(&frame_head(0, T_SETTINGS, 0, 0));
        wire.extend_from_slice(&h2_response_status(1, "500", b"boom"));
        wire.extend_from_slice(&h2_response(3, b"two"));
        let deadline = Instant::now() + Duration::from_secs(1);
        let mut session = H2Session::open(
            Wire {
                read: Cursor::new(wire),
            },
            "dns.example",
            "https",
            "/dns-query",
            deadline,
        )
        .expect("the h2 session opens");
        let error = session
            .exchange(b"q1", deadline)
            .expect_err("a 500 is refused as an answer");
        assert!(error.contains("500"), "{error}");
        assert!(session.reusable(), "an http status is not a broken session");
        assert_eq!(
            session.exchange(b"q2", deadline).expect("the next answer"),
            b"two"
        );
    }

    #[test]
    fn a_goaway_that_keeps_the_query_stream_stops_the_next_one() {
        let status = block_encode(&[(":status", "200")]);
        let body = b"answer";
        let mut wire = Vec::new();
        wire.extend_from_slice(&frame_head(0, T_SETTINGS, 0, 0));
        wire.extend_from_slice(&frame_head(status.len(), T_HEADERS, F_END_HEADERS, 1));
        wire.extend_from_slice(&status);
        wire.extend_from_slice(&frame_head(4, T_GOAWAY, 0, 0));
        wire.extend_from_slice(&1u32.to_be_bytes());
        wire.extend_from_slice(&frame_head(body.len(), T_DATA, F_END, 1));
        wire.extend_from_slice(body);
        let deadline = Instant::now() + Duration::from_secs(1);
        let mut session = H2Session::open(
            Wire {
                read: Cursor::new(wire),
            },
            "dns.example",
            "https",
            "/dns-query",
            deadline,
        )
        .expect("the h2 session opens");
        assert_eq!(session.exchange(b"q1", deadline).expect("the answer"), body);
        let error = session
            .exchange(b"q2", deadline)
            .expect_err("the drained session refuses a new stream");
        assert!(error.contains("goaway"), "{error}");
        assert!(!session.reusable(), "a drained session is replaced");
    }

    #[test]
    fn a_trailer_keeps_the_status_the_headers_set() {
        let status = block_encode(&[(":status", "200")]);
        let trailer = block_encode(&[("x-trailer", "done")]);
        let mut wire = Vec::new();
        wire.extend_from_slice(&frame_head(0, T_SETTINGS, 0, 0));
        wire.extend_from_slice(&frame_head(status.len(), T_HEADERS, F_END_HEADERS, 1));
        wire.extend_from_slice(&status);
        wire.extend_from_slice(&frame_head(6, T_DATA, 0, 1));
        wire.extend_from_slice(b"answer");
        wire.extend_from_slice(&frame_head(
            trailer.len(),
            T_HEADERS,
            F_END_HEADERS | F_END,
            1,
        ));
        wire.extend_from_slice(&trailer);
        let body = exchange(
            Wire {
                read: Cursor::new(wire),
            },
            "dns.example",
            "https",
            "/dns-query",
            b"query",
            Instant::now() + Duration::from_secs(1),
        )
        .expect("trailers do not erase the status");
        assert_eq!(body, b"answer");
    }

    #[test]
    fn one_h2_session_carries_two_queries_on_two_streams() {
        let mut wire = Vec::new();
        wire.extend_from_slice(&frame_head(0, T_SETTINGS, 0, 0));
        wire.extend_from_slice(&h2_response(1, b"one"));
        wire.extend_from_slice(&h2_response(3, b"two"));
        let deadline = Instant::now() + Duration::from_secs(1);
        let mut session = H2Session::open(
            Wire {
                read: Cursor::new(wire),
            },
            "dns.example",
            "https",
            "/dns-query",
            deadline,
        )
        .expect("the h2 session opens");
        assert_eq!(
            session.exchange(b"q1", deadline).expect("the first answer"),
            b"one"
        );
        assert!(session.reusable(), "a clean exchange keeps the session");
        assert_eq!(
            session
                .exchange(b"q2", deadline)
                .expect("the second answer"),
            b"two"
        );
    }

    #[test]
    fn an_h2_answer_for_another_stream_closes_the_session() {
        let mut wire = Vec::new();
        wire.extend_from_slice(&h2_response(3, b"wrong"));
        let deadline = Instant::now() + Duration::from_secs(1);
        let mut session = H2Session::open(
            Wire {
                read: Cursor::new(wire),
            },
            "dns.example",
            "https",
            "/dns-query",
            deadline,
        )
        .expect("the h2 session opens");
        assert!(
            session
                .exchange(b"q1", deadline)
                .expect_err("the mismatched stream is refused")
                .contains("unexpected stream")
        );
        assert!(!session.reusable(), "the mismatched stream closes it");
        assert_eq!(
            session
                .exchange(b"q2", deadline)
                .expect_err("a closed session refuses"),
            "dns doh session closed"
        );
    }

    #[test]
    fn one_tcp_session_reuses_one_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("the tcp listener binds");
        let port = listener.local_addr().expect("the tcp address").port();
        let (accepted, first) = mpsc::channel();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("the tcp accept");
            accepted.send(()).expect("the accept is observed");
            for answer in [b"one".as_slice(), b"two".as_slice()] {
                let mut head = [0u8; 2];
                stream.read_exact(&mut head).expect("the query length");
                let length = usize::from(u16::from_be_bytes(head));
                let mut query = vec![0u8; length];
                stream.read_exact(&mut query).expect("the query");
                stream
                    .write_all(&(answer.len() as u16).to_be_bytes())
                    .expect("the answer length");
                stream.write_all(answer).expect("the answer");
            }
        });
        let mut session =
            TcpSession::open("127.0.0.1", port, None, None, Duration::from_secs(2), true)
                .expect("the tcp session opens");
        first
            .recv_timeout(Duration::from_secs(2))
            .expect("the server accepts");
        assert_eq!(
            session
                .exchange(b"q1", Duration::from_secs(2))
                .expect("the first answer"),
            b"one"
        );
        assert_eq!(
            session
                .exchange(b"q2", Duration::from_secs(2))
                .expect("the second answer"),
            b"two"
        );
        server.join().expect("the server finishes");
    }

    #[test]
    fn one_udp_session_keeps_one_source_port() {
        let server = UdpSocket::bind("127.0.0.1:0").expect("the udp server binds");
        let port = server.local_addr().expect("the udp address").port();
        let server = std::thread::spawn(move || {
            let mut peers = Vec::new();
            for answer in [b"one".as_slice(), b"two".as_slice()] {
                let mut query = [0u8; 64];
                let (read, peer) = server.recv_from(&mut query).expect("the udp query");
                peers.push(peer);
                let mut stale = vec![query[0] ^ 0xff, query[1]];
                stale.extend_from_slice(answer);
                server.send_to(&stale, peer).expect("the stale udp answer");
                server
                    .send_to(&[query[0]], peer)
                    .expect("the short udp answer");
                let mut reply = vec![query[0], query[1]];
                reply.extend_from_slice(answer);
                server.send_to(&reply, peer).expect("the udp answer");
                assert!(read > 1, "the query carries an id");
            }
            peers
        });
        let mut session = UdpSession::open("127.0.0.1", port, None, Duration::from_secs(2))
            .expect("the udp session opens");
        let first = session
            .exchange(b"q1", Duration::from_secs(2))
            .expect("the first answer");
        assert_eq!(&first[..2], b"q1");
        assert_eq!(&first[2..], b"one");
        let second = session
            .exchange(b"q2", Duration::from_secs(2))
            .expect("the second answer");
        assert_eq!(&second[..2], b"q2");
        assert_eq!(&second[2..], b"two");
        let peers = server.join().expect("the server finishes");
        assert_eq!(peers[0], peers[1], "both queries ride one socket");
    }

    /// The framed answer's room is zeroed once before the read fills it.
    #[test]
    fn a_dns_frame_read_zeroes_its_target_once() {
        let body = b"answer-bytes";
        let mut wire = Vec::new();
        wire.extend_from_slice(&(body.len() as u16).to_be_bytes());
        wire.extend_from_slice(body);
        let mut stream = Cursor::new(wire);
        let (frame, counts) = ferrox_core::alloc_count::measure(|| read_frame(&mut stream));
        assert_eq!(
            frame.expect("the frame"),
            body.as_slice(),
            "the bytes are the frame"
        );
        assert_eq!(
            (counts.zeroed, counts.zeroed_bytes),
            (1, 12),
            "the room is zeroed once: {counts:?}"
        );
    }

    #[test]
    fn a_padded_data_frame_uses_the_h2_limit_before_the_dns_bound() {
        let body = vec![0x5a; 8000];
        let padding = 200usize;
        let mut payload = vec![padding as u8];
        payload.extend_from_slice(&body);
        payload.resize(1 + body.len() + padding, 0);
        let mut wire = Vec::new();
        wire.extend_from_slice(&frame_head(payload.len(), T_DATA, F_PADDED | F_END, 1));
        wire.extend_from_slice(&payload);
        let mut stream = super::Bounded {
            inner: Wire {
                read: Cursor::new(wire),
            },
            deadline: std::time::Instant::now() + std::time::Duration::from_secs(1),
            expired: false,
        };
        let (kind, flags, payload, _) =
            super::read_doh_frame(&mut stream).expect("a frame inside the H2 limit");
        assert_eq!(kind, T_DATA);
        assert_eq!(
            super::unframe(flags, &payload, false)
                .expect("unframes")
                .len(),
            body.len()
        );
    }

    #[test]
    fn a_priority_flag_does_not_apply_to_data() {
        let data = [0, 0, 0, 0, 1, b'd', b'n', b's'];
        assert_eq!(
            super::unframe(crate::h2::F_PRIORITY, &data, false),
            Ok(&data[..])
        );
        let headers = [0, 0, 0, 0, 1, b':', b' ', b'a'];
        assert_eq!(
            super::unframe(crate::h2::F_PRIORITY, &headers, true),
            Ok(&headers[5..])
        );
    }

    struct Wire {
        read: Cursor<Vec<u8>>,
    }

    struct Endless;

    impl Read for Endless {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            buf.fill(0);
            Ok(buf.len())
        }
    }

    impl super::ReadDeadline for Endless {
        fn arm(&mut self, _remaining: std::time::Duration) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Write for Endless {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    struct Trickle;

    impl Read for Trickle {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            std::thread::sleep(std::time::Duration::from_millis(5));
            if buf.is_empty() {
                return Ok(0);
            }
            buf[0] = 0;
            Ok(1)
        }
    }

    impl Write for Trickle {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl super::ReadDeadline for Trickle {
        fn arm(&mut self, _remaining: std::time::Duration) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// A one-byte-per-call reader still stops at the absolute deadline, even inside a frame.
    #[test]
    fn a_trickling_doh_stream_ends_at_the_query_deadline() {
        let started = std::time::Instant::now();
        let answer = exchange(
            Trickle,
            "dns.example",
            "https",
            "/dns-query",
            b"query",
            std::time::Instant::now() + std::time::Duration::from_millis(40),
        );
        assert_eq!(answer, Err("dns doh deadline".to_owned()));
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
    }

    /// A peer that only sends zero stream data frames is refused without stretching the query.
    #[test]
    fn an_endless_doh_stream_is_refused_without_stretching_the_deadline() {
        let started = std::time::Instant::now();
        let answer = exchange(
            Endless,
            "dns.example",
            "https",
            "/dns-query",
            b"query",
            std::time::Instant::now() + std::time::Duration::from_millis(50),
        );
        assert!(
            answer
                .expect_err("the stream is refused")
                .contains("stream"),
            "the zero stream is named"
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
    }

    impl Read for Wire {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.read.read(buf)
        }
    }

    impl super::ReadDeadline for Wire {
        fn arm(&mut self, _remaining: std::time::Duration) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Write for Wire {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Each `DoH` frame body zeroes its room once before the read fills it.
    #[test]
    fn a_doh_frame_read_zeroes_each_target_once() {
        let settings = [0u8, 3, 0, 0, 0, 100];
        let status = block_encode(&[(":status", "200")]);
        let body = b"answer-bytes";
        let mut wire = Vec::new();
        wire.extend_from_slice(&frame_head(settings.len(), T_SETTINGS, 0, 0));
        wire.extend_from_slice(&settings);
        wire.extend_from_slice(&frame_head(status.len(), T_HEADERS, F_END_HEADERS, 1));
        wire.extend_from_slice(&status);
        wire.extend_from_slice(&frame_head(body.len(), T_DATA, F_END, 1));
        wire.extend_from_slice(body);
        let expected_zeroed = settings.len() + status.len() + body.len();
        let (answer, counts) = ferrox_core::alloc_count::measure(|| {
            exchange(
                Wire {
                    read: Cursor::new(wire),
                },
                "dns.example",
                "https",
                "/dns-query",
                b"query",
                std::time::Instant::now() + std::time::Duration::from_secs(1),
            )
        });
        assert_eq!(
            answer.expect("the answer").as_slice(),
            body,
            "the body is the answer"
        );
        assert_eq!(
            (counts.zeroed, counts.zeroed_bytes),
            (3, expected_zeroed),
            "each frame body is zeroed once: {counts:?}"
        );
    }

    #[test]
    fn an_ipv6_authority_is_bracketed() {
        assert_eq!(doh_authority("::1", 443, 443), "[::1]");
        assert_eq!(doh_authority("::1", 8443, 443), "[::1]:8443");
        assert_eq!(doh_authority("dns.example", 8443, 443), "dns.example:8443");
        assert_eq!(doh_authority("[::1]", 443, 443), "[::1]");
    }

    #[test]
    fn an_end_stream_waits_for_trailing_headers_to_decode() {
        let status = block_encode(&[(":status", "200")]);
        let mut wire = Vec::new();
        wire.extend_from_slice(&frame_head(status.len(), T_HEADERS, F_END_HEADERS, 1));
        wire.extend_from_slice(&status);
        wire.extend_from_slice(&frame_head(4, T_DATA, 0, 1));
        wire.extend_from_slice(b"body");
        wire.extend_from_slice(&frame_head(0, T_HEADERS, F_END, 1));
        wire.extend_from_slice(&frame_head(1, T_CONT, F_END_HEADERS, 1));
        wire.extend_from_slice(&[0xff]);
        let error = exchange(
            Wire {
                read: Cursor::new(wire),
            },
            "dns.example",
            "https",
            "/dns-query",
            b"query",
            std::time::Instant::now() + std::time::Duration::from_secs(1),
        )
        .expect_err("the trailing block is decoded before the answer returns");
        assert!(error.contains("headers"), "{error}");
    }

    #[test]
    fn a_continuation_end_bit_does_not_truncate_the_answer() {
        let status = block_encode(&[(":status", "200")]);
        let (head, tail) = status.split_at(1);
        let mut wire = Vec::new();
        wire.extend_from_slice(&frame_head(head.len(), T_HEADERS, 0, 1));
        wire.extend_from_slice(head);
        wire.extend_from_slice(&frame_head(tail.len(), T_CONT, F_END_HEADERS | F_END, 1));
        wire.extend_from_slice(tail);
        wire.extend_from_slice(&frame_head(6, T_DATA, F_END, 1));
        wire.extend_from_slice(b"answer");
        let body = exchange(
            Wire {
                read: Cursor::new(wire),
            },
            "dns.example",
            "https",
            "/dns-query",
            b"query",
            std::time::Instant::now() + std::time::Duration::from_secs(1),
        )
        .expect("the continuation's undefined end bit is ignored");
        assert_eq!(body, b"answer");
    }

    #[test]
    fn a_goaway_that_excludes_the_query_stream_is_refused() {
        let status = block_encode(&[(":status", "200")]);
        let mut wire = Vec::new();
        wire.extend_from_slice(&frame_head(status.len(), T_HEADERS, F_END_HEADERS, 1));
        wire.extend_from_slice(&status);
        wire.extend_from_slice(&frame_head(4, T_GOAWAY, 0, 0));
        wire.extend_from_slice(&0u32.to_be_bytes());
        let answer = exchange(
            Wire {
                read: Cursor::new(wire),
            },
            "dns.example",
            "https",
            "/dns-query",
            b"query",
            std::time::Instant::now() + std::time::Duration::from_secs(1),
        );
        assert!(
            answer.expect_err("goaway refuses").contains("goaway"),
            "the query stream is named"
        );
    }

    #[test]
    fn a_goaway_that_keeps_the_query_stream_still_reads_the_answer() {
        let status = block_encode(&[(":status", "200")]);
        let body = b"answer";
        let mut wire = Vec::new();
        wire.extend_from_slice(&frame_head(status.len(), T_HEADERS, F_END_HEADERS, 1));
        wire.extend_from_slice(&status);
        wire.extend_from_slice(&frame_head(4, T_GOAWAY, 0, 0));
        wire.extend_from_slice(&1u32.to_be_bytes());
        wire.extend_from_slice(&frame_head(body.len(), T_DATA, F_END, 1));
        wire.extend_from_slice(body);
        let answer = exchange(
            Wire {
                read: Cursor::new(wire),
            },
            "dns.example",
            "https",
            "/dns-query",
            b"query",
            std::time::Instant::now() + std::time::Duration::from_secs(1),
        )
        .expect("the query stream survives goaway");
        assert_eq!(answer.as_slice(), &body[..]);
    }

    #[test]
    fn a_known_resolver_name_dials_its_bootstrap_address() {
        let name = "cloudflare-dns.com";
        let peer = crate::dnsapp::bootstrap_peer(name).expect("a bootstrap peer");
        assert_eq!(dial_host(name).as_ref(), peer.to_string().as_str());
        assert_eq!(dial_host("192.0.2.1").as_ref(), "192.0.2.1");
        assert_eq!(dial_host("printer.local").as_ref(), "printer.local");
    }
}

#[cfg(test)]
mod math_order3_cost {
    fn old_authority(host: &str, port: u16, default_port: u16) -> String {
        let host = if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]")
        } else {
            host.to_owned()
        };
        if port == default_port {
            host
        } else {
            format!("{host}:{port}")
        }
    }

    #[inline(never)]
    fn authority_fast(host: &str, port: u16, default_port: u16, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(
                super::doh_authority(std::hint::black_box(host), port, default_port).len(),
            );
        }
        total
    }

    #[inline(never)]
    fn authority_old(host: &str, port: u16, default_port: u16, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total
                .wrapping_add(old_authority(std::hint::black_box(host), port, default_port).len());
        }
        total
    }

    #[inline(never)]
    fn length_fast(value: usize, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let mut digits = [0u8; 20];
            let text = super::decimal(&mut digits, std::hint::black_box(value));
            total = total
                .wrapping_add(text.len())
                .wrapping_add(usize::from(text.as_bytes()[0]));
        }
        total
    }

    #[inline(never)]
    fn length_old(value: usize, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let text = std::hint::black_box(std::hint::black_box(value).to_string());
            total = total
                .wrapping_add(text.len())
                .wrapping_add(usize::from(text.as_bytes()[0]));
        }
        total
    }

    #[test]
    fn the_doh_authority_costs_the_bracketed_host() {
        for (host, port) in [
            ("2001:db8::1", 443u16),
            ("2001:db8::1", 8443),
            ("[2001:db8::1]", 8443),
            ("dns.example", 443),
            ("dns.example", 8443),
        ] {
            assert_eq!(
                super::doh_authority(host, port, 443),
                old_authority(host, port, 443)
            );
        }
        assert_eq!(
            authority_fast("2001:db8::1", 8443, 443, 4),
            authority_old("2001:db8::1", 8443, 443, 4)
        );
    }

    #[test]
    fn the_doh_content_length_costs_the_decimal_write() {
        for value in [0usize, 1, 9, 10, 127, 128, 4096, usize::MAX] {
            let mut digits = [0u8; 20];
            assert_eq!(
                super::decimal(&mut digits, value),
                value.to_string().as_str()
            );
        }
        assert_eq!(length_fast(4096, 4), length_old(4096, 4));
    }
}

#[cfg(test)]
mod math_order6_cost {
    use super::parse_status_value;

    fn old_status(value: &[u8]) -> Result<u16, ()> {
        String::from_utf8_lossy(value)
            .into_owned()
            .parse::<u16>()
            .map_err(|_| ())
    }

    #[inline(never)]
    fn status_old(value: &[u8], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total =
                total.wrapping_add(old_status(std::hint::black_box(value)).map_or(0, usize::from));
        }
        total
    }

    #[inline(never)]
    fn status_fast(value: &[u8], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(
                parse_status_value(std::hint::black_box(value)).map_or(0, usize::from),
            );
        }
        total
    }

    #[test]
    fn the_doh_status_costs_no_string() {
        for value in [
            b"200".as_slice(),
            b"404",
            b"",
            b"20a",
            b" 200",
            b"200 ",
            b"\xff20",
        ] {
            assert_eq!(parse_status_value(value), old_status(value), "{value:?}");
        }
        assert_eq!(status_fast(b"200", 64), status_old(b"200", 64));
    }
}
