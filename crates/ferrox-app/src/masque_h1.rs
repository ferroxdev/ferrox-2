//! CONNECT-IP over HTTP/1.1 (RFC 9484 §4): the request upgrades a `GET` with
//! the `connect-ip` token, and the 101 answer turns the same bytes into the
//! capsule stream the other carriers write.

use std::borrow::Cow;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::time::{Duration, Instant};

use ferrox_core::foxy::{connectip, frames};
use ferrox_core::tls::{TlsConfig, TlsProvider as _};

use crate::httpupgrade::HEAD_LIMIT;
use crate::masque::{self, AUTH_REALM, ServerSpec, Shared, deliver, deliver_owned, withdrawn};
use crate::masque_h2::Deadline;
use crate::wg_stack::{Packet, UdpRoutes};

const HANDSHAKE: Duration = Duration::from_secs(10);
const READ_WAIT: Duration = Duration::from_millis(10);
const READ_ROOM: usize = 16 * 1024;
const QUEUED_CAP: usize = 64;
const CAP: usize = 1 << 20;

trait ReadWrite: Read + Write {}
impl<T: Read + Write> ReadWrite for T {}

struct Wire {
    stream: Box<dyn ReadWrite + Send>,
    pending: Vec<u8>,
    init: usize,
    scanned: usize,
    closed: bool,
    deadline: Deadline,
}

impl Wire {
    /// Read once into the pending buffer's own tail, treating EOF and errors as closure.
    fn fill(&mut self) -> bool {
        // SAFETY: `init` is the first byte no earlier read initialised, and every byte below it is zeroed or was written by a read that kept its length.
        match unsafe {
            crate::proxy::read_into_tail_room(
                &mut self.stream,
                &mut self.pending,
                &mut self.init,
                READ_ROOM,
            )
        } {
            Ok(0) => {
                self.closed = true;
                false
            }
            Ok(_) => true,
            Err(error) if ferrox_core::tls::TlsError::is_timeout(&error) => true,
            Err(_) => {
                self.closed = true;
                false
            }
        }
    }

    /// Write the whole buffer under one total deadline, marking the wire closed on failure.
    fn send(&mut self, bytes: &[u8]) -> bool {
        if self.closed {
            return false;
        }
        self.deadline.arm(Instant::now() + HANDSHAKE);
        let sent = self.stream.write_all(bytes);
        self.deadline.clear();
        if sent.is_err() {
            self.closed = true;
            return false;
        }
        true
    }

    /// Read until the response head ends or the budget runs out.
    fn head(&mut self, budget: Duration) -> Option<usize> {
        let until = Instant::now() + budget;
        loop {
            if let Some(at) = ferrox_core::foxy::head_end_grown(&self.pending, &mut self.scanned) {
                return (at + 4 <= HEAD_LIMIT).then_some(at + 4);
            }
            if self.pending.len() >= HEAD_LIMIT {
                return None;
            }
            if Instant::now() >= until || !self.fill() {
                return None;
            }
        }
    }
}

/// True when the target already carries an http or https scheme.
fn absolute(path: &str) -> bool {
    path.find("://").is_some_and(|at| {
        let scheme = &path[..at];
        scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https")
    })
}

/// The scheme and authority of an absolute request target.
fn absolute_parts(path: &str) -> Option<(&str, &str)> {
    if !absolute(path) {
        return None;
    }
    let at = path.find("://")?;
    let rest = &path[at + 3..];
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    Some((&path[..at], &rest[..end]))
}

/// The authority of an absolute request target, if it carries one.
fn absolute_authority(path: &str) -> Option<&str> {
    absolute_parts(path).map(|(_, authority)| authority)
}

/// The host and effective port of an authority, defaulting a missing port.
fn authority_parts(authority: &str, default: u16) -> (&str, u16) {
    if let Some(rest) = authority.strip_prefix('[')
        && let Some(close) = rest.find(']')
    {
        let host = &authority[..close + 2];
        let port = rest[close + 1..]
            .strip_prefix(':')
            .and_then(|port| port.parse().ok())
            .unwrap_or(default);
        return (host, port);
    }
    if let Some((host, port)) = authority.rsplit_once(':')
        && !host.contains(':')
        && let Ok(port) = port.parse()
    {
        return (host, port);
    }
    (authority, default)
}

/// True when the absolute target and the configured authority name the same origin.
fn same_authority(path: &str, authority: &str) -> bool {
    let Some((scheme, uri)) = absolute_parts(path) else {
        return true;
    };
    let default = if scheme.eq_ignore_ascii_case("https") {
        443
    } else {
        80
    };
    let (uri_host, uri_port) = authority_parts(uri, default);
    let (host, port) = authority_parts(authority, default);
    uri_host.eq_ignore_ascii_case(host) && uri_port == port
}

/// The RFC 9484 §4.2 upgrade: an absolute URI, the authority, and the tokens.
pub(crate) fn request(authority: &str, path: &str, headers: &[(String, String)]) -> Vec<u8> {
    let absolute = absolute(path);
    let target_len = if absolute {
        path.len()
    } else {
        8 + authority.len() + path.len()
    };
    let mut out = Vec::with_capacity(192 + target_len + authority.len());
    out.extend_from_slice(b"GET ");
    if !absolute {
        out.extend_from_slice(b"https://");
        out.extend_from_slice(authority.as_bytes());
    }
    out.extend_from_slice(path.as_bytes());
    out.extend_from_slice(b" HTTP/1.1\r\nHost: ");
    out.extend_from_slice(authority.as_bytes());
    out.extend_from_slice(
        b"\r\nConnection: Upgrade\r\nUpgrade: connect-ip\r\nCapsule-Protocol: ?1\r\n",
    );
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("host")
            || name.eq_ignore_ascii_case("connection")
            || name.eq_ignore_ascii_case("upgrade")
            || name.eq_ignore_ascii_case("capsule-protocol")
            || name.eq_ignore_ascii_case("content-length")
            || name.eq_ignore_ascii_case("transfer-encoding")
        {
            continue;
        }
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out
}

pub(crate) const SWITCH: &[u8] = b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: connect-ip\r\nCapsule-Protocol: ?1\r\n\r\n";
pub(crate) const SWITCH_UDP: &[u8] = b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: connect-udp\r\nCapsule-Protocol: ?1\r\n\r\n";

/// A minimal error answer; a 401 also carries the Basic challenge.
fn refusal(status: u16) -> Vec<u8> {
    refusal_with(status, false)
}

fn refusal_proxy(status: u16) -> Vec<u8> {
    refusal_with(status, true)
}

fn push_decimal(out: &mut Vec<u8>, mut value: u16) {
    let mut digits = [0u8; 5];
    let mut at = digits.len();
    loop {
        at -= 1;
        digits[at] = b'0' + (value % 10) as u8;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    out.extend_from_slice(&digits[at..]);
}

fn refusal_with(status: u16, proxy: bool) -> Vec<u8> {
    let reason = match status {
        401 => "Unauthorized",
        407 => "Proxy Authentication Required",
        404 => "Not Found",
        503 => "Service Unavailable",
        _ => "Bad Request",
    };
    let mut out = Vec::with_capacity(192);
    out.extend_from_slice(b"HTTP/1.1 ");
    push_decimal(&mut out, status);
    out.push(b' ');
    out.extend_from_slice(reason.as_bytes());
    out.extend_from_slice(b"\r\nContent-Length: 0\r\nConnection: close\r\n");
    if status == 401 || status == 407 {
        out.extend_from_slice(if proxy {
            &b"Proxy-Authenticate: "[..]
        } else {
            &b"WWW-Authenticate: "[..]
        });
        out.extend_from_slice(AUTH_REALM.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out
}

/// True when a comma-separated header names the token in any case.
fn header_has(text: &str, name: &str, token: &str) -> bool {
    crate::proxy::header_value_in(text, name).is_some_and(|value| {
        value
            .split(',')
            .any(|entry| entry.trim().eq_ignore_ascii_case(token))
    })
}

/// The path of an absolute-form target, or the target itself.
fn target_path(target: &str) -> Cow<'_, str> {
    let Some(at) = target.find("://") else {
        return Cow::Borrowed(target);
    };
    let scheme = &target[..at];
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return Cow::Borrowed(target);
    }
    let rest = &target[at + 3..];
    match rest.find(['/', '?', '#']) {
        Some(at) if rest.as_bytes()[at] == b'/' => Cow::Borrowed(&rest[at..]),
        Some(at) if rest.as_bytes()[at] == b'?' => Cow::Owned(format!("/{}", &rest[at..])),
        _ => Cow::Borrowed("/"),
    }
}

pub(crate) struct Client {
    wire: Wire,
    capsules: Vec<u8>,
    capsule_at: usize,
    pub(crate) addresses: Vec<IpAddr>,
    pub(crate) mtu: usize,
    pub(crate) packets: Vec<bytes::Bytes>,
    early_bytes: usize,
    to_stack: Option<SyncSender<Packet>>,
    routes: Option<UdpRoutes>,
    end: bool,
}

impl Client {
    /// Dial the edge, upgrade to connect-ip, and ask for addresses.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn dial(
        tls_config: &TlsConfig,
        edge: SocketAddr,
        authority: &str,
        path: &str,
        headers: &[(String, String)],
        mask: Option<&ferrox_core::finalmask::Chain>,
        sockopt: Option<&crate::sockopt::SocketOptions>,
    ) -> Result<Self, String> {
        if !same_authority(path, authority) {
            return Err(format!(
                "the absolute request target names `{}`, not `{authority}`",
                absolute_authority(path).unwrap_or_default()
            ));
        }
        let tcp = connect_edge(edge, sockopt)?;
        let _ = tcp.set_read_timeout(Some(HANDSHAKE));
        let _ = tcp.set_write_timeout(Some(HANDSHAKE));
        let tcp = crate::conn::Connection::from(tcp)
            .with_mask_role(mask, ferrox_core::finalmask::MaskRole::Client);
        let (tcp, deadline) = crate::masque_h2::handshake_stream(tcp);
        let cap = crate::masque_h2::handshake_cap(&deadline);
        let mut tls =
            ferrox_core::tls::connect(tls_config, tcp).map_err(|error| format!("tls: {error}"))?;
        tls.handshake()
            .map_err(|error| format!("tls handshake: {error}"))?;
        drop(cap);
        if tls.alpn() != Some(b"http/1.1") {
            return Err("the edge did not negotiate http/1.1".to_owned());
        }
        deadline.clear();
        tls.get_ref().set_read_timeout(Some(READ_WAIT));
        tls.write_all(&request(authority, path, headers))
            .map_err(|error| format!("upgrade request: {error}"))?;
        let mut client = Self {
            wire: Wire {
                stream: Box::new(tls),
                pending: Vec::new(),
                init: 0,
                scanned: 0,
                closed: false,
                deadline: Deadline::default(),
            },
            capsules: Vec::new(),
            capsule_at: 0,
            addresses: Vec::new(),
            mtu: masque::DEFAULT_MTU,
            packets: Vec::new(),
            early_bytes: 0,
            to_stack: None,
            routes: None,
            end: false,
        };
        let Some(at) = client.wire.head(HANDSHAKE) else {
            return Err("the edge sent no response head".to_owned());
        };
        let text = std::str::from_utf8(&client.wire.pending[..at])
            .map_err(|_| "the edge answer is not HTTP".to_owned())?;
        let mut line = text
            .split("\r\n")
            .next()
            .unwrap_or_default()
            .split_whitespace();
        let version = line.next().unwrap_or_default();
        let status = line
            .next()
            .and_then(|status| status.parse::<u16>().ok())
            .unwrap_or(0);
        if version != "HTTP/1.1" || status != 101 {
            return Err(format!("the edge answered {status}"));
        }
        if !ferrox_core::foxy::masque::switching_response(text.as_bytes(), b"connect-ip") {
            return Err("the edge did not accept connect-ip".to_owned());
        }
        client.wire.pending.drain(..at);
        client.wire.scanned = 0;
        client.request_addresses()?;
        Ok(client)
    }

    /// Ask for one address per family and wait for the assignment.
    fn request_addresses(&mut self) -> Result<(), String> {
        let v4 = [0u8; 4];
        let v6 = [0u8; 16];
        let mut requests = Vec::with_capacity(40);
        connectip::address_requests(&[(1, 4, &v4), (2, 6, &v6)], &mut requests);
        self.capsule(&requests);
        let deadline = Instant::now() + HANDSHAKE;
        while self.addresses.is_empty() {
            if Instant::now() > deadline {
                return Err("no address assigned".to_owned());
            }
            self.pump();
            if self.wire.closed || self.end {
                return Err("the edge closed before assigning an address".to_owned());
            }
            if self.addresses.is_empty() && !self.wire.fill() {
                break;
            }
        }
        if self.addresses.is_empty() {
            return Err("no address assigned".to_owned());
        }
        Ok(())
    }

    /// Pump capsules both ways until the wire or the session ends.
    pub(crate) fn run(
        &mut self,
        from_tunnel: &Receiver<Vec<u8>>,
        to_stack: &SyncSender<Packet>,
        routes: &UdpRoutes,
        alive: &AtomicBool,
    ) {
        self.to_stack = Some(to_stack.clone());
        self.routes = Some(routes.clone());
        for packet in self.packets.drain(..) {
            deliver_owned(to_stack, routes, packet, 0);
        }
        self.early_bytes = 0;
        let mut capsule = Vec::new();
        while !self.wire.closed && !self.end && alive.load(Ordering::Relaxed) {
            self.pump();
            if self.wire.closed || self.end {
                break;
            }
            for _ in 0..QUEUED_CAP {
                if self.end || self.wire.closed {
                    break;
                }
                let Ok(packet) = from_tunnel.try_recv() else {
                    break;
                };
                capsule.clear();
                datagram(&packet, &mut capsule);
                self.capsule(&capsule);
            }
            if !self.wire.fill() {
                break;
            }
        }
    }

    /// Write one capsule unless the session already ended.
    fn capsule(&mut self, capsule: &[u8]) {
        if !self.end && !self.wire.closed {
            self.wire.send(capsule);
        }
    }

    /// Split pending capsules, handle each, and answer the survivors.
    fn pump(&mut self) {
        self.wire.scanned = 0;
        let mut capsules = std::mem::take(&mut self.capsules);
        capsules.extend_from_slice(&self.wire.pending);
        self.wire.pending.clear();
        let mut at = self.capsule_at;
        let mut answers = Vec::new();
        while let Some((used, capsule)) = connectip::capsule_split(&capsules[at..]) {
            at += used;
            if let Some(answer) = self.handle(capsule) {
                answers.push(answer);
            }
        }
        if at > 0 {
            capsules.drain(..at);
            at = 0;
        }
        self.capsule_at = at;
        if capsules.len() > CAP {
            self.end = true;
        }
        self.capsules = capsules;
        for answer in answers {
            self.capsule(&answer);
        }
    }

    /// Handle one capsule, returning an answer when one is owed.
    fn handle(&mut self, capsule: connectip::Capsule<'_>) -> Option<Vec<u8>> {
        match capsule {
            connectip::Capsule::AddressAssign(body) => {
                if let Some(address) = withdrawn(body, &self.addresses) {
                    eprintln!("masque: the proxy withdrew {address}");
                    self.end = true;
                } else {
                    let mut assigned = Vec::new();
                    if connectip::address_assign(body, &mut assigned).is_some() {
                        for address in assigned
                            .iter()
                            .filter(|grant| !grant.refused())
                            .filter_map(masque::address_of)
                        {
                            if !self.addresses.contains(&address) {
                                self.addresses.push(address);
                            }
                        }
                    }
                }
                None
            }
            connectip::Capsule::Datagram(packet) => {
                if let (Some(to_stack), Some(routes)) = (&self.to_stack, &self.routes) {
                    deliver(to_stack, routes, packet);
                } else if self.packets.len() >= masque::EARLY_PACKETS
                    || self.early_bytes.saturating_add(packet.len()) > masque::EARLY_BYTES
                {
                    self.end = true;
                } else {
                    self.early_bytes += packet.len();
                    self.packets.push(bytes::Bytes::copy_from_slice(packet));
                }
                None
            }
            connectip::Capsule::AddressRequest(body) => {
                let granted = masque::respond(body, &self.addresses);
                if granted.is_empty() {
                    return None;
                }
                let mut out = Vec::new();
                connectip::address_assign_encode(&granted, &mut out);
                Some(out)
            }
            _ => None,
        }
    }
}

/// Connect with three quick attempts so a just-bound listener is reached.
fn connect_edge(
    edge: SocketAddr,
    sockopt: Option<&crate::sockopt::SocketOptions>,
) -> Result<TcpStream, String> {
    let mut last = None;
    for _ in 0..3 {
        let dialed = match sockopt {
            Some(options) => options.connect_edge(edge, HANDSHAKE),
            None => {
                // Fail closed under live capture when the edge's host-route pin was refused: a bare connect would enter the TUN and loop into this engine instead of reaching the edge.
                if crate::tun_route::live_capture()
                    && matches!(
                        crate::tun_route::pin_dialled_outcome(edge.ip()),
                        crate::tun_route::PinOutcome::Refused
                    )
                {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "masque edge route pin refused",
                    ))
                } else {
                    ferrox_core::tcp::connect_timeout(&edge, HANDSHAKE)
                }
            }
        };
        match dialed {
            Ok(stream) => return Ok(stream),
            Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => {
                last = Some(error);
            }
            Err(error) => return Err(format!("cannot reach {edge}: {error}")),
        }
    }
    Err(format!(
        "cannot reach {edge}: {}",
        last.map_or_default(|error| error.to_string())
    ))
}

/// Encode one packet as a context-zero connect-ip datagram capsule.
fn datagram(packet: &[u8], out: &mut Vec<u8>) {
    frames::quic_varint(out, 0);
    frames::quic_varint(out, (packet.len() + 1) as u64);
    out.push(0);
    out.extend_from_slice(packet);
}

/// A server connection that already finished its TLS handshake and negotiated
/// `http/1.1`.
pub(crate) fn serve(
    stream: impl Read + Write + Send + 'static,
    shared: Arc<Shared>,
    spec: Arc<ServerSpec>,
    stop: Option<Arc<AtomicBool>>,
    deadline: Deadline,
    wake: Option<Arc<crate::masque_h2::Wake>>,
) {
    let mut wire = Wire {
        stream: Box::new(stream),
        pending: Vec::new(),
        init: 0,
        scanned: 0,
        closed: false,
        deadline,
    };
    let Some(at) = wire.head(HANDSHAKE) else {
        return;
    };
    let head = wire.pending[..at].to_vec();
    wire.pending.drain(..at);
    wire.scanned = 0;
    let Some(text) = std::str::from_utf8(&head).ok() else {
        wire.send(&refusal(400));
        return;
    };
    let Some(request_line) = text.split("\r\n").next() else {
        wire.send(&refusal(400));
        return;
    };
    let mut fields = request_line.split(' ');
    let method = fields.next().unwrap_or_default();
    let target = fields.next().unwrap_or_default();
    let version = fields.next().unwrap_or_default();
    let path = target_path(target);
    let udp_path = masque::udp_target(path.as_bytes());
    let udp = header_has(text, "upgrade", "connect-udp")
        && (udp_path.is_some() || !header_has(text, "upgrade", "connect-ip"));
    let ip = !udp && header_has(text, "upgrade", "connect-ip");
    if version != "HTTP/1.1" || method != "GET" {
        wire.send(&refusal(400));
        return;
    }
    if !header_has(text, "connection", "upgrade")
        || (!udp && !ip)
        || crate::proxy::header_value_in(text, "host").is_none()
        || crate::proxy::header_value_in(text, "content-length").is_some()
        || crate::proxy::header_value_in(text, "content-type").is_some()
        || crate::proxy::header_value_in(text, "transfer-encoding").is_some()
    {
        wire.send(&refusal(400));
        return;
    }
    let target = if udp {
        let Some(target) = udp_path else {
            wire.send(&refusal_proxy(400));
            return;
        };
        Some(target)
    } else {
        if !masque::path_matches(path.as_bytes(), &spec.path) {
            wire.send(&refusal(404));
            return;
        }
        None
    };
    let authorized = if udp {
        spec.udp_authenticated(
            crate::proxy::header_value_in(text, "proxy-authorization").map(str::as_bytes),
            crate::proxy::header_value_in(text, "authorization").map(str::as_bytes),
        )
    } else {
        spec.authenticates(crate::proxy::header_value_in(text, "authorization").map(str::as_bytes))
    };
    if !authorized {
        let answer = if udp {
            refusal_proxy(407)
        } else {
            refusal(401)
        };
        wire.send(&answer);
        return;
    }
    match target {
        Some((host, port)) => serve_udp(&mut wire, shared, spec, &host, port, stop, wake),
        None => serve_ip(&mut wire, shared, spec, stop, wake),
    }
}

fn serve_udp(
    wire: &mut Wire,
    shared: Arc<Shared>,
    spec: Arc<ServerSpec>,
    host: &str,
    port: u16,
    stop: Option<Arc<AtomicBool>>,
    wake: Option<Arc<crate::masque_h2::Wake>>,
) {
    let lane = match wake {
        Some(wake) => masque::UdpLane::open_woken(host, port, &wake),
        None => masque::UdpLane::open(host, port),
    };
    let Ok(lane) = lane else {
        wire.send(&refusal_proxy(503));
        return;
    };
    if !wire.send(SWITCH_UDP) {
        return;
    }
    let mut session = Session {
        shared,
        spec,
        stop,
        addrs: Vec::new(),
        outgoing: None,
        udp: Some(lane),
        capsules: Vec::new(),
        capsule_at: 0,
        end: false,
    };
    session.run(wire);
}

fn serve_ip(
    wire: &mut Wire,
    shared: Arc<Shared>,
    spec: Arc<ServerSpec>,
    stop: Option<Arc<AtomicBool>>,
    wake: Option<Arc<crate::masque_h2::Wake>>,
) {
    let Some(addrs) = masque::assign(&shared) else {
        wire.send(&refusal(503));
        return;
    };
    let (sender, outgoing) = mpsc::sync_channel::<Vec<u8>>(masque::QUEUE);
    let queue = match wake {
        Some(wake) => masque::TunnelQueue::new_woken(sender, wake),
        None => masque::TunnelQueue::new(sender, None),
    };
    let Some(_granted) = masque::register(&shared, &addrs, &queue) else {
        masque::release(&shared, &addrs);
        wire.send(&refusal(503));
        return;
    };
    if !wire.send(SWITCH) {
        return;
    }
    let mut control = Vec::new();
    connectip::address_assign_encode(&masque::grants(&addrs, 0), &mut control);
    if !wire.send(&control) {
        return;
    }
    control.clear();
    connectip::route_advert_encode(&masque::routes(&addrs), &mut control);
    if !wire.send(&control) {
        return;
    }
    let mut session = Session {
        shared,
        spec,
        stop,
        addrs,
        outgoing: Some(outgoing),
        udp: None,
        capsules: Vec::new(),
        capsule_at: 0,
        end: false,
    };
    session.run(wire);
}

struct Session {
    shared: Arc<Shared>,
    spec: Arc<ServerSpec>,
    stop: Option<Arc<AtomicBool>>,
    addrs: Vec<IpAddr>,
    outgoing: Option<Receiver<Vec<u8>>>,
    udp: Option<masque::UdpLane>,
    capsules: Vec<u8>,
    capsule_at: usize,
    end: bool,
}

impl Session {
    /// Pump capsules both ways until the wire or the session ends.
    fn run(&mut self, wire: &mut Wire) {
        let mut capsule = Vec::new();
        let mut idle_since = Instant::now();
        while !wire.closed && !self.end {
            if self
                .stop
                .as_ref()
                .is_some_and(|stop| stop.load(Ordering::Relaxed))
            {
                self.end = true;
                break;
            }
            if idle_since.elapsed() > Duration::from_millis(crate::quic::IDLE_TIMEOUT_MS) {
                break;
            }
            let had_wire = !wire.pending.is_empty();
            self.pump(wire);
            if wire.closed || self.end {
                break;
            }
            let mut sent = false;
            for _ in 0..QUEUED_CAP {
                if self.end || wire.closed {
                    break;
                }
                let (packet, headroom) = if let Some(udp) = &self.udp {
                    let packet = match udp.try_recv() {
                        Ok(packet) => Some(packet),
                        Err(std::sync::mpsc::TryRecvError::Empty) => None,
                        Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                            self.end = true;
                            break;
                        }
                    };
                    (packet, 0)
                } else {
                    (
                        self.outgoing
                            .as_ref()
                            .and_then(|outgoing| outgoing.try_recv().ok()),
                        connectip::DATAGRAM_PREFIX_MAX,
                    )
                };
                let Some(packet) = packet else {
                    break;
                };
                // The stack reserved `DATAGRAM_PREFIX_MAX` bytes of headroom before the inner packet; this capsule writes its own prefix.
                let inner = packet.get(headroom..).unwrap_or_default();
                capsule.clear();
                datagram(inner, &mut capsule);
                wire.send(&capsule);
                sent = true;
            }
            if had_wire || sent {
                idle_since = Instant::now();
            }
            if !wire.fill() {
                break;
            }
        }
    }

    /// Split pending capsules, forward packets, and answer requests.
    fn pump(&mut self, wire: &mut Wire) {
        wire.scanned = 0;
        self.capsules.extend_from_slice(&wire.pending);
        wire.pending.clear();
        let mut answers = Vec::new();
        while let Some((used, capsule)) =
            connectip::capsule_split(&self.capsules[self.capsule_at..])
        {
            self.capsule_at += used;
            match capsule {
                connectip::Capsule::Datagram(packet) => {
                    if let Some(udp) = &self.udp {
                        udp.send(packet);
                    } else {
                        masque::forward(&self.shared, &self.spec, &self.addrs, packet);
                    }
                }
                connectip::Capsule::AddressRequest(body) if self.udp.is_none() => {
                    let granted = masque::respond(body, &self.addrs);
                    if !granted.is_empty() {
                        let mut out = Vec::new();
                        connectip::address_assign_encode(&granted, &mut out);
                        answers.push(out);
                    }
                }
                _ => {}
            }
        }
        if self.capsule_at > 0 {
            self.capsules.drain(..self.capsule_at);
            self.capsule_at = 0;
        }
        if self.capsules.len() > CAP {
            self.end = true;
        }
        for answer in answers {
            wire.send(&answer);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A stream that records the address the read lands on, so a staging copy is visible.
    struct Lands(std::sync::Arc<std::sync::atomic::AtomicUsize>);

    impl Read for Lands {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.0.store(buf.as_ptr() as usize, Ordering::Relaxed);
            let n = buf.len().min(3);
            buf[..n].copy_from_slice(b"abc");
            Ok(n)
        }
    }

    impl Write for Lands {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn an_h1_read_lands_in_the_pending_buffer() {
        let seen = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut wire = Wire {
            stream: Box::new(Lands(std::sync::Arc::clone(&seen))),
            pending: Vec::new(),
            init: 0,
            scanned: 0,
            closed: false,
            deadline: Deadline::default(),
        };
        assert!(wire.fill(), "a read keeps the wire open");
        assert_eq!(wire.pending, b"abc");
        assert_eq!(
            seen.load(Ordering::Relaxed),
            wire.pending.as_ptr() as usize,
            "the read writes the buffer it appends to, not a staging copy"
        );
    }

    /// A stream that answers every read with the same body, so a fill's copies are the frame.
    struct ProbeStream(Vec<u8>);

    impl Read for ProbeStream {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = buf.len().min(self.0.len());
            buf[..n].copy_from_slice(&self.0[..n]);
            Ok(n)
        }
    }

    impl Write for ProbeStream {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn probe_body() -> Vec<u8> {
        (0..READ_ROOM).map(|i| (i as u8).wrapping_mul(41)).collect()
    }

    /// The staging read the wire no longer takes: a 16 KiB read, then a copy into pending.
    #[test]
    fn the_staged_read_costs_the_staging_copy_and_nothing_else() {
        let mut stream: Box<dyn Read + Send> = Box::new(ProbeStream(probe_body()));
        let mut staging = vec![0u8; READ_ROOM];
        let mut pending = Vec::with_capacity(READ_ROOM);
        let mut fold: u32 = 0;
        for _ in 0..64 {
            pending.clear();
            let n = stream.read(&mut staging).expect("a read");
            pending.extend_from_slice(&staging[..n]);
            for &byte in &pending {
                fold = fold.wrapping_mul(31).wrapping_add(u32::from(byte));
            }
        }
        assert_eq!(fold, 1_342_701_568, "64 staged reads of one 16 KiB body");
    }

    /// The tail read that replaces it: one 16 KiB read into pending's own room, same fold.
    #[test]
    fn the_tail_read_costs_the_read_and_nothing_else() {
        let mut wire = Wire {
            stream: Box::new(ProbeStream(probe_body())),
            pending: Vec::with_capacity(READ_ROOM),
            init: 0,
            scanned: 0,
            closed: false,
            deadline: Deadline::default(),
        };
        let mut fold: u32 = 0;
        for _ in 0..64 {
            assert!(wire.fill());
            for &byte in &wire.pending {
                fold = fold.wrapping_mul(31).wrapping_add(u32::from(byte));
            }
            wire.pending.clear();
        }
        assert_eq!(fold, 1_342_701_568, "the tail folds the same 16 KiB body");
    }

    #[test]
    fn a_pump_keeps_the_read_buffer_room_for_the_next_fill() {
        let mut client = bare_client();
        client.wire.pending = Vec::with_capacity(4096);
        let base = client.wire.pending.as_ptr();
        client.pump();
        assert_eq!(client.wire.pending.len(), 0);
        assert_eq!(
            client.wire.pending.capacity(),
            4096,
            "pump keeps the pending room"
        );
        assert_eq!(client.wire.pending.as_ptr(), base, "and its allocation");
    }

    #[test]
    fn a_stopped_h1_session_stops_relaying_before_its_next_read() {
        let mut session = Session {
            shared: masque::test_shared(),
            spec: Arc::new(masque::test_spec()),
            stop: Some(Arc::new(AtomicBool::new(true))),
            addrs: Vec::new(),
            outgoing: None,
            udp: None,
            capsules: Vec::new(),
            capsule_at: 0,
            end: false,
        };
        let mut wire = Wire {
            stream: Box::new(std::io::Cursor::new(Vec::new())),
            pending: Vec::new(),
            init: 0,
            scanned: 0,
            closed: false,
            deadline: Deadline::default(),
        };
        session.run(&mut wire);
        assert!(session.end, "a stopped session keeps serving");
    }

    #[test]
    fn an_h1_request_is_the_rfc_upgrade() {
        let bytes = request("example.org", "/.well-known/masque/ip/*/*/", &[]);
        assert_eq!(
            bytes,
            b"GET https://example.org/.well-known/masque/ip/*/*/ HTTP/1.1\r\nHost: example.org\r\nConnection: Upgrade\r\nUpgrade: connect-ip\r\nCapsule-Protocol: ?1\r\n\r\n"
        );
        let absolute = request("example.org", "HTTPS://example.org/ip", &[]);
        assert!(absolute.starts_with(b"GET HTTPS://example.org/ip HTTP/1.1\r\n"));
    }

    #[test]
    fn an_h1_switch_rejects_forbidden_content_fields() {
        let good = b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: connect-ip\r\nCapsule-Protocol: ?1\r\n\r\n";
        assert!(ferrox_core::foxy::masque::switching_response(
            good,
            b"connect-ip"
        ));
        let bad = b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: connect-ip\r\nCapsule-Protocol: ?1\r\nContent-Type: application/octet-stream\r\n\r\n";
        assert!(!ferrox_core::foxy::masque::switching_response(
            bad,
            b"connect-ip"
        ));
    }

    #[test]
    fn an_absolute_target_authority_is_exposed_for_matching() {
        assert_eq!(
            absolute_authority("HTTPS://Edge.Example:443/ip?x=1"),
            Some("Edge.Example:443")
        );
        assert_eq!(absolute_authority("/.well-known/masque/ip/*/*/"), None);
    }

    #[test]
    fn an_absolute_target_matches_its_authority_at_the_default_port() {
        assert!(same_authority(
            "https://Edge.Example:443/ip",
            "edge.example"
        ));
        assert!(same_authority(
            "https://Edge.Example/ip",
            "edge.example:443"
        ));
        assert!(same_authority("http://edge.example:80/ip", "edge.example"));
        assert!(same_authority("https://[::1]:443/ip", "[::1]"));
        assert!(same_authority("https://[::1]/ip", "[::1]:443"));
        assert!(same_authority(
            "/.well-known/masque/ip/*/*/",
            "edge.example"
        ));
        assert!(!same_authority(
            "https://edge.example:8443/ip",
            "edge.example"
        ));
        assert!(!same_authority("https://other.example/ip", "edge.example"));
    }

    #[test]
    fn an_h1_answer_is_the_rfc_switch() {
        assert_eq!(
            SWITCH,
            b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: connect-ip\r\nCapsule-Protocol: ?1\r\n\r\n"
        );
    }

    #[test]
    fn an_h1_request_keeps_its_extra_headers_and_drops_the_ones_it_owns() {
        let headers = vec![
            ("host".to_owned(), "wrong".to_owned()),
            ("connection".to_owned(), "close".to_owned()),
            ("upgrade".to_owned(), "websocket".to_owned()),
            ("capsule-protocol".to_owned(), "?0".to_owned()),
            ("authorization".to_owned(), "Basic dTpw".to_owned()),
        ];
        let request = request("edge.example", "/", &headers);
        let text = std::str::from_utf8(&request).expect("text");
        assert_eq!(text.matches("Host:").count(), 1);
        assert_eq!(text.matches("Connection:").count(), 1);
        assert_eq!(text.matches("Upgrade:").count(), 1);
        assert_eq!(text.matches("Capsule-Protocol:").count(), 1);
        assert!(text.contains("authorization: Basic dTpw\r\n"));
    }

    /// A client with no wire or routes, for the capsule paths alone.
    fn bare_client() -> Client {
        Client {
            wire: Wire {
                stream: Box::new(std::io::Cursor::new(Vec::new())),
                pending: Vec::new(),
                init: 0,
                scanned: 0,
                closed: false,
                deadline: Deadline::default(),
            },
            capsules: Vec::new(),
            capsule_at: 0,
            addresses: Vec::new(),
            mtu: masque::DEFAULT_MTU,
            packets: Vec::new(),
            early_bytes: 0,
            to_stack: None,
            routes: None,
            end: false,
        }
    }

    fn assignment(grant: &connectip::Assigned) -> Vec<u8> {
        let mut body = Vec::new();
        ferrox_core::foxy::frames::quic_varint(&mut body, grant.request_id);
        body.push(grant.version);
        body.extend_from_slice(grant.bytes());
        body.push(grant.prefix);
        body
    }

    /// A proxy may grant IPv4 and IPv6 in separate `ADDRESS_ASSIGN` capsules: the second family is
    /// added to what the first granted rather than dropped because the list was no longer empty.
    #[test]
    fn a_later_address_assignment_adds_the_missing_family() {
        let mut v4 = [0u8; 16];
        v4[..4].copy_from_slice(&[192, 0, 2, 1]);
        let mut v6 = [0u8; 16];
        v6.copy_from_slice(&std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).octets());
        let mut client = bare_client();
        let first = connectip::Assigned {
            request_id: 0,
            version: 4,
            address: v4,
            prefix: 32,
        };
        client.handle(connectip::Capsule::AddressAssign(&assignment(&first)));
        let second = connectip::Assigned {
            request_id: 0,
            version: 6,
            address: v6,
            prefix: 128,
        };
        let mut cumulative = assignment(&first);
        cumulative.extend_from_slice(&assignment(&second));
        client.handle(connectip::Capsule::AddressAssign(&cumulative));
        assert_eq!(
            client.addresses,
            vec![
                IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1)),
                IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
            ]
        );
    }

    /// The count and byte caps both bound datagrams held before the stack attaches.
    #[test]
    fn a_pre_stack_datagram_flood_is_bounded() {
        let mut client = bare_client();
        let packet = [0u8; 32];
        for _ in 0..masque::EARLY_PACKETS {
            client.handle(connectip::Capsule::Datagram(&packet));
        }
        assert!(!client.end, "the count cap itself is accepted");
        client.handle(connectip::Capsule::Datagram(&packet));
        assert!(client.end, "the next datagram ends the session");

        let mut client = bare_client();
        let packet = vec![0u8; masque::EARLY_BYTES / masque::EARLY_PACKETS + 1];
        for _ in 0..masque::EARLY_PACKETS {
            client.handle(connectip::Capsule::Datagram(&packet));
            if client.end {
                break;
            }
        }
        assert!(client.end, "the byte cap ends the session");
        assert!(client.packets.len() < masque::EARLY_PACKETS);
        assert!(client.early_bytes <= masque::EARLY_BYTES);
    }

    #[test]
    fn an_absolute_target_still_matches_the_configured_path() {
        assert_eq!(
            target_path("https://edge.example/.well-known/masque/ip/192.0.2.1/32/"),
            "/.well-known/masque/ip/192.0.2.1/32/"
        );
        assert_eq!(
            target_path("/.well-known/masque/ip/*/*/"),
            "/.well-known/masque/ip/*/*/"
        );
        assert_eq!(
            target_path("HTTPS://edge.example/.well-known/masque/ip/192.0.2.1/32/"),
            "/.well-known/masque/ip/192.0.2.1/32/"
        );
        assert_eq!(target_path("Http://edge.example"), "/");
        assert_eq!(target_path("Http://edge.example?x=1"), "/?x=1");
    }

    struct Capture {
        input: std::io::Cursor<Vec<u8>>,
        out: Arc<std::sync::Mutex<Vec<u8>>>,
    }

    impl Read for Capture {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.input.read(buf)
        }
    }

    impl Write for Capture {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.out
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_masque_upgrade_rejects_content_headers() {
        let request = b"GET /.well-known/masque/ip/*/*/ HTTP/1.1\r\nHost: edge.example\r\nConnection: Upgrade\r\nUpgrade: connect-ip\r\nCapsule-Protocol: ?1\r\nAuthorization: Basic YTpi\r\nContent-Length: 1\r\n\r\n";
        let out = Arc::new(std::sync::Mutex::new(Vec::new()));
        serve(
            Capture {
                input: std::io::Cursor::new(request.to_vec()),
                out: Arc::clone(&out),
            },
            masque::test_shared(),
            Arc::new(masque::test_spec()),
            None,
            Deadline::default(),
            None,
        );
        let written = out
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert!(
            written.starts_with(b"HTTP/1.1 400"),
            "a body framing header is not an upgrade: {}",
            String::from_utf8_lossy(&written[..])
        );
    }

    /// RFC 9297 §3.4: Capsule-Protocol is a SHOULD for senders and handled as absent when missing, false, non-Boolean, duplicated or carrying unknown parameters.
    #[test]
    fn a_masque_upgrade_does_not_require_capsule_protocol() {
        for extra in [
            "",
            "Capsule-Protocol: ?0\r\n",
            "Capsule-Protocol: ?1\r\nCapsule-Protocol: ?1\r\n",
            "Capsule-Protocol: true\r\n",
            "Capsule-Protocol: ?1; extension=1\r\n",
        ] {
            let request = format!(
                "GET https://edge.example/.well-known/masque/udp/127.0.0.1/9/ HTTP/1.1\r\nHost: edge.example\r\nConnection: Upgrade\r\nUpgrade: connect-udp\r\nProxy-Authorization: Bearer b\r\n{extra}\r\n"
            );
            let out = Arc::new(std::sync::Mutex::new(Vec::new()));
            serve(
                Capture {
                    input: std::io::Cursor::new(request.into_bytes()),
                    out: Arc::clone(&out),
                },
                masque::test_shared(),
                Arc::new(masque::test_spec()),
                None,
                Deadline::default(),
                None,
            );
            let written = out
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            assert!(
                written.starts_with(b"HTTP/1.1 101"),
                "a valid upgrade lacked Capsule-Protocol and was refused: {}",
                String::from_utf8_lossy(&written)
            );
        }
    }

    /// A UDP lane whose worker exited must end the session, not let the loop keep polling an
    /// empty channel and never answer the peer.
    #[test]
    fn a_disconnected_udp_lane_ends_the_session() {
        let mut session = Session {
            shared: masque::test_shared(),
            spec: Arc::new(masque::test_spec()),
            stop: Some(Arc::new(AtomicBool::new(false))),
            addrs: Vec::new(),
            outgoing: None,
            udp: Some(masque::UdpLane::disconnected()),
            capsules: Vec::new(),
            capsule_at: 0,
            end: false,
        };
        let mut wire = Wire {
            stream: Box::new(std::io::Cursor::new(Vec::new())),
            pending: Vec::new(),
            init: 0,
            scanned: 0,
            closed: false,
            deadline: Deadline::default(),
        };
        session.run(&mut wire);
        assert!(session.end, "the closed lane left the session running");
    }
}

#[cfg(test)]
mod math_order3_cost {
    fn old_request(authority: &str, path: &str, headers: &[(String, String)]) -> Vec<u8> {
        let target = if super::absolute(path) {
            path.to_owned()
        } else {
            format!("https://{authority}{path}")
        };
        let mut out = Vec::with_capacity(192 + target.len() + authority.len());
        out.extend_from_slice(b"GET ");
        out.extend_from_slice(target.as_bytes());
        out.extend_from_slice(b" HTTP/1.1\r\nHost: ");
        out.extend_from_slice(authority.as_bytes());
        out.extend_from_slice(
            b"\r\nConnection: Upgrade\r\nUpgrade: connect-ip\r\nCapsule-Protocol: ?1\r\n",
        );
        for (name, value) in headers {
            if name.eq_ignore_ascii_case("host")
                || name.eq_ignore_ascii_case("connection")
                || name.eq_ignore_ascii_case("upgrade")
                || name.eq_ignore_ascii_case("capsule-protocol")
                || name.eq_ignore_ascii_case("content-length")
                || name.eq_ignore_ascii_case("transfer-encoding")
            {
                continue;
            }
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(b": ");
            out.extend_from_slice(value.as_bytes());
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"\r\n");
        out
    }

    fn old_refusal(status: u16, proxy: bool) -> Vec<u8> {
        let reason = match status {
            401 => "Unauthorized",
            407 => "Proxy Authentication Required",
            404 => "Not Found",
            503 => "Service Unavailable",
            _ => "Bad Request",
        };
        let mut out =
            format!("HTTP/1.1 {status} {reason}\r\nContent-Length: 0\r\nConnection: close\r\n");
        if status == 401 || status == 407 {
            out.push_str(if proxy {
                "Proxy-Authenticate: "
            } else {
                "WWW-Authenticate: "
            });
            out.push_str(super::AUTH_REALM);
            out.push_str("\r\n");
        }
        out.push_str("\r\n");
        out.into_bytes()
    }

    #[inline(never)]
    fn request_fast(
        authority: &str,
        path: &str,
        headers: &[(String, String)],
        rounds: usize,
    ) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let out = super::request(
                std::hint::black_box(authority),
                std::hint::black_box(path),
                std::hint::black_box(headers),
            );
            total = total.wrapping_add(out.len());
        }
        total
    }

    #[inline(never)]
    fn request_old(
        authority: &str,
        path: &str,
        headers: &[(String, String)],
        rounds: usize,
    ) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let out = old_request(
                std::hint::black_box(authority),
                std::hint::black_box(path),
                std::hint::black_box(headers),
            );
            total = total.wrapping_add(out.len());
        }
        total
    }

    #[inline(never)]
    fn refusal_fast(status: u16, proxy: bool, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(super::refusal_with(status, proxy).len());
        }
        total
    }

    #[inline(never)]
    fn refusal_old(status: u16, proxy: bool, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(old_refusal(status, proxy).len());
        }
        total
    }

    #[test]
    fn the_upgrade_target_costs_the_format() {
        let headers = [("authorization".to_owned(), "Bearer token".to_owned())];
        for path in [
            "/",
            "/.well-known/masque/udp/example.org/443/",
            "https://example.org/x",
        ] {
            assert_eq!(
                super::request("edge.example:443", path, &headers),
                old_request("edge.example:443", path, &headers)
            );
        }
        assert_eq!(
            request_fast("edge.example:443", "/", &headers, 4),
            request_old("edge.example:443", "/", &headers, 4)
        );
    }

    #[test]
    fn the_refusal_line_costs_the_format() {
        for status in [401, 407, 404, 503, 500] {
            for proxy in [false, true] {
                assert_eq!(
                    super::refusal_with(status, proxy),
                    old_refusal(status, proxy)
                );
            }
        }
        assert_eq!(refusal_fast(401, true, 4), refusal_old(401, true, 4));
    }
}
