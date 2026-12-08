//! The app half of the xdns resolver: parse the `xdns` finalmask settings into
//! the core's declarative config plus the transports this tree dials, and run
//! those transports for the core client.

use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use ferrox_core::kcp::{Resolver, ResolverKind, XdnsConfig, XdnsDomain, XdnsResolver};

use crate::dnsnet::{DohTlsSession, TcpSession, UdpSession};
use ferrox_core::tls::TlsConfig;

use crate::json::Json;

const QUERY_TIMEOUT: Duration = Duration::from_secs(5);
const QUEUE_LIMIT: usize = 256;
const READ_LIMIT: usize = 4096;
const WORKER_STACK: usize = 512 * 1024;

/// The parsed `xdns` stage: the core config the client and server read, and one
/// transport spec per expanded resolver address, in the same order.
#[derive(Debug)]
pub(crate) struct AppXdns {
    pub(crate) config: Arc<XdnsConfig>,
    specs: Vec<ResolverSpec>,
}

#[derive(Debug, Clone)]
struct ResolverSpec {
    kind: ResolverKind,
    host: String,
    port: u16,
    path: String,
    worker: u16,
    tls: Option<Arc<TlsConfig>>,
    h3: bool,
    quic: Option<ferrox_core::hysteria::QuicParams>,
}

impl AppXdns {
    /// The transports the core client draws from, one per resolver address.
    ///
    /// # Errors
    ///
    /// A worker thread cannot start.
    pub(crate) fn resolvers(&self) -> io::Result<Vec<Box<dyn Resolver>>> {
        self.specs
            .iter()
            .map(|spec| {
                let resolver = WorkerResolver::start(spec.clone())?;
                Ok(Box::new(resolver) as Box<dyn Resolver>)
            })
            .collect()
    }
}

/// Parse the `settings` of a `finalmask.udp` stage whose type is `xdns`.
#[allow(clippy::too_many_lines)]
pub(crate) fn parse(settings: Option<&Json>) -> Option<AppXdns> {
    let settings = settings?;
    let domains = settings.get("domains").and_then(Json::as_arr)?;
    let resolvers = settings.get("resolvers").and_then(Json::as_arr)?;
    let extra_poll = match settings.get("extraPoll") {
        None | Some(Json::Null) => 0u8,
        Some(value) => u8::try_from(value.as_i64()?).ok()?,
    };
    if extra_poll > 3 {
        return None;
    }
    let mut core_domains = Vec::new();
    for domain in domains {
        let names = match domain.get("names") {
            None | Some(Json::Null) => &[][..],
            Some(value) => value.as_arr()?,
        };
        let len_limit = match domain.get("lenLimit") {
            None | Some(Json::Null) => 255,
            Some(value) => match value.as_i64()? {
                0 => 255,
                value => u16::try_from(value).ok()?,
            },
        };
        let label_limit = match domain.get("labelLimit") {
            None | Some(Json::Null) => 63,
            Some(value) => match value.as_i64()? {
                0 => 63,
                value => u16::try_from(value).ok()?,
            },
        };
        let types = match domain.get("types") {
            None | Some(Json::Null) => Vec::new(),
            Some(value) => value
                .as_arr()?
                .iter()
                .map(|item| item.as_i64().map(|value| value as u16))
                .collect::<Option<Vec<_>>>()?,
        };
        let edns0 = match domain.get("edns0") {
            None | Some(Json::Null) => 0,
            Some(value) => value.as_i64()? as u16,
        };
        for name in names {
            core_domains.push(XdnsDomain {
                name: name.as_str()?.to_owned(),
                len_limit: i32::from(len_limit),
                label_limit: i32::from(label_limit),
                types: types.clone(),
                edns0,
            });
        }
    }
    let mut core_resolvers = Vec::new();
    let mut specs = Vec::new();
    for resolver in resolvers {
        let addrs = match resolver.get("addrs") {
            None | Some(Json::Null) => &[][..],
            Some(value) => value.as_arr()?,
        };
        let worker = match resolver.get("worker") {
            None | Some(Json::Null) => 32,
            Some(value) => match value.as_i64()? {
                value if value <= 0 => 32,
                value => u16::try_from(value).ok()?,
            },
        };
        let tls_block = match resolver.get("tlsConfig") {
            None | Some(Json::Null) => None,
            Some(block) => Some(block),
        };
        let quic = match resolver.get("quicConfig") {
            None | Some(Json::Null) => None,
            Some(block) => {
                let stream = Json::Obj(vec![(
                    "finalmask".to_owned(),
                    Json::Obj(vec![("quicParams".to_owned(), block.clone())]),
                )]);
                crate::config::hysteria_quic_params(Some(&stream)).ok()?
            }
        };
        for addr in addrs {
            let raw = addr.as_str()?;
            let parsed = ResolverUrl::parse(raw)?;
            let kind = match parsed.scheme.as_str() {
                "udp" => ResolverKind::Udp,
                "tcp" => ResolverKind::Tcp,
                "https" => ResolverKind::Https,
                _ => return None,
            };
            let tls = match tls_block {
                Some(block) => Some(tls_from_block(block, &parsed.host)?),
                None if kind == ResolverKind::Https => return None,
                None => None,
            };
            let h3 = tls.as_ref().is_some_and(|tls| {
                tls.alpn.len() == 1 && tls.alpn.first().is_some_and(|alpn| alpn == b"h3")
            });
            let core_addr = if kind == ResolverKind::Https {
                raw.to_owned()
            } else {
                join_host_port(&parsed.host, parsed.port)
            };
            core_resolvers.push(XdnsResolver {
                kind,
                addr: core_addr,
                worker,
            });
            specs.push(ResolverSpec {
                kind,
                host: parsed.host,
                port: parsed.port,
                path: parsed.path,
                worker,
                tls: tls.clone(),
                h3,
                quic,
            });
        }
    }
    let config = XdnsConfig {
        domains: core_domains,
        resolvers: core_resolvers,
        extra_poll,
    };
    config.validate().ok()?;
    Some(AppXdns {
        config: Arc::new(config),
        specs,
    })
}

fn tls_from_block(block: &Json, host: &str) -> Option<Arc<TlsConfig>> {
    let outbound = Json::Obj(vec![(
        "streamSettings".to_owned(),
        Json::Obj(vec![
            ("security".to_owned(), Json::Str("tls".to_owned())),
            ("tlsSettings".to_owned(), block.clone()),
        ]),
    )]);
    crate::config::outbound_tls(&outbound, host).ok()
}

struct ResolverUrl {
    scheme: String,
    host: String,
    port: u16,
    path: String,
}

impl ResolverUrl {
    fn parse(raw: &str) -> Option<Self> {
        let (scheme, rest) = match raw.split_once("://") {
            Some((scheme, rest)) => (scheme.to_ascii_lowercase(), rest),
            None => ("udp".to_owned(), raw),
        };
        let (authority, path) = match rest.find('/') {
            Some(at) => (&rest[..at], &rest[at..]),
            None => (rest, "/"),
        };
        let (host, port) = split_host_port(authority)?;
        let default = if scheme == "https" { 443 } else { 53 };
        Some(Self {
            scheme,
            host,
            port: port.unwrap_or(default),
            path: path.to_owned(),
        })
    }
}

fn split_host_port(authority: &str) -> Option<(String, Option<u16>)> {
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        let port = match tail.strip_prefix(':') {
            Some(port) if !port.is_empty() => Some(port.parse().ok()?),
            Some(_) => return None,
            None => None,
        };
        return Some((host.to_owned(), port));
    }
    let mut colon = None;
    for (at, byte) in authority.bytes().enumerate() {
        if byte == b':' && colon.replace(at).is_some() {
            return Some((authority.to_owned(), None));
        }
    }
    if let Some(at) = colon {
        let host = &authority[..at];
        let port = &authority[at + 1..];
        if !host.is_empty() && !port.is_empty() && port.bytes().all(|byte| byte.is_ascii_digit()) {
            return Some((host.to_owned(), Some(port.parse().ok()?)));
        }
    }
    Some((authority.to_owned(), None))
}

fn port_digits(mut port: u16) -> usize {
    let mut digits = 1;
    while port >= 10 {
        port /= 10;
        digits += 1;
    }
    digits
}

fn push_port(out: &mut String, mut port: u16) {
    let mut digits = [0u8; 5];
    let mut at = digits.len();
    loop {
        at -= 1;
        digits[at] = b'0' + (port % 10) as u8;
        port /= 10;
        if port == 0 {
            break;
        }
    }
    out.push_str(std::str::from_utf8(&digits[at..]).expect("port digits are ascii"));
}

fn join_host_port(host: &str, port: u16) -> String {
    let bracketed = host.contains(':');
    let mut out =
        String::with_capacity(host.len() + bracketed as usize * 2 + 1 + port_digits(port));
    if bracketed {
        out.push('[');
    }
    out.push_str(host);
    if bracketed {
        out.push(']');
    }
    out.push(':');
    push_port(&mut out, port);
    out
}

fn h3_authority(host: &str, port: u16) -> String {
    let bracketed = host.contains(':');
    let suffix = if port == 443 {
        0
    } else {
        1 + port_digits(port)
    };
    let mut out = String::with_capacity(host.len() + bracketed as usize * 2 + suffix);
    if bracketed {
        out.push('[');
    }
    out.push_str(host);
    if bracketed {
        out.push(']');
    }
    if port != 443 {
        out.push(':');
        push_port(&mut out, port);
    }
    out
}

struct Queue {
    items: VecDeque<Vec<u8>>,
    closed: bool,
}

struct WorkerResolver {
    shared: Arc<Shared>,
    handles: Mutex<Vec<JoinHandle<()>>>,
}

struct Shared {
    spec: ResolverSpec,
    queries: Mutex<Queue>,
    query_cv: Condvar,
    reads: Mutex<Queue>,
    read_cv: Condvar,
    closed: AtomicBool,
    addr: Mutex<SocketAddr>,
}

impl WorkerResolver {
    fn start(spec: ResolverSpec) -> io::Result<Self> {
        let addr = crate::proxy::resolve_endpoint(&spec.host, spec.port)
            .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)));
        let shared = Arc::new(Shared {
            spec,
            queries: Mutex::new(Queue {
                items: VecDeque::new(),
                closed: false,
            }),
            query_cv: Condvar::new(),
            reads: Mutex::new(Queue {
                items: VecDeque::new(),
                closed: false,
            }),
            read_cv: Condvar::new(),
            closed: AtomicBool::new(false),
            addr: Mutex::new(addr),
        });
        let workers = match shared.spec.kind {
            ResolverKind::Udp => 1,
            ResolverKind::Tcp | ResolverKind::Https => shared.spec.worker.max(1),
        };
        let mut handles = Vec::with_capacity(usize::from(workers));
        for _ in 0..workers {
            let worker = Arc::clone(&shared);
            match thread::Builder::new()
                .name("xdns-resolver".to_owned())
                .stack_size(WORKER_STACK)
                .spawn(move || worker.run())
            {
                Ok(handle) => handles.push(handle),
                Err(error) => {
                    shared.close();
                    for handle in handles {
                        let _ = handle.join();
                    }
                    return Err(io::Error::other(format!("xdns worker thread: {error}")));
                }
            }
        }
        Ok(Self {
            shared,
            handles: Mutex::new(handles),
        })
    }
}

impl Resolver for WorkerResolver {
    fn send(&self, query: &[u8]) {
        self.shared.push_query(query);
    }

    fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.shared.recv(buf)
    }

    fn addr(&self) -> SocketAddr {
        *self.shared.addr.lock().unwrap()
    }

    fn close(&self) {
        self.shared.close();
        let mut handles = self.handles.lock().unwrap();
        for handle in handles.drain(..) {
            let _ = handle.join();
        }
    }
}

impl Drop for WorkerResolver {
    fn drop(&mut self) {
        self.close();
    }
}

impl Shared {
    fn push_query(&self, query: &[u8]) {
        if self.closed.load(Ordering::SeqCst) {
            return;
        }
        let mut queue = self.queries.lock().unwrap();
        if queue.closed || queue.items.len() >= QUEUE_LIMIT {
            return;
        }
        queue.items.push_back(query.to_vec());
        self.query_cv.notify_one();
    }

    fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        let mut queue = self.reads.lock().unwrap();
        loop {
            if let Some(answer) = queue.items.pop_front() {
                let len = answer.len().min(buf.len());
                buf[..len].copy_from_slice(&answer[..len]);
                return Ok(len);
            }
            if queue.closed {
                return Err(io::Error::from(io::ErrorKind::BrokenPipe));
            }
            queue = self.read_cv.wait(queue).unwrap();
        }
    }

    fn close(&self) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        {
            let mut queries = self.queries.lock().unwrap();
            queries.closed = true;
            self.query_cv.notify_all();
        }
        {
            let mut reads = self.reads.lock().unwrap();
            reads.closed = true;
            self.read_cv.notify_all();
        }
    }

    fn run(&self) {
        let mut carrier = Carrier::new(*self.addr.lock().unwrap());
        loop {
            let query = {
                let mut queue = self.queries.lock().unwrap();
                while queue.items.is_empty() && !queue.closed {
                    queue = self.query_cv.wait(queue).unwrap();
                }
                if queue.closed {
                    return;
                }
                queue.items.pop_front().unwrap()
            };
            let Some(answer) = carrier.answer(&self.spec, &query) else {
                continue;
            };
            let mut reads = self.reads.lock().unwrap();
            if reads.closed {
                return;
            }
            if reads.items.len() < READ_LIMIT {
                reads.items.push_back(answer);
                self.read_cv.notify_one();
            }
        }
    }
}

/// The resolver transports one worker keeps between queries. A UDP or TCP
/// session, an HTTP/2 session and an HTTP/3 connection each survive a successful
/// exchange; a failed reuse is replaced and the query is tried once on the fresh
/// session, so an idle close does not lose a query.
struct Carrier {
    fallback: SocketAddr,
    udp: Option<UdpSession>,
    tcp: Option<TcpSession>,
    doh: Option<DohTlsSession>,
    h3: Option<Arc<crate::xhttp_h3::H3Client>>,
}

impl Carrier {
    fn new(fallback: SocketAddr) -> Self {
        Self {
            fallback,
            udp: None,
            tcp: None,
            doh: None,
            h3: None,
        }
    }

    fn answer(&mut self, spec: &ResolverSpec, query: &[u8]) -> Option<Vec<u8>> {
        match spec.kind {
            ResolverKind::Udp => self.answer_udp(spec, query),
            ResolverKind::Tcp => self.answer_tcp(spec, query),
            ResolverKind::Https if spec.h3 => self.answer_h3(spec, query),
            ResolverKind::Https => self.answer_doh(spec, query),
        }
    }

    fn answer_udp(&mut self, spec: &ResolverSpec, query: &[u8]) -> Option<Vec<u8>> {
        let reused = self.udp.is_some();
        if !reused {
            self.udp = UdpSession::open(&spec.host, spec.port, None, QUERY_TIMEOUT).ok();
        }
        if let Ok(answer) = self.udp.as_mut()?.exchange(query, QUERY_TIMEOUT) {
            Some(answer)
        } else {
            self.udp = None;
            if !reused {
                return None;
            }
            self.udp = UdpSession::open(&spec.host, spec.port, None, QUERY_TIMEOUT).ok();
            self.udp.as_mut()?.exchange(query, QUERY_TIMEOUT).ok()
        }
    }

    fn answer_tcp(&mut self, spec: &ResolverSpec, query: &[u8]) -> Option<Vec<u8>> {
        let reused = self.tcp.is_some();
        if !reused {
            self.tcp =
                TcpSession::open(&spec.host, spec.port, None, None, QUERY_TIMEOUT, true).ok();
        }
        if let Ok(answer) = self.tcp.as_mut()?.exchange(query, QUERY_TIMEOUT) {
            Some(answer)
        } else {
            self.tcp = None;
            if !reused {
                return None;
            }
            self.tcp =
                TcpSession::open(&spec.host, spec.port, None, None, QUERY_TIMEOUT, true).ok();
            self.tcp.as_mut()?.exchange(query, QUERY_TIMEOUT).ok()
        }
    }

    fn answer_doh(&mut self, spec: &ResolverSpec, query: &[u8]) -> Option<Vec<u8>> {
        let reused = self.doh.as_ref().is_some_and(DohTlsSession::reusable);
        if !reused {
            self.doh = None;
        }
        if self.doh.is_none() {
            self.doh = Self::open_doh(spec);
        }
        match self.doh.as_mut()?.exchange_status(query, QUERY_TIMEOUT) {
            Ok((200, answer)) => Some(answer),
            Ok(_) => None,
            Err(_) => {
                self.doh = None;
                if !reused {
                    return None;
                }
                self.doh = Self::open_doh(spec);
                match self.doh.as_mut()?.exchange_status(query, QUERY_TIMEOUT) {
                    Ok((200, answer)) => Some(answer),
                    Ok(_) => None,
                    Err(_) => {
                        self.doh = None;
                        None
                    }
                }
            }
        }
    }

    fn open_doh(spec: &ResolverSpec) -> Option<DohTlsSession> {
        DohTlsSession::open(
            &spec.host,
            spec.port,
            &spec.path,
            spec.tls.as_deref(),
            QUERY_TIMEOUT,
        )
        .ok()
    }

    fn answer_h3(&mut self, spec: &ResolverSpec, query: &[u8]) -> Option<Vec<u8>> {
        let reused = self.h3.as_ref().is_some_and(|client| client.reusable());
        if !reused {
            self.h3 = None;
        }
        if let Ok(answer) = self.ask_h3(spec, query) {
            answer
        } else {
            self.h3 = None;
            if !reused {
                return None;
            }
            if let Ok(answer) = self.ask_h3(spec, query) {
                answer
            } else {
                self.h3 = None;
                None
            }
        }
    }

    fn ask_h3(&mut self, spec: &ResolverSpec, query: &[u8]) -> Result<Option<Vec<u8>>, String> {
        if self.h3.is_none() {
            let peer =
                crate::proxy::resolve_endpoint(&spec.host, spec.port).unwrap_or(self.fallback);
            let tls = spec.tls.as_deref().cloned().unwrap_or_default();
            self.h3 = crate::xhttp_h3::H3Client::connect_tuned(
                peer,
                &spec.host,
                &tls,
                spec.quic.as_ref(),
                false,
            );
            if self.h3.is_none() {
                return Err("dns h3 connect".to_owned());
            }
        }
        let client = self.h3.as_ref().unwrap();
        let authority = h3_authority(&spec.host, spec.port);
        let head = format!(
            "POST {} HTTP/1.1\r\nAccept: application/dns-message\r\nContent-Type: application/dns-message\r\n",
            spec.path
        );
        match client.ask(
            &head,
            &authority,
            Some(query),
            Some(ferrox_core::dns::MESSAGE_MAX),
        ) {
            Ok((200, answer)) => Ok(Some(answer)),
            Ok(_) => Ok(None),
            Err(error) => Err(error.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Carrier, ResolverKind, ResolverSpec};
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpListener, UdpSocket};

    #[test]
    fn a_closed_tcp_resolver_is_replaced_for_the_query() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("the tcp server binds");
        let port = listener.local_addr().expect("the tcp address").port();
        let server = std::thread::spawn(move || {
            let mut peers = Vec::new();
            for answer in [b"one".as_slice(), b"two".as_slice()] {
                let (mut stream, peer) = listener.accept().expect("the tcp query");
                peers.push(peer);
                let mut head = [0u8; 2];
                stream.read_exact(&mut head).expect("the tcp length");
                let length = usize::from(u16::from_be_bytes(head));
                let mut query = vec![0u8; length];
                stream.read_exact(&mut query).expect("the tcp body");
                let mut reply = vec![query[0], query[1]];
                reply.extend_from_slice(answer);
                stream
                    .write_all(&(reply.len() as u16).to_be_bytes())
                    .expect("the tcp reply length");
                stream.write_all(&reply).expect("the tcp reply");
            }
            peers
        });
        let spec = ResolverSpec {
            kind: ResolverKind::Tcp,
            host: "127.0.0.1".to_owned(),
            port,
            path: "/".to_owned(),
            worker: 1,
            tls: None,
            h3: false,
            quic: None,
        };
        let mut carrier = Carrier::new(SocketAddr::from(([0, 0, 0, 0], 0)));
        let first = carrier.answer(&spec, b"q1").expect("the first answer");
        assert_eq!(&first[2..], b"one");
        let second = carrier.answer(&spec, b"q2").expect("the second answer");
        assert_eq!(&second[2..], b"two");
        let peers = server.join().expect("the server finishes");
        assert_eq!(peers.len(), 2, "the closed stream is replaced");
    }

    #[test]
    fn one_udp_worker_keeps_one_resolver_socket() {
        let server = UdpSocket::bind("127.0.0.1:0").expect("the udp server binds");
        let port = server.local_addr().expect("the udp address").port();
        let server = std::thread::spawn(move || {
            let mut peers = Vec::new();
            for answer in [b"one".as_slice(), b"two".as_slice()] {
                let mut query = [0u8; 64];
                let (read, peer) = server.recv_from(&mut query).expect("the udp query");
                peers.push(peer);
                let mut reply = vec![query[0], query[1]];
                reply.extend_from_slice(answer);
                server.send_to(&reply, peer).expect("the udp answer");
                assert!(read > 1, "the query carries an id");
            }
            peers
        });
        let spec = ResolverSpec {
            kind: ResolverKind::Udp,
            host: "127.0.0.1".to_owned(),
            port,
            path: "/".to_owned(),
            worker: 1,
            tls: None,
            h3: false,
            quic: None,
        };
        let mut carrier = Carrier::new(SocketAddr::from(([0, 0, 0, 0], 0)));
        let first = carrier.answer(&spec, b"q1").expect("the first answer");
        assert_eq!(&first[..2], b"q1");
        assert_eq!(&first[2..], b"one");
        let second = carrier.answer(&spec, b"q2").expect("the second answer");
        assert_eq!(&second[..2], b"q2");
        assert_eq!(&second[2..], b"two");
        let peers = server.join().expect("the server finishes");
        assert_eq!(peers[0], peers[1], "both queries ride one socket");
    }
}

#[cfg(test)]
mod math_order5_cost {
    use super::{h3_authority, join_host_port, split_host_port};

    fn old_split_host_port(authority: &str) -> Option<(String, Option<u16>)> {
        if let Some(rest) = authority.strip_prefix('[') {
            let (host, tail) = rest.split_once(']')?;
            let port = match tail.strip_prefix(':') {
                Some(port) if !port.is_empty() => Some(port.parse().ok()?),
                Some(_) => return None,
                None => None,
            };
            return Some((host.to_owned(), port));
        }
        if authority.matches(':').count() > 1 {
            return Some((authority.to_owned(), None));
        }
        match authority.rsplit_once(':') {
            Some((host, port))
                if !host.is_empty()
                    && !port.is_empty()
                    && port.bytes().all(|byte| byte.is_ascii_digit()) =>
            {
                Some((host.to_owned(), Some(port.parse().ok()?)))
            }
            _ => Some((authority.to_owned(), None)),
        }
    }

    fn old_join_host_port(host: &str, port: u16) -> String {
        if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        }
    }

    fn old_h3_authority(host: &str, port: u16) -> String {
        let authority = if host.contains(':') {
            format!("[{host}]")
        } else {
            host.to_owned()
        };
        if port == 443 {
            authority
        } else {
            format!("{authority}:{port}")
        }
    }

    #[inline(never)]
    fn split_old(authority: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total += old_split_host_port(std::hint::black_box(authority))
                .map_or(0, |(host, port)| {
                    host.len() + usize::from(port.unwrap_or(0))
                });
        }
        total
    }

    #[inline(never)]
    fn split_fast(authority: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total += split_host_port(std::hint::black_box(authority)).map_or(0, |(host, port)| {
                host.len() + usize::from(port.unwrap_or(0))
            });
        }
        total
    }

    #[inline(never)]
    fn join_old(host: &str, port: u16, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total +=
                old_join_host_port(std::hint::black_box(host), std::hint::black_box(port)).len();
        }
        total
    }

    #[inline(never)]
    fn join_fast(host: &str, port: u16, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total += join_host_port(std::hint::black_box(host), std::hint::black_box(port)).len();
        }
        total
    }

    #[inline(never)]
    fn h3_old(host: &str, port: u16, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total += old_h3_authority(std::hint::black_box(host), std::hint::black_box(port)).len();
        }
        total
    }

    #[inline(never)]
    fn h3_fast(host: &str, port: u16, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total += h3_authority(std::hint::black_box(host), std::hint::black_box(port)).len();
        }
        total
    }

    #[test]
    fn the_xdns_endpoint_costs_one_format() {
        for authority in [
            "dns.example:53",
            "dns.example",
            "[2001:db8::1]:853",
            "[2001:db8::1]",
            "2001:db8::1",
            "host:",
            ":53",
            "host:0",
            "host:65535",
            "host:65536",
            "a:b:c",
            "",
        ] {
            assert_eq!(
                split_host_port(authority),
                old_split_host_port(authority),
                "{authority}"
            );
        }
        for (host, port) in [
            ("dns.example", 53),
            ("2001:db8::1", 53),
            ("[::1]", 53),
            ("", 0),
        ] {
            assert_eq!(
                join_host_port(host, port),
                old_join_host_port(host, port),
                "{host}:{port}"
            );
        }
        assert_eq!(
            split_fast("dns.example:53", 64),
            split_old("dns.example:53", 64)
        );
        assert_eq!(
            join_fast("2001:db8::1", 53, 64),
            join_old("2001:db8::1", 53, 64)
        );
    }

    #[test]
    fn the_h3_authority_costs_one_format() {
        for (host, port) in [
            ("dns.example", 443),
            ("dns.example", 8443),
            ("2001:db8::1", 443),
            ("2001:db8::1", 8443),
        ] {
            assert_eq!(
                h3_authority(host, port),
                old_h3_authority(host, port),
                "{host}:{port}"
            );
        }
        assert_eq!(
            h3_fast("2001:db8::1", 8443, 64),
            h3_old("2001:db8::1", 8443, 64)
        );
    }
}
