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

fn join_host_port(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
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
            let Some(answer) = self.answer(&query) else {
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

    fn answer(&self, query: &[u8]) -> Option<Vec<u8>> {
        match self.spec.kind {
            ResolverKind::Udp => crate::dnsnet::udp(
                &self.spec.host,
                self.spec.port,
                query,
                None,
                None,
                QUERY_TIMEOUT,
                true,
            )
            .ok(),
            ResolverKind::Tcp => crate::dnsnet::tcp(
                &self.spec.host,
                self.spec.port,
                query,
                None,
                None,
                QUERY_TIMEOUT,
                true,
            )
            .ok(),
            ResolverKind::Https => self.https(query),
        }
    }

    fn https(&self, query: &[u8]) -> Option<Vec<u8>> {
        if self.spec.h3 {
            let peer = crate::proxy::resolve_endpoint(&self.spec.host, self.spec.port)
                .unwrap_or_else(|| *self.addr.lock().unwrap());
            let tls = self.spec.tls.as_deref().cloned().unwrap_or_default();
            let client = crate::xhttp_h3::H3Client::connect_tuned(
                peer,
                &self.spec.host,
                &tls,
                self.spec.quic.as_ref(),
                false,
            )?;
            let authority = if self.spec.host.contains(':') {
                format!("[{}]", self.spec.host)
            } else {
                self.spec.host.clone()
            };
            let authority = if self.spec.port == 443 {
                authority
            } else {
                format!("{authority}:{}", self.spec.port)
            };
            let head = format!(
                "POST {} HTTP/1.1\r\nAccept: application/dns-message\r\nContent-Type: application/dns-message\r\n",
                self.spec.path
            );
            let (status, answer) = client
                .ask(
                    &head,
                    &authority,
                    Some(query),
                    Some(ferrox_core::dns::MESSAGE_MAX),
                )
                .ok()?;
            return (status == 200).then_some(answer);
        }
        crate::dnsnet::doh_tls(
            &self.spec.host,
            self.spec.port,
            &self.spec.path,
            query,
            self.spec.tls.as_deref(),
            QUERY_TIMEOUT,
        )
        .ok()
    }
}
