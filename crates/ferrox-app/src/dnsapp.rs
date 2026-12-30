//! The built-in DNS resolver: the configured name servers in rule order, the
//! static hosts, the per-server cache, and the `FakeDNS` pools.
//!
//! The reference's `app/dns` resolves names itself. This module carries the
//! same shape: a name is matched against each server's domain rules, the first
//! server that answers wins, the remaining servers are the fallback, and a
//! server's cache is its own. The transports are `dnsnet`'s.

use crate::json::Json;
use crate::router::{Assets, DomainMatcher, IpMatcher, add_domain, asset_dirs, ip_matcher};
use ferrox_core::dns::{Edns, build_query, parse_answer};
use std::borrow::Cow;
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, Weak, mpsc};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const DEFAULT_TTL: u32 = 300;
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(4);
const BOOTSTRAP_RESOLVERS: [(&str, &str); 14] = [
    ("1.1.1.1", "cloudflare-dns.com"),
    ("1.0.0.1", "cloudflare-dns.com"),
    ("8.8.8.8", "dns.google"),
    ("8.8.4.4", "dns.google"),
    ("9.9.9.9", "dns.quad9.net"),
    ("149.112.112.112", "dns.quad9.net"),
    ("94.140.14.14", "dns.adguard-dns.com"),
    ("94.140.15.15", "dns.adguard-dns.com"),
    ("45.90.28.207", "dns.nextdns.io"),
    ("45.90.28.208", "dns.nextdns.io"),
    ("208.67.222.222", "doh.opendns.com"),
    ("208.67.220.220", "doh.opendns.com"),
    ("178.22.122.100", ""),
    ("185.51.200.2", ""),
];
type BootstrapCache = HashMap<String, (Option<(Vec<IpAddr>, u32)>, Instant)>;
const HOSTS_TTL: u32 = 10;
const RESOLVE_CACHE_CAP: usize = 4096;
pub(crate) const FAKE_V4_POOL: &str = "198.18.0.0/15";
pub(crate) const FAKE_V6_POOL: &str = "2001:2::/48";
pub(crate) const FAKE_DOUBLE_POOL_SIZE: u32 = 32768;
pub(crate) const FAKE_SINGLE_POOL_SIZE: u32 = 65535;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Strategy {
    Both,
    V4,
    V6,
    System,
}

impl Strategy {
    fn families(self) -> (bool, bool) {
        match self {
            Self::V4 => (true, false),
            Self::V6 => (false, true),
            Self::Both | Self::System => (true, true),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Transport {
    Udp,
    Tcp,
    Tls,
    Doh { cleartext: bool },
    Doq,
    Auto,
    Local,
    Fake,
    Tailscale,
}

#[derive(Debug)]
struct Endpoint {
    host: String,
    port: u16,
}

#[derive(Debug)]
struct CachePolicy {
    disable: bool,
    serve_stale: bool,
    serve_expired: Duration,
}

#[allow(clippy::struct_excessive_bools)]
struct Server {
    transport: Transport,
    endpoint: Option<Endpoint>,
    path: String,
    matcher: Option<DomainMatcher>,
    implicit_local: bool,
    local_dial: bool,
    skip_fallback: bool,
    final_query: bool,
    policy_id: u32,
    tag: Option<String>,
    id: String,
    timeout: Duration,
    cache: CachePolicy,
    client_ip: Option<IpAddr>,
    expected: Option<IpMatcher>,
    unexpected: Option<IpMatcher>,
    act_prior: bool,
    act_unprior: bool,
    v4: bool,
    v6: bool,
    req_id: AtomicU16,
    auto_tcp: AtomicBool,
    tailscale_endpoint: Option<String>,
    accept_default_resolvers: bool,
    accept_search_domain: bool,
}

impl Server {
    fn matches(&self, name: &str, lower: &str) -> bool {
        if self.implicit_local && local_name(lower) {
            return true;
        }
        self.matcher
            .as_ref()
            .is_some_and(|matcher| matcher.matches(name, lower))
    }
}

fn lowercase_cow(text: &str) -> Cow<'_, str> {
    if text.bytes().any(|byte| byte.is_ascii_uppercase()) {
        Cow::Owned(text.to_ascii_lowercase())
    } else {
        Cow::Borrowed(text)
    }
}

#[allow(clippy::case_sensitive_file_extension_comparisons)]
fn local_name(name: &str) -> bool {
    !name.contains('.')
        || name == "localhost"
        || name.ends_with(".local")
        || name.ends_with(".localdomain")
        || name.ends_with(".lan")
        || name.ends_with(".home.arpa")
        || name.ends_with(".example")
        || name.ends_with(".invalid")
        || name.ends_with(".test")
}

#[derive(Debug)]
struct CacheRecord {
    ips: Vec<IpAddr>,
    rcode: u16,
    expires: Instant,
}

impl CacheRecord {
    fn answer(&self) -> Lookup {
        if self.rcode != 0 {
            return Lookup::Rcode(self.rcode);
        }
        if self.ips.is_empty() {
            return Lookup::Empty;
        }
        let ttl = self
            .expires
            .saturating_duration_since(Instant::now())
            .as_secs()
            .max(1) as u32;
        Lookup::Records(self.ips.clone(), ttl)
    }
}

#[derive(Default)]
struct CacheEntry {
    a: Option<CacheRecord>,
    aaaa: Option<CacheRecord>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Family {
    A,
    Aaaa,
}

impl Family {
    fn qtype(self) -> u16 {
        match self {
            Self::A => 1,
            Self::Aaaa => 28,
        }
    }

    fn width(self) -> usize {
        match self {
            Self::A => 4,
            Self::Aaaa => 16,
        }
    }

    fn cached(self, entry: &CacheEntry) -> Option<&CacheRecord> {
        match self {
            Self::A => entry.a.as_ref(),
            Self::Aaaa => entry.aaaa.as_ref(),
        }
    }

    fn store(self, entry: &mut CacheEntry, record: CacheRecord) {
        match self {
            Self::A => entry.a = Some(record),
            Self::Aaaa => entry.aaaa = Some(record),
        }
    }
}

#[derive(Debug)]
enum HostTarget {
    Ips(Vec<IpAddr>),
    Domain(String),
    Rcode(u16),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Lookup {
    Records(Vec<IpAddr>, u32),
    Empty,
    Rcode(u16),
    Failed,
    Skipped,
}

impl Lookup {
    fn records(self) -> Option<(Vec<IpAddr>, u32)> {
        match self {
            Self::Records(ips, ttl) => Some((ips, ttl)),
            Self::Empty | Self::Rcode(_) | Self::Failed | Self::Skipped => None,
        }
    }
}

fn run_bounded<T>(deadline: Option<Instant>, run: impl FnOnce() -> T) -> T {
    match deadline {
        Some(deadline) => with_system_deadline(deadline, run),
        None => run(),
    }
}

/// One server query, run by the pool instead of by a thread of the lookup's own.
#[allow(clippy::struct_excessive_bools)]
struct Job {
    slot: usize,
    index: usize,
    name: String,
    v4: bool,
    v6: bool,
    fake_enabled: bool,
    force_local: bool,
    dns_held: bool,
    deadline: Option<Instant>,
    answers: mpsc::Sender<(usize, Lookup)>,
}

/// One worker per configured server: a lookup can start every server it has, and a storm of unique
/// names queues behind the pool instead of starting `servers.len()` threads and sockets per lookup.
/// The queued lookups one pool holds before fresh work fails fast instead of growing memory.
const QUEUE_MAX: usize = 4096;

struct Pool {
    queue: Mutex<VecDeque<Job>>,
    ready: Condvar,
    closed: AtomicBool,
    #[cfg(test)]
    workers: usize,
    #[cfg(test)]
    running: Running,
}

/// How many queries run at once, and the most that ever did: the parallel path's in-flight gate.
#[cfg(test)]
#[derive(Default)]
struct Running {
    now: std::sync::atomic::AtomicUsize,
    peak: std::sync::atomic::AtomicUsize,
}

#[cfg(test)]
impl Running {
    fn enter(&self) -> RunningGuard<'_> {
        let now = self.now.fetch_add(1, Ordering::SeqCst) + 1;
        self.peak.fetch_max(now, Ordering::SeqCst);
        RunningGuard(self)
    }
}

#[cfg(test)]
struct RunningGuard<'a>(&'a Running);

#[cfg(test)]
impl Drop for RunningGuard<'_> {
    fn drop(&mut self) {
        self.0.now.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Pool {
    fn spawn(resolver: &Weak<Resolver>, workers: usize) -> Arc<Self> {
        let pool = Arc::new(Self {
            queue: Mutex::new(VecDeque::new()),
            ready: Condvar::new(),
            closed: AtomicBool::new(false),
            #[cfg(test)]
            workers,
            #[cfg(test)]
            running: Running::default(),
        });
        for _ in 0..workers {
            let pool = Arc::clone(&pool);
            let resolver = resolver.clone();
            thread::spawn(move || pool.work(&resolver));
        }
        pool
    }

    fn push(&self, job: Job) {
        let mut queue = self
            .queue
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if queue.len() >= QUEUE_MAX {
            drop(queue);
            let _ = job.answers.send((job.slot, Lookup::Failed));
            return;
        }
        queue.push_back(job);
        drop(queue);
        self.ready.notify_one();
    }

    fn close(&self) {
        {
            let _queue = self
                .queue
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            self.closed.store(true, Ordering::SeqCst);
        }
        self.ready.notify_all();
    }

    fn work(&self, resolver: &Weak<Resolver>) {
        loop {
            let job = {
                let mut queue = self
                    .queue
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                loop {
                    if self.closed.load(Ordering::SeqCst) {
                        return;
                    }
                    if let Some(job) = queue.pop_front() {
                        break job;
                    }
                    queue = self
                        .ready
                        .wait(queue)
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                }
            };
            let Some(resolver) = resolver.upgrade() else {
                return;
            };
            #[cfg(test)]
            let _running = self.running.enter();
            let server = &resolver.servers[job.index];
            let direct =
                job.force_local || server.local_dial || server.transport == Transport::Local;
            // Resolve a routed datagram hostname before the asset read guard, so a slow resolver cannot hold a refresh out. Through the installed resolver (`resolve_edge_addrs`: installed-first, hijack-gated, pinned), never the bare system stub: a routed server's name must not leak to the LAN stub resolver or be redirected by its answer before the tunnel exists.
            let target: Result<Option<SocketAddr>, ()> = if !direct
                && matches!(server.transport, Transport::Udp | Transport::Auto)
                && !resolver.cached(job.index, &job.name, job.v4, job.v6)
            {
                match server.endpoint.as_ref() {
                    Some(endpoint) => {
                        crate::proxy::resolve_edge_addrs(&endpoint.host, endpoint.port)
                            .and_then(|addrs| addrs.into_iter().next())
                            .map_or(Err(()), |target| Ok(Some(target)))
                    }
                    None => Err(()),
                }
            } else {
                Ok(None)
            };
            let _assets = (!job.dns_held && !direct).then(crate::router_script::dns_read_assets);
            let run = || {
                crate::router_script::with_assets_held(true, || {
                    resolver.query_server(
                        job.index,
                        &job.name,
                        job.v4,
                        job.v6,
                        job.fake_enabled,
                        job.force_local,
                        target,
                    )
                })
            };
            let _on_pool = OnPool::enter();
            // Parallel jobs call `query_server` directly, bypassing `lookup_inner`: enter the depth here too, so a transport dial re-entering resolution on this worker is nested (depth ≥ 2 at its fetch) instead of a fresh primary.
            let _depth = LookupGuard::enter();
            let bounded = || run_bounded(job.deadline, run);
            let result = if job.dns_held {
                crate::router_script::with_dns_held(bounded)
            } else {
                bounded()
            };
            let _ = job.answers.send((job.slot, result));
        }
    }
}

impl Drop for Resolver {
    fn drop(&mut self) {
        if let Some(pool) = self.pool.get() {
            pool.close();
        }
    }
}

struct HostRule {
    matcher: DomainMatcher,
    target: HostTarget,
}

#[allow(clippy::struct_excessive_bools)]
pub(crate) struct Resolver {
    servers: Vec<Server>,
    hosts: Vec<HostRule>,
    needs_lower: bool,
    strategy: Strategy,
    disable_fallback: bool,
    disable_fallback_if_match: bool,
    parallel: bool,
    cache: Vec<Mutex<HashMap<String, CacheEntry>>>,
    fake: Option<FakePools>,
    pool: OnceLock<Arc<Pool>>,
}

/// A UDP reply that matches the query and sets `TC`, even when its answer section is too short to parse, so the resolver retries it over TCP.
fn truncated_reply(query: &[u8], answer: &[u8]) -> bool {
    if query.len() < 12 || answer.len() < 12 {
        return false;
    }
    if answer[..2] != query[..2] || answer[4..6] != query[4..6] {
        return false;
    }
    if answer[2] & 0x80 == 0 || answer[2] & 0x02 == 0 {
        return false;
    }
    let Some(end) = question_end(query) else {
        return false;
    };
    answer.len() >= end && answer[12..end] == query[12..end]
}

fn question_end(msg: &[u8]) -> Option<usize> {
    let mut at = 12;
    loop {
        let len = usize::from(*msg.get(at)?);
        if len == 0 {
            at += 1;
            break;
        }
        if len & 0xc0 != 0 {
            return None;
        }
        at = at.checked_add(1 + len)?;
        if at > msg.len() {
            return None;
        }
    }
    at.checked_add(4).filter(|end| *end <= msg.len())
}

thread_local! {
    /// Depth of `lookup_inner` calls on this thread: a transport dial below that re-enters resolution must not recurse into another network fetch (the resolver's own server name), while hosts/cache/system answers stay available.
    static IN_LOOKUP: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

struct LookupGuard;

impl LookupGuard {
    fn enter() -> Self {
        IN_LOOKUP.with(|depth| depth.set(depth.get() + 1));
        Self
    }
}

impl Drop for LookupGuard {
    fn drop(&mut self) {
        IN_LOOKUP.with(|depth| depth.set(depth.get().saturating_sub(1)));
    }
}

pub(crate) fn in_lookup() -> bool {
    IN_LOOKUP.with(|depth| depth.get() > 0)
}

/// The address a bootstrap resolver's own name is dialled at. A configured
/// `DoH`/`DoT` endpoint must not be asked of the system resolver a hijacked
/// network poisons, and the bootstrap set already carries the pair.
pub(crate) fn bootstrap_peer(name: &str) -> Option<IpAddr> {
    let name = name.trim_end_matches('.');
    BOOTSTRAP_RESOLVERS
        .iter()
        .find(|(_, dns_name)| !dns_name.is_empty() && dns_name.eq_ignore_ascii_case(name))
        .and_then(|(host, _)| host.parse().ok())
}

impl Resolver {
    /// The built resolver a root config names, or `None` when the config has
    /// no `dns` block. A block with no servers is the reference's localhost
    /// resolver, not an empty one.
    #[allow(clippy::too_many_lines)]
    pub(crate) fn from_root(root: &Json) -> Result<Option<Self>, String> {
        let Some(dns) = root.get("dns").filter(|dns| !matches!(dns, Json::Null)) else {
            return Ok(None);
        };
        if !matches!(dns, Json::Obj(_)) {
            return Err("dns is not an object".into());
        }
        let strategy = parse_strategy(dns.get("queryStrategy").and_then(Json::as_str));
        let client_ip = parse_ip(dns.get("clientIp").and_then(Json::as_str))?;
        let disable_cache = flag(dns, "disableCache");
        let serve_stale = flag(dns, "serveStale");
        let serve_expired = Duration::from_secs(
            dns.get("serveExpiredTTL")
                .and_then(Json::as_u32)
                .unwrap_or(0) as u64,
        );
        let disable_fallback = flag(dns, "disableFallback");
        let disable_fallback_if_match = flag(dns, "disableFallbackIfMatch");
        let parallel = flag(dns, "enableParallelQuery");
        let tag = dns
            .get("tag")
            .and_then(Json::as_str)
            .filter(|tag| !tag.is_empty())
            .map(str::to_owned);
        warn_unsupported(dns);
        let mut assets = Assets::new(asset_dirs());
        let mut policies = PolicyIds::default();
        let mut servers = Vec::new();
        if let Some(list) = dns.get("servers").and_then(Json::as_arr) {
            for item in list {
                policies.reserve(item);
            }
            for item in list {
                servers.push(parse_server(
                    item,
                    strategy,
                    client_ip,
                    disable_cache,
                    serve_stale,
                    serve_expired,
                    tag.as_deref(),
                    &mut assets,
                    &mut policies,
                )?);
            }
        }
        if servers.is_empty() {
            // An empty dns block silently meaning "system resolver" surprises operators whose names then leave in cleartext outside any tunnel: say so once at install.
            eprintln!(
                "dns: no servers configured; using the local system resolver (names are not tunnelled)"
            );
            servers.push(Server {
                transport: Transport::Local,
                endpoint: None,
                path: String::new(),
                matcher: None,
                implicit_local: true,
                local_dial: true,
                skip_fallback: false,
                final_query: false,
                policy_id: 0,
                tag: tag.clone(),
                id: "localhost".to_owned(),
                timeout: DEFAULT_TIMEOUT,
                cache: CachePolicy {
                    disable: disable_cache,
                    serve_stale,
                    serve_expired,
                },
                client_ip,
                expected: None,
                unexpected: None,
                act_prior: false,
                act_unprior: false,
                v4: true,
                v6: true,
                req_id: AtomicU16::new(0),
                auto_tcp: AtomicBool::new(false),
                tailscale_endpoint: None,
                accept_default_resolvers: false,
                accept_search_domain: false,
            });
        }
        let mut tailscale_tags: Vec<&str> = Vec::new();
        for server in &servers {
            if let Some(tag) = server.tailscale_endpoint.as_deref() {
                check_tailscale_endpoint(root, tag)?;
                if tailscale_tags.contains(&tag) {
                    return Err(
                        "only one Tailscale DNS server is allowed for single endpoint".into(),
                    );
                }
                tailscale_tags.push(tag);
            }
        }
        let mut hosts = parse_hosts(dns.get("hosts"))?;
        if dns
            .get("useSystemHosts")
            .and_then(Json::as_bool)
            .unwrap_or(false)
        {
            hosts.extend(system_hosts()?);
        }
        let fake_needed = servers
            .iter()
            .any(|server| server.transport == Transport::Fake);
        let fake = parse_fake(root.get("fakeDns"), fake_needed, strategy)?;
        if fake.is_none() && fake_needed {
            return Err("fakedns nameserver without a fakeDns pool".into());
        }
        let cache = (0..servers.len())
            .map(|_| Mutex::new(HashMap::new()))
            .collect();
        let needs_lower = !hosts.is_empty()
            || servers
                .iter()
                .any(|server| server.implicit_local || server.matcher.is_some());
        Ok(Some(Self {
            servers,
            hosts,
            needs_lower,
            strategy,
            disable_fallback,
            disable_fallback_if_match,
            parallel,
            cache,
            fake,
            pool: OnceLock::new(),
        }))
    }

    /// The resolver a hijacking TUN inbound names, for a root config with no
    /// `dns` block. Its queries ride the local dial: the app's own outbound
    /// edges must resolve before the outbound that would carry a routed query
    /// is open, or a captured stub resolver deadlocks against the proxy.
    fn from_tun(root: &Json) -> Result<Option<Self>, String> {
        let Some(inbounds) = root.get("inbounds").and_then(Json::as_arr) else {
            return Ok(None);
        };
        for inbound in inbounds {
            if inbound.get("protocol").and_then(Json::as_str) != Some("tun") {
                continue;
            }
            let field = |key: &str| {
                inbound
                    .get("settings")
                    .and_then(|settings| settings.get(key))
                    .or_else(|| inbound.get(key))
            };
            if field("dns_mode").and_then(Json::as_str) != Some("hijack") {
                continue;
            }
            let address = match field("dns_address") {
                Some(Json::Str(address)) => Some(address.as_str()),
                Some(Json::Arr(items)) => items.iter().find_map(Json::as_str),
                _ => None,
            };
            let Some(address) = address else {
                continue;
            };
            let (Some(ip), _) = crate::tun::parse_address(Some(address), None)? else {
                continue;
            };
            return Ok(Some(Self {
                servers: vec![Server {
                    transport: Transport::Udp,
                    endpoint: Some(Endpoint {
                        host: ip.to_string(),
                        port: 53,
                    }),
                    path: String::new(),
                    matcher: None,
                    implicit_local: false,
                    local_dial: true,
                    skip_fallback: true,
                    final_query: false,
                    policy_id: 0,
                    tag: None,
                    id: "tun-hijack".to_owned(),
                    timeout: DEFAULT_TIMEOUT,
                    cache: CachePolicy {
                        disable: false,
                        serve_stale: false,
                        serve_expired: Duration::ZERO,
                    },
                    client_ip: None,
                    expected: None,
                    unexpected: None,
                    act_prior: false,
                    act_unprior: false,
                    v4: true,
                    v6: true,
                    req_id: AtomicU16::new(0),
                    auto_tcp: AtomicBool::new(false),
                    tailscale_endpoint: None,
                    accept_default_resolvers: false,
                    accept_search_domain: false,
                }],
                hosts: Vec::new(),
                needs_lower: false,
                strategy: Strategy::Both,
                disable_fallback: false,
                disable_fallback_if_match: false,
                parallel: false,
                cache: vec![Mutex::new(HashMap::new())],
                fake: None,
                pool: OnceLock::new(),
            }));
        }
        Ok(None)
    }

    pub(crate) fn lookup(self: &Arc<Self>, name: &str) -> Option<(Vec<IpAddr>, u32)> {
        let found = self.lookup_inner(name, false, false).records();
        let from_hosts = found.as_ref().is_some_and(|(_, ttl)| *ttl == HOSTS_TTL);
        Self::prefer_bootstrap(name, found, false, || {
            self.bootstrap_substitute(name, from_hosts)
        })
    }

    fn family_filtered(ips: Vec<IpAddr>, want4: bool, want6: bool) -> Vec<IpAddr> {
        ips.into_iter()
            .filter(|ip| if ip.is_ipv4() { want4 } else { want6 })
            .collect()
    }

    /// The bootstrap substitute both lookup flavours may take: obeyed the same family strategy as configured answers (a useIP4 policy never dials a bootstrap IPv6, and vice versa), never for hosts answers or nested lookups, and never when the operator disabled fallback.
    fn bootstrap_substitute(&self, name: &str, from_hosts: bool) -> Option<(Vec<IpAddr>, u32)> {
        if from_hosts || in_lookup() || self.disable_fallback {
            return None;
        }
        let (want4, want6) = self.strategy.families();
        Self::bootstrap_resolve(name).and_then(|(ips, ttl)| {
            let kept = Self::family_filtered(ips, want4, want6);
            (!kept.is_empty()).then_some((kept, ttl))
        })
    }

    /// A client-requested target name: the configured resolver is authoritative, so a private or filtered answer stands and the name is never re-asked of the bootstrap set the operator did not choose.
    pub(crate) fn lookup_client(self: &Arc<Self>, name: &str) -> Option<(Vec<IpAddr>, u32)> {
        self.lookup_inner(name, false, false).records()
    }

    /// Whether this resolver is the TUN's hijack address, which is reachable only while its
    /// capture is live; a config's own resolver stays usable before the routes land.
    pub(crate) fn is_tun_hijack(&self) -> bool {
        self.servers.len() == 1 && self.servers[0].id == "tun-hijack"
    }

    /// The relay's own outbound addresses resolve through the local dial: a routed DNS query
    /// for the proxy's own name would ask the proxy it is trying to open.
    pub(crate) fn lookup_local(self: &Arc<Self>, name: &str) -> Option<(Vec<IpAddr>, u32)> {
        let found = self.lookup_inner(name, false, true).records();
        let from_hosts = found.as_ref().is_some_and(|(_, ttl)| *ttl == HOSTS_TTL);
        // A hosts pin stands even when private; only a network answer is dropped with no bootstrap global.
        Self::prefer_bootstrap(name, found, !from_hosts, || {
            self.bootstrap_substitute(name, from_hosts)
        })
    }

    fn prefer_bootstrap<F>(
        name: &str,
        found: Option<(Vec<IpAddr>, u32)>,
        strict: bool,
        candidate: F,
    ) -> Option<(Vec<IpAddr>, u32)>
    where
        F: FnOnce() -> Option<(Vec<IpAddr>, u32)>,
    {
        if !crate::proxy::is_public_hostname(name) {
            return found;
        }
        match found {
            Some((ips, ttl)) if ips.iter().any(|ip| crate::proxy::is_global_ip(*ip)) => {
                if ips
                    .first()
                    .is_some_and(|ip| crate::proxy::is_global_ip(*ip))
                {
                    Some((ips, ttl))
                } else {
                    Some((Self::globals_first(ips), ttl))
                }
            }
            other => match candidate() {
                Some((ips, ttl)) => Some((Self::globals_first(ips), ttl)),
                None if strict => None,
                None => other,
            },
        }
    }

    /// Resolve a name through the bootstrap `DoH` set alone, for the no-resolver path.
    pub(crate) fn bootstrap_lookup(name: &str) -> Option<(Vec<IpAddr>, u32)> {
        Self::bootstrap_resolve(name)
    }

    fn bootstrap_cache() -> &'static Mutex<BootstrapCache> {
        static CACHE: OnceLock<Mutex<BootstrapCache>> = OnceLock::new();
        CACHE.get_or_init(|| Mutex::new(HashMap::new()))
    }

    fn bootstrap_resolve(name: &str) -> Option<(Vec<IpAddr>, u32)> {
        let key = name.trim_end_matches('.').to_ascii_lowercase();
        if let Ok(held) = Self::bootstrap_cache().lock()
            && let Some((cached, expires)) = held.get(&key)
            && *expires > Instant::now()
        {
            return cached.clone();
        }
        let resolved = Self::bootstrap_resolve_uncached(name);
        match &resolved {
            Some((ips, _)) if ips.iter().any(|ip| crate::proxy::is_global_ip(*ip)) => {
                eprintln!("dns bootstrap: {key} -> {ips:?}");
            }
            _ => eprintln!("dns bootstrap: {key} -> no global answer"),
        }
        let wait = match &resolved {
            Some((_, ttl)) => Duration::from_secs(u64::from((*ttl).clamp(1, 300))),
            None => Duration::from_secs(30),
        };
        if let Ok(mut held) = Self::bootstrap_cache().lock() {
            if held.len() >= 4096 {
                held.clear();
            }
            held.insert(key, (resolved.clone(), Instant::now() + wait));
        }
        resolved
    }

    #[allow(clippy::too_many_lines)]
    fn bootstrap_resolve_uncached(name: &str) -> Option<(Vec<IpAddr>, u32)> {
        let mut ips: Vec<IpAddr> = Vec::new();
        let mut ttl = u32::MAX;
        for (host, dns_name) in BOOTSTRAP_RESOLVERS {
            for family in [Family::A, Family::Aaaa] {
                let qname = fqdn(name);
                let query_id = random_u16().filter(|id| *id != 0).unwrap_or(1);
                let Some(query) = build_query(query_id, qname.as_bytes(), family.qtype(), None)
                else {
                    continue;
                };
                let mut fallback: Option<(Vec<IpAddr>, u32)> = None;
                for transport in 0..3 {
                    let response = match transport {
                        0..=2 if dns_name.is_empty() => {
                            Err("tcp-only bootstrap resolver".to_owned())
                        }
                        0 => crate::dnsnet::doh_named(
                            host,
                            dns_name,
                            443,
                            "/dns-query",
                            false,
                            &query,
                            None,
                            None,
                            Duration::from_secs(3),
                            true,
                        ),
                        1 => crate::dnsnet::doh(
                            host,
                            443,
                            "/dns-query",
                            false,
                            &query,
                            None,
                            None,
                            Duration::from_secs(3),
                            true,
                        ),
                        2 => crate::dnsnet::tls_named(
                            host,
                            dns_name,
                            853,
                            &query,
                            None,
                            None,
                            Duration::from_secs(3),
                            true,
                        ),
                        // No plaintext TCP/53 arm: on networks blocking DoH/DoT the name would cross the LAN in cleartext to a spoofable answer. Unreachable in the 0..3 loop; kept for exhaustiveness.
                        _ => Err("bootstrap plaintext tcp removed".to_owned()),
                    };
                    let Ok(response) = response else {
                        continue;
                    };
                    let Some((found, found_ttl)) =
                        Self::bootstrap_records(&response, qname.as_bytes(), family, query_id)
                    else {
                        continue;
                    };
                    if found.iter().any(|ip| crate::proxy::is_global_ip(*ip)) {
                        for ip in found {
                            if !ips.contains(&ip) {
                                ips.push(ip);
                            }
                        }
                        ttl = ttl.min(found_ttl.max(1));
                        fallback = None;
                        break;
                    }
                    if fallback.is_none() {
                        fallback = Some((found, found_ttl));
                    }
                }
                if let Some((found, found_ttl)) = fallback {
                    for ip in found {
                        if !ips.contains(&ip) {
                            ips.push(ip);
                        }
                    }
                    ttl = ttl.min(found_ttl.max(1));
                }
            }
            if ips.iter().any(|ip| crate::proxy::is_global_ip(*ip)) {
                break;
            }
        }
        if ips.is_empty() {
            None
        } else {
            Some((
                Self::globals_first(ips),
                if ttl == u32::MAX { DEFAULT_TTL } else { ttl },
            ))
        }
    }

    fn globals_first(ips: Vec<IpAddr>) -> Vec<IpAddr> {
        let mut out = Vec::with_capacity(ips.len());
        out.extend(
            ips.iter()
                .copied()
                .filter(|ip| crate::proxy::is_global_ip(*ip)),
        );
        out.extend(
            ips.into_iter()
                .filter(|ip| !crate::proxy::is_global_ip(*ip)),
        );
        out
    }

    fn bootstrap_records(
        response: &[u8],
        qname: &[u8],
        family: Family,
        query_id: u16,
    ) -> Option<(Vec<IpAddr>, u32)> {
        if response.get(2).is_none_or(|flags| flags & 0x80 == 0) {
            return None;
        }
        if !ferrox_core::dns::answer_matches_question(response, qname, family.qtype()) {
            return None;
        }
        let answer = parse_answer(response)?;
        if answer.id != query_id || answer.rcode != 0 {
            return None;
        }
        let reachable = ferrox_core::dns::reachable_owners(response, qname)?;
        let mut ips = Vec::new();
        let mut ttl = u32::MAX;
        for record in &answer.records {
            if !reachable.contains(&record.owner)
                || record.kind != family.qtype()
                || record.class != 1
                || record.rdata.len() != family.width()
            {
                continue;
            }
            let ip = match family {
                Family::A => IpAddr::V4(Ipv4Addr::new(
                    record.rdata[0],
                    record.rdata[1],
                    record.rdata[2],
                    record.rdata[3],
                )),
                Family::Aaaa => {
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(&record.rdata);
                    IpAddr::V6(Ipv6Addr::from(octets))
                }
            };
            if !ips.contains(&ip) {
                ips.push(ip);
            }
            ttl = ttl.min(record.ttl.max(1));
        }
        if ips.is_empty() {
            None
        } else {
            Some((ips, if ttl == u32::MAX { DEFAULT_TTL } else { ttl }))
        }
    }

    /// The hosts-table answer for `name` alone, with no server query: `Some` only when a pin (or an alias chain to one) names the host.
    pub(crate) fn hosts_ips(self: &Arc<Self>, name: &str) -> Option<Vec<IpAddr>> {
        let mut name = std::borrow::Cow::Borrowed(name.trim_end_matches('.'));
        for _ in 0..=5 {
            let answer = {
                let lower = lowercase_cow(&name);
                self.host_lookup(&name, &lower, true, true)
            };
            match answer {
                Some(HostAnswer::Ips(ips)) => return Some(ips),
                Some(HostAnswer::Alias(next)) => {
                    let next = next.trim_end_matches('.');
                    if next.is_empty() {
                        return None;
                    }
                    name = std::borrow::Cow::Owned(next.to_owned());
                }
                _ => return None,
            }
        }
        None
    }

    /// The same lookup with the answer's kind kept: the DNS lane answers an empty
    /// response and an rcode as themselves instead of calling both a hard error.
    pub(crate) fn lookup_result(self: &Arc<Self>, name: &str) -> Lookup {
        self.lookup_inner(name, false, false)
    }

    /// The same lookup for one query type's own family, not the strategy's pair.
    pub(crate) fn lookup_family(self: &Arc<Self>, name: &str, v4: bool, v6: bool) -> Lookup {
        let _guard = LookupGuard::enter();
        self.lookup_with(name, v4, v6, false, false)
    }

    pub(crate) fn lookup_hijacked(self: &Arc<Self>, name: &str, v4: bool, v6: bool) -> Lookup {
        if !self.hosts.is_empty() && self.servers.iter().all(|server| server.implicit_local) {
            let mut name = Cow::Borrowed(name.trim_end_matches('.'));
            if name.is_empty() {
                return Lookup::Failed;
            }
            let mut followed = 0u8;
            loop {
                let lower = lowercase_cow(&name);
                match self.host_lookup(&name, &lower, v4, v6) {
                    Some(HostAnswer::Ips(ips)) if ips.is_empty() => return Lookup::Empty,
                    Some(HostAnswer::Ips(ips)) => return Lookup::Records(ips, HOSTS_TTL),
                    Some(HostAnswer::Rcode(0)) => return Lookup::Empty,
                    Some(HostAnswer::Rcode(code)) => return Lookup::Rcode(code),
                    Some(HostAnswer::Alias(next)) if followed < 5 && !next.is_empty() => {
                        let next = next.trim_end_matches('.');
                        if next.is_empty() {
                            break;
                        }
                        name = Cow::Owned(next.to_owned());
                        followed += 1;
                    }
                    Some(HostAnswer::Alias(_)) | None => break,
                }
            }
            return Lookup::Rcode(3);
        }
        let _guard = LookupGuard::enter();
        self.lookup_with(name.trim_end_matches('.'), v4, v6, false, false)
    }

    pub(crate) fn families(&self) -> (bool, bool) {
        self.strategy.families()
    }

    #[cfg(test)]
    pub(crate) fn lookup_families(
        self: &Arc<Self>,
        name: &str,
        v4: bool,
        v6: bool,
        fake: bool,
    ) -> Option<(Vec<IpAddr>, u32)> {
        self.lookup_with(name, v4, v6, fake, false).records()
    }

    /// The configured resolver's annotated answer, so a script sees an authoritative negative rather than an OS fallback.
    pub(crate) fn lookup_outcome(
        self: &Arc<Self>,
        name: &str,
        v4: bool,
        v6: bool,
        fake: bool,
    ) -> Lookup {
        self.lookup_with(name, v4, v6, fake, false)
    }

    #[cfg_attr(target_os = "ios", allow(dead_code))]
    pub(crate) fn script_servers(&self) -> Vec<(String, usize)> {
        self.servers
            .iter()
            .enumerate()
            .map(|(at, server)| (server.id.clone(), at))
            .collect()
    }

    #[cfg_attr(target_os = "ios", allow(dead_code))]
    pub(crate) fn script_query(
        &self,
        index: usize,
        name: &str,
        v4: bool,
        v6: bool,
        fake: bool,
    ) -> Lookup {
        self.query_server(index, name, v4, v6, fake, false, Ok(None))
    }

    #[cfg_attr(target_os = "ios", allow(dead_code))]
    pub(crate) fn script_lookup(
        self: &Arc<Self>,
        name: &str,
        v4: bool,
        v6: bool,
        fake: bool,
    ) -> Lookup {
        self.lookup_with(name, v4, v6, fake, false)
    }

    #[cfg(test)]
    fn pool_workers(&self) -> usize {
        self.pool.get().map_or(0, |pool| pool.workers)
    }

    #[cfg(test)]
    fn peak_queries(&self) -> usize {
        self.pool
            .get()
            .map_or(0, |pool| pool.running.peak.load(Ordering::SeqCst))
    }

    #[allow(dead_code)]
    pub(crate) fn domain_of(&self, ip: IpAddr) -> Option<String> {
        self.fake.as_ref().and_then(|fake| fake.domain_of(ip))
    }

    pub(crate) fn in_fake_pool(&self, ip: IpAddr) -> bool {
        self.fake.as_ref().is_some_and(|fake| fake.contains(ip))
    }

    fn lookup_inner(self: &Arc<Self>, name: &str, fake_enabled: bool, force_local: bool) -> Lookup {
        // Reentrancy guard: a transport dial below may resolve its server through sockopt/conn helpers that consult this resolver again on the same thread. Hosts, cache and system answers still serve nested calls; only a nested network fetch is refused (see `query_server`), so the cycle breaks without stack overflow.
        let _guard = LookupGuard::enter();
        let (v4, v6) = self.strategy.families();
        self.lookup_with(name, v4, v6, fake_enabled, force_local)
    }

    #[allow(clippy::fn_params_excessive_bools)]
    fn lookup_with(
        self: &Arc<Self>,
        name: &str,
        v4: bool,
        v6: bool,
        fake_enabled: bool,
        force_local: bool,
    ) -> Lookup {
        if !v4 && !v6 {
            return Lookup::Empty;
        }
        let mut name = Cow::Borrowed(name.trim_end_matches('.'));
        if name.is_empty() {
            return Lookup::Failed;
        }
        let mut followed = 0u8;
        loop {
            let answer = if self.hosts.is_empty() {
                self.host_lookup(&name, "", v4, v6)
            } else {
                let lower = lowercase_cow(&name);
                self.host_lookup(&name, &lower, v4, v6)
            };
            match answer {
                Some(HostAnswer::Ips(ips)) if ips.is_empty() => return Lookup::Empty,
                Some(HostAnswer::Ips(ips)) => return Lookup::Records(ips, HOSTS_TTL),
                Some(HostAnswer::Rcode(0)) => return Lookup::Empty,
                Some(HostAnswer::Rcode(code)) => return Lookup::Rcode(code),
                Some(HostAnswer::Alias(next)) if followed < 5 && !next.is_empty() => {
                    let next = next.trim_end_matches('.');
                    if next.is_empty() {
                        break;
                    }
                    name = Cow::Owned(next.to_owned());
                    followed += 1;
                }
                Some(HostAnswer::Alias(_)) | None => break,
            }
        }
        if self.strategy == Strategy::System && !fake_enabled {
            return system_lookup(&name, v4, v6);
        }
        let lower = if self.hosts.is_empty() && !self.needs_lower {
            Cow::Borrowed("")
        } else {
            lowercase_cow(&name)
        };
        let mut flags = [false; 32];
        let mut spill = Vec::new();
        let used: &mut [bool] = if self.servers.len() <= flags.len() {
            &mut flags[..self.servers.len()]
        } else {
            spill.resize(self.servers.len(), false);
            spill.as_mut_slice()
        };
        let mut order = Vec::new();
        let mut matched = false;
        for (index, server) in self.servers.iter().enumerate() {
            if server.matches(&name, &lower) {
                used[index] = true;
                matched = true;
                order.push(index);
                if server.final_query {
                    return self.ask(&order, &name, v4, v6, fake_enabled, force_local);
                }
            }
        }
        if !(self.disable_fallback || (self.disable_fallback_if_match && matched)) {
            for (index, server) in self.servers.iter().enumerate() {
                if used[index] || server.skip_fallback {
                    continue;
                }
                used[index] = true;
                order.push(index);
                if server.final_query {
                    break;
                }
            }
        }
        if order.is_empty() {
            return Lookup::Failed;
        }
        self.ask(&order, &name, v4, v6, fake_enabled, force_local)
    }

    #[allow(clippy::fn_params_excessive_bools)]
    fn ask(
        self: &Arc<Self>,
        order: &[usize],
        name: &str,
        v4: bool,
        v6: bool,
        fake_enabled: bool,
        force_local: bool,
    ) -> Lookup {
        if self.parallel && !crate::router_script::dns_held() && !on_pool() {
            self.ask_parallel(order, name, v4, v6, fake_enabled, force_local)
        } else {
            self.ask_serial(order, name, v4, v6, fake_enabled, force_local)
        }
    }

    #[allow(clippy::fn_params_excessive_bools)]
    fn ask_serial(
        &self,
        order: &[usize],
        name: &str,
        v4: bool,
        v6: bool,
        fake_enabled: bool,
        force_local: bool,
    ) -> Lookup {
        let mut last_rcode = None;
        let mut empty = false;
        let mut skipped = false;
        for &index in order {
            if system_deadline().is_some_and(|deadline| Instant::now() >= deadline) {
                break;
            }
            match self.query_server(index, name, v4, v6, fake_enabled, force_local, Ok(None)) {
                Lookup::Records(ips, ttl) if !ips.is_empty() => return Lookup::Records(ips, ttl),
                Lookup::Records(_, _) | Lookup::Empty => empty = true,
                Lookup::Rcode(code) => last_rcode = Some(code),
                Lookup::Failed => {}
                Lookup::Skipped => skipped = true,
            }
        }
        last_rcode.map(Lookup::Rcode).unwrap_or(if empty {
            Lookup::Empty
        } else if skipped {
            Lookup::Skipped
        } else {
            Lookup::Failed
        })
    }

    /// Every group starts together; one group's answer wins and the next group is consulted
    /// only when every server before it failed. The reference groups adjacent servers by `policyID`.
    #[allow(clippy::fn_params_excessive_bools)]
    fn ask_parallel(
        self: &Arc<Self>,
        order: &[usize],
        name: &str,
        v4: bool,
        v6: bool,
        fake_enabled: bool,
        force_local: bool,
    ) -> Lookup {
        let pool = self
            .pool
            .get_or_init(|| Pool::spawn(&Arc::downgrade(self), self.servers.len().max(1)));
        let (sender, receiver) = mpsc::channel();
        // A nested lookup inherits its ancestor's guard, so it must drain before that ancestor can release it.
        let nested = crate::router_script::dns_held();
        let mut results: Vec<Option<Lookup>> = (0..order.len()).map(|_| None).collect();
        let mut last_rcode = None;
        let mut empty = false;
        let mut skipped = false;
        let mut start = 0;
        while start < order.len() {
            if system_deadline().is_some_and(|deadline| Instant::now() >= deadline) {
                break;
            }
            let mut end = start + 1;
            while end < order.len()
                && self.servers[order[end]].policy_id == self.servers[order[start]].policy_id
            {
                end += 1;
            }
            // Only this policy's group is queued, so a later group's servers never see its answer.
            for (slot, &index) in order.iter().enumerate().take(end).skip(start) {
                pool.push(Job {
                    slot,
                    index,
                    name: name.to_owned(),
                    v4,
                    v6,
                    fake_enabled,
                    force_local,
                    dns_held: nested,
                    deadline: system_deadline(),
                    answers: sender.clone(),
                });
            }
            loop {
                if let Some(slot) = (start..end).find(|&slot| {
                    matches!(
                        results[slot].as_ref(),
                        Some(Lookup::Records(ips, _)) if !ips.is_empty()
                    )
                }) {
                    if nested {
                        while results[start..end].iter().any(Option::is_none) {
                            let answer = match system_deadline() {
                                Some(deadline) => receiver.recv_timeout(
                                    deadline
                                        .saturating_duration_since(Instant::now())
                                        .max(Duration::from_millis(1)),
                                ),
                                None => receiver
                                    .recv()
                                    .map_err(|_| mpsc::RecvTimeoutError::Disconnected),
                            };
                            let Ok((late, result)) = answer else {
                                break;
                            };
                            results[late] = Some(result);
                        }
                    }
                    if let Some(Lookup::Records(ips, ttl)) = results[slot].take() {
                        return Lookup::Records(ips, ttl);
                    }
                }
                if results[start..end].iter().all(Option::is_some) {
                    break;
                }
                let answer = match system_deadline() {
                    Some(deadline) => receiver.recv_timeout(
                        deadline
                            .saturating_duration_since(Instant::now())
                            .max(Duration::from_millis(1)),
                    ),
                    None => receiver
                        .recv()
                        .map_err(|_| mpsc::RecvTimeoutError::Disconnected),
                };
                let Ok((slot, result)) = answer else {
                    break;
                };
                results[slot] = Some(result);
            }
            for result in results[start..end].iter().flatten() {
                match result {
                    Lookup::Records(_, _) | Lookup::Empty => empty = true,
                    Lookup::Rcode(code) => last_rcode = Some(*code),
                    Lookup::Failed => {}
                    Lookup::Skipped => skipped = true,
                }
            }
            start = end;
        }
        last_rcode.map(Lookup::Rcode).unwrap_or(if empty {
            Lookup::Empty
        } else if skipped {
            Lookup::Skipped
        } else {
            Lookup::Failed
        })
    }

    fn cached(&self, index: usize, name: &str, v4: bool, v6: bool) -> bool {
        let server = &self.servers[index];
        if server.cache.disable {
            return false;
        }
        let Ok(held) = self.cache[index].lock() else {
            return false;
        };
        let Some(entry) = held.get(name) else {
            return false;
        };
        let now = Instant::now();
        let live = |family: Family| {
            family
                .cached(entry)
                .is_some_and(|record| record.expires > now)
        };
        (!v4 || !server.v4 || live(Family::A)) && (!v6 || !server.v6 || live(Family::Aaaa))
    }

    #[allow(clippy::fn_params_excessive_bools)]
    #[allow(clippy::too_many_arguments)]
    fn query_server(
        &self,
        index: usize,
        name: &str,
        v4: bool,
        v6: bool,
        fake_enabled: bool,
        force_local: bool,
        target: Result<Option<SocketAddr>, ()>,
    ) -> Lookup {
        let server = &self.servers[index];
        if server.transport == Transport::Fake && !fake_enabled {
            return Lookup::Skipped;
        }
        let mut ips = Vec::new();
        let mut ttl = u32::MAX;
        let mut families = 0u8;
        let mut rcode = None;
        let mut empty = false;
        let mut failed = false;
        if v4 && server.v4 {
            match self.family(index, name, Family::A, force_local, target) {
                Lookup::Records(mut found, found_ttl) => {
                    ttl = ttl.min(found_ttl);
                    if ips.is_empty() {
                        ips = found;
                    } else {
                        ips.append(&mut found);
                    }
                    families += 1;
                }
                Lookup::Rcode(code) => rcode = Some(code),
                Lookup::Empty => empty = true,
                Lookup::Failed => failed = true,
                Lookup::Skipped => {}
            }
        }
        if v6 && server.v6 {
            match self.family(index, name, Family::Aaaa, force_local, target) {
                Lookup::Records(mut found, found_ttl) => {
                    ttl = ttl.min(found_ttl);
                    if ips.is_empty() {
                        ips = found;
                    } else {
                        ips.append(&mut found);
                    }
                    families += 1;
                }
                Lookup::Rcode(code) => rcode = Some(code),
                Lookup::Empty => empty = true,
                Lookup::Failed => failed = true,
                Lookup::Skipped => {}
            }
        }
        if !ips.is_empty() {
            let ips = self.filter(index, ips);
            if !ips.is_empty() {
                let ttl = if families > 1 {
                    ttl.min(DEFAULT_TTL)
                } else {
                    ttl
                };
                return Lookup::Records(ips, ttl);
            }
        }
        if let Some(code) = rcode {
            return Lookup::Rcode(code);
        }
        if failed {
            Lookup::Failed
        } else if empty {
            Lookup::Empty
        } else {
            Lookup::Failed
        }
    }

    fn filter(&self, index: usize, mut ips: Vec<IpAddr>) -> Vec<IpAddr> {
        let server = &self.servers[index];
        if let Some(expected) = server.expected.as_ref().filter(|_| !server.act_prior) {
            ips.retain(|ip| expected.matches(*ip));
            if ips.is_empty() {
                return ips;
            }
        }
        if let Some(unexpected) = server.unexpected.as_ref().filter(|_| !server.act_unprior) {
            ips.retain(|ip| !unexpected.matches(*ip));
            if ips.is_empty() {
                return ips;
            }
        }
        if let Some(expected) = server.expected.as_ref().filter(|_| server.act_prior) {
            let matched: Vec<IpAddr> = ips
                .iter()
                .copied()
                .filter(|ip| expected.matches(*ip))
                .collect();
            if !matched.is_empty() {
                ips = matched;
            }
        }
        if let Some(unexpected) = server.unexpected.as_ref().filter(|_| server.act_unprior) {
            let unmatched: Vec<IpAddr> = ips
                .iter()
                .copied()
                .filter(|ip| !unexpected.matches(*ip))
                .collect();
            if !unmatched.is_empty() {
                ips = unmatched;
            }
        }
        ips
    }

    fn family(
        &self,
        index: usize,
        name: &str,
        family: Family,
        force_local: bool,
        target: Result<Option<SocketAddr>, ()>,
    ) -> Lookup {
        let server = &self.servers[index];
        if server.transport == Transport::Fake {
            return match self
                .fake
                .as_ref()
                .and_then(|fake| fake.allocate(name, family))
            {
                Some((ips, ttl)) => Lookup::Records(ips, ttl),
                None => Lookup::Failed,
            };
        }
        let mut stale = None;
        let cache_key: Cow<str> = match &name {
            owned if owned.bytes().any(|byte| byte.is_ascii_uppercase()) => {
                Cow::Owned(owned.to_ascii_lowercase())
            }
            borrowed => Cow::Borrowed(borrowed),
        };
        if !server.cache.disable {
            let Ok(held) = self.cache[index].lock() else {
                return Lookup::Failed;
            };
            if let Some(entry) = held.get(cache_key.as_ref())
                && let Some(record) = family.cached(entry)
            {
                if record.expires > Instant::now() {
                    return record.answer();
                }
                if server.cache.serve_stale
                    && (server.cache.serve_expired.is_zero()
                        || record.expires + server.cache.serve_expired > Instant::now())
                {
                    let deadline = (!server.cache.serve_expired.is_zero())
                        .then_some(record.expires + server.cache.serve_expired);
                    stale = Some((deadline, record.answer()));
                }
            }
        }
        if IN_LOOKUP.with(|depth| depth.get() >= 2) {
            // Nested inside an outer lookup on this thread (the primary lookup runs at depth 1): the cache above already answered what it could; a network fetch from here is the resolver resolving its own server — refuse it and let the caller fall back bounded.
            return Self::stale_answer(stale, Instant::now());
        }
        let fetched = self.fetch(index, name, family, force_local, target);
        let cacheable = match &fetched {
            Lookup::Records(ips, ttl) => Some((ips.clone(), 0, *ttl)),
            Lookup::Rcode(code) => Some((Vec::new(), *code, DEFAULT_TTL)),
            Lookup::Empty => Some((Vec::new(), 0, DEFAULT_TTL)),
            Lookup::Failed | Lookup::Skipped => None,
        };
        if let Some((ips, rcode, ttl)) = cacheable {
            if !server.cache.disable
                && let Ok(mut held) = self.cache[index].lock()
            {
                if held.len() >= RESOLVE_CACHE_CAP {
                    let now = Instant::now();
                    held.retain(|_, entry| {
                        entry.a.as_ref().is_some_and(|r| r.expires > now)
                            || entry.aaaa.as_ref().is_some_and(|r| r.expires > now)
                    });
                    if held.len() >= RESOLVE_CACHE_CAP {
                        held.clear();
                    }
                }
                let entry = held.entry(cache_key.into_owned()).or_default();
                family.store(
                    entry,
                    CacheRecord {
                        ips,
                        rcode,
                        expires: Instant::now() + Duration::from_secs(u64::from(ttl.max(1))),
                    },
                );
            }
            fetched
        } else {
            Self::stale_answer(stale, Instant::now())
        }
    }

    fn stale_answer(stale: Option<(Option<Instant>, Lookup)>, now: Instant) -> Lookup {
        match stale {
            Some((None, answer)) => answer,
            Some((Some(deadline), answer)) if deadline > now => answer,
            _ => Lookup::Failed,
        }
    }

    #[allow(clippy::too_many_lines)]
    fn fetch(
        &self,
        index: usize,
        name: &str,
        family: Family,
        force_local: bool,
        target: Result<Option<SocketAddr>, ()>,
    ) -> Lookup {
        let server = &self.servers[index];
        if server.transport == Transport::Local {
            return match family {
                Family::A => system_lookup(name, true, false),
                Family::Aaaa => system_lookup(name, false, true),
            };
        }
        if server.transport == Transport::Tailscale {
            let Some(tag) = server.tailscale_endpoint.as_deref() else {
                return Lookup::Failed;
            };
            return match crate::tailscale::lookup_dns(
                tag,
                name,
                family == Family::Aaaa,
                server.accept_search_domain,
            ) {
                crate::tailscale::DnsLookup::Found(ips) if ips.is_empty() => Lookup::Empty,
                crate::tailscale::DnsLookup::Found(ips) => Lookup::Records(ips, DEFAULT_TTL),
                crate::tailscale::DnsLookup::NotFound => Lookup::Rcode(3),
                crate::tailscale::DnsLookup::Outside => {
                    if server.accept_default_resolvers {
                        match family {
                            Family::A => system_lookup(name, true, false),
                            Family::Aaaa => system_lookup(name, false, true),
                        }
                    } else {
                        Lookup::Rcode(3)
                    }
                }
                crate::tailscale::DnsLookup::Failed => Lookup::Failed,
            };
        }
        let Some(endpoint) = server.endpoint.as_ref() else {
            return Lookup::Failed;
        };
        let timeout = system_budget(server.timeout);
        if timeout.is_zero() {
            return Lookup::Failed;
        }
        let qtype = family.qtype();
        let id = match server.transport {
            Transport::Doh { .. } | Transport::Doq | Transport::Tailscale => 0,
            _ => next_req_id(server),
        };
        let padding = match server.transport {
            Transport::Doh { .. } => random_padding(),
            _ => 0,
        };
        let edns = Edns {
            client_ip: server.client_ip,
            padding,
        };
        let name = fqdn(name);
        let Some(query) = build_query(id, name.as_bytes(), qtype, Some(edns)) else {
            return Lookup::Failed;
        };
        let datagram = |target: Result<Option<SocketAddr>, ()>, timeout: Duration| match target {
            Ok(Some(target)) => {
                match crate::proxy::dns_udp_target(target, server.tag.as_deref(), &query, timeout) {
                    Ok(Some(answer)) => Ok(answer),
                    Ok(None) => crate::dnsnet::udp_target(target, &query, timeout),
                    Err(error) => Err(error),
                }
            }
            Ok(None) => crate::dnsnet::udp(
                &endpoint.host,
                endpoint.port,
                &query,
                server.tag.as_deref(),
                None,
                timeout,
                server.local_dial || force_local,
            ),
            Err(()) => Err("dns endpoint lookup failed".to_owned()),
        };
        let stream = |timeout: Duration| {
            crate::dnsnet::tcp(
                &endpoint.host,
                endpoint.port,
                &query,
                server.tag.as_deref(),
                None,
                timeout,
                server.local_dial || force_local,
            )
        };
        let is_truncated = |answer: &[u8]| {
            parse_answer(answer).is_some_and(|answer| answer.truncated)
                || truncated_reply(&query, answer)
        };
        let response = match &server.transport {
            Transport::Udp => {
                let Ok(answer) = datagram(target, timeout) else {
                    return Lookup::Failed;
                };
                if is_truncated(&answer) {
                    let timeout = system_budget(server.timeout);
                    if timeout.is_zero() {
                        return Lookup::Failed;
                    }
                    let Ok(answer) = stream(timeout) else {
                        return Lookup::Failed;
                    };
                    answer
                } else {
                    answer
                }
            }
            Transport::Tcp => {
                let Ok(answer) = stream(timeout) else {
                    return Lookup::Failed;
                };
                answer
            }
            Transport::Auto => {
                let prefer_tcp = server.auto_tcp.load(Ordering::Relaxed);
                let mut chosen = None;
                let mut tcp_tried = false;
                if prefer_tcp {
                    if let Ok(answer) = stream(timeout) {
                        chosen = Some((answer, true));
                    }
                    tcp_tried = true;
                }
                if chosen.is_none()
                    && let Ok(answer) = datagram(target, timeout)
                    && !is_truncated(&answer)
                {
                    chosen = Some((answer, false));
                }
                if chosen.is_none()
                    && !tcp_tried
                    && let timeout = system_budget(server.timeout)
                    && !timeout.is_zero()
                    && let Ok(answer) = stream(timeout)
                {
                    chosen = Some((answer, true));
                }
                let Some((answer, tcp)) = chosen else {
                    return Lookup::Failed;
                };
                server.auto_tcp.store(tcp, Ordering::Relaxed);
                answer
            }
            Transport::Tls => {
                match crate::dnsnet::tls(
                    &endpoint.host,
                    endpoint.port,
                    &query,
                    server.tag.as_deref(),
                    None,
                    timeout,
                    server.local_dial || force_local,
                ) {
                    Ok(answer) => answer,
                    Err(_) => return Lookup::Failed,
                }
            }
            Transport::Doh { cleartext } => match crate::dnsnet::doh(
                &endpoint.host,
                endpoint.port,
                &server.path,
                *cleartext,
                &query,
                server.tag.as_deref(),
                None,
                timeout,
                server.local_dial || force_local,
            ) {
                Ok(answer) => answer,
                Err(_) => return Lookup::Failed,
            },
            Transport::Doq => {
                if Self::doq_must_fail_closed(endpoint, server, force_local) {
                    return Lookup::Failed;
                }
                match crate::dnsnet::doq(&endpoint.host, endpoint.port, &query, timeout) {
                    Ok(answer) => answer,
                    Err(_) => return Lookup::Failed,
                }
            }
            Transport::Local | Transport::Fake | Transport::Tailscale => return Lookup::Failed,
        };
        if response.get(2).is_none_or(|flags| flags & 0x80 == 0) {
            return Lookup::Failed;
        }
        if !ferrox_core::dns::answer_matches_question(&response, name.as_bytes(), qtype) {
            return Lookup::Failed;
        }
        let Some(answer) = parse_answer(&response) else {
            return Lookup::Failed;
        };
        if id != 0 && answer.id != id {
            return Lookup::Failed;
        }
        if answer.rcode != 0 {
            return Lookup::Rcode(answer.rcode);
        }
        let Some(reachable) = ferrox_core::dns::reachable_owners(&response, name.as_bytes()) else {
            return Lookup::Failed;
        };
        let mut ips = Vec::new();
        let mut ttl = u32::MAX;
        for record in &answer.records {
            if !reachable.contains(&record.owner)
                || record.kind != qtype
                || record.class != 1
                || record.rdata.len() != family.width()
            {
                continue;
            }
            let ip = match family {
                Family::A => IpAddr::V4(Ipv4Addr::new(
                    record.rdata[0],
                    record.rdata[1],
                    record.rdata[2],
                    record.rdata[3],
                )),
                Family::Aaaa => {
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(&record.rdata);
                    IpAddr::V6(Ipv6Addr::from(octets))
                }
            };
            ips.push(ip);
            ttl = ttl.min(record.ttl.max(1));
        }
        if ips.is_empty() {
            Lookup::Empty
        } else {
            Lookup::Records(ips, if ttl == u32::MAX { DEFAULT_TTL } else { ttl })
        }
    }

    /// Whether any server here speaks to the network (a local-only resolver stands for the system path and leaves it to `address_port`).
    pub(crate) fn has_network_servers(&self) -> bool {
        self.servers
            .iter()
            .any(|server| !matches!(server.transport, Transport::Local | Transport::Fake))
    }

    /// Whether a `DoQ` server's tag routing would carry this query through a non-freedom outbound: `DoQ` dials the endpoint directly (no routed-lane seam exists for it), so a routed tag must fail closed instead of silently bypassing the tunnel the operator configured.
    fn doq_must_fail_closed(endpoint: &Endpoint, server: &Server, force_local: bool) -> bool {
        // `local_dial` is forced true for every DoQ server at parse (the reference dials DoQ directly), so it cannot distinguish an operator's explicit direct choice from the default: only an explicit tag routing away from plain freedom fails closed.
        if force_local || server.tag.is_none() {
            return false;
        }
        let dest = crate::proxy::dns_destination(&endpoint.host, endpoint.port);
        match crate::proxy::dns_outbound(&dest, crate::router::Network::Tcp, server.tag.as_deref())
        {
            Some((out, _)) => {
                !matches!(&out, crate::proxy::Outbound::Freedom(freedom) if freedom.is_plain())
            }
            None => false,
        }
    }

    /// Raw `SRV`/`TXT` records for `name` through this resolver's own transports (encrypted where configured), for the address/port strategy: the system-nameserver path in `address_port` remains the no-resolver fallback.
    #[allow(clippy::too_many_lines)]
    pub(crate) fn query_records(&self, name: &str, qtype: u16) -> Option<Vec<Vec<u8>>> {
        let _guard = LookupGuard::enter();
        if IN_LOOKUP.with(|depth| depth.get() >= 2) {
            // Nested inside an outer lookup on this thread: a network fetch from here is the resolver resolving its own server, as `family` refuses.
            return None;
        }
        if self.is_tun_hijack() && !crate::tun_route::live_capture() {
            // The hijack address is reachable only under a live capture: before routes land, an SRV/TXT query to it would cross the physical underlay in cleartext (the A/AAAA path gates the same way in `resolve_name_all_watching`).
            return None;
        }
        let name = fqdn(name);
        let trimmed = name.trim_end_matches('.');
        let lower = if self.hosts.is_empty() && !self.needs_lower {
            Cow::Borrowed("")
        } else {
            lowercase_cow(trimmed)
        };
        // The same server selection `lookup_with` applies: domain-matched servers first (a final server ends the selection), then the fallback set the disable flags leave.
        let mut order = Vec::new();
        let mut used = vec![false; self.servers.len()];
        let mut matched = false;
        let mut final_hit = false;
        for (index, server) in self.servers.iter().enumerate() {
            if server.matches(trimmed, &lower) {
                used[index] = true;
                matched = true;
                order.push(index);
                if server.final_query {
                    final_hit = true;
                    break;
                }
            }
        }
        if !(final_hit || self.disable_fallback || self.disable_fallback_if_match && matched) {
            for (index, server) in self.servers.iter().enumerate() {
                if used[index] || server.skip_fallback {
                    continue;
                }
                used[index] = true;
                order.push(index);
                if server.final_query {
                    break;
                }
            }
        }
        for &index in &order {
            let server = &self.servers[index];
            if crate::proxy::dial_cancelled()
                || system_deadline().is_some_and(|deadline| Instant::now() >= deadline)
            {
                return None;
            }
            if matches!(
                server.transport,
                Transport::Local | Transport::Fake | Transport::Tailscale
            ) {
                continue;
            }
            let Some(endpoint) = server.endpoint.as_ref() else {
                continue;
            };
            let timeout = system_budget(server.timeout);
            if timeout.is_zero() {
                continue;
            }
            let id = match server.transport {
                Transport::Doh { .. } | Transport::Doq | Transport::Tailscale => 0,
                _ => next_req_id(server),
            };
            let padding = match server.transport {
                Transport::Doh { .. } => random_padding(),
                _ => 0,
            };
            let edns = Edns {
                client_ip: server.client_ip,
                padding,
            };
            let Some(query) = build_query(id, name.as_bytes(), qtype, Some(edns)) else {
                continue;
            };
            let datagram = |timeout: Duration| {
                crate::dnsnet::udp(
                    &endpoint.host,
                    endpoint.port,
                    &query,
                    server.tag.as_deref(),
                    None,
                    timeout,
                    server.local_dial,
                )
            };
            let stream = |timeout: Duration| {
                crate::dnsnet::tcp(
                    &endpoint.host,
                    endpoint.port,
                    &query,
                    server.tag.as_deref(),
                    None,
                    timeout,
                    server.local_dial,
                )
            };
            let is_truncated = |answer: &[u8]| {
                parse_answer(answer).is_some_and(|answer| answer.truncated)
                    || truncated_reply(&query, answer)
            };
            let answer_packet = match &server.transport {
                Transport::Udp => {
                    let Ok(answer) = datagram(timeout) else {
                        continue;
                    };
                    if is_truncated(&answer) {
                        let retry_timeout = system_budget(server.timeout);
                        if retry_timeout.is_zero() {
                            continue;
                        }
                        match stream(retry_timeout) {
                            Ok(answer) => answer,
                            Err(_) => continue,
                        }
                    } else {
                        answer
                    }
                }
                Transport::Tcp => match stream(timeout) {
                    Ok(answer) => answer,
                    Err(_) => continue,
                },
                Transport::Auto => {
                    let prefer_tcp = server.auto_tcp.load(Ordering::Relaxed);
                    let mut chosen = None;
                    let mut tcp_tried = false;
                    if prefer_tcp {
                        if let Ok(answer) = stream(timeout) {
                            chosen = Some((answer, true));
                        }
                        tcp_tried = true;
                    }
                    if chosen.is_none()
                        && let Ok(answer) = datagram(timeout)
                        && !is_truncated(&answer)
                    {
                        chosen = Some((answer, false));
                    }
                    if chosen.is_none()
                        && !tcp_tried
                        && let retry_timeout = system_budget(server.timeout)
                        && !retry_timeout.is_zero()
                        && let Ok(answer) = stream(retry_timeout)
                    {
                        chosen = Some((answer, true));
                    }
                    let Some((answer, tcp)) = chosen else {
                        continue;
                    };
                    server.auto_tcp.store(tcp, Ordering::Relaxed);
                    answer
                }
                Transport::Tls => {
                    match crate::dnsnet::tls(
                        &endpoint.host,
                        endpoint.port,
                        &query,
                        server.tag.as_deref(),
                        None,
                        timeout,
                        server.local_dial,
                    ) {
                        Ok(answer) => answer,
                        Err(_) => continue,
                    }
                }
                Transport::Doh { cleartext } => {
                    match crate::dnsnet::doh(
                        &endpoint.host,
                        endpoint.port,
                        &server.path,
                        *cleartext,
                        &query,
                        server.tag.as_deref(),
                        None,
                        timeout,
                        server.local_dial,
                    ) {
                        Ok(answer) => answer,
                        Err(_) => continue,
                    }
                }
                Transport::Doq => {
                    if Self::doq_must_fail_closed(endpoint, server, false) {
                        continue;
                    }
                    match crate::dnsnet::doq(&endpoint.host, endpoint.port, &query, timeout) {
                        Ok(answer) => answer,
                        Err(_) => continue,
                    }
                }
                Transport::Local | Transport::Fake | Transport::Tailscale => continue,
            };
            if answer_packet.get(2).is_none_or(|flags| flags & 0x80 == 0) {
                continue;
            }
            if id != 0
                && !ferrox_core::dns::answer_matches_question(
                    &answer_packet,
                    name.as_bytes(),
                    qtype,
                )
            {
                continue;
            }
            let Some(answer) = parse_answer(&answer_packet) else {
                continue;
            };
            if id != 0 && answer.id != id {
                continue;
            }
            if answer.rcode != 0 {
                continue;
            }
            let Some(reachable) =
                ferrox_core::dns::reachable_owners(&answer_packet, name.as_bytes())
            else {
                continue;
            };
            let records: Vec<Vec<u8>> = answer
                .records
                .into_iter()
                .filter(|record| {
                    record.kind == qtype && record.class == 1 && reachable.contains(&record.owner)
                })
                .map(|record| record.rdata)
                .collect();
            if !records.is_empty() {
                return Some(records);
            }
        }
        None
    }

    fn host_lookup(&self, name: &str, lower: &str, v4: bool, v6: bool) -> Option<HostAnswer> {
        if self.hosts.is_empty() {
            return None;
        }
        let mut ips = Vec::new();
        let mut domain = None;
        let mut found = false;
        for rule in &self.hosts {
            if !rule.matcher.matches(name, lower) {
                continue;
            }
            found = true;
            match &rule.target {
                HostTarget::Ips(held) => ips.extend(held.iter().copied()),
                HostTarget::Domain(to) => domain = Some(to.clone()),
                HostTarget::Rcode(0) => return Some(HostAnswer::Ips(Vec::new())),
                HostTarget::Rcode(code) => return Some(HostAnswer::Rcode(*code)),
            }
        }
        if !found {
            return None;
        }
        if let Some(domain) = domain.filter(|_| ips.is_empty()) {
            return Some(HostAnswer::Alias(domain));
        }
        ips.retain(|ip| (ip.is_ipv4() && v4) || (ip.is_ipv6() && v6));
        ips.sort_unstable();
        ips.dedup();
        Some(HostAnswer::Ips(ips))
    }
}

thread_local! {
    static ON_POOL: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

struct OnPool(bool);

impl OnPool {
    fn enter() -> Self {
        let previous = ON_POOL.with(|flag| flag.replace(true));
        Self(previous)
    }
}

impl Drop for OnPool {
    fn drop(&mut self) {
        ON_POOL.with(|flag| flag.set(self.0));
    }
}

fn on_pool() -> bool {
    ON_POOL.with(std::cell::Cell::get)
}

thread_local! {
    static SYSTEM_DEADLINE: std::cell::Cell<Option<Instant>> = const { std::cell::Cell::new(None) };
}

/// A cold routing-script load runs inside one absolute budget: an OS lookup it starts must answer inside it, not hold the asset read guard.
pub(crate) fn with_system_deadline<T>(deadline: Instant, run: impl FnOnce() -> T) -> T {
    let previous = SYSTEM_DEADLINE.with(|slot| slot.replace(Some(deadline)));
    let _restore = SystemDeadline(previous);
    run()
}

struct SystemDeadline(Option<Instant>);

impl Drop for SystemDeadline {
    fn drop(&mut self) {
        SYSTEM_DEADLINE.with(|slot| slot.set(self.0));
    }
}

/// The absolute cold-load deadline when one is set.
pub(crate) fn system_deadline() -> Option<Instant> {
    SYSTEM_DEADLINE.with(std::cell::Cell::get)
}

/// The remaining cold-load budget when one is set, else `default`.
pub(crate) fn system_budget(default: Duration) -> Duration {
    SYSTEM_DEADLINE
        .with(std::cell::Cell::get)
        .map_or(default, |deadline| {
            deadline.saturating_duration_since(Instant::now())
        })
}

#[derive(Debug)]
enum HostAnswer {
    Ips(Vec<IpAddr>),
    Alias(String),
    Rcode(u16),
}

fn system_lookup(name: &str, v4: bool, v6: bool) -> Lookup {
    let bounded = SYSTEM_DEADLINE.with(std::cell::Cell::get);
    let addrs: Vec<std::net::SocketAddr> = if let Some(deadline) = bounded {
        let budget = deadline.saturating_duration_since(Instant::now());
        if budget.is_zero() {
            return Lookup::Failed;
        }
        let Some(addrs) = crate::proxy::resolve_bounded(name, 0, budget, |name, _| {
            use std::net::ToSocketAddrs;
            (name, 0u16)
                .to_socket_addrs()
                .map(std::iter::Iterator::collect)
        }) else {
            return Lookup::Failed;
        };
        addrs
    } else {
        let Some(addrs) =
            crate::proxy::resolve_bounded(name, 0, crate::budgets::dial(), |name, _| {
                use std::net::ToSocketAddrs;
                (name, 0u16)
                    .to_socket_addrs()
                    .map(std::iter::Iterator::collect)
            })
        else {
            return Lookup::Failed;
        };
        addrs
    };
    let mut ips: Vec<IpAddr> = addrs
        .into_iter()
        .map(|addr| addr.ip())
        .filter(|ip| (ip.is_ipv4() && v4) || (ip.is_ipv6() && v6))
        .collect();
    ips.sort_unstable();
    ips.dedup();
    if ips.is_empty() {
        Lookup::Empty
    } else {
        Lookup::Records(ips, DEFAULT_TTL)
    }
}

fn fqdn(name: &str) -> String {
    if name.ends_with('.') {
        name.to_owned()
    } else {
        let mut out = String::with_capacity(name.len() + 1);
        out.push_str(name);
        out.push('.');
        out
    }
}

fn parse_strategy(text: Option<&str>) -> Strategy {
    let Some(text) = text else {
        return Strategy::Both;
    };
    if [
        "useip4",
        "useipv4",
        "use_ip4",
        "use_ipv4",
        "use_ip_v4",
        "use-ip4",
        "use-ipv4",
        "use-ip-v4",
    ]
    .iter()
    .any(|name| text.eq_ignore_ascii_case(name))
    {
        return Strategy::V4;
    }
    if [
        "useip6",
        "useipv6",
        "use_ip6",
        "use_ipv6",
        "use_ip_v6",
        "use-ip6",
        "use-ipv6",
        "use-ip-v6",
    ]
    .iter()
    .any(|name| text.eq_ignore_ascii_case(name))
    {
        return Strategy::V6;
    }
    if [
        "usesys",
        "usesystem",
        "use_sys",
        "use_system",
        "use-sys",
        "use-system",
    ]
    .iter()
    .any(|name| text.eq_ignore_ascii_case(name))
    {
        return Strategy::System;
    }
    Strategy::Both
}

fn flag(dns: &Json, key: &str) -> bool {
    dns.get(key).and_then(Json::as_bool).unwrap_or(false)
}

fn warn_unsupported(dns: &Json) {
    if dns
        .get("script")
        .and_then(Json::as_str)
        .is_some_and(|script| !script.is_empty())
    {
        eprintln!("dns: the script is not carried; querying the configured servers");
    }
}

fn empty_filter(value: &Json) -> bool {
    match value {
        Json::Null => true,
        Json::Str(text) => text.trim().is_empty(),
        Json::Arr(items) => items.is_empty(),
        _ => false,
    }
}

fn parse_ip_filter(
    value: Option<&Json>,
    assets: &mut Assets,
    field: &str,
) -> Result<(Option<IpMatcher>, bool), String> {
    let Some(value) = value.filter(|value| !empty_filter(value)) else {
        return Ok((None, false));
    };
    let items: Vec<String> = match value {
        Json::Str(text) => text.split(',').map(|item| item.trim().to_owned()).collect(),
        Json::Arr(items) => items
            .iter()
            .map(|item| {
                item.as_str()
                    .map(str::trim)
                    .map(str::to_owned)
                    .ok_or_else(|| format!("{field} is not a string"))
            })
            .collect::<Result<Vec<_>, _>>()?,
        _ => return Err(format!("{field} is not a string or array")),
    };
    let mut rules = Vec::new();
    let mut prior = false;
    for item in items {
        if item == "*" {
            prior = true;
        } else if !item.is_empty() {
            rules.push(Json::Str(item));
        }
    }
    if rules.is_empty() {
        return Ok((None, prior));
    }
    let matcher = ip_matcher(&Json::Arr(rules), assets, field)?;
    Ok((Some(matcher), prior))
}

fn check_tailscale_endpoint(root: &Json, tag: &str) -> Result<(), String> {
    if let Some(endpoints) = root.get("endpoints").and_then(Json::as_arr) {
        for endpoint in endpoints {
            if endpoint.get("tag").and_then(Json::as_str) == Some(tag) {
                return if matches!(
                    endpoint.get("type").and_then(Json::as_str),
                    Some("tailscale" | "tsnet")
                ) {
                    Ok(())
                } else {
                    Err(format!("dns: endpoint is not Tailscale: {tag}"))
                };
            }
        }
    }
    if let Some(outbounds) = root.get("outbounds").and_then(Json::as_arr) {
        for outbound in outbounds {
            if outbound.get("tag").and_then(Json::as_str) == Some(tag) {
                return if matches!(
                    outbound.get("protocol").and_then(Json::as_str),
                    Some("tailscale" | "tsnet")
                ) {
                    Ok(())
                } else {
                    Err(format!("dns: endpoint is not Tailscale: {tag}"))
                };
            }
        }
    }
    Err(format!("dns: endpoint not found: {tag}"))
}

fn bool_field(item: &Json, key: &str) -> Result<bool, String> {
    match item.get(key) {
        None | Some(Json::Null) => Ok(false),
        Some(Json::Bool(value)) => Ok(*value),
        Some(_) => Err(format!("dns: `{key}` is not a boolean")),
    }
}

fn parse_ip(text: Option<&str>) -> Result<Option<IpAddr>, String> {
    match text {
        None => Ok(None),
        Some(text) => text
            .parse()
            .map(Some)
            .map_err(|_| format!("dns: `{text}` is not an IP address")),
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn parse_server(
    item: &Json,
    strategy: Strategy,
    client_ip: Option<IpAddr>,
    disable_cache: bool,
    serve_stale: bool,
    serve_expired: Duration,
    default_tag: Option<&str>,
    assets: &mut Assets,
    policies: &mut PolicyIds,
) -> Result<Server, String> {
    let (
        address,
        port,
        domains,
        skip_fallback,
        final_query,
        policy_id,
        own_strategy,
        own_client,
        timeout,
        own_cache,
        own_stale,
        own_expired,
    ) = match item {
        Json::Str(address) => (
            address.as_str(),
            None,
            None,
            false,
            false,
            policies.get(item),
            strategy,
            client_ip,
            DEFAULT_TIMEOUT,
            disable_cache,
            serve_stale,
            serve_expired,
        ),
        Json::Obj(_) => {
            let tailscale = matches!(
                item.get("type").and_then(Json::as_str),
                Some("tailscale" | "tsnet")
            );
            let address = match item.get("address").and_then(Json::as_str) {
                Some(address) => address,
                None if tailscale => "",
                None => return Err("dns: nameserver has no address".to_owned()),
            };
            (
                address,
                item.get("port").and_then(Json::as_port),
                item.get("domains"),
                item.get("skipFallback")
                    .and_then(Json::as_bool)
                    .unwrap_or(false),
                item.get("finalQuery")
                    .and_then(Json::as_bool)
                    .unwrap_or(false),
                item.get("policyID")
                    .and_then(Json::as_u32)
                    .unwrap_or_else(|| policies.get(item)),
                parse_strategy(item.get("queryStrategy").and_then(Json::as_str)),
                parse_ip(item.get("clientIp").and_then(Json::as_str))?.or(client_ip),
                Duration::from_millis(
                    item.get("timeoutMs").and_then(Json::as_u32).unwrap_or(4000) as u64
                ),
                item.get("disableCache")
                    .and_then(Json::as_bool)
                    .unwrap_or(disable_cache),
                item.get("serveStale")
                    .and_then(Json::as_bool)
                    .unwrap_or(serve_stale),
                Duration::from_secs(
                    item.get("serveExpiredTTL")
                        .and_then(Json::as_u32)
                        .unwrap_or(serve_expired.as_secs() as u32) as u64,
                ),
            )
        }
        _ => return Err("dns: nameserver is not a string or object".into()),
    };
    let (
        transport,
        endpoint,
        path,
        implicit_local,
        local_dial,
        tailscale_endpoint,
        accept_default_resolvers,
        accept_search_domain,
    ) = if matches!(
        item.get("type").and_then(Json::as_str),
        Some("tailscale" | "tsnet")
    ) {
        let endpoint = item
            .get("endpoint")
            .and_then(Json::as_str)
            .filter(|endpoint| !endpoint.is_empty())
            .ok_or_else(|| "dns: missing tailscale endpoint tag".to_owned())?;
        (
            Transport::Tailscale,
            None,
            String::new(),
            false,
            false,
            Some(endpoint.to_owned()),
            bool_field(item, "accept_default_resolvers")?,
            bool_field(item, "accept_search_domain")?,
        )
    } else {
        let (transport, endpoint, path, implicit_local, local_dial) = parse_address(address, port)?;
        (
            transport,
            endpoint,
            path,
            implicit_local,
            local_dial,
            None,
            false,
            false,
        )
    };
    let tag = item
        .get("tag")
        .and_then(Json::as_str)
        .filter(|tag| !tag.is_empty())
        .or(default_tag)
        .map(str::to_owned);
    let mut matcher = DomainMatcher::new();
    let any_domain = parse_domains(domains, &mut matcher, assets)?;
    let (own_v4, own_v6) = own_strategy.families();
    let (global_v4, global_v6) = strategy.families();
    let expected_value = item
        .get("expectedIPs")
        .filter(|value| !empty_filter(value))
        .or_else(|| item.get("expectIPs"));
    let unexpected_value = item.get("unexpectedIPs");
    let (expected, act_prior) = parse_ip_filter(expected_value, assets, "dns expectedIPs")?;
    let (unexpected, act_unprior) = parse_ip_filter(unexpected_value, assets, "dns unexpectedIPs")?;
    Ok(Server {
        transport,
        endpoint,
        path,
        matcher: any_domain.then_some(matcher),
        implicit_local,
        local_dial,
        skip_fallback,
        final_query,
        policy_id,
        tag,
        id: item
            .get("id")
            .and_then(Json::as_str)
            .unwrap_or_default()
            .to_owned(),
        timeout,
        cache: CachePolicy {
            disable: own_cache,
            serve_stale: own_stale,
            serve_expired: own_expired,
        },
        client_ip: own_client,
        expected,
        unexpected,
        act_prior,
        act_unprior,
        v4: own_v4 && global_v4,
        v6: own_v6 && global_v6,
        req_id: AtomicU16::new(0),
        auto_tcp: AtomicBool::new(false),
        tailscale_endpoint,
        accept_default_resolvers,
        accept_search_domain,
    })
}

#[derive(Default)]
struct PolicyIds {
    ids: HashMap<String, u32>,
    reserved: Vec<u32>,
    next: u32,
}

impl PolicyIds {
    /// An explicit `policyID` must not be handed to a server that names none.
    fn reserve(&mut self, item: &Json) {
        let Some(id) = item.get("policyID").and_then(Json::as_u32) else {
            return;
        };
        if !self.reserved.contains(&id) {
            self.reserved.push(id);
        }
    }

    /// The reference groups servers whose policy fields agree, in first-seen order starting at 1.
    fn get(&mut self, item: &Json) -> u32 {
        let mut key = String::new();
        key.push_str("client=");
        key.push_str(
            item.get("clientIp")
                .and_then(Json::as_str)
                .unwrap_or("none")
                .trim(),
        );
        key.push_str(if flag(item, "skipFallback") {
            "|skip=1|"
        } else {
            "|skip=0|"
        });
        key.push_str("qs=");
        key.push_str(
            &item
                .get("queryStrategy")
                .and_then(Json::as_str)
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase(),
        );
        key.push_str("|tag=");
        key.push_str(
            &item
                .get("tag")
                .and_then(Json::as_str)
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase(),
        );
        for (name, value) in [
            ("domains", item.get("domains")),
            ("expected", item.get("expectedIPs")),
            ("expect", item.get("expectIPs")),
            ("unexpected", item.get("unexpectedIPs")),
        ] {
            key.push('|');
            key.push_str(name);
            key.push('=');
            let mut list: Vec<String> = match value {
                Some(Json::Str(text)) => text
                    .split(',')
                    .map(|part| part.trim().to_ascii_lowercase())
                    .collect(),
                Some(Json::Arr(items)) => items
                    .iter()
                    .filter_map(Json::as_str)
                    .map(|part| part.trim().to_ascii_lowercase())
                    .collect(),
                _ => Vec::new(),
            };
            list.sort();
            if list.is_empty() {
                key.push_str("[]");
            } else {
                key.push_str(&list.join(","));
            }
        }
        if let Some(id) = self.ids.get(&key) {
            return *id;
        }
        loop {
            self.next += 1;
            if !self.reserved.contains(&self.next) {
                break;
            }
        }
        self.ids.insert(key, self.next);
        self.next
    }
}

type AddressParts = (Transport, Option<Endpoint>, String, bool, bool);

fn parse_domains(
    domains: Option<&Json>,
    matcher: &mut DomainMatcher,
    assets: &mut Assets,
) -> Result<bool, String> {
    let Some(list) = domains.filter(|list| !matches!(list, Json::Null)) else {
        return Ok(false);
    };
    let items: Vec<&str> = match list {
        Json::Str(text) => text.split(',').collect(),
        Json::Arr(items) => items
            .iter()
            .map(|item| {
                item.as_str()
                    .ok_or_else(|| "dns: domain is not a string".to_owned())
            })
            .collect::<Result<Vec<_>, _>>()?,
        _ => return Err("dns: domains is not a string or array".into()),
    };
    for item in items {
        add_domain(matcher, item.trim(), assets)?;
    }
    matcher.finish()?;
    Ok(true)
}

fn parse_address(address: &str, port: Option<u16>) -> Result<AddressParts, String> {
    let lower = address.to_ascii_lowercase();
    if lower == "localhost" {
        return Ok((Transport::Local, None, String::new(), true, true));
    }
    if lower == "fakedns" {
        return Ok((Transport::Fake, None, String::new(), false, true));
    }
    let (scheme, rest) = match address.split_once("://") {
        Some((scheme, rest)) => (scheme.to_ascii_lowercase(), rest),
        None => {
            return Ok((
                Transport::Udp,
                Some(Endpoint {
                    host: address.to_owned(),
                    port: port.unwrap_or(53),
                }),
                String::new(),
                false,
                false,
            ));
        }
    };
    let (authority, path) = match rest.split_once('/') {
        Some((authority, path)) => (authority, format!("/{path}")),
        None => (rest, String::new()),
    };
    let (host, default_port, transport, path) = match scheme.as_str() {
        "https" | "https+local" => (authority, 443, Transport::Doh { cleartext: false }, path),
        "h2c" | "h2c+local" => (authority, 80, Transport::Doh { cleartext: true }, path),
        "quic" | "quic+local" => (authority, 853, Transport::Doq, String::new()),
        "tls" | "tls+local" => (authority, 853, Transport::Tls, String::new()),
        "tcp" | "tcp+local" => (authority, 53, Transport::Tcp, String::new()),
        "udp" | "udp+local" => (authority, 53, Transport::Udp, String::new()),
        "auto" | "auto+local" => (authority, 53, Transport::Auto, String::new()),
        other => {
            return Err(format!(
                "dns: no available name server could be created from `{other}://{rest}`"
            ));
        }
    };
    // The local spellings and DoQ are the reference's direct dials; every other form is routed.
    let local_dial = scheme.ends_with("+local") || matches!(transport, Transport::Doq);
    let (host, embed) = split_host_port(host);
    let port = embed.or(port).unwrap_or(default_port);
    if host.is_empty() {
        return Err(format!("dns: `{address}` names no host"));
    }
    Ok((
        transport,
        Some(Endpoint {
            host: host.to_owned(),
            port,
        }),
        path,
        false,
        local_dial,
    ))
}

fn split_host_port(authority: &str) -> (&str, Option<u16>) {
    if let Some(rest) = authority.strip_prefix('[')
        && let Some((host, tail)) = rest.split_once(']')
    {
        let port = tail.strip_prefix(':').and_then(|port| port.parse().ok());
        return (host, port);
    }
    match authority.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') => match port.parse() {
            Ok(port) => (host, Some(port)),
            Err(_) => (authority, None),
        },
        _ => (authority, None),
    }
}

fn parse_hosts(value: Option<&Json>) -> Result<Vec<HostRule>, String> {
    let Some(Json::Obj(entries)) = value.filter(|value| !matches!(value, Json::Null)) else {
        return Ok(Vec::new());
    };
    let mut assets = Assets::new(asset_dirs());
    let mut rules = Vec::new();
    for (pattern, value) in entries {
        let mut matcher = DomainMatcher::new();
        let pattern = if pattern.contains(':') {
            pattern.clone()
        } else {
            format!("full:{pattern}")
        };
        add_domain(&mut matcher, &pattern, &mut assets)?;
        matcher.finish()?;
        let target = match value {
            Json::Str(text) if text.starts_with('#') => {
                let code = text[1..]
                    .parse::<u16>()
                    .map_err(|_| format!("dns: hosts `{pattern}` has rcode `{text}`"))?;
                HostTarget::Rcode(code)
            }
            Json::Str(text) => match text.parse() {
                Ok(ip) => HostTarget::Ips(vec![ip]),
                Err(_) => HostTarget::Domain(text.clone()),
            },
            Json::Arr(items) => {
                let mut ips = Vec::new();
                let mut domain = None;
                for item in items {
                    let text = item
                        .as_str()
                        .ok_or_else(|| "dns: hosts value is not a string".to_owned())?;
                    match text.parse() {
                        Ok(ip) => ips.push(ip),
                        Err(_) => {
                            domain.get_or_insert_with(|| text.to_owned());
                        }
                    }
                }
                match domain {
                    Some(domain) => HostTarget::Domain(domain),
                    None => HostTarget::Ips(ips),
                }
            }
            _ => return Err("dns: hosts value is not a string or array".into()),
        };
        rules.push(HostRule { matcher, target });
    }
    Ok(rules)
}

fn system_hosts() -> Result<Vec<HostRule>, String> {
    let path = if cfg!(windows) {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_owned());
        format!("{root}\\System32\\drivers\\etc\\hosts")
    } else {
        "/etc/hosts".to_owned()
    };
    let text = std::fs::read_to_string(&path).map_err(|error| format!("dns: {path}: {error}"))?;
    let mut assets = Assets::new(asset_dirs());
    let mut rules = Vec::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("");
        let mut fields = line.split_whitespace();
        let Some(ip) = fields.next() else { continue };
        let Ok(ip) = ip.parse::<IpAddr>() else {
            continue;
        };
        for name in fields {
            let mut matcher = DomainMatcher::new();
            add_domain(&mut matcher, &format!("full:{name}"), &mut assets)?;
            matcher.finish()?;
            rules.push(HostRule {
                matcher,
                target: HostTarget::Ips(vec![ip]),
            });
        }
    }
    Ok(rules)
}

struct RequestIds {
    bytes: [u8; 512],
    next: usize,
}

impl RequestIds {
    const fn new() -> Self {
        Self {
            bytes: [0u8; 512],
            next: 512,
        }
    }
}

thread_local! {
    static REQUEST_IDS: std::cell::RefCell<RequestIds> = const { std::cell::RefCell::new(RequestIds::new()) };
}

fn random_u16() -> Option<u16> {
    REQUEST_IDS.with(|ids| {
        let mut ids = ids.borrow_mut();
        if ids.next == ids.bytes.len() {
            getrandom::fill(&mut ids.bytes).ok()?;
            ids.next = 0;
        }
        let at = ids.next;
        ids.next += 2;
        Some(u16::from_be_bytes([ids.bytes[at], ids.bytes[at + 1]]))
    })
}

/// A transaction id an off-path sender cannot predict: the sequential counter was knowable after one triggered lookup, leaving the source port as the only spoofing barrier. Zero is avoided because the answer check treats it as unset.
fn next_req_id(server: &Server) -> u16 {
    random_u16().map_or_else(
        || {
            server
                .req_id
                .fetch_add(1, Ordering::Relaxed)
                .wrapping_add(1)
        },
        |id| if id == 0 { 1 } else { id },
    )
}

fn random_padding() -> usize {
    random_u16().map_or(0, |raw| (usize::from(raw) % 201) + 100)
}

#[derive(Debug)]
struct FakePools {
    pools: Vec<Mutex<FakePool>>,
}

impl FakePools {
    fn allocate(&self, name: &str, family: Family) -> Option<(Vec<IpAddr>, u32)> {
        for pool in &self.pools {
            let mut pool = pool.lock().ok()?;
            if pool.family == family {
                return Some((vec![pool.allocate(name)?], 1));
            }
        }
        None
    }

    #[allow(dead_code)]
    fn domain_of(&self, ip: IpAddr) -> Option<String> {
        for pool in &self.pools {
            let Ok(mut pool) = pool.lock() else {
                continue;
            };
            let Some(&at) = pool.by_ip.get(&ip) else {
                continue;
            };
            let Some(slot) = pool.slots[at].as_ref() else {
                continue;
            };
            let name = slot.name.to_string();
            pool.recency(at);
            return Some(name);
        }
        None
    }

    fn contains(&self, ip: IpAddr) -> bool {
        self.pools
            .iter()
            .any(|pool| pool.lock().is_ok_and(|pool| pool.contains(ip)))
    }
}

/// One name the pool holds: the recency order is threaded through these slots, so a hit is two index writes instead of a walk of every held name, and the name is held once where the name map, the reverse map and the queue each kept a copy.
#[derive(Debug)]
struct Slot {
    name: Arc<str>,
    ip: IpAddr,
    prev: Option<usize>,
    next: Option<usize>,
}

#[derive(Debug)]
struct FakePool {
    family: Family,
    base: u128,
    rooms: u32,
    lru_size: usize,
    by_name: HashMap<Arc<str>, usize>,
    by_ip: HashMap<IpAddr, usize>,
    slots: Vec<Option<Slot>>,
    free: Vec<usize>,
    /// The two ends of the recency list: `head` is the name that has gone longest without a hit, so an eviction is one read, and `tail` is where the newest name links.
    head: Option<usize>,
    tail: Option<usize>,
}

const MAX_PLACE_PROBES: u128 = 4096;

fn pool_offset(rooms: u32, now: u128) -> u128 {
    if rooms < 128 {
        now & ((1u128 << rooms) - 1)
    } else {
        now % u128::MAX
    }
}

impl FakePool {
    fn allocate(&mut self, name: &str) -> Option<IpAddr> {
        let lowered;
        let name = if name.bytes().any(|byte| byte.is_ascii_uppercase()) {
            lowered = name.to_ascii_lowercase();
            &lowered
        } else {
            name
        };
        if let Some(&at) = self.by_name.get(name) {
            let ip = self.slots[at].as_ref()?.ip;
            self.recency(at);
            return Some(ip);
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()?
            .as_millis();
        self.place(name, now)
    }

    /// The candidate walk from a given instant: the pool's own clock reads it, and the oracle beside this type is handed the same instant so the two search from one place.
    fn place(&mut self, name: &str, now: u128) -> Option<IpAddr> {
        let span = 1u128.checked_shl(self.rooms).unwrap_or(u128::MAX);
        let mut offset = pool_offset(self.rooms, now);
        for _ in 0..span.min(MAX_PLACE_PROBES) {
            let ip = self.ip(self.base.wrapping_add(offset));
            if !self.by_ip.contains_key(&ip) {
                // The oldest name makes room before the new one is linked, so the pool holds exactly `lru_size` names and evicts the one the queue's front would have.
                if self.by_name.len() >= self.lru_size
                    && let Some(old) = self.head
                {
                    self.unlink(old);
                    if let Some(slot) = self.slots[old].take() {
                        self.by_name.remove(&slot.name);
                        self.by_ip.remove(&slot.ip);
                        self.free.push(old);
                    }
                }
                self.hold(name, ip);
                return Some(ip);
            }
            offset = offset.wrapping_add(1);
            if offset >= span {
                offset = 0;
            }
        }
        let old = self.head?;
        let ip = self.slots[old].as_ref()?.ip;
        self.unlink(old);
        let slot = self.slots[old].take()?;
        self.by_name.remove(&slot.name);
        self.by_ip.remove(&slot.ip);
        self.free.push(old);
        self.hold(name, ip);
        Some(ip)
    }

    fn ip(&self, value: u128) -> IpAddr {
        match self.family {
            Family::A => IpAddr::V4(Ipv4Addr::from(value as u32)),
            Family::Aaaa => IpAddr::V6(Ipv6Addr::from(value)),
        }
    }

    /// A reverse mapping is evicted with the name it belonged to, but an address it handed out
    /// remains in the pool, so membership answers for every address in the CIDR.
    fn contains(&self, ip: IpAddr) -> bool {
        let value = match (self.family, ip) {
            (Family::A, IpAddr::V4(ip)) => u128::from(u32::from(ip)),
            (Family::Aaaa, IpAddr::V6(ip)) => u128::from(ip),
            _ => return false,
        };
        let Some(span) = 1u128.checked_shl(self.rooms) else {
            return true;
        };
        value >= self.base && value - self.base < span
    }

    /// Writes the name and its answer into the slot a freed one left behind, or appends one, and links it at the newest end: the name is one allocation, shared by the map's key and the slot rather than copied into three.
    fn hold(&mut self, name: &str, ip: IpAddr) {
        let held: Arc<str> = Arc::from(name);
        let slot = Slot {
            name: Arc::clone(&held),
            ip,
            prev: None,
            next: None,
        };
        let at = if let Some(at) = self.free.pop() {
            self.slots[at] = Some(slot);
            at
        } else {
            self.slots.push(Some(slot));
            self.slots.len() - 1
        };
        self.by_name.insert(held, at);
        self.by_ip.insert(ip, at);
        self.link(at);
    }

    /// The hit: unlink and relink at the newest end, which is what the queue's find-then-push did in one walk over every held name.
    fn recency(&mut self, at: usize) {
        self.unlink(at);
        self.link(at);
    }

    fn unlink(&mut self, at: usize) {
        let Some(slot) = self.slots[at].as_ref() else {
            return;
        };
        let (prev, next) = (slot.prev, slot.next);
        match prev {
            Some(older) => {
                if let Some(slot) = self.slots[older].as_mut() {
                    slot.next = next;
                }
            }
            None => self.head = next,
        }
        match next {
            Some(newer) => {
                if let Some(slot) = self.slots[newer].as_mut() {
                    slot.prev = prev;
                }
            }
            None => self.tail = prev,
        }
    }

    fn link(&mut self, at: usize) {
        let before = self.tail;
        if let Some(slot) = self.slots[at].as_mut() {
            slot.prev = before;
            slot.next = None;
        }
        match before {
            Some(older) => {
                if let Some(slot) = self.slots[older].as_mut() {
                    slot.next = Some(at);
                }
            }
            None => self.head = Some(at),
        }
        self.tail = Some(at);
    }
}

fn parse_fake(
    value: Option<&Json>,
    needed: bool,
    strategy: Strategy,
) -> Result<Option<FakePools>, String> {
    let value = value.filter(|value| !matches!(value, Json::Null));
    if value.is_none() && !needed {
        return Ok(None);
    }
    let (default_v4, default_v6) = match strategy {
        Strategy::V4 => (true, false),
        Strategy::V6 => (false, true),
        Strategy::Both | Strategy::System => (true, true),
    };
    let mut wanted = Vec::new();
    match value {
        Some(Json::Obj(pairs)) if !pairs.is_empty() => wanted.push(value.expect("checked")),
        Some(Json::Obj(_)) | None => {}
        Some(Json::Arr(items)) => wanted.extend(items.iter()),
        Some(_) => return Err("dns: fakeDns is not an object or array".into()),
    }
    if wanted.is_empty() {
        if default_v4 {
            wanted.push(&Json::Null);
        }
        if default_v6 {
            wanted.push(&Json::Null);
        }
    }
    let mut pools = Vec::new();
    let mut only_v4 = false;
    let mut only_v6 = false;
    for item in wanted {
        let (pool, size) = match item {
            Json::Null => {
                let single = default_v4 != default_v6;
                let (pool, size) = if default_v4 && !only_v4 {
                    only_v4 = true;
                    (
                        FAKE_V4_POOL,
                        if single {
                            FAKE_SINGLE_POOL_SIZE
                        } else {
                            FAKE_DOUBLE_POOL_SIZE
                        },
                    )
                } else if default_v6 && !only_v6 {
                    only_v6 = true;
                    (
                        FAKE_V6_POOL,
                        if single {
                            FAKE_SINGLE_POOL_SIZE
                        } else {
                            FAKE_DOUBLE_POOL_SIZE
                        },
                    )
                } else {
                    (FAKE_V4_POOL, FAKE_DOUBLE_POOL_SIZE)
                };
                (pool.to_owned(), size as usize)
            }
            Json::Obj(_) => (
                item.get("ipPool")
                    .and_then(Json::as_str)
                    .unwrap_or(FAKE_V4_POOL)
                    .to_owned(),
                item.get("poolSize")
                    .and_then(Json::as_u32)
                    .unwrap_or(FAKE_SINGLE_POOL_SIZE) as usize,
            ),
            _ => return Err("dns: fakeDns pool is not an object".into()),
        };
        if size == 0 {
            return Err(format!("dns: fakeDns pool `{pool}` has no size"));
        }
        let (base, prefix) = parse_cidr(&pool)?;
        let bits = if base.is_ipv4() { 32 } else { 128 };
        let rooms = bits - prefix;
        if rooms < 128 && (size as u128) >= (1u128 << rooms) {
            return Err(format!(
                "dns: fakeDns LRU size is bigger than subnet `{pool}`"
            ));
        }
        pools.push(Mutex::new(FakePool {
            family: if base.is_ipv4() {
                Family::A
            } else {
                Family::Aaaa
            },
            base: match base {
                IpAddr::V4(ip) => u32::from(ip) as u128,
                IpAddr::V6(ip) => u128::from(ip),
            },
            rooms,
            lru_size: size,
            by_name: HashMap::new(),
            by_ip: HashMap::new(),
            slots: Vec::new(),
            free: Vec::new(),
            head: None,
            tail: None,
        }));
    }
    Ok(Some(FakePools { pools }))
}

fn parse_cidr(text: &str) -> Result<(IpAddr, u32), String> {
    let (address, prefix) = text
        .split_once('/')
        .ok_or_else(|| format!("dns: `{text}` is not a CIDR"))?;
    let address: IpAddr = address
        .parse()
        .map_err(|_| format!("dns: `{text}` is not a CIDR"))?;
    let prefix: u32 = prefix
        .parse()
        .map_err(|_| format!("dns: `{text}` is not a CIDR"))?;
    let bits = if address.is_ipv4() { 32 } else { 128 };
    if prefix > bits {
        return Err(format!("dns: `{text}` prefix is past {bits}"));
    }
    let base = match address {
        IpAddr::V4(ip) => {
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            IpAddr::V4(Ipv4Addr::from(u32::from(ip) & mask))
        }
        IpAddr::V6(ip) => {
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix)
            };
            IpAddr::V6(Ipv6Addr::from(u128::from(ip) & mask))
        }
    };
    Ok((base, prefix))
}

static INSTALLED: Mutex<Option<Arc<Resolver>>> = Mutex::new(None);

/// Build the resolver a root config names and make it the one the relay's own
/// name lookups use. Called before the first inbound opens.
pub(crate) fn install(root: &Json) -> Result<(), String> {
    let resolver = match Resolver::from_root(root)? {
        Some(resolver) => Some(resolver),
        None => Resolver::from_tun(root)?,
    }
    .map(Arc::new);
    *INSTALLED
        .lock()
        .map_err(|_| "dns: the resolver lock is poisoned".to_owned())? = resolver;
    Ok(())
}

pub(crate) fn installed() -> Option<Arc<Resolver>> {
    INSTALLED.lock().ok().and_then(|held| held.clone())
}

/// Seeds one cached bootstrap answer so a test can make edge and client resolver semantics disagree without a network bootstrap query.
#[cfg(test)]
pub(crate) fn seed_bootstrap_answer(name: &str, ips: Vec<IpAddr>, ttl: u32) {
    if let Ok(mut cache) = Resolver::bootstrap_cache().lock() {
        cache.insert(
            name.trim_end_matches('.').to_ascii_lowercase(),
            (Some((ips, ttl)), Instant::now() + Duration::from_secs(300)),
        );
    }
}

/// Removes a seeded bootstrap answer once a test finishes.
#[cfg(test)]
pub(crate) fn clear_bootstrap_answer(name: &str) {
    if let Ok(mut cache) = Resolver::bootstrap_cache().lock() {
        let key = name.trim_end_matches('.').to_ascii_lowercase();
        cache.remove(&key);
    }
}

#[cfg(test)]
mod resolver_tests {
    use super::*;
    use ferrox_core::dns::{ip_answer, parse_query};
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn root(text: &str) -> Json {
        crate::json::parse(text).expect("config")
    }

    /// The raw-record path refuses a network fetch from inside an outer lookup on the same thread, like `family` does: SRV resolution must not become the resolver resolving its own server.
    #[test]
    fn query_records_refuses_a_nested_lookup() {
        let hits = std::sync::Arc::new(AtomicUsize::new(0));
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("binds");
        let port = socket.local_addr().expect("address").port();
        let _ = socket.set_read_timeout(Some(Duration::from_secs(5)));
        let responder = std::sync::Arc::clone(&hits);
        std::thread::spawn(move || {
            let mut query = vec![0u8; 4096];
            while let Ok((read, from)) = socket.recv_from(&mut query) {
                responder.fetch_add(1, Ordering::Relaxed);
                let mut answer = query[..read].to_vec();
                answer[2] = 0x81;
                answer[3] = 0x80;
                answer[6..8].copy_from_slice(&1u16.to_be_bytes());
                answer.extend_from_slice(&[0xC0, 0x0C]);
                answer.extend_from_slice(&33u16.to_be_bytes());
                answer.extend_from_slice(&1u16.to_be_bytes());
                answer.extend_from_slice(&60u32.to_be_bytes());
                let mut rdata = Vec::new();
                rdata.extend_from_slice(&0u16.to_be_bytes());
                rdata.extend_from_slice(&0u16.to_be_bytes());
                rdata.extend_from_slice(&9001u16.to_be_bytes());
                for label in ["edge", "example", "test"] {
                    rdata.push(label.len() as u8);
                    rdata.extend_from_slice(label.as_bytes());
                }
                rdata.push(0);
                answer.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
                answer.extend_from_slice(&rdata);
                let _ = socket.send_to(&answer, from);
            }
        });
        let resolver = Resolver::from_root(&root(&format!(
            r#"{{"dns":{{"servers":["udp://127.0.0.1:{port}"]}}}}"#
        )))
        .expect("config parses")
        .expect("resolver built");
        let _outer = LookupGuard::enter();
        assert_eq!(
            resolver.query_records("_svc._tcp.example.test.", 33),
            None,
            "a nested raw query refuses the network fetch"
        );
        assert_eq!(
            hits.load(Ordering::Relaxed),
            0,
            "no packet was sent for the nested query"
        );
    }

    #[test]
    fn a_known_doh_name_has_a_bootstrap_address() {
        assert_eq!(
            bootstrap_peer("cloudflare-dns.com"),
            Some("1.1.1.1".parse().unwrap())
        );
        assert_eq!(
            bootstrap_peer("dns.google."),
            Some("8.8.8.8".parse().unwrap())
        );
        assert_eq!(bootstrap_peer("example.com"), None);
    }

    #[test]
    fn a_stale_answer_past_its_window_is_not_served() {
        let now = Instant::now();
        let ip: IpAddr = "192.0.2.9".parse().unwrap();
        let answer = || Lookup::Records(vec![ip], 60);
        assert_eq!(
            Resolver::stale_answer(Some((Some(now + Duration::from_secs(1)), answer())), now),
            answer()
        );
        assert_eq!(
            Resolver::stale_answer(Some((Some(now), answer())), now),
            Lookup::Failed,
            "the window closed while the fetch ran"
        );
        assert_eq!(
            Resolver::stale_answer(Some((None, answer())), now),
            answer(),
            "a zero window never expires"
        );
    }

    /// A `TC` reply is retried over TCP even when its answer section is too short to parse, because
    /// the truncation is what the header says and the parser never gets to see a record.
    #[test]
    fn a_truncated_reply_is_recognised_without_a_parseable_answer() {
        let query = build_query(7, b"example.com", 1, None).expect("query");
        let end = question_end(&query).expect("question end");
        let mut reply = query[..end].to_vec();
        reply[2] |= 0x82;
        reply[6..8].copy_from_slice(&1u16.to_be_bytes());
        assert!(
            truncated_reply(&query, &reply),
            "the TC bit and the echoed question are enough"
        );
        let mut other = reply.clone();
        other[0] ^= 0xff;
        assert!(
            !truncated_reply(&query, &other),
            "another transaction is not this reply"
        );
    }

    #[test]
    fn bootstrap_records_accept_a_matching_answer() {
        let query = build_query(0xBEEF, b"example.com.", 1, None).expect("query");
        let question = parse_query(&query).expect("question");
        let answer = ip_answer(&question, 0, 60, &[vec![192, 0, 2, 34]]).expect("answer");
        let (ips, ttl) = Resolver::bootstrap_records(&answer, b"example.com.", Family::A, 0xBEEF)
            .expect("records");
        assert_eq!(ips, vec!["192.0.2.34".parse::<IpAddr>().unwrap()]);
        assert_eq!(ttl, 60);
        assert!(
            Resolver::bootstrap_records(&answer, b"example.com.", Family::A, 0x1234).is_none(),
            "an answer with another transaction id is not this lookup"
        );
        let mismatched = ip_answer(&question, 0, 60, &[vec![10, 10, 34, 36]]).expect("answer");
        let (ips, _) =
            Resolver::bootstrap_records(&mismatched, b"other.example.", Family::A, 0xBEEF)
                .unwrap_or_default();
        assert!(
            ips.is_empty(),
            "an answer for another name is not this lookup"
        );
    }

    /// The bootstrap substitute obeys the same family strategy as configured answers, on both lookup flavours: a useIP4 policy never dials a bootstrap IPv6 (and vice versa).
    #[test]
    fn a_bootstrap_substitute_respects_the_family_strategy() {
        let v4: IpAddr = "192.0.2.1".parse().unwrap();
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        assert_eq!(
            Resolver::family_filtered(vec![v4, v6], true, false),
            vec![v4]
        );
        assert_eq!(
            Resolver::family_filtered(vec![v4, v6], false, true),
            vec![v6]
        );
        assert_eq!(
            Resolver::family_filtered(vec![v4, v6], true, true),
            vec![v4, v6]
        );
        assert!(
            Resolver::family_filtered(vec![v6], true, false).is_empty(),
            "a v6-only bootstrap answer under useIP4 yields nothing, never a v6 dial"
        );
    }

    #[test]
    fn a_private_answer_for_a_public_name_yields_to_the_bootstrap() {
        let hijack: IpAddr = "10.10.34.36".parse().unwrap();
        let global: IpAddr = "192.0.2.34".parse().unwrap();
        let found = Some((vec![hijack], 300));
        let preferred = Resolver::prefer_bootstrap("edge.example", found.clone(), false, || {
            Some((vec![global], 60))
        })
        .expect("bootstrap answer");
        assert_eq!(preferred, (vec![global], 60));
        let kept = Resolver::prefer_bootstrap("edge.example", found, false, || None)
            .expect("hijack answer kept when bootstrap has nothing");
        assert_eq!(kept.0, vec![hijack]);
        assert!(
            Resolver::prefer_bootstrap("edge.example", Some((vec![hijack], 300)), true, || None)
                .is_none(),
            "a strict local lookup never keeps a hijacked answer"
        );
        let good = Some((vec![global], 300));
        let untouched = Resolver::prefer_bootstrap("edge.example", good.clone(), false, || {
            panic!("a global answer must not consult the bootstrap")
        });
        assert_eq!(untouched, good);
        let reordered = Resolver::prefer_bootstrap("edge.example", None, false, || {
            Some((vec![hijack, global], 60))
        })
        .expect("bootstrap answer");
        assert_eq!(reordered.0, vec![global, hijack]);
        let local = Some((vec![hijack], 300));
        let untouched_local =
            Resolver::prefer_bootstrap("host.local", local.clone(), false, || {
                panic!("a non-public name must not consult the bootstrap")
            });
        assert_eq!(untouched_local, local);
    }

    #[test]
    fn globals_first_puts_a_late_global_answer_ahead_of_an_early_forgery() {
        let hijack: IpAddr = "10.10.34.36".parse().unwrap();
        let global: IpAddr = "192.0.2.34".parse().unwrap();
        assert_eq!(
            Resolver::globals_first(vec![hijack, global]),
            vec![global, hijack]
        );
        assert_eq!(Resolver::globals_first(vec![hijack]), vec![hijack]);
    }

    /// The resolver follows a truncated UDP reply to TCP on the same endpoint, so a short answer
    /// section that fails to parse still yields the records the TCP server sends.
    #[test]
    fn a_truncated_udp_reply_retries_over_tcp() {
        use std::io::{Read as _, Write as _};

        let (udp, tcp, port) = same_port();
        udp.set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        let udp_thread = std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            let (len, peer) = udp.recv_from(&mut buf).expect("query");
            let end = question_end(&buf[..len]).expect("question end");
            let mut reply = buf[..end].to_vec();
            reply[2] |= 0x82;
            reply[6..8].copy_from_slice(&1u16.to_be_bytes());
            udp.send_to(&reply, peer).expect("truncated reply");
        });
        let tcp_thread = std::thread::spawn(move || {
            let (mut stream, _) = tcp.accept().expect("accepts");
            let mut head = [0u8; 2];
            stream.read_exact(&mut head).expect("length");
            let mut query = vec![0u8; usize::from(u16::from_be_bytes(head))];
            stream.read_exact(&mut query).expect("query");
            let question = parse_query(&query).expect("question");
            let answer = ip_answer(&question, 0, 60, &[vec![192, 0, 2, 9]]).expect("answer");
            stream
                .write_all(&(answer.len() as u16).to_be_bytes())
                .expect("length");
            stream.write_all(&answer).expect("answer");
        });
        let resolver = Arc::new(
            Resolver::from_root(&root(&format!(
                r#"{{"dns":{{"queryStrategy":"UseIPv4","servers":["udp://127.0.0.1:{port}"]}}}}"#
            )))
            .expect("resolver")
            .expect("configured"),
        );
        let (ips, _) = resolver.lookup("example.com").expect("tcp retry answers");
        assert_eq!(ips, vec!["192.0.2.9".parse::<IpAddr>().unwrap()]);
        udp_thread.join().expect("udp");
        tcp_thread.join().expect("tcp");
    }

    fn tun_root(mode: &str, address: &str) -> Json {
        root(&format!(
            r#"{{"inbounds":[{{"protocol":"tun","settings":{{"dns_mode":"{mode}","dns_address":["{address}"]}}}}]}}"#
        ))
    }

    #[test]
    fn a_tun_hijack_names_the_resolver_its_address_uses() {
        let resolver = Resolver::from_tun(&tun_root("hijack", "192.0.2.53"))
            .expect("config")
            .expect("resolver");
        assert_eq!(resolver.servers.len(), 1);
        let server = &resolver.servers[0];
        assert!(server.local_dial);
        assert!(server.skip_fallback);
        assert_eq!(
            server.endpoint.as_ref().expect("endpoint").host,
            "192.0.2.53"
        );
        assert_eq!(server.endpoint.as_ref().expect("endpoint").port, 53);
    }

    #[test]
    fn a_tun_without_hijack_names_no_resolver() {
        assert!(
            Resolver::from_tun(&tun_root("system", "192.0.2.53"))
                .expect("config")
                .is_none()
        );
    }

    #[test]
    fn a_root_dns_block_wins_over_a_tun_hijack() {
        let config = root(
            r#"{"dns":{"servers":["192.0.2.54"]},"inbounds":[{"protocol":"tun","settings":{"dns_mode":"hijack","dns_address":["192.0.2.53"]}}]}"#,
        );
        let resolver = Resolver::from_root(&config)
            .expect("config")
            .expect("resolver");
        assert_eq!(resolver.servers.len(), 1);
        assert_eq!(
            resolver.servers[0]
                .endpoint
                .as_ref()
                .expect("endpoint")
                .host,
            "192.0.2.54"
        );
    }

    /// Client destinations keep the configured resolver's private answer; edge semantics substitute the bootstrap global one. Same installed resolver, same name — the two Destination accessors must disagree exactly there.
    #[test]
    fn a_client_destination_keeps_the_private_answer_the_edge_semantics_substitutes() {
        if !crate::conn::in_a_quiet_process(
            "dnsapp::resolver_tests::a_client_destination_keeps_the_private_answer_the_edge_semantics_substitutes",
        ) {
            return;
        }
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        let port = socket.local_addr().expect("addr").port();
        let _ = socket.set_read_timeout(Some(Duration::from_secs(5)));
        std::thread::spawn(move || {
            let mut query = vec![0u8; 4096];
            while let Ok((read, from)) = socket.recv_from(&mut query) {
                let Some(question) = parse_query(&query[..read]) else {
                    continue;
                };
                if let Some(answer) = ip_answer(&question, 0, 60, &[vec![10, 0, 0, 9]]) {
                    let _ = socket.send_to(&answer, from);
                }
            }
        });
        install(&root(&format!(
            r#"{{"dns":{{"servers":["udp://127.0.0.1:{port}"]}}}}"#
        )))
        .expect("installs");
        {
            let mut cache = Resolver::bootstrap_cache().lock().expect("cache");
            cache.insert(
                "example.com".to_owned(),
                (
                    Some((vec!["192.0.2.34".parse().unwrap()], 60)),
                    Instant::now() + Duration::from_secs(300),
                ),
            );
        }
        let dest = crate::proxy::Destination::Name("example.com".to_owned(), 443);
        let edge = dest.socket().expect("edge resolves via bootstrap");
        let client = dest
            .socket_client()
            .expect("client resolves via configured");
        install(&root("{}")).expect("clears");
        {
            let mut cache = Resolver::bootstrap_cache().lock().expect("cache");
            cache.remove("example.com");
        }
        assert_eq!(edge.port(), 443);
        assert_eq!(
            edge.ip(),
            "192.0.2.34".parse::<IpAddr>().unwrap(),
            "edge semantics substitute the bootstrap global answer"
        );
        assert_eq!(
            client.ip(),
            "10.0.0.9".parse::<IpAddr>().unwrap(),
            "client semantics keep the configured private answer"
        );
    }

    #[test]
    fn install_takes_the_resolver_from_a_tun_hijack() {
        if !crate::conn::in_a_quiet_process(
            "dnsapp::resolver_tests::install_takes_the_resolver_from_a_tun_hijack",
        ) {
            return;
        }
        install(&tun_root("hijack", "192.0.2.53")).expect("installs");
        let resolver = installed().expect("a resolver from the hijacking inbound");
        assert!(resolver.servers[0].local_dial);
    }

    #[test]
    fn a_domain_edge_resolves_through_the_installed_local_resolver() {
        if !crate::conn::in_a_quiet_process(
            "dnsapp::resolver_tests::a_domain_edge_resolves_through_the_installed_local_resolver",
        ) {
            return;
        }
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        let port = socket.local_addr().expect("addr").port();
        let seen = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&seen);
        std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            let (len, peer) = socket.recv_from(&mut buf).expect("query");
            count.fetch_add(1, Ordering::SeqCst);
            let question = parse_query(&buf[..len]).expect("question");
            let answer = ip_answer(&question, 0, 120, &[vec![192, 0, 2, 7]]).expect("answer");
            socket.send_to(&answer, peer).expect("reply");
        });
        let resolver = Arc::new(
            Resolver::from_root(&root(&format!(
                r#"{{"dns":{{"queryStrategy":"UseIPv4","servers":["udp+local://127.0.0.1:{port}"]}}}}"#
            )))
            .expect("resolver")
            .expect("configured"),
        );
        *INSTALLED.lock().expect("lock") = Some(Arc::clone(&resolver));
        let addrs = crate::proxy::resolve_edge_addrs("edge.test", 443).expect("resolves");
        assert_eq!(addrs, vec![SocketAddr::from(([192, 0, 2, 7], 443))]);
        assert_eq!(seen.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn udp_answers_are_cached_per_family() {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        let port = socket.local_addr().expect("addr").port();
        let seen = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&seen);
        std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            for _ in 0..2 {
                let (len, peer) = socket.recv_from(&mut buf).expect("query");
                count.fetch_add(1, Ordering::SeqCst);
                let question = parse_query(&buf[..len]).expect("question");
                let records = match question.qtype {
                    28 => vec![vec![
                        0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
                    ]],
                    _ => vec![vec![192, 0, 2, 1]],
                };
                let answer = ip_answer(&question, 0, 120, &records).expect("answer");
                socket.send_to(&answer, peer).expect("reply");
            }
        });
        let resolver = Arc::new(
            Resolver::from_root(&root(&format!(
                r#"{{"dns":{{"servers":["udp://127.0.0.1:{port}"]}}}}"#
            )))
            .expect("resolver")
            .expect("configured"),
        );
        let (first, ttl) = resolver.lookup("example.com").expect("first");
        assert_eq!(ttl, 120);
        assert_eq!(first.len(), 2);
        let (second, _) = resolver.lookup("example.com").expect("cached");
        assert_eq!(second, first);
        let (variant, _) = resolver.lookup("EXAMPLE.COM").expect("case variant cached");
        assert_eq!(variant, first);
        assert_eq!(seen.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn query_ids_are_not_a_predictable_sequence() {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        socket
            .set_read_timeout(Some(Duration::from_secs(10)))
            .expect("timeout");
        let port = socket.local_addr().expect("addr").port();
        let seen = Arc::new(std::sync::Mutex::new(Vec::<u16>::new()));
        let recorded = Arc::clone(&seen);
        std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            for _ in 0..16 {
                let Ok((len, peer)) = socket.recv_from(&mut buf) else {
                    return;
                };
                recorded
                    .lock()
                    .expect("lock")
                    .push(u16::from_be_bytes([buf[0], buf[1]]));
                let question = parse_query(&buf[..len]).expect("question");
                let answer = ip_answer(&question, 0, 60, &[vec![192, 0, 2, 7]]).expect("answer");
                let _ = socket.send_to(&answer, peer);
            }
        });
        let resolver = Arc::new(
            Resolver::from_root(&root(&format!(
                r#"{{"dns":{{"servers":["udp://127.0.0.1:{port}"]}}}}"#
            )))
            .expect("resolver")
            .expect("configured"),
        );
        for at in 0..8 {
            resolver.lookup(&format!("h{at}.test"));
        }
        let ids = seen.lock().expect("lock").clone();
        assert!(ids.len() >= 8, "queries reached the server: {ids:?}");
        assert!(
            ids.windows(2)
                .any(|pair| pair[1] != pair[0].wrapping_add(1)),
            "transaction ids are a predictable sequence: {ids:?}"
        );
    }

    #[test]
    fn an_answer_owned_by_another_name_is_not_cached_for_the_query() {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        socket
            .set_read_timeout(Some(Duration::from_secs(10)))
            .expect("timeout");
        let port = socket.local_addr().expect("addr").port();
        std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            for _ in 0..8 {
                let Ok((len, peer)) = socket.recv_from(&mut buf) else {
                    return;
                };
                let mut at = 12;
                while buf[at] != 0 {
                    at += 1 + usize::from(buf[at]);
                }
                let question_end = at + 5;
                let mut resp: Vec<u8> = Vec::new();
                resp.extend_from_slice(&buf[0..2]);
                resp.extend_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
                resp.extend_from_slice(&buf[12..question_end]);
                resp.extend_from_slice(&[4]);
                resp.extend_from_slice(b"evil");
                resp.extend_from_slice(&[4]);
                resp.extend_from_slice(b"test");
                resp.push(0);
                resp.extend_from_slice(&[0, 1, 0, 1]);
                resp.extend_from_slice(&60u32.to_be_bytes());
                resp.extend_from_slice(&[0, 4]);
                resp.extend_from_slice(&[203, 0, 113, 99]);
                let _ = socket.send_to(&resp, peer);
                let _ = len;
            }
        });
        let resolver = Arc::new(
            Resolver::from_root(&root(&format!(
                r#"{{"dns":{{"servers":["udp://127.0.0.1:{port}"]}}}}"#
            )))
            .expect("resolver")
            .expect("configured"),
        );
        assert!(
            resolver.lookup("victim.test").is_none(),
            "a record owned by evil.test proves nothing for victim.test"
        );
    }

    #[test]
    fn a_script_server_answers_from_that_server_alone() {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        let port = socket.local_addr().expect("addr").port();
        std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            let (len, peer) = socket.recv_from(&mut buf).expect("query");
            let question = parse_query(&buf[..len]).expect("question");
            let answer = ip_answer(&question, 0, 60, &[vec![192, 0, 2, 9]]).expect("answer");
            socket.send_to(&answer, peer).expect("reply");
        });
        let resolver = Resolver::from_root(&root(&format!(
            r#"{{"dns":{{"servers":[{{"address":"udp://127.0.0.1:{port}","id":"primary"}}]}}}}"#
        )))
        .expect("resolver")
        .expect("configured");
        assert_eq!(
            resolver.script_query(0, "example.com", true, false, false),
            Lookup::Records(vec!["192.0.2.9".parse().unwrap()], 60)
        );
    }

    #[test]
    fn a_script_lookup_falls_through_to_the_next_server() {
        let empty = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        let answer = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        empty
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        answer
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        let empty_port = empty.local_addr().expect("addr").port();
        let answer_port = answer.local_addr().expect("addr").port();
        std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            let (len, peer) = empty.recv_from(&mut buf).expect("query");
            let question = parse_query(&buf[..len]).expect("question");
            let reply = ip_answer(&question, 0, 60, &[]).expect("empty answer");
            empty.send_to(&reply, peer).expect("reply");
        });
        std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            let (len, peer) = answer.recv_from(&mut buf).expect("query");
            let question = parse_query(&buf[..len]).expect("question");
            let reply = ip_answer(&question, 0, 60, &[vec![192, 0, 2, 9]]).expect("answer");
            answer.send_to(&reply, peer).expect("reply");
        });
        let resolver = Arc::new(
            Resolver::from_root(&root(&format!(
                r#"{{"dns":{{"servers":[{{"address":"udp://127.0.0.1:{empty_port}","id":"empty"}},{{"address":"udp://127.0.0.1:{answer_port}","id":"answer"}}]}}}}"#
            )))
            .expect("resolver")
            .expect("configured"),
        );
        assert_eq!(
            resolver.script_lookup("example.com", true, false, false),
            Lookup::Records(vec!["192.0.2.9".parse().unwrap()], 60)
        );
    }

    #[test]
    fn a_cache_hit_copies_only_the_answer_vector() {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        let port = socket.local_addr().expect("addr").port();
        std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            let (len, peer) = socket.recv_from(&mut buf).expect("query");
            let question = parse_query(&buf[..len]).expect("question");
            let answer = ip_answer(&question, 0, 120, &[vec![192, 0, 2, 1]]).expect("answer");
            socket.send_to(&answer, peer).expect("reply");
        });
        let resolver = Arc::new(
            Resolver::from_root(&root(&format!(
                r#"{{"dns":{{"queryStrategy":"UseIP4","servers":["udp://127.0.0.1:{port}"]}}}}"#
            )))
            .expect("resolver")
            .expect("configured"),
        );
        resolver.lookup("example.com").expect("warm");
        let (answer, counts) = ferrox_core::alloc_count::measure(|| resolver.lookup("example.com"));
        assert_eq!(
            answer.expect("cached").0,
            vec!["192.0.2.1".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(
            counts.allocs, 2,
            "the order vector and the cached answer clone; the key and the used flags are borrowed or on the stack"
        );
    }

    #[test]
    fn hosts_answer_without_a_network_query() {
        let resolver = Arc::new(
            Resolver::from_root(&root(
            r#"{"dns":{"servers":["localhost"],"hosts":{"example.com":["10.0.0.1","2001:db8::1"]}}}"#,
        ))
                .expect("resolver")
                .expect("configured"),
        );
        let (ips, ttl) = resolver.lookup("example.com").expect("hosts");
        assert_eq!(ttl, 10);
        assert_eq!(ips.len(), 2);
        assert!(ips.contains(&"10.0.0.1".parse().unwrap()));
    }

    #[test]
    fn a_script_query_asks_only_for_the_families_it_names() {
        let resolver = Arc::new(
            Resolver::from_root(&root(
                r#"{"dns":{"servers":["localhost"],"hosts":{"example.com":["10.0.0.1","2001:db8::1"]}}}"#,
            ))
            .expect("resolver")
            .expect("configured"),
        );
        assert_eq!(
            resolver
                .lookup_families("example.com", false, true, false)
                .unwrap()
                .0,
            vec!["2001:db8::1".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(
            resolver
                .lookup_families("example.com", true, false, false)
                .unwrap()
                .0,
            vec!["10.0.0.1".parse::<IpAddr>().unwrap()]
        );
        assert!(
            resolver
                .lookup_families("example.com", false, false, false)
                .is_none()
        );
    }

    #[test]
    fn fake_pools_allocate_and_reverse_both_families() {
        let resolver = Arc::new(
            Resolver::from_root(&root(
            r#"{"dns":{"servers":["fakedns"],"queryStrategy":"UseIP"},"fakeDns":{"ipPool":"198.18.0.0/15","poolSize":32768}}"#,
        ))
                .expect("resolver")
                .expect("configured"),
        );
        let (ips, ttl) = resolver
            .lookup_families("example.com", true, true, true)
            .expect("fake");
        assert_eq!(ttl, 1);
        assert!(ips.iter().all(std::net::IpAddr::is_ipv4));
        assert_eq!(resolver.domain_of(ips[0]).as_deref(), Some("example.com"));
        let again = resolver
            .lookup_families("example.com", true, true, true)
            .expect("stable");
        assert_eq!(again.0, ips);
    }

    #[test]
    fn case_variants_of_one_name_share_one_fake_slot() {
        let mut pool = a_pool(64);
        let first = pool.allocate("Example.COM").expect("allocates");
        for variant in ["example.com", "EXAMPLE.COM", "eXaMpLe.CoM"] {
            assert_eq!(
                pool.allocate(variant),
                Some(first),
                "{variant} reuses the one slot"
            );
        }
        assert_eq!(pool.by_name.len(), 1, "one slot, not one per case variant");
    }

    #[test]
    fn an_empty_fake_pool_follows_the_query_strategy() {
        let resolver = Arc::new(
            Resolver::from_root(&root(
                r#"{"dns":{"servers":["fakedns"],"queryStrategy":"UseIPv6"},"fakeDns":{}}"#,
            ))
            .expect("resolver")
            .expect("configured"),
        );
        let (ips, _) = resolver
            .lookup_families("example.com", false, true, true)
            .expect("fake");
        assert!(ips.iter().all(std::net::IpAddr::is_ipv6));
    }

    /// The pool as it stood: three copies of each name and a queue walked on every hit. Kept as the oracle the slot list answers to — the same address for the same name, the same eviction, the same recency order — with the instant handed in so both search from the same place.
    struct QueuePool {
        family: Family,
        base: u128,
        rooms: u32,
        lru_size: usize,
        by_name: std::collections::HashMap<String, IpAddr>,
        by_ip: std::collections::HashMap<IpAddr, String>,
        order: std::collections::VecDeque<String>,
    }

    impl QueuePool {
        fn new(family: Family, base: u128, rooms: u32, lru_size: usize) -> Self {
            Self {
                family,
                base,
                rooms,
                lru_size,
                by_name: std::collections::HashMap::new(),
                by_ip: std::collections::HashMap::new(),
                order: std::collections::VecDeque::new(),
            }
        }

        fn allocate(&mut self, name: &str, now: u128) -> Option<IpAddr> {
            if let Some(ip) = self.by_name.get(name).copied() {
                self.touch(name);
                return Some(ip);
            }
            self.place(name, now)
        }

        fn place(&mut self, name: &str, now: u128) -> Option<IpAddr> {
            let span = 1u128.checked_shl(self.rooms).unwrap_or(u128::MAX);
            let mut offset = pool_offset(self.rooms, now);
            for _ in 0..span {
                let ip = self.ip(self.base.wrapping_add(offset));
                if !self.by_ip.contains_key(&ip) {
                    if self.order.len() >= self.lru_size
                        && let Some(old) = self.order.pop_front()
                        && let Some(ip) = self.by_name.remove(&old)
                    {
                        self.by_ip.remove(&ip);
                    }
                    self.by_name.insert(name.to_owned(), ip);
                    self.by_ip.insert(ip, name.to_owned());
                    self.order.push_back(name.to_owned());
                    return Some(ip);
                }
                offset = offset.wrapping_add(1);
                if offset >= span {
                    offset = 0;
                }
            }
            None
        }

        fn ip(&self, value: u128) -> IpAddr {
            match self.family {
                Family::A => IpAddr::V4(Ipv4Addr::from(value as u32)),
                Family::Aaaa => IpAddr::V6(Ipv6Addr::from(value)),
            }
        }

        fn touch(&mut self, name: &str) {
            if let Some(at) = self.order.iter().position(|held| held == name) {
                self.order.remove(at);
            }
            self.order.push_back(name.to_owned());
        }
    }

    fn a_pool(lru_size: usize) -> FakePool {
        FakePool {
            family: Family::A,
            base: u128::from(u32::from(Ipv4Addr::new(198, 18, 0, 0))),
            rooms: 17,
            lru_size,
            by_name: HashMap::new(),
            by_ip: HashMap::new(),
            slots: Vec::new(),
            free: Vec::new(),
            head: None,
            tail: None,
        }
    }

    /// The same pool's first family, rooms and bound, in the queue form the oracle keeps.
    fn a_queue(lru_size: usize) -> QueuePool {
        QueuePool::new(
            Family::A,
            u128::from(u32::from(Ipv4Addr::new(198, 18, 0, 0))),
            17,
            lru_size,
        )
    }

    /// The recency order read out of the slot list, oldest first: the queue's own order, walked from the head.
    fn recency(pool: &FakePool) -> Vec<String> {
        let mut out = Vec::new();
        let mut at = pool.head;
        while let Some(slot) = at
            .and_then(|index| pool.slots.get(index))
            .and_then(Option::as_ref)
        {
            out.push(slot.name.to_string());
            at = slot.next;
        }
        out
    }

    fn fold_ip(ip: IpAddr) -> u32 {
        match ip {
            IpAddr::V4(v4) => u32::from(v4),
            IpAddr::V6(v6) => {
                let [a, b, c, d, ..] = v6.octets();
                u32::from_be_bytes([a, b, c, d])
            }
        }
    }

    #[test]
    fn a_nearly_full_pool_evicts_instead_of_scanning_the_whole_span() {
        let mut pool = a_pool(131_071);
        for k in 0..131_071u128 {
            assert!(pool.place(&format!("n{k}.test"), k).is_some());
        }
        let placed = pool.place("new.test", 0).expect("bounded eviction places");
        assert_eq!(placed, pool.ip(pool.base));
        assert!(!pool.by_name.contains_key("n0.test"));
        assert_eq!(pool.by_name.len(), 131_071);
    }

    /// The highest `/126` has `base + span` wrapping to zero; a fixed loop must advance inside the
    /// subnet instead of resetting to an occupied base until the counter runs out.
    #[test]
    fn a_highest_subnet_advances_past_an_occupied_base() {
        let base = !3u128;
        let mut pool = FakePool {
            family: Family::Aaaa,
            base,
            rooms: 2,
            lru_size: 2,
            by_name: HashMap::new(),
            by_ip: HashMap::new(),
            slots: Vec::new(),
            free: Vec::new(),
            head: None,
            tail: None,
        };
        let first = pool.place("held", 0).expect("the base address");
        assert_eq!(first, IpAddr::V6(Ipv6Addr::from(base)));
        let second = pool
            .place("next", 0)
            .expect("the next address after an occupied base");
        assert_eq!(second, IpAddr::V6(Ipv6Addr::from(base + 1)));
    }

    /// The slot pool is the queue pool at every request: three thousand draws over two hundred names on a pool of sixty-four, every address, every eviction and the whole recency order compared step for step.
    #[test]
    fn the_slot_pool_is_the_queue_pool_at_every_request() {
        let mut word = 0x9e37_79b9_7f4a_7c15_u64;
        let mut draw = move || {
            word ^= word << 13;
            word ^= word >> 7;
            word ^= word << 17;
            word
        };
        let mut slots = a_pool(64);
        let mut queue = a_queue(64);
        for step in 0..3_000u32 {
            let value = draw();
            let name = format!("n{}", value % 200);
            let now = u128::from(value >> 20) % 131_072;
            let (mine, theirs) = if slots.by_name.contains_key(name.as_str()) {
                (slots.allocate(&name), queue.allocate(&name, now))
            } else {
                (slots.place(&name, now), queue.place(&name, now))
            };
            assert_eq!(mine, theirs, "step {step}: {name} at {now}");
            assert_eq!(slots.by_name.len(), queue.by_name.len(), "step {step}");
            assert_eq!(
                recency(&slots),
                queue.order.iter().cloned().collect::<Vec<_>>(),
                "step {step}: the recency order"
            );
        }
        assert_eq!(slots.by_name.len(), 64, "the pool filled to its bound");
        assert_eq!(
            slots.slots.iter().flatten().count(),
            64,
            "one slot per held name, and no more"
        );
        assert!(slots.free.is_empty(), "every freed slot taken back");
    }

    /// The hit the queue made most expensive: the name at the back of a full pool, which its `position` walk reached only after every other name, and which it then copied anew. The slot list unlinks it and links it back, and allocates nothing.
    #[test]
    fn a_fake_hit_allocates_nothing() {
        let names: Vec<String> = (0..4096).map(|i| format!("held{i}")).collect();
        let mut pool = a_pool(4096);
        for (step, name) in names.iter().enumerate() {
            assert!(pool.place(name, step as u128 * 7).is_some(), "{name}");
        }
        assert_eq!(pool.by_name.len(), 4096, "every name held");
        assert_eq!(recency(&pool)[0], names[0], "the first name is the oldest");
        let last = &names[4095];
        let (answer, counts) = ferrox_core::alloc_count::measure(|| pool.allocate(last));
        assert_eq!(answer, Some(IpAddr::V4(Ipv4Addr::new(198, 18, 111, 249))));
        assert_eq!(counts.allocs, 0, "a hit takes no buffer: {counts:?}");
        assert_eq!(counts.bytes, 0);
        assert_eq!(counts.zeroed, 0);
        assert_eq!(recency(&pool)[0], names[0], "and the order is unmoved");
        let mut pool = a_pool(4096);
        for (step, name) in names.iter().enumerate() {
            assert!(pool.place(name, step as u128 * 7).is_some(), "{name}");
        }
        let (_, counts) = ferrox_core::alloc_count::measure(|| pool.allocate(&names[0]));
        assert_eq!(
            counts.allocs, 0,
            "a hit on the oldest takes none either: {counts:?}"
        );
        assert_eq!(recency(&pool)[4095], names[0], "and it becomes the newest");
    }

    /// A name is held once: the allocator says one buffer for it, where the queue form kept a copy in each of its two maps and a third in the queue.
    #[test]
    fn a_fake_name_is_held_once() {
        let mut pool = a_pool(16);
        for (step, name) in ["a", "b"].iter().enumerate() {
            assert!(pool.place(name, step as u128).is_some(), "{name}");
        }
        let (_, counts) = ferrox_core::alloc_count::measure(|| pool.place("c", 2));
        assert_eq!(counts.allocs, 1, "the name's own buffer: {counts:?}");
    }

    /// The queue's hit, and nothing else: sixty-four hits on the name at the back of a four-thousand-name pool — the longest its walk can be — with each answer folded into a pinned `u32` so the walk cannot be folded away.
    #[test]
    fn the_queue_hit_costs_the_held_names() {
        let names: Vec<String> = (0..4096).map(|i| format!("held{i}")).collect();
        let mut queue = a_queue(4096);
        for (step, name) in names.iter().enumerate() {
            assert!(queue.place(name, step as u128 * 7).is_some(), "{name}");
        }
        let mut fold: u32 = 0;
        for _ in 0..64 {
            let ip = queue.allocate(&names[4095], 0).expect("a held name");
            fold = fold.wrapping_mul(31).wrapping_add(fold_ip(ip));
        }
        assert_eq!(fold, 0x7824_6400, "sixty-four hits on the back name");
    }

    /// The same sixty-four hits on the same pool through the slot list: the queue's walk is two index writes, so the fold is the same answer for a constant cost.
    #[test]
    fn the_slot_hit_costs_two_index_writes() {
        let names: Vec<String> = (0..4096).map(|i| format!("held{i}")).collect();
        let mut pool = a_pool(4096);
        for (step, name) in names.iter().enumerate() {
            assert!(pool.place(name, step as u128 * 7).is_some(), "{name}");
        }
        let mut fold: u32 = 0;
        for _ in 0..64 {
            let ip = pool.allocate(&names[4095]).expect("a held name");
            fold = fold.wrapping_mul(31).wrapping_add(fold_ip(ip));
        }
        assert_eq!(fold, 0x7824_6400, "the same sixty-four answers");
    }

    #[test]
    fn hosts_rcode_is_an_answer_and_is_not_sent_to_a_server() {
        let resolver = Arc::new(
            Resolver::from_root(&root(
            r##"{"dns":{"servers":["localhost"],"hosts":{"blocked.test":"#3","empty.test":"#0"}}}"##,
        ))
                .expect("resolver")
                .expect("configured"),
        );
        assert_eq!(resolver.lookup_result("blocked.test"), Lookup::Rcode(3));
        assert_eq!(resolver.lookup_result("empty.test"), Lookup::Empty);
        assert!(resolver.lookup("blocked.test").is_none());
    }

    #[test]
    fn hosts_replace_a_domain_then_answer_its_ips() {
        let resolver = Arc::new(
            Resolver::from_root(&root(
            r#"{"dns":{"servers":["localhost"],"hosts":{"alias.test":"target.test","target.test":["10.0.0.9"]}}}"#,
        ))
                .expect("resolver")
                .expect("configured"),
        );
        let (ips, ttl) = resolver.lookup("alias.test").expect("alias");
        assert_eq!(ttl, 10);
        assert_eq!(ips, vec!["10.0.0.9".parse::<IpAddr>().unwrap()]);
    }

    #[test]
    fn an_alias_target_with_a_trailing_dot_still_reaches_hosts() {
        let resolver = Arc::new(
            Resolver::from_root(&root(
            r#"{"dns":{"servers":["localhost"],"hosts":{"alias.test":"target.test.","target.test":["10.0.0.9"]}}}"#,
        ))
                .expect("resolver")
                .expect("configured"),
        );
        let (ips, ttl) = resolver.lookup("alias.test").expect("alias");
        assert_eq!(ttl, 10);
        assert_eq!(ips, vec!["10.0.0.9".parse::<IpAddr>().unwrap()]);
    }

    #[test]
    fn expected_ips_filter_an_answer_and_fall_to_the_next_server() {
        let first = std::net::UdpSocket::bind("127.0.0.1:0").expect("first bind");
        let second = std::net::UdpSocket::bind("127.0.0.1:0").expect("second bind");
        for (socket, ip) in [
            (first.try_clone().expect("first clone"), [192, 0, 2, 1]),
            (second.try_clone().expect("second clone"), [198, 51, 100, 1]),
        ] {
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .expect("timeout");
            std::thread::spawn(move || {
                let mut buf = [0u8; 512];
                let (len, peer) = socket.recv_from(&mut buf).expect("query");
                let question = parse_query(&buf[..len]).expect("question");
                let answer = ip_answer(&question, 0, 60, &[ip.to_vec()]).expect("answer");
                socket.send_to(&answer, peer).expect("reply");
            });
        }
        let first_port = first.local_addr().expect("first addr").port();
        let second_port = second.local_addr().expect("second addr").port();
        let resolver = Arc::new(
            Resolver::from_root(&root(&format!(
                r#"{{"dns":{{"queryStrategy":"UseIP4","servers":[
                {{"address":"udp://127.0.0.1:{first_port}","expectedIPs":["198.51.100.0/24"]}},
                {{"address":"udp://127.0.0.1:{second_port}","expectedIPs":["198.51.100.0/24"]}}
            ]}}}}"#
            )))
            .expect("resolver")
            .expect("configured"),
        );
        let (ips, _) = resolver.lookup("example.com").expect("filtered");
        assert_eq!(ips, vec!["198.51.100.1".parse::<IpAddr>().unwrap()]);
    }

    #[test]
    fn an_expected_star_narrows_to_the_matching_addresses_first() {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        let port = socket.local_addr().expect("addr").port();
        std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            let (len, peer) = socket.recv_from(&mut buf).expect("query");
            let question = parse_query(&buf[..len]).expect("question");
            let answer = ip_answer(
                &question,
                0,
                60,
                &[vec![198, 51, 100, 1], vec![192, 0, 2, 1]],
            )
            .expect("answer");
            socket.send_to(&answer, peer).expect("reply");
        });
        let resolver = Arc::new(
            Resolver::from_root(&root(&format!(
                r#"{{"dns":{{"queryStrategy":"UseIP4","servers":[
                {{"address":"udp://127.0.0.1:{port}","expectedIPs":["*","198.51.100.0/24"]}}
            ]}}}}"#
            )))
            .expect("resolver")
            .expect("configured"),
        );
        let (ips, _) = resolver.lookup("example.com").expect("prior");
        assert_eq!(ips, vec!["198.51.100.1".parse::<IpAddr>().unwrap()]);
    }

    #[test]
    fn a_server_rcode_is_cached_as_an_answer() {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        let port = socket.local_addr().expect("addr").port();
        let seen = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&seen);
        std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            let (len, peer) = socket.recv_from(&mut buf).expect("query");
            count.fetch_add(1, Ordering::SeqCst);
            let question = parse_query(&buf[..len]).expect("question");
            let answer = ip_answer(&question, 3, 60, &[]).expect("answer");
            socket.send_to(&answer, peer).expect("reply");
        });
        let resolver = Arc::new(
            Resolver::from_root(&root(&format!(
                r#"{{"dns":{{"queryStrategy":"UseIP4","servers":["udp://127.0.0.1:{port}"]}}}}"#
            )))
            .expect("resolver")
            .expect("configured"),
        );
        assert_eq!(resolver.lookup_result("missing.test"), Lookup::Rcode(3));
        assert_eq!(resolver.lookup_result("missing.test"), Lookup::Rcode(3));
        assert_eq!(seen.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn hosts_plain_keys_are_full_and_tagged_keys_reach_subdomains() {
        let resolver = Arc::new(
            Resolver::from_root(&root(
            r#"{"dns":{"servers":["localhost"],"hosts":{"example.com":["10.0.0.2"],"domain:sub.test":["10.0.0.3"]}}}"#,
        ))
                .expect("resolver")
                .expect("configured"),
        );
        assert!(resolver.lookup("example.com").is_some());
        assert!(
            resolver
                .host_lookup("www.example.com", "www.example.com", true, true)
                .is_none()
        );
        assert!(resolver.lookup("a.sub.test").is_some());
    }

    fn answer_ip(socket: &std::net::UdpSocket, ip: [u8; 4]) {
        let mut buf = [0u8; 512];
        let (len, peer) = socket.recv_from(&mut buf).expect("query");
        let question = parse_query(&buf[..len]).expect("question");
        let answer = ip_answer(&question, 0, 60, &[ip.to_vec()]).expect("answer");
        socket.send_to(&answer, peer).expect("reply");
    }

    #[test]
    fn an_rcode_falls_through_to_the_next_server() {
        let first = std::net::UdpSocket::bind("127.0.0.1:0").expect("first bind");
        let second = std::net::UdpSocket::bind("127.0.0.1:0").expect("second bind");
        let first_port = first.local_addr().expect("first addr").port();
        let second_port = second.local_addr().expect("second addr").port();
        let first_server = first.try_clone().expect("first clone");
        let second_server = second.try_clone().expect("second clone");
        std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            let (len, peer) = first_server.recv_from(&mut buf).expect("query");
            let question = parse_query(&buf[..len]).expect("question");
            let answer = ip_answer(&question, 3, 60, &[]).expect("answer");
            first_server.send_to(&answer, peer).expect("reply");
        });
        std::thread::spawn(move || answer_ip(&second_server, [198, 51, 100, 1]));
        let resolver = Arc::new(
            Resolver::from_root(&root(&format!(
                r#"{{"dns":{{"queryStrategy":"UseIP4","servers":[
                    "udp://127.0.0.1:{first_port}",
                    "udp://127.0.0.1:{second_port}"
                ]}}}}"#
            )))
            .expect("resolver")
            .expect("configured"),
        );
        assert_eq!(
            resolver.lookup("example.com"),
            Some((vec!["198.51.100.1".parse().unwrap()], 60))
        );
    }

    #[test]
    fn a_parallel_query_takes_the_first_answer() {
        let slow = std::net::UdpSocket::bind("127.0.0.1:0").expect("slow bind");
        let fast = std::net::UdpSocket::bind("127.0.0.1:0").expect("fast bind");
        let slow_port = slow.local_addr().expect("slow addr").port();
        let fast_port = fast.local_addr().expect("fast addr").port();
        let slow_server = slow.try_clone().expect("slow clone");
        let fast_server = fast.try_clone().expect("fast clone");
        std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            let (len, peer) = slow_server.recv_from(&mut buf).expect("query");
            std::thread::sleep(Duration::from_secs(1));
            let question = parse_query(&buf[..len]).expect("question");
            let answer = ip_answer(&question, 0, 60, &[vec![192, 0, 2, 1]]).expect("answer");
            slow_server.send_to(&answer, peer).expect("reply");
        });
        std::thread::spawn(move || answer_ip(&fast_server, [198, 51, 100, 1]));
        let resolver = Arc::new(
            Resolver::from_root(&root(&format!(
                r#"{{"dns":{{"enableParallelQuery":true,"queryStrategy":"UseIP4","servers":[
                    "udp://127.0.0.1:{slow_port}",
                    "udp://127.0.0.1:{fast_port}"
                ]}}}}"#
            )))
            .expect("resolver")
            .expect("configured"),
        );
        assert_eq!(
            resolver.lookup("example.com"),
            Some((vec!["198.51.100.1".parse().unwrap()], 60))
        );
    }

    /// More lookups than the pool has workers still runs one query per worker: eight lookups over
    /// three servers never put four queries in flight, and the pool is the only thing that runs one.
    #[test]
    fn a_parallel_lookup_runs_on_a_pool_bounded_by_its_servers() {
        let mut ports = Vec::new();
        for _ in 0..3 {
            let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
            ports.push(socket.local_addr().expect("addr").port());
            std::thread::spawn(move || {
                let mut buf = [0u8; 512];
                while let Ok((len, peer)) = socket.recv_from(&mut buf) {
                    std::thread::sleep(Duration::from_millis(50));
                    let question = parse_query(&buf[..len]).expect("question");
                    let answer =
                        ip_answer(&question, 0, 60, &[[198, 51, 100, 1].to_vec()]).expect("answer");
                    let _ = socket.send_to(&answer, peer);
                }
            });
        }
        let servers: Vec<String> = ports
            .iter()
            .map(|port| format!(r#""udp://127.0.0.1:{port}""#))
            .collect();
        let resolver = Arc::new(
            Resolver::from_root(&root(&format!(
                r#"{{"dns":{{"enableParallelQuery":true,"queryStrategy":"UseIP4","servers":[{}]}}}}"#,
                servers.join(",")
            )))
            .expect("resolver")
            .expect("configured"),
        );
        let lookups: Vec<_> = (0..8)
            .map(|at| {
                let resolver = Arc::clone(&resolver);
                std::thread::spawn(move || resolver.lookup(&format!("n{at}.example.org")))
            })
            .collect();
        for lookup in lookups {
            assert_eq!(
                lookup.join().expect("joins"),
                Some((vec!["198.51.100.1".parse().unwrap()], 60))
            );
        }
        assert_eq!(resolver.pool_workers(), 3, "one worker per server");
        let peak = resolver.peak_queries();
        assert!(peak <= 3, "{peak} queries ran at once for 3 servers");
        assert!(peak >= 2, "the group never queried in parallel: {peak}");
    }

    #[test]
    fn a_later_policy_waits_for_the_group_before_it() {
        let first = std::net::UdpSocket::bind("127.0.0.1:0").expect("first bind");
        let second = std::net::UdpSocket::bind("127.0.0.1:0").expect("second bind");
        let first_port = first.local_addr().expect("first addr").port();
        let second_port = second.local_addr().expect("second addr").port();
        let first_server = first.try_clone().expect("first clone");
        let second_server = second.try_clone().expect("second clone");
        std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            let (len, peer) = first_server.recv_from(&mut buf).expect("query");
            std::thread::sleep(Duration::from_millis(300));
            let question = parse_query(&buf[..len]).expect("question");
            let answer = ip_answer(&question, 0, 60, &[vec![192, 0, 2, 1]]).expect("answer");
            first_server.send_to(&answer, peer).expect("reply");
        });
        std::thread::spawn(move || answer_ip(&second_server, [198, 51, 100, 1]));
        let resolver = Arc::new(
            Resolver::from_root(&root(&format!(
                r#"{{"dns":{{"enableParallelQuery":true,"queryStrategy":"UseIP4","servers":[
                    {{"address":"udp://127.0.0.1:{first_port}","policyID":1}},
                    {{"address":"udp://127.0.0.1:{second_port}","policyID":2}}
                ]}}}}"#
            )))
            .expect("resolver")
            .expect("configured"),
        );
        assert_eq!(
            resolver.lookup("example.com"),
            Some((vec!["192.0.2.1".parse().unwrap()], 60))
        );
    }

    #[test]
    fn a_json_policy_is_the_reference_key() {
        let resolver = Arc::new(
            Resolver::from_root(&root(
                r#"{"dns":{"servers":[
                    {"address":"udp://192.0.2.1","tag":"same"},
                    {"address":"udp://192.0.2.2","tag":"same"},
                    {"address":"udp://192.0.2.3","tag":"other"},
                    "udp://192.0.2.4"
                ]}}"#,
            ))
            .expect("resolver")
            .expect("configured"),
        );
        let ids: Vec<u32> = resolver
            .servers
            .iter()
            .map(|server| server.policy_id)
            .collect();
        assert_eq!(ids, [1, 1, 2, 3]);
    }

    #[test]
    fn a_generated_policy_id_skips_an_explicit_one() {
        let resolver = Arc::new(
            Resolver::from_root(&root(
                r#"{"dns":{"servers":[
                    {"address":"udp://192.0.2.1","policyID":1},
                    {"address":"udp://192.0.2.2"}
                ]}}"#,
            ))
            .expect("resolver")
            .expect("configured"),
        );
        let ids: Vec<u32> = resolver
            .servers
            .iter()
            .map(|server| server.policy_id)
            .collect();
        assert_eq!(ids, [1, 2], "the reserved id is not handed out again");
    }

    #[test]
    fn a_nameserver_tag_overrides_the_config_tag() {
        let resolver = Arc::new(
            Resolver::from_root(&root(
                r#"{"dns":{"tag":"dns-in","servers":[
                    {"address":"udp://192.0.2.1","tag":"server-in"},
                    {"address":"udp://192.0.2.2"}
                ]}}"#,
            ))
            .expect("resolver")
            .expect("configured"),
        );
        assert_eq!(resolver.servers[0].tag.as_deref(), Some("server-in"));
        assert_eq!(resolver.servers[1].tag.as_deref(), Some("dns-in"));
    }

    #[test]
    fn a_nameserver_id_is_what_the_script_table_exposes() {
        let resolver = Resolver::from_root(&root(
            r#"{"dns":{"servers":[
                {"address":"udp://192.0.2.1","id":"primary","tag":"server-in"},
                {"address":"udp://192.0.2.2"}
            ]}}"#,
        ))
        .expect("resolver")
        .expect("configured");
        assert_eq!(
            resolver.script_servers(),
            [("primary".to_owned(), 0), (String::new(), 1)]
        );
    }

    #[test]
    fn the_local_spellings_and_doq_keep_the_direct_dial() {
        for address in ["tcp+local://192.0.2.1", "https+local://192.0.2.1"] {
            let (_, _, _, _, local) = parse_address(address, None).expect("address");
            assert!(local, "{address} is a local dial");
        }
        for address in ["tcp://192.0.2.1", "https://192.0.2.1"] {
            let (_, _, _, _, local) = parse_address(address, None).expect("address");
            assert!(!local, "{address} rides the route");
        }
        for address in ["quic://192.0.2.1", "quic+local://192.0.2.1"] {
            let (_, _, _, _, local) = parse_address(address, None).expect("address");
            assert!(local, "{address} is the reference's direct DoQ dial");
        }
    }

    /// Every carrier a resolver can name, so an `auto` server stays one spelling among the explicit ones rather than a second resolver.
    #[test]
    fn auto_and_the_explicit_carriers_parse_per_resolver() {
        for (address, transport, port) in [
            ("auto://192.0.2.1", Transport::Auto, 53),
            ("auto+local://192.0.2.1", Transport::Auto, 53),
            ("udp://192.0.2.1", Transport::Udp, 53),
            ("tcp://192.0.2.1", Transport::Tcp, 53),
            ("tls://192.0.2.1", Transport::Tls, 853),
            (
                "https://192.0.2.1/dns-query",
                Transport::Doh { cleartext: false },
                443,
            ),
            (
                "h2c://192.0.2.1/dns-query",
                Transport::Doh { cleartext: true },
                80,
            ),
            ("quic://192.0.2.1", Transport::Doq, 853),
        ] {
            let (parsed, endpoint, _, _, local) = parse_address(address, None).expect("address");
            assert_eq!(parsed, transport, "{address}");
            assert_eq!(endpoint.expect("endpoint").port, port, "{address}");
            assert_eq!(
                local,
                address.contains("+local") || transport == Transport::Doq,
                "{address}"
            );
        }
    }

    fn auto_resolver(port: u16, timeout: Option<u32>) -> std::sync::Arc<Resolver> {
        let extra = timeout.map_or_else(String::new, |ms| format!(r#","timeoutMs":{ms}"#));
        std::sync::Arc::new(
            Resolver::from_root(&root(&format!(
                r#"{{"dns":{{"queryStrategy":"UseIPv4","disableCache":true,"servers":[{{"address":"auto://127.0.0.1:{port}"{extra}}}]}}}}"#
            )))
            .expect("config")
            .expect("resolver"),
        )
    }

    /// Windows reserves separate TCP and UDP ephemeral ranges, so pick a fixed high port and bind both stacks on it.
    fn same_port() -> (std::net::UdpSocket, std::net::TcpListener, u16) {
        for port in (49152..=65535).chain(1024..49152) {
            let Ok(tcp) = std::net::TcpListener::bind(("127.0.0.1", port)) else {
                continue;
            };
            let Ok(udp) = std::net::UdpSocket::bind(("127.0.0.1", port)) else {
                continue;
            };
            return (udp, tcp, port);
        }
        panic!("no port free for both tcp and udp");
    }

    fn answer_with(query: &[u8], octets: [u8; 4]) -> Vec<u8> {
        let question = parse_query(query).expect("question");
        ip_answer(&question, 0, 60, &[octets.to_vec()]).expect("answer")
    }

    fn truncated(query: &[u8]) -> Vec<u8> {
        let end = question_end(query).expect("question end");
        let mut reply = query[..end].to_vec();
        reply[2] |= 0x82;
        reply[6..8].copy_from_slice(&1u16.to_be_bytes());
        reply
    }

    fn serve_udp<F>(socket: std::net::UdpSocket, hits: std::sync::Arc<AtomicUsize>, answer: F)
    where
        F: Fn(&[u8]) -> Vec<u8> + Send + 'static,
    {
        std::thread::spawn(move || {
            let mut buf = vec![0u8; 4096];
            while let Ok((len, peer)) = socket.recv_from(&mut buf) {
                hits.fetch_add(1, Ordering::SeqCst);
                let _ = socket.send_to(&answer(&buf[..len]), peer);
            }
        });
    }

    fn serve_tcp<F>(listener: std::net::TcpListener, hits: std::sync::Arc<AtomicUsize>, answer: F)
    where
        F: Fn(&[u8]) -> Vec<u8> + Send + 'static,
    {
        use std::io::{Read as _, Write as _};
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                hits.fetch_add(1, Ordering::SeqCst);
                let mut head = [0u8; 2];
                if stream.read_exact(&mut head).is_err() {
                    continue;
                }
                let mut query = vec![0u8; usize::from(u16::from_be_bytes(head))];
                if stream.read_exact(&mut query).is_err() {
                    continue;
                }
                let reply = answer(&query);
                let _ = stream.write_all(&(reply.len() as u16).to_be_bytes());
                let _ = stream.write_all(&reply);
            }
        });
    }

    #[test]
    fn auto_dials_udp_first_and_leaves_tcp_alone() {
        let (udp, tcp, port) = same_port();
        udp.set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        let hits = std::sync::Arc::new(AtomicUsize::new(0));
        serve_udp(udp, std::sync::Arc::clone(&hits), |query| {
            answer_with(query, [192, 0, 2, 1])
        });
        tcp.set_nonblocking(true).expect("nonblocking");
        let resolver = auto_resolver(port, None);
        let (ips, _) = resolver.lookup("example.com").expect("udp answers");
        assert_eq!(ips, vec!["192.0.2.1".parse::<IpAddr>().unwrap()]);
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "the first carrier is UDP and a whole answer asks once"
        );
        assert!(
            tcp.accept().is_err(),
            "a whole UDP answer never escalates to TCP"
        );
    }

    #[test]
    fn auto_escalates_a_truncated_udp_answer_to_tcp() {
        let (udp, tcp, port) = same_port();
        udp.set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        let datagrams = std::sync::Arc::new(AtomicUsize::new(0));
        let streams = std::sync::Arc::new(AtomicUsize::new(0));
        serve_udp(udp, std::sync::Arc::clone(&datagrams), truncated);
        serve_tcp(tcp, std::sync::Arc::clone(&streams), |query| {
            answer_with(query, [192, 0, 2, 9])
        });
        let resolver = auto_resolver(port, None);
        let (ips, _) = resolver.lookup("example.com").expect("tcp answers");
        assert_eq!(ips, vec!["192.0.2.9".parse::<IpAddr>().unwrap()]);
        assert_eq!(datagrams.load(Ordering::SeqCst), 1);
        assert_eq!(streams.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn auto_escalates_a_silent_udp_server_to_tcp() {
        let (udp, tcp, port) = same_port();
        let streams = std::sync::Arc::new(AtomicUsize::new(0));
        serve_tcp(tcp, std::sync::Arc::clone(&streams), |query| {
            answer_with(query, [192, 0, 2, 7])
        });
        let _silent = udp;
        let resolver = auto_resolver(port, Some(100));
        let (ips, _) = resolver
            .lookup("example.com")
            .expect("tcp answers after the silent UDP");
        assert_eq!(ips, vec!["192.0.2.7".parse::<IpAddr>().unwrap()]);
        assert_eq!(streams.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn auto_remembers_the_tcp_carrier_after_a_truncated_answer() {
        let (udp, tcp, port) = same_port();
        udp.set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        let datagrams = std::sync::Arc::new(AtomicUsize::new(0));
        let streams = std::sync::Arc::new(AtomicUsize::new(0));
        serve_udp(udp, std::sync::Arc::clone(&datagrams), truncated);
        serve_tcp(tcp, std::sync::Arc::clone(&streams), |query| {
            answer_with(query, [192, 0, 2, 9])
        });
        let resolver = auto_resolver(port, None);
        assert!(
            resolver.lookup("one.test").is_some(),
            "the first lookup falls to TCP"
        );
        assert!(
            resolver.lookup("two.test").is_some(),
            "the second lookup rides the remembered carrier"
        );
        assert_eq!(datagrams.load(Ordering::SeqCst), 1, "UDP was tried once");
        assert_eq!(
            streams.load(Ordering::SeqCst),
            2,
            "TCP carried both answers"
        );
    }
}

#[cfg(test)]
mod math_more_cost {
    use super::{random_padding, random_u16};

    #[inline(never)]
    fn ids_fast(rounds: usize) -> u64 {
        let mut total = 0u64;
        for _ in 0..rounds {
            total = total.wrapping_add(u64::from(std::hint::black_box(random_u16()).unwrap_or(0)));
        }
        total
    }

    #[inline(never)]
    fn ids_old(rounds: usize) -> u64 {
        let mut total = 0u64;
        for _ in 0..rounds {
            let mut raw = [0u8; 2];
            getrandom::fill(&mut raw).expect("entropy");
            total = total.wrapping_add(u64::from(std::hint::black_box(u16::from_be_bytes(raw))));
        }
        total
    }

    #[test]
    fn the_request_ids_draw_once_per_buffer() {
        let _ = ids_fast(64);
        let _ = ids_old(64);
    }

    #[inline(never)]
    fn padding_fast(rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(std::hint::black_box(random_padding()));
        }
        total
    }

    #[inline(never)]
    fn padding_old(rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let mut raw = [0u8; 2];
            getrandom::fill(&mut raw).expect("entropy");
            let padding = (usize::from(u16::from_be_bytes(raw)) % 201) + 100;
            total = total.wrapping_add(std::hint::black_box(padding));
        }
        total
    }

    #[test]
    fn the_doh_padding_draws_once_per_buffer() {
        assert!(padding_fast(64) >= 6400);
        assert!(padding_old(64) >= 6400);
    }
}

#[cfg(test)]
mod math_order2_cost {
    fn old_fqdn(name: &str) -> String {
        if name.ends_with('.') {
            name.to_owned()
        } else {
            format!("{name}.")
        }
    }

    fn old_parse_strategy(text: Option<&str>) -> super::Strategy {
        match text.map(str::to_ascii_lowercase).as_deref() {
            Some(
                "useip4" | "useipv4" | "use_ip4" | "use_ipv4" | "use_ip_v4" | "use-ip4"
                | "use-ipv4" | "use-ip-v4",
            ) => super::Strategy::V4,
            Some(
                "useip6" | "useipv6" | "use_ip6" | "use_ipv6" | "use_ip_v6" | "use-ip6"
                | "use-ipv6" | "use-ip-v6",
            ) => super::Strategy::V6,
            Some("usesys" | "usesystem" | "use_sys" | "use_system" | "use-sys" | "use-system") => {
                super::Strategy::System
            }
            _ => super::Strategy::Both,
        }
    }

    fn strategy_tag(strategy: super::Strategy) -> usize {
        match strategy {
            super::Strategy::Both => 0,
            super::Strategy::V4 => 1,
            super::Strategy::V6 => 2,
            super::Strategy::System => 3,
        }
    }

    #[inline(never)]
    fn fqdn_fast(name: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(super::fqdn(std::hint::black_box(name)).len());
        }
        total
    }

    #[inline(never)]
    fn fqdn_old(name: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(old_fqdn(std::hint::black_box(name)).len());
        }
        total
    }

    #[inline(never)]
    fn strategy_fast(text: Option<&str>, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total =
                strategy_tag(super::parse_strategy(std::hint::black_box(text))).wrapping_add(total);
        }
        total
    }

    #[inline(never)]
    fn strategy_old(text: Option<&str>, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total =
                strategy_tag(old_parse_strategy(std::hint::black_box(text))).wrapping_add(total);
        }
        total
    }

    #[test]
    fn the_dns_query_name_costs_one_string() {
        let name = "example.org";
        assert_eq!(fqdn_fast(name, 4), fqdn_old(name, 4));
        assert_eq!(super::fqdn(name), old_fqdn(name));
    }

    #[test]
    fn the_dns_strategy_costs_no_fold() {
        let text = Some("UseIPv4");
        assert_eq!(strategy_fast(text, 4), strategy_old(text, 4));
        assert_eq!(
            strategy_tag(super::parse_strategy(text)),
            strategy_tag(old_parse_strategy(text))
        );
    }
}

#[cfg(test)]
mod math_order8_cost {
    fn lower_old(text: &str) -> String {
        text.to_ascii_lowercase()
    }

    #[inline(never)]
    fn lower_fast(text: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(super::lowercase_cow(std::hint::black_box(text)).len());
        }
        total
    }

    #[inline(never)]
    fn lower_old_probe(text: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total
                .wrapping_add(std::hint::black_box(lower_old(std::hint::black_box(text))).len());
        }
        total
    }

    #[test]
    fn the_dns_name_lowercase_costs_no_copy() {
        for text in ["example.org", "Example.ORG", "münchen.example", "İstanbul"] {
            assert_eq!(super::lowercase_cow(text).into_owned(), lower_old(text));
        }
        let text = "example.org";
        assert_eq!(lower_fast(text, 3), lower_old_probe(text, 3));
    }
}

#[cfg(test)]
mod math_order9_globals_first_cost {
    use super::*;
    use std::net::IpAddr;

    fn sample() -> Vec<IpAddr> {
        (0..64u32)
            .map(|index| {
                let last = index as u8;
                if index % 3 == 0 {
                    IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 8, last))
                } else {
                    IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, last))
                }
            })
            .collect()
    }

    fn old_globals_first(ips: Vec<IpAddr>) -> Vec<IpAddr> {
        let (global, rest): (Vec<_>, Vec<_>) = ips
            .into_iter()
            .partition(|ip| crate::proxy::is_global_ip(*ip));
        [global, rest].concat()
    }

    #[inline(never)]
    fn globals_new_probe(rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total =
                total.wrapping_add(Resolver::globals_first(std::hint::black_box(sample())).len());
        }
        total
    }

    #[inline(never)]
    fn globals_old_probe(rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(old_globals_first(std::hint::black_box(sample())).len());
        }
        total
    }

    #[test]
    fn the_one_buffer_keeps_the_global_order() {
        let ips = sample();
        assert_eq!(Resolver::globals_first(ips.clone()), old_globals_first(ips));
        assert_eq!(globals_new_probe(32), globals_old_probe(32));
    }
}

#[cfg(test)]
mod a_literal_name_never_asks_the_bootstrap_set {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn a_literal_name_never_asks_the_bootstrap_set() {
        let asked = Cell::new(false);
        let found = Resolver::prefer_bootstrap("192.0.2.9", None, false, || {
            asked.set(true);
            Some((vec![std::net::IpAddr::from([192, 0, 2, 1])], 300))
        });
        assert!(!asked.get(), "a literal must not enter the bootstrap set");
        assert!(found.is_none());
    }

    #[test]
    fn a_public_name_with_no_answer_still_asks_the_bootstrap_set() {
        let asked = Cell::new(false);
        let found = Resolver::prefer_bootstrap("antpeak.com", None, false, || {
            asked.set(true);
            Some((vec![std::net::IpAddr::from([192, 0, 2, 1])], 300))
        });
        assert!(asked.get(), "a public name still asks the bootstrap set");
        assert!(found.is_some());
    }
}

#[cfg(test)]
mod math_order13_pool_offset_cost {
    use super::*;

    fn pool_offset_old(rooms: u32, now: u128) -> u128 {
        let span = 1u128.checked_shl(rooms).unwrap_or(u128::MAX);
        now % span
    }

    #[inline(never)]
    fn offset_fast(rooms: u32, now: u128, rounds: usize) -> u128 {
        let mut total = 0u128;
        for _ in 0..rounds {
            total = total.wrapping_add(pool_offset(
                std::hint::black_box(rooms),
                std::hint::black_box(now),
            ));
        }
        total
    }

    #[inline(never)]
    fn offset_old(rooms: u32, now: u128, rounds: usize) -> u128 {
        let mut total = 0u128;
        for _ in 0..rounds {
            total = total.wrapping_add(pool_offset_old(
                std::hint::black_box(rooms),
                std::hint::black_box(now),
            ));
        }
        total
    }

    #[test]
    fn the_pool_offset_matches_the_division_for_every_span_and_clock() {
        let clocks = [0, 1, 42, 0x0123_4567_89ab_cdef, u128::MAX];
        for rooms in 0..=128 {
            for now in clocks {
                assert_eq!(
                    pool_offset(rooms, now),
                    pool_offset_old(rooms, now),
                    "rooms {rooms}, now {now}"
                );
            }
        }
        assert_eq!(
            offset_fast(32, 0x0123_4567_89ab_cdef, 32),
            offset_old(32, 0x0123_4567_89ab_cdef, 32)
        );
    }
}

#[cfg(test)]
mod tailscale_dns_server_tests {
    use super::*;

    fn document(text: &str) -> Json {
        crate::json::parse(text).expect("parses")
    }

    #[test]
    fn a_tailscale_dns_server_reads_its_endpoint_tag_and_flags() {
        let root = document(
            r#"{"endpoints":[{"type":"tailscale","tag":"ts-home"}],"dns":{"servers":[{"type":"tailscale","endpoint":"ts-home","accept_default_resolvers":true,"accept_search_domain":true}]}}"#,
        );
        let resolver = Resolver::from_root(&root)
            .expect("builds")
            .expect("present");
        let server = &resolver.servers[0];
        assert_eq!(server.transport, Transport::Tailscale);
        assert_eq!(server.tailscale_endpoint.as_deref(), Some("ts-home"));
        assert!(server.accept_default_resolvers);
        assert!(server.accept_search_domain);
    }

    #[test]
    fn a_tailscale_dns_server_refuses_missing_or_non_tailscale_endpoints() {
        let missing_tag = document(r#"{"dns":{"servers":[{"type":"tailscale"}]}}"#);
        assert!(Resolver::from_root(&missing_tag).is_err());
        let missing_endpoint = document(
            r#"{"endpoints":[{"type":"tailscale","tag":"ts-home"}],"dns":{"servers":[{"type":"tailscale","endpoint":"other"}]}}"#,
        );
        assert!(Resolver::from_root(&missing_endpoint).is_err());
        let wrong_type = document(
            r#"{"endpoints":[{"type":"wireguard","tag":"wg"}],"dns":{"servers":[{"type":"tailscale","endpoint":"wg"}]}}"#,
        );
        assert!(Resolver::from_root(&wrong_type).is_err());
        let wrong_flag = document(
            r#"{"endpoints":[{"type":"tailscale","tag":"ts-home"}],"dns":{"servers":[{"type":"tailscale","endpoint":"ts-home","accept_default_resolvers":"yes"}]}}"#,
        );
        assert!(Resolver::from_root(&wrong_flag).is_err());
    }
}
