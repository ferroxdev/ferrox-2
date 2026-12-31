//! The Opera free-VPN (`SurfEasy`) lane: anonymous registration against the API, discovery and
//! probing of the `SurfEasy` endpoints, one failover pool with a warm TLS pool, and the local
//! front integration. Everything here is blocking Rust on fixed worker pools.

use crate::foxy::{Carrier, FoxyDial, OperaTls, Tunnel, UpstreamProxy};
use crate::foxy_account::{self, Endpoint as HttpEndpoint, Reply};
use crate::json::Json;
use ferrox_core::foxy::{Failure, Pass};
use ferrox_core::opera::{
    self, DnsPolicy, DnsVerdict, Endpoint, Feed, Selection, Session, SniLearning, State,
};
use ferrox_core::tls::TlsProvider as _;
use std::collections::{HashSet, VecDeque};
use std::io::{Read as _, Write as _};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

/// Default refresh period for the device credentials.
pub(crate) const REFRESH_SECS: u64 = 4 * 3600;
const API_BUDGET_SECS: u64 = 15;
const API_BUDGET_UPSTREAM_SECS: u64 = 40;
const PROBE_TIMEOUT_SECS: u64 = 8;
const PROBE_GRACE_MS: u64 = 1200;
const PROBE_HARD_SECS: u64 = 20;
const IDLE_TARGET: usize = 10;
const IDLE_MAX_AGE_SECS: u64 = 20;
const TRIM_DEBOUNCE_MS: u64 = 150;
/// How many of the ranked head the warm pool keeps handshakes for, so a failover to the next
/// endpoint meets a warm leg instead of paying a cold handshake.
const WARM_SPREAD: usize = 3;
const BASE_COOLDOWN_SECS: u64 = 30;
const RELAY_BACKOFF_MIN_SECS: u64 = 30 * 60;
const RELAY_BACKOFF_MAX_SECS: u64 = 12 * 3600;
const QUERY_LOG_MAX: usize = 300;
const DOH_IDLE_SECS: u64 = 5;
const BLOCK_REFRESH_SECS: u64 = 6 * 3600;
const DOH_HOST: &str = "cloudflare-dns.com";
const DOH_PATH: &str = "/dns-query";

fn probe_wait(timeout_secs: u64) -> Duration {
    Duration::from_secs(PROBE_TIMEOUT_SECS.min(timeout_secs.max(1)))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BootstrapScheme {
    Https,
    Http,
    Dot,
    Udp,
    Tcp,
}

#[derive(Debug, Clone)]
struct BootstrapResolver {
    ip: IpAddr,
    host: String,
    port: u16,
    path: String,
    scheme: BootstrapScheme,
}

fn split_host_port(raw: &str, default_port: u16) -> Option<(String, u16)> {
    let raw = raw.trim();
    if raw.is_empty() || raw.chars().any(char::is_whitespace) || raw.contains('/') {
        return None;
    }
    if let Ok(ip) = raw.parse::<IpAddr>() {
        return Some((ip.to_string(), default_port));
    }
    if let Some(rest) = raw.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            return None;
        }
        if after.is_empty() {
            return Some((host.to_owned(), default_port));
        }
        let port = after.strip_prefix(':')?.parse::<u16>().ok()?;
        return (port != 0).then(|| (host.to_owned(), port));
    }
    if let Some((host, port)) = raw.rsplit_once(':') {
        if host.is_empty() || host.contains(':') {
            return None;
        }
        let port = port.parse::<u16>().ok()?;
        return (port != 0).then(|| (host.to_owned(), port));
    }
    Some((raw.to_owned(), default_port))
}

fn parse_bootstrap_spec(raw: &str) -> Result<(&'static str, String, u16, String), String> {
    let raw = raw.trim();
    if raw.is_empty() || raw.chars().any(char::is_whitespace) {
        return Err(format!(
            "opera: bootstrap resolver {raw:?} is not a URL or address"
        ));
    }
    let (scheme, rest) = match raw.split_once("://") {
        Some((scheme, rest)) => match scheme.to_ascii_lowercase().as_str() {
            "dns" | "udp" => ("udp", rest),
            "tcp" => ("tcp", rest),
            "http" => ("http", rest),
            "https" | "doh" => ("https", rest),
            "tls" | "dot" => ("dot", rest),
            _ => {
                return Err(format!(
                    "opera: bootstrap resolver {raw:?} has an unsupported scheme"
                ));
            }
        },
        None => ("udp", raw),
    };
    if matches!(scheme, "http" | "https") {
        let (authority, path) = match rest.find('/') {
            Some(at) => (&rest[..at], rest[at..].to_owned()),
            None => (rest, "/dns-query".to_owned()),
        };
        if authority.contains('@') {
            return Err(format!(
                "opera: bootstrap resolver {raw:?} carries user information"
            ));
        }
        let default_port = if scheme == "http" { 80 } else { 443 };
        let (host, port) = split_host_port(authority, default_port)
            .ok_or_else(|| format!("opera: bootstrap resolver {raw:?} is not a URL"))?;
        return Ok((scheme, host, port, path));
    }
    let authority = rest.split('/').next().unwrap_or(rest);
    let (host, port) = split_host_port(authority, if scheme == "dot" { 853 } else { 53 })
        .ok_or_else(|| format!("opera: bootstrap resolver {raw:?} is not a URL or address"))?;
    Ok((scheme, host, port, String::new()))
}

fn resolve_override_address(raw: &str) -> Result<SocketAddr, String> {
    let (host, port) = split_host_port(raw, 443)
        .ok_or_else(|| format!("opera: override proxy address {raw:?} is not host[:port]"))?;
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    crate::proxy::resolve_edge_addrs(&host, port)
        .and_then(|addrs| addrs.into_iter().next())
        .ok_or_else(|| format!("opera: override proxy address {raw:?} did not resolve"))
}

fn bootstrap_resolver_from(spec: &str) -> Option<BootstrapResolver> {
    let (scheme, host, port, path) = parse_bootstrap_spec(spec).ok()?;
    let scheme = match scheme {
        "https" => BootstrapScheme::Https,
        "http" => BootstrapScheme::Http,
        "dot" => BootstrapScheme::Dot,
        "udp" => BootstrapScheme::Udp,
        "tcp" => BootstrapScheme::Tcp,
        _ => return None,
    };
    let ip = host.parse::<IpAddr>().ok().or_else(|| {
        crate::proxy::resolve_edge_addrs(&host, port)
            .and_then(|addrs| addrs.into_iter().next().map(|addr| addr.ip()))
    })?;
    Some(BootstrapResolver {
        ip,
        host,
        port,
        path,
        scheme,
    })
}

fn valid_bind_address(raw: &str) -> bool {
    fn valid_port(text: &str) -> bool {
        !text.is_empty()
            && text.bytes().all(|byte| byte.is_ascii_digit())
            && text.parse::<u16>().is_ok_and(|port| port != 0)
    }
    fn valid_hostname(host: &str) -> bool {
        !host.is_empty()
            && host.len() <= 253
            && host.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            })
    }
    let raw = raw.trim();
    if raw.is_empty()
        || raw
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace() || ch == '/' || ch == '@')
    {
        return false;
    }
    if raw == "localhost" || raw.parse::<std::net::Ipv4Addr>().is_ok() {
        return true;
    }
    if raw.parse::<std::net::Ipv6Addr>().is_ok() {
        return true;
    }
    if let Some(rest) = raw.strip_prefix('[') {
        let Some((host, tail)) = rest.split_once(']') else {
            return false;
        };
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        if tail.is_empty() {
            return true;
        }
        let Some(port) = tail.strip_prefix(':') else {
            return false;
        };
        return valid_port(port);
    }
    if raw.contains(['[', ']']) {
        return false;
    }
    if let Some((host, port)) = raw.rsplit_once(':') {
        if host.is_empty() || host.contains(':') {
            return false;
        }
        return valid_hostname(host) && valid_port(port);
    }
    valid_hostname(raw)
}

/// The configuration one Opera outbound carries, as the config file names it.
#[derive(Debug, Clone)]
#[allow(clippy::struct_excessive_bools)]
pub(crate) struct OperaSettings {
    pub country: String,
    pub region: String,
    pub state_file: Option<PathBuf>,
    pub api_cache: Option<PathBuf>,
    pub api_address: Option<String>,
    pub api_client_type: String,
    pub api_client_version: String,
    pub api_login: String,
    pub api_password: String,
    pub api_user_agent: String,
    pub upstream: Option<String>,
    pub upstream_tunnel: bool,
    pub api_proxy: Option<String>,
    pub api_proxy_file: Option<PathBuf>,
    pub api_proxy_list_url: Option<String>,
    pub api_proxy_parallel: usize,
    pub proxy_blacklist: Option<PathBuf>,
    pub proxy_bypass: Vec<String>,
    pub discover_repeat: u32,
    pub relay: Option<String>,
    pub relay_password: String,
    pub no_relay: bool,
    pub no_sni: bool,
    pub fake_sni: bool,
    pub fake_sni_host: Option<String>,
    pub sni_hosts: Vec<String>,
    pub override_proxy_address: Option<String>,
    pub no_feed: bool,
    pub bootstrap_dns: Vec<String>,
    pub selection: String,
    pub test_url: String,
    pub dl_limit: String,
    pub timeout_secs: u64,
    pub server_selection_timeout_secs: u64,
    pub init_retries: u32,
    pub init_retry_interval: u64,
    pub refresh_secs: u64,
    pub refresh_retry: u32,
    pub max_cycles: u32,
    pub verbosity: u32,
    pub bind_address: String,
    pub socks_mode: String,
    pub bypass_ir: bool,
    pub workers: usize,
    pub probe_workers: usize,
    pub verify: bool,
    pub health_secs: u64,
    pub split_apps_include: Vec<String>,
    pub split_apps_exclude: Vec<String>,
    pub dp_export: String,
    pub dns_allow: Vec<String>,
    pub dns_block: Vec<String>,
    pub dns_block_urls: Vec<String>,
    pub dns_block_refresh_secs: u64,
    pub dns_direct: bool,
    pub tun: bool,
}

impl Default for OperaSettings {
    fn default() -> Self {
        Self {
            country: "auto".to_owned(),
            region: String::new(),
            state_file: None,
            api_cache: None,
            api_address: None,
            api_client_type: opera::CLIENT_TYPE.to_owned(),
            api_client_version: opera::CLIENT_VERSION.to_owned(),
            api_login: opera::API_USER.to_owned(),
            api_password: opera::API_PASS.to_owned(),
            api_user_agent: opera::USER_AGENT.to_owned(),
            upstream: None,
            upstream_tunnel: false,
            api_proxy: None,
            api_proxy_file: None,
            api_proxy_list_url: None,
            api_proxy_parallel: 15,
            proxy_blacklist: None,
            proxy_bypass: Vec::new(),
            discover_repeat: 1,
            relay: None,
            relay_password: String::new(),
            no_relay: false,
            no_sni: false,
            fake_sni: true,
            fake_sni_host: None,
            sni_hosts: opera::DEFAULT_SNI_HOSTS
                .iter()
                .map(|host| (*host).to_owned())
                .collect(),
            override_proxy_address: None,
            no_feed: false,
            bootstrap_dns: Vec::new(),
            selection: "fastest".to_owned(),
            test_url: String::new(),
            dl_limit: String::new(),
            timeout_secs: 15,
            server_selection_timeout_secs: PROBE_HARD_SECS,
            init_retries: 3,
            init_retry_interval: 2,
            refresh_secs: REFRESH_SECS,
            refresh_retry: 6,
            max_cycles: 0,
            verbosity: 0,
            bind_address: "127.0.0.1".to_owned(),
            socks_mode: "both".to_owned(),
            bypass_ir: false,
            workers: 8,
            probe_workers: 16,
            verify: true,
            health_secs: 60,
            split_apps_include: Vec::new(),
            split_apps_exclude: Vec::new(),
            dp_export: String::new(),
            dns_allow: Vec::new(),
            dns_block: Vec::new(),
            dns_block_urls: Vec::new(),
            dns_block_refresh_secs: BLOCK_REFRESH_SECS,
            dns_direct: false,
            tun: false,
        }
    }
}

impl OperaSettings {
    #[allow(clippy::too_many_lines)]
    pub(crate) fn validate(&self) -> Result<(), String> {
        if self.timeout_secs == 0 {
            return Err("opera: timeout must be at least one second".to_owned());
        }
        if self.server_selection_timeout_secs == 0 {
            return Err("opera: server selection timeout must be at least one second".to_owned());
        }
        if self.discover_repeat == 0 {
            return Err("opera: discover repeat must be at least one pass".to_owned());
        }
        if let Some(host) = &self.fake_sni_host
            && (host.trim().is_empty() || host.contains(['/', ':', ' ']))
        {
            return Err(format!("opera: fake-SNI host {host:?} is not a hostname"));
        }
        if !matches!(self.api_proxy_parallel, 1..=64) {
            return Err("opera: API proxy parallelism must be between 1 and 64".to_owned());
        }
        if Selection::parse(&self.selection).is_none() {
            return Err(format!(
                "opera: server selection {:?} is not first, random or fastest",
                self.selection
            ));
        }
        if !matches!(self.socks_mode.as_str(), "" | "both" | "socks" | "http") {
            return Err(format!(
                "opera: socks mode {:?} is not both, socks or http",
                self.socks_mode
            ));
        }
        if self.workers == 0 || self.workers > 64 {
            return Err("opera: worker count must be between 1 and 64".to_owned());
        }
        if self.probe_workers == 0 || self.probe_workers > 64 {
            return Err("opera: probe worker count must be between 1 and 64".to_owned());
        }
        if self.bind_address.trim().is_empty() || !valid_bind_address(&self.bind_address) {
            return Err(format!(
                "opera: bind address {:?} is not an address",
                self.bind_address
            ));
        }
        if !self.dl_limit.is_empty()
            && self
                .dl_limit
                .parse::<f64>()
                .map_or(true, |limit| !limit.is_finite() || limit < 0.0)
        {
            return Err(format!(
                "opera: download limit {:?} is not a number",
                self.dl_limit
            ));
        }
        if self
            .split_apps_include
            .iter()
            .any(|app| app.trim().is_empty())
            || self
                .split_apps_exclude
                .iter()
                .any(|app| app.trim().is_empty())
        {
            return Err("opera: split-tunnel app lists cannot name an empty package".to_owned());
        }
        if self.socks_mode == "socks" && self.tun {
            return Err(
                "opera: --vpn and --socks-mode socks cannot both own the capture".to_owned(),
            );
        }
        if self.upstream_tunnel && self.upstream.as_deref().is_none_or(str::is_empty) {
            return Err("opera: --upstream-tunnel needs an upstream proxy".to_owned());
        }
        for host in &self.sni_hosts {
            if host.trim().is_empty() || host.contains(['/', ':']) {
                return Err(format!("opera: fake-SNI host {host:?} is not a hostname"));
            }
        }
        for url in &self.bootstrap_dns {
            parse_bootstrap_spec(url)?;
        }
        if let Some(raw) = &self.override_proxy_address
            && split_host_port(raw, 443).is_none()
        {
            return Err(format!(
                "opera: override proxy address {raw:?} is not host[:port]"
            ));
        }
        for url in &self.dns_block_urls {
            let parsed = url
                .strip_prefix("https://")
                .or_else(|| url.strip_prefix("http://"));
            if !parsed.is_some_and(|rest| rest.contains('/') && !rest.starts_with('/')) {
                return Err(format!(
                    "opera: DNS block-list URL {url:?} is not an http:// or https:// URL"
                ));
            }
        }
        if self.dns_block_refresh_secs == 0 {
            return Err("opera: DNS block-list refresh must be at least one second".to_owned());
        }
        if self.health_secs == 0 && self.verify {
            return Err("opera: health check interval must be at least one second".to_owned());
        }
        Ok(())
    }

    fn selection_mode(&self) -> Selection {
        Selection::parse(&self.selection).unwrap_or(Selection::Fastest)
    }

    fn idle_target() -> usize {
        IDLE_TARGET.max(1)
    }
}

/// Why a flow did not open: the log line and the SOCKS reply code the front owes the client.
#[derive(Debug)]
pub(crate) struct OperaRefusal {
    pub(crate) why: String,
    pub(crate) code: u8,
}

impl From<String> for OperaRefusal {
    fn from(why: String) -> Self {
        Self { why, code: 0x01 }
    }
}

/// A bounded fixed worker pool: jobs are plain closures run on up to `workers` threads, spawned on demand and retired after an idle window so an unused pool holds no stack or arena.
type PoolJob = Box<dyn FnOnce() + Send + 'static>;

const WORKER_STACK_BYTES: usize = 512 * 1024;
const WORKER_IDLE: Duration = Duration::from_secs(2);

struct PoolState {
    queue: Mutex<VecDeque<PoolJob>>,
    ready: Condvar,
    live: AtomicUsize,
    next: AtomicUsize,
    closed: AtomicBool,
}

struct JobPool {
    state: Arc<PoolState>,
    workers: usize,
}

impl std::fmt::Debug for JobPool {
    fn fmt(&self, fmt: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        fmt.debug_struct("JobPool")
            .field("workers", &self.workers)
            .finish_non_exhaustive()
    }
}

impl JobPool {
    fn new(workers: usize) -> Self {
        Self {
            state: Arc::new(PoolState {
                queue: Mutex::new(VecDeque::new()),
                ready: Condvar::new(),
                live: AtomicUsize::new(0),
                next: AtomicUsize::new(0),
                closed: AtomicBool::new(false),
            }),
            workers: workers.max(1),
        }
    }

    fn submit(&self, job: impl FnOnce() + Send + 'static) -> bool {
        let Ok(mut queue) = self.state.queue.lock() else {
            return false;
        };
        if self.state.closed.load(Ordering::Acquire) {
            return false;
        }
        if self.state.live.load(Ordering::Acquire) < self.workers && !self.spawn() {
            return false;
        }
        queue.push_back(Box::new(job));
        drop(queue);
        self.state.ready.notify_one();
        true
    }

    /// Spawns one worker when the pool is under its limit; a failed spawn leaves the job unqueued rather than stranded.
    fn spawn(&self) -> bool {
        if self
            .state
            .live
            .try_update(Ordering::AcqRel, Ordering::Acquire, |live| {
                (live < self.workers).then_some(live + 1)
            })
            .is_err()
        {
            return true;
        }
        let state = Arc::clone(&self.state);
        let index = state.next.fetch_add(1, Ordering::Relaxed);
        let spawned = std::thread::Builder::new()
            .name(format!("opera-worker-{index}"))
            .stack_size(WORKER_STACK_BYTES)
            .spawn(move || {
                let _live = LiveGuard(&state.live);
                loop {
                    let job = {
                        let Ok(mut queue) = state.queue.lock() else {
                            break;
                        };
                        loop {
                            if let Some(job) = queue.pop_front() {
                                break Some(job);
                            }
                            if state.closed.load(Ordering::Acquire) {
                                break None;
                            }
                            match state.ready.wait_timeout(queue, WORKER_IDLE) {
                                Ok((guard, waited)) => {
                                    queue = guard;
                                    if waited.timed_out() && queue.is_empty() {
                                        break None;
                                    }
                                }
                                Err(_) => break None,
                            }
                        }
                    };
                    match job {
                        Some(job) => {
                            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(job));
                        }
                        None => break,
                    }
                }
            });
        if spawned.is_err() {
            self.state.live.fetch_sub(1, Ordering::AcqRel);
            return false;
        }
        true
    }
}

impl Drop for JobPool {
    fn drop(&mut self) {
        self.state.closed.store(true, Ordering::Release);
        self.state.ready.notify_all();
    }
}

/// A worker's liveness slot: every exit path, including unwinding or a poisoned queue, releases the worker count so the pool can spawn its replacement.
struct LiveGuard<'a>(&'a AtomicUsize);

impl Drop for LiveGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

#[derive(Debug)]
struct WarmEntry {
    endpoint: String,
    addr: SocketAddr,
    generation: u64,
    opened: Instant,
    tls: OperaTls,
}

#[derive(Debug, Default)]
struct WarmInner {
    generation: u64,
    epoch: u64,
    target: Vec<(String, SocketAddr)>,
    idle: Vec<WarmEntry>,
    pending: usize,
}

impl WarmInner {
    /// Re-targets the warm pool when the selected endpoint changes, discarding idle and pending slots of the old target.
    fn retarget(&mut self, generation: u64, target: &[(String, SocketAddr)]) -> Option<()> {
        if self.generation != generation {
            return None;
        }
        if self.target != target {
            self.target.clear();
            self.target.extend_from_slice(target);
            self.epoch = self.epoch.wrapping_add(1);
            self.idle.clear();
            self.pending = 0;
        }
        let wanted = &self.target;
        self.idle.retain(|entry| {
            entry.generation == generation
                && entry.opened.elapsed() < Duration::from_secs(IDLE_MAX_AGE_SECS)
                && wanted
                    .iter()
                    .any(|(name, addr)| name == &entry.endpoint && *addr == entry.addr)
        });
        Some(())
    }
}

#[derive(Debug)]
struct WarmPool {
    inner: Mutex<WarmInner>,
    target: usize,
}

/// The pieces a background warm refill reads: no lane handle, so the idle controller can hold it without a cycle.
struct WarmRefiller {
    settings: Arc<OperaSettings>,
    roots: ferrox_core::tls::Anchors,
    runtime: Arc<Mutex<Runtime>>,
    warm: Arc<WarmPool>,
    pool: Arc<JobPool>,
    upstream_proxy: Option<UpstreamProxy>,
    override_addr: Option<SocketAddr>,
}

impl std::fmt::Debug for WarmRefiller {
    fn fmt(&self, fmt: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        fmt.debug_struct("WarmRefiller").finish_non_exhaustive()
    }
}

impl WarmRefiller {
    fn refill(&self, generation: u64) {
        let target = self.warm.target;
        let Ok(mut guard) = self.warm.inner.lock() else {
            return;
        };
        if guard.generation != generation {
            return;
        }
        // Warm the head of the ranked pool so a failover meets a warm handshake, not a cold one.
        let spread = {
            let Ok(runtime) = self.runtime.lock() else {
                return;
            };
            if runtime.generation != generation || runtime.state.assigned_hash.is_empty() {
                return;
            }
            if runtime.endpoints.is_empty() {
                return;
            }
            let total = runtime.endpoints.len();
            let start = runtime.current.min(total.saturating_sub(1));
            let width = total.min(WARM_SPREAD);
            (0..width)
                .map(|offset| runtime.endpoints[(start + offset) % total].clone())
                .collect::<Vec<_>>()
        };
        let target_endpoints: Vec<(String, SocketAddr)> = spread
            .iter()
            .map(|endpoint| {
                (
                    endpoint.name.clone(),
                    endpoint_addr(self.override_addr, endpoint),
                )
            })
            .collect();
        let current_addr = target_endpoints[0].1;
        let current_cap = target.saturating_sub(spread.len().saturating_sub(1)).max(1);
        if guard.retarget(generation, &target_endpoints).is_none() {
            return;
        }
        let have = guard.idle.len() + guard.pending;
        if have >= target {
            return;
        }
        let wanted = target.saturating_sub(have).min(target);
        guard.pending += wanted;
        let current_live = guard
            .idle
            .iter()
            .filter(|entry| entry.endpoint == spread[0].name && entry.addr == current_addr)
            .count();
        let current_slots = wanted.min(current_cap.saturating_sub(current_live));
        let epoch = guard.epoch;
        drop(guard);
        // Most slots hold the current endpoint for a burst; the rest prewarm each neighbour for failover.
        for slot in 0..wanted {
            let endpoint = spread[warm_slot_index(slot, current_slots, spread.len())].clone();
            let addr = endpoint_addr(self.override_addr, &endpoint);
            let dial = dial_endpoint(&endpoint, addr, &self.roots, self.upstream_proxy.as_ref());
            let (omit, fake) = sni_choice(&self.settings, &self.runtime, &endpoint);
            let name = endpoint.name;
            let warm = Arc::clone(&self.warm);
            let submitted = self.pool.submit(move || {
                let opened = OperaTls::open(&dial, omit, fake.as_deref());
                if let Ok(mut inner) = warm.inner.lock()
                    && inner.generation == generation
                    && inner.epoch == epoch
                {
                    inner.pending = inner.pending.saturating_sub(1);
                    if let Ok(tls) = opened {
                        inner.idle.push(WarmEntry {
                            endpoint: name,
                            addr,
                            generation,
                            opened: Instant::now(),
                            tls,
                        });
                    }
                }
            });
            if !submitted
                && let Ok(mut inner) = self.warm.inner.lock()
                && inner.generation == generation
                && inner.epoch == epoch
            {
                inner.pending = inner.pending.saturating_sub(1);
            }
        }
    }
}

impl WarmPool {
    fn new(target: usize) -> Self {
        Self {
            inner: Mutex::new(WarmInner::default()),
            target,
        }
    }

    fn pending(&self) -> usize {
        self.inner.lock().map_or(0, |guard| guard.pending)
    }

    fn set_generation(&self, generation: u64) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.generation = generation;
            guard.epoch = guard.epoch.wrapping_add(1);
            guard.target.clear();
            guard.idle.clear();
            guard.pending = 0;
        }
    }

    fn take(&self, endpoint: &str, addr: SocketAddr, generation: u64) -> Option<WarmEntry> {
        let mut guard = self.inner.lock().ok()?;
        let live = guard.generation;
        guard.idle.retain(|entry| {
            entry.generation == live
                && entry.opened.elapsed() < Duration::from_secs(IDLE_MAX_AGE_SECS)
        });
        let at = guard.idle.iter().rposition(|entry| {
            entry.generation == generation && entry.endpoint == endpoint && entry.addr == addr
        })?;
        Some(guard.idle.swap_remove(at))
    }
}

/// Debounces cold-page trimming until a quiet window after the last flow, so a burst keeps its working set while idle RSS still falls back.
#[derive(Debug)]
struct TrimControl {
    inner: Mutex<TrimInner>,
    wake: Condvar,
    active: Arc<AtomicUsize>,
    warm: Arc<WarmPool>,
    verbose: bool,
}

#[derive(Debug, Default)]
struct TrimInner {
    deadline: Option<Instant>,
    stage: &'static str,
    running: bool,
}

impl TrimControl {
    fn new(active: Arc<AtomicUsize>, warm: Arc<WarmPool>, verbose: bool) -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(TrimInner::default()),
            wake: Condvar::new(),
            active,
            warm,
            verbose,
        })
    }

    fn schedule(self: &Arc<Self>, stage: &'static str) {
        let Ok(mut guard) = self.inner.lock() else {
            return;
        };
        guard.deadline = Some(Instant::now() + Duration::from_millis(TRIM_DEBOUNCE_MS));
        guard.stage = stage;
        if !guard.running {
            guard.running = true;
            let control = Arc::clone(self);
            let spawned = std::thread::Builder::new()
                .name("opera-trim".to_owned())
                .spawn(move || control.run())
                .is_ok();
            if !spawned {
                guard.running = false;
                guard.deadline = None;
                return;
            }
        }
        self.wake.notify_all();
    }

    fn cancel(&self) {
        let Ok(mut guard) = self.inner.lock() else {
            return;
        };
        if guard.deadline.take().is_some() {
            self.wake.notify_all();
        }
    }

    fn run(self: Arc<Self>) {
        loop {
            let stage = {
                let Ok(mut guard) = self.inner.lock() else {
                    return;
                };
                loop {
                    let Some(deadline) = guard.deadline else {
                        guard.running = false;
                        return;
                    };
                    let now = Instant::now();
                    if now >= deadline {
                        break;
                    }
                    match self.wake.wait_timeout(guard, deadline - now) {
                        Ok((next, _)) => guard = next,
                        Err(_) => return,
                    }
                }
                guard.deadline = None;
                guard.stage
            };
            if self.active.load(Ordering::Acquire) != 0 {
                continue;
            }
            let pending = self.warm.pending();
            self.trim_now(stage);
            if pending > 0 {
                // Warm handshakes still in flight fault pages back: drop them again once the pool settles, unless a new flow arrived.
                let settle_deadline = Instant::now() + Duration::from_secs(2);
                while self.active.load(Ordering::Acquire) == 0
                    && self.warm.pending() > 0
                    && Instant::now() < settle_deadline
                {
                    std::thread::sleep(Duration::from_millis(10));
                }
                if self.active.load(Ordering::Acquire) == 0 && self.warm.pending() == 0 {
                    self.trim_now(stage);
                }
            }
        }
    }

    fn trim_now(&self, stage: &'static str) {
        crate::trim_cold_pages();
        if self.verbose {
            eprintln!("opera: mem {stage} {}", crate::memory_summary());
        }
    }
}

#[derive(Debug, Clone, Default)]
struct QueryLogEntry {
    name: String,
    qtype: u16,
    verdict: u8,
    at: u64,
}

#[derive(Debug)]
struct Runtime {
    state: State,
    feed: Feed,
    endpoints: Arc<Vec<Endpoint>>,
    country_names: Vec<(String, String)>,
    credential: Arc<str>,
    persisted: Option<String>,
    current: usize,
    generation: u64,
    api_ip: Option<IpAddr>,
    prepared: bool,
    verified_generation: u64,
    next_refresh: u64,
    refresh_failures: u32,
    relay_backoff_until: u64,
    relay_failures: u32,
    sni: SniLearning,
    policy: DnsPolicy,
    url_block: Vec<String>,
    allow_hits: Vec<(String, u64)>,
    block_hits: Vec<(String, u64)>,
    query_log: VecDeque<QueryLogEntry>,
    last_health: u64,
    health_running: bool,
    cycles: u32,
    next_block_refresh: u64,
}

impl Default for Runtime {
    fn default() -> Self {
        Self {
            state: State::default(),
            feed: Feed::default(),
            endpoints: Arc::new(Vec::new()),
            country_names: Vec::new(),
            credential: Arc::from(""),
            persisted: None,
            current: 0,
            generation: 1,
            api_ip: None,
            prepared: false,
            verified_generation: 0,
            next_refresh: 0,
            refresh_failures: 0,
            relay_backoff_until: 0,
            relay_failures: 0,
            sni: SniLearning::default(),
            policy: DnsPolicy::default(),
            url_block: Vec::new(),
            allow_hits: Vec::new(),
            block_hits: Vec::new(),
            query_log: VecDeque::new(),
            last_health: 0,
            health_running: false,
            cycles: 0,
            next_block_refresh: 0,
        }
    }
}

impl Runtime {
    fn session(&self) -> Session {
        self.state.session()
    }
}

/// One cached `DoH` connection over the pooled CONNECT tunnel; idle sessions close after five seconds.
struct DohSession {
    generation: u64,
    last_used: Instant,
    tls: ferrox_core::tls::RustlsProvider<Tunnel>,
}

impl std::fmt::Debug for DohSession {
    fn fmt(&self, fmt: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        fmt.debug_struct("DohSession")
            .field("generation", &self.generation)
            .finish_non_exhaustive()
    }
}

/// Stops and joins the lane's health thread when the last lane handle goes away.
struct HealthControl {
    stop: Arc<AtomicBool>,
    handle: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl std::fmt::Debug for HealthControl {
    fn fmt(&self, fmt: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        fmt.debug_struct("HealthControl").finish_non_exhaustive()
    }
}

impl HealthControl {
    fn shutdown(&self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Ok(mut guard) = self.handle.lock() {
            if let Some(handle) = guard.as_ref() {
                handle.thread().unpark();
            }
            if let Some(handle) = guard.take() {
                let _ = handle.join();
            }
        }
    }
}

impl Drop for HealthControl {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn sni_choice(
    settings: &OperaSettings,
    runtime: &Mutex<Runtime>,
    endpoint: &Endpoint,
) -> (bool, Option<String>) {
    if settings.no_sni {
        return (true, None);
    }
    if !settings.fake_sni {
        return (false, None);
    }
    if let Some(host) = &settings.fake_sni_host {
        return (false, Some(host.trim().to_owned()));
    }
    let choice = runtime
        .lock()
        .ok()
        .and_then(|runtime| runtime.sni.choose(&endpoint.name, &settings.sni_hosts));
    (false, choice)
}

fn dial_endpoint(
    endpoint: &Endpoint,
    addr: SocketAddr,
    roots: &ferrox_core::tls::Anchors,
    upstream_proxy: Option<&UpstreamProxy>,
) -> FoxyDial {
    FoxyDial {
        host: Arc::from(endpoint.name.as_str()),
        port: addr.port(),
        address: Some(addr),
        carrier: Carrier::H1,
        upstream: upstream_proxy.cloned(),
        roots: roots.clone(),
        pins: ferrox_core::foxy::pin::Pins::default(),
        pass: Pass {
            token: Arc::from(""),
            expires_at: None,
            quota_remaining: None,
            quota_reset: None,
            quota_limit: None,
        },
        fragment: None,
    }
}

fn endpoint_addr(override_addr: Option<SocketAddr>, endpoint: &Endpoint) -> SocketAddr {
    override_addr.unwrap_or(endpoint.addr)
}

/// Index of the first ranked endpoint in the requested region, or the head when the region is absent.
fn preferred_ranked_index(ranked: &[(Endpoint, Duration)], wanted_cc: &str) -> usize {
    if wanted_cc.is_empty() {
        return 0;
    }
    ranked
        .iter()
        .position(|(endpoint, _)| endpoint.cc.eq_ignore_ascii_case(wanted_cc))
        .unwrap_or(0)
}

fn warm_slot_index(slot: usize, current_slots: usize, width: usize) -> usize {
    if width <= 1 || slot < current_slots {
        0
    } else {
        1 + (slot - current_slots) % (width - 1)
    }
}

/// The Opera lane shared by every flow of the outbound.
#[derive(Debug, Clone)]
pub(crate) struct OperaOut {
    settings: Arc<OperaSettings>,
    roots: ferrox_core::tls::Anchors,
    runtime: Arc<Mutex<Runtime>>,
    prepare: Arc<Mutex<()>>,
    refresh: Arc<Mutex<()>>,
    persist: Arc<Mutex<()>>,
    warm: Arc<WarmPool>,
    pool: Arc<JobPool>,
    refiller: Arc<WarmRefiller>,
    active: Arc<AtomicUsize>,
    trim: Arc<TrimControl>,
    doh: Arc<Mutex<Option<DohSession>>>,
    blocklist: Arc<Mutex<()>>,
    verifying: Arc<AtomicBool>,
    upstream_proxy: Option<UpstreamProxy>,
    api_proxy_hop: Option<UpstreamProxy>,
    relay_proxy: Option<UpstreamProxy>,
    blacklist: Arc<Vec<String>>,
    bypass_patterns: Arc<Vec<String>>,
    wanted_cc: String,
    override_addr: Option<SocketAddr>,
    health_wake: Arc<Mutex<Option<std::thread::Thread>>>,
    _health: Option<Arc<HealthControl>>,
}

fn health_delay(
    interval: Option<Duration>,
    waited: Duration,
    doh_left: Option<Duration>,
    block_left: Option<u64>,
) -> Duration {
    let floor = Duration::from_millis(1);
    let mut wait = interval.map_or(Duration::from_secs(3600), |interval| {
        interval.saturating_sub(waited).max(floor)
    });
    if let Some(left) = doh_left {
        wait = wait.min(left.max(floor));
    }
    if let Some(secs) = block_left {
        wait = wait.min(Duration::from_secs(secs));
    }
    wait
}

fn now_secs() -> u64 {
    foxy_account::epoch()
}

fn basic_credential(user: &str, password: &str) -> String {
    opera::basic_authorization(user, password)
        .strip_prefix("Basic ")
        .unwrap_or_default()
        .to_owned()
}

fn write_private_atomic(path: &Path, text: &str) -> Result<(), String> {
    write_atomic_mode(path, text, 0o600)
}

fn write_atomic_mode(path: &Path, text: &str, mode: u32) -> Result<(), String> {
    #[cfg(not(unix))]
    let _ = mode;
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    #[cfg(unix)]
    let existed = parent.is_dir();
    std::fs::create_dir_all(parent)
        .map_err(|error| format!("cannot create {}: {error}", parent.display()))?;
    #[cfg(unix)]
    if !existed {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
    }
    let name = path
        .file_name()
        .map_or_else(|| "opera".into(), |name| name.to_string_lossy());
    for attempt in 0..32u32 {
        let temp = parent.join(format!(".{name}.tmp.{}.{attempt}", std::process::id()));
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(mode);
        }
        let mut file = match options.open(&temp) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(format!("cannot open {}: {error}", temp.display())),
        };
        let written = file
            .write_all(text.as_bytes())
            .and_then(|()| file.sync_all());
        drop(file);
        if let Err(error) = written {
            let _ = std::fs::remove_file(&temp);
            return Err(format!("cannot write {}: {error}", temp.display()));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let _ = std::fs::set_permissions(&temp, std::fs::Permissions::from_mode(mode));
        }
        match std::fs::rename(&temp, path) {
            Ok(()) => {
                #[cfg(unix)]
                if let Ok(dir) = std::fs::File::open(parent) {
                    let _ = dir.sync_all();
                }
                return Ok(());
            }
            Err(error) => {
                let _ = std::fs::remove_file(&temp);
                return Err(format!("cannot replace {}: {error}", path.display()));
            }
        }
    }
    Err(format!(
        "cannot allocate a temporary file beside {}",
        path.display()
    ))
}

fn read_state_file(path: &Path) -> Option<(State, Feed)> {
    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
        let mut options = std::fs::OpenOptions::new();
        options
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        let file = options.open(path).ok()?;
        let metadata = file.metadata().ok()?;
        // SAFETY: `geteuid` is a process-wide constant with no arguments.
        let euid = unsafe { libc::geteuid() };
        if !metadata.file_type().is_file()
            || metadata.nlink() != 1
            || metadata.uid() != euid
            || metadata.mode() & 0o077 != 0
            || metadata.len() > 1024 * 1024
        {
            return None;
        }
        file
    };
    #[cfg(not(unix))]
    let mut file = {
        let file = std::fs::File::open(path).ok()?;
        let metadata = file.metadata().ok()?;
        if !metadata.is_file() || metadata.len() > 1024 * 1024 {
            return None;
        }
        file
    };
    let mut text = String::new();
    std::io::Read::read_to_string(&mut file, &mut text).ok()?;
    State::decode(&text)
}

fn json_document(reply: &Reply) -> Result<Json, String> {
    crate::json::parse(&String::from_utf8_lossy(&reply.body))
        .map_err(|error| format!("bad JSON from the API: {error}"))
}

fn json_str<'a>(value: &'a Json, name: &str) -> Option<&'a str> {
    value.get(name).and_then(Json::as_str)
}

fn candidate_requested_geo(country: &str) -> String {
    let raw = country.trim();
    match raw.to_ascii_lowercase().as_str() {
        "" | "auto" | "eu" | "europe" => "EU".to_owned(),
        "am" | "americas" => "AM".to_owned(),
        "as" | "asia" => "AS".to_owned(),
        _ => raw.to_ascii_uppercase(),
    }
}

fn parse_discovery_entries(items: &[Json], fallback_geo: &str) -> Vec<opera::ProxyEntry> {
    let mut entries: Vec<opera::ProxyEntry> = Vec::new();
    for item in items {
        let Some(addr) = json_str(item, "ip").and_then(|text| text.parse::<IpAddr>().ok()) else {
            continue;
        };
        let geo_obj = item.get("geo");
        let cc = geo_obj
            .and_then(|geo| json_str(geo, "country_code"))
            .unwrap_or(fallback_geo)
            .to_ascii_uppercase();
        let country = geo_obj
            .and_then(|geo| json_str(geo, "country"))
            .unwrap_or("")
            .to_owned();
        let host = json_str(item, "host").unwrap_or("").to_owned();
        let ports: Vec<u16> = item
            .get("ports")
            .and_then(Json::as_arr)
            .map(|ports| {
                ports
                    .iter()
                    .filter_map(Json::as_u32)
                    .filter_map(|port| u16::try_from(port).ok())
                    .collect()
            })
            .filter(|ports: &Vec<u16>| !ports.is_empty())
            .unwrap_or_else(|| vec![443]);
        for port in ports {
            entries.push(opera::ProxyEntry {
                cc: cc.clone(),
                country: country.clone(),
                host: host.clone(),
                ip: addr.to_string(),
                port,
            });
        }
    }
    entries
}

fn append_discovery_endpoints(
    blacklist: &[String],
    items: &[Json],
    geo: &str,
    found: &mut Vec<Endpoint>,
) {
    let entries = parse_discovery_entries(items, geo);
    let (entries, _blocked) = opera::filter_blacklisted_entries(entries, blacklist);
    for entry in entries {
        if let Some(endpoint) = entry.endpoint(found.len())
            && !found.iter().any(|seen| seen.addr == endpoint.addr)
        {
            found.push(endpoint);
        }
    }
}

fn ensure_discovery_geo(geos: &mut Vec<(String, String)>, wanted_geo: &str) {
    if !wanted_geo.is_empty() {
        let seen = geos
            .iter()
            .position(|(code, _)| code.eq_ignore_ascii_case(wanted_geo));
        match seen {
            Some(0) => {}
            Some(at) => {
                let wanted = geos.remove(at);
                geos.insert(0, wanted);
            }
            None => geos.insert(0, (wanted_geo.to_ascii_uppercase(), String::new())),
        }
    }
    geos.truncate(8);
}

/// Orders live discovery results with the requested region first and falls back to the bundled
/// catalogue only when no live endpoint survived, as the pinned engines do.
fn assemble_discovered(
    by_geo: &[(String, Vec<Endpoint>, Option<String>)],
    blacklist: &[String],
    wanted_geo: &str,
    single_cc: Option<&str>,
    being_specific: bool,
    allowed: &[String],
) -> Vec<Endpoint> {
    let permitted = |endpoint: &Endpoint| {
        let region_ok = !being_specific
            || allowed.is_empty()
            || allowed
                .iter()
                .any(|cc| endpoint.cc.eq_ignore_ascii_case(cc));
        let country_ok = single_cc.is_none_or(|cc| endpoint.cc.eq_ignore_ascii_case(cc));
        region_ok && country_ok
    };
    let mut ordered: Vec<Endpoint> = Vec::new();
    let mut others: Vec<Endpoint> = Vec::new();
    for (geo, endpoints, _) in by_geo {
        for endpoint in endpoints {
            if !permitted(endpoint) {
                continue;
            }
            let target = if wanted_geo.is_empty() || geo.eq_ignore_ascii_case(wanted_geo) {
                &mut ordered
            } else {
                &mut others
            };
            if !target.iter().any(|seen| seen.addr == endpoint.addr) {
                target.push(endpoint.clone());
            }
        }
    }
    for endpoint in others {
        if !ordered.iter().any(|seen| seen.addr == endpoint.addr) {
            ordered.push(endpoint);
        }
    }
    if ordered.is_empty() {
        for endpoint in catalogue() {
            if permitted(&endpoint)
                && !ordinal_blacklisted(blacklist, endpoint.addr)
                && !ordered.iter().any(|seen| seen.addr == endpoint.addr)
            {
                ordered.push(endpoint);
            }
        }
    }
    ordered
        .into_iter()
        .filter(|endpoint| !ordinal_blacklisted(blacklist, endpoint.addr))
        .collect()
}

fn saved_state_matches(settings: &OperaSettings, state: &State) -> bool {
    let (wanted_geo, single_cc) = region_plan(settings);
    if let Some(cc) = single_cc {
        return state.cc.eq_ignore_ascii_case(&cc);
    }
    if wanted_geo.is_empty() || state.cc.eq_ignore_ascii_case(&wanted_geo) {
        return true;
    }
    if state.region.is_empty() {
        return false;
    }
    let region = region_label(settings);
    state.region.eq_ignore_ascii_case(&wanted_geo) || state.region.eq_ignore_ascii_case(&region)
}

fn wanted_cc_settled(endpoints: &[Endpoint], current: usize, wanted: &str) -> bool {
    wanted.is_empty()
        || endpoints
            .get(current)
            .is_some_and(|endpoint| endpoint.cc.eq_ignore_ascii_case(wanted))
        || !endpoints
            .iter()
            .any(|endpoint| endpoint.cc.eq_ignore_ascii_case(wanted))
}

fn dns_remaining(
    deadline: Instant,
    stopped: &impl Fn() -> bool,
    what: &str,
) -> Result<Duration, String> {
    if stopped() {
        return Err("opera UDP DNS cancelled".to_owned());
    }
    deadline
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
        .ok_or_else(|| format!("opera UDP DNS {what}: timed out"))
}

fn dns_write_all(
    tunnel: &mut Tunnel,
    mut data: &[u8],
    deadline: Instant,
    stopped: &impl Fn() -> bool,
    what: &str,
) -> Result<(), String> {
    while !data.is_empty() {
        let left = dns_remaining(deadline, stopped, what)?;
        let wait = left.min(Duration::from_millis(100));
        tunnel
            .arm_write_timeout(wait)
            .map_err(|error| format!("opera UDP DNS {what} timeout: {error}"))?;
        match tunnel.write(data) {
            Ok(0) => return Err(format!("opera UDP DNS {what}: connection closed")),
            Ok(written) => data = &data[written..],
            Err(error) if crate::proxy::is_timeout(&error) => {}
            Err(error) => return Err(format!("opera UDP DNS {what}: {error}")),
        }
    }
    Ok(())
}

fn dns_read_exact(
    tunnel: &mut Tunnel,
    out: &mut [u8],
    deadline: Instant,
    stopped: &impl Fn() -> bool,
    what: &str,
) -> Result<(), String> {
    let mut filled = 0usize;
    while filled < out.len() {
        let left = dns_remaining(deadline, stopped, what)?;
        let wait = left.min(Duration::from_millis(100));
        tunnel
            .set_read_quantum(wait)
            .map_err(|error| format!("opera UDP DNS {what} timeout: {error}"))?;
        match tunnel.read(&mut out[filled..]) {
            Ok(0) => return Err(format!("opera UDP DNS {what}: connection closed")),
            Ok(read) => filled += read,
            Err(error) if crate::proxy::is_timeout(&error) => {}
            Err(error) => return Err(format!("opera UDP DNS {what}: {error}")),
        }
    }
    Ok(())
}

impl OperaOut {
    /// Builds the lane from settings and trust anchors. A saved, unexpired state file is
    /// loaded here so the first flow needs no API call, relay or upstream.
    #[allow(clippy::too_many_lines)]
    pub(crate) fn with_settings(
        settings: OperaSettings,
        roots: ferrox_core::tls::Anchors,
    ) -> Result<Self, String> {
        settings.validate()?;
        if let Some(upstream) = &settings.upstream
            && crate::foxy::upstream_proxy_with_auth(upstream).is_none()
        {
            return Err(format!(
                "opera: upstream {upstream:?} is not an http://, https://, socks5://, socks5h://, socks4:// or socks4a:// hop"
            ));
        }
        if let Some(proxy) = &settings.api_proxy
            && crate::foxy::explicit_proxy(proxy).is_none()
            && crate::foxy::upstream_proxy_with_auth(proxy).is_none()
        {
            return Err(format!(
                "opera: api proxy {proxy:?} is not an http://, https://, socks5://, socks5h://, socks4://, socks4a:// or host:port hop"
            ));
        }
        let blacklist = match &settings.proxy_blacklist {
            Some(path) => {
                let text = std::fs::read_to_string(path).map_err(|error| {
                    format!(
                        "opera: cannot load proxy blacklist {}: {error}",
                        path.display()
                    )
                })?;
                Arc::new(opera::parse_proxy_blacklist(&text))
            }
            None => Arc::new(Vec::new()),
        };
        let bypass_patterns = Arc::new(if settings.proxy_bypass.is_empty() {
            match std::fs::read_to_string(opera::DEFAULT_PROXY_BYPASS) {
                Ok(text) => {
                    opera::parse_bypass_list(&text).map_err(|error| format!("opera: {error}"))?
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
                Err(error) => {
                    return Err(format!(
                        "opera: cannot load proxy bypass {}: {error}",
                        opera::DEFAULT_PROXY_BYPASS
                    ));
                }
            }
        } else {
            opera::compile_bypass_patterns(&settings.proxy_bypass)
                .map_err(|error| format!("opera: {error}"))?
        });
        let target = OperaSettings::idle_target();
        let workers = opera::pool_workers(settings.workers, 8, 64);
        let probe_workers = opera::pool_workers(settings.probe_workers, 16, 64);
        let mut runtime = Runtime::default();
        let wanted_region = region_label(&settings);
        let wanted_cc = region_plan(&settings)
            .1
            .unwrap_or_else(|| wanted_region.clone());
        if let Some(path) = &settings.state_file
            && let Some((state, feed)) = read_state_file(path)
        {
            let now = now_secs();
            if state.endpoint().is_some()
                && state.endpoint_name.ends_with(opera::PROXY_SUFFIX)
                && !state.assigned_hash.is_empty()
                && !state.device_password.is_empty()
                && !state.is_expired(now)
                && saved_state_matches(&settings, &state)
            {
                let refresh_at = now.saturating_add(settings.refresh_secs);
                let expires_at = state.expires_at;
                runtime.feed = feed;
                runtime.endpoints = Arc::new(state.endpoint().into_iter().collect());
                runtime.current = 0;
                if let (Some(fake), Some(endpoint)) =
                    (state.fake_sni.as_deref(), runtime.endpoints.first())
                {
                    runtime.sni.succeeded(&endpoint.name, fake);
                }
                runtime.state = state;
                runtime.credential = Arc::from(basic_credential(
                    &runtime.state.assigned_hash,
                    &runtime.state.device_password,
                ));
                runtime.persisted = Some(runtime.state.encode(&runtime.feed));
                runtime.prepared = true;
                runtime.next_refresh = if expires_at == 0 {
                    refresh_at
                } else {
                    refresh_at.min(expires_at)
                };
                runtime.api_ip = runtime
                    .state
                    .api_address
                    .as_deref()
                    .and_then(|text| text.parse::<IpAddr>().ok());
            }
        }
        let mut policy = DnsPolicy {
            allow: settings.dns_allow.clone(),
            block: settings.dns_block.clone(),
        };
        if let Some(path) = &settings.state_file
            && let Some(parent) = path.parent()
            && let Ok(text) = std::fs::read_to_string(parent.join("opera-blocklist.txt"))
        {
            for rule in opera::parse_blocklist(&text) {
                if !runtime.url_block.iter().any(|seen| seen == &rule) {
                    runtime.url_block.push(rule.clone());
                }
                if !policy.block.iter().any(|seen| seen == &rule) {
                    policy.block.push(rule);
                }
            }
        }
        runtime.policy = policy;
        let now = now_secs();
        runtime.last_health = now;
        runtime.next_block_refresh = if settings.dns_block_urls.is_empty() {
            now.saturating_add(settings.dns_block_refresh_secs)
        } else {
            0
        };
        let verbosity = settings.verbosity;
        let upstream_tunnel = settings.upstream_tunnel;
        let upstream_proxy = settings
            .upstream
            .as_deref()
            .and_then(crate::foxy::upstream_proxy_with_auth);
        let api_proxy_hop = settings.api_proxy.as_deref().and_then(|raw| {
            crate::foxy::upstream_proxy_with_auth(raw).or_else(|| crate::foxy::explicit_proxy(raw))
        });
        let relay_proxy = settings
            .relay
            .as_deref()
            .and_then(crate::foxy::upstream_proxy_with_auth);
        let override_addr = settings
            .override_proxy_address
            .as_deref()
            .map(resolve_override_address)
            .transpose()?;
        if verbosity > 0 && upstream_tunnel {
            eprintln!("opera: upstream carries the API, bootstrap DNS and the tunnel");
        }
        if verbosity > 0
            && let Some(raw) = &settings.override_proxy_address
        {
            eprintln!("opera: tunnel pinned to {raw}");
        }
        let initial_generation = runtime.generation;
        let health_wake: Arc<Mutex<Option<std::thread::Thread>>> = Arc::new(Mutex::new(None));
        let warm = Arc::new(WarmPool::new(target));
        if runtime.prepared {
            warm.set_generation(initial_generation);
        }
        let active = Arc::new(AtomicUsize::new(0));
        let settings = Arc::new(settings);
        let runtime = Arc::new(Mutex::new(runtime));
        let pool = Arc::new(JobPool::new(workers.max(probe_workers)));
        let trim = TrimControl::new(Arc::clone(&active), Arc::clone(&warm), verbosity > 0);
        let refiller = Arc::new(WarmRefiller {
            settings: Arc::clone(&settings),
            roots: roots.clone(),
            runtime: Arc::clone(&runtime),
            warm: Arc::clone(&warm),
            pool: Arc::clone(&pool),
            upstream_proxy: upstream_proxy.clone(),
            override_addr,
        });
        let thread_wake = Arc::clone(&health_wake);
        let lane = Self {
            settings,
            roots,
            runtime,
            prepare: Arc::new(Mutex::new(())),
            refresh: Arc::new(Mutex::new(())),
            persist: Arc::new(Mutex::new(())),
            warm,
            pool,
            refiller,
            active,
            trim,
            doh: Arc::new(Mutex::new(None)),
            blocklist: Arc::new(Mutex::new(())),
            verifying: Arc::new(AtomicBool::new(false)),
            upstream_proxy,
            api_proxy_hop,
            relay_proxy,
            blacklist,
            bypass_patterns,
            wanted_cc,
            override_addr,
            health_wake,
            _health: None,
        };
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let worker = lane.clone();
        let handle = std::thread::Builder::new()
            .name("opera-health".to_owned())
            .spawn(move || {
                if let Ok(mut slot) = thread_wake.lock() {
                    *slot = Some(std::thread::current());
                }
                worker.health_loop(&thread_stop);
            })
            .ok();
        Ok(Self {
            _health: handle.map(|handle| {
                Arc::new(HealthControl {
                    stop,
                    handle: Mutex::new(Some(handle)),
                })
            }),
            ..lane
        })
    }

    /// True when the local front sends this destination straight out instead of through the pool.
    pub(crate) fn bypasses(&self, target: &str) -> bool {
        (self.settings.bypass_ir && bypass_ir(target))
            || opera::bypass_matches(&self.bypass_patterns, target)
    }

    /// Every endpoint address and API address this lane may dial outside a TUN capture.
    pub(crate) fn edges(&self) -> Vec<SocketAddr> {
        let mut out = Vec::new();
        let mut push = |addr: SocketAddr| {
            if !out.contains(&addr) {
                out.push(addr);
            }
        };
        if let Ok(runtime) = self.runtime.lock() {
            for endpoint in runtime.endpoints.iter() {
                push(self.endpoint_addr(endpoint));
            }
            if let Some(ip) = runtime.api_ip {
                push(SocketAddr::new(ip, 443));
            }
        }
        if let Some(addr) = self.override_addr {
            push(addr);
        }
        if let Some(ip) = self.api_endpoint_ip() {
            push(SocketAddr::new(ip, 443));
        }
        for resolver in self.bootstrap_resolvers() {
            push(SocketAddr::new(resolver.ip, resolver.port));
        }
        for proxy in [
            self.upstream_proxy.as_ref(),
            self.api_proxy_hop.as_ref(),
            self.relay_proxy.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            for addr in proxy.edge_addrs() {
                push(addr);
            }
        }
        out
    }

    pub(crate) fn regions(&self) -> Vec<String> {
        let mut out = Vec::new();
        if let Ok(runtime) = self.runtime.lock() {
            for endpoint in runtime.endpoints.iter() {
                if !out.contains(&endpoint.cc) {
                    out.push(endpoint.cc.clone());
                }
            }
        }
        out
    }

    pub(crate) fn endpoint_catalogue(&self) -> Vec<Endpoint> {
        self.runtime
            .lock()
            .map_or_default(|runtime| runtime.endpoints.as_ref().clone())
    }

    #[cfg(test)]
    #[allow(clippy::used_underscore_binding)]
    fn stop_health(&self) {
        if let Some(control) = &self._health {
            control.shutdown();
        }
    }

    #[cfg(test)]
    pub(crate) fn policy(&self) -> DnsPolicy {
        self.runtime
            .lock()
            .map_or_default(|runtime| runtime.policy.clone())
    }

    /// Query log snapshot, newest last, capped at 300 entries; the timestamp rides last.
    pub(crate) fn query_log(&self) -> Vec<(String, u16, bool, u64)> {
        self.runtime.lock().map_or_default(|runtime| {
            runtime
                .query_log
                .iter()
                .map(|entry| {
                    (
                        entry.name.clone(),
                        entry.qtype,
                        entry.verdict != 0,
                        entry.at,
                    )
                })
                .collect()
        })
    }

    /// Classifies one DNS query against the configured policy and logs it. A direct policy skips blocking.
    pub(crate) fn filter_dns(&self, query: &[u8]) -> Option<Vec<u8>> {
        let (name, qtype) = opera::dns_query_name(query)?;
        let verdict = {
            let mut runtime = self.runtime.lock().ok()?;
            let verdict = if self.settings.dns_direct {
                DnsVerdict::Allow
            } else {
                runtime.policy.classify(&name)
            };
            if verdict == DnsVerdict::Block {
                let rule = runtime
                    .policy
                    .block
                    .iter()
                    .find(|rule| opera::domain_matches(&name, rule))
                    .cloned()
                    .unwrap_or_else(|| name.clone());
                if let Some(hit) = runtime
                    .block_hits
                    .iter_mut()
                    .find(|(have, _)| have == &rule)
                {
                    hit.1 = hit.1.saturating_add(1);
                } else {
                    runtime.block_hits.push((rule, 1));
                }
            } else if let Some(rule) = runtime
                .policy
                .allow
                .iter()
                .find(|rule| opera::domain_matches(&name, rule))
                .cloned()
            {
                if let Some(hit) = runtime
                    .allow_hits
                    .iter_mut()
                    .find(|(have, _)| have == &rule)
                {
                    hit.1 = hit.1.saturating_add(1);
                } else {
                    runtime.allow_hits.push((rule, 1));
                }
            }
            if runtime.query_log.len() >= QUERY_LOG_MAX {
                runtime.query_log.pop_front();
            }
            runtime.query_log.push_back(QueryLogEntry {
                name: name.clone(),
                qtype,
                verdict: u8::from(verdict == DnsVerdict::Block),
                at: now_secs(),
            });
            verdict
        };
        if self.settings.verbosity > 1 {
            let log = self.query_log();
            let blocked = self.block_hits();
            let allowed = self.allow_hits();
            if let Some(last) = log.last()
                && verdict == DnsVerdict::Block
            {
                eprintln!(
                    "opera-dns: blocked {} (type {}) at {}; {} blocked total, {} allow rules hit",
                    last.0,
                    last.1,
                    last.3,
                    blocked.iter().map(|(_, count)| *count).sum::<u64>(),
                    allowed.len()
                );
            }
        }
        match verdict {
            DnsVerdict::Block => opera::dns_synthetic_refusal(query),
            DnsVerdict::Allow => None,
        }
    }

    fn open_doh_session(&self) -> Result<DohSession, String> {
        let tunnel = self
            .open(&format!("{DOH_HOST}:443"))
            .map_err(|refusal| refusal.why)?;
        let generation = self.runtime.lock().map_or(0, |runtime| runtime.generation);
        let cfg = ferrox_core::tls::TlsConfig {
            server_name: DOH_HOST.to_owned(),
            alpn: vec![b"http/1.1".to_vec()].into(),
            roots: self.roots.clone(),
            ..Default::default()
        };
        let mut tls = ferrox_core::tls::RustlsProvider::connect(&cfg, tunnel)
            .map_err(|error| format!("opera DoH TLS: {error}"))?;
        tls.handshake()
            .map_err(|error| format!("opera DoH handshake: {error}"))?;
        Ok(DohSession {
            generation,
            last_used: Instant::now(),
            tls,
        })
    }

    fn take_doh_session(&self) -> Option<DohSession> {
        let generation = self.runtime.lock().ok().map(|runtime| runtime.generation)?;
        let mut guard = self.doh.lock().ok()?;
        let keep = guard.as_ref().is_some_and(|session| {
            session.generation == generation
                && session.last_used.elapsed() < Duration::from_secs(DOH_IDLE_SECS)
        });
        if keep {
            guard.take()
        } else {
            *guard = None;
            None
        }
    }

    fn store_doh_session(&self, session: DohSession) {
        let generation = self.runtime.lock().ok().map(|runtime| runtime.generation);
        if generation != Some(session.generation) {
            return;
        }
        if let Ok(mut guard) = self.doh.lock() {
            *guard = Some(session);
        }
        if let Ok(slot) = self.health_wake.lock()
            && let Some(thread) = slot.as_ref()
        {
            thread.unpark();
        }
    }

    fn sweep_doh(&self) {
        if let Ok(mut guard) = self.doh.lock()
            && guard.as_ref().is_some_and(|session| {
                session.last_used.elapsed() >= Duration::from_secs(DOH_IDLE_SECS)
            })
        {
            *guard = None;
        }
    }

    /// Sends one wire-format DNS query over `DoH` inside an Opera CONNECT tunnel, reusing the cached TLS session.
    pub(crate) fn doh_exchange(&self, query: &[u8]) -> Result<Vec<u8>, String> {
        let timeout = Duration::from_secs(self.settings.timeout_secs.clamp(1, 30));
        let headers = [
            ("Accept", "application/dns-message"),
            ("Content-Type", "application/dns-message"),
            ("User-Agent", self.settings.api_user_agent.as_str()),
        ];
        let request = foxy_account::request("POST", DOH_HOST, DOH_PATH, &headers, query);
        let mut last = String::from("opera DoH did not answer");
        for _ in 0..2 {
            let mut session = match self.take_doh_session() {
                Some(session) => session,
                None => match self.open_doh_session() {
                    Ok(session) => session,
                    Err(why) => {
                        last = why;
                        continue;
                    }
                },
            };
            let _ = session.tls.get_ref().arm_read_timeout(timeout);
            let exchange = session
                .tls
                .write_all(&request)
                .and_then(|()| session.tls.flush())
                .map_err(|error| format!("opera DoH write: {error}"))
                .and_then(|()| {
                    foxy_account::read_reply_limited(&mut session.tls, 4096, 256 * 1024)
                        .map_err(|failure| format!("opera DoH read: {failure}"))
                });
            match exchange {
                Ok(reply) if reply.status == 200 && !reply.body.is_empty() => {
                    session.last_used = Instant::now();
                    let body = reply.body;
                    self.store_doh_session(session);
                    return Ok(body);
                }
                Ok(reply) => {
                    last = format!("opera DoH answered HTTP {}", reply.status);
                }
                Err(why) => last = why,
            }
        }
        Err(last)
    }

    /// Filters one DNS query and, when it is allowed, resolves it over in-tunnel `DoH`; `None` means the caller may forward it raw.
    pub(crate) fn resolve_dns_query(&self, query: &[u8]) -> Option<Vec<u8>> {
        if let Some(answer) = self.filter_dns(query) {
            return Some(answer);
        }
        if self.settings.dns_direct {
            return None;
        }
        match self.doh_exchange(query) {
            Ok(answer) => Some(answer),
            Err(why) => {
                if self.settings.verbosity > 0 {
                    eprintln!("opera: in-tunnel DoH fell back to the flow: {why}");
                }
                None
            }
        }
    }

    /// DNS over TCP on the same destination: UDP port 53 is bridged through an Opera CONNECT
    /// flow because the edge carries TCP only; other datagram destinations are dropped.
    fn dns_over_tcp(
        &self,
        target: &str,
        query: &[u8],
        cancel: Option<&AtomicBool>,
    ) -> Result<Vec<u8>, String> {
        let timeout = Duration::from_secs(self.settings.timeout_secs.clamp(2, 30));
        let deadline = Instant::now() + timeout;
        let stopped = || cancel.is_some_and(|flag| flag.load(Ordering::Relaxed));
        if stopped() {
            return Err("opera UDP DNS cancelled".to_owned());
        }
        let len =
            u16::try_from(query.len()).map_err(|_| "opera UDP DNS query too long".to_owned())?;
        let mut tunnel = self.open(target).map_err(|why| why.why)?;
        tunnel
            .set_relay_quantum(crate::budgets::relay_quantum())
            .map_err(|error| format!("opera UDP DNS timeout: {error}"))?;
        let mut framed = Vec::with_capacity(2 + query.len());
        framed.extend_from_slice(&len.to_be_bytes());
        framed.extend_from_slice(query);
        dns_write_all(&mut tunnel, &framed, deadline, &stopped, "write")?;
        tunnel
            .flush()
            .map_err(|error| format!("opera UDP DNS write: {error}"))?;
        let mut len = [0u8; 2];
        dns_read_exact(&mut tunnel, &mut len, deadline, &stopped, "read")?;
        let size = usize::from(u16::from_be_bytes(len));
        if size == 0 {
            return Err("opera UDP DNS answered an empty frame".to_owned());
        }
        let mut answer = vec![0u8; size];
        dns_read_exact(&mut tunnel, &mut answer, deadline, &stopped, "body")?;
        if stopped() {
            return Err("opera UDP DNS cancelled".to_owned());
        }
        Ok(answer)
    }

    /// One datagram lane for SOCKS5 UDP ASSOCIATE and the TUN front: Origin DNS queries bridge to
    /// DNS-over-TCP inside the tunnel, with the lane's generation guard and idle budget.
    pub(crate) fn serve_udp(
        &self,
        relay: &std::net::UdpSocket,
        associate: Option<&crate::conn::Connection>,
        peer: Option<IpAddr>,
        cancel: Option<&AtomicBool>,
    ) {
        let peer = peer.or_else(|| crate::proxy::control_peer(associate));
        let idle = crate::budgets::udp_idle();
        let poll = Duration::from_millis(10);
        let _ = relay.set_read_timeout(Some(poll));
        if let Some(associate) = associate {
            let _ = associate.set_read_timeout(Some(poll));
        }
        let mut buf = vec![0u8; 65_535];
        let mut frame = Vec::with_capacity(512);
        let mut pinned: Option<SocketAddr> = None;
        let source = Mutex::new(None);
        let mut last = Instant::now();
        loop {
            if cancel.is_some_and(|flag| flag.load(Ordering::Relaxed))
                || associate.is_some_and(crate::proxy::peer_left)
                || last.elapsed() >= idle
            {
                break;
            }
            match relay.recv_from(&mut buf) {
                Ok((n, src)) => {
                    if !crate::proxy::source_admitted(peer, pinned, src) {
                        continue;
                    }
                    let Some((dest, payload)) = crate::proxy::parse_socks_udp_dest(&buf[..n])
                    else {
                        continue;
                    };
                    if payload.is_empty() {
                        continue;
                    }
                    let port = match &dest {
                        crate::proxy::Destination::Name(_, port) => *port,
                        crate::proxy::Destination::Address(address) => address.port(),
                    };
                    if port != 53 {
                        if self.settings.verbosity > 1 {
                            eprintln!(
                                "opera: UDP {} is not carried by the TCP-only edge",
                                dest.authority()
                            );
                        }
                        continue;
                    }
                    crate::proxy::pin_source(&mut pinned, &source, src);
                    let query = payload.to_vec();
                    let outcome = self.dns_over_tcp(&dest.authority(), &query, cancel);
                    last = Instant::now();
                    match outcome {
                        Ok(answer) => {
                            if let Some(target) = dest.socket() {
                                let out =
                                    crate::proxy::socks_udp_frame(&mut frame, &target, &answer);
                                let _ = relay.send_to(out, src);
                            }
                        }
                        Err(why) => {
                            if self.settings.verbosity > 1 {
                                eprintln!("opera: UDP DNS {} failed: {why}", dest.authority());
                            }
                        }
                    }
                }
                Err(error)
                    if crate::proxy::is_timeout(&error) || crate::proxy::is_udp_gone(&error) =>
                {
                    if crate::proxy::is_udp_gone(&error) {
                        std::thread::sleep(poll);
                    }
                    if cancel.is_some_and(|flag| flag.load(Ordering::Relaxed))
                        || associate.is_some_and(crate::proxy::peer_left)
                        || last.elapsed() >= idle
                    {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    }

    pub(crate) fn block_hits(&self) -> Vec<(String, u64)> {
        self.runtime
            .lock()
            .map_or_default(|runtime| runtime.block_hits.clone())
    }

    pub(crate) fn allow_hits(&self) -> Vec<(String, u64)> {
        self.runtime
            .lock()
            .map_or_default(|runtime| runtime.allow_hits.clone())
    }

    /// Selects the first ranked endpoint of one region and drops the warm sockets of the old one.
    pub(crate) fn select_cc(&self, cc: &str) {
        let cc = cc.to_ascii_uppercase();
        let Ok(mut runtime) = self.runtime.lock() else {
            return;
        };
        let Some(at) = runtime
            .endpoints
            .iter()
            .position(|endpoint| endpoint.cc.eq_ignore_ascii_case(&cc))
        else {
            return;
        };
        runtime.current = at;
        runtime.generation = runtime.generation.wrapping_add(1);
        let generation = runtime.generation;
        let state_endpoint = runtime.endpoints[at].clone();
        runtime.state.cc.clone_from(&state_endpoint.cc);
        state_endpoint
            .name
            .clone_into(&mut runtime.state.endpoint_name);
        runtime
            .state
            .endpoint_ip
            .clone_from(&state_endpoint.addr.ip().to_string());
        runtime.state.endpoint_port = state_endpoint.addr.port();
        drop(runtime);
        self.persist();
        self.warm.set_generation(generation);
        self.refill(generation);
    }

    /// A manual credential refresh; the old pair stays in service until a new pair is proven.
    pub(crate) fn refresh(&self) -> Result<(), String> {
        let _guard = self
            .refresh
            .lock()
            .map_err(|_| "opera: the refresh lock is poisoned".to_owned())?;
        let (ip, mut session, generation) = {
            let runtime = self
                .runtime
                .lock()
                .map_err(|_| "opera: the state lock is poisoned".to_owned())?;
            let Some(ip) = runtime.api_ip else {
                return Err("opera: no API address to refresh the credentials".to_owned());
            };
            if runtime.state.assigned_id.is_empty() || runtime.state.email.is_empty() {
                return Err("opera: no registered subscriber to refresh".to_owned());
            }
            (ip, runtime.session(), runtime.generation)
        };
        let login = if self.settings.api_client_type == opera::CLIENT_TYPE {
            opera::login_body(&session.email, &session.password)
        } else {
            opera::form_body(&[
                ("login", &session.email),
                ("password", &session.password),
                ("client_type", &self.settings.api_client_type),
            ])
        };
        let result = (|| {
            session.cookies.clear();
            self.api_call(&mut session, ip, "/v4/subscriber_login", &login, true, None)?;
            let body = opera::generate_password_body(&session.assigned_id);
            let reply = self.api_call(
                &mut session,
                ip,
                "/v4/device_generate_password",
                &body,
                true,
                None,
            )?;
            let document = json_document(&reply)?;
            let password = document
                .get("data")
                .and_then(|data| json_str(data, "device_password"))
                .or_else(|| json_str(&document, "device_password"))
                .filter(|password| !password.is_empty())
                .ok_or("opera: the API answered no device_password on refresh")?
                .to_owned();
            Ok::<_, String>(password)
        })();
        match result {
            Ok(password) => {
                session.device_password = password;
                let mut runtime = self
                    .runtime
                    .lock()
                    .map_err(|_| "opera: the state lock is poisoned".to_owned())?;
                if runtime.generation != generation {
                    return Err("opera: credentials changed during refresh".to_owned());
                }
                runtime
                    .state
                    .device_password
                    .clone_from(&session.device_password);
                runtime.state.email.clone_from(&session.email);
                runtime.state.password.clone_from(&session.password);
                runtime.state.device_hash.clone_from(&session.device_hash);
                runtime.state.assigned_id.clone_from(&session.assigned_id);
                runtime
                    .state
                    .assigned_hash
                    .clone_from(&session.assigned_hash);
                session
                    .cookie_header()
                    .clone_into(&mut runtime.state.cookies);
                runtime.state.expires_at = now_secs().saturating_add(self.settings.refresh_secs);
                runtime.credential = Arc::from(basic_credential(
                    &runtime.state.assigned_hash,
                    &runtime.state.device_password,
                ));
                runtime.refresh_failures = 0;
                runtime.next_refresh = runtime.state.expires_at;
                drop(runtime);
                self.persist();
                Ok(())
            }
            Err(why) => {
                let mut runtime = self
                    .runtime
                    .lock()
                    .map_err(|_| "opera: the state lock is poisoned".to_owned())?;
                if runtime.generation != generation {
                    return Err("opera: credentials changed during refresh".to_owned());
                }
                runtime.refresh_failures = runtime.refresh_failures.saturating_add(1);
                let cap = 60u64
                    .saturating_mul(u64::from(self.settings.refresh_retry.max(1)))
                    .clamp(60, 3600);
                let delay = opera::retry_delay(runtime.refresh_failures.saturating_sub(1), 60, cap);
                runtime.next_refresh = now_secs().saturating_add(delay);
                Err(why)
            }
        }
    }

    /// Registers a fresh subscriber and device pair, re-probes, and keeps the old identity until the replacement succeeds.
    pub(crate) fn new_identity(&self) -> Result<(), String> {
        self.prepare_lane(true)
    }

    fn health_loop(&self, stop: &AtomicBool) {
        let interval = (self.settings.health_secs > 0)
            .then(|| Duration::from_secs(self.settings.health_secs.max(1)));
        let mut waited = Duration::ZERO;
        while !stop.load(Ordering::Relaxed) {
            let wait = self.health_wait(waited, interval);
            let before = Instant::now();
            std::thread::park_timeout(wait);
            if stop.load(Ordering::Relaxed) {
                return;
            }
            waited += before.elapsed();
            self.sweep_doh();
            self.maybe_refresh_blocklist_until(Some(stop));
            if stop.load(Ordering::Relaxed) {
                return;
            }
            if let Some(interval) = interval
                && waited >= interval
            {
                waited = Duration::ZERO;
                self.health_tick_until(Some(stop));
            }
        }
    }

    /// Parks exactly until the next health tick, `DoH` sweep or block-list refresh instead of waking every second while idle.
    fn health_wait(&self, waited: Duration, interval: Option<Duration>) -> Duration {
        let doh_left = self.doh.lock().ok().and_then(|guard| {
            guard.as_ref().map(|session| {
                (session.last_used + Duration::from_secs(DOH_IDLE_SECS))
                    .saturating_duration_since(Instant::now())
            })
        });
        let block_left = if self.settings.dns_block_urls.is_empty() {
            None
        } else {
            let next = self
                .runtime
                .lock()
                .map_or(0, |runtime| runtime.next_block_refresh);
            Some(next.saturating_sub(now_secs()).max(1))
        };
        health_delay(interval, waited, doh_left, block_left)
    }

    fn health_tick_until(&self, stop: Option<&AtomicBool>) {
        self.maybe_refresh_blocklist_until(stop);
        if stop.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
            return;
        }
        self.maybe_refresh();
        if !self.settings.verify {
            return;
        }
        let generation = {
            let Ok(mut runtime) = self.runtime.lock() else {
                return;
            };
            let now = now_secs();
            if !runtime.prepared
                || now.saturating_sub(runtime.last_health) < self.settings.health_secs.max(1)
                || runtime.health_running
            {
                return;
            }
            runtime.last_health = now;
            runtime.health_running = true;
            runtime.generation
        };
        let (host, path, port, tls) =
            parse_test_url(self.settings.test_url.trim()).unwrap_or_else(|| {
                (
                    "cp.cloudflare.com".to_owned(),
                    "/generate_204".to_owned(),
                    80,
                    false,
                )
            });
        let outcome = self.verify_once_until(&host, &path, port, tls, stop);
        if let Ok(mut runtime) = self.runtime.lock() {
            runtime.health_running = false;
        }
        match outcome {
            Ok(()) => {
                if let Ok(mut runtime) = self.runtime.lock()
                    && runtime.generation == generation
                {
                    runtime.cycles = 0;
                    runtime.verified_generation = generation;
                }
            }
            Err(why) => {
                if stop.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
                    return;
                }
                if self
                    .runtime
                    .lock()
                    .is_ok_and(|runtime| runtime.generation != generation)
                {
                    return;
                }
                if self.settings.verbosity > 0 {
                    eprintln!("opera: health check failed: {why}");
                }
                self.rotate_after_failure();
            }
        }
    }

    /// Retires the current endpoint, moves to the next one and counts reconnect cycles against `--max-cycles`.
    fn rotate_after_failure(&self) {
        let (generation, prepared) = {
            let Ok(mut runtime) = self.runtime.lock() else {
                return;
            };
            let Some(endpoint) = runtime.endpoints.get(runtime.current).cloned() else {
                return;
            };
            if !self.settings.no_feed {
                runtime
                    .feed
                    .note_failure(&endpoint.name, now_secs(), BASE_COOLDOWN_SECS);
            }
            let total = runtime.endpoints.len();
            runtime.current = (runtime.current + 1) % total;
            runtime.cycles = runtime.cycles.saturating_add(1);
            if self.settings.max_cycles > 0 && runtime.cycles >= self.settings.max_cycles {
                runtime.prepared = false;
                runtime.cycles = 0;
            }
            if let Some(next) = runtime.endpoints.get(runtime.current).cloned() {
                runtime.state.cc.clone_from(&next.cc);
                next.name.clone_into(&mut runtime.state.endpoint_name);
                runtime
                    .state
                    .endpoint_ip
                    .clone_from(&next.addr.ip().to_string());
                runtime.state.endpoint_port = next.addr.port();
            }
            runtime.generation = runtime.generation.wrapping_add(1);
            let generation = runtime.generation;
            let prepared = runtime.prepared;
            runtime.verified_generation = 0;
            (generation, prepared)
        };
        self.persist();
        self.warm.set_generation(generation);
        self.export_diagnostics();
        if prepared {
            self.refill(generation);
        }
    }

    /// Writes a small diagnostics snapshot when `--dp-export` names a path.
    pub(crate) fn export_diagnostics(&self) {
        let path = self.settings.dp_export.trim();
        if path.is_empty() {
            return;
        }
        let Ok(runtime) = self.runtime.lock() else {
            return;
        };
        let text = format!(
            "opera_dp=1\nprepared={}\nendpoint={}\ncc={}\ngeneration={}\ncycles={}\nendpoints={}\nfeed={}\nqueries={}\nblock_hits={}\nrelay_failures={}\n",
            runtime.prepared,
            runtime.state.endpoint_name,
            runtime.state.cc,
            runtime.generation,
            runtime.cycles,
            runtime.endpoints.len(),
            runtime.feed.entries.len(),
            runtime.query_log.len(),
            runtime
                .block_hits
                .iter()
                .map(|(_, count)| *count)
                .sum::<u64>(),
            runtime.relay_failures,
        );
        let target = PathBuf::from(path);
        if let Some(parent) = target.parent()
            && !parent.as_os_str().is_empty()
        {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::write(&target, text);
    }

    #[cfg(test)]
    pub(crate) fn maybe_refresh_blocklist(&self) -> usize {
        self.maybe_refresh_blocklist_until(None)
    }

    #[allow(clippy::too_many_lines)]
    pub(crate) fn maybe_refresh_blocklist_until(&self, stop: Option<&AtomicBool>) -> usize {
        if self.settings.dns_block_urls.is_empty() {
            return 0;
        }
        let stopped = || stop.is_some_and(|flag| flag.load(Ordering::Relaxed));
        if stopped() {
            return 0;
        }
        let Ok(_refresh) = self.blocklist.lock() else {
            return 0;
        };
        if stopped() {
            return 0;
        }
        let now = now_secs();
        {
            let Ok(runtime) = self.runtime.lock() else {
                return 0;
            };
            if now < runtime.next_block_refresh {
                return 0;
            }
        }
        let mut fresh = Vec::new();
        let mut failed = false;
        let mut attempted = false;
        let timeout = Duration::from_secs(self.settings.timeout_secs.clamp(2, 30));
        let bootstrap_upstream = self.bootstrap_upstream();
        for url in &self.settings.dns_block_urls {
            if stop.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
                break;
            }
            attempted = true;
            match fetch_http_text_stopping(
                url,
                &self.roots,
                bootstrap_upstream.as_ref(),
                &self.settings.api_user_agent,
                timeout,
                stop,
            ) {
                Ok(text) => fresh.extend(opera::parse_blocklist(&text)),
                Err(why) => {
                    failed = true;
                    if self.settings.verbosity > 0 {
                        eprintln!("opera: DNS block list {url} failed: {why}");
                    }
                }
            }
        }
        if attempted
            && !stop.is_some_and(|flag| flag.load(Ordering::Relaxed))
            && let Ok(mut runtime) = self.runtime.lock()
        {
            let retry = if failed {
                60.min(self.settings.dns_block_refresh_secs.max(1))
            } else {
                self.settings.dns_block_refresh_secs.max(1)
            };
            runtime.next_block_refresh = now.saturating_add(retry);
        }
        if stop.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
            return 0;
        }
        if fresh.is_empty() && failed {
            return 0;
        }
        let mut added = 0usize;
        let text = {
            let Ok(mut runtime) = self.runtime.lock() else {
                return 0;
            };
            let configured = self.settings.dns_block.clone();
            if failed {
                for rule in fresh {
                    if !runtime.policy.block.iter().any(|seen| seen == &rule) {
                        runtime.policy.block.push(rule.clone());
                        if !runtime.url_block.iter().any(|seen| seen == &rule) {
                            runtime.url_block.push(rule);
                            added += 1;
                        }
                    }
                }
            } else {
                fresh.sort();
                fresh.dedup();
                let previous = runtime.url_block.clone();
                runtime.policy.block.retain(|rule| {
                    configured.iter().any(|keep| keep == rule)
                        || !previous.iter().any(|old| old == rule)
                });
                runtime.url_block.clone_from(&fresh);
                for rule in &fresh {
                    if !runtime.policy.block.iter().any(|seen| seen == rule) {
                        runtime.policy.block.push(rule.clone());
                    }
                }
                added = fresh.len();
            }
            if !failed || added > 0 {
                Some(runtime.url_block.join("\n"))
            } else {
                None
            }
        };
        if let Some(text) = text {
            if let Some(path) = &self.settings.state_file
                && let Some(parent) = path.parent()
            {
                let _ = write_private_atomic(&parent.join("opera-blocklist.txt"), &text);
            }
            if self.settings.verbosity > 0 {
                eprintln!("opera: DNS block list refreshed ({added} rule(s) added)");
            }
        }
        added
    }

    fn persist(&self) {
        let Some(path) = &self.settings.state_file else {
            return;
        };
        let Ok(_serial) = self.persist.lock() else {
            return;
        };
        let text = {
            let Ok(runtime) = self.runtime.lock() else {
                return;
            };
            let text = runtime.state.encode(&runtime.feed);
            if runtime.persisted.as_deref() == Some(text.as_str()) {
                return;
            }
            text
        };
        match write_private_atomic(path, &text) {
            Ok(()) => {
                if let Ok(mut runtime) = self.runtime.lock() {
                    runtime.persisted = Some(text);
                }
            }
            Err(error) => eprintln!("opera: {error}"),
        }
    }

    fn api_cache_path(&self) -> Option<PathBuf> {
        if let Some(path) = &self.settings.api_cache {
            return Some(path.clone());
        }
        self.settings
            .state_file
            .as_ref()
            .and_then(|path| path.parent().map(|parent| parent.join("opera_api.txt")))
    }

    fn cached_api_ip(&self) -> Option<IpAddr> {
        let path = self.api_cache_path()?;
        let text = std::fs::read_to_string(path).ok()?;
        text.trim()
            .parse::<IpAddr>()
            .ok()
            .filter(|ip| opera::public_ip(*ip))
    }

    fn save_api_ip(&self, ip: IpAddr) {
        let Some(path) = self.api_cache_path() else {
            return;
        };
        if let Err(error) = write_private_atomic(&path, &format!("{ip}\n")) {
            eprintln!("opera: {error}");
        }
    }

    fn api_endpoint(&self, ip: IpAddr, upstream: Option<UpstreamProxy>) -> Option<HttpEndpoint> {
        let mut endpoint =
            HttpEndpoint::from_authority(opera::API_HOST, String::new(), self.roots.clone())?;
        endpoint.address = Some(SocketAddr::new(ip, 443));
        endpoint.insecure = true;
        endpoint.omit_sni = true;
        endpoint.server_name = Some(opera::API_HOST.to_owned());
        endpoint.upstream = upstream;
        Some(endpoint)
    }

    /// The hop bootstrap DNS rides: `--api-proxy` moves only account calls, not resolution or the tunnel.
    fn bootstrap_upstream(&self) -> Option<UpstreamProxy> {
        self.upstream_proxy.clone()
    }

    fn api_upstream(
        &self,
        relay: bool,
        forced: Option<&UpstreamProxy>,
    ) -> (Option<UpstreamProxy>, bool) {
        if let Some(proxy) = forced {
            return (Some(proxy.clone()), false);
        }
        let settings = &self.settings;
        if !relay {
            if let Some(proxy) = self.api_proxy_hop.clone() {
                return (Some(proxy), false);
            }
            if let Some(proxy) = self.upstream_proxy.clone() {
                return (Some(proxy), false);
            }
            return (None, false);
        }
        if !settings.no_relay
            && let Some(proxy) = self.relay_proxy.clone()
        {
            let backoff = self
                .runtime
                .lock()
                .map_or(0, |runtime| runtime.relay_backoff_until);
            if backoff <= now_secs() {
                return (Some(proxy), true);
            }
        }
        if let Some(proxy) = self.api_proxy_hop.clone() {
            return (Some(proxy), false);
        }
        if let Some(proxy) = self.upstream_proxy.clone() {
            return (Some(proxy), false);
        }
        (None, false)
    }

    fn api_budget(&self, relay: bool) -> Duration {
        let slow = relay || self.settings.api_proxy.is_some() || self.settings.upstream.is_some();
        Duration::from_secs(if slow {
            API_BUDGET_UPSTREAM_SECS
        } else {
            API_BUDGET_SECS
        })
    }

    fn note_relay_refusal(&self) {
        if let Ok(mut runtime) = self.runtime.lock() {
            runtime.relay_failures = runtime.relay_failures.saturating_add(1);
            let delay = opera::retry_delay(
                runtime.relay_failures.saturating_sub(1),
                RELAY_BACKOFF_MIN_SECS,
                RELAY_BACKOFF_MAX_SECS,
            );
            runtime.relay_backoff_until = now_secs().saturating_add(delay);
        }
    }

    #[allow(clippy::too_many_lines)] // one API exchange with Digest retry, cookie jar and relay 407 backoff
    fn api_call(
        &self,
        session: &mut Session,
        ip: IpAddr,
        path: &str,
        body: &str,
        relay_allowed: bool,
        forced: Option<&UpstreamProxy>,
    ) -> Result<Reply, String> {
        self.api_call_guarded(session, ip, path, body, relay_allowed, forced, None, None)
    }

    #[allow(clippy::too_many_lines, clippy::too_many_arguments)]
    fn api_call_guarded(
        &self,
        session: &mut Session,
        ip: IpAddr,
        path: &str,
        body: &str,
        relay_allowed: bool,
        forced: Option<&UpstreamProxy>,
        cancel: Option<&AtomicBool>,
        budget_cap: Option<Duration>,
    ) -> Result<Reply, String> {
        let overall_budget = match budget_cap {
            Some(cap) => cap.min(self.api_budget(relay_allowed || forced.is_some())),
            None => self.api_budget(relay_allowed || forced.is_some()),
        };
        let deadline = Instant::now() + overall_budget;
        let remaining = || -> Result<Duration, String> {
            if cancel.is_some_and(|flag| flag.load(Ordering::Acquire)) {
                return Err("opera: cancelled".to_owned());
            }
            deadline
                .checked_duration_since(Instant::now())
                .filter(|left| !left.is_zero())
                .ok_or_else(|| format!("opera: API {path}: timed out"))
        };
        let mut relay = relay_allowed;
        'relay: for _ in 0..2 {
            let _ = remaining()?;
            let (upstream, via_relay) = self.api_upstream(relay, forced);
            if relay && via_relay && upstream.is_none() {
                relay = false;
                continue;
            }
            let Some(endpoint) = self.api_endpoint(ip, upstream) else {
                return Err("opera: cannot build the API origin".to_owned());
            };
            let mut auth: Option<String> = None;
            let mut saw_relay_407 = false;
            for attempt in 0..opera::DIGEST_ATTEMPTS {
                let left = remaining()?;
                let cookie = session.cookie_header();
                let mut fields: Vec<(&str, String)> = vec![
                    (
                        "SE-Client-Version",
                        self.settings.api_client_version.clone(),
                    ),
                    ("SE-Operating-System", opera::OPERATING_SYSTEM.to_owned()),
                    ("User-Agent", self.settings.api_user_agent.clone()),
                    (
                        "Content-Type",
                        "application/x-www-form-urlencoded".to_owned(),
                    ),
                    ("Accept", "application/json".to_owned()),
                ];
                if !cookie.is_empty() {
                    fields.push(("Cookie", cookie));
                }
                if let Some(value) = &auth {
                    fields.push(("Authorization", value.clone()));
                }
                if via_relay {
                    fields.push((
                        "X-Opera-Version-Key",
                        self.settings.api_client_version.clone(),
                    ));
                    if !self.settings.relay_password.is_empty() {
                        fields.push(("X-Relay-Password", self.settings.relay_password.clone()));
                    }
                }
                let headers: Vec<(&str, &str)> = fields
                    .iter()
                    .map(|(name, value)| (*name, value.as_str()))
                    .collect();
                let reply = match foxy_account::ask_within(
                    &endpoint,
                    "POST",
                    path,
                    &headers,
                    body.as_bytes(),
                    left,
                ) {
                    Ok(reply) => reply,
                    Err(why) => {
                        if via_relay {
                            relay = false;
                            continue 'relay;
                        }
                        return Err(format!("opera: API {path}: {why}"));
                    }
                };
                for (name, value) in &reply.headers {
                    if name.eq_ignore_ascii_case("set-cookie") {
                        session.update_cookies(value);
                    }
                }
                if reply.status == 407 {
                    if via_relay {
                        self.note_relay_refusal();
                        saw_relay_407 = true;
                    }
                    break;
                }
                if reply.status == 401 && attempt + 1 < opera::DIGEST_ATTEMPTS {
                    let challenge = reply
                        .header("www-authenticate")
                        .and_then(opera::DigestChallenge::parse)
                        .ok_or_else(|| {
                            "opera: API answered 401 without a Digest challenge".to_owned()
                        })?;
                    let cnonce = opera::random_bytes::<8>().map_or_else(
                        || "00000000".to_owned(),
                        |bytes| opera::hex_upper(&bytes).to_ascii_lowercase(),
                    );
                    auth = Some(challenge.authorization(
                        &self.settings.api_login,
                        &self.settings.api_password,
                        "POST",
                        path,
                        &cnonce,
                        1,
                    ));
                    continue;
                }
                if reply.status != 200 {
                    if via_relay {
                        relay = false;
                        continue 'relay;
                    }
                    return Err(format!("opera: API {path} answered HTTP {}", reply.status));
                }
                let text = String::from_utf8_lossy(&reply.body);
                if !opera::return_ok(&text) {
                    let detail = opera::return_code(&text).map_or_else(
                        || "missing return_code".to_owned(),
                        |(code, message)| format!("{code}: {message}"),
                    );
                    return Err(format!("opera: API {path} refused the call ({detail})"));
                }
                return Ok(reply);
            }
            if saw_relay_407 || (via_relay && relay) {
                relay = false;
                continue;
            }
            return Err("opera: API rejected the application credentials".to_owned());
        }
        Err("opera: the API relay and direct origin both failed".to_owned())
    }

    fn api_endpoint_ip(&self) -> Option<IpAddr> {
        let configured = self.settings.api_address.as_deref()?;
        if let Ok(ip) = configured.parse::<IpAddr>() {
            return Some(ip);
        }
        crate::proxy::resolve_edge_addrs(configured, 443)
            .and_then(|addrs| addrs.first().map(SocketAddr::ip))
    }

    fn bootstrap_resolvers(&self) -> Vec<BootstrapResolver> {
        let mut out: Vec<BootstrapResolver> = self
            .settings
            .bootstrap_dns
            .iter()
            .filter_map(|raw| bootstrap_resolver_from(raw))
            .collect();
        if !out.is_empty() {
            return out;
        }
        let defaults: [([u8; 4], &str, &str); 4] = [
            ([1, 1, 1, 1], "cloudflare-dns.com", "/dns-query"),
            ([1, 0, 0, 1], "cloudflare-dns.com", "/dns-query"),
            ([8, 8, 8, 8], "dns.google", "/resolve"),
            ([8, 8, 4, 4], "dns.google", "/resolve"),
        ];
        for (octets, host, path) in defaults {
            out.push(BootstrapResolver {
                ip: IpAddr::V4(std::net::Ipv4Addr::from(octets)),
                host: host.to_owned(),
                port: 443,
                path: path.to_owned(),
                scheme: BootstrapScheme::Https,
            });
        }
        out
    }

    fn resolver_query_path(resolver: &BootstrapResolver, name: &str) -> String {
        let sep = if resolver.path.contains('?') {
            '&'
        } else {
            '?'
        };
        format!(
            "{}{sep}name={}&type=A",
            resolver.path,
            opera::urlencode(name)
        )
    }

    fn resolver_authority(host: &str, port: u16, default_port: u16) -> String {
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

    fn bootstrap_stream(
        &self,
        ip: IpAddr,
        host: &str,
        port: u16,
        deadline: Instant,
    ) -> Option<crate::conn::Connection> {
        let left = deadline.checked_duration_since(Instant::now())?;
        if left.is_zero() {
            return None;
        }
        let stream = if let Some(proxy) = self.bootstrap_upstream() {
            crate::foxy::tcp_via_within(&proxy, &ip.to_string(), port, left).ok()?
        } else {
            crate::conn::dial_tcp(&SocketAddr::new(ip, port), left).ok()?
        };
        let _ = host;
        let left = deadline
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())?;
        let _ = stream.set_read_timeout(Some(left));
        let _ = stream.set_write_timeout(Some(left));
        Some(stream)
    }

    fn doh_lookup(
        &self,
        resolver: &BootstrapResolver,
        name: &str,
        timeout: Duration,
    ) -> Vec<IpAddr> {
        match resolver.scheme {
            BootstrapScheme::Http => self.http_doh_lookup(resolver, name, timeout),
            BootstrapScheme::Https => {
                let authority = Self::resolver_authority(&resolver.host, resolver.port, 443);
                let Some(mut endpoint) = HttpEndpoint::from_authority(
                    &authority,
                    resolver.path.clone(),
                    self.roots.clone(),
                ) else {
                    return Vec::new();
                };
                endpoint.address = Some(SocketAddr::new(resolver.ip, resolver.port));
                endpoint.upstream = self.bootstrap_upstream();
                let url = Self::resolver_query_path(resolver, name);
                let headers = [
                    ("Accept", "application/dns-json"),
                    ("User-Agent", self.settings.api_user_agent.as_str()),
                ];
                let reply = match foxy_account::ask_within(
                    &endpoint,
                    "GET",
                    &url,
                    &headers,
                    &[],
                    timeout,
                ) {
                    Ok(reply) if reply.status == 200 => reply,
                    _ => return Vec::new(),
                };
                opera::public_dns_answer_for(&String::from_utf8_lossy(&reply.body), name)
            }
            BootstrapScheme::Dot => self.dot_lookup(resolver, name, timeout),
            BootstrapScheme::Udp => self.udp_dns_lookup(resolver, name, timeout),
            BootstrapScheme::Tcp => self.tcp_dns_lookup(resolver, name, timeout),
        }
    }

    fn http_doh_lookup(
        &self,
        resolver: &BootstrapResolver,
        name: &str,
        timeout: Duration,
    ) -> Vec<IpAddr> {
        let deadline = Instant::now() + timeout;
        let Some(stream) =
            self.bootstrap_stream(resolver.ip, &resolver.host, resolver.port, deadline)
        else {
            return Vec::new();
        };
        let mut stream = foxy_account::DeadlineConnection::new(stream, deadline);
        let path = Self::resolver_query_path(resolver, name);
        let authority = Self::resolver_authority(&resolver.host, resolver.port, 80);
        let request = format!(
            "GET {path} HTTP/1.1\r\nHost: {authority}\r\nAccept: application/dns-json\r\nUser-Agent: {}\r\nConnection: close\r\n\r\n",
            self.settings.api_user_agent
        );
        if stream
            .write_all(request.as_bytes())
            .and_then(|()| stream.flush())
            .is_err()
        {
            return Vec::new();
        }
        let Ok(reply) = foxy_account::read_reply_limited(&mut stream, 4096, 1024 * 1024) else {
            return Vec::new();
        };
        if reply.status != 200 {
            return Vec::new();
        }
        opera::public_dns_answer_for(&String::from_utf8_lossy(&reply.body), name)
    }

    fn udp_dns_lookup(
        &self,
        resolver: &BootstrapResolver,
        name: &str,
        timeout: Duration,
    ) -> Vec<IpAddr> {
        if self.bootstrap_upstream().is_some() {
            return Vec::new();
        }
        let Some(query) = build_dns_a_query(name) else {
            return Vec::new();
        };
        let bind = if resolver.ip.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let Ok(socket) = std::net::UdpSocket::bind(bind) else {
            return Vec::new();
        };
        let _ = socket.set_read_timeout(Some(timeout));
        let _ = socket.set_write_timeout(Some(timeout));
        let target = SocketAddr::new(resolver.ip, resolver.port);
        if socket.connect(target).is_err() || socket.send(&query).is_err() {
            return Vec::new();
        }
        let mut answer = [0u8; 4096];
        match socket.recv(&mut answer) {
            Ok(read) => parse_dns_answers(&answer[..read], &query, name),
            Err(_) => Vec::new(),
        }
    }

    fn tcp_dns_lookup(
        &self,
        resolver: &BootstrapResolver,
        name: &str,
        timeout: Duration,
    ) -> Vec<IpAddr> {
        let Some(query) = build_dns_a_query(name) else {
            return Vec::new();
        };
        let Ok(length) = u16::try_from(query.len()) else {
            return Vec::new();
        };
        let deadline = Instant::now() + timeout;
        let Some(stream) =
            self.bootstrap_stream(resolver.ip, &resolver.host, resolver.port, deadline)
        else {
            return Vec::new();
        };
        let mut stream = foxy_account::DeadlineConnection::new(stream, deadline);
        let mut framed = Vec::with_capacity(2 + query.len());
        framed.extend_from_slice(&length.to_be_bytes());
        framed.extend_from_slice(&query);
        if stream
            .write_all(&framed)
            .and_then(|()| stream.flush())
            .is_err()
        {
            return Vec::new();
        }
        let mut len = [0u8; 2];
        if stream.read_exact(&mut len).is_err() {
            return Vec::new();
        }
        let size = usize::from(u16::from_be_bytes(len));
        if size == 0 {
            return Vec::new();
        }
        let mut answer = vec![0u8; size];
        if stream.read_exact(&mut answer).is_ok() {
            parse_dns_answers(&answer, &query, name)
        } else {
            Vec::new()
        }
    }

    fn dot_lookup(
        &self,
        resolver: &BootstrapResolver,
        name: &str,
        timeout: Duration,
    ) -> Vec<IpAddr> {
        let Some(query) = build_dns_a_query(name) else {
            return Vec::new();
        };
        let Ok(length) = u16::try_from(query.len()) else {
            return Vec::new();
        };
        let deadline = Instant::now() + timeout;
        let Some(stream) =
            self.bootstrap_stream(resolver.ip, &resolver.host, resolver.port, deadline)
        else {
            return Vec::new();
        };
        let stream = foxy_account::DeadlineConnection::new(stream, deadline);
        let mut cfg = ferrox_core::tls::TlsConfig {
            server_name: resolver.host.clone(),
            alpn: vec![].into(),
            roots: self.roots.clone(),
            ..Default::default()
        };
        cfg.omit_sni = resolver.host.parse::<IpAddr>().is_ok();
        let Ok(mut tls) = ferrox_core::tls::RustlsProvider::connect(&cfg, stream) else {
            return Vec::new();
        };
        if tls.handshake().is_err() || Instant::now() >= deadline {
            return Vec::new();
        }
        let mut framed = Vec::with_capacity(2 + query.len());
        framed.extend_from_slice(&length.to_be_bytes());
        framed.extend_from_slice(&query);
        if tls.write_all(&framed).is_err() || tls.flush().is_err() {
            return Vec::new();
        }
        let mut len = [0u8; 2];
        if tls.read_exact(&mut len).is_err() {
            return Vec::new();
        }
        let size = usize::from(u16::from_be_bytes(len));
        if size == 0 {
            return Vec::new();
        }
        let mut answer = vec![0u8; size];
        if tls.read_exact(&mut answer).is_ok() && Instant::now() < deadline {
            parse_dns_answers(&answer, &query, name)
        } else {
            Vec::new()
        }
    }

    #[allow(clippy::too_many_lines)]
    fn resolve_api(&self) -> Result<Vec<IpAddr>, String> {
        if let Some(configured) = self.settings.api_address.as_deref() {
            if let Some(ip) = self.api_endpoint_ip() {
                return Ok(vec![ip]);
            }
            return Err(format!(
                "opera: the configured API address {configured:?} did not resolve"
            ));
        }
        let mut out = Vec::new();
        let cached = self.cached_api_ip();
        if let Some(ip) = cached
            && !out.contains(&ip)
        {
            out.push(ip);
        }
        let (tx, rx) = mpsc::channel::<Vec<IpAddr>>();
        let limit = if self.settings.upstream.is_some() {
            30
        } else {
            8
        };
        let timeout = Duration::from_secs(limit);
        let cancel = Arc::new(AtomicBool::new(false));
        for resolver in self.bootstrap_resolvers() {
            let lane = self.clone();
            let tx = tx.clone();
            let cancel = Arc::clone(&cancel);
            let _ = self.pool.submit(move || {
                if cancel.load(Ordering::Acquire) {
                    return;
                }
                let found = lane.doh_lookup(&resolver, opera::API_HOST, timeout);
                let _ = tx.send(found);
            });
        }
        if self.settings.upstream.is_none() {
            let tx = tx.clone();
            let cancel = Arc::clone(&cancel);
            let _ = self.pool.submit(move || {
                if cancel.load(Ordering::Acquire) {
                    return;
                }
                let found = crate::proxy::resolve_edge_addrs(opera::API_HOST, 443)
                    .map_or_default(|addrs| addrs.into_iter().map(|addr| addr.ip()).collect());
                let _ = tx.send(found);
            });
        }
        drop(tx);
        let hard = Instant::now() + Duration::from_secs(limit + 2);
        let mut cut = if cached.is_some() {
            (Instant::now() + Duration::from_millis(1500)).min(hard)
        } else {
            hard
        };
        loop {
            let left = cut.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            match rx.recv_timeout(left) {
                Ok(list) => {
                    let mut added = false;
                    for ip in list {
                        if opera::public_ip(ip) && !out.contains(&ip) {
                            out.push(ip);
                            added = true;
                        }
                    }
                    if added {
                        let grace = Instant::now() + Duration::from_millis(400);
                        cut = grace.min(hard);
                    }
                }
                Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => break,
            }
        }
        cancel.store(true, Ordering::Release);
        if out.is_empty() {
            return Err("opera: the API address did not resolve".to_owned());
        }
        Ok(out)
    }

    fn register_at(
        &self,
        ip: IpAddr,
        forced: Option<&UpstreamProxy>,
        candidate: bool,
        cancel: Option<&AtomicBool>,
    ) -> Result<Session, String> {
        let budget_cap = candidate.then(|| Duration::from_secs(self.settings.timeout_secs.max(1)));
        let mut session = opera::new_session().ok_or("opera: no entropy for a subscriber")?;
        let subscriber_body = if self.settings.api_client_type == opera::CLIENT_TYPE {
            opera::register_subscriber_body(&session.email, &session.password)
        } else {
            let domain = format!("{}@best.vpn", self.settings.api_client_type);
            if let Some((local, _)) = session.email.rsplit_once('@') {
                session.email = format!("{local}{domain}");
            }
            opera::form_body(&[("email", &session.email), ("password", &session.password)])
        };
        self.api_call_guarded(
            &mut session,
            ip,
            "/v4/register_subscriber",
            &subscriber_body,
            true,
            forced,
            cancel,
            budget_cap,
        )
        .map_err(|why| {
            if candidate {
                format!("anonymous registration failed: {why}")
            } else {
                format!("registration: {why}")
            }
        })?;
        let device_body = if self.settings.api_client_type == opera::CLIENT_TYPE {
            opera::register_device_body(&session.device_hash)
        } else {
            opera::form_body(&[
                ("client_type", &self.settings.api_client_type),
                ("device_hash", &session.device_hash),
                ("device_name", opera::DEVICE_NAME),
            ])
        };
        let reply = self
            .api_call_guarded(
                &mut session,
                ip,
                "/v4/register_device",
                &device_body,
                true,
                forced,
                cancel,
                budget_cap,
            )
            .map_err(|why| format!("device registration: {why}"))?;
        let parsed = (|| -> Result<(String, String), String> {
            let document = json_document(&reply)?;
            let data = document
                .get("data")
                .ok_or_else(|| "opera: device registration answers no data".to_owned())?;
            let device_id = json_str(data, "device_id")
                .filter(|id| !id.is_empty())
                .ok_or_else(|| "opera: device registration answers no device_id".to_owned())?
                .to_owned();
            let device_password = json_str(data, "device_password")
                .filter(|password| !password.is_empty())
                .ok_or_else(|| "opera: device registration answers no device_password".to_owned())?
                .to_owned();
            Ok((device_id, device_password))
        })();
        let (device_id, device_password) = match parsed {
            Ok(values) => values,
            Err(why) if candidate => {
                return Err(format!("device registration failed: {why}"));
            }
            Err(why) => return Err(why),
        };
        session.register_device(&device_id, &device_password);
        Ok(session)
    }

    #[allow(clippy::too_many_lines)]
    // The spawned discovery task owns its proxy, so passing it by value keeps the hop alive past a wait that timed out.
    #[allow(clippy::needless_pass_by_value)]
    fn discover_servers(
        &self,
        session: &Session,
        ip: IpAddr,
        forced: Option<UpstreamProxy>,
    ) -> Discovery {
        let blacklist = &self.blacklist;
        let country_raw = self.settings.country.trim();
        let (wanted_geo, single_cc) = region_plan(&self.settings);
        let mut geos: Vec<(String, String)> = Vec::new();
        let geo_body = opera::geo_list_body(&session.assigned_hash);
        if let Ok(reply) = self.api_call(
            &mut session.clone(),
            ip,
            "/v4/geo_list",
            &geo_body,
            true,
            forced.as_ref(),
        ) && let Ok(document) = json_document(&reply)
            && let Some(items) = document
                .get("data")
                .and_then(|data| data.get("geos"))
                .and_then(Json::as_arr)
        {
            for item in items {
                if let Some(code) = json_str(item, "country_code")
                    && !code.is_empty()
                    && !geos.iter().any(|(seen, _)| seen == code)
                {
                    let name = json_str(item, "country").unwrap_or("").to_owned();
                    geos.push((code.to_owned(), name));
                }
            }
        }
        if geos.is_empty() {
            geos.extend([
                ("EU".to_owned(), String::new()),
                ("AM".to_owned(), String::new()),
                ("AS".to_owned(), String::new()),
            ]);
        }
        ensure_discovery_geo(&mut geos, &wanted_geo);
        let repeat = self.settings.discover_repeat.max(1);
        let (tx, rx) = mpsc::channel::<(String, Vec<Endpoint>, Option<String>)>();
        let cancel = Arc::new(AtomicBool::new(false));
        for (geo, _) in &geos {
            let lane = self.clone();
            let session = session.clone();
            let tx = tx.clone();
            let geo_owned = geo.clone();
            let forced = forced.clone();
            let cancel = Arc::clone(&cancel);
            let _ = self.pool.submit(move || {
                if cancel.load(Ordering::Acquire) {
                    return;
                }
                let mut found: Vec<Endpoint> = Vec::new();
                let mut first_error: Option<String> = None;
                for _ in 0..repeat {
                    if cancel.load(Ordering::Acquire) {
                        break;
                    }
                    let body = opera::discover_body(&session.assigned_hash, &geo_owned);
                    match lane.api_call_guarded(
                        &mut session.clone(),
                        ip,
                        "/v4/discover",
                        &body,
                        true,
                        forced.as_ref(),
                        Some(&cancel),
                        None,
                    ) {
                        Ok(reply) => {
                            if let Ok(document) = json_document(&reply)
                                && let Some(items) = document
                                    .get("data")
                                    .and_then(|data| data.get("ips"))
                                    .and_then(Json::as_arr)
                            {
                                append_discovery_endpoints(
                                    &lane.blacklist,
                                    items,
                                    &geo_owned,
                                    &mut found,
                                );
                            }
                        }
                        Err(why) => {
                            if first_error.is_none() {
                                first_error = Some(why);
                            }
                            break;
                        }
                    }
                }
                let _ = tx.send((geo_owned, found, first_error));
            });
        }
        drop(tx);
        let mut by_geo: Vec<(String, Vec<Endpoint>, Option<String>)> = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(30);
        while by_geo.len() < geos.len() {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            match rx.recv_timeout(left) {
                Ok(item) => by_geo.push(item),
                Err(_) => break,
            }
        }
        cancel.store(true, Ordering::Release);
        let live_count: usize = by_geo.iter().map(|(_, endpoints, _)| endpoints.len()).sum();
        let live_error = if live_count > 0 {
            None
        } else {
            let first = by_geo.iter().find_map(|(_, _, error)| error.clone());
            Some(match first {
                Some(why) => format!("discover request failed: {why}"),
                None => "discover request returned an empty endpoints list".to_owned(),
            })
        };
        let being_specific = !(country_raw.is_empty()
            || country_raw.eq_ignore_ascii_case("auto")
            || country_raw.eq_ignore_ascii_case("eu")
            || country_raw.eq_ignore_ascii_case("europe")
            || country_raw.eq_ignore_ascii_case("am")
            || country_raw.eq_ignore_ascii_case("americas")
            || country_raw.eq_ignore_ascii_case("as")
            || country_raw.eq_ignore_ascii_case("asia")
            || country_raw.eq_ignore_ascii_case("all")
            || country_raw == "*");
        let (allowed, _) = opera::parse_country_filters(country_raw);
        if self.settings.verbosity > 0 {
            for (geo, endpoints, error) in &by_geo {
                for endpoint in endpoints {
                    eprintln!(
                        "opera: discover {geo}: {} {} cc={}",
                        endpoint.name, endpoint.addr, endpoint.cc
                    );
                }
                if let Some(why) = error {
                    eprintln!("opera: discover {geo}: failed: {why}");
                }
            }
        }
        let ordered = assemble_discovered(
            &by_geo,
            blacklist,
            &wanted_geo,
            single_cc.as_deref(),
            being_specific,
            &allowed,
        );
        Discovery {
            entries: ordered
                .into_iter()
                .map(|endpoint| (endpoint, String::new()))
                .collect(),
            live_error,
            geos,
        }
    }

    fn choose_sni(&self, endpoint: &Endpoint) -> (bool, Option<String>) {
        sni_choice(&self.settings, &self.runtime, endpoint)
    }

    fn dial_for(&self, endpoint: &Endpoint, addr: SocketAddr) -> FoxyDial {
        dial_endpoint(endpoint, addr, &self.roots, self.upstream_proxy.as_ref())
    }

    fn endpoint_addr(&self, endpoint: &Endpoint) -> SocketAddr {
        endpoint_addr(self.override_addr, endpoint)
    }

    fn probe_endpoint(&self, endpoint: &Endpoint, credential: &str) -> Result<Duration, String> {
        let dial = self.dial_for(endpoint, self.endpoint_addr(endpoint));
        let (omit, fake) = self.choose_sni(endpoint);
        let started = Instant::now();
        let urls = [
            ("cp.cloudflare.com", "/generate_204"),
            ("connectivitycheck.gstatic.com", "/generate_204"),
        ];
        let override_url = self.settings.test_url.trim();
        let mut candidates: Vec<(String, String, u16, bool)> = Vec::new();
        if let Some((host, path, port, tls)) = parse_test_url(override_url) {
            candidates.push((host, path, port, tls));
        }
        for (host, path) in urls {
            candidates.push((host.to_owned(), path.to_owned(), 80, false));
        }
        let mut last = String::from("no probe answered");
        let probe_wait = probe_wait(self.settings.timeout_secs);
        for (host, path, port, secure) in candidates {
            let target = host_target(&host, port);
            let deadline = Instant::now() + probe_wait;
            let raw = match crate::foxy::opera_open_h1_within(
                &dial,
                &target,
                credential,
                omit,
                fake.as_deref(),
                probe_wait,
            ) {
                Ok(tls) => Tunnel::H1(Box::new(tls)),
                Err(failure) => {
                    last = failure.to_string();
                    continue;
                }
            };
            let mut stream = match TestStream::open(raw, &host, secure, &self.roots, deadline) {
                Ok(stream) => stream,
                Err(error) => {
                    last = error;
                    continue;
                }
            };
            let request = format!(
                "GET {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                host_header_for(&host, port)
            );
            let Some(left) = deadline
                .checked_duration_since(Instant::now())
                .filter(|left| !left.is_zero())
            else {
                "the probe timed out".clone_into(&mut last);
                continue;
            };
            stream.arm(left);
            if stream.write_all(request.as_bytes()).is_err() || stream.flush().is_err() {
                "writing the probe failed".clone_into(&mut last);
                continue;
            }
            let Some(left) = deadline
                .checked_duration_since(Instant::now())
                .filter(|left| !left.is_zero())
            else {
                "the probe timed out".clone_into(&mut last);
                continue;
            };
            stream.arm(left);
            let mut buf = [0u8; 256];
            let mut filled = 0usize;
            let mut status = None;
            while filled < buf.len() {
                let Some(left) = deadline
                    .checked_duration_since(Instant::now())
                    .filter(|left| !left.is_zero())
                else {
                    break;
                };
                stream.arm(left);
                match stream.read(&mut buf[filled..]) {
                    Ok(0) => break,
                    Ok(read) => {
                        filled += read;
                        let head = String::from_utf8_lossy(&buf[..filled]);
                        if head.contains('\n') || filled == buf.len() {
                            status = Some(head.lines().next().unwrap_or_default().to_owned());
                            break;
                        }
                    }
                    Err(error) => {
                        last = error.to_string();
                        break;
                    }
                }
            }
            match status {
                Some(line) if http_status_is(&line, 204) => return Ok(started.elapsed()),
                Some(line) => last = format!("unexpected answer: {line}"),
                None if filled == 0 => "the probe closed the tunnel".clone_into(&mut last),
                None if last.is_empty() || last == "no probe answered" => {
                    "the probe timed out".clone_into(&mut last);
                }
                None => {}
            }
        }
        Err(format!("{} did not carry traffic: {last}", endpoint.name))
    }

    #[allow(clippy::too_many_lines)]
    fn rank_endpoints(
        &self,
        endpoints: Vec<Endpoint>,
        credential: &str,
    ) -> (Vec<(Endpoint, Duration)>, Option<String>) {
        if endpoints.is_empty() {
            return (Vec::new(), None);
        }
        let selection = self.settings.selection_mode();
        let now = now_secs();
        let ordered = match self.runtime.lock() {
            Ok(runtime) => runtime.feed.order(endpoints, now, selection),
            Err(_) => endpoints,
        };
        let (tx, rx) = mpsc::channel::<(usize, Endpoint, Result<Duration, String>)>();
        let total = ordered.len();
        for (at, endpoint) in ordered.iter().enumerate() {
            let lane = self.clone();
            let endpoint = endpoint.clone();
            let credential = credential.to_owned();
            let tx = tx.clone();
            let submitted = self.pool.submit(move || {
                let result = lane.probe_endpoint(&endpoint, &credential);
                let _ = tx.send((at, endpoint, result));
            });
            if !submitted {
                break;
            }
        }
        drop(tx);
        let started = Instant::now();
        let hard =
            started + Duration::from_secs(self.settings.server_selection_timeout_secs.max(1));
        let mut cut = hard;
        let mut seen = 0usize;
        let mut ok: Vec<(usize, Endpoint, Duration)> = Vec::new();
        let mut first_error: Option<String> = None;
        while seen < total {
            let left = cut.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            match rx.recv_timeout(left) {
                Ok((at, endpoint, result)) => {
                    seen += 1;
                    if self.settings.verbosity > 0 {
                        match &result {
                            Ok(duration) => eprintln!(
                                "opera: probe ok {} {} cc={} {}ms",
                                endpoint.name,
                                endpoint.addr,
                                endpoint.cc,
                                duration.as_millis()
                            ),
                            Err(why) => eprintln!(
                                "opera: probe fail {} {} cc={}: {why}",
                                endpoint.name, endpoint.addr, endpoint.cc
                            ),
                        }
                    }
                    match result {
                        Ok(duration) => {
                            ok.push((at, endpoint, duration));
                            if cut == hard {
                                cut = (Instant::now() + Duration::from_millis(PROBE_GRACE_MS))
                                    .min(hard);
                            }
                        }
                        Err(why) => {
                            if first_error.is_none() {
                                first_error = Some(why);
                            }
                        }
                    }
                }
                Err(_) => break,
            }
        }
        match selection {
            Selection::Fastest => ok.sort_by_key(|(_, _, duration)| *duration),
            Selection::First => ok.sort_by_key(|(at, _, _)| *at),
            Selection::Random => ok.sort_by_key(|(_, endpoint, _)| {
                let mut hash = now.wrapping_mul(6_364_136_223_846_793_005);
                for byte in endpoint.name.bytes() {
                    hash = hash.wrapping_mul(1_099_511_628_211) ^ u64::from(byte);
                }
                hash
            }),
        }
        let ranked: Vec<(Endpoint, Duration)> = ok
            .into_iter()
            .map(|(_, endpoint, duration)| (endpoint, duration))
            .collect();
        if self.settings.verbosity > 0 {
            for (endpoint, duration) in ranked.iter().take(8) {
                eprintln!(
                    "opera: probe {} {} {}ms",
                    endpoint.name,
                    endpoint.addr,
                    duration.as_millis()
                );
            }
        }
        (ranked, first_error)
    }

    #[allow(clippy::too_many_lines)]
    fn prepare_lane(&self, force: bool) -> Result<(), String> {
        if !force && matches!(self.runtime.lock(), Ok(runtime) if runtime.prepared) {
            return Ok(());
        }
        let _guard = self
            .prepare
            .lock()
            .map_err(|_| "opera: the prepare lock is poisoned".to_owned())?;
        if !force
            && self
                .runtime
                .lock()
                .map_err(|_| "opera: the state lock is poisoned".to_owned())?
                .prepared
        {
            return Ok(());
        }
        let attempts = self.settings.init_retries.max(1);
        let mut last = String::from("no attempt");
        for attempt in 0..attempts {
            match self.prepare_once() {
                Ok(()) => return Ok(()),
                Err(why) => {
                    last = why;
                    if attempt + 1 < attempts {
                        let base = self.settings.init_retry_interval.max(1);
                        let wait = opera::retry_delay(attempt, base, base.saturating_mul(16));
                        std::thread::sleep(Duration::from_secs(wait));
                    }
                }
            }
        }
        Err(last)
    }

    fn load_api_proxy_candidates(&self) -> Result<Vec<UpstreamProxy>, String> {
        if self.settings.api_proxy_list_url.is_none() && self.settings.api_proxy_file.is_none() {
            return Ok(Vec::new());
        }
        let mut entries: Vec<String> = Vec::new();
        if let Some(list_url) = &self.settings.api_proxy_list_url {
            let timeout = Duration::from_secs(self.settings.timeout_secs.clamp(2, 120));
            let loaded = fetch_http_text(
                list_url,
                &self.roots,
                self.upstream_proxy.as_ref(),
                "opera-proxy api-proxy-list fetcher/1.0",
                timeout,
            )
            .and_then(|text| opera::parse_api_proxy_list(&text, &format!("URL {list_url:?}")));
            match loaded {
                Ok(listed) => entries = listed,
                Err(why) if self.settings.api_proxy_file.is_none() => {
                    return Err(format!(
                        "opera: unable to load API proxy list from URL: {why}"
                    ));
                }
                Err(why) => {
                    if self.settings.verbosity > 0 {
                        eprintln!(
                            "opera: unable to load API proxy list from URL {list_url:?}, falling back to file: {why}"
                        );
                    }
                }
            }
        }
        if entries.is_empty() {
            let Some(path) = &self.settings.api_proxy_file else {
                return Err("opera: no API proxy list source answered".to_owned());
            };
            let text = std::fs::read_to_string(path).map_err(|error| {
                format!(
                    "opera: cannot load API proxy list {}: {error}",
                    path.display()
                )
            })?;
            let source = format!("file {:?}", path.display().to_string());
            entries = opera::parse_api_proxy_list(&text, &source)
                .map_err(|error| format!("opera: {error}"))?;
        }
        if let Some(explicit) = &self.settings.api_proxy {
            let normalized = opera::normalize_api_proxy(explicit)
                .map_err(|error| format!("opera: unable to parse explicit API proxy: {error}"))?;
            if !normalized.is_empty() {
                let mut filtered = Vec::with_capacity(entries.len() + 1);
                filtered.push(normalized.clone());
                for entry in entries {
                    if entry != normalized {
                        filtered.push(entry);
                    }
                }
                entries = filtered;
            }
        }
        let mut hops = Vec::with_capacity(entries.len());
        for entry in entries {
            hops.push(
                crate::foxy::upstream_proxy_with_auth(&entry)
                    .ok_or_else(|| format!("opera: API proxy candidate {entry:?} is not a hop"))?,
            );
        }
        Ok(hops)
    }

    fn candidate_discover(
        &self,
        session: &Session,
        ip: IpAddr,
        proxy: &UpstreamProxy,
        cancel: &AtomicBool,
    ) -> Result<Vec<Endpoint>, String> {
        let geo = candidate_requested_geo(&self.settings.country);
        let repeat = self.settings.discover_repeat.max(1);
        let budget_cap = Some(Duration::from_secs(self.settings.timeout_secs.max(1)));
        let mut found: Vec<Endpoint> = Vec::new();
        for _ in 0..repeat {
            if cancel.load(Ordering::Acquire) {
                return Err("opera: cancelled".to_owned());
            }
            let body = opera::discover_body(&session.assigned_hash, &geo);
            let reply = self
                .api_call_guarded(
                    &mut session.clone(),
                    ip,
                    "/v4/discover",
                    &body,
                    true,
                    Some(proxy),
                    Some(cancel),
                    budget_cap,
                )
                .map_err(|why| format!("discover request failed: {why}"))?;
            if let Ok(document) = json_document(&reply)
                && let Some(items) = document
                    .get("data")
                    .and_then(|data| data.get("ips"))
                    .and_then(Json::as_arr)
            {
                append_discovery_endpoints(&self.blacklist, items, &geo, &mut found);
            }
        }
        if found.is_empty() {
            return Err("discover request returned an empty endpoints list".to_owned());
        }
        Ok(found)
    }

    fn candidate_lane(
        &self,
        ips: &[IpAddr],
        proxy: &UpstreamProxy,
        cancel: &AtomicBool,
    ) -> Result<(IpAddr, Session, Vec<Endpoint>), String> {
        let mut last = String::from("no API address");
        for ip in ips.iter().copied().take(2) {
            if cancel.load(Ordering::Acquire) {
                return Err("opera: cancelled".to_owned());
            }
            match self.register_at(ip, Some(proxy), true, Some(cancel)) {
                Ok(session) => {
                    if cancel.load(Ordering::Acquire) {
                        return Err("opera: cancelled".to_owned());
                    }
                    match self.candidate_discover(&session, ip, proxy, cancel) {
                        Ok(endpoints) => return Ok((ip, session, endpoints)),
                        Err(why) => last = why,
                    }
                }
                Err(why) => last = why,
            }
        }
        Err(last)
    }

    #[allow(clippy::too_many_lines)]
    fn prepare_once(&self) -> Result<(), String> {
        let ips = self.resolve_api()?;
        let candidates = self.load_api_proxy_candidates()?;
        let mut discovered_geos: Vec<(String, String)> = Vec::new();
        let (ip, session, endpoints): (IpAddr, Session, Vec<Endpoint>) = if candidates.is_empty() {
            let per = if self.settings.upstream.is_some() || self.settings.api_proxy.is_some() {
                API_BUDGET_UPSTREAM_SECS + 20
            } else {
                25
            };
            let take = if self.settings.upstream.is_some() {
                2
            } else {
                4
            }
            .min(ips.len());
            let (tx, rx) = mpsc::channel::<(IpAddr, Result<Session, String>)>();
            let cancel = Arc::new(AtomicBool::new(false));
            let mut workers = 0usize;
            for ip in ips.iter().copied().take(take) {
                let lane = self.clone();
                let tx = tx.clone();
                let cancel = Arc::clone(&cancel);
                if self.pool.submit(move || {
                    if cancel.load(Ordering::Acquire) {
                        return;
                    }
                    let forced_proxy = lane.api_proxy_hop.clone();
                    let result = lane.register_at(ip, forced_proxy.as_ref(), false, Some(&cancel));
                    let _ = tx.send((ip, result));
                }) {
                    workers += 1;
                }
            }
            drop(tx);
            let deadline = Instant::now() + Duration::from_secs(per);
            let mut last = String::from("no answer");
            let mut chosen: Option<(IpAddr, Session)> = None;
            for _ in 0..workers {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    break;
                }
                match rx.recv_timeout(left) {
                    Ok((ip, Ok(session))) => {
                        chosen = Some((ip, session));
                        break;
                    }
                    Ok((_, Err(why))) => last = why,
                    Err(_) => break,
                }
            }
            cancel.store(true, Ordering::Release);
            let Some((ip, session)) = chosen else {
                return Err(format!("opera: the API did not answer ({last})"));
            };
            let Discovery {
                entries,
                live_error,
                geos,
            } = self.discover_servers(&session, ip, self.api_proxy_hop.clone());
            if let Some(why) = &live_error
                && self.settings.verbosity > 0
            {
                eprintln!("opera: live discovery unavailable ({why}); using the bundled catalogue");
            }
            if entries.is_empty() {
                return Err("opera: discovery returned no servers".to_owned());
            }
            let endpoints: Vec<Endpoint> = entries.into_iter().map(|(e, _)| e).collect();
            discovered_geos = geos;
            (ip, session, endpoints)
        } else {
            type CandidateResult = Result<(IpAddr, Session, Vec<Endpoint>), String>;
            enum CandidateEvent {
                Job(Box<CandidateResult>),
                WorkerDone,
            }
            let parallel = self
                .settings
                .api_proxy_parallel
                .clamp(1, 64)
                .min(candidates.len());
            let queue = Arc::new(Mutex::new(VecDeque::from(candidates.clone())));
            let done = Arc::new(AtomicBool::new(false));
            let (tx, rx) = mpsc::channel::<CandidateEvent>();
            let mut workers = 0usize;
            for _ in 0..parallel {
                let lane = self.clone();
                let queue = Arc::clone(&queue);
                let done = Arc::clone(&done);
                let tx = tx.clone();
                let ips = ips.clone();
                let submitted = self.pool.submit(move || {
                    loop {
                        if done.load(Ordering::Acquire) {
                            break;
                        }
                        let proxy = match queue.lock() {
                            Ok(mut queue) => queue.pop_front(),
                            Err(_) => None,
                        };
                        let Some(proxy) = proxy else { break };
                        let result = lane.candidate_lane(&ips, &proxy, &done);
                        let success = result.is_ok();
                        if success {
                            done.store(true, Ordering::Release);
                        }
                        let _ = tx.send(CandidateEvent::Job(Box::new(result)));
                        if success {
                            break;
                        }
                    }
                    let _ = tx.send(CandidateEvent::WorkerDone);
                });
                if submitted {
                    workers += 1;
                } else {
                    break;
                }
            }
            drop(tx);
            let deadline = Instant::now() + Duration::from_secs(API_BUDGET_UPSTREAM_SECS + 20);
            let mut last = String::from("no candidate answered");
            let mut chosen = None;
            let mut finished = 0usize;
            while finished < workers {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    done.store(true, Ordering::Release);
                    break;
                }
                match rx.recv_timeout(left) {
                    Ok(CandidateEvent::Job(result)) => match *result {
                        Ok(result) => {
                            chosen = Some(result);
                            break;
                        }
                        Err(why) => last = why,
                    },
                    Ok(CandidateEvent::WorkerDone) => finished += 1,
                    Err(_) => {
                        done.store(true, Ordering::Release);
                        break;
                    }
                }
            }
            match chosen {
                Some(result) => result,
                None => {
                    return Err(format!("opera: all API proxy candidates failed ({last})"));
                }
            }
        };
        let credential = Arc::from(basic_credential(
            &session.assigned_hash,
            &session.device_password,
        ));
        self.log_memory("after discovery");
        let (ranked, probe_error) = self.rank_endpoints(endpoints, &credential);
        self.log_memory("after rank");
        if ranked.is_empty() {
            return Err(match probe_error {
                Some(why) => format!("opera: none of the servers carried traffic ({why})"),
                None => "opera: none of the servers carried traffic".to_owned(),
            });
        }
        let current = preferred_ranked_index(&ranked, &self.wanted_cc);
        let first = ranked[current].0.clone();
        let best = ranked[current].1;
        let (_, fake) = self.choose_sni(&first);
        let fake_label = fake.clone();
        let now = now_secs();
        let mut state = State::from_session(
            &session,
            &first,
            &region_label(&self.settings),
            fake.as_deref(),
            now.saturating_add(self.settings.refresh_secs),
            Some(&ip.to_string()),
        );
        let (mut runtime, generation) = {
            let mut runtime = self
                .runtime
                .lock()
                .map_err(|_| "opera: the state lock is poisoned".to_owned())?;
            runtime.generation = runtime.generation.wrapping_add(1);
            let generation = runtime.generation;
            runtime.state = state.clone();
            runtime.credential = Arc::clone(&credential);
            runtime.endpoints =
                Arc::new(ranked.into_iter().map(|(endpoint, _)| endpoint).collect());
            runtime.current = current;
            runtime.api_ip = Some(ip);
            runtime.prepared = true;
            runtime.next_refresh = now.saturating_add(self.settings.refresh_secs);
            runtime.refresh_failures = 0;
            if !discovered_geos.is_empty() {
                runtime.country_names.clone_from(&discovered_geos);
            }
            if let Some(fake_host) = fake.as_deref() {
                runtime.sni.succeeded(&first.name, fake_host);
            }
            state.fake_sni = fake;
            runtime.state.fake_sni = state.fake_sni;
            (runtime, generation)
        };
        runtime.prepared = true;
        drop(runtime);
        self.persist();
        self.save_api_ip(ip);
        self.export_diagnostics();
        if self.settings.verbosity > 0 {
            let regions = self.regions();
            let catalogue = self.endpoint_catalogue();
            eprintln!(
                "opera: {} endpoints in {} regions ready; first {} ({}) {}ms sni={}",
                catalogue.len(),
                regions.len(),
                first.name,
                first.addr,
                best.as_millis(),
                fake_label.as_deref().unwrap_or("-")
            );
        }
        self.warm.set_generation(generation);
        self.refill(generation);
        self.log_memory("after prepare");
        Ok(())
    }

    /// Writes the kernel memory line when verbose, so CI logs show what the lane holds.
    pub(crate) fn log_memory(&self, stage: &str) {
        if self.settings.verbosity > 0 {
            eprintln!("opera: mem {stage} {}", crate::memory_summary());
        }
    }

    pub(crate) fn started_flow(&self) {
        self.active.fetch_add(1, Ordering::AcqRel);
        self.trim.cancel();
    }

    /// Releases cold read-only pages once the lane has been idle for a short debounce, so a burst keeps its working set while steady-state RSS still falls back.
    pub(crate) fn finished_flow(&self) {
        let _ = self
            .active
            .try_update(Ordering::AcqRel, Ordering::Acquire, |active| {
                Some(active.saturating_sub(1))
            });
        self.trim.schedule("after flow");
    }

    fn refill(&self, generation: u64) {
        self.refiller.refill(generation);
    }

    fn maybe_refresh(&self) {
        let due = self
            .runtime
            .lock()
            .is_ok_and(|runtime| now_secs() >= runtime.next_refresh && runtime.prepared);
        if due
            && let Err(why) = self.refresh()
            && self.settings.verbosity > 0
        {
            eprintln!("opera: credential refresh kept the old pair: {why}");
        }
    }

    fn note_failure(&self, endpoint: &Endpoint, generation: u64) {
        let changed = self.runtime.lock().is_ok_and(|mut runtime| {
            if runtime.generation != generation || self.settings.no_feed {
                return false;
            }
            runtime
                .feed
                .note_failure(&endpoint.name, now_secs(), BASE_COOLDOWN_SECS);
            true
        });
        if changed {
            self.persist();
        }
    }

    /// Opens one flow through the Opera pool, reusing a warm TLS leg when one is ready.
    pub(crate) fn open(&self, target: &str) -> Result<Tunnel, OperaRefusal> {
        self.open_inner(target, true)
    }

    #[allow(clippy::too_many_lines)]
    fn open_inner(&self, target: &str, verify_after: bool) -> Result<Tunnel, OperaRefusal> {
        if Endpoint::refuses_target(target) {
            return Err(OperaRefusal {
                why: format!("opera: the edge refuses its own host {target}"),
                code: 0x04,
            });
        }
        let open_timeout = Duration::from_secs(self.settings.timeout_secs.clamp(1, 120));
        let now = now_secs();
        let mut snapshot = {
            let runtime = self
                .runtime
                .lock()
                .map_err(|_| OperaRefusal::from("opera: the state lock is poisoned".to_owned()))?;
            let ready = runtime.prepared
                && now < runtime.next_refresh
                && wanted_cc_settled(&runtime.endpoints, runtime.current, &self.wanted_cc);
            ready.then(|| {
                (
                    Arc::clone(&runtime.endpoints),
                    runtime.current,
                    runtime.generation,
                    Arc::clone(&runtime.credential),
                )
            })
        };
        if snapshot.is_none() {
            self.maybe_refresh();
            self.prepare_lane(false).map_err(OperaRefusal::from)?;
            let current_matches = {
                let runtime = self.runtime.lock().map_err(|_| {
                    OperaRefusal::from("opera: the state lock is poisoned".to_owned())
                })?;
                runtime
                    .endpoints
                    .get(runtime.current)
                    .is_some_and(|endpoint| endpoint.cc.eq_ignore_ascii_case(&self.wanted_cc))
            };
            if !self.wanted_cc.is_empty() && !current_matches {
                self.select_cc(&self.wanted_cc);
            }
        }
        let mut credential_refused = false;
        let mut renewed = false;
        for pass in 0..2 {
            let (endpoints, current, generation, credential) =
                if let Some(snapshot) = snapshot.take() {
                    snapshot
                } else {
                    let runtime = self.runtime.lock().map_err(|_| {
                        OperaRefusal::from("opera: the state lock is poisoned".to_owned())
                    })?;
                    (
                        Arc::clone(&runtime.endpoints),
                        runtime.current,
                        runtime.generation,
                        Arc::clone(&runtime.credential),
                    )
                };
            if endpoints.is_empty() {
                return Err(OperaRefusal::from(
                    "opera: the pool lists no endpoint to dial".to_owned(),
                ));
            }
            let total = endpoints.len();
            let start = current.min(total.saturating_sub(1));
            let mut tried = 0usize;
            let mut last: Option<String> = None;
            for offset in 0..total {
                let at = (start + offset) % total;
                let endpoint = &endpoints[at];
                let addr = self.endpoint_addr(endpoint);
                tried += 1;
                if at == start {
                    while let Some(entry) = self.warm.take(&endpoint.name, addr, generation) {
                        match entry
                            .tls
                            .connect_within(target, credential.as_ref(), open_timeout)
                        {
                            Ok(lane) => {
                                self.finish_open(endpoint, at, generation, verify_after, None);
                                return Ok(Tunnel::H1(Box::new(lane)));
                            }
                            Err(Failure::Rejected(407)) => {
                                credential_refused = true;
                                break;
                            }
                            Err(Failure::Rejected(status)) => {
                                self.note_failure(endpoint, generation);
                                return Err(OperaRefusal {
                                    why: format!("opera: {target} was refused ({status})"),
                                    code: 0x04,
                                });
                            }
                            Err(_) => {}
                        }
                    }
                }
                let dial = self.dial_for(endpoint, addr);
                let (omit, fake) = self.choose_sni(endpoint);
                match OperaTls::open(&dial, omit, fake.as_deref())
                    .and_then(|tls| tls.connect_within(target, credential.as_ref(), open_timeout))
                {
                    Ok(lane) => {
                        self.finish_open(endpoint, at, generation, verify_after, fake.as_deref());
                        return Ok(Tunnel::H1(Box::new(lane)));
                    }
                    Err(Failure::Rejected(407)) => {
                        credential_refused = true;
                        last = Some(format!("{} refused the credentials (407)", endpoint.name));
                    }
                    Err(Failure::Rejected(status)) => {
                        self.note_failure(endpoint, generation);
                        return Err(OperaRefusal {
                            why: format!("opera: {target} was refused ({status})"),
                            code: 0x04,
                        });
                    }
                    Err(failure) => {
                        self.note_failure(endpoint, generation);
                        if let Some(fake_host) = fake.as_deref()
                            && let Ok(mut runtime) = self.runtime.lock()
                            && runtime.generation == generation
                        {
                            runtime.sni.failed(&endpoint.name, fake_host);
                        }
                        last = Some(format!("{}: {failure}", endpoint.name));
                    }
                }
            }
            if credential_refused && pass == 0 {
                if self.refresh().is_ok() {
                    credential_refused = false;
                    continue;
                }
                if !renewed {
                    renewed = true;
                    self.new_identity().map_err(OperaRefusal::from)?;
                    credential_refused = false;
                    continue;
                }
                return Err(OperaRefusal::from(
                    "opera: the edge refused the credentials and the refresh failed".to_owned(),
                ));
            }
            self.rotate_after_failure();
            return Err(OperaRefusal::from(format!(
                "opera: no endpoint carried {target} ({tried} tried{}): {}",
                last.as_ref()
                    .map_or_else(String::new, |why| format!(", last: {why}")),
                endpoints.len()
            )));
        }
        Err(OperaRefusal::from(
            "opera: the endpoint pool gave no answer".to_owned(),
        ))
    }

    fn finish_open(
        &self,
        endpoint: &Endpoint,
        at: usize,
        generation: u64,
        allow_verify: bool,
        fake: Option<&str>,
    ) {
        let mut verify_after = false;
        let mut persist = false;
        if let Ok(mut runtime) = self.runtime.lock() {
            if runtime.generation != generation {
                return;
            }
            let same_slot = runtime.endpoints.get(at).is_some_and(|current| {
                current.name == endpoint.name
                    && current.addr == endpoint.addr
                    && current.cc == endpoint.cc
            });
            if !same_slot {
                return;
            }
            let mut changed = runtime.feed.note_success(&endpoint.name, now_secs());
            let chosen = fake
                .map(str::to_owned)
                .or_else(|| runtime.sni.choice(&endpoint.name).map(str::to_owned));
            if let Some(fake_host) = chosen.as_deref() {
                runtime.sni.succeeded(&endpoint.name, fake_host);
                if runtime.state.fake_sni.as_deref() != Some(fake_host) {
                    runtime.state.fake_sni = Some(fake_host.to_owned());
                    changed = true;
                }
            }
            let same_endpoint = runtime.current == at
                && runtime.state.cc == endpoint.cc
                && runtime.state.endpoint_name == endpoint.name
                && runtime.state.endpoint_port == endpoint.addr.port();
            runtime.current = at;
            if !same_endpoint {
                runtime.state.cc.clone_from(&endpoint.cc);
                endpoint.name.clone_into(&mut runtime.state.endpoint_name);
                runtime
                    .state
                    .endpoint_ip
                    .clone_from(&endpoint.addr.ip().to_string());
                runtime.state.endpoint_port = endpoint.addr.port();
                changed = true;
            }
            let needs = self.settings.verify && runtime.verified_generation != generation;
            if allow_verify && needs && !self.verifying.swap(true, Ordering::AcqRel) {
                verify_after = true;
            }
            persist = changed || runtime.persisted.is_none();
        }
        if persist {
            self.persist();
        }
        if self.settings.verbosity > 0 {
            eprintln!("opera: flow via {} ({})", endpoint.name, endpoint.addr);
        }
        self.refill(generation);
        if verify_after {
            let (host, path, port, tls) = parse_test_url(self.settings.test_url.trim())
                .unwrap_or_else(|| {
                    (
                        "cp.cloudflare.com".to_owned(),
                        "/generate_204".to_owned(),
                        80,
                        false,
                    )
                });
            let outcome = self.verify_once_until(&host, &path, port, tls, None);
            match outcome {
                Ok(()) => {
                    if let Ok(mut runtime) = self.runtime.lock()
                        && runtime.generation == generation
                    {
                        runtime.verified_generation = generation;
                    }
                }
                Err(why) => {
                    if self.settings.verbosity > 0 {
                        eprintln!("opera: post-connect verify: {why}");
                    }
                    self.note_failure(endpoint, generation);
                }
            }
            self.verifying.store(false, Ordering::Release);
        }
    }

    fn verify_once_until(
        &self,
        host: &str,
        path: &str,
        port: u16,
        tls: bool,
        stop: Option<&AtomicBool>,
    ) -> Result<(), String> {
        let timeout = Duration::from_secs(self.settings.timeout_secs.clamp(1, 60));
        let stopped = || stop.is_some_and(|flag| flag.load(Ordering::Relaxed));
        let mut last = String::from("no verify target answered");
        for (host, path, port, secure) in verify_targets(host, path, port, tls) {
            if stopped() {
                return Err("opera: verify cancelled".to_owned());
            }
            let target = host_target(&host, port);
            let tunnel = match self.open_inner(&target, false) {
                Ok(tunnel) => tunnel,
                Err(why) => {
                    last = why.why;
                    continue;
                }
            };
            let deadline = Instant::now() + timeout;
            let mut tunnel = match TestStream::open(tunnel, &host, secure, &self.roots, deadline) {
                Ok(stream) => stream,
                Err(error) => {
                    last = error;
                    continue;
                }
            };
            let request = format!(
                "GET {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                host_header_for(&host, port)
            );
            {
                let left = deadline
                    .checked_duration_since(Instant::now())
                    .filter(|left| !left.is_zero())
                    .ok_or_else(|| "opera: verify timed out".to_owned())?;
                tunnel.arm(left);
            }
            if let Err(error) = tunnel
                .write_all(request.as_bytes())
                .and_then(|()| tunnel.flush())
            {
                last = format!("opera: verify write: {error}");
                continue;
            }
            let mut buf = [0u8; 512];
            let mut filled = 0usize;
            let mut answered = false;
            let mut timed_out = false;
            while filled < buf.len() {
                if stopped() {
                    return Err("opera: verify cancelled".to_owned());
                }
                let Some(left) = deadline
                    .checked_duration_since(Instant::now())
                    .filter(|left| !left.is_zero())
                else {
                    timed_out = true;
                    break;
                };
                tunnel.arm(left);
                match tunnel.read(&mut buf[filled..]) {
                    Ok(0) => break,
                    Ok(read) => {
                        filled += read;
                        let head = String::from_utf8_lossy(&buf[..filled]);
                        if http_head_is_answer(&head)
                            || head.contains("\r\n\r\n")
                            || head.contains('\n')
                        {
                            answered = http_head_is_answer(&head);
                            break;
                        }
                    }
                    Err(error) => {
                        last = format!("opera: verify read: {error}");
                        break;
                    }
                }
            }
            if timed_out {
                "opera: verify timed out".clone_into(&mut last);
                continue;
            }
            if filled == 0 {
                "opera: verify closed without an answer".clone_into(&mut last);
                continue;
            }
            if answered {
                return Ok(());
            }
            let head = String::from_utf8_lossy(&buf[..filled]);
            if http_head_is_answer(&head) {
                return Ok(());
            }
            last = format!(
                "opera: verify answered {}",
                head.lines().next().unwrap_or_default()
            );
        }
        Err(last)
    }
}

/// Fetches one plain HTTP or HTTPS URL, bounded by the caller's timeout and the configured bootstrap hop.
pub(crate) fn fetch_freeproxy_to_file(
    source_url: &str,
    out_path: &std::path::Path,
    timeout_secs: u64,
) -> Result<usize, String> {
    const MAX_ENTRIES: usize = 4096;
    let deadline = Instant::now() + Duration::from_secs(timeout_secs.max(1));
    let roots = crate::quic::system_roots();
    let mut seen = Vec::new();
    let mut unique = HashSet::new();
    let mut page = 1u32;
    while page <= 64 && seen.len() < MAX_ENTRIES {
        let left = deadline
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
            .ok_or_else(|| "the proxy list fetch timed out".to_owned())?;
        let page_url = opera::freeproxy_page_url(source_url, page);
        let body = fetch_http_text(
            &page_url,
            &roots,
            None,
            "opera-proxy freeproxy fetcher/1.0",
            left,
        )
        .map_err(|why| format!("page {page}: {why}"))?;
        let listed =
            opera::parse_freeproxy_page(&body).map_err(|why| format!("page {page}: {why}"))?;
        if listed.is_empty() {
            break;
        }
        let mut added = 0usize;
        for entry in listed {
            if seen.len() >= MAX_ENTRIES {
                break;
            }
            if unique.insert(entry.clone()) {
                seen.push(entry);
                added += 1;
            }
        }
        if added == 0 {
            break;
        }
        page += 1;
    }
    if seen.is_empty() {
        return Err(format!("no proxies found at {source_url}"));
    }
    let text = format!("{}\n", seen.join("\n"));
    write_atomic_mode(out_path, &text, 0o644)
        .map_err(|error| format!("write {}: {error}", out_path.display()))?;
    Ok(seen.len())
}

fn http_reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        303 => "See Other",
        304 => "Not Modified",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        410 => "Gone",
        418 => "I'm a teapot",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "",
    }
}

fn unexpected_status(status: u16, reason: &str) -> String {
    let phrase = reason.trim();
    if !phrase.is_empty() {
        return format!("unexpected status {status} {phrase}");
    }
    let fallback = http_reason(status);
    if fallback.is_empty() {
        format!("unexpected status {status}")
    } else {
        format!("unexpected status {status} {fallback}")
    }
}

fn fetch_http_text(
    url: &str,
    roots: &ferrox_core::tls::Anchors,
    upstream: Option<&UpstreamProxy>,
    user_agent: &str,
    timeout: Duration,
) -> Result<String, String> {
    fetch_http_text_stopping(url, roots, upstream, user_agent, timeout, None)
}

#[allow(clippy::too_many_arguments)]
fn fetch_http_text_stopping(
    url: &str,
    roots: &ferrox_core::tls::Anchors,
    upstream: Option<&UpstreamProxy>,
    user_agent: &str,
    timeout: Duration,
    stop: Option<&AtomicBool>,
) -> Result<String, String> {
    let stopped = || stop.is_some_and(|flag| flag.load(Ordering::Relaxed));
    let deadline = Instant::now() + timeout;
    let mut current = url.trim().to_owned();
    let mut redirects = 0usize;
    let mut initial_authority: Option<String> = None;
    loop {
        if stopped() {
            return Err("the request was cancelled".to_owned());
        }
        let parsed = crate::conn::HttpUrl::parse(&current)?;
        let initial = initial_authority.get_or_insert_with(|| parsed.authority.clone());
        if !parsed.authority.eq_ignore_ascii_case(initial)
            && !redirect_authority_is_public(&parsed.host, parsed.port)
        {
            return Err("refuses a redirect to a local address".to_owned());
        }
        let left = deadline
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
            .ok_or_else(|| "the request timed out".to_owned())?;
        let auth = parsed
            .userinfo
            .as_deref()
            .map(|userinfo| format!("Basic {}", ferrox_core::b64::encode(userinfo)));
        let mut headers = vec![
            ("Accept", "text/plain, */*"),
            ("User-Agent", user_agent),
            ("Connection", "close"),
        ];
        if let Some(auth) = &auth {
            headers.push(("Authorization", auth.as_str()));
        }
        let reply = if parsed.tls {
            let mut endpoint =
                HttpEndpoint::from_authority(&parsed.authority, String::new(), roots.clone())
                    .ok_or_else(|| "bad https URL".to_owned())?;
            endpoint.upstream = upstream.cloned();
            foxy_account::ask_within(&endpoint, "GET", &parsed.path, &headers, &[], left)?
        } else {
            let left = deadline
                .checked_duration_since(Instant::now())
                .filter(|left| !left.is_zero())
                .ok_or_else(|| "the request timed out".to_owned())?;
            let stream = if let Some(proxy) = &upstream {
                crate::foxy::tcp_via_within(proxy, &parsed.host, parsed.port, left)
                    .map_err(|error| format!("upstream dial: {error}"))?
            } else {
                let addr = crate::proxy::resolve_edge_addrs(&parsed.host, parsed.port)
                    .and_then(|addrs| addrs.into_iter().next())
                    .ok_or_else(|| format!("cannot resolve {}", parsed.host))?;
                crate::conn::dial_tcp(&addr, left).map_err(|error| format!("dial: {error}"))?
            };
            let mut stream = foxy_account::DeadlineConnection::new(stream, deadline);
            let request =
                foxy_account::request("GET", &parsed.authority, &parsed.path, &headers, &[]);
            stream
                .write_all(&request)
                .and_then(|()| stream.flush())
                .map_err(|error| format!("write: {error}"))?;
            foxy_account::read_reply_limited(&mut stream, 4096, 4 * 1024 * 1024)
                .map_err(|failure| format!("read: {failure}"))?
        };
        if stopped() {
            return Err("the request was cancelled".to_owned());
        }
        if matches!(reply.status, 301 | 302 | 303 | 307 | 308)
            && let Some(location) = reply.header("Location")
        {
            if redirects >= 10 {
                return Err("stopped after 10 redirects".to_owned());
            }
            redirects += 1;
            current = crate::redirect_location(&parsed, location)?;
            continue;
        }
        if reply.status != 200 {
            return Err(unexpected_status(reply.status, &reply.reason));
        }
        return String::from_utf8(reply.body).map_err(|_| "the body is not UTF-8".to_owned());
    }
}

fn redirect_authority_is_public(host: &str, port: u16) -> bool {
    let host = host
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if host == "localhost"
        || host.ends_with(".localhost")
        || std::path::Path::new(&host)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("local"))
        || host.ends_with(".internal")
    {
        return false;
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return crate::proxy::is_global_ip(ip);
    }
    crate::proxy::resolve_edge_addrs(&host, port).is_some_and(|addrs| {
        !addrs.is_empty()
            && addrs
                .iter()
                .all(|addr| crate::proxy::is_global_ip(addr.ip()))
    })
}

fn region_label(settings: &OperaSettings) -> String {
    if !settings.region.is_empty() {
        return settings.region.clone();
    }
    let country = settings.country.trim().to_ascii_lowercase();
    match country.as_str() {
        "" | "auto" | "eu" | "europe" => "EU".to_owned(),
        "am" | "americas" | "us" | "usa" => "AM".to_owned(),
        "as" | "asia" => "AS".to_owned(),
        other => other.to_ascii_uppercase(),
    }
}

fn region_plan(settings: &OperaSettings) -> (String, Option<String>) {
    let country = settings.country.trim().to_ascii_lowercase();
    match country.as_str() {
        "all" | "*" => (String::new(), None),
        "" | "auto" | "eu" | "europe" => ("EU".to_owned(), None),
        "am" | "americas" => ("AM".to_owned(), None),
        "as" | "asia" => ("AS".to_owned(), None),
        "us" | "usa" => ("AM".to_owned(), Some("US".to_owned())),
        "ca" | "mx" | "br" | "ar" | "cl" | "co" => {
            ("AM".to_owned(), Some(country.to_ascii_uppercase()))
        }
        "gb" | "uk" | "de" | "fr" | "it" | "es" | "nl" | "se" | "pl" | "ch" | "at" | "be"
        | "no" | "fi" | "dk" | "ie" | "pt" | "cz" | "ro" | "gr" | "hu" | "tr" => (
            "EU".to_owned(),
            Some(if country == "uk" {
                "GB".to_owned()
            } else {
                country.to_ascii_uppercase()
            }),
        ),
        "jp" | "sg" | "hk" | "kr" | "in" | "au" | "nz" | "id" | "my" | "th" | "vn" | "ph"
        | "tw" => ("AS".to_owned(), Some(country.to_ascii_uppercase())),
        _ => (String::new(), Some(country.to_ascii_uppercase())),
    }
}

fn ordinal_blacklisted(blacklist: &[String], addr: SocketAddr) -> bool {
    blacklist.contains(&opera::join_host_port(&addr.ip().to_string(), addr.port()))
}

fn http_status_code(head: &str) -> Option<u16> {
    let line = head.lines().next()?;
    let line = line.strip_suffix('\r').unwrap_or(line);
    let (version, rest) = line.split_once(' ')?;
    if !matches!(version, "HTTP/1.0" | "HTTP/1.1") {
        return None;
    }
    let (code, reason) = match rest.split_once(' ') {
        Some((code, reason)) => (code, Some(reason)),
        None => (rest, None),
    };
    if code.len() != 3 || !code.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let code = code.parse::<u16>().ok()?;
    if !(100..=599).contains(&code) {
        return None;
    }
    let reason = reason.unwrap_or("");
    if reason
        .bytes()
        .any(|byte| byte == b'\r' || byte == b'\n' || byte == 0)
    {
        return None;
    }
    Some(code)
}

fn http_status_is(head: &str, want: u16) -> bool {
    http_status_code(head) == Some(want)
}

fn http_head_is_answer(head: &str) -> bool {
    http_status_code(head).is_some()
}

fn verify_targets(
    host: &str,
    path: &str,
    port: u16,
    tls: bool,
) -> Vec<(String, String, u16, bool)> {
    let mut targets = vec![(host.to_owned(), path.to_owned(), port, tls)];
    for (candidate_host, candidate_path) in [
        ("cp.cloudflare.com", "/generate_204"),
        ("connectivitycheck.gstatic.com", "/generate_204"),
    ] {
        if !targets.iter().any(|(seen, _, _, _)| seen == candidate_host) {
            targets.push((
                candidate_host.to_owned(),
                candidate_path.to_owned(),
                80,
                false,
            ));
        }
    }
    targets
}

/// A probe or verify GET over either a plain tunnel or TLS carried inside it: the wrapper keeps the stream timeout arms on the tunnel's own socket so a stalled handshake or reply honours the caller's deadline.
enum TestStream {
    Plain(Tunnel),
    Tls(Box<ferrox_core::tls::RustlsProvider<Tunnel>>),
}

impl TestStream {
    fn open(
        tunnel: Tunnel,
        host: &str,
        secure: bool,
        roots: &ferrox_core::tls::Anchors,
        deadline: Instant,
    ) -> Result<Self, String> {
        if !secure {
            return Ok(Self::Plain(tunnel));
        }
        let cfg = ferrox_core::tls::TlsConfig {
            server_name: host.to_owned(),
            alpn: vec![b"http/1.1".to_vec()].into(),
            roots: roots.clone(),
            ..Default::default()
        };
        let mut tls = ferrox_core::tls::RustlsProvider::connect(&cfg, tunnel)
            .map_err(|error| format!("opera test TLS: {error}"))?;
        let left = deadline
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
            .ok_or_else(|| "opera test timed out".to_owned())?;
        let _ = tls.get_ref().arm_write_timeout(left);
        let _ = tls.get_ref().arm_read_timeout(left);
        tls.handshake()
            .map_err(|error| format!("opera test TLS handshake: {error}"))?;
        Ok(Self::Tls(Box::new(tls)))
    }

    fn arm(&self, wait: Duration) {
        match self {
            Self::Plain(tunnel) => {
                let _ = tunnel.arm_write_timeout(wait);
                let _ = tunnel.arm_read_timeout(wait);
            }
            Self::Tls(tls) => {
                let _ = tls.get_ref().arm_write_timeout(wait);
                let _ = tls.get_ref().arm_read_timeout(wait);
            }
        }
    }
}

impl std::io::Read for TestStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(tunnel) => tunnel.read(buf),
            Self::Tls(tls) => tls.read(buf),
        }
    }
}

impl std::io::Write for TestStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(tunnel) => tunnel.write(buf),
            Self::Tls(tls) => tls.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Self::Plain(tunnel) => tunnel.flush(),
            Self::Tls(tls) => tls.flush(),
        }
    }
}

fn host_header_for(host: &str, port: u16) -> String {
    let host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    if port == 80 {
        host
    } else {
        format!("{host}:{port}")
    }
}

fn host_target(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn parse_test_url(url: &str) -> Option<(String, String, u16, bool)> {
    let url = url.trim();
    if url.is_empty() || url.chars().any(char::is_whitespace) {
        return None;
    }
    let (tls, rest) = if let Some(rest) = url.strip_prefix("https://") {
        (true, rest)
    } else if let Some(rest) = url.strip_prefix("http://") {
        (false, rest)
    } else {
        (false, url)
    };
    let (authority, path) = match rest.find('/') {
        Some(at) => (&rest[..at], &rest[at..]),
        None => (rest, "/generate_204"),
    };
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let default_port = if tls { 443 } else { 80 };
    let (host, port) = if let Some(inner) = authority.strip_prefix('[') {
        let (host, after) = inner.split_once(']')?;
        host.parse::<std::net::Ipv6Addr>().ok()?;
        let port = match after {
            "" => default_port,
            tail => tail.strip_prefix(':')?.parse::<u16>().ok()?,
        };
        (host.to_owned(), port)
    } else {
        match authority.split_once(':') {
            Some((host, port)) if !host.contains(':') => {
                (host.to_owned(), port.parse::<u16>().ok()?)
            }
            Some(_) => return None,
            None => (authority.to_owned(), default_port),
        }
    };
    if host.is_empty() || port == 0 {
        return None;
    }
    Some((host, path.to_owned(), port, tls))
}

fn build_dns_a_query(name: &str) -> Option<Vec<u8>> {
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.is_empty() || !name.is_ascii() {
        return None;
    }
    let mut wire = 1usize;
    for label in name.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        {
            return None;
        }
        wire += 1 + label.len();
    }
    if wire > 255 {
        return None;
    }
    let mut out = Vec::with_capacity(12 + wire + 4);
    let id = opera::random_bytes::<2>()?;
    out.extend_from_slice(&id);
    out.extend_from_slice(&0x0100u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    for label in name.split('.') {
        out.push(u8::try_from(label.len()).ok()?);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    Some(out)
}

fn read_dns_name(bytes: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut at = start;
    let mut resume: Option<usize> = None;
    let mut jumps = 0usize;
    loop {
        let len = *bytes.get(at)?;
        if len == 0 {
            return Some((
                labels.join(".").to_ascii_lowercase(),
                resume.unwrap_or(at + 1),
            ));
        }
        if len & 0xc0 == 0xc0 {
            let low = usize::from(*bytes.get(at + 1)?);
            let target = (usize::from(len & 0x3f) << 8) | low;
            if target >= at || target >= bytes.len() {
                return None;
            }
            if resume.is_none() {
                resume = Some(at + 2);
            }
            at = target;
            jumps += 1;
            if jumps > 16 {
                return None;
            }
            continue;
        }
        if len & 0xc0 != 0 || len > 63 {
            return None;
        }
        let len = usize::from(len);
        let label_start = at + 1;
        let label_end = label_start.checked_add(len)?;
        let label = bytes.get(label_start..label_end)?;
        if label.is_empty()
            || !label
                .iter()
                .all(|byte| byte.is_ascii_graphic() && *byte != b'.')
        {
            return None;
        }
        labels.push(String::from_utf8_lossy(label).into_owned());
        at = label_end;
    }
}

fn parse_dns_answers(packet: &[u8], query: &[u8], expected_name: &str) -> Vec<IpAddr> {
    if packet.len() < 12 || query.len() < 12 {
        return Vec::new();
    }
    if packet[..2] != query[..2] {
        return Vec::new();
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    if flags & 0x8000 == 0 || flags & 0x7800 != 0 || flags & 0x000f != 0 {
        return Vec::new();
    }
    let qdcount = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
    let ancount = usize::from(u16::from_be_bytes([packet[6], packet[7]]));
    if qdcount != 1 || ancount > 64 {
        return Vec::new();
    }
    let expected = expected_name.trim_end_matches('.').to_ascii_lowercase();
    let mut at = 12usize;
    let Some((question, next)) = read_dns_name(packet, at) else {
        return Vec::new();
    };
    at = next;
    if question != expected
        || at + 4 > packet.len()
        || u16::from_be_bytes([packet[at], packet[at + 1]]) != 1
        || u16::from_be_bytes([packet[at + 2], packet[at + 3]]) != 1
    {
        return Vec::new();
    }
    at += 4;
    let mut out = Vec::new();
    for _ in 0..ancount {
        let Some((owner, next)) = read_dns_name(packet, at) else {
            return Vec::new();
        };
        at = next;
        if at + 10 > packet.len() {
            return Vec::new();
        }
        let kind = u16::from_be_bytes([packet[at], packet[at + 1]]);
        let class = u16::from_be_bytes([packet[at + 2], packet[at + 3]]);
        let size = usize::from(u16::from_be_bytes([packet[at + 8], packet[at + 9]]));
        at += 10;
        let Some(data_end) = at.checked_add(size) else {
            return Vec::new();
        };
        if data_end > packet.len() {
            return Vec::new();
        }
        if kind == 1 {
            if class != 1 || size != 4 || owner != expected {
                return Vec::new();
            }
            out.push(IpAddr::from([
                packet[at],
                packet[at + 1],
                packet[at + 2],
                packet[at + 3],
            ]));
        }
        at = data_end;
    }
    out
}

/// `.ir` destinations bypass the tunnel when the lane is configured for it.
pub(crate) fn bypass_ir(target: &str) -> bool {
    let host = opera::target_host(target)
        .trim_end_matches('.')
        .to_ascii_lowercase();
    host == "ir"
        || std::path::Path::new(&host)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("ir"))
}

/// The endpoint list a discovery pass produced, with the live-API verdict kept apart from
/// the bundled catalogue fallback so a candidate proxy is never accepted on catalogue rows alone.
struct Discovery {
    entries: Vec<(Endpoint, String)>,
    live_error: Option<String>,
    geos: Vec<(String, String)>,
}

/// The lane's own flag: `--list-countries` and `--list-proxies` print the catalogue without connecting.
pub(crate) fn catalogue() -> Vec<Endpoint> {
    opera::fallback_endpoints()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "ferrox-opera-{name}-{}-{}",
            std::process::id(),
            now_secs()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch");
        dir
    }

    #[test]
    fn state_file_is_private_atomic_and_ignores_garbage() {
        let dir = scratch("state");
        let path = dir.join("opera-state");
        let mut session = opera::new_session().expect("session");
        session.register_device("dev-1", "pw-1");
        let endpoint = Endpoint::from_discovery(
            "192.0.2.23".parse().unwrap(),
            443,
            "EU",
            "eu5.sec-tunnel.com",
        );
        let state = State::from_session(
            &session,
            &endpoint,
            "EU",
            Some("www.opera.com"),
            now_secs() + 1000,
            Some("192.0.2.53"),
        );
        write_private_atomic(&path, &state.encode(&Feed::default())).expect("writes");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let settings = OperaSettings {
            state_file: Some(path.clone()),
            ..OperaSettings::default()
        };
        let lane = OperaOut::with_settings(
            settings.clone(),
            ferrox_core::tls::Anchors::from(Vec::new()),
        )
        .expect("lane");
        {
            let runtime = lane.runtime.lock().expect("lock");
            assert!(runtime.prepared);
            assert_eq!(runtime.endpoints.len(), 1);
            assert_eq!(runtime.state.assigned_hash, session.assigned_hash);
            assert_eq!(
                lane.warm.inner.lock().expect("warm").generation,
                runtime.generation,
                "a saved cold-start state arms the warm pool for its own generation"
            );
        }
        std::fs::write(&path, "garbage\n").expect("garbage");
        let lane = OperaOut::with_settings(settings, ferrox_core::tls::Anchors::from(Vec::new()))
            .expect("lane");
        assert!(!lane.runtime.lock().expect("lock").prepared);
    }

    #[test]
    fn settings_refuse_bad_selection_and_worker_bounds() {
        let mut settings = OperaSettings {
            selection: "turbo".to_owned(),
            ..OperaSettings::default()
        };
        assert!(settings.validate().is_err());
        settings.selection = "fastest".to_owned();
        assert!(settings.validate().is_ok());
        settings.workers = 0;
        assert!(settings.validate().is_err());
        settings.workers = 8;
        settings.bootstrap_dns = vec!["192.0.2.53:53".to_owned()];
        assert!(settings.validate().is_ok());
        settings.bootstrap_dns = vec!["ftp://192.0.2.53".to_owned()];
        assert!(settings.validate().is_err());
    }

    #[test]
    fn dns_policy_blocks_synthetically_and_logs_a_ring() {
        let dir = scratch("dns");
        let settings = OperaSettings {
            state_file: Some(dir.join("state")),
            dns_block: vec!["ads.example".to_owned()],
            dns_allow: vec!["good.ads.example".to_owned()],
            ..OperaSettings::default()
        };
        let lane = OperaOut::with_settings(settings, ferrox_core::tls::Anchors::from(Vec::new()))
            .expect("lane");
        let query = |name: &str| {
            let mut out = vec![0u8; 12];
            out[0] = 0x12;
            out[1] = 0x34;
            out[2] = 0x01;
            out[5] = 0x01;
            for label in name.split('.') {
                out.push(label.len() as u8);
                out.extend_from_slice(label.as_bytes());
            }
            out.push(0);
            out.extend_from_slice(&[0, 1, 0, 1]);
            out
        };
        let blocked = query("ads.example");
        let answer = lane.filter_dns(&blocked).expect("blocked");
        assert_eq!(answer[3] & 0x0f, 0);
        assert_eq!(u16::from_be_bytes([answer[6], answer[7]]), 1);
        assert!(lane.filter_dns(&query("good.ads.example")).is_none());
        assert!(lane.filter_dns(&query("example.com")).is_none());
        let log = lane.query_log();
        assert_eq!(log.len(), 3);
        assert_eq!(log[0].0, "ads.example");
        assert!(log[0].2);
        assert_eq!(lane.block_hits().len(), 1);
        for index in 0..QUERY_LOG_MAX + 5 {
            assert!(
                lane.filter_dns(&query(&format!("q{index}.example")))
                    .is_none()
            );
        }
        let log = lane.query_log();
        assert_eq!(
            log.len(),
            QUERY_LOG_MAX,
            "the query log is a 300-entry ring"
        );
        assert_eq!(
            log[0].0, "q5.example",
            "the oldest five entries were evicted"
        );
        assert_eq!(
            log.last().expect("newest").0,
            format!("q{}.example", QUERY_LOG_MAX + 4)
        );
    }

    #[test]
    fn probe_timeout_is_eight_seconds_capped_by_the_setting() {
        assert_eq!(probe_wait(15), Duration::from_secs(8));
        assert_eq!(probe_wait(3), Duration::from_secs(3));
    }

    #[test]
    fn warm_pool_targets_ten_idle_tls_edges() {
        assert_eq!(OperaSettings::idle_target(), 10);
        let pool = WarmPool::new(OperaSettings::idle_target());
        assert_eq!(pool.target, 10);
        assert_eq!(IDLE_TARGET, 10);
        let slots: Vec<usize> = (0..10).map(|slot| warm_slot_index(slot, 8, 3)).collect();
        assert_eq!(slots.iter().filter(|&&at| at == 0).count(), 8);
        assert_eq!(slots.iter().filter(|&&at| at == 1).count(), 1);
        assert_eq!(slots.iter().filter(|&&at| at == 2).count(), 1);
        assert_eq!(warm_slot_index(9, 0, 1), 0);
    }

    #[test]
    fn warm_pool_retargets_and_discards_stale_slots() {
        let target_a = vec![(
            "eu0.sec-tunnel.com".to_owned(),
            "192.0.2.1:443".parse().expect("addr"),
        )];
        let target_b = vec![(
            "am0.sec-tunnel.com".to_owned(),
            "192.0.2.2:443".parse().expect("addr"),
        )];
        let mut inner = WarmInner {
            generation: 4,
            epoch: 1,
            target: target_a.clone(),
            pending: 3,
            ..WarmInner::default()
        };
        assert!(inner.retarget(4, &target_a).is_some());
        assert_eq!(inner.pending, 3);
        assert_eq!(inner.epoch, 1);
        assert!(inner.retarget(4, &target_b).is_some());
        assert_eq!(inner.pending, 0);
        assert_eq!(inner.epoch, 2);
        assert_eq!(inner.target, target_b);
        assert!(inner.retarget(5, &target_b).is_none());
    }

    #[test]
    fn prepare_selects_the_requested_region_before_warming() {
        let mut ranked = vec![
            (
                Endpoint::from_discovery("192.0.2.10".parse().expect("ip"), 443, "AM", ""),
                Duration::from_millis(20),
            ),
            (
                Endpoint::from_discovery("192.0.2.11".parse().expect("ip"), 443, "EU", ""),
                Duration::from_millis(90),
            ),
            (
                Endpoint::from_discovery("192.0.2.12".parse().expect("ip"), 443, "EU", ""),
                Duration::from_millis(110),
            ),
            (
                Endpoint::from_discovery("192.0.2.13".parse().expect("ip"), 443, "AS", ""),
                Duration::from_millis(300),
            ),
        ];
        let at = preferred_ranked_index(&ranked, "EU");
        assert_eq!(at, 1);
        assert_eq!(ranked[at].0.cc, "EU");
        assert_eq!(preferred_ranked_index(&ranked, "DE"), 0);
        assert_eq!(preferred_ranked_index(&ranked, ""), 0);
        ranked.swap(0, 1);
        assert_eq!(preferred_ranked_index(&ranked, "AM"), 1);
    }

    #[test]
    fn explicit_api_address_skips_dns() {
        let settings = OperaSettings {
            api_address: Some("127.0.0.1".to_owned()),
            health_secs: 0,
            verify: false,
            ..OperaSettings::default()
        };
        let lane = OperaOut::with_settings(settings, ferrox_core::tls::Anchors::from(Vec::new()))
            .expect("lane");
        assert_eq!(
            lane.resolve_api().expect("configured address"),
            vec!["127.0.0.1".parse::<IpAddr>().expect("ip")]
        );
    }

    #[test]
    fn blocklist_refresh_replaces_url_rules_and_prunes_stale_ones() {
        let dir = scratch("block-refresh");
        let bound = std::net::TcpListener::bind("127.0.0.1:0").expect("binds");
        let port = bound.local_addr().expect("addr").port();
        let server = std::thread::spawn(move || {
            let bodies = ["0.0.0.0 one.example\n", "0.0.0.0 two.example\n"];
            for body in bodies {
                let (mut stream, _) = bound.accept().expect("accepts");
                let mut head = Vec::new();
                let mut chunk = [0u8; 256];
                while !head.windows(4).any(|part| part == b"\r\n\r\n") {
                    let read = stream.read(&mut chunk).expect("reads request");
                    if read == 0 {
                        break;
                    }
                    head.extend_from_slice(&chunk[..read]);
                }
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(reply.as_bytes()).expect("writes reply");
            }
        });
        let state = dir.join("state");
        let settings = OperaSettings {
            state_file: Some(state.clone()),
            dns_block_urls: vec![format!("http://127.0.0.1:{port}/list.txt")],
            timeout_secs: 5,
            health_secs: 0,
            verify: false,
            ..OperaSettings::default()
        };
        let lane = OperaOut::with_settings(settings, ferrox_core::tls::Anchors::from(Vec::new()))
            .expect("lane");
        lane.stop_health();
        assert_eq!(lane.maybe_refresh_blocklist(), 1);
        assert!(lane.policy().block.iter().any(|rule| rule == "one.example"));
        let cached = std::fs::read_to_string(dir.join("opera-blocklist.txt")).expect("cached");
        assert!(cached.contains("one.example"));
        lane.runtime.lock().expect("lock").next_block_refresh = 0;
        assert_eq!(lane.maybe_refresh_blocklist(), 1);
        server.join().expect("joins");
        let policy = lane.policy();
        assert!(!policy.block.iter().any(|rule| rule == "one.example"));
        assert!(policy.block.iter().any(|rule| rule == "two.example"));
        let cached = std::fs::read_to_string(dir.join("opera-blocklist.txt")).expect("cached");
        assert!(!cached.contains("one.example"));
        assert!(cached.contains("two.example"));
    }

    #[test]
    fn blocklist_partial_failure_merges_reachable_rules_without_pruning() {
        let dir = scratch("block-partial");
        let bound = std::net::TcpListener::bind("127.0.0.1:0").expect("binds");
        let port = bound.local_addr().expect("addr").port();
        let bad = std::net::TcpListener::bind("127.0.0.1:0").expect("binds");
        let bad_port = bad.local_addr().expect("addr").port();
        let server = std::thread::spawn(move || {
            let bodies = ["0.0.0.0 one.example\n", "0.0.0.0 two.example\n"];
            for body in bodies {
                let (mut stream, _) = bound.accept().expect("accepts");
                let mut head = Vec::new();
                let mut chunk = [0u8; 256];
                while !head.windows(4).any(|part| part == b"\r\n\r\n") {
                    let read = stream.read(&mut chunk).expect("reads request");
                    if read == 0 {
                        break;
                    }
                    head.extend_from_slice(&chunk[..read]);
                }
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(reply.as_bytes()).expect("writes reply");
            }
        });
        let bad_server = std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = bad.accept().expect("accepts");
                let mut chunk = [0u8; 256];
                let _ = stream.read(&mut chunk);
                stream
                    .write_all(b"HTTP/1.1 500 Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .expect("writes reply");
            }
        });
        let settings = OperaSettings {
            state_file: Some(dir.join("state")),
            dns_block_urls: vec![
                format!("http://127.0.0.1:{port}/list.txt"),
                format!("http://127.0.0.1:{bad_port}/missing.txt"),
            ],
            timeout_secs: 2,
            health_secs: 0,
            verify: false,
            ..OperaSettings::default()
        };
        let lane = OperaOut::with_settings(settings, ferrox_core::tls::Anchors::from(Vec::new()))
            .expect("lane");
        lane.stop_health();
        assert_eq!(lane.maybe_refresh_blocklist(), 1);
        assert!(lane.policy().block.iter().any(|rule| rule == "one.example"));
        lane.runtime.lock().expect("lock").next_block_refresh = 0;
        assert_eq!(lane.maybe_refresh_blocklist(), 1);
        server.join().expect("joins");
        bad_server.join().expect("joins");
        let policy = lane.policy();
        assert!(
            policy.block.iter().any(|rule| rule == "one.example"),
            "a partial failure keeps the previously cached rule"
        );
        assert!(policy.block.iter().any(|rule| rule == "two.example"));
        let cached = std::fs::read_to_string(dir.join("opera-blocklist.txt")).expect("cached");
        assert!(cached.contains("one.example"));
        assert!(cached.contains("two.example"));
    }

    #[test]
    fn settings_refuse_inconsistent_budgets_and_block_urls() {
        let mut settings = OperaSettings {
            upstream_tunnel: true,
            ..OperaSettings::default()
        };
        assert!(settings.validate().is_err());
        settings.upstream_tunnel = false;
        settings.socks_mode = "wat".to_owned();
        assert!(settings.validate().is_err());
        settings.socks_mode = "both".to_owned();
        settings.dns_block_urls = vec!["ftp://example.test/list".to_owned()];
        assert!(settings.validate().is_err());
        settings.dns_block_urls = vec!["https://example.test/list".to_owned()];
        settings.dns_block_refresh_secs = 0;
        assert!(settings.validate().is_err());
        settings.dns_block_refresh_secs = 60;
        settings.verify = true;
        settings.health_secs = 0;
        assert!(settings.validate().is_err());
        settings.health_secs = 60;
        assert!(settings.validate().is_ok());
    }

    #[test]
    fn cold_start_reuses_the_learned_fake_sni() {
        let dir = scratch("state-sni");
        let endpoint = Endpoint::from_discovery(
            "192.0.2.23".parse().expect("ip"),
            443,
            "EU",
            "eu5.sec-tunnel.com",
        );
        let mut session = opera::new_session().expect("session");
        session.register_device("dev-sni", "pw-sni");
        let state = State::from_session(
            &session,
            &endpoint,
            "EU",
            Some("edge.two"),
            now_secs() + 3600,
            Some("192.0.2.53"),
        );
        let path = dir.join("state");
        write_private_atomic(&path, &state.encode(&Feed::default())).expect("writes state");
        let settings = OperaSettings {
            state_file: Some(path),
            fake_sni: true,
            sni_hosts: vec!["edge.one".to_owned(), "edge.two".to_owned()],
            workers: 1,
            verify: false,
            health_secs: 0,
            ..OperaSettings::default()
        };
        let lane = OperaOut::with_settings(settings, ferrox_core::tls::Anchors::from(Vec::new()))
            .expect("lane");
        assert_eq!(
            lane.choose_sni(&endpoint),
            (false, Some("edge.two".to_owned()))
        );
    }

    #[test]
    fn repeated_open_does_not_rewrite_the_state_file() {
        let dir = scratch("state-dedup");
        let state_path = dir.join("state");
        let settings = OperaSettings {
            state_file: Some(state_path.clone()),
            workers: 1,
            health_secs: 0,
            verify: false,
            ..OperaSettings::default()
        };
        let lane = OperaOut::with_settings(settings, ferrox_core::tls::Anchors::from(Vec::new()))
            .expect("lane");
        let endpoint = Endpoint::from_discovery(
            "192.0.2.23".parse().expect("ip"),
            443,
            "EU",
            "eu5.sec-tunnel.com",
        );
        {
            let mut runtime = lane.runtime.lock().expect("lock");
            runtime.endpoints = Arc::new(vec![endpoint.clone()]);
            runtime.current = 0;
            runtime.prepared = true;
            runtime.state.assigned_hash.clear();
        }
        let generation = lane.runtime.lock().expect("lock").generation;
        lane.finish_open(&endpoint, 0, generation, false, None);
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            let first = std::fs::metadata(&state_path).expect("state exists").ino();
            lane.finish_open(&endpoint, 0, generation, false, None);
            let second = std::fs::metadata(&state_path).expect("state exists").ino();
            assert_eq!(first, second, "unchanged state skips the atomic rewrite");
        }
        #[cfg(not(unix))]
        {
            lane.finish_open(&endpoint, 0, generation, false, None);
        }
    }

    #[test]
    fn max_cycles_clears_prepared_and_rotates_after_failure() {
        let dir = scratch("cycles");
        let settings = OperaSettings {
            state_file: Some(dir.join("state")),
            max_cycles: 1,
            verify: false,
            health_secs: 0,
            ..OperaSettings::default()
        };
        let lane = OperaOut::with_settings(settings, ferrox_core::tls::Anchors::from(Vec::new()))
            .expect("lane");
        let first = Endpoint::from_discovery(
            "192.0.2.23".parse().unwrap(),
            443,
            "EU",
            "eu5.sec-tunnel.com",
        );
        let second = Endpoint::from_discovery(
            "192.0.2.24".parse().unwrap(),
            443,
            "AM",
            "am0.sec-tunnel.com",
        );
        {
            let mut runtime = lane.runtime.lock().expect("lock");
            runtime.endpoints = Arc::new(vec![first.clone(), second.clone()]);
            runtime.current = 0;
            runtime.prepared = true;
            runtime.generation = 7;
        }
        lane.rotate_after_failure();
        let runtime = lane.runtime.lock().expect("lock");
        assert_eq!(runtime.current, 1);
        assert_eq!(runtime.state.endpoint_name, second.name);
        assert!(!runtime.prepared, "max cycles forces a fresh prepare");
        assert_eq!(runtime.cycles, 0);
        assert_eq!(runtime.generation, 8);
        assert_eq!(runtime.verified_generation, 0);
        assert!(
            runtime
                .feed
                .entries
                .iter()
                .any(|entry| entry.endpoint == first.name)
        );
    }

    #[test]
    fn region_plan_maps_the_presets_and_countries() {
        let mut settings = OperaSettings::default();
        assert_eq!(region_plan(&settings), ("EU".to_owned(), None));
        settings.country = "us".to_owned();
        assert_eq!(
            region_plan(&settings),
            ("AM".to_owned(), Some("US".to_owned()))
        );
        settings.country = "JP".to_owned();
        assert_eq!(
            region_plan(&settings),
            ("AS".to_owned(), Some("JP".to_owned()))
        );
        settings.country = "uk".to_owned();
        assert_eq!(
            region_plan(&settings),
            ("EU".to_owned(), Some("GB".to_owned()))
        );
    }

    #[test]
    fn bypass_ir_matches_only_suffixes() {
        assert!(bypass_ir("example.ir:443"));
        assert!(!bypass_ir("notir:443"));
        assert!(!bypass_ir("ir.example.com:443"));
    }

    #[test]
    fn catalogue_is_the_bundled_fallback() {
        let all = catalogue();
        assert_eq!(all.len(), 9);
        assert!(
            all.iter()
                .any(|endpoint| endpoint.name == "as4.sec-tunnel.com")
        );
    }

    /// End to end cold start from a state file: no API call, no discovery, one warm TLS leg
    /// to a loopback `SurfEasy` edge that verifies the certificate against the real name while
    /// the hello omits SNI.
    #[test]
    fn probe_grace_window_opens_once_at_1200ms_from_the_first_success() {
        assert_eq!(PROBE_GRACE_MS, 1200);
        let (roots, server) = crate::foxy::loopback::minted_at(b"http/1.1", "eu5.sec-tunnel.com");
        let bound = std::net::TcpListener::bind("127.0.0.1:0").expect("binds");
        let port = bound.local_addr().expect("addr").port();
        let index = Arc::new(AtomicUsize::new(0));
        let server_thread = std::thread::spawn(move || {
            let mut handlers = Vec::new();
            for _ in 0..2 {
                let (stream, _) = bound.accept().expect("accepts");
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let server = server.clone();
                let at = index.fetch_add(1, Ordering::AcqRel);
                handlers.push(std::thread::spawn(move || {
                    let mut tls = ferrox_core::tls::RustlsServerProvider::accept(server, stream)
                        .expect("accepts tls");
                    tls.handshake().expect("handshakes");
                    let mut buf = [0u8; 4096];
                    let read = tls.read(&mut buf).expect("reads connect");
                    assert!(
                        String::from_utf8_lossy(&buf[..read]).starts_with("CONNECT "),
                        "{read}"
                    );
                    tls.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                        .expect("answers connect");
                    let read = tls.read(&mut buf).expect("reads probe");
                    assert!(
                        String::from_utf8_lossy(&buf[..read]).starts_with("GET "),
                        "{read}"
                    );
                    if at == 0 {
                        std::thread::sleep(Duration::from_millis(600));
                    }
                    tls.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                        .expect("answers probe");
                }));
            }
            for handler in handlers {
                handler.join().expect("handler");
            }
        });
        let settings = OperaSettings {
            workers: 2,
            probe_workers: 2,
            health_secs: 0,
            verify: false,
            no_sni: true,
            timeout_secs: 15,
            ..OperaSettings::default()
        };
        let lane = OperaOut::with_settings(settings, ferrox_core::tls::Anchors::from(roots))
            .expect("lane");
        let endpoint = Endpoint::from_discovery(
            "127.0.0.1".parse().expect("ip"),
            port,
            "EU",
            "eu5.sec-tunnel.com",
        );
        let (ranked, error) = lane.rank_endpoints(vec![endpoint.clone(), endpoint], "user:pass");
        assert!(error.is_none(), "{error:?}");
        assert_eq!(
            ranked.len(),
            2,
            "a probe answering 600 ms after the first success stays inside the single 1200 ms grace window"
        );
        server_thread.join().expect("joins");
    }

    #[test]
    fn override_proxy_address_dials_the_fixed_peer_and_keeps_logical_state() {
        let dir = scratch("override-open");
        let (roots, server) = crate::foxy::loopback::minted_at(b"http/1.1", "eu5.sec-tunnel.com");
        let bound = std::net::TcpListener::bind("127.0.0.1:0").expect("binds");
        let port = bound.local_addr().expect("addr").port();
        let server_thread = std::thread::spawn(move || {
            let (stream, _) = bound.accept().expect("accepts");
            let mut tls = ferrox_core::tls::RustlsServerProvider::accept(server, stream)
                .expect("accepts tls");
            tls.handshake().expect("handshakes");
            let mut buf = [0u8; 4096];
            let read = tls.read(&mut buf).expect("reads connect");
            let text = String::from_utf8_lossy(&buf[..read]);
            assert!(text.starts_with("CONNECT "), "{read}");
            tls.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .expect("answers connect");
            let read = tls.read(&mut buf).expect("reads tunnel");
            tls.write_all(&buf[..read]).expect("echoes");
        });
        let mut session = opera::new_session().expect("session");
        session.register_device("dev-override", "pw-override");
        let logical = Endpoint::from_discovery(
            "192.0.2.23".parse().expect("ip"),
            443,
            "EU",
            "eu5.sec-tunnel.com",
        );
        let state = State::from_session(
            &session,
            &logical,
            "EU",
            None,
            now_secs() + 3600,
            Some("192.0.2.53"),
        );
        let path = dir.join("state");
        write_private_atomic(&path, &state.encode(&Feed::default())).expect("writes state");
        let settings = OperaSettings {
            state_file: Some(path),
            override_proxy_address: Some(format!("127.0.0.1:{port}")),
            workers: 1,
            probe_workers: 1,
            health_secs: 0,
            verify: false,
            ..OperaSettings::default()
        };
        let lane = OperaOut::with_settings(settings, ferrox_core::tls::Anchors::from(roots))
            .expect("lane");
        assert!(
            lane.edges()
                .contains(&SocketAddr::from(([127, 0, 0, 1], port)))
        );
        let mut tunnel = lane.open("example.com:443").expect("opens");
        tunnel.write_all(b"hello").expect("writes");
        tunnel.flush().expect("flushes");
        let mut got = [0u8; 16];
        let read = tunnel.read(&mut got).expect("reads");
        assert_eq!(&got[..read], b"hello");
        server_thread.join().expect("joins");
        {
            let runtime = lane.runtime.lock().expect("lock");
            assert_eq!(runtime.state.endpoint_ip, "192.0.2.23");
            assert_eq!(runtime.state.endpoint_port, 443);
            assert_eq!(runtime.state.endpoint_name, "eu5.sec-tunnel.com");
            assert_eq!(runtime.endpoints[0].addr, logical.addr);
        }
    }

    #[test]
    fn bootstrap_specs_map_schemes_ports_and_paths() {
        assert_eq!(
            parse_bootstrap_spec("192.0.2.53").expect("bare"),
            ("udp", "192.0.2.53".to_owned(), 53, String::new())
        );
        assert_eq!(
            parse_bootstrap_spec("dns://192.0.2.53:5353").expect("dns"),
            ("udp", "192.0.2.53".to_owned(), 5353, String::new())
        );
        assert_eq!(
            parse_bootstrap_spec("tcp://192.0.2.53").expect("tcp"),
            ("tcp", "192.0.2.53".to_owned(), 53, String::new())
        );
        assert_eq!(
            parse_bootstrap_spec("http://192.0.2.1/custom").expect("http"),
            ("http", "192.0.2.1".to_owned(), 80, "/custom".to_owned())
        );
        assert_eq!(
            parse_bootstrap_spec("https://192.0.2.1").expect("https"),
            (
                "https",
                "192.0.2.1".to_owned(),
                443,
                "/dns-query".to_owned()
            )
        );
        assert_eq!(
            parse_bootstrap_spec("doh://[2001:db8::1111]/resolve").expect("doh"),
            (
                "https",
                "2001:db8::1111".to_owned(),
                443,
                "/resolve".to_owned()
            )
        );
        assert_eq!(
            parse_bootstrap_spec("tls://192.0.2.53").expect("tls"),
            ("dot", "192.0.2.53".to_owned(), 853, String::new())
        );
        assert_eq!(
            parse_bootstrap_spec("dot://[2001:db8::1001]:8853").expect("dot"),
            ("dot", "2001:db8::1001".to_owned(), 8853, String::new())
        );
        assert!(parse_bootstrap_spec("ftp://192.0.2.53").is_err());
        assert!(parse_bootstrap_spec("https://user@192.0.2.53/dns-query").is_err());
        assert!(parse_bootstrap_spec("192.0.2.53 bad").is_err());
        let resolver = bootstrap_resolver_from("192.0.2.53").expect("resolver");
        assert_eq!(resolver.ip, "192.0.2.53".parse::<IpAddr>().expect("ip"));
        assert_eq!(resolver.port, 53);
        assert!(matches!(resolver.scheme, BootstrapScheme::Udp));
        let lane = OperaOut::with_settings(
            OperaSettings {
                health_secs: 0,
                verify: false,
                ..OperaSettings::default()
            },
            ferrox_core::tls::Anchors::from(Vec::new()),
        )
        .expect("lane");
        let defaults = lane.bootstrap_resolvers();
        assert_eq!(defaults.len(), 4);
        assert_eq!(defaults[0].host, "cloudflare-dns.com");
        assert_eq!(defaults[0].path, "/dns-query");
        assert!(matches!(defaults[0].scheme, BootstrapScheme::Https));
        assert_eq!(defaults[2].host, "dns.google");
        assert_eq!(defaults[2].path, "/resolve");
        assert!(matches!(defaults[2].scheme, BootstrapScheme::Https));
    }

    #[test]
    fn blocklist_refresh_serializes_concurrent_callers() {
        let dir = scratch("block-concurrent");
        let bound = std::net::TcpListener::bind("127.0.0.1:0").expect("binds");
        let port = bound.local_addr().expect("addr").port();
        let hits = Arc::new(AtomicUsize::new(0));
        let server_hits = hits.clone();
        let server = std::thread::spawn(move || {
            let body = "0.0.0.0 one.example\n";
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let (mut first, _) = bound.accept().expect("accepts");
            first.set_nonblocking(false).expect("blocking");
            server_hits.fetch_add(1, Ordering::Relaxed);
            bound.set_nonblocking(true).expect("nonblocking");
            let deadline = Instant::now() + Duration::from_millis(250);
            while Instant::now() < deadline {
                match bound.accept() {
                    Ok((mut extra, _)) => {
                        extra.set_nonblocking(false).expect("blocking");
                        server_hits.fetch_add(1, Ordering::Relaxed);
                        let mut chunk = [0u8; 256];
                        let _ = extra.read(&mut chunk);
                        extra.write_all(reply.as_bytes()).expect("writes reply");
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => panic!("accept failed: {error}"),
                }
            }
            let mut chunk = [0u8; 256];
            let _ = first.read(&mut chunk);
            first.write_all(reply.as_bytes()).expect("writes reply");
        });
        let settings = OperaSettings {
            state_file: Some(dir.join("state")),
            dns_block_urls: vec![format!("http://127.0.0.1:{port}/list.txt")],
            dns_block_refresh_secs: 3600,
            timeout_secs: 5,
            health_secs: 0,
            verify: false,
            ..OperaSettings::default()
        };
        let lane = Arc::new(
            OperaOut::with_settings(settings, ferrox_core::tls::Anchors::from(Vec::new()))
                .expect("lane"),
        );
        lane.stop_health();
        let barrier = Arc::new(std::sync::Barrier::new(3));
        let callers: Vec<_> = (0..2)
            .map(|_| {
                let lane = lane.clone();
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    lane.maybe_refresh_blocklist()
                })
            })
            .collect();
        barrier.wait();
        let mut added: Vec<usize> = callers
            .into_iter()
            .map(|caller| caller.join().expect("caller joins"))
            .collect();
        server.join().expect("joins");
        added.sort_unstable();
        assert_eq!(added, vec![0, 1]);
        assert_eq!(hits.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn blocklist_failure_sets_the_retry_deadline_and_stop_skips_it() {
        let dir = scratch("block-retry");
        let closed = std::net::TcpListener::bind("127.0.0.1:0").expect("binds");
        let port = closed.local_addr().expect("addr").port();
        drop(closed);
        let settings = OperaSettings {
            state_file: Some(dir.join("state")),
            dns_block_urls: vec![format!("http://127.0.0.1:{port}/list.txt")],
            dns_block_refresh_secs: 30,
            timeout_secs: 2,
            health_secs: 0,
            verify: false,
            ..OperaSettings::default()
        };
        let lane = OperaOut::with_settings(settings, ferrox_core::tls::Anchors::from(Vec::new()))
            .expect("lane");
        lane.stop_health();
        let before = now_secs();
        assert_eq!(lane.maybe_refresh_blocklist(), 0);
        let retry_at = lane.runtime.lock().expect("lock").next_block_refresh;
        assert!(
            retry_at >= before + 29 && retry_at <= before + 31,
            "a refreshed block list retries after min(60, refresh) seconds: {retry_at} vs {before}"
        );
        let stop = AtomicBool::new(true);
        assert_eq!(lane.maybe_refresh_blocklist_until(Some(&stop)), 0);
        let lane_retry = lane.runtime.lock().expect("lock").next_block_refresh;
        assert_eq!(lane_retry, retry_at);
        assert!(matches!(lane.policy().block.as_slice(), []));
    }

    #[test]
    fn job_pool_survives_a_panicking_job_and_releases_live_workers() {
        let pool = Arc::new(JobPool::new(1));
        let state = Arc::clone(&pool.state);
        let (tx, rx) = mpsc::channel();
        let dead_tx = tx.clone();
        assert!(pool.submit(move || {
            let _ = dead_tx.send("first");
            panic!("intentional test panic");
        }));
        assert_eq!(
            rx.recv_timeout(Duration::from_secs(5)).expect("runs"),
            "first"
        );
        assert!(pool.submit(move || {
            let _ = tx.send("second");
        }));
        assert_eq!(
            rx.recv_timeout(Duration::from_secs(5))
                .expect("worker survives panic"),
            "second"
        );
        drop(pool);
        let deadline = Instant::now() + Duration::from_secs(5);
        while state.live.load(Ordering::Acquire) != 0 && Instant::now() < deadline {
            std::thread::yield_now();
        }
        assert_eq!(
            state.live.load(Ordering::Acquire),
            0,
            "worker slot is released"
        );
    }

    #[test]
    fn verify_and_udp_dns_honour_cancellation_before_any_dial() {
        let dir = scratch("cancel");
        let settings = OperaSettings {
            state_file: Some(dir.join("state")),
            health_secs: 0,
            verify: false,
            ..OperaSettings::default()
        };
        let lane = OperaOut::with_settings(settings, ferrox_core::tls::Anchors::from(Vec::new()))
            .expect("lane");
        let stop = AtomicBool::new(true);
        assert_eq!(
            lane.dns_over_tcp("192.0.2.53:53", b"query", Some(&stop))
                .expect_err("cancelled"),
            "opera UDP DNS cancelled"
        );
        assert_eq!(
            lane.verify_once_until("cp.cloudflare.com", "/generate_204", 80, false, Some(&stop))
                .expect_err("cancelled"),
            "opera: verify cancelled"
        );
    }

    #[test]
    fn cold_state_opens_through_an_edge_without_the_api() {
        let dir = scratch("cold-open");
        let (roots, server) = crate::foxy::loopback::minted_at(b"http/1.1", "eu5.sec-tunnel.com");
        let bound = std::net::TcpListener::bind("127.0.0.1:0").expect("binds");
        let port = bound.local_addr().expect("addr").port();
        let listener = crate::conn::Listener::Tcp(bound);
        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let log = Arc::clone(&seen);
        let server_thread = std::thread::spawn(move || {
            for _ in 0..2 {
                let (stream, _) = listener.accept().expect("accepts");
                let mut tls =
                    ferrox_core::tls::RustlsServerProvider::accept(server.clone(), stream)
                        .expect("accepts tls");
                tls.handshake().expect("handshakes");
                let mut buf = [0u8; 4096];
                let read = tls.read(&mut buf).expect("reads connect");
                let text = String::from_utf8_lossy(&buf[..read]).to_string();
                if text.starts_with("CONNECT ") {
                    let auth = text
                        .lines()
                        .find_map(|line| line.strip_prefix("Proxy-Authorization: "))
                        .unwrap_or_default()
                        .to_owned();
                    log.lock().expect("locks").push(auth);
                    tls.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                        .expect("answers");
                    let mut payload = [0u8; 64];
                    let got = tls.read(&mut payload).expect("reads tunnel");
                    tls.write_all(&payload[..got]).expect("echoes");
                    break;
                }
            }
        });
        let mut session = opera::new_session().expect("session");
        session.register_device("dev-cold", "pw-cold");
        let endpoint = Endpoint::from_discovery(
            "127.0.0.1".parse().unwrap(),
            port,
            "EU",
            "eu5.sec-tunnel.com",
        );
        let state = State::from_session(
            &session,
            &endpoint,
            "EU",
            None,
            now_secs() + 3600,
            Some("192.0.2.53"),
        );
        let path = dir.join("state");
        write_private_atomic(&path, &state.encode(&Feed::default())).expect("writes state");
        let settings = OperaSettings {
            state_file: Some(path),
            workers: 2,
            probe_workers: 2,
            ..OperaSettings::default()
        };
        let lane = OperaOut::with_settings(settings, ferrox_core::tls::Anchors::from(roots))
            .expect("lane");
        let mut tunnel = lane.open("example.com:443").expect("opens");
        tunnel.write_all(b"hello").expect("writes");
        tunnel.flush().expect("flushes");
        let mut got = [0u8; 16];
        let read = tunnel.read(&mut got).expect("reads");
        assert_eq!(&got[..read], b"hello");
        server_thread.join().expect("joins");
        let seen = seen.lock().expect("locks");
        assert_eq!(seen.len(), 1, "{seen:?}");
        cmd_assert_auth(&seen[0], &session.assigned_hash, "pw-cold");
    }

    fn cmd_assert_auth(header: &str, user: &str, password: &str) {
        let want = basic_credential(user, password);
        assert!(header.starts_with("Basic "), "{header}");
        assert_eq!(
            header.strip_prefix("Basic "),
            Some(want.as_str()),
            "{header}"
        );
    }

    #[test]
    fn fetch_http_text_follows_redirects_and_keeps_the_query() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("binds");
        let addr = listener.local_addr().expect("addr");
        let server = std::thread::spawn(move || {
            let (mut first, _) = listener.accept().expect("accepts");
            let mut buf = [0u8; 4096];
            let n = first.read(&mut buf).expect("reads");
            let request = String::from_utf8_lossy(&buf[..n]);
            assert!(
                request.starts_with("GET /start?x=1 HTTP/1.1\r\n"),
                "{request}"
            );
            first
                .write_all(
                    b"HTTP/1.1 302 Found\r\nLocation: /final?x=2\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .expect("redirects");
            let (mut second, _) = listener.accept().expect("accepts");
            let n = second.read(&mut buf).expect("reads");
            let request = String::from_utf8_lossy(&buf[..n]);
            assert!(
                request.starts_with("GET /final?x=2 HTTP/1.1\r\n"),
                "{request}"
            );
            second
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
                )
                .expect("answers");
        });
        let body = fetch_http_text(
            &format!("http://{addr}/start?x=1"),
            &ferrox_core::tls::Anchors::from(Vec::new()),
            None,
            "test-agent",
            Duration::from_secs(5),
        )
        .expect("fetches");
        assert_eq!(body, "hello");
        server.join().expect("joins");
    }

    #[test]
    fn fetch_http_text_reports_the_parse_reason_on_a_refusal() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("binds");
        let addr = listener.local_addr().expect("addr");
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accepts");
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf);
            stream
                .write_all(b"HTTP/1.1 418 I'm a teapot\r\nContent-Length: 0\r\n\r\n")
                .expect("answers");
        });
        let error = fetch_http_text(
            &format!("http://{addr}/"),
            &ferrox_core::tls::Anchors::from(Vec::new()),
            None,
            "test-agent",
            Duration::from_secs(5),
        )
        .expect_err("refused");
        assert_eq!(error, "unexpected status 418 I'm a teapot");
        server.join().expect("joins");
    }

    #[test]
    fn freeproxy_fetch_pages_dedupes_and_writes_0644() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("binds");
        let addr = listener.local_addr().expect("addr");
        let pages = vec![
            b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n<tr data-ip=\"OTMuMTg0LjIxNi4zNA==\" data-port=\"ODA4MA==\"></tr>".to_vec(),
            b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n<tr data-ip=\"OTMuMTg0LjIxNi4zNA==\" data-port=\"ODA4MA==\"></tr><tr data-ip=\"OTMuMTg0LjIxNi4zNQ==\" data-port=\"ODQ0Mw==\"></tr>".to_vec(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
        ];
        let server = std::thread::spawn(move || {
            for (index, response) in pages.into_iter().enumerate() {
                let (mut stream, _) = listener.accept().expect("accepts");
                let mut buf = [0u8; 4096];
                let read = stream.read(&mut buf).expect("reads");
                let request = String::from_utf8_lossy(&buf[..read]);
                let path = match index {
                    0 => "GET /list HTTP/1.1\r\n",
                    1 => "GET /list?page=2 HTTP/1.1\r\n",
                    _ => "GET /list?page=3 HTTP/1.1\r\n",
                };
                assert!(request.starts_with(path), "{request}");
                assert!(
                    request.contains("User-Agent: opera-proxy freeproxy fetcher/1.0\r\n"),
                    "{request}"
                );
                stream.write_all(&response).expect("answers");
            }
        });
        let dir = scratch("freeproxy");
        let out = dir.join("proxies.txt");
        let count =
            fetch_freeproxy_to_file(&format!("http://{addr}/list"), &out, 5).expect("fetches");
        assert_eq!(count, 2);
        assert_eq!(
            std::fs::read_to_string(&out).expect("reads"),
            "93.184.216.34:8080\n93.184.216.35:8443\n"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(
                std::fs::metadata(&out)
                    .expect("metadata")
                    .permissions()
                    .mode()
                    & 0o777,
                0o644
            );
        }
        server.join().expect("joins");
    }

    #[test]
    fn bind_address_accepts_ports_and_ipv6_forms() {
        for good in [
            "127.0.0.1",
            "127.0.0.1:1080",
            "localhost",
            "localhost:1080",
            "::1",
            "[::1]",
            "[::1]:1080",
        ] {
            assert!(valid_bind_address(good), "{good}");
        }
        for bad in [
            "",
            "localhost/path",
            "host name",
            "bad:port",
            "127.0.0.1:99999",
        ] {
            assert!(!valid_bind_address(bad), "{bad}");
        }
    }

    #[test]
    fn candidate_geo_maps_presets_and_countries() {
        assert_eq!(candidate_requested_geo(""), "EU");
        assert_eq!(candidate_requested_geo("auto"), "EU");
        assert_eq!(candidate_requested_geo("europe"), "EU");
        assert_eq!(candidate_requested_geo("americas"), "AM");
        assert_eq!(candidate_requested_geo("AS"), "AS");
        assert_eq!(candidate_requested_geo("jp"), "JP");
    }

    #[test]
    fn discovery_entries_split_ports_and_honour_the_blacklist() {
        let document = crate::json::parse(
            r#"{"ips":[
                {"ip":"192.0.2.1","host":"eu1.example","ports":[443,8443],"geo":{"country_code":"de","country":"Germany"}},
                {"ip":"192.0.2.2","ports":[]},
                {"ip":"bad"}
            ]}"#,
        )
        .expect("json");
        let items = document.get("ips").and_then(Json::as_arr).expect("items");
        let entries = parse_discovery_entries(items, "EU");
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].address(), "192.0.2.1:443");
        assert_eq!(entries[1].address(), "192.0.2.1:8443");
        assert_eq!(entries[1].cc, "DE");
        assert_eq!(entries[2].address(), "192.0.2.2:443");
        assert_eq!(entries[2].cc, "EU");
        let blacklist = opera::parse_proxy_blacklist("192.0.2.1:8443\n");
        let mut found = Vec::new();
        append_discovery_endpoints(&blacklist, items, "AS", &mut found);
        assert!(
            found
                .iter()
                .all(|endpoint| endpoint.addr.to_string() != "192.0.2.1:8443")
        );
        assert!(
            found
                .iter()
                .any(|endpoint| endpoint.addr.to_string() == "192.0.2.2:443")
        );
    }

    #[test]
    fn live_discovery_is_not_polluted_by_the_bundled_catalogue() {
        let live = Endpoint::from_discovery(
            "192.0.2.40".parse().unwrap(),
            443,
            "AM",
            "am0.sec-tunnel.com",
        );
        let by_geo = vec![
            ("EU".to_owned(), Vec::new(), None),
            ("AM".to_owned(), vec![live.clone()], None),
        ];
        let ordered = assemble_discovered(&by_geo, &[], "EU", None, false, &[]);
        assert_eq!(ordered, vec![live.clone()]);
        let empty: Vec<(String, Vec<Endpoint>, Option<String>)> =
            vec![("EU".to_owned(), Vec::new(), Some("failed".to_owned()))];
        let fallback = assemble_discovered(&empty, &[], "EU", None, false, &[]);
        assert_eq!(fallback, catalogue());
        assert!(wanted_cc_settled(std::slice::from_ref(&live), 0, "EU"));
        let eu = Endpoint::from_discovery(
            "192.0.2.41".parse().unwrap(),
            443,
            "EU",
            "eu0.sec-tunnel.com",
        );
        assert!(!wanted_cc_settled(&[live, eu.clone()], 0, "EU"));
        assert!(wanted_cc_settled(&[eu], 0, "EU"));
        assert_eq!(
            verify_targets("cp.cloudflare.com", "/generate_204", 80, false),
            vec![
                (
                    "cp.cloudflare.com".to_owned(),
                    "/generate_204".to_owned(),
                    80,
                    false
                ),
                (
                    "connectivitycheck.gstatic.com".to_owned(),
                    "/generate_204".to_owned(),
                    80,
                    false
                ),
            ]
        );
        assert!(http_head_is_answer("HTTP/1.1 403 Forbidden\r\n\r\n"));
        assert!(http_head_is_answer("HTTP/1.1 204 No Content\r\n\r\n"));
        assert!(!http_head_is_answer("SSH-2.0-OpenSSH\r\n"));
    }

    #[test]
    fn discovery_queries_the_wanted_geo_even_when_geo_list_omits_it() {
        let mut listed = vec![
            ("AM".to_owned(), "Americas".to_owned()),
            ("AS".to_owned(), "Asia".to_owned()),
        ];
        ensure_discovery_geo(&mut listed, "EU");
        assert_eq!(
            listed,
            vec![
                ("EU".to_owned(), String::new()),
                ("AM".to_owned(), "Americas".to_owned()),
                ("AS".to_owned(), "Asia".to_owned()),
            ]
        );
        ensure_discovery_geo(&mut listed, "EU");
        assert_eq!(listed.len(), 3);
        let mut present = vec![
            ("AM".to_owned(), String::new()),
            ("eu".to_owned(), String::new()),
        ];
        ensure_discovery_geo(&mut present, "EU");
        assert_eq!(
            present,
            vec![
                ("eu".to_owned(), String::new()),
                ("AM".to_owned(), String::new()),
            ]
        );
        let mut wide: Vec<(String, String)> = (0..10)
            .map(|index| (format!("G{index}"), String::new()))
            .collect();
        ensure_discovery_geo(&mut wide, "EU");
        assert_eq!(wide.len(), 8);
        assert_eq!(wide[0].0, "EU");
        assert_eq!(wide[7].0, "G6");
        let mut everything = vec![("AM".to_owned(), String::new())];
        ensure_discovery_geo(&mut everything, "");
        assert_eq!(everything, vec![("AM".to_owned(), String::new())]);
    }

    #[test]
    fn status_helpers_prefer_the_reason_and_fall_back() {
        assert_eq!(
            unexpected_status(404, "Not Found"),
            "unexpected status 404 Not Found"
        );
        assert_eq!(
            unexpected_status(404, "  "),
            "unexpected status 404 Not Found"
        );
        assert_eq!(
            unexpected_status(418, ""),
            "unexpected status 418 I'm a teapot"
        );
        assert_eq!(unexpected_status(499, ""), "unexpected status 499");
    }

    #[test]
    fn api_proxy_candidates_load_from_file_with_explicit_first_and_deduped() {
        let dir = scratch("api-candidates");
        let path = dir.join("list.txt");
        std::fs::write(&path, "http://host.example:9000\nhttp://a.example:8080\n").expect("writes");
        let settings = OperaSettings {
            api_proxy_file: Some(path),
            api_proxy: Some("host.example:9000".to_owned()),
            health_secs: 0,
            verify: false,
            ..OperaSettings::default()
        };
        let lane = OperaOut::with_settings(settings, ferrox_core::tls::Anchors::from(Vec::new()))
            .expect("lane");
        let candidates = lane.load_api_proxy_candidates().expect("candidates");
        assert_eq!(
            candidates,
            [
                crate::foxy::upstream_proxy_with_auth("http://host.example:9000").unwrap(),
                crate::foxy::upstream_proxy_with_auth("http://a.example:8080").unwrap(),
            ]
        );
        assert!(candidates[0].http());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn fake_sni_host_override_and_bypass_patterns_reach_the_lane() {
        let settings = OperaSettings {
            fake_sni: true,
            fake_sni_host: Some("override.example".to_owned()),
            proxy_bypass: vec!["api.example, *.local".to_owned()],
            health_secs: 0,
            verify: false,
            ..OperaSettings::default()
        };
        let lane = OperaOut::with_settings(settings, ferrox_core::tls::Anchors::from(Vec::new()))
            .expect("lane");
        let endpoint = Endpoint::from_discovery(
            "192.0.2.23".parse().unwrap(),
            443,
            "EU",
            "eu5.sec-tunnel.com",
        );
        assert_eq!(
            lane.choose_sni(&endpoint),
            (false, Some("override.example".to_owned()))
        );
        assert!(lane.bypasses("api.example:443"));
        assert!(lane.bypasses("host.local:443"));
        assert!(!lane.bypasses("eu5.sec-tunnel.com:443"));
    }

    #[test]
    fn fetch_http_text_reads_an_https_body_through_a_trusted_edge() {
        let (roots, server) = crate::foxy::loopback::minted_at(b"http/1.1", "localhost");
        let roots: ferrox_core::tls::Anchors = roots.into();
        let bound = std::net::TcpListener::bind("127.0.0.1:0").expect("binds");
        let port = bound.local_addr().expect("addr").port();
        let listener = crate::conn::Listener::Tcp(bound);
        let edge = std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accepts");
            let mut tls = ferrox_core::tls::RustlsServerProvider::accept(server, stream)
                .expect("accepts tls");
            tls.handshake().expect("handshakes");
            let mut head = Vec::new();
            let mut buf = [0u8; 512];
            while !head.windows(4).any(|part| part == b"\r\n\r\n") {
                let read = tls.read(&mut buf).expect("reads");
                if read == 0 {
                    break;
                }
                head.extend_from_slice(&buf[..read]);
            }
            let text = String::from_utf8_lossy(&head);
            assert!(text.starts_with("GET /list HTTP/1.1\r\n"), "{text}");
            assert!(text.contains("User-Agent: test-agent\r\n"), "{text}");
            tls.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nproxies",
            )
            .expect("writes");
        });
        let body = fetch_http_text(
            &format!("https://localhost:{port}/list"),
            &roots,
            None,
            "test-agent",
            Duration::from_secs(5),
        )
        .expect("fetches");
        assert_eq!(body, "proxies");
        edge.join().expect("joins");
    }

    #[test]
    fn fetch_http_text_refuses_a_redirect_to_another_local_authority() {
        let target = std::net::TcpListener::bind("127.0.0.1:0").expect("binds");
        let target_port = target.local_addr().expect("addr").port();
        let bound = std::net::TcpListener::bind("127.0.0.1:0").expect("binds");
        let port = bound.local_addr().expect("addr").port();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = bound.accept().expect("accepts");
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf).expect("reads");
            let reply = format!(
                "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{target_port}/secret\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            stream.write_all(reply.as_bytes()).expect("writes");
        });
        let error = fetch_http_text(
            &format!("http://127.0.0.1:{port}/start"),
            &ferrox_core::tls::Anchors::from(Vec::new()),
            None,
            "test-agent",
            Duration::from_secs(5),
        )
        .expect_err("refused");
        assert_eq!(error, "refuses a redirect to a local address");
        server.join().expect("joins");
        drop(target);
    }
    #[test]
    fn probe_requires_204_while_verify_accepts_any_http_head() {
        assert!(http_status_is("HTTP/1.1 204 No Content\r\n", 204));
        assert!(!http_status_is("HTTP/1.1 200 OK\r\n", 204));
        assert!(!http_status_is("HTTP/1.1 503\r\n", 204));
        assert!(http_head_is_answer("HTTP/1.1 200 OK\r\n"));
        assert!(http_head_is_answer("HTTP/1.1 503 Unavailable\r\n"));
        assert!(http_head_is_answer("HTTP/1.0 404\r\n"));
        assert!(!http_head_is_answer("SSH-2.0"));
        assert_eq!(
            verify_targets("edge.example", "/probe", 8443, true),
            vec![
                ("edge.example".to_owned(), "/probe".to_owned(), 8443, true),
                (
                    "cp.cloudflare.com".to_owned(),
                    "/generate_204".to_owned(),
                    80,
                    false
                ),
                (
                    "connectivitycheck.gstatic.com".to_owned(),
                    "/generate_204".to_owned(),
                    80,
                    false
                ),
            ]
        );
        let duplicate = verify_targets("cp.cloudflare.com", "/custom", 8080, false);
        assert_eq!(duplicate.len(), 2);
        assert_eq!(
            duplicate[0],
            (
                "cp.cloudflare.com".to_owned(),
                "/custom".to_owned(),
                8080,
                false
            )
        );
        assert_eq!(duplicate[1].2, 80);
    }

    fn https_state_lane(
        dir: &std::path::Path,
        port: u16,
        roots: ferrox_core::tls::Anchors,
        test_url: &str,
    ) -> OperaOut {
        let mut session = opera::new_session().expect("session");
        session.register_device("dev-https", "pw-https");
        let endpoint = Endpoint::from_discovery(
            "127.0.0.1".parse().expect("ip"),
            port,
            "EU",
            "eu5.sec-tunnel.com",
        );
        let state = State::from_session(
            &session,
            &endpoint,
            "EU",
            None,
            now_secs() + 3600,
            Some("192.0.2.53"),
        );
        let path = dir.join("state");
        write_private_atomic(&path, &state.encode(&Feed::default())).expect("writes state");
        let settings = OperaSettings {
            state_file: Some(path),
            verify: false,
            health_secs: 0,
            timeout_secs: 5,
            test_url: test_url.to_owned(),
            workers: 1,
            probe_workers: 1,
            no_sni: true,
            ..OperaSettings::default()
        };
        OperaOut::with_settings(settings, roots).expect("lane")
    }

    fn read_http_head(stream: &mut impl std::io::Read) -> Vec<u8> {
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            let got = stream.read(&mut byte).expect("reads a head");
            assert!(got > 0, "a head ended before its blank line");
            head.push(byte[0]);
        }
        head
    }

    #[test]
    fn https_probe_wraps_the_tunnel_in_tls_and_reads_a_fragmented_status_line() {
        let dir = scratch("https-probe");
        let (edge_roots, edge_server) =
            crate::foxy::loopback::minted_at(b"http/1.1", "eu5.sec-tunnel.com");
        let (target_roots, target_server) =
            crate::foxy::loopback::minted_at(b"http/1.1", "localhost");
        let mut roots = edge_roots;
        roots.extend(target_roots);
        let bound = std::net::TcpListener::bind("127.0.0.1:0").expect("binds");
        let port = bound.local_addr().expect("addr").port();
        let server = std::thread::spawn(move || {
            let (stream, _) = bound.accept().expect("accepts");
            let mut outer = ferrox_core::tls::RustlsServerProvider::accept(edge_server, stream)
                .expect("accepts edge tls");
            outer.handshake().expect("edge handshakes");
            let head = read_http_head(&mut outer);
            let text = String::from_utf8_lossy(&head);
            assert!(text.starts_with("CONNECT localhost:443 "), "{text}");
            outer
                .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .expect("answers connect");
            let mut inner = ferrox_core::tls::RustlsServerProvider::accept(target_server, outer)
                .expect("accepts inner tls");
            inner.handshake().expect("inner handshakes");
            let request = read_http_head(&mut inner);
            let request = String::from_utf8_lossy(&request);
            assert!(request.starts_with("GET /probe HTTP/1.1\r\n"), "{request}");
            assert!(request.contains("\r\nHost: localhost:443\r\n"), "{request}");
            for piece in [
                &b"HTTP/1.1 20"[..],
                &b"4 No Content\r\n"[..],
                &b"Content-Length: 0\r\nConnection: close\r\n\r\n"[..],
            ] {
                inner.write_all(piece).expect("writes a fragment");
                inner.flush().expect("flushes");
                std::thread::sleep(Duration::from_millis(20));
            }
        });
        let lane = https_state_lane(
            &dir,
            port,
            ferrox_core::tls::Anchors::from(roots),
            "https://localhost/probe",
        );
        let endpoint = Endpoint::from_discovery(
            "127.0.0.1".parse().expect("ip"),
            port,
            "EU",
            "eu5.sec-tunnel.com",
        );
        lane.probe_endpoint(&endpoint, "user:pass")
            .expect("an https probe verifies its own TLS and accepts a split status line");
        server.join().expect("joins");
    }

    #[test]
    fn https_verify_uses_tls_and_accepts_a_fragmented_status_line() {
        let dir = scratch("https-verify");
        let (edge_roots, edge_server) =
            crate::foxy::loopback::minted_at(b"http/1.1", "eu5.sec-tunnel.com");
        let (target_roots, target_server) =
            crate::foxy::loopback::minted_at(b"http/1.1", "localhost");
        let mut roots = edge_roots;
        roots.extend(target_roots);
        let bound = std::net::TcpListener::bind("127.0.0.1:0").expect("binds");
        let port = bound.local_addr().expect("addr").port();
        let server = std::thread::spawn(move || {
            let (stream, _) = bound.accept().expect("accepts");
            let mut outer = ferrox_core::tls::RustlsServerProvider::accept(edge_server, stream)
                .expect("accepts edge tls");
            outer.handshake().expect("edge handshakes");
            let head = read_http_head(&mut outer);
            let text = String::from_utf8_lossy(&head);
            assert!(text.starts_with("CONNECT localhost:443 "), "{text}");
            outer
                .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .expect("answers connect");
            let mut inner = ferrox_core::tls::RustlsServerProvider::accept(target_server, outer)
                .expect("accepts inner tls");
            inner.handshake().expect("inner handshakes");
            let request = read_http_head(&mut inner);
            let request = String::from_utf8_lossy(&request);
            assert!(request.starts_with("GET /probe HTTP/1.1\r\n"), "{request}");
            for piece in [
                &b"HTTP/1.1 20"[..],
                &b"4 No Content\r\n"[..],
                &b"Content-Length: 0\r\nConnection: close\r\n\r\n"[..],
            ] {
                inner.write_all(piece).expect("writes a fragment");
                inner.flush().expect("flushes");
                std::thread::sleep(Duration::from_millis(20));
            }
        });
        let lane = https_state_lane(
            &dir,
            port,
            ferrox_core::tls::Anchors::from(roots),
            "https://localhost/probe",
        );
        lane.verify_once_until("localhost", "/probe", 443, true, None)
            .expect("an https verify handshakes inside the tunnel and accepts a split status");
        server.join().expect("joins");
    }

    #[test]
    fn https_verify_refuses_a_mismatched_target_certificate() {
        let dir = scratch("https-mismatch");
        let (edge_roots, edge_server) =
            crate::foxy::loopback::minted_at(b"http/1.1", "eu5.sec-tunnel.com");
        let (wrong_roots, wrong_server) =
            crate::foxy::loopback::minted_at(b"http/1.1", "wrong.example");
        let mut roots = edge_roots;
        roots.extend(wrong_roots);
        let bound = std::net::TcpListener::bind("127.0.0.1:0").expect("binds");
        let port = bound.local_addr().expect("addr").port();
        let server = std::thread::spawn(move || {
            let (stream, _) = bound.accept().expect("accepts");
            let mut outer = ferrox_core::tls::RustlsServerProvider::accept(edge_server, stream)
                .expect("accepts edge tls");
            outer.handshake().expect("edge handshakes");
            let _ = read_http_head(&mut outer);
            outer
                .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .expect("answers connect");
            let mut inner = ferrox_core::tls::RustlsServerProvider::accept(wrong_server, outer)
                .expect("accepts inner tls");
            assert!(
                inner.handshake().is_err(),
                "the client refuses the wrong certificate name"
            );
        });
        let lane = https_state_lane(
            &dir,
            port,
            ferrox_core::tls::Anchors::from(roots),
            "https://localhost/probe",
        );
        let tunnel = lane
            .open_inner("localhost:443", false)
            .expect("opens a tunnel");
        let started = Instant::now();
        let error = TestStream::open(
            tunnel,
            "localhost",
            true,
            &lane.roots,
            Instant::now() + Duration::from_secs(5),
        )
        .err()
        .expect("a wrong target certificate is refused");
        assert!(error.contains("opera test TLS"), "{error}");
        assert!(
            started.elapsed() < Duration::from_secs(4),
            "the refusal ends at the handshake, not at the deadline: {:?}",
            started.elapsed()
        );
        server.join().expect("joins");
    }

    #[test]
    fn parse_test_url_handles_ports_ipv6_and_rejects_bad_authorities() {
        assert_eq!(
            parse_test_url("cp.cloudflare.com"),
            Some((
                "cp.cloudflare.com".to_owned(),
                "/generate_204".to_owned(),
                80,
                false
            ))
        );
        assert_eq!(
            parse_test_url("http://example.com:8080/check?x=1"),
            Some((
                "example.com".to_owned(),
                "/check?x=1".to_owned(),
                8080,
                false
            ))
        );
        assert_eq!(
            parse_test_url("https://example.com"),
            Some((
                "example.com".to_owned(),
                "/generate_204".to_owned(),
                443,
                true
            ))
        );
        assert_eq!(
            parse_test_url("https://[2001:db8::1]:8443/p"),
            Some(("2001:db8::1".to_owned(), "/p".to_owned(), 8443, true))
        );
        assert_eq!(
            parse_test_url("http://[2001:db8::1]/p"),
            Some(("2001:db8::1".to_owned(), "/p".to_owned(), 80, false))
        );
        for bad in [
            "",
            "http://user@example.com/p",
            "http://example.com:0/",
            "example.com:99999",
            "bad host",
            "http://[2001:db8::1/p",
            "http://[not-v6]:80/p",
        ] {
            assert!(parse_test_url(bad).is_none(), "{bad}");
        }
        assert_eq!(host_header_for("2001:db8::1", 443), "[2001:db8::1]:443");
        assert_eq!(host_header_for("2001:db8::1", 80), "[2001:db8::1]");
        assert_eq!(host_header_for("example.com", 80), "example.com");
        assert_eq!(host_header_for("example.com", 443), "example.com:443");
        assert_eq!(host_target("2001:db8::1", 443), "[2001:db8::1]:443");
        assert_eq!(host_target("example.com", 80), "example.com:80");
    }

    #[test]
    fn dns_query_name_encoding_rejects_malformed_names() {
        let wire = build_dns_a_query("example.com").expect("query");
        assert_eq!(wire[12], 7);
        assert_eq!(&wire[13..20], b"example");
        assert_eq!(wire[20], 3);
        assert_eq!(wire[24], 0);
        assert!(build_dns_a_query("example.com.").is_some());
        for bad in [
            "",
            ".",
            "..",
            "a..b",
            ".example",
            "example..",
            "label-is-far-too-long-to-fit-in-a-single-dns-label-which-is-sixty-three-bytes.com",
        ] {
            assert!(build_dns_a_query(bad).is_none(), "{bad}");
        }
        let long_name = (0..40).map(|_| "abcdefghij").collect::<Vec<_>>().join(".");
        assert!(long_name.len() > 255);
        assert!(build_dns_a_query(&long_name).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn atomic_write_keeps_an_existing_parent_mode_and_locks_a_new_one() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = scratch("atomic-parent");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755))
            .expect("chmod parent");
        let target = dir.join("file");
        write_atomic_mode(&target, "ok", 0o644).expect("writes");
        let mode = std::fs::metadata(&dir)
            .expect("parent")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o755, "an existing parent keeps its mode");
        let nested = dir.join("new").join("file");
        write_atomic_mode(&nested, "ok", 0o600).expect("writes nested");
        let nested_mode = std::fs::metadata(dir.join("new"))
            .expect("new parent")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(nested_mode, 0o700, "a new parent is private");
    }

    #[test]
    fn freeproxy_fetch_stops_when_a_page_adds_nothing_new() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("binds");
        let addr = listener.local_addr().expect("addr");
        let server = std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().expect("accepts");
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf).expect("reads");
                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n<tr data-ip=\"OTMuMTg0LjIxNi4zNA==\" data-port=\"ODA4MA==\"></tr>",
                    )
                    .expect("answers");
            }
        });
        let dir = scratch("freeproxy-repeat");
        let out = dir.join("proxies.txt");
        let count = fetch_freeproxy_to_file(&format!("http://{addr}/list"), &out, 5)
            .expect("repeated page stops");
        assert_eq!(count, 1);
        server.join().expect("joins");
    }

    #[test]
    fn catalogue_fallback_honours_country_filters() {
        let eu = assemble_discovered(&[], &[], "EU", Some("EU"), false, &[]);
        assert!(matches!(eu.as_slice(), [_head, ..]));
        assert!(eu.iter().all(|endpoint| endpoint.cc == "EU"));
        let us = assemble_discovered(&[], &[], "AM", Some("US"), true, &["US".to_owned()]);
        assert!(us.is_empty(), "no catalogue row is US");
        let jp = assemble_discovered(&[], &[], "AS", Some("JP"), true, &["JP".to_owned()]);
        assert!(jp.is_empty(), "no catalogue row is JP");
    }

    #[test]
    fn saved_state_matching_distinguishes_regions_and_countries() {
        let mut settings = OperaSettings::default();
        let mut state = State {
            cc: "DE".to_owned(),
            region: "EU".to_owned(),
            ..State::default()
        };
        assert!(saved_state_matches(&settings, &state));
        state.cc = "US".to_owned();
        state.region = "AM".to_owned();
        assert!(!saved_state_matches(&settings, &state));
        settings.country = "de".to_owned();
        state.cc = "US".to_owned();
        state.region = "EU".to_owned();
        assert!(!saved_state_matches(&settings, &state));
        state.cc = "DE".to_owned();
        assert!(saved_state_matches(&settings, &state));
        settings.country = "us".to_owned();
        state.cc = "DE".to_owned();
        state.region = "AM".to_owned();
        assert!(!saved_state_matches(&settings, &state));
        state.cc = "US".to_owned();
        assert!(saved_state_matches(&settings, &state));
    }

    #[test]
    fn block_hits_count_the_matching_rule_not_the_query_name() {
        let dir = scratch("block-rule-hit");
        let settings = OperaSettings {
            state_file: Some(dir.join("state")),
            dns_block: vec!["ads.example".to_owned()],
            health_secs: 0,
            verify: false,
            ..OperaSettings::default()
        };
        let lane = OperaOut::with_settings(settings, ferrox_core::tls::Anchors::from(Vec::new()))
            .expect("lane");
        let query = |name: &str| {
            let mut out = vec![0u8; 12];
            out[2] = 1;
            out[5] = 1;
            for label in name.split('.') {
                out.push(label.len() as u8);
                out.extend_from_slice(label.as_bytes());
            }
            out.push(0);
            out.extend_from_slice(&[0, 1, 0, 1]);
            out
        };
        assert!(lane.filter_dns(&query("a.ads.example")).is_some());
        assert!(lane.filter_dns(&query("b.ads.example")).is_some());
        assert_eq!(lane.block_hits(), vec![("ads.example".to_owned(), 2)]);
    }

    #[test]
    fn health_delay_parks_to_doh_expiry_and_wakes_for_the_sweep() {
        let hour = Duration::from_secs(3600);
        assert_eq!(health_delay(None, Duration::ZERO, None, None), hour);
        assert_eq!(
            health_delay(None, Duration::ZERO, Some(Duration::from_secs(5)), None),
            Duration::from_secs(5)
        );
        assert_eq!(
            health_delay(None, Duration::ZERO, Some(Duration::ZERO), None),
            Duration::from_millis(1)
        );
        assert_eq!(
            health_delay(
                Some(Duration::from_secs(60)),
                Duration::from_secs(10),
                None,
                None
            ),
            Duration::from_secs(50)
        );
        assert_eq!(
            health_delay(
                Some(Duration::from_secs(60)),
                Duration::from_secs(70),
                None,
                None
            ),
            Duration::from_millis(1)
        );
        assert_eq!(
            health_delay(None, Duration::ZERO, None, Some(7)),
            Duration::from_secs(7)
        );
    }

    #[test]
    fn health_thread_stops_promptly_when_health_checks_are_disabled() {
        let dir = scratch("health-stop");
        let settings = OperaSettings {
            state_file: Some(dir.join("state")),
            health_secs: 0,
            verify: false,
            ..OperaSettings::default()
        };
        let lane = OperaOut::with_settings(settings, ferrox_core::tls::Anchors::from(Vec::new()))
            .expect("lane");
        let started = Instant::now();
        drop(lane);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "dropping the lane unparks and joins the health thread"
        );
    }
}

#[cfg(test)]
mod audit_regression_tests {
    use super::*;
    use std::net::UdpSocket;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "ferrox-opera-audit-{name}-{}-{}",
            std::process::id(),
            now_secs()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch");
        dir
    }

    fn dns_response(query: &[u8], id: [u8; 2], flags: u16, owner: &[u8], ip: [u8; 4]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&id);
        out.extend_from_slice(&flags.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&query[12..]);
        out.extend_from_slice(owner);
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&60u32.to_be_bytes());
        out.extend_from_slice(&4u16.to_be_bytes());
        out.extend_from_slice(&ip);
        out
    }

    #[test]
    fn valid_bind_address_rejects_malformed_brackets_and_ports() {
        for bad in [
            "[]",
            "[]:1080",
            "[::1",
            "::1]",
            "[::1]junk",
            "[::1]:0",
            "[::1]:99999",
            "127.0.0.1:0",
            "127.0.0.1:bad",
            "localhost:0",
            "[127.0.0.1]:1080",
            "127.0.0.1]",
        ] {
            assert!(!valid_bind_address(bad), "{bad}");
        }
    }

    #[test]
    fn udp_dns_rejects_unconnected_spoofed_sender() {
        let victim = UdpSocket::bind("127.0.0.1:0").expect("victim");
        let victim_addr = victim.local_addr().expect("addr");
        let attacker = UdpSocket::bind("127.0.0.1:0").expect("attacker");
        let server = std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            let (n, src) = victim.recv_from(&mut buf).expect("query");
            let reply = dns_response(
                &buf[..n],
                [buf[0], buf[1]],
                0x8180,
                &[0xc0, 0x0c],
                [198, 51, 100, 7],
            );
            let _ = attacker.send_to(&reply, src);
        });
        let dir = scratch("udp-spoof");
        let settings = OperaSettings {
            state_file: Some(dir.join("state")),
            health_secs: 0,
            verify: false,
            timeout_secs: 1,
            ..OperaSettings::default()
        };
        let lane = OperaOut::with_settings(settings, ferrox_core::tls::Anchors::from(Vec::new()))
            .expect("lane");
        let resolver = BootstrapResolver {
            ip: victim_addr.ip(),
            host: "127.0.0.1".to_owned(),
            port: victim_addr.port(),
            path: String::new(),
            scheme: BootstrapScheme::Udp,
        };
        let found = lane.udp_dns_lookup(&resolver, "api.example.com", Duration::from_millis(150));
        server.join().expect("joins");
        assert!(
            found.is_empty(),
            "unconnected UDP accepted spoofed sender: {found:?}"
        );
    }

    #[test]
    fn udp_dns_rejects_mismatched_transaction_question_and_owner() {
        let cases = [
            ("wrong-id", [9, 9], 0x8180, b"\xc0\x0c".as_slice()),
            ("rcode", [0, 0], 0x8183, b"\xc0\x0c".as_slice()),
            ("not-response", [0, 0], 0x0100, b"\xc0\x0c".as_slice()),
            (
                "wrong-owner",
                [0, 0],
                0x8180,
                b"\x04evil\x03com\x00".as_slice(),
            ),
        ];
        for (label, id, flags, owner) in cases {
            let server_sock = UdpSocket::bind("127.0.0.1:0").expect("server");
            let addr = server_sock.local_addr().expect("addr");
            let server = std::thread::spawn(move || {
                let mut buf = [0u8; 512];
                let (n, src) = server_sock.recv_from(&mut buf).expect("query");
                let fixed_id = if id == [0, 0] { [buf[0], buf[1]] } else { id };
                let reply = dns_response(&buf[..n], fixed_id, flags, owner, [198, 51, 100, 9]);
                let _ = server_sock.send_to(&reply, src);
            });
            let dir = scratch(label);
            let settings = OperaSettings {
                state_file: Some(dir.join("state")),
                health_secs: 0,
                verify: false,
                timeout_secs: 1,
                ..OperaSettings::default()
            };
            let lane =
                OperaOut::with_settings(settings, ferrox_core::tls::Anchors::from(Vec::new()))
                    .expect("lane");
            let resolver = BootstrapResolver {
                ip: addr.ip(),
                host: "127.0.0.1".to_owned(),
                port: addr.port(),
                path: String::new(),
                scheme: BootstrapScheme::Udp,
            };
            let found =
                lane.udp_dns_lookup(&resolver, "api.example.com", Duration::from_millis(150));
            server.join().expect("joins");
            assert!(
                found.is_empty(),
                "{label}: accepted invalid DNS reply {found:?}"
            );
        }
    }

    #[test]
    fn http_head_is_answer_requires_a_valid_status_line() {
        for bad in [
            "HTTP/garbage",
            "HTTP/",
            "HTTP/nope 200 OK",
            "HTTP/1.1 abc",
            "HTTP/1.1 999 Nope",
        ] {
            assert!(!http_head_is_answer(bad), "{bad}");
        }
        assert!(http_head_is_answer("HTTP/1.1 204 No Content\r\n"));
        assert!(http_head_is_answer("HTTP/1.0 200 OK\r\n"));
    }

    #[test]
    fn fetch_http_text_refuses_redirect_to_special_use_address() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("binds");
        let addr = listener.local_addr().expect("addr");
        let blocked = std::net::Ipv4Addr::new(100, 64, 0, 1);
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accepts");
            let mut buf = [0u8; 2048];
            let _ = stream.read(&mut buf).expect("reads");
            let reply = format!(
                "HTTP/1.1 302 Found\r\nLocation: http://{blocked}/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            stream.write_all(reply.as_bytes()).expect("answers");
        });
        let error = fetch_http_text(
            &format!("http://{addr}/"),
            &ferrox_core::tls::Anchors::from(Vec::new()),
            None,
            "test-agent",
            Duration::from_millis(300),
        )
        .expect_err("special-use redirect must be refused");
        server.join().expect("joins");
        assert!(error.contains("refuses"), "{error}");
    }
}
