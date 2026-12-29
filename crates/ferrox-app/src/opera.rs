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
use std::collections::VecDeque;
use std::io::{Read as _, Write as _};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex};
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
    pub relay: Option<String>,
    pub relay_password: String,
    pub no_relay: bool,
    pub no_sni: bool,
    pub fake_sni: bool,
    pub sni_hosts: Vec<String>,
    pub override_proxy_address: Option<String>,
    pub no_feed: bool,
    pub bootstrap_dns: Vec<String>,
    pub selection: String,
    pub test_url: String,
    pub dl_limit: String,
    pub timeout_secs: u64,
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
            relay: None,
            relay_password: String::new(),
            no_relay: false,
            no_sni: false,
            fake_sni: true,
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
    pub(crate) fn validate(&self) -> Result<(), String> {
        if self.timeout_secs == 0 {
            return Err("opera: timeout must be at least one second".to_owned());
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
        if self.bind_address.trim().is_empty()
            || (self.bind_address != "localhost" && self.bind_address.parse::<IpAddr>().is_err())
        {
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
            if !(url.starts_with("https://")
                || url.starts_with("tls://")
                || url.starts_with("dot://")
                || url.parse::<IpAddr>().is_ok())
            {
                return Err(format!(
                    "opera: bootstrap resolver {url:?} is not https://, tls://, dot:// or an address"
                ));
            }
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

/// A bounded fixed worker pool: jobs are plain closures run on a fixed number of threads.
type PoolJob = Box<dyn FnOnce() + Send + 'static>;

struct JobPool {
    jobs: Mutex<Option<mpsc::Sender<PoolJob>>>,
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
        let (tx, rx) = mpsc::channel::<PoolJob>();
        let rx = Arc::new(Mutex::new(rx));
        for index in 0..workers.max(1) {
            let rx = Arc::clone(&rx);
            let _ = std::thread::Builder::new()
                .name(format!("opera-worker-{index}"))
                .spawn(move || {
                    loop {
                        let job = {
                            let Ok(guard) = rx.lock() else { break };
                            match guard.recv() {
                                Ok(job) => job,
                                Err(_) => break,
                            }
                        };
                        job();
                    }
                });
        }
        Self {
            jobs: Mutex::new(Some(tx)),
            workers: workers.max(1),
        }
    }

    fn submit(&self, job: impl FnOnce() + Send + 'static) -> bool {
        let Ok(guard) = self.jobs.lock() else {
            return false;
        };
        guard
            .as_ref()
            .is_some_and(|tx| tx.send(Box::new(job)).is_ok())
    }
}

impl Drop for JobPool {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.jobs.lock() {
            guard.take();
        }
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
    idle: Vec<WarmEntry>,
    pending: usize,
}

#[derive(Debug)]
struct WarmPool {
    inner: Mutex<WarmInner>,
    pool: Arc<JobPool>,
    target: usize,
}

impl WarmPool {
    fn new(workers: usize, target: usize) -> Self {
        Self {
            inner: Mutex::new(WarmInner::default()),
            pool: Arc::new(JobPool::new(workers)),
            target,
        }
    }

    fn set_generation(&self, generation: u64) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.generation = generation;
            guard.idle.clear();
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

impl Drop for HealthControl {
    fn drop(&mut self) {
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

/// The Opera lane shared by every flow of the outbound.
#[derive(Debug, Clone)]
pub(crate) struct OperaOut {
    settings: Arc<OperaSettings>,
    roots: ferrox_core::tls::Anchors,
    runtime: Arc<Mutex<Runtime>>,
    prepare: Arc<Mutex<()>>,
    refresh: Arc<Mutex<()>>,
    warm: Arc<WarmPool>,
    dial_pool: Arc<JobPool>,
    probe_pool: Arc<JobPool>,
    doh: Arc<Mutex<Option<DohSession>>>,
    verifying: Arc<AtomicBool>,
    upstream_proxy: Option<UpstreamProxy>,
    api_proxy_hop: Option<UpstreamProxy>,
    relay_proxy: Option<UpstreamProxy>,
    wanted_cc: String,
    override_ip: Option<IpAddr>,
    _health: Option<Arc<HealthControl>>,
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
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)
        .map_err(|error| format!("cannot create {}: {error}", parent.display()))?;
    #[cfg(unix)]
    {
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
            options.mode(0o600);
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
            let _ = std::fs::set_permissions(&temp, std::fs::Permissions::from_mode(0o600));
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
    let text = std::fs::read_to_string(path).ok()?;
    State::decode(&text)
}

fn json_document(reply: &Reply) -> Result<Json, String> {
    crate::json::parse(&String::from_utf8_lossy(&reply.body))
        .map_err(|error| format!("bad JSON from the API: {error}"))
}

fn json_str<'a>(value: &'a Json, name: &str) -> Option<&'a str> {
    value.get(name).and_then(Json::as_str)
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
            && crate::foxy::upstream_proxy(upstream).is_none()
        {
            return Err(format!(
                "opera: upstream {upstream:?} is not an http:// or socks5:// hop"
            ));
        }
        if let Some(proxy) = &settings.api_proxy
            && crate::foxy::upstream_proxy(proxy).is_none()
        {
            return Err(format!(
                "opera: api proxy {proxy:?} is not an http:// or socks5:// hop"
            ));
        }
        let target = OperaSettings::idle_target();
        let workers = opera::pool_workers(settings.workers, 8, 64);
        let probe_workers = opera::pool_workers(settings.probe_workers, 16, 64);
        let mut runtime = Runtime::default();
        if let Some(path) = &settings.state_file
            && let Some((state, feed)) = read_state_file(path)
        {
            let now = now_secs();
            if state.endpoint().is_some()
                && !state.assigned_hash.is_empty()
                && !state.device_password.is_empty()
                && !state.is_expired(now)
            {
                runtime.feed = feed;
                runtime.endpoints = Arc::new(state.endpoint().into_iter().collect());
                runtime.current = 0;
                runtime.state = state;
                runtime.credential = Arc::from(basic_credential(
                    &runtime.state.assigned_hash,
                    &runtime.state.device_password,
                ));
                runtime.persisted = Some(runtime.state.encode(&runtime.feed));
                runtime.prepared = true;
                runtime.next_refresh = now.saturating_add(settings.refresh_secs);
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
        let health_enabled = settings.health_secs > 0;
        let verbosity = settings.verbosity;
        let upstream_tunnel = settings.upstream_tunnel;
        let upstream_proxy = settings
            .upstream
            .as_deref()
            .and_then(crate::foxy::upstream_proxy);
        let api_proxy_hop = settings
            .api_proxy
            .as_deref()
            .and_then(crate::foxy::upstream_proxy);
        let relay_proxy = settings
            .relay
            .as_deref()
            .and_then(crate::foxy::upstream_proxy);
        let wanted_cc = region_plan(&settings)
            .1
            .unwrap_or_else(|| region_label(&settings));
        let override_ip = settings
            .override_proxy_address
            .as_deref()
            .and_then(|text| text.parse::<IpAddr>().ok());
        if verbosity > 0 && upstream_tunnel {
            eprintln!("opera: upstream carries the API, bootstrap DNS and the tunnel");
        }
        let initial_generation = runtime.generation;
        let warm = Arc::new(WarmPool::new(workers, target));
        if runtime.prepared {
            warm.set_generation(initial_generation);
        }
        let lane = Self {
            settings: Arc::new(settings),
            roots,
            runtime: Arc::new(Mutex::new(runtime)),
            prepare: Arc::new(Mutex::new(())),
            refresh: Arc::new(Mutex::new(())),
            warm,
            dial_pool: Arc::new(JobPool::new(workers)),
            probe_pool: Arc::new(JobPool::new(probe_workers)),
            doh: Arc::new(Mutex::new(None)),
            verifying: Arc::new(AtomicBool::new(false)),
            upstream_proxy,
            api_proxy_hop,
            relay_proxy,
            wanted_cc,
            override_ip,
            _health: None,
        };
        if !health_enabled {
            return Ok(lane);
        }
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let worker = lane.clone();
        let handle = std::thread::Builder::new()
            .name("opera-health".to_owned())
            .spawn(move || worker.health_loop(&thread_stop))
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

    pub(crate) fn bypass_ir(&self) -> bool {
        self.settings.bypass_ir
    }

    /// Every endpoint address and API address this lane may dial outside a TUN capture.
    pub(crate) fn edges(&self) -> Vec<SocketAddr> {
        let mut out = Vec::new();
        if let Ok(runtime) = self.runtime.lock() {
            for endpoint in runtime.endpoints.iter() {
                if !out.contains(&endpoint.addr) {
                    out.push(endpoint.addr);
                }
            }
            if let Some(ip) = runtime.api_ip {
                let addr = SocketAddr::new(ip, 443);
                if !out.contains(&addr) {
                    out.push(addr);
                }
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
                if let Some(hit) = runtime
                    .block_hits
                    .iter_mut()
                    .find(|(rule, _)| opera::domain_matches(&name, rule))
                {
                    hit.1 = hit.1.saturating_add(1);
                } else {
                    runtime.block_hits.push((name.clone(), 1));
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
    fn dns_over_tcp(&self, target: &str, query: &[u8]) -> Result<Vec<u8>, String> {
        let timeout = Duration::from_secs(self.settings.timeout_secs.clamp(2, 30));
        let mut tunnel = self.open(target).map_err(|why| why.why)?;
        tunnel
            .arm_read_timeout(timeout)
            .map_err(|error| format!("opera UDP DNS timeout: {error}"))?;
        let mut framed = Vec::with_capacity(2 + query.len());
        framed.extend_from_slice(&(query.len() as u16).to_be_bytes());
        framed.extend_from_slice(query);
        tunnel
            .write_all(&framed)
            .and_then(|()| tunnel.flush())
            .map_err(|error| format!("opera UDP DNS write: {error}"))?;
        let mut len = [0u8; 2];
        tunnel
            .read_exact(&mut len)
            .map_err(|error| format!("opera UDP DNS read: {error}"))?;
        let size = usize::from(u16::from_be_bytes(len));
        if size == 0 {
            return Err("opera UDP DNS answered an empty frame".to_owned());
        }
        let mut answer = vec![0u8; size];
        tunnel
            .read_exact(&mut answer)
            .map_err(|error| format!("opera UDP DNS body: {error}"))?;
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
        let _ = associate;
        let idle = crate::budgets::udp_idle();
        let _ = relay.set_read_timeout(Some(Duration::from_millis(100)));
        let mut buf = vec![0u8; 65_535];
        let mut frame = Vec::with_capacity(512);
        let mut pinned: Option<SocketAddr> = None;
        let mut last = Instant::now();
        loop {
            if cancel.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
                break;
            }
            match relay.recv_from(&mut buf) {
                Ok((n, src)) => {
                    if peer.is_some_and(|allowed| src.ip().to_canonical() != allowed)
                        || pinned.is_some_and(|held| held != src)
                    {
                        continue;
                    }
                    let Some((dest, payload)) = crate::proxy::parse_socks_udp_dest(&buf[..n])
                    else {
                        continue;
                    };
                    if payload.is_empty() {
                        continue;
                    }
                    pinned = Some(src);
                    last = Instant::now();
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
                    let query = payload.to_vec();
                    match self.dns_over_tcp(&dest.authority(), &query) {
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
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    if cancel.is_some_and(|flag| flag.load(Ordering::Relaxed))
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
        self.persist_locked(&mut runtime);
        drop(runtime);
        self.warm.set_generation(generation);
        self.refill(generation);
    }

    /// A manual credential refresh; the old pair stays in service until a new pair is proven.
    pub(crate) fn refresh(&self) -> Result<(), String> {
        let _guard = self
            .refresh
            .lock()
            .map_err(|_| "opera: the refresh lock is poisoned".to_owned())?;
        let (ip, mut session) = {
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
            (ip, runtime.session())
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
            self.api_call(&mut session, ip, "/v4/subscriber_login", &login, true)?;
            let body = opera::generate_password_body(&session.assigned_id);
            let reply = self.api_call(
                &mut session,
                ip,
                "/v4/device_generate_password",
                &body,
                true,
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
                self.persist_locked(&mut runtime);
                Ok(())
            }
            Err(why) => {
                let mut runtime = self
                    .runtime
                    .lock()
                    .map_err(|_| "opera: the state lock is poisoned".to_owned())?;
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

    /// Registers a fresh subscriber and device pair, re-probes, and forgets the old identity.
    pub(crate) fn new_identity(&self) -> Result<(), String> {
        let mut runtime = self
            .runtime
            .lock()
            .map_err(|_| "opera: the state lock is poisoned".to_owned())?;
        runtime.prepared = false;
        runtime.state = State::default();
        runtime.feed = Feed::default();
        runtime.endpoints = Arc::new(Vec::new());
        runtime.credential = Arc::from("");
        runtime.current = 0;
        runtime.api_ip = None;
        runtime.next_refresh = 0;
        runtime.refresh_failures = 0;
        runtime.relay_backoff_until = 0;
        runtime.relay_failures = 0;
        runtime.generation = runtime.generation.wrapping_add(1);
        let generation = runtime.generation;
        self.persist_locked(&mut runtime);
        drop(runtime);
        self.warm.set_generation(generation);
        self.prepare_lane(true)
    }

    fn health_loop(&self, stop: &AtomicBool) {
        let tick = Duration::from_secs(1);
        let interval = Duration::from_secs(self.settings.health_secs.max(1));
        let mut waited = Duration::ZERO;
        while !stop.load(Ordering::Relaxed) {
            std::thread::park_timeout(tick);
            if stop.load(Ordering::Relaxed) {
                return;
            }
            waited += tick;
            self.sweep_doh();
            self.maybe_refresh_blocklist();
            if waited >= interval {
                waited = Duration::ZERO;
                self.health_tick();
            }
        }
    }

    /// One periodic pass: refresh URL block lists, verify the live tunnel and rotate the pool after a dead answer.
    pub(crate) fn health_tick(&self) {
        self.maybe_refresh_blocklist();
        self.maybe_refresh();
        if !self.settings.verify {
            return;
        }
        let due = {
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
            true
        };
        if !due {
            return;
        }
        let host = parse_test_url(self.settings.test_url.trim())
            .unwrap_or_else(|| ("cp.cloudflare.com".to_owned(), "/generate_204".to_owned()));
        let outcome = self.verify_once(&host.0, &host.1);
        if let Ok(mut runtime) = self.runtime.lock() {
            runtime.health_running = false;
        }
        match outcome {
            Ok(()) => {
                if let Ok(mut runtime) = self.runtime.lock() {
                    runtime.cycles = 0;
                    runtime.verified_generation = runtime.generation;
                }
            }
            Err(why) => {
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
            self.persist_locked(&mut runtime);
            (generation, prepared)
        };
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

    pub(crate) fn maybe_refresh_blocklist(&self) -> usize {
        if self.settings.dns_block_urls.is_empty() {
            return 0;
        }
        {
            let Ok(mut runtime) = self.runtime.lock() else {
                return 0;
            };
            let now = now_secs();
            if now < runtime.next_block_refresh {
                return 0;
            }
            runtime.next_block_refresh =
                now.saturating_add(self.settings.dns_block_refresh_secs.max(1));
        }
        let mut fresh = Vec::new();
        let mut failed = false;
        let timeout = Duration::from_secs(self.settings.timeout_secs.clamp(2, 30));
        for url in &self.settings.dns_block_urls {
            match fetch_http_text(
                url,
                self.roots.clone(),
                self.bootstrap_upstream(),
                &self.settings.api_user_agent,
                timeout,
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

    fn persist_locked(&self, runtime: &mut Runtime) {
        let Some(path) = &self.settings.state_file else {
            return;
        };
        let text = runtime.state.encode(&runtime.feed);
        if runtime.persisted.as_deref() == Some(text.as_str()) {
            return;
        }
        match write_private_atomic(path, &text) {
            Ok(()) => runtime.persisted = Some(text),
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

    fn api_upstream(&self, relay: bool) -> (Option<UpstreamProxy>, bool) {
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
    ) -> Result<Reply, String> {
        let mut relay = relay_allowed;
        for _ in 0..2 {
            let (upstream, via_relay) = self.api_upstream(relay);
            if relay && via_relay && upstream.is_none() {
                relay = false;
                continue;
            }
            let Some(endpoint) = self.api_endpoint(ip, upstream) else {
                return Err("opera: cannot build the API origin".to_owned());
            };
            let budget = self.api_budget(via_relay);
            let mut auth: Option<String> = None;
            let mut saw_relay_407 = false;
            for attempt in 0..opera::DIGEST_ATTEMPTS {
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
                    budget,
                ) {
                    Ok(reply) => reply,
                    Err(why) => {
                        if via_relay {
                            relay = false;
                            break;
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
                    if via_relay && saw_relay_407 {
                        relay = false;
                        break;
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
            if saw_relay_407 {
                relay = false;
                continue;
            }
            if via_relay && relay {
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

    fn doh_resolvers(&self) -> Vec<(IpAddr, String, String)> {
        let mut out = Vec::new();
        if !self.settings.bootstrap_dns.is_empty() {
            for raw in &self.settings.bootstrap_dns {
                if let Ok(ip) = raw.parse::<IpAddr>() {
                    out.push((ip, "cloudflare-dns.com".to_owned(), "/dns-query".to_owned()));
                } else if let Some(rest) = raw.strip_prefix("https://") {
                    let (authority, path) = match rest.find('/') {
                        Some(at) => (&rest[..at], &rest[at..]),
                        None => (rest, "/dns-query"),
                    };
                    let (host, port) = match authority.rsplit_once(':') {
                        Some((host, port)) if port.parse::<u16>().is_ok() => {
                            (host, port.parse::<u16>().unwrap_or(443))
                        }
                        _ => (authority, 443),
                    };
                    if let Ok(ip) = host.parse::<IpAddr>() {
                        out.push((ip, authority.to_owned(), path.to_owned()));
                    } else if let Some(ip) = crate::proxy::resolve_edge_addrs(host, port)
                        .and_then(|addrs| addrs.first().map(SocketAddr::ip))
                    {
                        out.push((ip, authority.to_owned(), path.to_owned()));
                    }
                }
            }
            if !out.is_empty() {
                return out;
            }
        }
        out.push((
            IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1)),
            "cloudflare-dns.com".to_owned(),
            "/dns-query".to_owned(),
        ));
        out.push((
            IpAddr::V4(std::net::Ipv4Addr::new(1, 0, 0, 1)),
            "cloudflare-dns.com".to_owned(),
            "/dns-query".to_owned(),
        ));
        out.push((
            IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 8, 8)),
            "dns.google".to_owned(),
            "/resolve".to_owned(),
        ));
        out.push((
            IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 4, 4)),
            "dns.google".to_owned(),
            "/resolve".to_owned(),
        ));
        out
    }

    fn doh_lookup(
        &self,
        ip: IpAddr,
        host: &str,
        path: &str,
        name: &str,
        timeout: Duration,
    ) -> Vec<IpAddr> {
        let Some(mut endpoint) =
            HttpEndpoint::from_authority(host, path.to_owned(), self.roots.clone())
        else {
            return Vec::new();
        };
        endpoint.address = Some(SocketAddr::new(ip, 443));
        endpoint.upstream = self.bootstrap_upstream();
        let url = format!("{}name={}&type=A", endpoint.url(""), opera::urlencode(name));
        let headers = [
            ("Accept", "application/dns-json"),
            ("User-Agent", self.settings.api_user_agent.as_str()),
        ];
        let reply = match foxy_account::ask_within(&endpoint, "GET", &url, &headers, &[], timeout) {
            Ok(reply) if reply.status == 200 => reply,
            _ => return Vec::new(),
        };
        opera::public_dns_answer(&String::from_utf8_lossy(&reply.body))
    }

    fn dot_lookup(&self, host: &str, port: u16, name: &str, timeout: Duration) -> Vec<IpAddr> {
        let Some(ip) = host.parse::<IpAddr>().ok().or_else(|| {
            crate::proxy::resolve_edge_addrs(host, port).and_then(|a| a.first().map(SocketAddr::ip))
        }) else {
            return Vec::new();
        };
        let Some(query) = build_dns_a_query(name) else {
            return Vec::new();
        };
        let upstream = self.bootstrap_upstream();
        let collector = std::sync::Arc::new(Mutex::new(Vec::<IpAddr>::new()));
        let out = std::sync::Arc::clone(&collector);
        let host_owned = host.to_owned();
        let roots = self.roots.clone();
        let done = mpsc::channel::<()>();
        let tx = done.0;
        let _ = self.dial_pool.submit(move || {
            let started = Instant::now();
            let deadline = started + timeout;
            let stream = match upstream {
                Some(proxy) => crate::foxy::tcp_via(&proxy, &host_owned, port).ok(),
                None => crate::conn::dial_tcp(&SocketAddr::new(ip, port), timeout).ok(),
            };
            if let Some(stream) = stream {
                let _ = stream.set_read_timeout(Some(timeout));
                let mut cfg = ferrox_core::tls::TlsConfig {
                    server_name: host_owned.clone(),
                    alpn: vec![].into(),
                    roots,
                    ..Default::default()
                };
                cfg.omit_sni = host_owned.parse::<IpAddr>().is_ok();
                if let Ok(mut tls) = ferrox_core::tls::RustlsProvider::connect(&cfg, stream)
                    && tls.handshake().is_ok()
                {
                    let mut framed = Vec::with_capacity(2 + query.len());
                    framed.extend_from_slice(&(query.len() as u16).to_be_bytes());
                    framed.extend_from_slice(&query);
                    if tls.write_all(&framed).is_ok() && tls.flush().is_ok() {
                        let mut len = [0u8; 2];
                        if tls.read_exact(&mut len).is_ok() {
                            let size = usize::from(u16::from_be_bytes(len));
                            let mut answer = vec![0u8; size];
                            if tls.read_exact(&mut answer).is_ok()
                                && Instant::now() < deadline
                                && let Ok(mut guard) = out.lock()
                            {
                                guard.extend(parse_dns_answers(&answer));
                            }
                        }
                    }
                }
            }
            let _ = tx.send(());
        });
        let _ = done.1.recv_timeout(timeout + Duration::from_millis(200));
        collector.lock().map_or_default(|guard| guard.clone())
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
        let resolvers = self.doh_resolvers();
        for (ip, host, path) in resolvers {
            let lane = self.clone();
            let tx = tx.clone();
            let _ = self.dial_pool.submit(move || {
                let found = lane.doh_lookup(ip, &host, &path, opera::API_HOST, timeout);
                let _ = tx.send(found);
            });
        }
        for raw in self.settings.bootstrap_dns.clone() {
            let Some(rest) = raw
                .strip_prefix("tls://")
                .or_else(|| raw.strip_prefix("dot://"))
            else {
                continue;
            };
            let (host, port) = match rest.rsplit_once(':') {
                Some((host, port)) if port.parse::<u16>().is_ok() => {
                    (host.to_owned(), port.parse().unwrap_or(853))
                }
                _ => (rest.to_owned(), 853),
            };
            let lane = self.clone();
            let tx = tx.clone();
            let _ = self.dial_pool.submit(move || {
                let found = lane.dot_lookup(&host, port, opera::API_HOST, timeout);
                let _ = tx.send(found);
            });
        }
        if self.settings.upstream.is_none() {
            let tx = tx.clone();
            let _ = self.dial_pool.submit(move || {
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
        if out.is_empty() {
            return Err("opera: the API address did not resolve".to_owned());
        }
        Ok(out)
    }

    fn register_at(&self, ip: IpAddr) -> Result<Session, String> {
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
        self.api_call(
            &mut session,
            ip,
            "/v4/register_subscriber",
            &subscriber_body,
            true,
        )
        .map_err(|why| format!("registration: {why}"))?;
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
            .api_call(&mut session, ip, "/v4/register_device", &device_body, true)
            .map_err(|why| format!("device registration: {why}"))?;
        let document = json_document(&reply)?;
        let data = document
            .get("data")
            .ok_or("opera: device registration answers no data")?;
        let device_id = json_str(data, "device_id")
            .filter(|id| !id.is_empty())
            .ok_or("opera: device registration answers no device_id")?;
        let device_password = json_str(data, "device_password")
            .filter(|password| !password.is_empty())
            .ok_or("opera: device registration answers no device_password")?;
        session.register_device(device_id, device_password);
        Ok(session)
    }

    #[allow(clippy::too_many_lines)]
    fn discover_servers(&self, session: &Session, ip: IpAddr) -> Vec<(Endpoint, String)> {
        let mut geos = Vec::new();
        let geo_body = opera::geo_list_body(&session.assigned_hash);
        if let Ok(reply) = self.api_call(&mut session.clone(), ip, "/v4/geo_list", &geo_body, true)
            && let Ok(document) = json_document(&reply)
            && let Some(items) = document
                .get("data")
                .and_then(|data| data.get("geos"))
                .and_then(Json::as_arr)
        {
            for item in items {
                if let Some(code) = json_str(item, "country_code")
                    && !code.is_empty()
                    && !geos.iter().any(|seen: &String| seen == code)
                {
                    geos.push(code.to_owned());
                }
            }
        }
        if geos.is_empty() {
            geos.extend(["EU".to_owned(), "AM".to_owned(), "AS".to_owned()]);
        }
        geos.truncate(8);
        let (tx, rx) = mpsc::channel::<(String, Vec<Endpoint>)>();
        for geo in &geos {
            let lane = self.clone();
            let session = session.clone();
            let tx = tx.clone();
            let geo_owned = geo.clone();
            let _ = self.dial_pool.submit(move || {
                let body = opera::discover_body(&session.assigned_hash, &geo_owned);
                let mut found = Vec::new();
                if let Ok(reply) =
                    lane.api_call(&mut session.clone(), ip, "/v4/discover", &body, true)
                    && let Ok(document) = json_document(&reply)
                    && let Some(items) = document
                        .get("data")
                        .and_then(|data| data.get("ips"))
                        .and_then(Json::as_arr)
                {
                    for item in items {
                        let Some(addr) =
                            json_str(item, "ip").and_then(|text| text.parse::<IpAddr>().ok())
                        else {
                            continue;
                        };
                        let port = item
                            .get("ports")
                            .and_then(Json::as_arr)
                            .and_then(|ports| ports.first())
                            .and_then(Json::as_u32)
                            .and_then(|port| u16::try_from(port).ok())
                            .unwrap_or(443);
                        let cc = item
                            .get("geo")
                            .and_then(|geo| json_str(geo, "country_code"))
                            .unwrap_or(&geo_owned);
                        let host = json_str(item, "host").unwrap_or("");
                        found.push(Endpoint::from_discovery(addr, port, cc, host));
                    }
                }
                let _ = tx.send((geo_owned, found));
            });
        }
        drop(tx);
        let mut by_geo: Vec<(String, Vec<Endpoint>)> = Vec::new();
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
        let (wanted_geo, cc_filter) = region_plan(&self.settings);
        let mut ordered: Vec<Endpoint> = Vec::new();
        let mut others: Vec<Endpoint> = Vec::new();
        let push = |geo: &str,
                    endpoints: Vec<Endpoint>,
                    ordered: &mut Vec<Endpoint>,
                    others: &mut Vec<Endpoint>| {
            for endpoint in endpoints {
                if cc_filter
                    .as_deref()
                    .is_some_and(|cc| !endpoint.cc.eq_ignore_ascii_case(cc))
                {
                    continue;
                }
                let target = if wanted_geo.is_empty() || geo.eq_ignore_ascii_case(&wanted_geo) {
                    &mut *ordered
                } else {
                    &mut *others
                };
                if !target.iter().any(|seen| seen.addr == endpoint.addr) {
                    target.push(endpoint);
                }
            }
        };
        for (geo, endpoints) in &by_geo {
            push(geo, endpoints.clone(), &mut ordered, &mut others);
        }
        for endpoint in others {
            if !ordered.iter().any(|seen| seen.addr == endpoint.addr) {
                ordered.push(endpoint);
            }
        }
        if ordered.is_empty() {
            for (_, endpoints) in by_geo {
                for endpoint in endpoints {
                    if !ordered.iter().any(|seen| seen.addr == endpoint.addr) {
                        ordered.push(endpoint);
                    }
                }
            }
        }
        for endpoint in catalogue() {
            if !ordered.iter().any(|seen| seen.addr == endpoint.addr) {
                ordered.push(endpoint);
            }
        }
        ordered
            .into_iter()
            .map(|endpoint| (endpoint, String::new()))
            .collect()
    }

    fn choose_sni(&self, endpoint: &Endpoint) -> (bool, Option<String>) {
        let settings = &self.settings;
        if settings.no_sni {
            return (true, None);
        }
        if !settings.fake_sni {
            return (false, None);
        }
        let hosts = &settings.sni_hosts;
        let choice = self
            .runtime
            .lock()
            .ok()
            .and_then(|runtime| runtime.sni.choose(&endpoint.name, hosts));
        (false, choice)
    }

    fn dial_for(&self, endpoint: &Endpoint, addr: SocketAddr) -> FoxyDial {
        FoxyDial {
            host: Arc::from(endpoint.name.as_str()),
            port: endpoint.addr.port(),
            address: Some(addr),
            carrier: Carrier::H1,
            upstream: self.upstream_proxy.clone(),
            roots: self.roots.clone(),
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

    fn endpoint_addr(&self, endpoint: &Endpoint) -> SocketAddr {
        self.override_ip.map_or(endpoint.addr, |ip| {
            SocketAddr::new(ip, endpoint.addr.port())
        })
    }

    fn probe_endpoint(&self, endpoint: &Endpoint, credential: &str) -> Result<Duration, String> {
        let dial = self.dial_for(endpoint, endpoint.addr);
        let (omit, fake) = self.choose_sni(endpoint);
        let started = Instant::now();
        let urls = [
            ("cp.cloudflare.com", "/generate_204"),
            ("connectivitycheck.gstatic.com", "/generate_204"),
        ];
        let override_url = self.settings.test_url.trim();
        let mut candidates: Vec<(String, String)> = Vec::new();
        if let Some((host, path)) = parse_test_url(override_url) {
            candidates.push((host, path));
        }
        for (host, path) in urls {
            candidates.push((host.to_owned(), path.to_owned()));
        }
        let mut last = String::from("no probe answered");
        let probe_wait = probe_wait(self.settings.timeout_secs);
        for (host, path) in candidates {
            let target = format!("{host}:80");
            let mut tls = match crate::foxy::opera_open_h1_within(
                &dial,
                &target,
                credential,
                omit,
                fake.as_deref(),
                probe_wait,
            ) {
                Ok(tls) => tls,
                Err(failure) => {
                    last = failure.to_string();
                    continue;
                }
            };
            let request =
                format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
            if tls.write_all(request.as_bytes()).is_err() || tls.flush().is_err() {
                "writing the probe failed".clone_into(&mut last);
                continue;
            }
            let mut buf = [0u8; 128];
            match tls.read(&mut buf) {
                Ok(read) if read > 0 => {
                    let head = String::from_utf8_lossy(&buf[..read]);
                    if http_status_is(&head, 204) {
                        if let Ok(mut runtime) = self.runtime.lock()
                            && let Some(fake_host) = fake.as_deref()
                        {
                            runtime.sni.succeeded(&endpoint.name, fake_host);
                        }
                        return Ok(started.elapsed());
                    }
                    last = format!(
                        "unexpected answer: {}",
                        head.lines().next().unwrap_or_default()
                    );
                }
                Ok(_) => "the probe closed the tunnel".clone_into(&mut last),
                Err(error) => last = error.to_string(),
            }
        }
        if let Some(fake_host) = fake.as_deref()
            && let Ok(mut runtime) = self.runtime.lock()
        {
            runtime.sni.failed(&endpoint.name, fake_host);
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
        let index = Arc::new(Mutex::new(
            std::collections::HashMap::<SocketAddr, usize>::new(),
        ));
        if let Ok(mut guard) = index.lock() {
            for (at, endpoint) in ordered.iter().enumerate() {
                guard.insert(endpoint.addr, at);
            }
        }
        let (tx, rx) = mpsc::channel::<(usize, Endpoint, Result<Duration, String>)>();
        let total = ordered.len();
        for endpoint in &ordered {
            let lane = self.clone();
            let endpoint = endpoint.clone();
            let credential = credential.to_owned();
            let tx = tx.clone();
            let at = index
                .lock()
                .ok()
                .and_then(|guard| guard.get(&endpoint.addr).copied());
            let submitted = self.probe_pool.submit(move || {
                let result = lane.probe_endpoint(&endpoint, &credential);
                let _ = tx.send((at.unwrap_or(0), endpoint, result));
            });
            if !submitted {
                break;
            }
        }
        drop(tx);
        let started = Instant::now();
        let hard = started + Duration::from_secs(PROBE_HARD_SECS);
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
                    match result {
                        Ok(duration) => {
                            ok.push((at, endpoint, duration));
                            let grace = Instant::now() + Duration::from_millis(PROBE_GRACE_MS);
                            if grace < cut {
                                cut = grace.min(hard);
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
        (
            ok.into_iter()
                .map(|(_, endpoint, duration)| (endpoint, duration))
                .collect(),
            first_error,
        )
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
            match self.prepare_once(force) {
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

    #[allow(clippy::too_many_lines)]
    fn prepare_once(&self, force: bool) -> Result<(), String> {
        let _ = force;
        let ips = self.resolve_api()?;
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
        for ip in ips.iter().copied().take(take) {
            let lane = self.clone();
            let tx = tx.clone();
            let _ = self.dial_pool.submit(move || {
                let result = lane.register_at(ip);
                let _ = tx.send((ip, result));
            });
        }
        drop(tx);
        let deadline = Instant::now() + Duration::from_secs(per);
        let mut last = String::from("no answer");
        let mut chosen: Option<(IpAddr, Session)> = None;
        for _ in 0..take {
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
        let Some((ip, session)) = chosen else {
            return Err(format!("opera: the API did not answer ({last})"));
        };
        self.save_api_ip(ip);
        let discovered = self.discover_servers(&session, ip);
        if discovered.is_empty() {
            return Err("opera: discovery returned no servers".to_owned());
        }
        let endpoints: Vec<Endpoint> = discovered.into_iter().map(|(e, _)| e).collect();
        let credential = Arc::from(basic_credential(
            &session.assigned_hash,
            &session.device_password,
        ));
        let (ranked, probe_error) = self.rank_endpoints(endpoints, &credential);
        if ranked.is_empty() {
            return Err(match probe_error {
                Some(why) => format!("opera: none of the servers carried traffic ({why})"),
                None => "opera: none of the servers carried traffic".to_owned(),
            });
        }
        let first = ranked[0].0.clone();
        let (_, fake) = self.choose_sni(&first);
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
            runtime.current = 0;
            runtime.api_ip = Some(ip);
            runtime.prepared = true;
            runtime.next_refresh = now.saturating_add(self.settings.refresh_secs);
            runtime.refresh_failures = 0;
            if let Some(fake_host) = fake.as_deref() {
                runtime.sni.succeeded(&first.name, fake_host);
            }
            state.fake_sni = fake;
            runtime.state.fake_sni = state.fake_sni;
            (runtime, generation)
        };
        self.persist_locked(&mut runtime);
        runtime.prepared = true;
        drop(runtime);
        self.export_diagnostics();
        if self.settings.verbosity > 0 {
            let regions = self.regions();
            let catalogue = self.endpoint_catalogue();
            eprintln!(
                "opera: {} endpoints in {} regions ready ({} first)",
                catalogue.len(),
                regions.len(),
                catalogue
                    .first()
                    .map_or_else(|| "-".to_owned(), |endpoint| endpoint.name.clone())
            );
        }
        self.warm.set_generation(generation);
        self.refill(generation);
        Ok(())
    }

    fn refill(&self, generation: u64) {
        let target = self.warm.target;
        {
            let Ok(mut guard) = self.warm.inner.lock() else {
                return;
            };
            if guard.generation != generation {
                return;
            }
            guard.idle.retain(|entry| entry.generation == generation);
            if guard.idle.len() + guard.pending >= target {
                return;
            }
        }
        let endpoint = {
            let Ok(runtime) = self.runtime.lock() else {
                return;
            };
            if runtime.generation != generation || runtime.state.assigned_hash.is_empty() {
                return;
            }
            let Some(endpoint) = runtime.endpoints.get(runtime.current).cloned() else {
                return;
            };
            endpoint
        };
        let addr = self.endpoint_addr(&endpoint);
        let wanted = {
            let Ok(mut guard) = self.warm.inner.lock() else {
                return;
            };
            if guard.generation != generation {
                return;
            }
            guard.idle.retain(|entry| entry.generation == generation);
            let have = guard.idle.len() + guard.pending;
            let wanted = target.saturating_sub(have).min(target);
            guard.pending += wanted;
            wanted
        };
        if wanted > 0 {
            let lane = self.clone();
            let warm = Arc::clone(&self.warm);
            let endpoint = Arc::new(endpoint);
            for _ in 0..wanted {
                let lane = lane.clone();
                let endpoint = Arc::clone(&endpoint);
                let warm = Arc::clone(&warm);
                let pool = Arc::clone(&warm.pool);
                let submitted = pool.submit(move || {
                    let dial = lane.dial_for(&endpoint, addr);
                    let (omit, fake) = lane.choose_sni(&endpoint);
                    let opened = OperaTls::open(&dial, omit, fake.as_deref());
                    if let Ok(mut inner) = warm.inner.lock() {
                        inner.pending = inner.pending.saturating_sub(1);
                        if inner.generation == generation
                            && let Ok(tls) = opened
                        {
                            inner.idle.push(WarmEntry {
                                endpoint: endpoint.name.clone(),
                                addr,
                                generation,
                                opened: Instant::now(),
                                tls,
                            });
                        }
                    }
                });
                if !submitted && let Ok(mut inner) = self.warm.inner.lock() {
                    inner.pending = inner.pending.saturating_sub(1);
                }
            }
        }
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

    fn note_failure(&self, endpoint: &Endpoint) {
        if let Ok(mut runtime) = self.runtime.lock()
            && !self.settings.no_feed
        {
            runtime
                .feed
                .note_failure(&endpoint.name, now_secs(), BASE_COOLDOWN_SECS);
            self.persist_locked(&mut runtime);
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
                && (self.wanted_cc.is_empty()
                    || runtime
                        .endpoints
                        .get(runtime.current)
                        .is_some_and(|endpoint| endpoint.cc.eq_ignore_ascii_case(&self.wanted_cc)));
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
                                self.finish_open(endpoint, at, verify_after, None);
                                return Ok(Tunnel::H1(Box::new(lane)));
                            }
                            Err(Failure::Rejected(407)) => {
                                credential_refused = true;
                                break;
                            }
                            Err(Failure::Rejected(status)) => {
                                self.note_failure(endpoint);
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
                        self.finish_open(endpoint, at, verify_after, fake.as_deref());
                        return Ok(Tunnel::H1(Box::new(lane)));
                    }
                    Err(Failure::Rejected(407)) => {
                        credential_refused = true;
                        last = Some(format!("{} refused the credentials (407)", endpoint.name));
                    }
                    Err(Failure::Rejected(status)) => {
                        self.note_failure(endpoint);
                        return Err(OperaRefusal {
                            why: format!("opera: {target} was refused ({status})"),
                            code: 0x04,
                        });
                    }
                    Err(failure) => {
                        self.note_failure(endpoint);
                        if let Some(fake_host) = fake.as_deref()
                            && let Ok(mut runtime) = self.runtime.lock()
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

    fn finish_open(&self, endpoint: &Endpoint, at: usize, allow_verify: bool, fake: Option<&str>) {
        let mut verify_after = false;
        let mut generation = None;
        if let Ok(mut runtime) = self.runtime.lock() {
            generation = Some(runtime.generation);
            runtime.feed.note_success(&endpoint.name, now_secs());
            let chosen = fake
                .map(str::to_owned)
                .or_else(|| runtime.sni.choice(&endpoint.name).map(str::to_owned));
            if let Some(fake_host) = chosen.as_deref() {
                runtime.sni.succeeded(&endpoint.name, fake_host);
                if runtime.state.fake_sni.as_deref() != Some(fake_host) {
                    runtime.state.fake_sni = Some(fake_host.to_owned());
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
            }
            let needs = self.settings.verify && runtime.verified_generation != runtime.generation;
            if allow_verify && needs && !self.verifying.swap(true, Ordering::AcqRel) {
                verify_after = true;
            }
            self.persist_locked(&mut runtime);
        }
        if let Some(generation) = generation {
            self.refill(generation);
        }
        if verify_after {
            let host = parse_test_url(self.settings.test_url.trim())
                .unwrap_or_else(|| ("cp.cloudflare.com".to_owned(), "/generate_204".to_owned()));
            let outcome = self.verify_once(&host.0, &host.1);
            match outcome {
                Ok(()) => {
                    if let Ok(mut runtime) = self.runtime.lock() {
                        runtime.verified_generation = runtime.generation;
                    }
                }
                Err(why) => {
                    if self.settings.verbosity > 0 {
                        eprintln!("opera: post-connect verify: {why}");
                    }
                    self.note_failure(endpoint);
                }
            }
            self.verifying.store(false, Ordering::Release);
        }
    }

    /// One request through the pool, used by the verify and health-check budgets.
    pub(crate) fn verify_once(&self, host: &str, path: &str) -> Result<(), String> {
        let target = format!("{host}:80");
        let mut tunnel = self.open_inner(&target, false).map_err(|why| why.why)?;
        let request = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
        tunnel
            .write_all(request.as_bytes())
            .map_err(|error| format!("opera: verify write: {error}"))?;
        tunnel
            .flush()
            .map_err(|error| format!("opera: verify flush: {error}"))?;
        let mut buf = [0u8; 128];
        let read = tunnel
            .read(&mut buf)
            .map_err(|error| format!("opera: verify read: {error}"))?;
        if read == 0 {
            return Err("opera: verify closed without an answer".to_owned());
        }
        let head = String::from_utf8_lossy(&buf[..read]);
        if http_status_is(&head, 204) {
            Ok(())
        } else {
            Err(format!(
                "opera: verify answered {}",
                head.lines().next().unwrap_or_default()
            ))
        }
    }
}

/// Fetches one plain HTTP or HTTPS URL, bounded by the caller's timeout and the configured bootstrap hop.
fn fetch_http_text(
    url: &str,
    roots: ferrox_core::tls::Anchors,
    upstream: Option<UpstreamProxy>,
    user_agent: &str,
    timeout: Duration,
) -> Result<String, String> {
    let headers = [
        ("Accept", "text/plain, */*"),
        ("User-Agent", user_agent),
        ("Connection", "close"),
    ];
    if url.starts_with("https://") {
        let rest = url.trim_start_matches("https://");
        let (authority, path) = match rest.find('/') {
            Some(at) => (&rest[..at], &rest[at..]),
            None => (rest, "/"),
        };
        let mut endpoint = HttpEndpoint::from_authority(authority, path.to_owned(), roots)
            .ok_or_else(|| "bad https URL".to_owned())?;
        endpoint.upstream = upstream;
        let reply =
            foxy_account::ask_within(&endpoint, "GET", &endpoint.url(""), &headers, &[], timeout)?;
        if reply.status != 200 {
            return Err(format!("HTTP {}", reply.status));
        }
        return String::from_utf8(reply.body).map_err(|_| "the body is not UTF-8".to_owned());
    }
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| "not an http:// or https:// URL".to_owned())?;
    let (authority, path) = match rest.find('/') {
        Some(at) => (&rest[..at], &rest[at..]),
        None => (rest, "/"),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) if port.parse::<u16>().is_ok() => {
            (host, port.parse::<u16>().unwrap_or(80))
        }
        _ => (authority, 80),
    };
    if host.is_empty() {
        return Err("the URL has no host".to_owned());
    }
    let stream = if let Some(proxy) = &upstream {
        crate::foxy::tcp_via(proxy, host, port)
            .map_err(|error| format!("upstream dial: {error}"))?
    } else {
        let addr = if let Ok(ip) = host.parse::<IpAddr>() {
            SocketAddr::new(ip, port)
        } else {
            crate::proxy::resolve_edge_addrs(host, port)
                .and_then(|addrs| addrs.into_iter().next())
                .ok_or_else(|| format!("cannot resolve {host}"))?
        };
        crate::conn::dial_tcp(&addr, timeout).map_err(|error| format!("dial: {error}"))?
    };
    let _ = stream.set_write_timeout(Some(timeout));
    let _ = stream.set_read_timeout(Some(timeout));
    let request = foxy_account::request("GET", authority, path, &headers, &[]);
    let mut stream = stream;
    stream
        .write_all(&request)
        .and_then(|()| stream.flush())
        .map_err(|error| format!("write: {error}"))?;
    let reply = foxy_account::read_reply_limited(&mut stream, 4096, 4 * 1024 * 1024)
        .map_err(|failure| format!("read: {failure}"))?;
    if reply.status != 200 {
        return Err(format!("HTTP {}", reply.status));
    }
    String::from_utf8(reply.body).map_err(|_| "the body is not UTF-8".to_owned())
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

fn http_status_is(head: &str, want: u16) -> bool {
    let line = head.lines().next().unwrap_or_default();
    let mut parts = line.split_ascii_whitespace();
    let version = parts.next().unwrap_or_default();
    let code = parts.next().unwrap_or_default();
    version.starts_with("HTTP/") && code.parse::<u16>().ok() == Some(want)
}

fn parse_test_url(url: &str) -> Option<(String, String)> {
    let url = url.trim();
    if url.is_empty() {
        return None;
    }
    let rest = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))
        .unwrap_or(url);
    let (authority, path) = match rest.find('/') {
        Some(at) => (&rest[..at], &rest[at..]),
        None => (rest, "/generate_204"),
    };
    let host = authority.split(':').next()?;
    if host.is_empty() {
        return None;
    }
    Some((host.to_owned(), path.to_owned()))
}

fn build_dns_a_query(name: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(32 + name.len());
    let id = opera::random_bytes::<2>()?;
    out.extend_from_slice(&id);
    out.extend_from_slice(&0x0100u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    for label in name.trim_end_matches('.').split('.') {
        if label.len() > 63 {
            return None;
        }
        out.push(u8::try_from(label.len()).ok()?);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    Some(out)
}

fn parse_dns_name(bytes: &[u8], at: &mut usize) -> Option<()> {
    let mut hops = 0usize;
    loop {
        let len = *bytes.get(*at)? as usize;
        *at += 1;
        if len == 0 {
            return Some(());
        }
        if len & 0xc0 == 0xc0 {
            *at += 1;
            return Some(());
        }
        if len > 63 {
            return None;
        }
        *at = at.checked_add(len)?;
        if *at > bytes.len() {
            return None;
        }
        hops += 1;
        if hops > 128 {
            return None;
        }
    }
}

fn parse_dns_answers(packet: &[u8]) -> Vec<IpAddr> {
    if packet.len() < 12 {
        return Vec::new();
    }
    let qdcount = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
    let ancount = usize::from(u16::from_be_bytes([packet[6], packet[7]]));
    let mut at = 12usize;
    for _ in 0..qdcount {
        if parse_dns_name(packet, &mut at).is_none() {
            return Vec::new();
        }
        at += 4;
        if at > packet.len() {
            return Vec::new();
        }
    }
    let mut out = Vec::new();
    for _ in 0..ancount {
        if parse_dns_name(packet, &mut at).is_none() {
            return out;
        }
        if at + 10 > packet.len() {
            return out;
        }
        let kind = u16::from_be_bytes([packet[at], packet[at + 1]]);
        let size = usize::from(u16::from_be_bytes([packet[at + 8], packet[at + 9]]));
        at += 10;
        if at + size > packet.len() {
            return out;
        }
        match kind {
            1 if size == 4 => out.push(IpAddr::from([
                packet[at],
                packet[at + 1],
                packet[at + 2],
                packet[at + 3],
            ])),
            28 if size == 16 => {
                let mut raw = [0u8; 16];
                raw.copy_from_slice(&packet[at..at + 16]);
                out.push(IpAddr::from(raw));
            }
            _ => {}
        }
        at += size;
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
        let pool = WarmPool::new(1, OperaSettings::idle_target());
        assert_eq!(pool.target, 10);
        assert_eq!(IDLE_TARGET, 10);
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
        let closed = std::net::TcpListener::bind("127.0.0.1:0").expect("binds");
        let closed_port = closed.local_addr().expect("addr").port();
        drop(closed);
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
        let settings = OperaSettings {
            state_file: Some(dir.join("state")),
            dns_block_urls: vec![
                format!("http://127.0.0.1:{port}/list.txt"),
                format!("http://127.0.0.1:{closed_port}/missing.txt"),
            ],
            timeout_secs: 2,
            health_secs: 0,
            verify: false,
            ..OperaSettings::default()
        };
        let lane = OperaOut::with_settings(settings, ferrox_core::tls::Anchors::from(Vec::new()))
            .expect("lane");
        assert_eq!(lane.maybe_refresh_blocklist(), 1);
        assert!(lane.policy().block.iter().any(|rule| rule == "one.example"));
        lane.runtime.lock().expect("lock").next_block_refresh = 0;
        assert_eq!(lane.maybe_refresh_blocklist(), 1);
        server.join().expect("joins");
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
        lane.finish_open(&endpoint, 0, false, None);
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            let first = std::fs::metadata(&state_path).expect("state exists").ino();
            lane.finish_open(&endpoint, 0, false, None);
            let second = std::fs::metadata(&state_path).expect("state exists").ino();
            assert_eq!(first, second, "unchanged state skips the atomic rewrite");
        }
        #[cfg(not(unix))]
        {
            lane.finish_open(&endpoint, 0, false, None);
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
}
