//! The `Tailscale` endpoint lane: embedded `tsnet`, `MagicDNS`, peer dialing and relay.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, RwLock, Weak};
use std::time::{Duration, Instant};

use crate::conn::Connection;
use crate::json::Json;
use crate::proxy::{Destination, parse_socks_udp_dest, socks_udp_frame, source_ip_ok};

const READY_WINDOW: Duration = Duration::from_secs(20);
const RELAY_BUF: usize = 32 * 1024;

type UdpLane = (
    Arc<tailscale::netstack::UdpSocket>,
    tokio::task::JoinHandle<()>,
);

#[derive(Clone, Debug)]
#[allow(clippy::struct_excessive_bools)]
struct TailscaleConfig {
    state_directory: PathBuf,
    auth_key: Option<String>,
    control_url: Option<String>,
    ephemeral: bool,
    hostname: Option<String>,
    accept_routes: bool,
    exit_node: Option<String>,
    advertise_routes: bool,
    advertise_exit_node: bool,
    advertise_tags: Vec<String>,
    ssh_server: bool,
    system_interface: bool,
    taildrop_disabled: Option<bool>,
    on_demand: bool,
    unsupported: Vec<&'static str>,
}

type Ready = (Mutex<Option<Result<(), String>>>, Condvar);

struct RuntimeState {
    handle: tokio::runtime::Handle,
    device: Arc<RwLock<Option<tailscale::Device>>>,
    ready: Arc<Ready>,
    stop: Arc<AtomicBool>,
}

pub(crate) struct TailscaleOut {
    tag: String,
    runtime: Option<RuntimeState>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DnsLookup {
    Found(Vec<IpAddr>),
    NotFound,
    Outside,
    Failed,
}

impl std::fmt::Debug for TailscaleOut {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TailscaleOut")
            .field("tag", &self.tag)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for RuntimeState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RuntimeState").finish_non_exhaustive()
    }
}

type Registry = Mutex<HashMap<String, Weak<TailscaleOut>>>;

fn registry() -> &'static Registry {
    static REGISTRY: OnceLock<Registry> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

fn register(tag: &str, out: &Arc<TailscaleOut>) {
    if let Ok(mut entries) = registry().lock() {
        entries.insert(tag.to_owned(), Arc::downgrade(out));
    }
}

fn registered(tag: &str) -> Option<Arc<TailscaleOut>> {
    let entries = registry().lock().ok()?;
    entries.get(tag)?.upgrade()
}

fn opt_str(settings: &Json, key: &str) -> Result<Option<String>, String> {
    match settings.get(key) {
        None | Some(Json::Null) => Ok(None),
        Some(Json::Str(text)) => Ok(Some(text.clone())),
        Some(_) => Err(format!("tailscale: `{key}` is not a string")),
    }
}

fn opt_bool(settings: &Json, key: &str) -> Result<bool, String> {
    match settings.get(key) {
        None | Some(Json::Null) => Ok(false),
        Some(Json::Bool(value)) => Ok(*value),
        Some(_) => Err(format!("tailscale: `{key}` is not a boolean")),
    }
}

fn opt_opt_bool(settings: &Json, key: &str) -> Result<Option<bool>, String> {
    match settings.get(key) {
        None | Some(Json::Null) => Ok(None),
        Some(Json::Bool(value)) => Ok(Some(*value)),
        Some(_) => Err(format!("tailscale: `{key}` is not a boolean")),
    }
}

fn opt_u32(settings: &Json, key: &str) -> Result<Option<u32>, String> {
    match settings.get(key) {
        None | Some(Json::Null) => Ok(None),
        Some(value) => value
            .as_u32()
            .map(Some)
            .ok_or_else(|| format!("tailscale: `{key}` is not an unsigned integer")),
    }
}

fn opt_port(settings: &Json, key: &str) -> Result<Option<u16>, String> {
    match settings.get(key) {
        None | Some(Json::Null) => Ok(None),
        Some(value) => value
            .as_port()
            .map(Some)
            .ok_or_else(|| format!("tailscale: `{key}` is not a port")),
    }
}

fn parse_prefix(text: &str) -> Result<(), String> {
    let (addr, bits) = text
        .split_once('/')
        .ok_or_else(|| format!("tailscale: invalid advertise_routes prefix `{text}`"))?;
    let addr = IpAddr::from_str(addr)
        .map_err(|_| format!("tailscale: invalid advertise_routes prefix `{text}`"))?;
    let bits: u8 = bits
        .parse()
        .map_err(|_| format!("tailscale: invalid advertise_routes prefix `{text}`"))?;
    let max = if addr.is_ipv4() { 32 } else { 128 };
    if bits > max {
        return Err(format!(
            "tailscale: invalid advertise_routes prefix `{text}`"
        ));
    }
    if addr.is_unspecified() && bits == 0 {
        return Err(
            "`advertise_routes` cannot be default, use `advertise_exit_node` instead.".to_owned(),
        );
    }
    Ok(())
}

fn parse_string_array(settings: &Json, key: &str) -> Result<Vec<String>, String> {
    match settings.get(key) {
        None | Some(Json::Null) => Ok(Vec::new()),
        Some(Json::Arr(items)) => items
            .iter()
            .map(|item| {
                item.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| format!("tailscale: `{key}` is not a string"))
            })
            .collect(),
        Some(_) => Err(format!("tailscale: `{key}` is not an array of strings")),
    }
}

fn parse_listable_string(settings: &Json, key: &str) -> Result<Vec<String>, String> {
    match settings.get(key) {
        None | Some(Json::Null) => Ok(Vec::new()),
        Some(Json::Str(text)) => Ok(vec![text.clone()]),
        Some(Json::Arr(_)) => parse_string_array(settings, key),
        Some(_) => Err(format!("tailscale: `{key}` is not a string or array")),
    }
}

fn expand_env(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '$' {
            out.push(ch);
            continue;
        }
        let name = if chars.peek() == Some(&'{') {
            chars.next();
            let mut name = String::new();
            for next in chars.by_ref() {
                if next == '}' {
                    break;
                }
                name.push(next);
            }
            name
        } else {
            let mut name = String::new();
            while let Some(&next) = chars.peek() {
                if next.is_ascii_alphanumeric() || next == '_' {
                    name.push(next);
                    chars.next();
                } else {
                    break;
                }
            }
            if name.is_empty() {
                out.push('$');
                continue;
            }
            name
        };
        if let Ok(value) = std::env::var(&name) {
            out.push_str(&value);
        }
    }
    out
}

fn absolute_path(path: &str) -> PathBuf {
    let path = PathBuf::from(expand_env(path));
    if path.is_absolute() {
        path
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(path)
    }
}

fn parse_hostname(settings: &Json) -> Result<Option<String>, String> {
    let value = opt_str(settings, "hostname")?;
    Ok(value.filter(|text| !text.is_empty()))
}

fn parse_ssh_server(settings: &Json) -> Result<bool, String> {
    match settings.get("ssh_server") {
        None | Some(Json::Null) => Ok(false),
        Some(Json::Bool(value)) => Ok(*value),
        Some(Json::Obj(pairs)) => {
            for (key, value) in pairs {
                match key.as_str() {
                    "enabled" | "disable_pty" | "disable_sftp" | "disable_forwarding" => {
                        if value.as_bool().is_none() {
                            return Err(format!("tailscale: `ssh_server.{key}` is not a boolean"));
                        }
                    }
                    other => {
                        return Err(format!("tailscale: unknown field `ssh_server.{other}`"));
                    }
                }
            }
            Ok(settings
                .get("ssh_server")
                .and_then(|value| value.get("enabled"))
                .and_then(Json::as_bool)
                .unwrap_or(false))
        }
        Some(_) => Err("tailscale: `ssh_server` is not a boolean or object".to_owned()),
    }
}

fn parse_udp_timeout(settings: &Json) -> Result<bool, String> {
    match settings.get("udp_timeout") {
        None | Some(Json::Null) => Ok(false),
        Some(value) if value.as_i64().is_some() => Ok(true),
        Some(Json::Str(text)) if !text.is_empty() => parse_duration(text).map(|_| true),
        Some(_) => Err("tailscale: `udp_timeout` is not a duration".to_owned()),
    }
}

fn parse_duration(text: &str) -> Result<Duration, String> {
    let text = text.trim();
    if text.is_empty() {
        return Err("tailscale: `udp_timeout` is empty".to_owned());
    }
    let (negative, rest) = if let Some(rest) = text.strip_prefix('-') {
        (true, rest)
    } else if let Some(rest) = text.strip_prefix('+') {
        (false, rest)
    } else {
        (false, text)
    };
    if rest == "0" {
        return Ok(Duration::ZERO);
    }
    if rest.is_empty() {
        return Err(format!("tailscale: invalid udp_timeout `{text}`"));
    }
    let mut total = 0f64;
    let mut rest = rest;
    while !rest.is_empty() {
        let split = rest
            .find(|ch: char| ch != '.' && !ch.is_ascii_digit())
            .unwrap_or(rest.len());
        if split == 0 {
            return Err(format!("tailscale: invalid udp_timeout `{text}`"));
        }
        let number: f64 = rest[..split]
            .parse()
            .map_err(|_| format!("tailscale: invalid udp_timeout `{text}`"))?;
        rest = &rest[split..];
        let (unit, consumed) = if rest.starts_with("ms") {
            (1e-3, 2)
        } else if rest.starts_with("us") || rest.starts_with("µs") || rest.starts_with("μs") {
            (1e-6, rest.chars().next().map_or(1, char::len_utf8) + 1)
        } else if rest.starts_with("ns") {
            (1e-9, 2)
        } else if rest.starts_with('s') {
            (1.0, 1)
        } else if rest.starts_with('m') {
            (60.0, 1)
        } else if rest.starts_with('h') {
            (3600.0, 1)
        } else {
            return Err(format!("tailscale: invalid udp_timeout `{text}`"));
        };
        total += number * unit;
        rest = &rest[consumed..];
    }
    let duration = Duration::try_from_secs_f64(total)
        .map_err(|_| format!("tailscale: invalid udp_timeout `{text}`"))?;
    Ok(if negative { Duration::ZERO } else { duration })
}

impl TailscaleConfig {
    #[allow(clippy::too_many_lines)]
    fn parse(settings: &Json) -> Result<Self, String> {
        if !matches!(settings, Json::Obj(_)) {
            return Err("tailscale: settings is not an object".to_owned());
        }
        let state = match opt_str(settings, "state_directory")? {
            Some(text) if !text.is_empty() => absolute_path(&text),
            _ => absolute_path("tailscale"),
        };
        let auth_key = opt_str(settings, "auth_key")?.filter(|text| !text.is_empty());
        let control_url = opt_str(settings, "control_url")?.filter(|text| !text.is_empty());
        if let Some(url) = &control_url
            && !url.starts_with("http://")
            && !url.starts_with("https://")
        {
            return Err(format!("tailscale: invalid control_url `{url}`"));
        }
        let ephemeral = opt_bool(settings, "ephemeral")?;
        let hostname = parse_hostname(settings)?;
        let accept_routes = opt_bool(settings, "accept_routes")?;
        let exit_node = opt_str(settings, "exit_node")?.filter(|text| !text.is_empty());
        let mut unsupported = Vec::new();
        if opt_bool(settings, "exit_node_allow_lan_access")? {
            unsupported.push("exit_node_allow_lan_access");
        }
        let advertise_routes = parse_string_array(settings, "advertise_routes")?;
        for route in &advertise_routes {
            parse_prefix(route)?;
        }
        let advertise_exit_node = opt_bool(settings, "advertise_exit_node")?;
        if advertise_exit_node && exit_node.is_some() {
            return Err(
                "cannot advertise an exit node and use an exit node at the same time.".to_owned(),
            );
        }
        let advertise_tags = parse_listable_string(settings, "advertise_tags")?;
        if opt_port(settings, "listen_port")?.is_some() {
            unsupported.push("listen_port");
        }
        if opt_port(settings, "relay_server_port")?.is_some() {
            unsupported.push("relay_server_port");
        }
        let relay_endpoints = parse_string_array(settings, "relay_server_static_endpoints")?;
        for endpoint in &relay_endpoints {
            SocketAddr::from_str(endpoint).map_err(|_| {
                format!("tailscale: invalid relay_server_static_endpoints `{endpoint}`")
            })?;
        }
        if !relay_endpoints.is_empty() {
            unsupported.push("relay_server_static_endpoints");
        }
        let system_interface = opt_bool(settings, "system_interface")?;
        if opt_str(settings, "system_interface_name")?.is_some_and(|text| !text.is_empty()) {
            unsupported.push("system_interface_name");
        }
        if opt_u32(settings, "system_interface_mtu")?.is_some() {
            unsupported.push("system_interface_mtu");
        }
        if parse_udp_timeout(settings)? {
            unsupported.push("udp_timeout");
        }
        let ssh_server = parse_ssh_server(settings)?;
        let taildrop_disabled = opt_opt_bool(settings, "disable_taildrop")?;
        if opt_str(settings, "taildrop_directory")?.is_some_and(|text| !text.is_empty()) {
            unsupported.push("taildrop_directory");
        }
        let on_demand = opt_bool(settings, "on_demand")?;
        Ok(Self {
            state_directory: state,
            auth_key,
            control_url,
            ephemeral,
            hostname,
            accept_routes,
            exit_node,
            advertise_routes: !advertise_routes.is_empty(),
            advertise_exit_node,
            advertise_tags,
            ssh_server,
            system_interface,
            taildrop_disabled,
            on_demand,
            unsupported,
        })
    }
}

fn os_hostname() -> String {
    if let Ok(name) = std::env::var("HOSTNAME") {
        let trimmed = name.trim();
        if !trimmed.is_empty() {
            return trimmed.to_owned();
        }
    }
    if let Ok(name) = std::env::var("COMPUTERNAME") {
        let trimmed = name.trim();
        if !trimmed.is_empty() {
            return trimmed.to_owned();
        }
    }
    "sing-box".to_owned()
}

impl TailscaleOut {
    #[allow(clippy::too_many_lines)]
    pub(crate) fn new(outbound: &Json, test: bool) -> Result<Arc<Self>, String> {
        let settings = outbound.get("settings").unwrap_or(outbound);
        let config = TailscaleConfig::parse(settings)?;
        let tag = outbound
            .get("tag")
            .and_then(Json::as_str)
            .filter(|tag| !tag.is_empty())
            .unwrap_or("tailscale")
            .to_owned();
        if test {
            return Ok(Arc::new(Self { tag, runtime: None }));
        }
        if config.system_interface {
            eprintln!("tailscale: `system_interface` is not carried; using the userspace stack");
        }
        if config.ssh_server {
            eprintln!("tailscale: `ssh_server` is not carried");
        }
        if config.exit_node.is_some() {
            eprintln!(
                "tailscale: exit node selection is not carried; routes follow peers' accepted routes"
            );
        }
        if config.advertise_exit_node || config.advertise_routes {
            eprintln!("tailscale: route advertisement is not carried");
        }
        if config.taildrop_disabled == Some(false) {
            eprintln!("tailscale: Taildrop is not carried");
        }
        if config.on_demand {
            eprintln!("tailscale: `on_demand` is not carried");
        }
        if config.accept_routes {
            eprintln!("tailscale: `accept_routes` is not carried");
        }
        for field in &config.unsupported {
            eprintln!("tailscale: `{field}` is not carried");
        }
        std::fs::create_dir_all(&config.state_directory)
            .map_err(|error| format!("create state directory: {error}"))?;
        let device = Arc::new(RwLock::new(None));
        let ready: Arc<Ready> = Arc::new((Mutex::new(None), Condvar::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let (handle_tx, handle_rx) = std::sync::mpsc::sync_channel(1);
        let thread_config = config.clone();
        let thread_device = Arc::clone(&device);
        let thread_ready = Arc::clone(&ready);
        let thread_stop = Arc::clone(&stop);
        std::thread::Builder::new()
            .name("ferrox-tailscale".to_owned())
            .spawn(move || {
                let runtime = match tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .enable_all()
                    .thread_name("ferrox-tailscale-worker")
                    .build()
                {
                    Ok(runtime) => runtime,
                    Err(error) => {
                        let message = format!("tailscale: runtime: {error}");
                        let _ = handle_tx.send(Err(message.clone()));
                        if let Ok(mut slot) = thread_ready.0.lock() {
                            *slot = Some(Err(message));
                        }
                        thread_ready.1.notify_all();
                        return;
                    }
                };
                let _ = handle_tx.send(Ok(runtime.handle().clone()));
                let outcome = runtime.block_on(async {
                    let mut cfg = tailscale::Config::default_with_key_file(
                        thread_config.state_directory.join("tailscale.key"),
                    )
                    .await
                    .map_err(|error| format!("state: {error}"))?;
                    cfg.ephemeral = thread_config.ephemeral;
                    cfg.requested_tags = thread_config.advertise_tags.clone();
                    cfg.requested_hostname =
                        Some(thread_config.hostname.clone().unwrap_or_else(os_hostname));
                    if let Some(control) = &thread_config.control_url {
                        cfg.control_server_url = control
                            .parse()
                            .map_err(|error| format!("control_url: {error}"))?;
                    }
                    tailscale::Device::new(&cfg, thread_config.auth_key.clone())
                        .await
                        .map_err(|error| error.to_string())
                });
                match outcome {
                    Ok(dev) => {
                        if let Ok(mut slot) = thread_device.write() {
                            *slot = Some(dev);
                        }
                        if let Ok(mut slot) = thread_ready.0.lock() {
                            *slot = Some(Ok(()));
                        }
                        thread_ready.1.notify_all();
                        while !thread_stop.load(Ordering::Relaxed) {
                            std::thread::sleep(Duration::from_millis(20));
                        }
                        let dev = thread_device.write().ok().and_then(|mut slot| slot.take());
                        if let Some(dev) = dev {
                            runtime.block_on(dev.shutdown(Some(Duration::from_secs(2))));
                        }
                    }
                    Err(error) => {
                        eprintln!("tailscale: {error}");
                        if let Ok(mut slot) = thread_ready.0.lock() {
                            *slot = Some(Err(error));
                        }
                        thread_ready.1.notify_all();
                    }
                }
            })
            .map_err(|error| format!("spawn: {error}"))?;
        let handle = match handle_rx.recv_timeout(Duration::from_secs(5)) {
            Ok(Ok(handle)) => handle,
            Ok(Err(error)) => return Err(error),
            Err(_) => {
                stop.store(true, Ordering::Relaxed);
                return Err("tailscale: runtime did not start".to_owned());
            }
        };
        let out = Arc::new(Self {
            tag,
            runtime: Some(RuntimeState {
                handle,
                device,
                ready,
                stop,
            }),
        });
        register(&out.tag, &out);
        Ok(out)
    }

    fn wait_ready(&self, timeout: Duration, cancel: Option<&AtomicBool>) -> bool {
        let Some(runtime) = &self.runtime else {
            return false;
        };
        let deadline = Instant::now() + timeout;
        let Ok(mut slot) = runtime.ready.0.lock() else {
            return false;
        };
        loop {
            match &*slot {
                Some(Ok(())) => return true,
                Some(Err(_)) => return false,
                None => {}
            }
            if cancel.is_some_and(|cancel| cancel.load(Ordering::Relaxed)) {
                return false;
            }
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            let wait = (deadline - now).min(Duration::from_millis(50));
            match runtime.ready.1.wait_timeout(slot, wait) {
                Ok((next, _)) => slot = next,
                Err(_) => return false,
            }
        }
    }

    fn with_device<T>(
        &self,
        f: impl FnOnce(&tailscale::Device, &tokio::runtime::Handle) -> T,
    ) -> Option<T> {
        let runtime = self.runtime.as_ref()?;
        let guard = runtime.device.read().ok()?;
        let device = guard.as_ref()?;
        Some(f(device, &runtime.handle))
    }

    fn tailnet_node(&self, name: &str, search: bool) -> Option<tailscale::NodeInfo> {
        let raw = name.trim_end_matches('.').to_ascii_lowercase();
        self.with_device(|device, handle| {
            let mut node = handle.block_on(device.peer_by_name(&raw)).ok().flatten();
            if node.is_none()
                && let Ok(self_node) = handle.block_on(device.self_node())
            {
                if search
                    && !raw.contains('.')
                    && let Some(tailnet) = &self_node.tailnet
                {
                    node = handle
                        .block_on(device.peer_by_name(&format!("{raw}.{tailnet}")))
                        .ok()
                        .flatten();
                }
                if node.is_none() && self_node.matches_name(&raw) {
                    node = Some(self_node);
                }
            }
            node
        })
        .flatten()
    }

    fn resolve(&self, asked: &Destination) -> Option<SocketAddr> {
        match asked {
            Destination::Address(address) => Some(*address),
            Destination::Name(host, port) => {
                if let Some(node) = self.tailnet_node(host, true) {
                    let v4 = node.tailnet_address.ipv4.addr();
                    if !v4.is_unspecified() {
                        return Some(SocketAddr::new(IpAddr::V4(v4), *port));
                    }
                    let v6 = node.tailnet_address.ipv6.addr();
                    if !v6.is_unspecified() {
                        return Some(SocketAddr::new(IpAddr::V6(v6), *port));
                    }
                }
                crate::proxy::resolve_client_endpoint(host, *port)
            }
        }
    }

    pub(crate) fn serve_tcp(&self, mut client: Connection, asked: &Destination, prefix: &[u8]) {
        if !self.wait_ready(READY_WINDOW, None) {
            eprintln!("tailscale: the endpoint is not ready");
            return;
        }
        let Some(target) = self.resolve(asked) else {
            eprintln!("tailscale: cannot resolve {}", asked.authority());
            return;
        };
        let stream =
            match self.with_device(|device, handle| handle.block_on(device.tcp_connect(target))) {
                Some(Ok(stream)) => Arc::new(stream),
                Some(Err(error)) => {
                    eprintln!("tailscale: connect to {}: {error}", asked.authority());
                    return;
                }
                None => {
                    eprintln!("tailscale: the endpoint is not ready");
                    return;
                }
            };
        if !prefix.is_empty() {
            let writer = TsIo(Arc::clone(&stream));
            let mut writer = &writer;
            if writer.write_all(prefix).is_err() {
                return;
            }
        }
        let Ok(mut writer) = client.try_clone() else {
            return;
        };
        let Some(handle) = self.runtime.as_ref().map(|runtime| runtime.handle.clone()) else {
            return;
        };
        let downstream = Arc::clone(&stream);
        let task = handle.spawn(async move {
            let mut buf = vec![0u8; RELAY_BUF];
            loop {
                match downstream.recv(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if writer.write_all(&buf[..n]).is_err() {
                            break;
                        }
                    }
                }
            }
            let _ = writer.shutdown(std::net::Shutdown::Both);
        });
        let upstream = TsIo(stream);
        let mut writer = &upstream;
        let mut buf = vec![0u8; RELAY_BUF];
        loop {
            match client.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if writer.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
            }
        }
        task.abort();
        let _ = client.shutdown(std::net::Shutdown::Both);
    }

    fn bind_udp(&self, v6: bool) -> Option<tailscale::netstack::UdpSocket> {
        self.with_device(|device, handle| {
            let ip = if v6 {
                handle.block_on(device.ipv6_addr()).ok().map(IpAddr::V6)
            } else {
                handle.block_on(device.ipv4_addr()).ok().map(IpAddr::V4)
            }?;
            handle
                .block_on(device.udp_bind(SocketAddr::new(ip, 0)))
                .ok()
        })?
    }

    #[allow(clippy::too_many_lines)]
    pub(crate) fn serve_udp(
        &self,
        relay: &UdpSocket,
        _associate: Option<&Connection>,
        peer: Option<IpAddr>,
        stop: Option<&AtomicBool>,
    ) {
        if !self.wait_ready(READY_WINDOW, stop) {
            eprintln!("tailscale: the endpoint is not ready");
            return;
        }
        let Ok(reply) = relay.try_clone() else {
            return;
        };
        let _ = relay.set_read_timeout(Some(crate::budgets::SESSION_POLL));
        let Some(handle) = self.runtime.as_ref().map(|runtime| runtime.handle.clone()) else {
            return;
        };
        let client_addr: Arc<Mutex<Option<SocketAddr>>> = Arc::new(Mutex::new(None));
        let activity = Arc::new(Mutex::new(Instant::now()));
        let mut v4: Option<UdpLane> = None;
        let mut v6: Option<UdpLane> = None;
        let mut buf = vec![0u8; RELAY_BUF];
        loop {
            if stop.is_some_and(|stop| stop.load(Ordering::Relaxed)) {
                break;
            }
            let received = match relay.recv_from(&mut buf) {
                Ok(pair) => Some(pair),
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::Interrupted
                    ) =>
                {
                    None
                }
                Err(_) => break,
            };
            if let Some((n, src)) = received {
                if !source_ip_ok(peer, src) {
                    continue;
                }
                if client_addr
                    .lock()
                    .is_ok_and(|slot| slot.is_some_and(|held| held != src))
                {
                    continue;
                }
                let Some((dest, payload)) = parse_socks_udp_dest(&buf[..n]) else {
                    continue;
                };
                if let Ok(mut slot) = client_addr.lock() {
                    *slot = Some(src);
                }
                if let Ok(mut last) = activity.lock() {
                    *last = Instant::now();
                }
                let Some(target) = self.resolve(&dest) else {
                    continue;
                };
                let v6_target = target.is_ipv6();
                let slot = if v6_target { &mut v6 } else { &mut v4 };
                if slot.is_none() {
                    let Some(socket) = self.bind_udp(v6_target) else {
                        continue;
                    };
                    let socket = Arc::new(socket);
                    let down = Arc::clone(&socket);
                    let Ok(reply) = reply.try_clone() else {
                        continue;
                    };
                    let target_slot = Arc::clone(&client_addr);
                    let task = handle.spawn(async move {
                        let mut buf = vec![0u8; RELAY_BUF];
                        let mut frame = Vec::with_capacity(RELAY_BUF + 32);
                        while let Ok((remote, n)) = down.recv_from(&mut buf).await {
                            let Some(app) = target_slot.lock().ok().and_then(|slot| *slot) else {
                                continue;
                            };
                            frame.clear();
                            let out = socks_udp_frame(&mut frame, &remote, &buf[..n]);
                            let _ = reply.send_to(out, app);
                        }
                    });
                    *slot = Some((socket, task));
                }
                if let Some((socket, _)) = slot {
                    let _ = socket.send_to_blocking(target, payload);
                }
            } else {
                let idle = activity
                    .lock()
                    .map_or(Duration::ZERO, |last| last.elapsed());
                if idle >= crate::budgets::udp_idle() {
                    break;
                }
            }
        }
        if let Some((_, task)) = v4 {
            task.abort();
        }
        if let Some((_, task)) = v6 {
            task.abort();
        }
    }

    fn lookup_name(&self, name: &str, v6: bool, search: bool) -> DnsLookup {
        if !self.wait_ready(READY_WINDOW, None) {
            return DnsLookup::Failed;
        }
        if let Some(node) = self.tailnet_node(name, search) {
            let ip = if v6 {
                IpAddr::V6(node.tailnet_address.ipv6.addr())
            } else {
                IpAddr::V4(node.tailnet_address.ipv4.addr())
            };
            return if ip.is_unspecified() {
                DnsLookup::Found(Vec::new())
            } else {
                DnsLookup::Found(vec![ip])
            };
        }
        if self.runtime.is_none() {
            return DnsLookup::Failed;
        }
        let lower = name.trim_end_matches('.').to_ascii_lowercase();
        if search && !lower.contains('.') {
            return DnsLookup::NotFound;
        }
        let tailnet = self
            .with_device(|device, handle| {
                handle
                    .block_on(device.self_node())
                    .ok()
                    .and_then(|node| node.tailnet)
            })
            .flatten();
        let magic = tailnet
            .as_deref()
            .is_some_and(|tailnet| lower.ends_with(&format!(".{}", tailnet.to_ascii_lowercase())))
            || lower.ends_with(".ts.net")
            || lower.ends_with(".beta.tailscale.net");
        if magic {
            DnsLookup::NotFound
        } else {
            DnsLookup::Outside
        }
    }
}

impl Drop for TailscaleOut {
    fn drop(&mut self) {
        if let Some(runtime) = &self.runtime {
            runtime.stop.store(true, Ordering::Relaxed);
        }
    }
}

struct TsIo(Arc<tailscale::netstack::TcpStream>);

impl Read for &TsIo {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0
            .recv_blocking(buf)
            .map_err(|error| io::Error::other(error.to_string()))
    }
}

impl Write for &TsIo {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0
            .send_blocking(buf)
            .map_err(|error| io::Error::other(error.to_string()))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(crate) fn refusal(outbound: &Json) -> Option<String> {
    let settings = outbound.get("settings").unwrap_or(outbound);
    TailscaleConfig::parse(settings)
        .err()
        .map(|reason| format!("tailscale outbound: {reason}"))
}

pub(crate) fn lookup_dns(tag: &str, name: &str, v6: bool, search: bool) -> DnsLookup {
    let Some(out) = registered(tag) else {
        return DnsLookup::Failed;
    };
    out.lookup_name(name, v6, search)
}

pub(crate) fn normalize_endpoints(root: &mut Json) -> Result<(), String> {
    let Json::Obj(pairs) = root else {
        return Ok(());
    };
    let Some(value) = pairs
        .iter()
        .find(|(key, _)| key == "endpoints")
        .map(|(_, value)| value)
    else {
        return Ok(());
    };
    let endpoints = match value {
        Json::Arr(items) => items.to_vec(),
        Json::Null => return Ok(()),
        _ => return Err("endpoints is not an array".to_owned()),
    };
    let mut outbounds = Vec::new();
    for endpoint in endpoints {
        if !matches!(
            endpoint.get("type").and_then(Json::as_str),
            Some("tailscale" | "tsnet")
        ) {
            continue;
        }
        let tag = endpoint
            .get("tag")
            .and_then(Json::as_str)
            .filter(|tag| !tag.is_empty())
            .ok_or_else(|| "tailscale endpoint has no tag".to_owned())?;
        outbounds.push(Json::Obj(vec![
            ("protocol".to_owned(), Json::Str("tailscale".to_owned())),
            ("tag".to_owned(), Json::Str(tag.to_owned())),
            ("settings".to_owned(), endpoint),
        ]));
    }
    if outbounds.is_empty() {
        return Ok(());
    }
    let Some((_, existing)) = pairs.iter_mut().find(|(key, _)| key == "outbounds") else {
        pairs.push(("outbounds".to_owned(), Json::Arr(outbounds)));
        return Ok(());
    };
    match existing {
        Json::Arr(items) => items.extend(outbounds),
        Json::Null => *existing = Json::Arr(outbounds),
        _ => return Err("outbounds is not an array".to_owned()),
    }
    Ok(())
}

#[cfg(test)]
mod tailscale_config_tests {
    use super::*;

    fn document(text: &str) -> Json {
        crate::json::parse(text).expect("parses")
    }

    #[test]
    fn normalize_endpoints_adds_a_tailscale_outbound_and_keeps_the_endpoint() {
        let mut root = document(
            r#"{"endpoints":[{"type":"tailscale","tag":"ts-home","hostname":"home"}],"outbounds":[{"type":"direct","tag":"direct"}]}"#,
        );
        normalize_endpoints(&mut root).expect("normalizes");
        let endpoints = root
            .get("endpoints")
            .and_then(Json::as_arr)
            .expect("endpoints");
        assert_eq!(endpoints.len(), 1);
        let outbounds = root
            .get("outbounds")
            .and_then(Json::as_arr)
            .expect("outbounds");
        assert_eq!(outbounds.len(), 2);
        assert_eq!(
            outbounds[1].get("protocol").and_then(Json::as_str),
            Some("tailscale")
        );
        assert_eq!(
            outbounds[1].get("tag").and_then(Json::as_str),
            Some("ts-home")
        );
        let settings = outbounds[1].get("settings").expect("settings");
        assert_eq!(
            settings.get("hostname").and_then(Json::as_str),
            Some("home")
        );
    }

    #[test]
    fn normalize_endpoints_creates_outbounds_and_ignores_other_endpoint_types() {
        let mut root = document(r#"{"endpoints":[{"type":"wireguard","tag":"wg"}]}"#);
        normalize_endpoints(&mut root).expect("normalizes");
        assert!(root.get("outbounds").is_none());
        let mut root = document(r#"{"endpoints":[{"type":"tailscale","tag":"ts"}]}"#);
        normalize_endpoints(&mut root).expect("normalizes");
        assert_eq!(
            root.get("outbounds")
                .and_then(Json::as_arr)
                .map(<[Json]>::len),
            Some(1)
        );
    }

    #[test]
    fn normalize_endpoints_refuses_a_tailscale_endpoint_without_a_tag() {
        let mut root = document(r#"{"endpoints":[{"type":"tailscale"}]}"#);
        assert!(normalize_endpoints(&mut root).is_err());
    }

    #[test]
    fn config_accepts_the_reference_and_lxbox_fields() {
        let root = document(
            r#"{
                "state_directory":"/tmp/ts-state",
                "auth_key":"tskey-auth-test",
                "control_url":"https://controlplane.tailscale.com",
                "ephemeral":true,
                "hostname":"home",
                "accept_routes":true,
                "exit_node":"exit-1",
                "exit_node_allow_lan_access":true,
                "advertise_routes":["192.168.10.0/24","fd00::/64"],
                "advertise_tags":["tag:server","tag:home"],
                "listen_port":41641,
                "relay_server_port":0,
                "relay_server_static_endpoints":["192.0.2.1:40000"],
                "system_interface":false,
                "system_interface_name":"utun9",
                "system_interface_mtu":1280,
                "udp_timeout":"30s",
                "ssh_server":{"enabled":false,"disable_pty":true},
                "taildrop_directory":"/tmp/ts-state/taildrop",
                "on_demand":false,
                "disable_taildrop":true
            }"#,
        );
        let config = TailscaleConfig::parse(&root).expect("accepts");
        assert!(config.accept_routes);
        assert!(config.ephemeral);
        assert_eq!(config.hostname.as_deref(), Some("home"));
        assert_eq!(config.exit_node.as_deref(), Some("exit-1"));
        assert_eq!(config.advertise_tags, ["tag:server", "tag:home"]);
        assert_eq!(config.taildrop_disabled, Some(true));
        assert_eq!(
            config.unsupported,
            [
                "exit_node_allow_lan_access",
                "listen_port",
                "relay_server_port",
                "relay_server_static_endpoints",
                "system_interface_name",
                "system_interface_mtu",
                "udp_timeout",
                "taildrop_directory"
            ]
        );
    }

    #[test]
    fn config_refuses_default_routes_bare_prefixes_and_conflicting_exit_nodes() {
        let bare = document(r#"{"advertise_routes":["192.168.10.0"]}"#);
        assert!(TailscaleConfig::parse(&bare).is_err());
        let default = document(r#"{"advertise_routes":["0.0.0.0/0"]}"#);
        assert!(TailscaleConfig::parse(&default).is_err());
        let conflict = document(r#"{"exit_node":"exit-1","advertise_exit_node":true}"#);
        assert!(TailscaleConfig::parse(&conflict).is_err());
    }

    #[test]
    fn config_refuses_wrong_shapes_and_unknown_ssh_fields() {
        assert!(TailscaleConfig::parse(&document(r#"{"auth_key":7}"#)).is_err());
        assert!(TailscaleConfig::parse(&document(r#"{"udp_timeout":"soon"}"#)).is_err());
        assert!(
            TailscaleConfig::parse(&document(
                r#"{"ssh_server":{"enabled":true,"unknown":true}}"#
            ))
            .is_err()
        );
        assert!(TailscaleConfig::parse(&document(r#"{"listen_port":70000}"#)).is_err());
        assert!(TailscaleConfig::parse(&document(r#"{"advertise_routes":"10.0.0.0/8"}"#)).is_err());
        assert!(
            TailscaleConfig::parse(&document(
                r#"{"relay_server_static_endpoints":"192.0.2.1:40000"}"#
            ))
            .is_err()
        );
        assert_eq!(
            TailscaleConfig::parse(&document(r#"{"advertise_tags":"tag:server"}"#))
                .expect("accepts")
                .advertise_tags,
            ["tag:server"]
        );
        assert!(TailscaleConfig::parse(&document(r#"{"udp_timeout":30}"#)).is_ok());
        assert!(TailscaleConfig::parse(&document(r#"{"udp_timeout":1.5}"#)).is_err());
    }

    #[test]
    fn udp_timeout_reads_go_style_durations_without_panicking_on_overflow() {
        assert_eq!(
            parse_duration("1m30s").expect("parses"),
            Duration::from_secs(90)
        );
        assert_eq!(
            parse_duration("250ms").expect("parses"),
            Duration::from_millis(250)
        );
        assert_eq!(parse_duration("0").expect("parses"), Duration::ZERO);
        assert_eq!(parse_duration("-1s").expect("parses"), Duration::ZERO);
        assert!(parse_duration("999999999999999999999999999999999999999999h").is_err());
    }
}
