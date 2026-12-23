//! The `Tailscale` endpoint lane: embedded `tsnet`, `MagicDNS`, peer dialing and relay.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::Duration;

use crate::conn::Connection;
use crate::json::Json;
use crate::proxy::Destination;

mod control;
mod derp;
mod derp_service;
mod disco;
mod keys;
mod netmap;
mod noise;
mod relay;
pub(crate) mod relay_client;
mod runtime;
mod stun;
mod system;
mod tailcat;
mod taildrop;

#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, Default)]
pub(crate) struct SshServerConfig {
    pub(crate) enabled: bool,
    pub(crate) disable_pty: bool,
    pub(crate) disable_sftp: bool,
    pub(crate) disable_forwarding: bool,
}

#[derive(Clone, Debug)]
#[allow(clippy::struct_excessive_bools, dead_code)]
struct TailscaleConfig {
    state_directory: PathBuf,
    auth_key: Option<String>,
    control_url: Option<String>,
    ephemeral: bool,
    hostname: Option<String>,
    accept_routes: bool,
    exit_node: Option<String>,
    exit_node_allow_lan_access: bool,
    advertise_routes: Vec<String>,
    advertise_exit_node: bool,
    advertise_tags: Vec<String>,
    listen_port: Option<u16>,
    relay_server_port: Option<u16>,
    relay_server_static_endpoints: Vec<SocketAddr>,
    ssh_server: SshServerConfig,
    system_interface: bool,
    system_interface_name: Option<String>,
    system_interface_mtu: Option<u32>,
    taildrop_disabled: Option<bool>,
    taildrop_directory: PathBuf,
    on_demand: bool,
    udp_timeout: Option<Duration>,
}

pub(crate) struct TailscaleOut {
    tag: String,
    runtime: Option<Arc<runtime::Runtime>>,
    tailcat: Option<Arc<tailcat::TailcatRuntime>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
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

fn parse_prefix(text: &str) -> Result<String, String> {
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
    if bits == 0 {
        return Err(
            "`advertise_routes` cannot be default, use `advertise_exit_node` instead.".to_owned(),
        );
    }
    let masked = match addr {
        IpAddr::V4(addr) => {
            let mask = u32::MAX << (32 - bits);
            IpAddr::V4(Ipv4Addr::from(u32::from(addr) & mask))
        }
        IpAddr::V6(addr) => {
            let mask = u128::MAX << (128 - bits);
            IpAddr::V6(Ipv6Addr::from(u128::from(addr) & mask))
        }
    };
    Ok(format!("{masked}/{bits}"))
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

fn parse_ssh_server(settings: &Json) -> Result<SshServerConfig, String> {
    match settings.get("ssh_server") {
        None | Some(Json::Null) => Ok(SshServerConfig::default()),
        Some(Json::Bool(enabled)) => Ok(SshServerConfig {
            enabled: *enabled,
            ..SshServerConfig::default()
        }),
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
            let object = settings.get("ssh_server");
            Ok(SshServerConfig {
                enabled: object
                    .and_then(|value| value.get("enabled"))
                    .and_then(Json::as_bool)
                    .unwrap_or(false),
                disable_pty: object
                    .and_then(|value| value.get("disable_pty"))
                    .and_then(Json::as_bool)
                    .unwrap_or(false),
                disable_sftp: object
                    .and_then(|value| value.get("disable_sftp"))
                    .and_then(Json::as_bool)
                    .unwrap_or(false),
                disable_forwarding: object
                    .and_then(|value| value.get("disable_forwarding"))
                    .and_then(Json::as_bool)
                    .unwrap_or(false),
            })
        }
        Some(_) => Err("tailscale: `ssh_server` is not a boolean or object".to_owned()),
    }
}

fn parse_udp_timeout(settings: &Json) -> Result<Option<Duration>, String> {
    match settings.get("udp_timeout") {
        None | Some(Json::Null) => Ok(None),
        Some(value) if value.as_i64().is_some() => {
            let seconds = value
                .as_i64()
                .and_then(|seconds| u64::try_from(seconds).ok())
                .unwrap_or(0);
            Ok(Some(Duration::from_secs(seconds)))
        }
        Some(Json::Str(text)) if !text.is_empty() => parse_duration(text).map(Some),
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
        let exit_node_allow_lan_access = opt_bool(settings, "exit_node_allow_lan_access")?;
        let advertise_routes = parse_string_array(settings, "advertise_routes")?
            .into_iter()
            .map(|route| parse_prefix(&route))
            .collect::<Result<Vec<_>, _>>()?;
        let advertise_exit_node = opt_bool(settings, "advertise_exit_node")?;
        if advertise_exit_node && exit_node.is_some() {
            return Err(
                "cannot advertise an exit node and use an exit node at the same time.".to_owned(),
            );
        }
        let advertise_tags = parse_listable_string(settings, "advertise_tags")?;
        let listen_port = opt_port(settings, "listen_port")?;
        let relay_server_port = opt_port(settings, "relay_server_port")?;
        let relay_server_static_endpoints =
            parse_string_array(settings, "relay_server_static_endpoints")?
                .into_iter()
                .map(|endpoint| {
                    SocketAddr::from_str(&endpoint).map_err(|_| {
                        format!("tailscale: invalid relay_server_static_endpoints `{endpoint}`")
                    })
                })
                .collect::<Result<Vec<_>, _>>()?;
        let system_interface = opt_bool(settings, "system_interface")?;
        let system_interface_name =
            opt_str(settings, "system_interface_name")?.filter(|text| !text.is_empty());
        let system_interface_mtu = opt_u32(settings, "system_interface_mtu")?;
        let udp_timeout = parse_udp_timeout(settings)?;
        let ssh_server = parse_ssh_server(settings)?;
        let taildrop_disabled = opt_opt_bool(settings, "disable_taildrop")?;
        let taildrop_directory = match opt_str(settings, "taildrop_directory")? {
            Some(text) if !text.is_empty() => absolute_path(&text),
            _ => absolute_path("Taildrop"),
        };
        let on_demand = opt_bool(settings, "on_demand")?;
        Ok(Self {
            state_directory: state,
            auth_key,
            control_url,
            ephemeral,
            hostname,
            accept_routes,
            exit_node,
            exit_node_allow_lan_access,
            advertise_routes,
            advertise_exit_node,
            advertise_tags,
            listen_port,
            relay_server_port,
            relay_server_static_endpoints,
            ssh_server,
            system_interface,
            system_interface_name,
            system_interface_mtu,
            taildrop_disabled,
            taildrop_directory,
            on_demand,
            udp_timeout,
        })
    }
}

pub(crate) fn endpoint_has_node_key(tag: &str, key: &[u8; 32]) -> Result<bool, String> {
    let out = registered(tag)
        .ok_or_else(|| format!("verify_client_endpoint: endpoint `{tag}` not found"))?;
    out.ensure_started();
    let Some(runtime) = &out.runtime else {
        return Ok(false);
    };
    Ok(runtime.has_node_key(key))
}

impl TailscaleOut {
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
            return Ok(Arc::new(Self {
                tag,
                runtime: None,
                tailcat: None,
            }));
        }
        let deferred = config.on_demand;
        std::fs::create_dir_all(&config.state_directory)
            .map_err(|error| format!("create state directory: {error}"))?;
        std::fs::create_dir_all(&config.taildrop_directory)
            .map_err(|error| format!("create Taildrop directory: {error}"))?;
        let keys = keys::load_or_create(&config.state_directory)?;
        let ssh_host_key = if config.ssh_server.enabled {
            Some(Arc::new(crate::ssh::server::load_or_create_host_key(
                &config.state_directory,
            )?))
        } else {
            None
        };
        let runtime = Arc::new(runtime::Runtime::new(config, keys, ssh_host_key));
        runtime.attach_self();
        let out = Arc::new(Self {
            tag,
            runtime: Some(Arc::clone(&runtime)),
            tailcat: None,
        });
        register(&out.tag, &out);
        if !deferred {
            runtime.start();
        }
        Ok(out)
    }

    pub(crate) fn new_tailcat(outbound: &Json, test: bool) -> Result<Arc<Self>, String> {
        let settings = outbound.get("settings").unwrap_or(outbound);
        let tag = outbound
            .get("tag")
            .and_then(Json::as_str)
            .filter(|tag| !tag.is_empty())
            .unwrap_or("tailcat")
            .to_owned();
        if test {
            tailcat::refusal(settings, true).map_or(Ok(()), Err)?;
            return Ok(Arc::new(Self {
                tag,
                runtime: None,
                tailcat: None,
            }));
        }
        let runtime = tailcat::start_client(settings)?;
        Ok(Arc::new(Self {
            tag,
            runtime: None,
            tailcat: Some(runtime),
        }))
    }

    fn ensure_started(&self) {
        if let Some(runtime) = &self.runtime {
            runtime.start();
        }
    }

    #[allow(dead_code)]
    pub(crate) fn send_taildrop_file(
        &self,
        peer_stable_id: &str,
        file_name: &str,
        size: i64,
        content: &mut dyn std::io::Read,
        progress: &mut dyn FnMut(i64),
    ) -> Result<(), taildrop::TaildropError> {
        let Some(runtime) = &self.runtime else {
            return Err(taildrop::TaildropError::Unavailable);
        };
        self.ensure_started();
        runtime.send_taildrop_file(peer_stable_id, file_name, size, content, progress)
    }

    pub(crate) fn serve_tcp(&self, client: Connection, asked: &Destination, prefix: &[u8]) {
        if let Some(tailcat) = &self.tailcat {
            tailcat.serve_tcp(client, asked, prefix);
            return;
        }
        let Some(runtime) = &self.runtime else {
            eprintln!(
                "tailscale: endpoint `{}` is not ready ({})",
                self.tag,
                asked.authority()
            );
            return;
        };
        let _activity = runtime.begin_activity();
        self.ensure_started();
        let Some(plane) = runtime.wait_dataplane(std::time::Duration::from_secs(5)) else {
            eprintln!(
                "tailscale: endpoint `{}` has no active peers ({})",
                self.tag,
                asked.authority()
            );
            return;
        };
        let target = match runtime::resolve_name(runtime, asked) {
            Ok(target) => target,
            Err(error) => {
                eprintln!("tailscale: {error}");
                return;
            }
        };
        plane.serve_tcp(client, &target, prefix);
    }

    pub(crate) fn serve_udp(
        &self,
        relay: &UdpSocket,
        associate: Option<&Connection>,
        peer: Option<IpAddr>,
        stop: Option<&AtomicBool>,
    ) {
        if let Some(tailcat) = &self.tailcat {
            tailcat.serve_udp(relay, associate, peer, stop);
            return;
        }
        let Some(runtime) = &self.runtime else {
            drain_udp(relay, stop);
            return;
        };
        let _activity = runtime.begin_activity();
        self.ensure_started();
        if let Some(plane) = runtime.wait_dataplane(std::time::Duration::from_secs(5)) {
            plane.serve_udp_resolving(relay, associate, peer, stop, &|host, port| {
                runtime.resolve(host, port).into_iter().collect()
            });
            return;
        }
        let _ = relay.set_read_timeout(Some(crate::budgets::SESSION_POLL));
        let mut buf = [0u8; 512];
        loop {
            if stop.is_some_and(|stop| stop.load(std::sync::atomic::Ordering::Relaxed)) {
                return;
            }
            if let Some(plane) = runtime.dataplane() {
                plane.serve_udp_resolving(relay, associate, peer, stop, &|host, port| {
                    runtime.resolve(host, port).into_iter().collect()
                });
                return;
            }
            match relay.recv_from(&mut buf) {
                Ok(_) => {}
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock
                            | std::io::ErrorKind::TimedOut
                            | std::io::ErrorKind::Interrupted
                    ) => {}
                Err(_) => return,
            }
        }
    }
}

fn drain_udp(relay: &UdpSocket, stop: Option<&AtomicBool>) {
    let _ = relay.set_read_timeout(Some(crate::budgets::SESSION_POLL));
    let mut buf = [0u8; 512];
    loop {
        if stop.is_some_and(|stop| stop.load(std::sync::atomic::Ordering::Relaxed)) {
            break;
        }
        if let Err(error) = relay.recv_from(&mut buf)
            && !matches!(
                error.kind(),
                std::io::ErrorKind::WouldBlock
                    | std::io::ErrorKind::TimedOut
                    | std::io::ErrorKind::Interrupted
            )
        {
            break;
        }
    }
}

impl Drop for TailscaleOut {
    fn drop(&mut self) {
        if let Some(runtime) = &self.runtime {
            runtime.stop();
        }
        if let Ok(mut entries) = registry().lock() {
            entries.remove(&self.tag);
        }
    }
}

pub(crate) fn refusal(outbound: &Json) -> Option<String> {
    let settings = outbound.get("settings").unwrap_or(outbound);
    TailscaleConfig::parse(settings)
        .err()
        .map(|reason| format!("tailscale outbound: {reason}"))
}

pub(crate) fn tailcat_refusal(outbound: &Json) -> Option<String> {
    let settings = outbound.get("settings").unwrap_or(outbound);
    tailcat::refusal(settings, true).map(|reason| format!("tailcat outbound: {reason}"))
}

/// Give every live Tailscale endpoint its inbound stack, routed through the
/// endpoint's own tag in the shared routing table.
pub(crate) fn serve_inbounds(
    route: Option<&Arc<crate::proxy::RouteShared>>,
    outbound: Option<&crate::proxy::Outbound>,
    test: bool,
) {
    if test {
        return;
    }
    let Ok(entries) = registry().lock() else {
        return;
    };
    let live: Vec<Arc<TailscaleOut>> = entries.values().filter_map(Weak::upgrade).collect();
    drop(entries);
    for out in live {
        let Some(runtime) = &out.runtime else {
            continue;
        };
        if let Some(plan) = crate::proxy::tailscale_inbound(route, outbound, &out.tag) {
            runtime.install_inbound(plan);
        }
    }
}

pub(crate) fn serve_tailcat_inbounds(
    root: &Json,
    route: Option<&Arc<crate::proxy::RouteShared>>,
    outbound: Option<&crate::proxy::Outbound>,
    test: bool,
) {
    if test {
        return;
    }
    let Some(inbounds) = root.get("inbounds").and_then(Json::as_arr) else {
        return;
    };
    for (index, inbound) in inbounds.iter().enumerate() {
        let protocol = inbound
            .get("protocol")
            .and_then(Json::as_str)
            .unwrap_or_default();
        if !protocol.eq_ignore_ascii_case("tailcat") {
            continue;
        }
        let settings = inbound.get("settings").unwrap_or(inbound);
        let tag = inbound
            .get("tag")
            .and_then(Json::as_str)
            .filter(|tag| !tag.is_empty())
            .unwrap_or("tailcat-in");
        let plan = crate::proxy::tailscale_inbound(route, outbound, tag);
        match tailcat::start_inbound(settings, plan) {
            Ok(inbound) => tailcat::register_inbound(tag, inbound),
            Err(error) => {
                eprintln!("tailcat inbound inbounds[{index}]: {error}");
            }
        }
    }
}

pub(crate) fn lookup_dns(tag: &str, name: &str, v6: bool, search: bool) -> DnsLookup {
    let Some(out) = registered(tag) else {
        return DnsLookup::Failed;
    };
    let Some(runtime) = &out.runtime else {
        return DnsLookup::Failed;
    };
    let _activity = runtime.begin_activity();
    out.ensure_started();
    runtime.lookup_dns(name, v6, search)
}

pub(crate) fn serve_services(
    root: &Json,
    route: Option<&Arc<crate::proxy::RouteShared>>,
    test: bool,
) -> Result<usize, String> {
    let Some(services) = root.get("services") else {
        return Ok(0);
    };
    let Some(services) = services.as_arr() else {
        return Err("tailscale: `services` is not an array".to_owned());
    };
    let mut served = 0usize;
    for (index, service) in services.iter().enumerate() {
        let kind = service.get("type").and_then(Json::as_str).unwrap_or("");
        match kind {
            "derp" => {
                derp_service::serve(Some(root), service, route, test)
                    .map_err(|error| format!("services[{index}]: {error}"))?;
                served += 1;
            }
            other => eprintln!("service `{other}` is not supported; skipped"),
        }
    }
    Ok(served)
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
        Json::Arr(items) => items.clone(),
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
        assert!(config.exit_node_allow_lan_access);
        assert_eq!(config.advertise_tags, ["tag:server", "tag:home"]);
        assert_eq!(config.advertise_routes, ["192.168.10.0/24", "fd00::/64"]);
        assert_eq!(config.listen_port, Some(41641));
        assert_eq!(config.relay_server_port, Some(0));
        assert_eq!(
            config.relay_server_static_endpoints,
            ["192.0.2.1:40000".parse::<SocketAddr>().expect("address")]
        );
        assert_eq!(config.system_interface_name.as_deref(), Some("utun9"));
        assert_eq!(config.system_interface_mtu, Some(1280));
        assert_eq!(config.taildrop_disabled, Some(true));
        assert_eq!(
            config.taildrop_directory,
            absolute_path("/tmp/ts-state/taildrop")
        );
        assert_eq!(config.udp_timeout, Some(Duration::from_secs(30)));
    }

    #[test]
    fn config_refuses_default_routes_bare_prefixes_and_conflicting_exit_nodes() {
        let bare = document(r#"{"advertise_routes":["192.168.10.0"]}"#);
        assert!(TailscaleConfig::parse(&bare).is_err());
        for route in ["0.0.0.0/0", "10.0.0.0/0", "::/0", "fd00::/0"] {
            let default = document(&format!(r#"{{"advertise_routes":["{route}"]}}"#));
            assert!(TailscaleConfig::parse(&default).is_err());
        }
        let conflict = document(r#"{"exit_node":"exit-1","advertise_exit_node":true}"#);
        assert!(TailscaleConfig::parse(&conflict).is_err());
        let canonical = TailscaleConfig::parse(&document(
            r#"{"advertise_routes":["192.168.10.5/24","fd00::1/64"]}"#,
        ))
        .expect("parses");
        assert_eq!(canonical.advertise_routes, ["192.168.10.0/24", "fd00::/64"]);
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
        assert_eq!(
            parse_udp_timeout(&document(r#"{"udp_timeout":30}"#)).expect("seconds"),
            Some(Duration::from_secs(30))
        );
        assert_eq!(
            parse_udp_timeout(&document(r#"{"udp_timeout":null}"#)).expect("null"),
            None
        );
    }
}
