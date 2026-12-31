//! The lane config the binary is handed. One writer for every outbound, so a
//! share link, an account and a verbatim file all reach the engine the same way.

use std::net::TcpListener;
use std::path::{Path, PathBuf};

use serde_json::{Map, Value, json};

use crate::args::{Options, Outbound};
use crate::paths::{Paths, read_trim, read_trim_checked, write_private};

#[derive(Clone, Copy, Debug)]
pub struct Ports {
    pub socks: u16,
    pub http: u16,
    pub mixed: u16,
}

/// The TUN inbound `--vpn` adds to a generated config. A user config is served
/// verbatim, so it must carry its own.
#[derive(Clone, Debug)]
pub struct Vpn {
    pub engine: String,
    pub ipv6: bool,
    pub mtu: u16,
    pub name: String,
    pub dns: String,
}

impl Vpn {
    pub fn from_options(options: &Options) -> Self {
        Self {
            engine: options.vpn_engine.clone(),
            ipv6: options.vpn_ipv6,
            mtu: options.vpn_mtu,
            name: options.vpn_name.clone(),
            dns: options.vpn_dns.clone(),
        }
    }

    fn inbound(&self) -> Value {
        let mut inbound = json!({
            "protocol": "tun",
            "tag": "tun-in",
            "stack": self.engine,
            "auto_route": true,
            "mtu": self.mtu,
            "address": if self.ipv6 {
                vec!["198.18.0.1/15", "fdfe:dcba:9876::1/64"]
            } else {
                vec!["198.18.0.1/15"]
            },
        });
        if !self.name.is_empty() {
            inbound["name"] = Value::String(self.name.clone());
        }
        if self.dns != "none" {
            inbound["dns_mode"] = Value::String("hijack".to_owned());
            inbound["dns_address"] = json!([self.dns]);
        }
        inbound
    }
}

/// The hidden loopback front a WARP-chained foxy lane dials; the router sends
/// its flows to the tagged `warp` outbound, so the lane keeps one process and
/// the TUN route guard can pin the WARP edge.
pub const WARP_HOP_TAG: &str = "ferrox-warp-hop";

#[derive(Clone, Debug, Default)]
pub struct Generated {
    pub hidden_socks: Option<u16>,
    pub extra: Vec<(String, Value)>,
    pub rules: Vec<Value>,
}

#[derive(Clone, Debug)]
pub struct FoxyAccount {
    pub email: String,
    pub password: String,
}

pub fn fronts(list: &str) -> Vec<String> {
    list.split(',')
        .map(str::trim)
        .filter(|front| !front.is_empty())
        .map(str::to_owned)
        .collect()
}

/// The fronts the engine will actually listen on: Opera's socks mode drops the one it does not serve.
pub fn effective_fronts(options: &Options) -> Vec<String> {
    let opera = options.outbound == Some(Outbound::Opera);
    fronts(&options.fronts)
        .into_iter()
        .filter(|front| {
            !(opera
                && (options.opera.socks_mode == "socks" && front == "http"
                    || options.opera.socks_mode == "http" && front != "http"))
        })
        .collect()
}

pub fn port_of(front: &str, ports: Ports) -> u16 {
    match front {
        "socks" => ports.socks,
        "mixed" => ports.mixed,
        _ => ports.http,
    }
}

fn parse_bind_port(text: &str) -> Option<u16> {
    let port = text.parse::<u16>().ok()?;
    (port != 0).then_some(port)
}

/// Splits an optional `:PORT` off `--bind-address`, keeping IPv6 literals intact.
pub(crate) fn split_bind_address(raw: &str) -> Result<(&str, Option<u16>), String> {
    let raw = raw.trim();
    let invalid = || format!("bind address '{raw}' wants HOST[:PORT], [IPv6] or [IPv6]:PORT");
    if raw.is_empty()
        || raw
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace() || ch == '/')
    {
        return Err(invalid());
    }
    if let Some(rest) = raw.strip_prefix('[') {
        let Some((host, tail)) = rest.split_once(']') else {
            return Err(invalid());
        };
        if host.is_empty() || host.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(invalid());
        }
        let host = &raw[..host.len() + 2];
        if tail.is_empty() {
            return Ok((host, None));
        }
        let Some(port) = tail.strip_prefix(':') else {
            return Err(invalid());
        };
        let port = parse_bind_port(port).ok_or_else(invalid)?;
        return Ok((host, Some(port)));
    }
    if raw.contains(['[', ']']) {
        return Err(invalid());
    }
    let colons = raw.matches(':').count();
    if colons == 0 {
        return Ok((raw, None));
    }
    if colons == 1 {
        let Some((host, port)) = raw.rsplit_once(':') else {
            return Err(invalid());
        };
        if host.is_empty() {
            return Err(invalid());
        }
        let port = parse_bind_port(port).ok_or_else(invalid)?;
        return Ok((host, Some(port)));
    }
    if raw.parse::<std::net::Ipv6Addr>().is_err() {
        return Err(invalid());
    }
    Ok((raw, None))
}

fn split_host_port(value: &str, flag: &str) -> Result<(String, u64), String> {
    let Some((host, port)) = value.rsplit_once(':') else {
        return Err(format!("--{flag} wants HOST:PORT, got '{value}'"));
    };
    if host.is_empty() || port.is_empty() {
        return Err(format!("--{flag} wants HOST:PORT, got '{value}'"));
    }
    let port: u64 = port
        .parse()
        .map_err(|_| format!("--{flag} wants HOST:PORT, got '{value}'"))?;
    if port == 0 || port > 65535 {
        return Err(format!(
            "--{flag} wants a port between 1 and 65535, got '{value}'"
        ));
    }
    Ok((host.to_owned(), port))
}

fn valid_uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => byte.is_ascii_hexdigit(),
        })
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[index + 1..index + 3]).ok();
            if let Some(byte) = hex.and_then(|hex| u8::from_str_radix(hex, 16).ok()) {
                out.push(byte);
                index += 3;
                continue;
            }
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn split_domains(raw: &str) -> Result<Vec<String>, String> {
    let mut names = Vec::new();
    for item in raw.split(',') {
        let mut name = item.trim().to_lowercase().trim_end_matches('.').to_owned();
        if let Some(stripped) = name.strip_prefix("*.") {
            name = stripped.to_owned();
        }
        if let Some(stripped) = name.strip_prefix('.') {
            name = stripped.to_owned();
        }
        if name.is_empty() {
            continue;
        }
        if name.contains('/')
            || name.contains(':')
            || name.contains('*')
            || name.contains("..")
            || name.starts_with('.')
            || name.chars().any(char::is_whitespace)
        {
            return Err(format!(
                "--exclude-domains wants domain suffixes like example.com, got '{}'; nothing was started.",
                item.trim()
            ));
        }
        names.push(name);
    }
    if names.is_empty() {
        return Err(
            "--exclude-domains wants at least one domain suffix; nothing was started.".to_owned(),
        );
    }
    Ok(names)
}

fn split_ports(raw: &str) -> Result<Vec<u16>, String> {
    let mut numbers = Vec::new();
    for item in raw.split(',') {
        let value = item.trim();
        if value.is_empty() {
            continue;
        }
        let Ok(port) = value.parse::<u32>() else {
            return Err(format!(
                "--exclude-ports wants ports 1-65535, got '{value}'; nothing was started."
            ));
        };
        if port == 0 || port > 65535 {
            return Err(format!(
                "--exclude-ports wants ports 1-65535, got '{value}'; nothing was started."
            ));
        }
        numbers.push(port as u16);
    }
    if numbers.is_empty() {
        return Err("--exclude-ports wants at least one port; nothing was started.".to_owned());
    }
    Ok(numbers)
}

pub fn validate_exclusions(options: &Options) -> Result<(), String> {
    if !options.exclude_domains.is_empty() {
        split_domains(&options.exclude_domains)?;
    }
    if !options.exclude_ports.is_empty() {
        split_ports(&options.exclude_ports)?;
    }
    Ok(())
}

pub fn effective_region(options: &Options) -> String {
    let region = if options.region.is_empty() && options.country_set {
        options.country.clone()
    } else {
        options.region.clone()
    };
    region.to_lowercase()
}

pub fn stable_udid(options: &Options, paths: &Paths) -> Result<String, String> {
    if !options.veepn_udid.is_empty() {
        return Ok(options.veepn_udid.clone());
    }
    let file = paths.conf_dir.join("veepn.udid");
    match read_trim_checked(&file) {
        Ok(value) if !value.is_empty() => return Ok(value),
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(format!(
                "cannot read the saved device id {}: {error}",
                file.display()
            ));
        }
    }
    let mut bytes = [0_u8; 16];
    getrandom::fill(&mut bytes).map_err(|error| format!("cannot mint a device id: {error}"))?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let value = format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0],
        bytes[1],
        bytes[2],
        bytes[3],
        bytes[4],
        bytes[5],
        bytes[6],
        bytes[7],
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15]
    );
    write_private(&file, &format!("{value}\n"))
        .map_err(|error| format!("cannot save the device id: {error}"))?;
    Ok(value)
}

pub fn load_foxy_location(options: &mut Options, paths: &Paths) {
    if options.country_set {
        return;
    }
    let Some(line) = read_trim(&paths.location_file) else {
        return;
    };
    let mut parts = line.split_whitespace();
    let Some(country) = parts.next() else {
        return;
    };
    options.country = country.to_uppercase();
    if !options.city_set
        && let Some(city) = parts.next()
    {
        options.city = city.to_uppercase();
    }
}

pub fn load_veepn_location(options: &mut Options, paths: &Paths) {
    if !options.region.is_empty() || options.country_set {
        return;
    }
    if let Some(line) = read_trim(&paths.veepn_location) {
        options.region = line.trim().to_lowercase();
    }
}

pub fn save_veepn_location(options: &Options, paths: &Paths) -> Result<(), String> {
    let region = effective_region(options);
    if region.is_empty() {
        return Ok(());
    }
    write_private(
        &paths.veepn_location,
        &format!("{}\n", region.to_lowercase()),
    )
    .map_err(|error| format!("cannot remember the exit: {error}"))
}

pub fn load_opera_location(options: &mut Options, paths: &Paths) {
    if options.country_set {
        return;
    }
    if let Some(line) = read_trim(&paths.opera_location)
        && let Some(country) = line.split_whitespace().next()
    {
        options.country = country.to_uppercase();
        options.country_set = true;
    }
}

pub fn save_opera_location(options: &Options, paths: &Paths) -> Result<(), String> {
    if !options.country_set {
        return Ok(());
    }
    write_private(
        &paths.opera_location,
        &format!("{}\n", options.country.to_uppercase()),
    )
    .map_err(|error| format!("cannot remember the exit: {error}"))
}

pub fn load_psiphon_location(options: &mut Options, paths: &Paths) {
    if !options.psiphon.region.is_empty() {
        return;
    }
    if let Some(line) = read_trim(&paths.psiphon_location)
        && let Some(country) = line.split_whitespace().next()
    {
        options.psiphon.region = country.to_uppercase();
    }
}

pub fn save_psiphon_location(options: &Options, paths: &Paths) -> Result<(), String> {
    if options.psiphon.region.is_empty() {
        return Ok(());
    }
    write_private(
        &paths.psiphon_location,
        &format!("{} \n", options.psiphon.region.to_uppercase()),
    )
    .map_err(|error| format!("cannot remember the exit: {error}"))
}

pub fn save_foxy_location(options: &Options, paths: &Paths) -> Result<(), String> {
    if options.country.is_empty() {
        return Ok(());
    }
    write_private(
        &paths.location_file,
        &format!(
            "{} {}\n",
            options.country.to_uppercase(),
            options.city.to_uppercase()
        ),
    )
    .map_err(|error| format!("cannot remember the exit: {error}"))
}

pub fn remembered_country(paths: &Paths) -> String {
    read_trim(&paths.location_file)
        .and_then(|line| line.split_whitespace().next().map(str::to_owned))
        .unwrap_or_default()
}

pub fn remembered_city(paths: &Paths) -> String {
    read_trim(&paths.location_file)
        .and_then(|line| line.split_whitespace().nth(1).map(str::to_owned))
        .unwrap_or_default()
}

pub fn build_outbound(
    options: &Options,
    paths: &Paths,
    account: Option<&FoxyAccount>,
) -> Result<Value, String> {
    match options.outbound {
        Some(Outbound::Foxy) => foxy_outbound(options, paths, account),
        Some(Outbound::Veepn) => veepn_outbound(options, paths),
        Some(Outbound::Opera) => {
            validate_opera_options(options)?;
            Ok(opera_outbound(options, paths))
        }
        Some(Outbound::Psiphon) => psiphon_outbound(options, paths, false),
        Some(Outbound::Warp) => Ok(warp_outbound(options, paths)),
        Some(Outbound::Vless) => vless_outbound(&options.vless),
        Some(Outbound::Vmess) => vmess_outbound(options),
        Some(Outbound::Trojan) => trojan_outbound(options),
        Some(Outbound::Ss) => ss_outbound(options),
        Some(Outbound::Link) => crate::links::outbound(&options.link),
        Some(Outbound::Ikev2) => ikev2_outbound(options),
        Some(Outbound::Config) | None => Err("no outbound chosen".to_owned()),
    }
}

/// The extra outbounds and routing `--warp` and `--udp-via` add to a generated
/// foxy, psiphon, veepn or opera config. The carrier outbound itself is built after
/// this runs, so `options.upstream` already names the hidden front it must dial.
pub fn lane_plan(options: &mut Options, paths: &Paths) -> Result<Generated, String> {
    let mut generated = Generated::default();
    if !matches!(
        options.outbound,
        Some(Outbound::Foxy | Outbound::Psiphon | Outbound::Veepn | Outbound::Opera)
    ) {
        return Ok(generated);
    }
    let warp_chain = options.warp && options.upstream.is_empty();
    if warp_chain {
        let port = free_loopback_port()?;
        options.upstream = format!("socks5://127.0.0.1:{port}");
        generated.hidden_socks = Some(port);
        generated
            .extra
            .push(("warp".to_owned(), warp_outbound(options, paths)));
        generated.rules.push(json!({
            "type": "field",
            "inboundTag": [WARP_HOP_TAG],
            "outboundTag": "warp",
        }));
    }
    if options.outbound != Some(Outbound::Foxy) {
        return Ok(generated);
    }
    match options.udp_via.as_str() {
        "" | "foxy" => {}
        "warp" => {
            if !warp_chain {
                generated
                    .extra
                    .push(("warp".to_owned(), warp_outbound(options, paths)));
            }
            generated.rules.insert(
                0,
                json!({"type": "field", "network": "udp", "outboundTag": "warp"}),
            );
        }
        "psiphon" | "psiphon-cdn" => {
            let tag = format!("udp-{}", options.udp_via);
            generated
                .extra
                .push((tag.clone(), psiphon_outbound(options, paths, true)?));
            generated.rules.insert(
                0,
                json!({"type": "field", "network": "udp", "outboundTag": tag}),
            );
        }
        "direct" => {
            generated
                .extra
                .push(("udp-direct".to_owned(), json!({"protocol": "freedom"})));
            generated.rules.insert(
                0,
                json!({"type": "field", "network": "udp", "outboundTag": "udp-direct"}),
            );
        }
        "block" => {
            generated
                .extra
                .push(("udp-block".to_owned(), json!({"protocol": "blackhole"})));
            generated.rules.insert(
                0,
                json!({"type": "field", "network": "udp", "outboundTag": "udp-block"}),
            );
        }
        other => return Err(format!("unknown --udp-via lane `{other}`")),
    }
    Ok(generated)
}

pub fn warp_identity_path(options: &Options, paths: &Paths) -> PathBuf {
    if options.warp_identity.is_empty() {
        return paths.warp_identity.clone();
    }
    let path = PathBuf::from(&options.warp_identity);
    if path.is_absolute() {
        path
    } else {
        paths.conf_dir.join(path)
    }
}

fn warp_outbound(options: &Options, paths: &Paths) -> Value {
    let identity = warp_identity_path(options, paths);
    let mut settings = json!({
        "identityFile": identity.to_string_lossy(),
        "register": true,
        "mode": options.warp_mode,
    });
    if options.warp_mode == "gool-classic" {
        settings["scan"] = json!("balanced");
    }
    json!({"protocol": "warp", "settings": settings})
}

fn free_loopback_port() -> Result<u16, String> {
    std::net::TcpListener::bind(("127.0.0.1", 0))
        .and_then(|listener| listener.local_addr())
        .map(|address| address.port())
        .map_err(|error| format!("cannot reserve a loopback port for the WARP hop: {error}"))
}

fn hidden_inbound(inbound: &Value) -> bool {
    inbound.get("tag").and_then(Value::as_str) == Some(WARP_HOP_TAG)
}

fn foxy_outbound(
    options: &Options,
    paths: &Paths,
    account: Option<&FoxyAccount>,
) -> Result<Value, String> {
    let Some(account) = account else {
        return Err("no foxy account: run 'ferrox-cli login' first".to_owned());
    };
    let mut settings = Map::new();
    settings.insert("email".to_owned(), json!(account.email));
    settings.insert("password".to_owned(), json!(account.password));
    settings.insert("country".to_owned(), json!(options.country.to_uppercase()));
    settings.insert("carrier".to_owned(), json!(options.carrier));
    if !options.fxa_user_agent.is_empty() {
        settings.insert("fxaUserAgent".to_owned(), json!(options.fxa_user_agent));
    }
    if !paths.token_file.as_os_str().is_empty() {
        settings.insert(
            "tokenFile".to_owned(),
            json!(paths.token_file.to_string_lossy()),
        );
    }
    if !options.city.is_empty() {
        settings.insert("city".to_owned(), json!(options.city.to_uppercase()));
    }
    if !options.upstream.is_empty() {
        settings.insert("upstreamProxy".to_owned(), json!(options.upstream));
    }
    if !options.bind_interface.is_empty() {
        settings.insert("bindInterface".to_owned(), json!(options.bind_interface));
    }
    if !options.code.is_empty() {
        settings.insert("code".to_owned(), json!(options.code));
    }
    if !options.exclude_domains.is_empty() {
        settings.insert(
            "directDomains".to_owned(),
            json!(split_domains(&options.exclude_domains)?),
        );
    }
    if !options.exclude_ports.is_empty() {
        settings.insert(
            "directPorts".to_owned(),
            json!(split_ports(&options.exclude_ports)?),
        );
    }
    Ok(json!({"protocol": "foxy", "settings": settings}))
}

fn veepn_outbound(options: &Options, paths: &Paths) -> Result<Value, String> {
    let mut settings = Map::new();
    let region = effective_region(options);
    if !region.is_empty() {
        settings.insert("region".to_owned(), json!(region));
    }
    let listed: Vec<String> = options
        .veepn_domains
        .split(',')
        .map(str::trim)
        .filter(|url| !url.is_empty())
        .map(str::to_owned)
        .collect();
    if !listed.is_empty() {
        settings.insert("domains".to_owned(), json!(listed));
    }
    let udid = stable_udid(options, paths)?;
    if !udid.is_empty() {
        settings.insert("udid".to_owned(), json!(udid));
    }
    if !options.upstream.is_empty() {
        settings.insert("upstreamProxy".to_owned(), json!(options.upstream));
    }
    Ok(json!({"protocol": "veepn", "settings": settings}))
}

fn opera_number(raw: &str, name: &str, default: u64) -> Result<u64, String> {
    if raw.is_empty() {
        return Ok(default);
    }
    raw.parse::<u64>()
        .map_err(|_| format!("opera: {name} {raw:?} is not a number"))
}

fn valid_opera_hostname(host: &str) -> bool {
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

fn valid_opera_bind_address(raw: &str) -> bool {
    let valid_port = |text: &str| {
        !text.is_empty()
            && text.bytes().all(|byte| byte.is_ascii_digit())
            && text.parse::<u16>().is_ok_and(|port| port != 0)
    };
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
        return valid_opera_hostname(host) && valid_port(port);
    }
    valid_opera_hostname(raw)
}

fn valid_opera_host_port(raw: &str) -> bool {
    let raw = raw.trim();
    if raw.is_empty() || raw.chars().any(char::is_whitespace) || raw.contains('/') {
        return false;
    }
    if raw.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    if let Some(rest) = raw.strip_prefix('[') {
        let Some((host, after)) = rest.split_once(']') else {
            return false;
        };
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        if after.is_empty() {
            return true;
        }
        return after
            .strip_prefix(':')
            .and_then(|port| port.parse::<u16>().ok())
            .is_some_and(|port| port != 0);
    }
    if let Some((host, port)) = raw.rsplit_once(':') {
        if host.is_empty() || host.contains(':') {
            return false;
        }
        return port.parse::<u16>().is_ok_and(|port| port != 0);
    }
    true
}

fn valid_opera_bootstrap_spec(raw: &str) -> bool {
    let raw = raw.trim();
    if raw.is_empty() || raw.chars().any(char::is_whitespace) {
        return false;
    }
    let (scheme, rest) = match raw.split_once("://") {
        Some((scheme, rest)) => match scheme.to_ascii_lowercase().as_str() {
            "dns" | "udp" => ("udp", rest),
            "tcp" => ("tcp", rest),
            "http" => ("http", rest),
            "https" | "doh" => ("https", rest),
            "tls" | "dot" => ("dot", rest),
            _ => return false,
        },
        None => ("udp", raw),
    };
    if matches!(scheme, "http" | "https") {
        let (authority, _) = match rest.find('/') {
            Some(at) => (&rest[..at], &rest[at..]),
            None => (rest, "/dns-query"),
        };
        if authority.contains('@') {
            return false;
        }
        valid_opera_host_port(authority)
    } else {
        let authority = rest.split('/').next().unwrap_or(rest);
        valid_opera_host_port(authority)
    }
}

/// Mirrors the engine's `OperaSettings::validate` so invalid `--opera` options are refused before a running lane is stopped.
pub(crate) fn validate_opera_options(options: &Options) -> Result<(), String> {
    let o = &options.opera;
    if opera_number(&o.timeout, "timeout", 15)? == 0 {
        return Err("opera: timeout must be at least one second".to_owned());
    }
    if opera_number(&o.server_selection_timeout, "server selection timeout", 20)? == 0 {
        return Err("opera: server selection timeout must be at least one second".to_owned());
    }
    let repeat = opera_number(&o.discover_repeat, "discover repeat", 1)?;
    if repeat == 0 || repeat > u64::from(u32::MAX) {
        return Err("opera: discover repeat must be between 1 and 4294967295".to_owned());
    }
    if !o.fake_sni_host.is_empty()
        && (o.fake_sni_host.trim().is_empty() || o.fake_sni_host.contains(['/', ':', ' ']))
    {
        return Err(format!(
            "opera: fake-SNI host {:?} is not a hostname",
            o.fake_sni_host
        ));
    }
    let parallel = opera_number(&o.api_proxy_parallel, "API proxy parallelism", 15)?;
    if !(1..=64).contains(&parallel) {
        return Err("opera: API proxy parallelism must be between 1 and 64".to_owned());
    }
    if !o.server_selection.is_empty()
        && !matches!(o.server_selection.as_str(), "first" | "random" | "fastest")
    {
        return Err(format!(
            "opera: server selection {:?} is not first, random or fastest",
            o.server_selection
        ));
    }
    if !matches!(o.socks_mode.as_str(), "" | "both" | "socks" | "http") {
        return Err(format!(
            "opera: socks mode {:?} is not both, socks or http",
            o.socks_mode
        ));
    }
    let workers = opera_number(&o.workers, "worker count", 8)?;
    if !(1..=64).contains(&workers) {
        return Err("opera: worker count must be between 1 and 64".to_owned());
    }
    let probe_workers = opera_number(&o.probe_workers, "probe worker count", 16)?;
    if !(1..=64).contains(&probe_workers) {
        return Err("opera: probe worker count must be between 1 and 64".to_owned());
    }
    if !o.bind_address.is_empty() && !valid_opera_bind_address(&o.bind_address) {
        return Err(format!(
            "opera: bind address {:?} is not an address",
            o.bind_address
        ));
    }
    if !o.dl_limit.is_empty()
        && o.dl_limit
            .parse::<f64>()
            .map_or(true, |limit| !limit.is_finite() || limit < 0.0)
    {
        return Err(format!(
            "opera: download limit {:?} is not a number",
            o.dl_limit
        ));
    }
    let socks_mode = if o.socks_mode.is_empty() {
        "both"
    } else {
        o.socks_mode.as_str()
    };
    if socks_mode == "socks" && options.vpn {
        return Err("opera: --vpn and --socks-mode socks cannot both own the capture".to_owned());
    }
    let upstream = if o.proxy.is_empty() {
        options.upstream.as_str()
    } else {
        o.proxy.as_str()
    };
    if o.upstream_tunnel && upstream.is_empty() {
        return Err("opera: --upstream-tunnel needs an upstream proxy".to_owned());
    }
    for host in listed(&o.sni_hosts) {
        if host.trim().is_empty() || host.contains(['/', ':']) {
            return Err(format!("opera: fake-SNI host {host:?} is not a hostname"));
        }
    }
    for url in listed(&o.bootstrap_dns) {
        if !valid_opera_bootstrap_spec(&url) {
            return Err(format!(
                "opera: bootstrap resolver {url:?} is not a URL or address"
            ));
        }
    }
    if !o.override_proxy_address.is_empty() && !valid_opera_host_port(&o.override_proxy_address) {
        return Err(format!(
            "opera: override proxy address {:?} is not host[:port]",
            o.override_proxy_address
        ));
    }
    for url in listed(&o.dns_block_urls) {
        let parsed = url
            .strip_prefix("https://")
            .or_else(|| url.strip_prefix("http://"));
        if !parsed.is_some_and(|rest| rest.contains('/') && !rest.starts_with('/')) {
            return Err(format!(
                "opera: DNS block-list URL {url:?} is not an http:// or https:// URL"
            ));
        }
    }
    if opera_number(&o.dns_block_refresh, "DNS block-list refresh", 6 * 3600)? == 0 {
        return Err("opera: DNS block-list refresh must be at least one second".to_owned());
    }
    if opera_number(&o.health_secs, "health check interval", 60)? == 0 && o.verify {
        return Err("opera: health check interval must be at least one second".to_owned());
    }
    Ok(())
}

pub fn opera_outbound(options: &Options, paths: &Paths) -> Value {
    let o = &options.opera;
    let mut settings = Map::new();
    let country = if options.country_set {
        options.country.clone()
    } else {
        "auto".to_owned()
    };
    settings.insert("country".to_owned(), json!(country));
    if !options.region.is_empty() {
        settings.insert("region".to_owned(), json!(options.region));
    }
    if !o.no_session {
        let state = if o.state.is_empty() {
            paths.opera_state.clone()
        } else {
            PathBuf::from(&o.state)
        };
        settings.insert("stateFile".to_owned(), json!(state.to_string_lossy()));
    }
    let api_cache = if o.api_cache.is_empty() {
        paths.opera_api_cache.clone()
    } else {
        PathBuf::from(&o.api_cache)
    };
    settings.insert(
        "apiCacheFile".to_owned(),
        json!(api_cache.to_string_lossy()),
    );
    if !o.api_address.is_empty() {
        settings.insert("apiAddress".to_owned(), json!(o.api_address));
    }
    if !o.api_client_type.is_empty() {
        settings.insert("apiClientType".to_owned(), json!(o.api_client_type));
    }
    if !o.api_client_version.is_empty() {
        settings.insert("apiClientVersion".to_owned(), json!(o.api_client_version));
    }
    if !o.api_login.is_empty() {
        settings.insert("apiLogin".to_owned(), json!(o.api_login));
    }
    if !o.api_password.is_empty() {
        settings.insert("apiPassword".to_owned(), json!(o.api_password));
    }
    if !o.api_user_agent.is_empty() {
        settings.insert("apiUserAgent".to_owned(), json!(o.api_user_agent));
    }
    if !o.cafile.is_empty() {
        settings.insert("caCertFile".to_owned(), json!(o.cafile));
    }
    let proxy = if !o.proxy.is_empty() {
        o.proxy.clone()
    } else if !options.upstream.is_empty() {
        options.upstream.clone()
    } else {
        String::new()
    };
    if !proxy.is_empty() {
        settings.insert("upstreamProxy".to_owned(), json!(proxy));
    }
    if o.upstream_tunnel {
        settings.insert("upstreamTunnel".to_owned(), json!(true));
    }
    if !o.api_proxy.is_empty() {
        settings.insert("apiProxy".to_owned(), json!(o.api_proxy));
    }
    if !o.api_proxy_file.is_empty() {
        settings.insert("apiProxyFile".to_owned(), json!(o.api_proxy_file));
    }
    if !o.api_proxy_list_url.is_empty() {
        settings.insert("apiProxyListUrl".to_owned(), json!(o.api_proxy_list_url));
    }
    if let Some(n) = number_text(&o.api_proxy_parallel) {
        settings.insert("apiProxyParallel".to_owned(), json!(n));
    }
    if !o.proxy_blacklist.is_empty() {
        settings.insert("proxyBlacklist".to_owned(), json!(o.proxy_blacklist));
    }
    let bypass = &o.proxy_bypass;
    if !bypass.trim().is_empty() {
        settings.insert("proxyBypass".to_owned(), json!([bypass]));
    }
    if let Some(n) = number_text(&o.discover_repeat) {
        settings.insert("discoverRepeat".to_owned(), json!(n));
    }
    if !o.relay.is_empty() {
        settings.insert("relay".to_owned(), json!(o.relay));
    }
    if !o.relay_password.is_empty() {
        settings.insert("relayPassword".to_owned(), json!(o.relay_password));
    }
    if o.no_relay {
        settings.insert("noRelay".to_owned(), json!(true));
    }
    if o.no_sni {
        settings.insert("noSni".to_owned(), json!(true));
    }
    settings.insert("fakeSni".to_owned(), json!(o.fake_sni));
    if !o.fake_sni_host.is_empty() {
        settings.insert("fakeSniHost".to_owned(), json!(o.fake_sni_host));
    }
    let hosts = listed(&o.sni_hosts);
    if !hosts.is_empty() {
        settings.insert("sniHosts".to_owned(), json!(hosts));
    }
    if !o.override_proxy_address.is_empty() {
        settings.insert(
            "overrideProxyAddress".to_owned(),
            json!(o.override_proxy_address),
        );
    }
    if o.no_feed {
        settings.insert("noFeed".to_owned(), json!(true));
    }
    let bootstrap = listed(&o.bootstrap_dns);
    if !bootstrap.is_empty() {
        settings.insert("bootstrapDns".to_owned(), json!(bootstrap));
    }
    settings.insert("serverSelection".to_owned(), json!(o.server_selection));
    if !o.test_url.is_empty() {
        settings.insert("serverSelectionTestUrl".to_owned(), json!(o.test_url));
    }
    if !o.dl_limit.is_empty() {
        settings.insert("serverSelectionDlLimit".to_owned(), json!(o.dl_limit));
    }
    if let Some(secs) = number_text(&o.timeout) {
        settings.insert("timeout".to_owned(), json!(secs));
    }
    if let Some(secs) = number_text(&o.server_selection_timeout) {
        settings.insert("serverSelectionTimeout".to_owned(), json!(secs));
    }
    if let Some(n) = number_text(&o.init_retries) {
        settings.insert("initRetries".to_owned(), json!(n));
    }
    if let Some(n) = number_text(&o.init_retry_interval) {
        settings.insert("initRetryInterval".to_owned(), json!(n));
    }
    if let Some(n) = number_text(&o.refresh) {
        settings.insert("refreshSecs".to_owned(), json!(n));
    }
    if let Some(n) = number_text(&o.refresh_retry) {
        settings.insert("refreshRetry".to_owned(), json!(n));
    }
    if let Some(n) = number_text(&o.max_cycles) {
        settings.insert("maxCycles".to_owned(), json!(n));
    }
    if let Ok(n) = o.verbosity.parse::<u64>() {
        settings.insert("verbosity".to_owned(), json!(n));
    }
    settings.insert("bindAddress".to_owned(), json!(o.bind_address));
    settings.insert("socksMode".to_owned(), json!(o.socks_mode));
    if o.bypass_ir {
        settings.insert("bypassIr".to_owned(), json!(true));
    }
    if let Some(n) = number_text(&o.workers) {
        settings.insert("workers".to_owned(), json!(n));
    }
    if let Some(n) = number_text(&o.probe_workers) {
        settings.insert("probeWorkers".to_owned(), json!(n));
    }
    settings.insert("verify".to_owned(), json!(o.verify));
    if let Some(n) = number_text(&o.health_secs) {
        settings.insert("healthSecs".to_owned(), json!(n));
    }
    let include = listed(&o.split_include);
    if !include.is_empty() {
        settings.insert("splitAppsInclude".to_owned(), json!(include));
    }
    let exclude = listed(&o.split_exclude);
    if !exclude.is_empty() {
        settings.insert("splitAppsExclude".to_owned(), json!(exclude));
    }
    if !o.dp_export.is_empty() {
        settings.insert("dpExport".to_owned(), json!(o.dp_export));
    }
    let allow = listed(&o.dns_allow);
    if !allow.is_empty() {
        settings.insert("dnsAllow".to_owned(), json!(allow));
    }
    let block = listed(&o.dns_block);
    if !block.is_empty() {
        settings.insert("dnsBlock".to_owned(), json!(block));
    }
    let block_urls = listed(&o.dns_block_urls);
    if !block_urls.is_empty() {
        settings.insert("dnsBlockUrls".to_owned(), json!(block_urls));
    }
    if let Some(n) = number_text(&o.dns_block_refresh) {
        settings.insert("dnsBlockRefresh".to_owned(), json!(n));
    }
    if o.dns_direct {
        settings.insert("dnsDirect".to_owned(), json!(true));
    }
    if options.vpn {
        settings.insert("tun".to_owned(), json!(true));
    }
    if !o.proxy_user.is_empty() {
        settings.insert("proxyUser".to_owned(), json!(o.proxy_user));
        settings.insert("proxyPass".to_owned(), json!(o.proxy_pass));
    }
    json!({"protocol": "opera", "settings": settings})
}

fn number_text(value: &str) -> Option<u64> {
    if value.is_empty() {
        None
    } else {
        value.parse::<u64>().ok()
    }
}

fn listed(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(str::to_owned)
        .collect()
}

fn psiphon_outbound(options: &Options, paths: &Paths, udp: bool) -> Result<Value, String> {
    let p = &options.psiphon;
    let mut settings = Map::new();
    let state = if p.dir.is_empty() {
        paths.psiphon_dir.to_string_lossy().into_owned()
    } else {
        p.dir.clone()
    };
    settings.insert("dataRootDirectory".to_owned(), json!(state));
    if !p.bin.is_empty() {
        settings.insert("binary".to_owned(), json!(p.bin));
    }
    if !p.listen.is_empty() {
        settings.insert("listen".to_owned(), json!(p.listen));
    } else if udp {
        settings.insert("listen".to_owned(), json!("127.0.0.1:0"));
    }
    if !p.http.is_empty() {
        settings.insert("httpListen".to_owned(), json!(p.http));
    }
    if !p.region.is_empty() {
        settings.insert("region".to_owned(), json!(p.region));
    }
    match p.shape.as_str() {
        "conduit" => {
            settings.insert("protocolSelection".to_owned(), json!("conduit"));
        }
        "cdn" => {
            settings.insert("protocolSelection".to_owned(), json!("cdn_fronting"));
        }
        "auto" => {
            settings.insert("protocolSelection".to_owned(), json!("auto"));
        }
        _ => {}
    }
    if !p.ready.is_empty() {
        settings.insert(
            "readySeconds".to_owned(),
            json!(p.ready.parse::<u64>().unwrap_or(0)),
        );
    }
    if !p.base.is_empty() {
        settings.insert("baseConfig".to_owned(), json!(p.base));
    }
    if !p.entries.is_empty() {
        settings.insert("serverList".to_owned(), json!(p.entries));
    }
    if !options.upstream.is_empty() {
        settings.insert("upstreamProxy".to_owned(), json!(options.upstream));
    }
    if p.split {
        settings.insert("splitTunnelOwnRegion".to_owned(), json!(true));
    }
    let split_regions = listed(&p.split_regions);
    if !split_regions.is_empty() {
        settings.insert("splitTunnelRegions".to_owned(), json!(split_regions));
    }
    if !p.user.is_empty() {
        settings.insert("localProxyUsername".to_owned(), json!(p.user));
    }
    if !p.pass.is_empty() {
        settings.insert("localProxyPassword".to_owned(), json!(p.pass));
    }
    if !p.pool.is_empty() {
        settings.insert(
            "tunnelPoolSize".to_owned(),
            json!(p.pool.parse::<u64>().unwrap_or(0)),
        );
    }
    if !p.workers.is_empty() {
        settings.insert(
            "ConnectionWorkerPoolSize".to_owned(),
            json!(p.workers.parse::<u64>().unwrap_or(0)),
        );
    }
    if let Some(aggressive) = p.aggressive {
        settings.insert("aggressiveEstablishment".to_owned(), json!(aggressive));
    }
    let mut features = listed(&p.features);
    if p.unsafe_alerts && !features.iter().any(|item| item == "unsafe-traffic-alerts") {
        features.push("unsafe-traffic-alerts".to_owned());
    }
    if !p.location_precision.is_empty()
        && p.location_precision != "0"
        && !features.iter().any(|item| item == "coarse-location")
    {
        features.push("coarse-location".to_owned());
    }
    if !features.is_empty() {
        settings.insert("ClientFeatures".to_owned(), json!(features));
    }
    if !p.latency.is_empty() {
        let latency = p.latency.parse::<f64>().map_err(|_| {
            format!(
                "--psiphon-latency wants a finite multiplier, got '{}'; nothing was started.",
                p.latency
            )
        })?;
        if !latency.is_finite() {
            return Err(format!(
                "--psiphon-latency wants a finite multiplier, got '{}'; nothing was started.",
                p.latency
            ));
        }
        settings.insert("NetworkLatencyMultiplier".to_owned(), json!(latency));
    }
    if !p.cdn_profile.is_empty() {
        settings.insert("cdnProfile".to_owned(), json!(p.cdn_profile));
    }
    for (key, value) in [
        ("cdnIps", &p.cdn_ips),
        ("cdnSni", &p.cdn_sni),
        ("cdnSets", &p.cdn_sets),
    ] {
        let items = listed(value);
        if !items.is_empty() {
            settings.insert(key.to_owned(), json!(items));
        }
    }
    if !p.share_port.is_empty() {
        let port = p.share_port.parse::<u64>().map_err(|_| {
            format!(
                "--psiphon-share-port wants a port, got '{}'; nothing was started.",
                p.share_port
            )
        })?;
        settings.insert("shareProxyOnNetworkSocksPort".to_owned(), json!(port));
    }
    if !p.share_http.is_empty() {
        let port = p.share_http.parse::<u64>().map_err(|_| {
            format!(
                "--psiphon-share-http wants a port, got '{}'; nothing was started.",
                p.share_http
            )
        })?;
        settings.insert("shareProxyOnNetworkHttpPort".to_owned(), json!(port));
    }
    if !p.geoip.is_empty() {
        settings.insert("GeoIPDatabasePath".to_owned(), json!(p.geoip));
    }
    if p.reject_censored {
        settings.insert("rejectCensoredProxies".to_owned(), json!(true));
    }
    let reject_countries = listed(&p.reject_countries);
    if !reject_countries.is_empty() {
        settings.insert("rejectProxyCountries".to_owned(), json!(reject_countries));
    }
    if !p.compartment.is_empty() {
        settings.insert("inproxyCompartment".to_owned(), json!(p.compartment));
    }
    if p.disable_timeouts {
        settings.insert("DisableTimeouts".to_owned(), json!(true));
    }
    let dns = listed(&p.dns_alternate);
    if !dns.is_empty() {
        settings.insert("DNSResolverAlternateServers".to_owned(), json!(dns));
    }
    if !p.device_location.is_empty() {
        settings.insert("deviceLocation".to_owned(), json!(p.device_location));
    }
    if !p.device_region.is_empty() {
        settings.insert("deviceRegion".to_owned(), json!(p.device_region));
    }
    if !p.network_id.is_empty() {
        settings.insert("networkId".to_owned(), json!(p.network_id));
    }
    if !p.additional_params.is_empty() {
        settings.insert(
            "additionalParameters".to_owned(),
            json!(p.additional_params),
        );
    }
    if !p.establish_timeout.is_empty() {
        settings.insert(
            "EstablishTunnelTimeoutSeconds".to_owned(),
            json!(p.establish_timeout.parse::<u64>().unwrap_or(0)),
        );
    }
    if p.emit_bytes {
        settings.insert("emitBytesTransferred".to_owned(), json!(true));
    }
    if !p.conduit_mode.is_empty() {
        settings.insert("conduitMode".to_owned(), json!(p.conduit_mode));
    }
    if !p.conduit_timeout.is_empty() {
        settings.insert(
            "conduitTimeout".to_owned(),
            json!(p.conduit_timeout.parse::<u64>().unwrap_or(0)),
        );
    }
    if p.share {
        settings.insert("shareProxyOnNetwork".to_owned(), json!(true));
    }
    for (key, value) in [
        ("serverListURLs", &p.server_lists),
        ("ObfuscatedServerListRootURLs", &p.osl),
    ] {
        let items = listed(value);
        if !items.is_empty() {
            settings.insert(key.to_owned(), json!(items));
        }
    }
    if !p.entry_key.is_empty() {
        settings.insert(
            "ServerEntrySignaturePublicKey".to_owned(),
            json!(p.entry_key),
        );
    }
    if !p.list_key.is_empty() {
        settings.insert("serverListSignaturePublicKey".to_owned(), json!(p.list_key));
    }
    if !p.exchange_key.is_empty() {
        settings.insert("ExchangeObfuscationKey".to_owned(), json!(p.exchange_key));
    }
    Ok(json!({"protocol": "psiphon", "settings": settings}))
}

fn vless_outbound(link: &str) -> Result<Value, String> {
    if !link.starts_with("vless://") {
        return Err(format!(
            "--vless wants a vless:// share link, got '{link}'; nothing was started.\n  example: ferrox-cli up --vless 'vless://11111111-1111-1111-1111-111111111111@host:443?type=ws&security=tls&sni=host&path=/ws'"
        ));
    }
    let body = &link["vless://".len()..];
    let body = body.split('#').next().unwrap_or(body);
    let (body, query) = body.split_once('?').unwrap_or((body, ""));
    let (uuid, hostport) = body
        .rsplit_once('@')
        .ok_or_else(|| "a vless link is vless://{uuid}@{host}:{port}?{query}".to_owned())?;
    if uuid.is_empty() || hostport.is_empty() {
        return Err("a vless link is vless://{uuid}@{host}:{port}?{query}".to_owned());
    }
    if !valid_uuid(uuid) {
        return Err(format!(
            "a vless link uuid is not a UUID, got '{uuid}'; nothing was started."
        ));
    }
    let (host, port) = split_host_port(hostport, "vless")?;
    let bare_host = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host.as_str());
    if bare_host.is_empty()
        || bare_host
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace() || ch == '[' || ch == ']')
        || host.starts_with('[') != host.ends_with(']')
    {
        return Err(format!(
            "--vless wants HOST:PORT with a plain host, got '{hostport}'"
        ));
    }

    let mut params: Map<String, Value> = Map::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        params.insert(percent_decode(key), json!(percent_decode(value)));
    }
    let get = |name: &str| {
        params
            .get(name)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };

    let kind = {
        let value = get("type").to_lowercase();
        if value.is_empty() {
            "tcp".to_owned()
        } else {
            value
        }
    };
    let security = {
        let value = get("security").to_lowercase();
        if value.is_empty() {
            "none".to_owned()
        } else {
            value
        }
    };
    let sni = if get("sni").is_empty() {
        get("peer")
    } else {
        get("sni")
    };
    let host_header = get("host");
    let path = get("path");
    let service = get("serviceName");
    let mode = get("mode");
    let flow = get("flow");
    let header_type = get("headerType").to_lowercase();
    let relay = get("relay").to_lowercase();
    let encryption = get("encryption");
    if !encryption.is_empty() && encryption != "none" {
        return Err(format!(
            "`encryption={encryption}` needs --config: this converter writes plaintext vless only; nothing was started."
        ));
    }
    if get("fp").starts_with("unsafe-") || get("allowUnsafeFp") == "1" {
        return Err(
            "an unsafe fingerprint needs --config: this converter writes no fingerprint opt-in; nothing was started."
                .to_owned(),
        );
    }

    let network = match kind.as_str() {
        "raw" => "tcp",
        "websocket" => "ws",
        other => other,
    };
    let mut stream = Map::new();
    stream.insert("network".to_owned(), json!(network));
    match kind.as_str() {
        "ws" | "websocket" => {
            let mut ws = Map::new();
            let mut ws_path = if path.is_empty() {
                "/".to_owned()
            } else {
                path.clone()
            };
            if let Ok(early) = get("ed").parse::<u64>() {
                let separator = if ws_path.contains('?') { '&' } else { '?' };
                ws_path.push(separator);
                ws_path.push_str("ed=");
                ws_path.push_str(&early.to_string());
                ws.insert("maxEarlyData".to_owned(), json!(early));
            }
            if !get("eh").is_empty() {
                ws.insert("earlyDataHeaderName".to_owned(), json!(get("eh")));
            }
            ws.insert("path".to_owned(), json!(ws_path));
            if !host_header.is_empty() {
                ws.insert("headers".to_owned(), json!({"Host": host_header}));
            }
            stream.insert("wsSettings".to_owned(), Value::Object(ws));
        }
        "grpc" => {
            let mut settings = Map::new();
            settings.insert("serviceName".to_owned(), json!(service));
            if mode.to_lowercase() == "multi" || header_type == "multi" {
                settings.insert("multiMode".to_owned(), json!(true));
            }
            let authority = {
                let value = get("authority");
                if value.is_empty() {
                    host_header.clone()
                } else {
                    value
                }
            };
            if !authority.is_empty() {
                settings.insert("authority".to_owned(), json!(authority));
            }
            stream.insert("grpcSettings".to_owned(), Value::Object(settings));
        }
        "httpupgrade" => {
            let mut settings = Map::new();
            settings.insert(
                "path".to_owned(),
                json!(if path.is_empty() { "/" } else { path.as_str() }),
            );
            if !host_header.is_empty() {
                settings.insert("host".to_owned(), json!(host_header));
            }
            stream.insert("httpupgradeSettings".to_owned(), Value::Object(settings));
        }
        "xhttp" | "splithttp" => {
            let mut settings = Map::new();
            settings.insert(
                "path".to_owned(),
                json!(if path.is_empty() { "/" } else { path.as_str() }),
            );
            if !host_header.is_empty() {
                settings.insert("host".to_owned(), json!(host_header));
            }
            if !mode.is_empty() {
                settings.insert("mode".to_owned(), json!(mode));
            }
            stream.insert("xhttpSettings".to_owned(), Value::Object(settings));
        }
        "http" | "h2" | "h3" => {
            let mut settings = Map::new();
            settings.insert(
                "path".to_owned(),
                json!(if path.is_empty() { "/" } else { path.as_str() }),
            );
            if !host_header.is_empty() {
                settings.insert("host".to_owned(), json!([host_header]));
            }
            stream.insert("httpSettings".to_owned(), Value::Object(settings));
        }
        "kcp" | "mkcp" => {
            let mut settings = Map::new();
            let seed = if get("seed").is_empty() {
                path.clone()
            } else {
                get("seed")
            };
            if !seed.is_empty() {
                settings.insert("seed".to_owned(), json!(seed));
            }
            if !header_type.is_empty() && header_type != "none" {
                settings.insert("header".to_owned(), json!({"type": header_type}));
            }
            for (source, target) in [
                ("mtu", "mtu"),
                ("tti", "tti"),
                ("uplinkCapacity", "uplinkCapacity"),
                ("downlinkCapacity", "downlinkCapacity"),
                ("readBufferSize", "readBufferSize"),
                ("writeBufferSize", "writeBufferSize"),
            ] {
                if let Ok(value) = get(source).parse::<u64>() {
                    settings.insert(target.to_owned(), json!(value));
                }
            }
            if let Ok(value) = get("congestion").parse::<bool>() {
                settings.insert("congestion".to_owned(), json!(value));
            }
            stream.insert("kcpSettings".to_owned(), Value::Object(settings));
        }
        "quic" => {
            let security = {
                let value = get("quicSecurity");
                if value.is_empty() {
                    if host_header.is_empty() {
                        "none".to_owned()
                    } else {
                        host_header.clone()
                    }
                } else {
                    value
                }
            };
            let key = {
                let value = get("key");
                if value.is_empty() {
                    path.clone()
                } else {
                    value
                }
            };
            let header = if header_type.is_empty() {
                "none".to_owned()
            } else {
                header_type.clone()
            };
            stream.insert(
                "quicSettings".to_owned(),
                json!({"security": security, "key": key, "header": {"type": header}}),
            );
        }
        "tcp" | "raw" => match header_type.as_str() {
            "" | "none" => {}
            "http" => {
                let paths: Vec<&str> = path
                    .split(',')
                    .map(str::trim)
                    .filter(|path| !path.is_empty())
                    .collect();
                let path_values: Vec<&str> = if paths.is_empty() { vec!["/"] } else { paths };
                let mut request = Map::new();
                request.insert("version".to_owned(), json!("1.1"));
                request.insert("method".to_owned(), json!("GET"));
                request.insert("path".to_owned(), json!(path_values));
                if !host_header.is_empty() {
                    let hosts: Vec<&str> = host_header
                        .split(',')
                        .map(str::trim)
                        .filter(|host| !host.is_empty())
                        .collect();
                    if !hosts.is_empty() {
                        request.insert("headers".to_owned(), json!({"Host": hosts}));
                    }
                }
                stream.insert(
                    "tcpSettings".to_owned(),
                    json!({"header": {"type": "http", "request": Value::Object(request)}}),
                );
            }
            other => {
                return Err(format!(
                    "`headerType={other}` needs --config: this converter writes none and http"
                ));
            }
        },
        other => {
            return Err(format!(
                "`{other}` needs --config: this converter writes tcp, ws, grpc, httpupgrade, xhttp, kcp and quic"
            ));
        }
    }

    match security.as_str() {
        "tls" => {
            let mut tls = Map::new();
            tls.insert(
                "serverName".to_owned(),
                json!(if sni.is_empty() {
                    host.as_str()
                } else {
                    sni.as_str()
                }),
            );
            let insecure = get("insecure");
            let (name, raw) = if insecure.is_empty() {
                ("allowInsecure", get("allowInsecure"))
            } else {
                ("insecure", insecure)
            };
            let allow_insecure = match raw.to_lowercase().as_str() {
                "" | "0" | "false" => false,
                "1" | "true" => {
                    eprintln!(
                        "ferrox-cli: warning: {host} has TLS verification disabled (insecure); the connection is not authenticated"
                    );
                    true
                }
                other => {
                    return Err(format!(
                        "`{name}={other}` wants 0 or 1; nothing was started."
                    ));
                }
            };
            tls.insert("allowInsecure".to_owned(), json!(allow_insecure));
            if !get("fp").is_empty() {
                tls.insert("fingerprint".to_owned(), json!(get("fp")));
            }
            if !get("alpn").is_empty() {
                tls.insert(
                    "alpn".to_owned(),
                    json!(get("alpn").split(',').collect::<Vec<_>>()),
                );
            }
            if !get("cs").is_empty() {
                tls.insert(
                    "cipherSuites".to_owned(),
                    json!(get("cs").split(',').collect::<Vec<_>>()),
                );
            }
            if !get("cp").is_empty() {
                tls.insert(
                    "curvePreferences".to_owned(),
                    json!(get("cp").split(',').collect::<Vec<_>>()),
                );
            }
            if matches!(
                get("esr").to_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            ) {
                tls.insert("enableSessionResumption".to_owned(), json!(true));
            }
            if !get("vcn").is_empty() {
                tls.insert("verifyPeerCertByName".to_owned(), json!(get("vcn")));
            }
            let pin = if !get("pcs").is_empty() {
                get("pcs")
            } else if !get("pinnedPeerCertSha256").is_empty() {
                get("pinnedPeerCertSha256")
            } else {
                get("pinnedpeercertsha256")
            };
            if !pin.is_empty() {
                tls.insert("pinnedPeerCertSha256".to_owned(), json!(pin));
            }
            if !get("ech").is_empty() {
                tls.insert("echConfigList".to_owned(), json!(get("ech")));
            }
            stream.insert("security".to_owned(), json!("tls"));
            stream.insert("tlsSettings".to_owned(), Value::Object(tls));
        }
        "reality" => {
            if get("pbk").is_empty() {
                return Err("a reality link without `pbk` names no server key".to_owned());
            }
            let mut reality = Map::new();
            reality.insert(
                "serverName".to_owned(),
                json!(if sni.is_empty() {
                    host.as_str()
                } else {
                    sni.as_str()
                }),
            );
            reality.insert("publicKey".to_owned(), json!(get("pbk")));
            if !get("sid").is_empty() {
                reality.insert("shortId".to_owned(), json!(get("sid")));
            }
            if !get("fp").is_empty() {
                reality.insert("fingerprint".to_owned(), json!(get("fp")));
            }
            if !get("spx").is_empty() {
                reality.insert("spiderX".to_owned(), json!(get("spx")));
            }
            if !get("pqv").is_empty() {
                reality.insert("mldsa65Verify".to_owned(), json!(get("pqv")));
            }
            stream.insert("security".to_owned(), json!("reality"));
            stream.insert("realitySettings".to_owned(), Value::Object(reality));
        }
        "none" | "" => {
            stream.insert("security".to_owned(), json!("none"));
        }
        other => {
            return Err(format!("security `{other}` needs --config"));
        }
    }

    let mut user = Map::new();
    user.insert("id".to_owned(), json!(uuid));
    user.insert("encryption".to_owned(), json!("none"));
    if !flow.is_empty() && flow != "none" {
        user.insert("flow".to_owned(), json!(flow));
    }
    let mut out = json!({
        "protocol": "vless",
        "settings": {"vnext": [{"address": host, "port": port, "users": [Value::Object(user)]}]},
        "streamSettings": Value::Object(stream),
    });
    if relay == "splice" {
        out["relay"] = json!("splice");
    }
    Ok(out)
}

fn vmess_outbound(options: &Options) -> Result<Value, String> {
    if options.vmess.starts_with("vmess://") {
        return crate::links::outbound(&options.vmess);
    }
    let (host, port) = split_host_port(&options.vmess, "vmess")?;
    if options.vmess_id.is_empty() {
        return Err(
            "--vmess needs --uuid ID as well, e.g. ferrox-cli up --vmess host:443 --uuid UUID"
                .to_owned(),
        );
    }
    let network = match options.vmess_network.as_str() {
        "" | "tcp" | "raw" => "tcp",
        "ws" | "websocket" => "ws",
        other => {
            return Err(format!(
                "`{other}` is not a VMess network here: use tcp or ws, or --config"
            ));
        }
    };
    Ok(json!({
        "protocol": "vmess",
        "settings": {"vnext": [{"address": host, "port": port,
            "users": [{"id": options.vmess_id, "security": "auto"}]}]},
        "streamSettings": {"network": network},
    }))
}

fn trojan_outbound(options: &Options) -> Result<Value, String> {
    let (host, port) = split_host_port(&options.trojan, "trojan")?;
    if options.password.is_empty() {
        return Err(
            "--trojan needs --password PW as well, e.g. ferrox-cli up --trojan host:443 --password PW"
                .to_owned(),
        );
    }
    Ok(json!({
        "protocol": "trojan",
        "settings": {"servers": [{"address": host, "port": port, "password": options.password}]},
        // Trojan's credential is only protected inside TLS: the flag builder defaults to TLS like the link builder, never plaintext.
        "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": {"serverName": host}},
    }))
}

fn ss_outbound(options: &Options) -> Result<Value, String> {
    let (host, port) = split_host_port(&options.ss, "ss")?;
    if options.password.is_empty() {
        return Err(
            "--ss needs --password PW as well, e.g. ferrox-cli up --ss host:8388 --password PW"
                .to_owned(),
        );
    }
    Ok(json!({
        "protocol": "shadowsocks",
        "settings": {"servers": [{"address": host, "port": port,
            "method": options.ss_method, "password": options.password}]},
    }))
}

fn ikev2_server(raw: &str) -> Result<(String, Option<u16>), String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err("--ikev2 wants HOST[:PORT]; nothing was started.".to_owned());
    }
    if let Some(rest) = raw.strip_prefix('[') {
        let Some((host, tail)) = rest.split_once(']') else {
            return Err(format!("--ikev2 has an unterminated IPv6 host: '{raw}'"));
        };
        if host.is_empty() {
            return Err(format!("--ikev2 has no host: '{raw}'"));
        }
        if tail.is_empty() {
            return Ok((host.to_owned(), None));
        }
        let Some(port) = tail.strip_prefix(':') else {
            return Err(format!("--ikev2 wants HOST[:PORT], got '{raw}'"));
        };
        let port = port
            .parse::<u16>()
            .ok()
            .filter(|port| *port != 0)
            .ok_or_else(|| format!("--ikev2 wants a port between 1 and 65535, got '{raw}'"))?;
        return Ok((host.to_owned(), Some(port)));
    }
    if let Some((host, port)) = raw.rsplit_once(':') {
        if !host.contains(':') {
            if host.is_empty() {
                return Err(format!("--ikev2 has no host: '{raw}'"));
            }
            let port = port
                .parse::<u16>()
                .ok()
                .filter(|port| *port != 0)
                .ok_or_else(|| format!("--ikev2 wants a port between 1 and 65535, got '{raw}'"))?;
            return Ok((host.to_owned(), Some(port)));
        }
    }
    Ok((raw.to_owned(), None))
}

fn ikev2_file(flag: &str, path: &str) -> Result<String, String> {
    std::fs::read_to_string(path)
        .map_err(|error| format!("{flag}: cannot read '{path}': {error}; nothing was started."))
}

fn ikev2_outbound(options: &Options) -> Result<Value, String> {
    let (server, port) = ikev2_server(&options.ikev2)?;
    let transport = options.ikev2_transport.as_str();
    let transport = if transport == "udp-encapsulation" {
        "udp_encapsulation"
    } else {
        transport
    };
    let uses_psk = !options.ikev2_psk.is_empty();
    let uses_eap = !options.username.is_empty() || !options.password.is_empty();
    let uses_cert =
        !options.ikev2_client_cert.is_empty() || !options.ikev2_client_key.is_empty();
    if usize::from(uses_psk) + usize::from(uses_eap) + usize::from(uses_cert) != 1 {
        return Err(
            "--ikev2 needs exactly one authentication method: --ikev2-psk, --username/--password, or --ikev2-client-cert with --ikev2-client-key; nothing was started."
                .to_owned(),
        );
    }
    if uses_eap && (options.username.is_empty() || options.password.is_empty()) {
        return Err(
            "--ikev2 EAP-MSCHAPv2 needs both --username and --password; nothing was started."
                .to_owned(),
        );
    }
    if uses_cert
        && (options.ikev2_client_cert.is_empty() || options.ikev2_client_key.is_empty())
    {
        return Err(
            "--ikev2 certificate authentication needs both --ikev2-client-cert and --ikev2-client-key; nothing was started."
                .to_owned(),
        );
    }
    let mut settings = Map::new();
    settings.insert("server".to_owned(), json!(server));
    if let Some(port) = port {
        settings.insert("server_port".to_owned(), json!(port));
    }
    settings.insert("transport".to_owned(), json!(transport));
    if uses_psk {
        settings.insert("pre_shared_key".to_owned(), json!(options.ikev2_psk));
    }
    if uses_eap {
        settings.insert("username".to_owned(), json!(options.username));
        settings.insert("password".to_owned(), json!(options.password));
    }
    if !options.ikev2_local_id.is_empty() {
        settings.insert("local_id".to_owned(), json!(options.ikev2_local_id));
    }
    if !options.ikev2_remote_id.is_empty() {
        settings.insert("remote_id".to_owned(), json!(options.ikev2_remote_id));
    }
    if !options.ikev2_ca.is_empty() {
        settings.insert(
            "certificate".to_owned(),
            json!(ikev2_file("--ikev2-ca", &options.ikev2_ca)?),
        );
    }
    if uses_cert {
        settings.insert(
            "client_certificate".to_owned(),
            json!(ikev2_file(
                "--ikev2-client-cert",
                &options.ikev2_client_cert
            )?),
        );
        settings.insert(
            "client_key".to_owned(),
            json!(ikev2_file("--ikev2-client-key", &options.ikev2_client_key)?),
        );
    }
    Ok(json!({"protocol": "ikev2", "settings": settings}))
}

pub fn write_config(
    path: &Path,
    outbound: &Value,
    fronts: &str,
    ports: Ports,
    vpn: Option<&Vpn>,
    generated: Option<&Generated>,
) -> Result<(), String> {
    let mut inbounds = Vec::new();
    let opera = outbound.get("protocol").and_then(Value::as_str) == Some("opera");
    if let Some(vpn) = vpn {
        let mut inbound = vpn.inbound();
        if opera {
            let mut tun_settings = Map::new();
            for key in ["splitAppsInclude", "splitAppsExclude"] {
                if let Some(list) = outbound
                    .get("settings")
                    .and_then(|s| s.get(key))
                    .and_then(Value::as_array)
                    .filter(|list| !list.is_empty())
                {
                    tun_settings.insert(key.to_owned(), Value::Array(list.clone()));
                }
            }
            if !tun_settings.is_empty() {
                inbound["settings"] = Value::Object(tun_settings);
            }
        }
        inbounds.push(inbound);
    }
    let bind = outbound
        .get("settings")
        .and_then(|s| s.get("bindAddress"))
        .and_then(Value::as_str)
        .filter(|address| !address.is_empty())
        .unwrap_or("127.0.0.1");
    let socks_mode = outbound
        .get("settings")
        .and_then(|s| s.get("socksMode"))
        .and_then(Value::as_str)
        .unwrap_or("both");
    let (bind_host, bind_port) = split_bind_address(bind)?;
    let selected: Vec<String> = self::fronts(fronts)
        .into_iter()
        .filter(|front| {
            !(opera
                && (socks_mode == "socks" && front == "http"
                    || socks_mode == "http" && front != "http"))
        })
        .collect();
    let bind_owner = bind_port.and_then(|_| {
        let wanted: &[&str] = match socks_mode {
            "socks" => &["socks", "mixed"],
            "http" => &["http", "mixed"],
            _ => &["mixed", "socks", "http"],
        };
        wanted
            .iter()
            .find(|name| selected.iter().any(|front| front == *name))
            .copied()
    });
    let proxy_user = outbound
        .get("settings")
        .and_then(|s| s.get("proxyUser"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let proxy_pass = outbound
        .get("settings")
        .and_then(|s| s.get("proxyPass"))
        .and_then(Value::as_str)
        .unwrap_or("");
    for front in selected {
        let mut port = match front.as_str() {
            "socks" => ports.socks,
            "http" => ports.http,
            "mixed" => ports.mixed,
            other => return Err(format!("unknown front `{other}`: socks, http, mixed")),
        };
        if bind_owner == Some(front.as_str())
            && let Some(port_override) = bind_port
        {
            port = port_override;
        }
        let mut inbound = json!({"protocol": front, "listen": bind_host, "port": port});
        if opera && !proxy_user.is_empty() {
            inbound["settings"] = json!({
                "auth": "password",
                "accounts": [{"user": proxy_user, "pass": proxy_pass}],
            });
        }
        inbounds.push(inbound);
    }
    let mut outbounds = vec![outbound.clone()];
    let mut routing = Vec::new();
    if let Some(generated) = generated {
        if let Some(port) = generated.hidden_socks {
            inbounds.push(json!({
                "protocol": "socks",
                "tag": WARP_HOP_TAG,
                "listen": "127.0.0.1",
                "port": port,
            }));
        }
        for (tag, outbound) in &generated.extra {
            let mut outbound = outbound.clone();
            outbound["tag"] = Value::String(tag.clone());
            outbounds.push(outbound);
        }
        routing.extend(generated.rules.iter().cloned());
    }
    let mut document = json!({"inbounds": inbounds, "outbounds": outbounds});
    if !routing.is_empty() {
        document["routing"] = json!({"rules": routing});
    }
    let text = serde_json::to_string_pretty(&document)
        .map_err(|error| format!("cannot encode the config: {error}"))?;
    write_private(path, &format!("{text}\n"))
        .map_err(|error| format!("cannot write {}: {error}", path.display()))
}

fn engine_port(inbound: &Value) -> Option<u16> {
    let value = inbound.get("port")?;
    let port = match value {
        Value::Number(number) => number.as_u64()?,
        Value::String(text) => text.parse::<u64>().ok()?,
        _ => return None,
    };
    u16::try_from(port).ok().filter(|port| *port != 0)
}

fn adopted_ports(path: &Path, fronts: &[String], fixed: &mut [bool], ports: &mut Ports) {
    let Some(text) = read_trim(path) else {
        return;
    };
    let Ok(document) = serde_json::from_str::<Value>(&text) else {
        return;
    };
    let Some(inbounds) = document.get("inbounds").and_then(Value::as_array) else {
        return;
    };
    let names = ["socks", "http", "mixed"];
    let mut adopted: Vec<&str> = Vec::new();
    for inbound in inbounds {
        if hidden_inbound(inbound) {
            continue;
        }
        let Some(name) = inbound.get("protocol").and_then(Value::as_str) else {
            continue;
        };
        let Some(index) = names.iter().position(|candidate| *candidate == name) else {
            continue;
        };
        if !fronts.iter().any(|front| front == name)
            || fixed[index]
            || adopted.contains(&names[index])
        {
            continue;
        }
        let Some(port) = engine_port(inbound) else {
            continue;
        };
        match index {
            0 => ports.socks = port,
            1 => ports.http = port,
            _ => ports.mixed = port,
        }
        fixed[index] = true;
        adopted.push(names[index]);
    }
}

fn free_port(start: u16, taken: &[u16]) -> Option<u16> {
    for port in start..=u16::MAX {
        if !taken.contains(&port) && TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return Some(port);
        }
    }
    (1..start).find(|port| !taken.contains(port) && TcpListener::bind(("127.0.0.1", *port)).is_ok())
}

pub fn plan_ports(options: &Options, paths: &Paths, scan: bool) -> Result<Ports, String> {
    let mut ports = Ports {
        socks: options.socks,
        http: options.http,
        mixed: options.mixed,
    };
    let fronts = effective_fronts(options);
    let mut fixed = [options.socks_set, options.http_set, options.mixed_set];
    if paths.cfg.exists() {
        adopted_ports(&paths.cfg, &fronts, &mut fixed, &mut ports);
    }
    let mut taken: Vec<u16> = Vec::new();
    let names = ["socks", "http", "mixed"];
    let values = [ports.socks, ports.http, ports.mixed];
    for (index, name) in names.iter().enumerate() {
        if fronts.iter().any(|front| front == name) && fixed[index] {
            taken.push(values[index]);
        }
    }
    if scan {
        for (index, name) in names.iter().enumerate() {
            if !fronts.iter().any(|front| front == name) || fixed[index] {
                continue;
            }
            let value = match index {
                0 => ports.socks,
                1 => ports.http,
                _ => ports.mixed,
            };
            let Some(port) = free_port(value, &taken) else {
                return Err(format!(
                    "no free loopback port is left for the {name} front; nothing was started."
                ));
            };
            match index {
                0 => ports.socks = port,
                1 => ports.http = port,
                _ => ports.mixed = port,
            }
            taken.push(port);
        }
    }
    Ok(ports)
}

const CONFIG_CONVERT_DEPTH_MAX: usize = 64;

/// Reads a verbatim config in the JSON, YAML or TOML spelling the engine already accepts.
fn config_document(path: &Path, text: &str) -> Result<Value, String> {
    let extension = path
        .extension()
        .and_then(|extension| extension.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    match extension.as_str() {
        "yaml" | "yml" => {
            let value: serde_yaml_ng::Value = serde_yaml_ng::from_str(text)
                .map_err(|error| format!("failed to convert yaml to json: {error}"))?;
            yaml_value(&value, 0)
        }
        "toml" => {
            let value: toml::Value = toml::from_str(text)
                .map_err(|error| format!("failed to convert toml to map: {error}"))?;
            toml_value(&value, 0)
        }
        _ => serde_json::from_str(&strip_jsonc(text)).map_err(|error| error.to_string()),
    }
}

/// Strips the comment and trailing-comma dialect the engine accepts for `.json`, `.jsonc` and `.json5`, so the launcher reads the same file the engine would.
fn strip_jsonc(text: &str) -> std::borrow::Cow<'_, str> {
    let bytes = text.as_bytes();
    let mut cleaned = Vec::with_capacity(bytes.len());
    let mut at = 0usize;
    let mut copy = 0usize;
    while at < bytes.len() {
        match bytes[at] {
            b'"' => {
                at += 1;
                while at < bytes.len() {
                    match bytes[at] {
                        b'\\' => at += 2,
                        b'"' => {
                            at += 1;
                            break;
                        }
                        _ => at += 1,
                    }
                }
            }
            b'#' => {
                cleaned.extend_from_slice(&bytes[copy..at]);
                at += 1;
                while at < bytes.len() && !matches!(bytes[at], b'\n' | b'\r') {
                    at += 1;
                }
                copy = at;
            }
            b'/' if bytes.get(at + 1) == Some(&b'/') => {
                cleaned.extend_from_slice(&bytes[copy..at]);
                at += 2;
                while at < bytes.len() && !matches!(bytes[at], b'\n' | b'\r') {
                    at += 1;
                }
                copy = at;
            }
            b'/' if bytes.get(at + 1) == Some(&b'*') => {
                cleaned.extend_from_slice(&bytes[copy..at]);
                at += 2;
                while at + 1 < bytes.len() && !(bytes[at] == b'*' && bytes[at + 1] == b'/') {
                    if bytes[at] == b'\n' {
                        cleaned.push(b'\n');
                    }
                    at += 1;
                }
                at = (at + 2).min(bytes.len());
                copy = at;
            }
            _ => at += 1,
        }
    }
    cleaned.extend_from_slice(&bytes[copy..]);
    let mut out = Vec::with_capacity(cleaned.len());
    let mut at = 0usize;
    while at < cleaned.len() {
        if cleaned[at] == b'"' {
            let start = at;
            at += 1;
            while at < cleaned.len() {
                match cleaned[at] {
                    b'\\' => at += 2,
                    b'"' => {
                        at += 1;
                        break;
                    }
                    _ => at += 1,
                }
            }
            out.extend_from_slice(&cleaned[start..at.min(cleaned.len())]);
            continue;
        }
        if cleaned[at] == b',' {
            let mut next = at + 1;
            while next < cleaned.len() && cleaned[next].is_ascii_whitespace() {
                next += 1;
            }
            if matches!(cleaned.get(next), Some(b'}' | b']')) {
                at += 1;
                continue;
            }
        }
        out.push(cleaned[at]);
        at += 1;
    }
    match String::from_utf8(out) {
        Ok(cleaned) => std::borrow::Cow::Owned(cleaned),
        Err(error) => {
            std::borrow::Cow::Owned(String::from_utf8_lossy(error.as_bytes()).into_owned())
        }
    }
}

fn yaml_value(value: &serde_yaml_ng::Value, depth: usize) -> Result<Value, String> {
    use serde_yaml_ng::Value as Yaml;
    if depth > CONFIG_CONVERT_DEPTH_MAX {
        return Err("failed to convert yaml to json: nesting too deep".to_owned());
    }
    Ok(match value {
        Yaml::Null => Value::Null,
        Yaml::Bool(value) => Value::Bool(*value),
        Yaml::Number(number) => {
            if let Some(value) = number.as_i64() {
                Value::Number(value.into())
            } else if let Some(value) = number.as_u64() {
                Value::Number(value.into())
            } else if let Some(value) = number.as_f64().and_then(serde_json::Number::from_f64) {
                Value::Number(value)
            } else {
                return Err(format!(
                    "failed to convert yaml to json: unsupported number {number:?}"
                ));
            }
        }
        Yaml::String(value) => Value::String(value.clone()),
        Yaml::Sequence(items) => Value::Array(
            items
                .iter()
                .map(|item| yaml_value(item, depth + 1))
                .collect::<Result<_, _>>()?,
        ),
        Yaml::Mapping(map) => yaml_mapping(map, depth)?,
        Yaml::Tagged(tagged) => yaml_value(&tagged.value, depth + 1)?,
    })
}

fn yaml_mapping(map: &serde_yaml_ng::Mapping, depth: usize) -> Result<Value, String> {
    if depth > CONFIG_CONVERT_DEPTH_MAX {
        return Err("failed to convert yaml to json: nesting too deep".to_owned());
    }
    let mut explicit: Vec<(String, Value)> = Vec::new();
    let mut merge_values = Vec::new();
    for (key, value) in map {
        let key = yaml_key(key)?;
        if key == "<<"
            && matches!(
                value,
                serde_yaml_ng::Value::Mapping(_) | serde_yaml_ng::Value::Sequence(_)
            )
        {
            merge_values.push(value);
        } else {
            if explicit.iter().any(|(have, _)| have == &key) {
                return Err(format!(
                    "failed to convert yaml to json: duplicate map key {key:?}"
                ));
            }
            explicit.push((key, yaml_value(value, depth + 1)?));
        }
    }
    let mut inherited: Vec<(String, Value)> = Vec::new();
    for value in merge_values {
        for source in yaml_merge_sources(value, depth + 1)? {
            let Value::Object(source) = source else {
                continue;
            };
            for (key, value) in source {
                if !explicit.iter().any(|(have, _)| have == &key)
                    && !inherited.iter().any(|(have, _)| have == &key)
                {
                    inherited.push((key, value));
                }
            }
        }
    }
    explicit.extend(inherited);
    explicit.sort_by(|left, right| left.0.cmp(&right.0));
    let mut out = Map::new();
    for (key, value) in explicit {
        out.insert(key, value);
    }
    Ok(Value::Object(out))
}

fn yaml_key(key: &serde_yaml_ng::Value) -> Result<String, String> {
    use serde_yaml_ng::Value as Yaml;
    match key {
        Yaml::String(key) => Ok(key.clone()),
        Yaml::Number(number) => number
            .as_i64()
            .map(|value| value.to_string())
            .or_else(|| number.as_u64().map(|value| value.to_string()))
            .ok_or_else(|| {
                format!("failed to convert yaml to json: map key {number:?} is not an integer")
            }),
        key => Err(format!(
            "failed to convert yaml to json: map key {key:?} is not a string"
        )),
    }
}

fn yaml_merge_sources(value: &serde_yaml_ng::Value, depth: usize) -> Result<Vec<Value>, String> {
    if depth > CONFIG_CONVERT_DEPTH_MAX {
        return Err("failed to convert yaml to json: nesting too deep".to_owned());
    }
    match value {
        serde_yaml_ng::Value::Mapping(map) => Ok(vec![yaml_mapping(map, depth)?]),
        serde_yaml_ng::Value::Sequence(items) => items
            .iter()
            .map(|item| match item {
                serde_yaml_ng::Value::Mapping(map) => yaml_mapping(map, depth + 1),
                _ => Err("failed to convert yaml to json: merge value is not a mapping".to_owned()),
            })
            .collect(),
        _ => Err("failed to convert yaml to json: merge value is not a mapping".to_owned()),
    }
}

fn toml_value(value: &toml::Value, depth: usize) -> Result<Value, String> {
    if depth > CONFIG_CONVERT_DEPTH_MAX {
        return Err("failed to convert toml to map: nesting too deep".to_owned());
    }
    Ok(match value {
        toml::Value::String(value) => Value::String(value.clone()),
        toml::Value::Integer(value) => Value::Number((*value).into()),
        toml::Value::Float(value) => {
            let Some(number) = value
                .is_finite()
                .then(|| serde_json::Number::from_f64(*value))
                .flatten()
            else {
                return Err(format!(
                    "failed to convert toml to map: unsupported number {value}"
                ));
            };
            Value::Number(number)
        }
        toml::Value::Boolean(value) => Value::Bool(*value),
        toml::Value::Datetime(value) => Value::String(value.to_string()),
        toml::Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|item| toml_value(item, depth + 1))
                .collect::<Result<_, _>>()?,
        ),
        toml::Value::Table(table) => Value::Object(
            table
                .iter()
                .map(|(key, value)| Ok((key.clone(), toml_value(value, depth + 1)?)))
                .collect::<Result<Map<String, Value>, String>>()?,
        ),
    })
}

pub fn front_listeners(path: &Path, list: &str) -> Vec<(String, String)> {
    let document = read_trim_checked(path)
        .ok()
        .and_then(|text| config_document(path, &text).ok());
    let inbounds = document
        .as_ref()
        .and_then(|document| document.get("inbounds"))
        .and_then(Value::as_array);
    fronts(list)
        .into_iter()
        .map(|front| {
            let listen = inbounds
                .and_then(|inbounds| {
                    inbounds.iter().find(|inbound| {
                        !hidden_inbound(inbound)
                            && inbound.get("protocol").and_then(Value::as_str)
                                == Some(front.as_str())
                    })
                })
                .and_then(|inbound| inbound.get("listen"))
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            (front, listen)
        })
        .collect()
}

pub fn config_fronts(
    path: &str,
    proxy: bool,
    fronts_set: bool,
    asked: &str,
) -> Result<String, String> {
    let text = read_trim_checked(Path::new(path))
        .map_err(|error| format!("cannot read config {path}: {error}"))?;
    let document = config_document(Path::new(path), &text)
        .map_err(|error| format!("cannot read config {path}: {error}"))?;
    let mut order: Vec<String> = Vec::new();
    if let Some(inbounds) = document.get("inbounds").and_then(Value::as_array) {
        for inbound in inbounds {
            if hidden_inbound(inbound) {
                continue;
            }
            let Some(name) = inbound.get("protocol").and_then(Value::as_str) else {
                continue;
            };
            if !matches!(name, "socks" | "http" | "mixed") {
                continue;
            }
            let Some(_port) = engine_port(inbound) else {
                return Err(format!("inbound `{name}` has no port in 1-65535"));
            };
            if !order.iter().any(|front| front == name) {
                order.push(name.to_owned());
            }
        }
    }
    if fronts_set {
        let wanted = fronts(asked);
        for front in &wanted {
            if !order.contains(front) {
                return Err(format!(
                    "the config serves no {front} inbound; --fronts names it"
                ));
            }
        }
        order.retain(|front| wanted.contains(front));
    }
    if proxy {
        if order.is_empty() {
            return Err(
                "the config serves no socks, http or mixed inbound; --vpn-proxy needs one"
                    .to_owned(),
            );
        }
        if let Some(inbounds) = document.get("inbounds").and_then(Value::as_array) {
            for inbound in inbounds {
                if hidden_inbound(inbound) {
                    continue;
                }
                let Some(name) = inbound.get("protocol").and_then(Value::as_str) else {
                    continue;
                };
                if !order.iter().any(|front| front == name) {
                    continue;
                }
                let listen = inbound.get("listen").and_then(Value::as_str);
                if listen == Some("::1") {
                    return Err(format!(
                        "inbound `{name}` listens on ::1; --vpn-proxy points the Windows proxy at 127.0.0.1, so use 127.0.0.1"
                    ));
                }
                let loopback =
                    listen.is_some_and(|listen| listen == "localhost" || listen == "127.0.0.1");
                if !loopback {
                    return Err(format!(
                        "inbound `{name}` listens on {}, not loopback; --vpn-proxy needs 127.0.0.1",
                        listen.unwrap_or("all interfaces")
                    ));
                }
            }
        }
    }
    Ok(order.join(","))
}

/// Whether a verbatim config already carries the device `--vpn` would otherwise add.
pub fn config_has_tun(path: &str) -> Result<bool, String> {
    let text = read_trim_checked(Path::new(path))
        .map_err(|error| format!("cannot read config {path}: {error}"))?;
    let document = config_document(Path::new(path), &text)
        .map_err(|error| format!("cannot read config {path}: {error}"))?;
    Ok(document
        .get("inbounds")
        .and_then(Value::as_array)
        .is_some_and(|inbounds| {
            inbounds.iter().any(|inbound| {
                matches!(
                    inbound.get("protocol").and_then(Value::as_str),
                    Some("tun" | "utun" | "wintun" | "tun2socks")
                )
            })
        }))
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "ferrox-cli-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |span| span.subsec_nanos())
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn options() -> Options {
        Options {
            fronts: "socks,http,mixed".to_owned(),
            fronts_set: false,
            socks: 10808,
            http: 8080,
            mixed: 10809,
            socks_set: false,
            http_set: false,
            mixed_set: false,
            ..Options::default()
        }
    }

    #[test]
    fn fronts_trims_and_drops_empty_entries() {
        assert_eq!(fronts(" socks, ,http , mixed"), ["socks", "http", "mixed"]);
        assert_eq!(fronts(" , "), Vec::<String>::new());
    }

    #[test]
    fn effective_fronts_follow_opera_socks_mode() {
        let mut options = options();
        assert_eq!(effective_fronts(&options), ["socks", "http", "mixed"]);
        options.outbound = Some(Outbound::Opera);
        options.opera.socks_mode = "socks".to_owned();
        assert_eq!(effective_fronts(&options), ["socks", "mixed"]);
        options.opera.socks_mode = "http".to_owned();
        assert_eq!(effective_fronts(&options), ["http"]);
        options.opera.socks_mode = "both".to_owned();
        assert_eq!(effective_fronts(&options), ["socks", "http", "mixed"]);
        options.fronts = "http".to_owned();
        options.opera.socks_mode = "socks".to_owned();
        assert_eq!(effective_fronts(&options), Vec::<String>::new());
    }

    #[test]
    fn ports_follow_the_front_name() {
        let ports = Ports {
            socks: 1,
            http: 2,
            mixed: 3,
        };
        assert_eq!(port_of("socks", ports), 1);
        assert_eq!(port_of("http", ports), 2);
        assert_eq!(port_of("mixed", ports), 3);
    }

    #[test]
    fn exclude_domains_normalize_star_and_dot() {
        assert_eq!(
            split_domains("*.Example.COM., .lan, printer").unwrap(),
            ["example.com", "lan", "printer"]
        );
    }

    #[test]
    fn exclude_domains_refuse_the_shapes_a_suffix_cannot_be() {
        assert!(split_domains("a/b").is_err());
        assert!(split_domains("a:1").is_err());
        assert!(split_domains("*.example..com").is_err());
        assert!(split_domains(" , ").is_err());
    }

    #[test]
    fn exclude_ports_refuse_zero_and_overflow() {
        assert_eq!(split_ports("22, 443").unwrap(), [22, 443]);
        assert!(split_ports("0").is_err());
        assert!(split_ports("65536").is_err());
        assert!(split_ports("http").is_err());
        assert!(split_ports(" ").is_err());
    }

    #[test]
    fn vless_ws_tls_matches_the_reference_shape() {
        let outbound = vless_outbound(
            "vless://11111111-1111-1111-1111-111111111111@host.test:443?type=ws&security=tls&sni=edge.example&host=cdn.example&path=%2Fws#name",
        )
        .unwrap();
        assert_eq!(outbound["protocol"], "vless");
        assert_eq!(outbound["settings"]["vnext"][0]["address"], "host.test");
        assert_eq!(outbound["settings"]["vnext"][0]["port"], 443);
        assert_eq!(
            outbound["settings"]["vnext"][0]["users"][0]["id"],
            "11111111-1111-1111-1111-111111111111"
        );
        assert_eq!(outbound["streamSettings"]["network"], "ws");
        assert_eq!(outbound["streamSettings"]["security"], "tls");
        assert_eq!(
            outbound["streamSettings"]["tlsSettings"]["serverName"],
            "edge.example"
        );
        assert_eq!(outbound["streamSettings"]["wsSettings"]["path"], "/ws");
        assert_eq!(
            outbound["streamSettings"]["wsSettings"]["headers"]["Host"],
            "cdn.example"
        );
    }

    #[test]
    fn vless_link_carries_the_relay_mode() {
        let copy =
            vless_outbound("vless://11111111-1111-1111-1111-111111111111@host.test:443?type=tcp")
                .unwrap();
        assert!(
            copy.get("relay").is_none(),
            "copy is the default and emits no key"
        );
        let splice = vless_outbound(
            "vless://11111111-1111-1111-1111-111111111111@host.test:443?type=tcp&relay=splice",
        )
        .unwrap();
        assert_eq!(splice["relay"], "splice");
        let unknown = vless_outbound(
            "vless://11111111-1111-1111-1111-111111111111@host.test:443?type=tcp&relay=bogus",
        )
        .unwrap();
        assert!(
            unknown.get("relay").is_none(),
            "an unknown mode falls back to copy"
        );
    }

    #[test]
    fn vmess_network_names_a_transport_this_cli_can_build() {
        let mut options = options();
        options.vmess = "host:443".to_owned();
        options.vmess_id = "uuid".to_owned();
        options.vmess_network = "websocket".to_owned();
        let outbound = vmess_outbound(&options).unwrap();
        assert_eq!(outbound["streamSettings"]["network"], "ws");
        options.vmess_network = "quic".to_owned();
        let error = vmess_outbound(&options).unwrap_err();
        assert!(error.contains("use tcp or ws"));
    }

    #[test]
    fn vless_tls_reads_allow_insecure_from_either_spelling() {
        let permissive =
            vless_outbound("vless://11111111-1111-1111-1111-111111111111@host.test:443?type=tcp&security=tls&allowInsecure=1")
                .unwrap();
        assert_eq!(
            permissive["streamSettings"]["tlsSettings"]["allowInsecure"],
            true
        );
        let legacy =
            vless_outbound("vless://11111111-1111-1111-1111-111111111111@host.test:443?type=tcp&security=tls&insecure=true")
                .unwrap();
        assert_eq!(
            legacy["streamSettings"]["tlsSettings"]["allowInsecure"],
            true
        );
        let strict = vless_outbound(
            "vless://11111111-1111-1111-1111-111111111111@host.test:443?type=tcp&security=tls",
        )
        .unwrap();
        assert_eq!(
            strict["streamSettings"]["tlsSettings"]["allowInsecure"],
            false
        );
        assert!(
            vless_outbound("vless://11111111-1111-1111-1111-111111111111@host.test:443?type=tcp&security=tls&allowInsecure=maybe")
                .is_err()
        );
    }

    #[test]
    fn vless_tls_prefers_the_insecure_spelling() {
        let off = vless_outbound(
            "vless://11111111-1111-1111-1111-111111111111@host.test:443?type=tcp&security=tls&allowInsecure=1&insecure=0",
        )
        .unwrap();
        assert_eq!(off["streamSettings"]["tlsSettings"]["allowInsecure"], false);
        let on = vless_outbound(
            "vless://11111111-1111-1111-1111-111111111111@host.test:443?type=tcp&security=tls&allowInsecure=0&insecure=1",
        )
        .unwrap();
        assert_eq!(on["streamSettings"]["tlsSettings"]["allowInsecure"], true);
    }

    #[test]
    fn vless_tcp_carries_the_http_header_type() {
        let outbound = vless_outbound(
            "vless://11111111-1111-1111-1111-111111111111@host.test:443?type=tcp&headerType=http&host=cdn.example&path=%2Fa",
        )
        .unwrap();
        let header = &outbound["streamSettings"]["tcpSettings"]["header"];
        assert_eq!(header["type"], "http");
        assert_eq!(header["request"]["path"][0], "/a");
        assert_eq!(header["request"]["headers"]["Host"][0], "cdn.example");
        assert!(vless_outbound("vless://11111111-1111-1111-1111-111111111111@host.test:443?type=tcp&headerType=srtp").is_err());
    }

    #[test]
    fn exclusions_are_validated_before_any_account_is_resolved() {
        let mut options = options();
        options.exclude_domains = "*.Example.COM, .lan".to_owned();
        options.exclude_ports = "22,443".to_owned();
        assert_eq!(validate_exclusions(&options), Ok(()));
        options.exclude_domains = "a/b".to_owned();
        assert!(validate_exclusions(&options).is_err());
        options.exclude_domains.clear();
        options.exclude_ports = "65536".to_owned();
        assert!(validate_exclusions(&options).is_err());
    }

    #[test]
    fn vless_link_refuses_a_non_uuid_encryption_and_unsafe_fingerprint() {
        assert!(vless_outbound("vless://not-a-uuid@host.test:443?type=tcp").is_err());
        let encrypted = vless_outbound(
            "vless://11111111-1111-1111-1111-111111111111@host.test:443?type=tcp&encryption=mlkem768x25519plus.native.0rtt.key",
        )
        .unwrap_err();
        assert!(encrypted.contains("--config"), "{encrypted}");
        let unsafe_fp = vless_outbound(
            "vless://11111111-1111-1111-1111-111111111111@host.test:443?type=tcp&security=tls&fp=unsafe-chrome",
        )
        .unwrap_err();
        assert!(unsafe_fp.contains("--config"), "{unsafe_fp}");
    }

    #[test]
    fn vless_reality_without_a_key_is_refused() {
        let error = vless_outbound(
            "vless://11111111-1111-1111-1111-111111111111@host:443?security=reality",
        )
        .unwrap_err();
        assert!(error.contains("pbk"));
    }

    #[test]
    fn vless_unknown_carrier_needs_a_config() {
        let error =
            vless_outbound("vless://11111111-1111-1111-1111-111111111111@host:443?type=faketcp")
                .unwrap_err();
        assert!(error.contains("--config"));
    }

    #[test]
    fn plan_ports_adopts_the_config_ports_but_a_named_flag_wins() {
        let dir = scratch("ports");
        let paths = Paths::with_dirs(dir.clone(), dir.join("state"), None);
        std::fs::write(
            &paths.cfg,
            r#"{"inbounds":[{"protocol":"socks","port":19080},{"protocol":"http","port":19081}]}"#,
        )
        .unwrap();
        let mut options = options();
        options.fronts = "socks,http".to_owned();
        assert_eq!(plan_ports(&options, &paths, false).unwrap().socks, 19080);
        assert_eq!(plan_ports(&options, &paths, false).unwrap().http, 19081);
        options.http_set = true;
        options.http = 28080;
        assert_eq!(plan_ports(&options, &paths, false).unwrap().http, 28080);
    }

    #[test]
    fn an_exhausted_upward_scan_does_not_keep_the_occupied_port() {
        assert_ne!(free_port(65535, &[65535]), Some(65535));
    }

    #[test]
    fn an_unreadable_device_id_is_reported_and_left_in_place() {
        let dir = scratch("udid");
        let paths = Paths::with_dirs(dir.clone(), dir.join("state"), None);
        std::fs::create_dir_all(&paths.conf_dir).unwrap();
        let file = paths.conf_dir.join("veepn.udid");
        std::fs::write(
            &file,
            vec![b'x'; crate::paths::MAX_PRIVATE_BYTES as usize + 1],
        )
        .unwrap();
        assert!(stable_udid(&options(), &paths).is_err());
        assert_eq!(
            std::fs::metadata(&file).unwrap().len(),
            crate::paths::MAX_PRIVATE_BYTES + 1
        );
    }

    #[test]
    fn plan_ports_scans_when_asked() {
        let dir = scratch("scan");
        let paths = Paths::with_dirs(dir.clone(), dir.join("state"), Some("work"));
        let mut options = options();
        options.fronts = "socks".to_owned();
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let taken = listener.local_addr().unwrap().port();
        options.socks = taken;
        let ports = plan_ports(&options, &paths, true).unwrap();
        assert_ne!(ports.socks, taken);
        drop(listener);
    }

    #[test]
    fn write_config_writes_every_named_front_and_no_other() {
        let dir = scratch("write");
        let paths = Paths::with_dirs(dir.clone(), dir.join("state"), None);
        let outbound = serde_json::json!({"protocol": "freedom"});
        let ports = Ports {
            socks: 1,
            http: 2,
            mixed: 3,
        };
        write_config(&paths.cfg, &outbound, "socks,mixed", ports, None, None).unwrap();
        let document: Value =
            serde_json::from_str(&std::fs::read_to_string(&paths.cfg).unwrap()).unwrap();
        assert_eq!(document["inbounds"][0]["protocol"], "socks");
        assert_eq!(document["inbounds"][0]["port"], 1);
        assert_eq!(document["inbounds"][1]["protocol"], "mixed");
        assert_eq!(document["inbounds"][1]["port"], 3);
        assert_eq!(document["outbounds"][0]["protocol"], "freedom");
    }

    #[test]
    fn write_config_puts_the_tun_inbound_first_with_the_selected_engine() {
        let dir = scratch("tun");
        let paths = Paths::with_dirs(dir.clone(), dir.join("state"), None);
        let outbound = serde_json::json!({"protocol": "freedom"});
        let ports = Ports {
            socks: 1,
            http: 2,
            mixed: 3,
        };
        let vpn = Vpn {
            engine: "userspace".to_owned(),
            ipv6: true,
            mtu: 1400,
            name: "ferrox9".to_owned(),
            dns: "192.0.2.53".to_owned(),
        };
        write_config(&paths.cfg, &outbound, "socks", ports, Some(&vpn), None).unwrap();
        let document: Value =
            serde_json::from_str(&std::fs::read_to_string(&paths.cfg).unwrap()).unwrap();
        assert_eq!(document["inbounds"][0]["protocol"], "tun");
        assert_eq!(document["inbounds"][0]["stack"], "userspace");
        assert_eq!(document["inbounds"][0]["auto_route"], true);
        assert_eq!(document["inbounds"][0]["mtu"], 1400);
        assert_eq!(document["inbounds"][0]["name"], "ferrox9");
        assert_eq!(document["inbounds"][0]["dns_mode"], "hijack");
        assert_eq!(document["inbounds"][0]["dns_address"][0], "192.0.2.53");
        assert_eq!(
            document["inbounds"][0]["address"][1],
            "fdfe:dcba:9876::1/64"
        );
        assert_eq!(document["inbounds"][1]["protocol"], "socks");
    }

    #[test]
    fn psiphon_settings_carry_the_native_engine_options() {
        let dir = scratch("psiphon");
        let paths = Paths::with_dirs(dir.clone(), dir.join("state"), None);
        let mut options = options();
        options.outbound = Some(Outbound::Psiphon);
        options.psiphon.region = "NL".to_owned();
        options.psiphon.shape = "cdn".to_owned();
        options.psiphon.aggressive = Some(true);
        options.psiphon.split = true;
        options.psiphon.split_regions = "US, CA".to_owned();
        options.psiphon.cdn_ips = "192.0.2.1".to_owned();
        let outbound = build_outbound(&options, &paths, None).unwrap();
        assert_eq!(outbound["protocol"], "psiphon");
        assert_eq!(outbound["settings"]["region"], "NL");
        assert_eq!(outbound["settings"]["protocolSelection"], "cdn_fronting");
        assert_eq!(outbound["settings"]["aggressiveEstablishment"], true);
        assert_eq!(outbound["settings"]["splitTunnelOwnRegion"], true);
        assert_eq!(outbound["settings"]["splitTunnelRegions"][1], "CA");
        assert_eq!(outbound["settings"]["cdnIps"][0], "192.0.2.1");
        assert_eq!(
            outbound["settings"]["dataRootDirectory"],
            paths.psiphon_dir.to_string_lossy().as_ref()
        );
    }

    #[test]
    fn a_split_psiphon_lane_keeps_the_shell_tag_and_an_ephemeral_port() {
        let dir = scratch("psiphon-udp");
        let paths = Paths::with_dirs(dir.clone(), dir.join("state"), None);
        let mut options = options();
        options.outbound = Some(Outbound::Foxy);
        options.udp_via = "psiphon-cdn".to_owned();
        options.psiphon.shape = "cdn".to_owned();
        options.psiphon.aggressive = Some(true);
        options.psiphon.cdn_profile = "fronted".to_owned();
        let generated = lane_plan(&mut options, &paths).unwrap();
        let (tag, outbound) = &generated.extra[0];
        assert_eq!(tag, "udp-psiphon-cdn");
        assert_eq!(outbound["settings"]["listen"], "127.0.0.1:0");
        assert_eq!(outbound["settings"]["cdnProfile"], "fronted");
        assert_eq!(generated.rules[0]["outboundTag"], "udp-psiphon-cdn");
    }

    #[test]
    fn foxy_outbound_carries_the_bind_interface() {
        let dir = scratch("foxy-bind");
        let paths = Paths::with_dirs(dir.clone(), dir.join("state"), None);
        let account = FoxyAccount {
            email: "lane@example.com".to_owned(),
            password: "not-a-secret".to_owned(),
        };
        let mut options = options();
        options.outbound = Some(Outbound::Foxy);
        options.bind_interface = "en0".to_owned();
        let outbound = build_outbound(&options, &paths, Some(&account)).unwrap();
        assert_eq!(outbound["settings"]["bindInterface"], "en0");
        options.bind_interface.clear();
        let outbound = build_outbound(&options, &paths, Some(&account)).unwrap();
        assert!(outbound["settings"].get("bindInterface").is_none());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn write_config_chains_a_psiphon_lane_through_warp() {
        let dir = scratch("psiphon-warp");
        let paths = Paths::with_dirs(dir.clone(), dir.join("state"), None);
        let mut options = options();
        options.outbound = Some(Outbound::Psiphon);
        options.warp = true;
        let generated = lane_plan(&mut options, &paths).unwrap();
        let hidden = generated.hidden_socks.expect("warp needs a hidden front");
        let outbound = build_outbound(&options, &paths, None).unwrap();
        assert_eq!(
            outbound["settings"]["upstreamProxy"],
            format!("socks5://127.0.0.1:{hidden}")
        );
        let ports = Ports {
            socks: 1,
            http: 2,
            mixed: 3,
        };
        write_config(
            &paths.cfg,
            &outbound,
            "socks",
            ports,
            None,
            Some(&generated),
        )
        .unwrap();
        let document: Value =
            serde_json::from_str(&std::fs::read_to_string(&paths.cfg).unwrap()).unwrap();
        assert_eq!(document["outbounds"][0]["protocol"], "psiphon");
        assert_eq!(document["outbounds"][1]["protocol"], "warp");
        assert_eq!(
            document["routing"]["rules"][0]["inboundTag"][0],
            WARP_HOP_TAG
        );
    }

    #[test]
    fn write_config_chains_a_veepn_lane_through_warp() {
        let dir = scratch("veepn-warp");
        let paths = Paths::with_dirs(dir.clone(), dir.join("state"), None);
        let mut options = options();
        options.outbound = Some(Outbound::Veepn);
        options.warp = true;
        options.warp_mode = "mim".to_owned();
        let generated = lane_plan(&mut options, &paths).unwrap();
        let hidden = generated.hidden_socks.expect("warp needs a hidden front");
        let outbound = build_outbound(&options, &paths, None).unwrap();
        assert_eq!(outbound["protocol"], "veepn");
        assert_eq!(
            outbound["settings"]["upstreamProxy"],
            format!("socks5://127.0.0.1:{hidden}")
        );
        assert_eq!(generated.extra[0].0, "warp");
        assert_eq!(generated.extra[0].1["settings"]["mode"], "mim");
        assert_eq!(generated.rules[0]["outboundTag"], "warp");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn write_config_chains_warp_through_a_hidden_front_and_tags_udp() {
        let dir = scratch("warp");
        let paths = Paths::with_dirs(dir.clone(), dir.join("state"), None);
        let mut options = Options {
            outbound: Some(Outbound::Foxy),
            warp: true,
            warp_mode: "gool".to_owned(),
            udp_via: "warp".to_owned(),
            ..Options::default()
        };
        let generated = lane_plan(&mut options, &paths).unwrap();
        let hidden = generated.hidden_socks.expect("warp needs a hidden front");
        assert!(options.upstream.starts_with("socks5://127.0.0.1:"));
        let outbound = serde_json::json!({"protocol": "foxy", "settings": {"upstreamProxy": options.upstream}});
        let ports = Ports {
            socks: 1,
            http: 2,
            mixed: 3,
        };
        write_config(
            &paths.cfg,
            &outbound,
            "socks",
            ports,
            None,
            Some(&generated),
        )
        .unwrap();
        let document: Value =
            serde_json::from_str(&std::fs::read_to_string(&paths.cfg).unwrap()).unwrap();
        let hidden_inbound = document["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|inbound| inbound["tag"] == WARP_HOP_TAG)
            .expect("hidden front");
        assert_eq!(hidden_inbound["protocol"], "socks");
        assert_eq!(hidden_inbound["port"], hidden);
        assert_eq!(document["outbounds"][1]["protocol"], "warp");
        assert_eq!(document["outbounds"][1]["tag"], "warp");
        assert_eq!(document["outbounds"][1]["settings"]["mode"], "gool");
        assert_eq!(
            document["outbounds"][1]["settings"]["identityFile"],
            paths.warp_identity.to_string_lossy().as_ref()
        );
        assert_eq!(document["routing"]["rules"][0]["network"], "udp");
        assert_eq!(document["routing"]["rules"][0]["outboundTag"], "warp");
        assert_eq!(
            document["routing"]["rules"][1]["inboundTag"][0],
            WARP_HOP_TAG
        );
        assert_eq!(
            config_fronts(paths.cfg.to_str().unwrap(), false, false, "").unwrap(),
            "socks"
        );
    }

    #[test]
    fn the_warp_lane_builds_every_mode_and_scans_nested_wireguard() {
        let dir = scratch("warp-lane");
        let paths = Paths::with_dirs(dir.clone(), dir.join("state"), None);
        for mode in ["auto", "wireguard", "masque", "gool", "gool-classic", "mim"] {
            let mut options = options();
            options.outbound = Some(Outbound::Warp);
            options.warp_mode = mode.to_owned();
            let outbound = build_outbound(&options, &paths, None).unwrap();
            assert_eq!(outbound["protocol"], "warp");
            assert_eq!(outbound["settings"]["mode"], mode);
            assert_eq!(outbound["settings"]["register"], true);
            if mode == "gool-classic" {
                assert_eq!(outbound["settings"]["scan"], "balanced");
            } else {
                assert!(outbound["settings"].get("scan").is_none());
            }
        }
        let mut options = options();
        options.outbound = Some(Outbound::Warp);
        options.warp_identity = "custom/identity.json".to_owned();
        let outbound = build_outbound(&options, &paths, None).unwrap();
        let identity = outbound["settings"]["identityFile"]
            .as_str()
            .expect("an identity path");
        assert!(std::path::Path::new(identity).is_absolute());
        assert!(identity.ends_with("custom/identity.json"));
    }

    #[test]
    fn warp_lane_with_tun_puts_the_device_first_and_dials_the_warp_outbound() {
        let dir = scratch("warp-tun");
        let paths = Paths::with_dirs(dir.clone(), dir.join("state"), None);
        let mut options = options();
        options.outbound = Some(Outbound::Warp);
        let outbound = build_outbound(&options, &paths, None).unwrap();
        let ports = Ports {
            socks: 1,
            http: 2,
            mixed: 3,
        };
        let vpn = Vpn::from_options(&options);
        write_config(&paths.cfg, &outbound, "socks", ports, Some(&vpn), None).unwrap();
        let document: Value =
            serde_json::from_str(&std::fs::read_to_string(&paths.cfg).unwrap()).unwrap();
        assert_eq!(document["inbounds"][0]["protocol"], "tun");
        assert_eq!(document["outbounds"][0]["protocol"], "warp");
        assert_eq!(document["outbounds"][0]["settings"]["mode"], "auto");
    }

    #[test]
    fn write_config_udp_direct_adds_a_second_tagged_outbound() {
        let dir = scratch("udp-direct");
        let paths = Paths::with_dirs(dir.clone(), dir.join("state"), None);
        let mut options = Options {
            outbound: Some(Outbound::Foxy),
            udp_via: "direct".to_owned(),
            ..Options::default()
        };
        let generated = lane_plan(&mut options, &paths).unwrap();
        assert_eq!(generated.hidden_socks, None);
        let outbound = serde_json::json!({"protocol": "foxy"});
        let ports = Ports {
            socks: 1,
            http: 2,
            mixed: 3,
        };
        write_config(
            &paths.cfg,
            &outbound,
            "socks",
            ports,
            None,
            Some(&generated),
        )
        .unwrap();
        let document: Value =
            serde_json::from_str(&std::fs::read_to_string(&paths.cfg).unwrap()).unwrap();
        assert_eq!(document["outbounds"][1]["protocol"], "freedom");
        assert_eq!(document["outbounds"][1]["tag"], "udp-direct");
        assert_eq!(document["routing"]["rules"][0]["outboundTag"], "udp-direct");
    }

    #[test]
    fn config_fronts_accepts_the_comment_and_trailing_comma_dialect() {
        let dir = scratch("jsonc");
        for name in ["mine.jsonc", "mine.json5", "mine.json"] {
            let file = dir.join(name);
            std::fs::write(
                &file,
                r#"{
                    # python comment
                    // line comment
                    "inbounds": [
                        {"protocol": "socks", /* block comment */ "listen": "127.0.0.1", "port": 1080,},
                    ],
                    "outbounds": [],
                }"#,
            )
            .unwrap();
            assert_eq!(
                config_fronts(file.to_str().unwrap(), false, false, "").unwrap(),
                "socks",
                "{name}"
            );
        }
    }

    #[test]
    fn strip_jsonc_keeps_delimiters_inside_strings() {
        let text = r#"{"url": "https://example/x#y", "slash": "a,b]//c", "arr": [1,],}"#;
        let parsed: Value = serde_json::from_str(&strip_jsonc(text)).expect("valid json");
        assert_eq!(parsed["url"], "https://example/x#y");
        assert_eq!(parsed["slash"], "a,b]//c");
        assert_eq!(parsed["arr"][0], 1);
    }

    #[test]
    fn config_fronts_refuses_a_vpn_route_that_is_not_loopback() {
        let dir = scratch("fronts");
        let file = dir.join("mine.json");
        std::fs::write(
            &file,
            r#"{"inbounds":[{"protocol":"socks","listen":"0.0.0.0","port":1080}]}"#,
        )
        .unwrap();
        let error = config_fronts(file.to_str().unwrap(), true, false, "").unwrap_err();
        assert!(error.contains("not loopback"));
    }

    #[test]
    fn config_fronts_refuses_a_loopback_the_system_proxy_does_not_target() {
        let dir = scratch("fronts-alias");
        let file = dir.join("mine.json");
        std::fs::write(
            &file,
            r#"{"inbounds":[{"protocol":"socks","listen":"127.0.0.2","port":1080}]}"#,
        )
        .unwrap();
        let error = config_fronts(file.to_str().unwrap(), true, false, "").unwrap_err();
        assert!(error.contains("not loopback"));
    }

    #[test]
    fn config_fronts_and_tun_accept_yaml_and_toml() {
        let dir = scratch("formats");
        let yaml = dir.join("config.yaml");
        std::fs::write(
            &yaml,
            "base: &base\n  listen: 127.0.0.1\n  port: 1080\ninbounds:\n  - <<: *base\n    protocol: socks\n  - protocol: http\n    listen: 127.0.0.1\n    port: 8080\n",
        )
        .unwrap();
        assert_eq!(
            config_fronts(yaml.to_str().unwrap(), false, false, "").unwrap(),
            "socks,http"
        );
        assert!(!config_has_tun(yaml.to_str().unwrap()).unwrap());
        assert_eq!(
            front_listeners(&yaml, "socks,http"),
            [
                ("socks".to_owned(), "127.0.0.1".to_owned()),
                ("http".to_owned(), "127.0.0.1".to_owned())
            ]
        );
        let yaml_tun = dir.join("tun.yml");
        std::fs::write(&yaml_tun, "inbounds:\n  - protocol: tun\n").unwrap();
        assert!(config_has_tun(yaml_tun.to_str().unwrap()).unwrap());

        let toml = dir.join("config.toml");
        std::fs::write(
            &toml,
            "[[inbounds]]\nprotocol = \"mixed\"\nlisten = \"127.0.0.1\"\nport = 1080\n\n[[inbounds]]\nprotocol = \"tun\"\n",
        )
        .unwrap();
        assert_eq!(
            config_fronts(toml.to_str().unwrap(), false, false, "").unwrap(),
            "mixed"
        );
        assert!(config_has_tun(toml.to_str().unwrap()).unwrap());
    }

    #[test]
    fn front_listeners_keep_a_configured_loopback_alias() {
        let dir = scratch("listeners-alias");
        let file = dir.join("mine.json");
        std::fs::write(
            &file,
            r#"{"inbounds":[{"protocol":"socks","listen":"127.0.0.2","port":1080}]}"#,
        )
        .unwrap();
        assert_eq!(
            front_listeners(&file, "socks,http"),
            [
                ("socks".to_owned(), "127.0.0.2".to_owned()),
                ("http".to_owned(), String::new())
            ]
        );
    }

    #[test]
    fn opera_settings_carry_dns_split_front_and_tun_options() {
        let dir = scratch("opera");
        let paths = Paths::with_dirs(dir.clone(), dir.join("state"), None);
        let mut options = options();
        options.outbound = Some(Outbound::Opera);
        options.country = "JP".to_owned();
        options.country_set = true;
        options.vpn = true;
        options.opera.bypass_ir = true;
        options.opera.dns_direct = true;
        options.opera.dns_allow = "good.ads.example".to_owned();
        options.opera.dns_block = "ads.example".to_owned();
        options.opera.dns_block_urls =
            "https://a.example/list.txt, https://b.example/list.txt".to_owned();
        options.opera.dns_block_refresh = "600".to_owned();
        options.opera.split_include = "com.app.one, com.app.two".to_owned();
        options.opera.split_exclude = "com.app.three".to_owned();
        options.opera.proxy_user = "alice".to_owned();
        options.opera.proxy_pass = "secret".to_owned();
        let outbound = build_outbound(&options, &paths, None).unwrap();
        assert_eq!(outbound["protocol"], "opera");
        let settings = &outbound["settings"];
        assert_eq!(settings["country"], "JP");
        assert_eq!(settings["bypassIr"], true);
        assert_eq!(settings["dnsDirect"], true);
        assert_eq!(settings["dnsAllow"][0], "good.ads.example");
        assert_eq!(settings["dnsBlock"][0], "ads.example");
        assert_eq!(settings["dnsBlockUrls"][1], "https://b.example/list.txt");
        assert_eq!(settings["dnsBlockRefresh"], 600);
        assert_eq!(settings["splitAppsInclude"][1], "com.app.two");
        assert_eq!(settings["splitAppsExclude"][0], "com.app.three");
        assert_eq!(settings["proxyUser"], "alice");
        let ports = Ports {
            socks: 1,
            http: 2,
            mixed: 3,
        };
        let vpn = Vpn::from_options(&options);
        write_config(
            &paths.cfg,
            &outbound,
            "socks,http,mixed",
            ports,
            Some(&vpn),
            None,
        )
        .unwrap();
        let document: Value =
            serde_json::from_str(&std::fs::read_to_string(&paths.cfg).unwrap()).unwrap();
        assert_eq!(document["inbounds"][0]["protocol"], "tun");
        assert_eq!(
            document["inbounds"][0]["settings"]["splitAppsInclude"][1],
            "com.app.two"
        );
        assert_eq!(
            document["inbounds"][0]["settings"]["splitAppsExclude"][0],
            "com.app.three"
        );
        assert_eq!(document["inbounds"][1]["listen"], "127.0.0.1");
        assert_eq!(document["inbounds"][1]["settings"]["auth"], "password");
        assert_eq!(
            document["inbounds"][1]["settings"]["accounts"][0]["user"],
            "alice"
        );
        assert_eq!(
            document["inbounds"][1]["settings"]["accounts"][0]["pass"],
            "secret"
        );
        assert_eq!(document["outbounds"][0]["protocol"], "opera");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn effective_region_lowers_the_country_alias() {
        let mut options = options();
        options.country = "US".to_owned();
        options.country_set = true;
        assert_eq!(effective_region(&options), "us");
        options.region = "US-VA".to_owned();
        assert_eq!(effective_region(&options), "us-va");
    }

    #[test]
    fn stable_udid_is_kept_across_calls() {
        let dir = scratch("udid");
        let paths = Paths::with_dirs(dir.clone(), dir.join("state"), None);
        let options = options();
        let first = stable_udid(&options, &paths).unwrap();
        let second = stable_udid(&options, &paths).unwrap();
        assert_eq!(first, second);
        assert_eq!(first.len(), 36);
    }

    #[test]
    fn split_bind_address_keeps_ipv6_and_rejects_malformed_ports() {
        assert_eq!(
            split_bind_address("127.0.0.1:9000"),
            Ok(("127.0.0.1", Some(9000)))
        );
        assert_eq!(split_bind_address("[::1]:9000"), Ok(("[::1]", Some(9000))));
        assert_eq!(split_bind_address("[::1]"), Ok(("[::1]", None)));
        assert_eq!(split_bind_address("::1"), Ok(("::1", None)));
        assert_eq!(
            split_bind_address("localhost:1080"),
            Ok(("localhost", Some(1080)))
        );
        assert_eq!(split_bind_address("localhost"), Ok(("localhost", None)));
        assert_eq!(split_bind_address("127.0.0.1"), Ok(("127.0.0.1", None)));
        assert_eq!(split_bind_address(" 127.0.0.1 "), Ok(("127.0.0.1", None)));
        for bad in [
            "127.0.0.1:99999",
            "127.0.0.1:0",
            "localhost:bad",
            "[::1]:bad",
            "[]:9000",
            "[::1",
            "[::1]junk",
            "127.0.0.1]",
            "[127.0.0.1]",
            "::1:not",
        ] {
            assert!(split_bind_address(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn write_config_refuses_a_malformed_bind_address() {
        let ports = Ports {
            socks: 1,
            http: 2,
            mixed: 3,
        };
        for bad in [
            "127.0.0.1:99999",
            "127.0.0.1:0",
            "localhost:bad",
            "localhost:0",
            "localhost:99999",
            "[::1]:bad",
            "[::1]:99999",
            "[::1]:0",
            "[]:9000",
            "[]",
            "[::1",
            "[::1]junk",
            "[::1]]",
            "127.0.0.1]",
            "[127.0.0.1]",
            ":9000",
            "127.0.0.1:",
            "host name:9000",
            "127.0.0.1/path",
        ] {
            let dir = scratch("bind-invalid");
            let paths = Paths::with_dirs(dir.clone(), dir.join("state"), None);
            let outbound =
                serde_json::json!({"protocol": "opera", "settings": {"bindAddress": bad}});
            let result = write_config(&paths.cfg, &outbound, "socks", ports, None, None);
            let Err(error) = result else {
                panic!("{bad} was accepted");
            };
            assert!(error.contains("bind address"), "{bad}: {error}");
            assert!(!paths.cfg.exists(), "{bad} wrote a config");
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    #[test]
    fn opera_settings_use_the_selected_api_cache_path() {
        let dir = scratch("opera-api-cache");
        let paths = Paths::with_dirs(dir.clone(), dir.join("state"), None);
        let mut options = options();
        options.outbound = Some(Outbound::Opera);
        assert_eq!(
            opera_outbound(&options, &paths)["settings"]["apiCacheFile"],
            Value::String(paths.opera_api_cache.to_string_lossy().into_owned())
        );
        options.opera.api_cache = "/tmp/opera-custom.api".to_owned();
        assert_eq!(
            opera_outbound(&options, &paths)["settings"]["apiCacheFile"],
            "/tmp/opera-custom.api"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn opera_settings_carry_candidate_bypass_and_selection_flags() {
        let dir = scratch("opera-candidates");
        let paths = Paths::with_dirs(dir.clone(), dir.join("state"), None);
        let mut options = options();
        options.outbound = Some(Outbound::Opera);
        options.opera.api_proxy = "host:8080".to_owned();
        options.opera.api_proxy_file = "/tmp/list.txt".to_owned();
        options.opera.api_proxy_list_url = "https://list.example/api".to_owned();
        options.opera.api_proxy_parallel = "9".to_owned();
        options.opera.proxy_blacklist = "/tmp/blacklist.txt".to_owned();
        options.opera.proxy_bypass = "api.example, *.local".to_owned();
        options.opera.discover_repeat = "3".to_owned();
        options.opera.fake_sni_host = "edge.example".to_owned();
        options.opera.server_selection_timeout = "25".to_owned();
        let outbound = build_outbound(&options, &paths, None).unwrap();
        let settings = &outbound["settings"];
        assert_eq!(settings["apiProxy"], "host:8080");
        assert_eq!(settings["apiProxyFile"], "/tmp/list.txt");
        assert_eq!(settings["apiProxyListUrl"], "https://list.example/api");
        assert_eq!(settings["apiProxyParallel"], 9);
        assert_eq!(settings["proxyBlacklist"], "/tmp/blacklist.txt");
        assert_eq!(
            settings["proxyBypass"],
            serde_json::json!(["api.example, *.local"])
        );
        assert_eq!(settings["discoverRepeat"], 3);
        assert_eq!(settings["fakeSniHost"], "edge.example");
        assert_eq!(settings["serverSelectionTimeout"], 25);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn ikev2_psk_and_eap_settings_are_validated_and_built() {
        let dir = scratch("ikev2-settings");
        let paths = Paths::with_dirs(dir.clone(), dir.join("state"), None);
        let mut options = options();
        options.outbound = Some(Outbound::Ikev2);
        options.ikev2 = "vpn.example.com".to_owned();
        options.ikev2_psk = "shared secret".to_owned();
        options.ikev2_transport = "udp_encapsulation".to_owned();
        options.ikev2_local_id = "client@example.com".to_owned();
        let outbound = build_outbound(&options, &paths, None).unwrap();
        let settings = &outbound["settings"];
        assert_eq!(settings["server"], "vpn.example.com");
        assert_eq!(settings["transport"], "udp_encapsulation");
        assert_eq!(settings["pre_shared_key"], "shared secret");
        assert_eq!(settings["local_id"], "client@example.com");
        assert!(settings.get("server_port").is_none());

        options.ikev2 = "[2001:db8::1]:4500".to_owned();
        options.ikev2_psk.clear();
        options.username = "alice".to_owned();
        options.password = "pw".to_owned();
        options.ikev2_remote_id = "vpn.example.com".to_owned();
        let outbound = build_outbound(&options, &paths, None).unwrap();
        let settings = &outbound["settings"];
        assert_eq!(settings["server"], "2001:db8::1");
        assert_eq!(settings["server_port"], 4500);
        assert_eq!(settings["username"], "alice");
        assert_eq!(settings["password"], "pw");
        assert_eq!(settings["remote_id"], "vpn.example.com");
        assert!(settings.get("pre_shared_key").is_none());

        options.ikev2_psk = "also-a-key".to_owned();
        assert!(build_outbound(&options, &paths, None).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn ikev2_rejects_partial_credentials_and_bad_authorities() {
        let dir = scratch("ikev2-invalid");
        let paths = Paths::with_dirs(dir.clone(), dir.join("state"), None);
        let mut options = options();
        options.outbound = Some(Outbound::Ikev2);
        options.ikev2 = "vpn.example.com".to_owned();
        assert!(build_outbound(&options, &paths, None).is_err());
        options.username = "alice".to_owned();
        assert!(build_outbound(&options, &paths, None).is_err());
        options.username.clear();
        options.ikev2 = "vpn.example.com:0".to_owned();
        options.ikev2_psk = "key".to_owned();
        assert!(build_outbound(&options, &paths, None).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn bind_address_port_overrides_the_owner_front() {
        let dir = scratch("bind-port");
        let paths = Paths::with_dirs(dir.clone(), dir.join("state"), None);
        let mut options = options();
        options.outbound = Some(Outbound::Opera);
        options.opera.bind_address = "[::1]:18080".to_owned();
        options.opera.socks_mode = "socks".to_owned();
        let outbound = build_outbound(&options, &paths, None).unwrap();
        assert_eq!(outbound["settings"]["bindAddress"], "[::1]:18080");
        write_config(
            &paths.cfg,
            &outbound,
            "socks,http,mixed",
            Ports {
                socks: 1,
                http: 2,
                mixed: 3,
            },
            None,
            None,
        )
        .unwrap();
        let document: Value =
            serde_json::from_str(&std::fs::read_to_string(&paths.cfg).unwrap()).unwrap();
        let inbounds = document["inbounds"].as_array().unwrap();
        assert_eq!(inbounds.len(), 2);
        assert_eq!(inbounds[0]["protocol"], "socks");
        assert_eq!(inbounds[0]["listen"], "[::1]");
        assert_eq!(inbounds[0]["port"], 18080);
        assert_eq!(inbounds[1]["protocol"], "mixed");
        assert_eq!(inbounds[1]["listen"], "[::1]");
        assert_eq!(inbounds[1]["port"], 3);
        let _ = std::fs::remove_dir_all(dir);
    }
}
