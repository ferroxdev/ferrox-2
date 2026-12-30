#![allow(
    dead_code,
    clippy::assigning_clones,
    clippy::collapsible_if,
    clippy::if_not_else,
    clippy::manual_let_else,
    clippy::needless_continue,
    clippy::needless_pass_by_value,
    clippy::semicolon_if_nothing_returned,
    clippy::single_match_else,
    clippy::struct_field_names,
    clippy::too_many_lines,
    clippy::unchecked_time_subtraction,
    clippy::unnested_or_patterns
)]

use crate::conn::Target;
use crate::json::Json;
use crate::proxy::{Destination, Outbound};
use crate::xhttp_h2::{H2Client, H2Conn, H2Service, H2StreamOut, H2StreamReader};
use base64::Engine as _;
use cloudflared_icmp::{DatagramSender, IcmpBridge};
use ferrox_core::tls::TlsProvider as _;
use regex::Regex;
use std::collections::{HashMap, VecDeque};
use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, ToSocketAddrs as _};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

mod cloudflared_icmp;
mod cloudflared_oidc;

const DEFAULT_HA_CONNECTIONS: usize = 4;
const DEFAULT_EDGE_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_TLS_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_TCP_KEEPALIVE: Duration = Duration::from_secs(30);
const DEFAULT_KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(90);
const DEFAULT_KEEPALIVE_CONNECTIONS: usize = 100;
const DEFAULT_GRACE_PERIOD: Duration = Duration::from_secs(30);
const DEFAULT_WARP_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_WARP_TCP_KEEPALIVE: Duration = Duration::from_secs(30);
const H2_EDGE_SNI: &str = "h2.cftunnel.com";
const QUIC_EDGE_SNI: &str = "quic.cftunnel.com";
const EDGE_SRV_SERVICE: &str = "v2-origintunneld";
const EDGE_SRV_NAME: &str = "argotunnel.com";
const DOT_SERVER_NAME: &str = "cloudflare-dns.com";
const DOT_SERVER_ADDR: &str = "1.1.1.1:853";
const H2_RESPONSE_META: &str = "{\"src\":\"cloudflared\"}";
const H2_RESPONSE_META_LIMITED: &str = "{\"src\":\"cloudflared\",\"flow_rate_limited\":true}";
const H2_RESPONSE_META_ORIGIN: &str = "{\"src\":\"origin\"}";
const H2_HEADER_UPGRADE: &str = "cf-cloudflared-proxy-connection-upgrade";
const H2_HEADER_TCP_SRC: &str = "cf-cloudflared-proxy-src";
const H2_HEADER_RESPONSE_META: &str = "cf-cloudflared-response-meta";
const H2_HEADER_RESPONSE_USER: &str = "cf-cloudflared-response-headers";
const H2_UPGRADE_CONTROL: &str = "control-stream";
const H2_UPGRADE_WEBSOCKET: &str = "websocket";
const H2_UPGRADE_CONFIGURATION: &str = "update-configuration";
const CLOUDFLARE_CA_PEM: &[u8] = include_bytes!("cloudflared_ca.pem");
const FEATURE_SELECTOR_HOSTNAME: &str = "cfd-features.argotunnel.com";
const DEFAULT_FEATURE_REFRESH_INTERVAL: Duration = Duration::from_secs(3600);
const DATAGRAM_V3_PAYLOAD_PREFIX: usize = 17;
const DATAGRAM_V3_MAX_PAYLOAD: usize = 1280;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Credentials {
    pub(crate) account_tag: String,
    pub(crate) tunnel_secret: Vec<u8>,
    pub(crate) tunnel_id: [u8; 16],
    pub(crate) endpoint: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TransportProtocol {
    Quic,
    Http2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProtocolChoice {
    Auto,
    Quic,
    Http2,
}

impl ProtocolChoice {
    pub(crate) fn current(self) -> TransportProtocol {
        match self {
            Self::Http2 => TransportProtocol::Http2,
            Self::Auto | Self::Quic => TransportProtocol::Quic,
        }
    }

    pub(crate) fn fallback(self) -> Option<TransportProtocol> {
        matches!(self, Self::Auto).then_some(TransportProtocol::Http2)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DatagramVersion {
    V2,
    V3,
}

#[derive(Debug, Clone)]
pub(crate) struct InboundConfig {
    pub(crate) credentials: Credentials,
    pub(crate) ha_connections: usize,
    pub(crate) protocol: ProtocolChoice,
    pub(crate) post_quantum: bool,
    pub(crate) edge_ip_version: u8,
    pub(crate) datagram_version: DatagramVersion,
    pub(crate) datagram_version_auto: bool,
    pub(crate) grace_period: Duration,
    pub(crate) region: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub(crate) struct AccessConfig {
    pub(crate) required: bool,
    pub(crate) team_name: String,
    pub(crate) aud_tag: Vec<String>,
    pub(crate) environment: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct IpRule {
    pub(crate) prefix: String,
    pub(crate) ports: Vec<i64>,
    pub(crate) allow: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
#[allow(clippy::struct_excessive_bools)]
pub(crate) struct OriginRequest {
    pub(crate) connect_timeout: Duration,
    pub(crate) tls_timeout: Duration,
    pub(crate) tcp_keepalive: Duration,
    pub(crate) no_happy_eyeballs: bool,
    pub(crate) keepalive_timeout: Duration,
    pub(crate) keepalive_connections: usize,
    pub(crate) http_host_header: String,
    pub(crate) origin_server_name: String,
    pub(crate) match_sni_to_host: bool,
    pub(crate) ca_pool: String,
    pub(crate) no_tls_verify: bool,
    pub(crate) disable_chunked_encoding: bool,
    pub(crate) bastion_mode: bool,
    pub(crate) proxy_address: String,
    pub(crate) proxy_port: u32,
    pub(crate) proxy_type: String,
    pub(crate) ip_rules: Vec<IpRule>,
    pub(crate) http2_origin: bool,
    pub(crate) access: AccessConfig,
}

impl OriginRequest {
    fn defaults() -> Self {
        Self {
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            tls_timeout: DEFAULT_TLS_TIMEOUT,
            tcp_keepalive: DEFAULT_TCP_KEEPALIVE,
            no_happy_eyeballs: false,
            keepalive_timeout: DEFAULT_KEEPALIVE_TIMEOUT,
            keepalive_connections: DEFAULT_KEEPALIVE_CONNECTIONS,
            http_host_header: String::new(),
            origin_server_name: String::new(),
            match_sni_to_host: false,
            ca_pool: String::new(),
            no_tls_verify: false,
            disable_chunked_encoding: false,
            bastion_mode: false,
            proxy_address: "127.0.0.1".to_owned(),
            proxy_port: 0,
            proxy_type: String::new(),
            ip_rules: Vec::new(),
            http2_origin: false,
            access: AccessConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum ServiceKind {
    Http,
    Stream,
    Status,
    Unix,
    UnixTls,
    Bastion,
    SocksProxy,
}

#[derive(Debug, Clone)]
pub(crate) struct Service {
    pub(crate) kind: ServiceKind,
    pub(crate) service: String,
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) stream_has_port: bool,
    pub(crate) base_scheme: String,
    pub(crate) unix_path: String,
    pub(crate) status_code: u16,
    pub(crate) origin_request: OriginRequest,
}

impl Service {
    pub(crate) fn build_request_url(&self, request_url: &str) -> Option<String> {
        match self.kind {
            ServiceKind::Http => {
                let parsed = ParsedUrl::parse(request_url)?;
                let origin = ParsedUrl::parse(&self.service)?;
                let mut out = format!("{}://{}", self.base_scheme, origin.authority());
                out.push_str(parsed.path());
                if let Some(query) = parsed.query() {
                    out.push('?');
                    out.push_str(query);
                }
                if let Some(fragment) = parsed.fragment() {
                    out.push('#');
                    out.push_str(fragment);
                }
                Some(out)
            }
            ServiceKind::Unix | ServiceKind::UnixTls => {
                let parsed = ParsedUrl::parse(request_url)?;
                let mut out = format!("{}://{}", self.base_scheme, parsed.authority());
                out.push_str(parsed.path());
                if let Some(query) = parsed.query() {
                    out.push('?');
                    out.push_str(query);
                }
                if let Some(fragment) = parsed.fragment() {
                    out.push('#');
                    out.push_str(fragment);
                }
                Some(out)
            }
            _ => Some(request_url.to_owned()),
        }
    }

    pub(crate) fn destination(&self) -> Destination {
        if let Ok(ip) = self.host.parse::<IpAddr>() {
            Destination::Address(SocketAddr::new(ip, self.port))
        } else {
            Destination::Name(self.host.clone(), self.port)
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct IngressRule {
    pub(crate) hostname: String,
    pub(crate) punycode_hostname: String,
    pub(crate) path: Option<Regex>,
    pub(crate) service: Service,
}

impl IngressRule {
    pub(crate) fn matches(&self, hostname: &str, path: &str) -> bool {
        let host = strip_port(hostname);
        let mut host_match = self.hostname.is_empty()
            || self.hostname == "*"
            || match_ingress_host(&self.hostname, host);
        if !host_match && !self.punycode_hostname.is_empty() {
            host_match = match_ingress_host(&self.punycode_hostname, host);
        }
        host_match
            && self
                .path
                .as_ref()
                .is_none_or(|pattern| pattern.is_match(path))
    }
}

#[derive(Debug, Clone)]
pub(crate) struct RuntimeConfig {
    pub(crate) ingress: Vec<IngressRule>,
    pub(crate) warp_connect_timeout: Duration,
    pub(crate) warp_tcp_keepalive: Duration,
    pub(crate) warp_max_active_flows: u64,
}

impl RuntimeConfig {
    pub(crate) fn default_config() -> Self {
        let origin = OriginRequest::defaults();
        Self {
            ingress: vec![IngressRule {
                hostname: String::new(),
                punycode_hostname: String::new(),
                path: None,
                service: status_service(503, origin),
            }],
            warp_connect_timeout: DEFAULT_WARP_CONNECT_TIMEOUT,
            warp_tcp_keepalive: DEFAULT_WARP_TCP_KEEPALIVE,
            warp_max_active_flows: 0,
        }
    }

    pub(crate) fn resolve(&self, hostname: &str, path: &str) -> Option<&Service> {
        self.ingress
            .iter()
            .find(|rule| rule.matches(hostname, path))
            .map(|rule| &rule.service)
    }

    pub(crate) fn from_remote(text: &str) -> Result<Self, String> {
        let root = crate::json::parse(text)?;
        let base_origin = merge_origin(OriginRequest::defaults(), root.get("originRequest"))?;
        let mut rules = Vec::new();
        if let Some(raw) = root.get("ingress").and_then(Json::as_arr) {
            for entry in raw {
                let hostname = entry
                    .get("hostname")
                    .and_then(Json::as_str)
                    .unwrap_or_default()
                    .to_owned();
                let path = entry
                    .get("path")
                    .and_then(Json::as_str)
                    .unwrap_or_default()
                    .to_owned();
                let service_name = entry
                    .get("service")
                    .and_then(Json::as_str)
                    .unwrap_or_default();
                let origin = merge_origin(base_origin.clone(), entry.get("originRequest"))?;
                rules.push(LocalIngress {
                    hostname,
                    path,
                    service: service_name.to_owned(),
                    origin,
                });
            }
        }
        let ingress = compile_ingress(base_origin, rules)?;
        let warp = root.get("warp-routing");
        let warp_connect_timeout =
            duration_field(warp, "connectTimeout").unwrap_or(DEFAULT_WARP_CONNECT_TIMEOUT);
        let warp_tcp_keepalive =
            duration_field(warp, "tcpKeepAlive").unwrap_or(DEFAULT_WARP_TCP_KEEPALIVE);
        let warp_max_active_flows = warp
            .and_then(|value| value.get("maxActiveFlows"))
            .and_then(Json::as_u32)
            .map_or(0, u64::from);
        Ok(Self {
            ingress,
            warp_connect_timeout,
            warp_tcp_keepalive,
            warp_max_active_flows,
        })
    }
}

struct LocalIngress {
    hostname: String,
    path: String,
    service: String,
    origin: OriginRequest,
}

fn compile_ingress(
    default_origin: OriginRequest,
    mut raw: Vec<LocalIngress>,
) -> Result<Vec<IngressRule>, String> {
    if raw.is_empty() {
        raw.push(LocalIngress {
            hostname: String::new(),
            path: String::new(),
            service: "http_status:503".to_owned(),
            origin: default_origin,
        });
    }
    let last = raw.last().expect("non-empty ingress");
    if !is_catch_all(&last.hostname, &last.path) {
        return Err("the last ingress rule must be a catch-all rule".to_owned());
    }
    let total = raw.len();
    let mut compiled = Vec::with_capacity(total);
    for (index, rule) in raw.into_iter().enumerate() {
        validate_hostname(&rule.hostname, index + 1 == total)?;
        validate_access_configuration(&rule.origin.access)?;
        let path = if rule.path.is_empty() {
            None
        } else {
            Some(
                Regex::new(&rule.path)
                    .map_err(|error| format!("compile ingress path regex: {error}"))?,
            )
        };
        let service = parse_service(&rule.service, rule.origin)?;
        let punycode_hostname = if rule.hostname.is_empty() || rule.hostname == "*" {
            String::new()
        } else {
            ferrox_core::kcp::to_ascii(&rule.hostname)
                .filter(|ascii| *ascii != rule.hostname)
                .unwrap_or_default()
        };
        compiled.push(IngressRule {
            hostname: rule.hostname,
            punycode_hostname,
            path,
            service,
        });
    }
    Ok(compiled)
}

fn parse_service(raw: &str, origin: OriginRequest) -> Result<Service, String> {
    if raw.is_empty() {
        if origin.bastion_mode {
            return Ok(Service {
                kind: ServiceKind::Bastion,
                service: "bastion".to_owned(),
                host: String::new(),
                port: 0,
                stream_has_port: false,
                base_scheme: String::new(),
                unix_path: String::new(),
                status_code: 0,
                origin_request: origin,
            });
        }
        return Err("missing ingress service".to_owned());
    }
    if let Some(code) = raw.strip_prefix("http_status:") {
        let code: u16 = code
            .parse()
            .map_err(|_| format!("parse http_status service: {code}"))?;
        if !(100..=999).contains(&code) {
            return Err(format!("invalid http_status code: {code}"));
        }
        return Ok(status_service(code, origin));
    }
    if raw == "hello_world" || raw == "hello-world" {
        return Err(format!("unsupported ingress service: {raw}"));
    }
    if raw == "bastion" {
        return Ok(Service {
            kind: ServiceKind::Bastion,
            service: raw.to_owned(),
            host: String::new(),
            port: 0,
            stream_has_port: false,
            base_scheme: String::new(),
            unix_path: String::new(),
            status_code: 0,
            origin_request: origin,
        });
    }
    if raw == "socks-proxy" {
        validate_ip_rules(&origin.ip_rules)?;
        return Ok(Service {
            kind: ServiceKind::SocksProxy,
            service: raw.to_owned(),
            host: String::new(),
            port: 0,
            stream_has_port: false,
            base_scheme: String::new(),
            unix_path: String::new(),
            status_code: 0,
            origin_request: origin,
        });
    }
    if let Some(path) = raw.strip_prefix("unix+tls:") {
        return Ok(Service {
            kind: ServiceKind::UnixTls,
            service: raw.to_owned(),
            host: "localhost".to_owned(),
            port: 443,
            stream_has_port: false,
            base_scheme: "https".to_owned(),
            unix_path: path.to_owned(),
            status_code: 0,
            origin_request: origin,
        });
    }
    if let Some(path) = raw.strip_prefix("unix:") {
        return Ok(Service {
            kind: ServiceKind::Unix,
            service: raw.to_owned(),
            host: "localhost".to_owned(),
            port: 80,
            stream_has_port: false,
            base_scheme: "http".to_owned(),
            unix_path: path.to_owned(),
            status_code: 0,
            origin_request: origin,
        });
    }
    let parsed =
        ParsedUrl::parse(raw).ok_or_else(|| format!("parse ingress service URL: {raw}"))?;
    if parsed.scheme.is_empty() || parsed.host.is_empty() {
        return Err(format!(
            "ingress service must include scheme and hostname: {raw}"
        ));
    }
    if !parsed.path.is_empty() {
        return Err(format!("ingress service cannot include a path: {raw}"));
    }
    let scheme = parsed.scheme.as_str();
    if matches!(scheme, "http" | "https" | "ws" | "wss") {
        let port = parsed.port.unwrap_or(if matches!(scheme, "https" | "wss") {
            443
        } else {
            80
        });
        let base_scheme = if matches!(scheme, "ws" | "wss") {
            if scheme == "wss" { "https" } else { "http" }
        } else {
            scheme
        };
        return Ok(Service {
            kind: ServiceKind::Http,
            service: raw.to_owned(),
            host: parsed.host,
            port,
            stream_has_port: false,
            base_scheme: base_scheme.to_owned(),
            unix_path: String::new(),
            status_code: 0,
            origin_request: origin,
        });
    }
    let default_port = match scheme {
        "ssh" => Some(22),
        "rdp" => Some(3389),
        "smb" => Some(445),
        "tcp" => Some(7864),
        _ => None,
    };
    let port = parsed.port.or(default_port);
    Ok(Service {
        kind: ServiceKind::Stream,
        service: raw.to_owned(),
        host: parsed.host,
        port: port.unwrap_or(0),
        stream_has_port: port.is_some(),
        base_scheme: scheme.to_owned(),
        unix_path: String::new(),
        status_code: 0,
        origin_request: origin,
    })
}

fn status_service(code: u16, origin: OriginRequest) -> Service {
    Service {
        kind: ServiceKind::Status,
        service: format!("http_status:{code}"),
        host: String::new(),
        port: 0,
        stream_has_port: false,
        base_scheme: String::new(),
        unix_path: String::new(),
        status_code: code,
        origin_request: origin,
    }
}

fn is_catch_all(hostname: &str, path: &str) -> bool {
    (hostname.is_empty() || hostname == "*") && path.is_empty()
}

fn validate_hostname(hostname: &str, last: bool) -> Result<(), String> {
    if hostname.is_empty() || hostname == "*" {
        if !last {
            return Err("only the last ingress rule may be a catch-all rule".to_owned());
        }
        return Ok(());
    }
    let stars = hostname.chars().filter(|c| *c == '*').count();
    if stars > 1 || (stars == 1 && !hostname.starts_with("*.")) {
        return Err("hostname wildcard must be in the form *.example.com".to_owned());
    }
    if strip_port(hostname) != hostname {
        return Err("ingress hostname cannot contain a port".to_owned());
    }
    Ok(())
}

fn match_ingress_host(pattern: &str, hostname: &str) -> bool {
    if pattern == hostname {
        return true;
    }
    if let Some(suffix) = pattern.strip_prefix('*') {
        return hostname.ends_with(suffix);
    }
    false
}

fn strip_port(hostname: &str) -> &str {
    if let Some(rest) = hostname.strip_prefix('[') {
        if let Some(close) = rest.find(']') {
            if rest[close + 1..].starts_with(':') {
                return &rest[..close];
            }
        }
        return hostname;
    }
    match hostname.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') && !port.contains(':') => host,
        _ => hostname,
    }
}

fn merge_origin(mut base: OriginRequest, raw: Option<&Json>) -> Result<OriginRequest, String> {
    let Some(raw) = raw else {
        return Ok(base);
    };
    if let Some(value) = duration_field(Some(raw), "connectTimeout") {
        base.connect_timeout = value;
    }
    if let Some(value) = duration_field(Some(raw), "tlsTimeout") {
        base.tls_timeout = value;
    }
    if let Some(value) = duration_field(Some(raw), "tcpKeepAlive") {
        base.tcp_keepalive = value;
    }
    if let Some(value) = raw.get("noHappyEyeballs").and_then(Json::as_bool) {
        base.no_happy_eyeballs = value;
    }
    if let Some(value) = duration_field(Some(raw), "keepAliveTimeout") {
        base.keepalive_timeout = value;
    }
    if let Some(value) = raw.get("keepAliveConnections").and_then(Json::as_u32) {
        base.keepalive_connections = value as usize;
    }
    if let Some(value) = text_field(raw, "httpHostHeader") {
        base.http_host_header = value;
    }
    if let Some(value) = text_field(raw, "originServerName") {
        base.origin_server_name = value;
    }
    if let Some(value) = raw.get("matchSNIToHost").and_then(Json::as_bool) {
        base.match_sni_to_host = value;
    }
    if let Some(value) = text_field(raw, "caPool") {
        base.ca_pool = value;
    }
    if let Some(value) = raw.get("noTLSVerify").and_then(Json::as_bool) {
        base.no_tls_verify = value;
    }
    if let Some(value) = raw.get("disableChunkedEncoding").and_then(Json::as_bool) {
        base.disable_chunked_encoding = value;
    }
    if let Some(value) = raw.get("bastionMode").and_then(Json::as_bool) {
        base.bastion_mode = value;
    }
    if let Some(value) = text_field(raw, "proxyAddress") {
        base.proxy_address = value;
    }
    if let Some(value) = raw.get("proxyPort").and_then(Json::as_u32) {
        base.proxy_port = value;
    }
    if let Some(value) = text_field(raw, "proxyType") {
        base.proxy_type = value;
    }
    match raw.get("ipRules") {
        None | Some(Json::Null) => {}
        Some(value) => {
            let rules = value
                .as_arr()
                .ok_or_else(|| "ipRules must be an array".to_owned())?;
            if !rules.is_empty() {
                let mut parsed = Vec::with_capacity(rules.len());
                for rule in rules {
                    parsed.push(parse_ip_rule(rule)?);
                }
                base.ip_rules = parsed;
            }
        }
    }
    if let Some(value) = raw.get("http2Origin").and_then(Json::as_bool) {
        base.http2_origin = value;
    }
    if let Some(access @ Json::Obj(_)) = raw.get("access") {
        base.access = AccessConfig {
            required: access
                .get("required")
                .and_then(Json::as_bool)
                .unwrap_or(false),
            team_name: access
                .get("teamName")
                .and_then(Json::as_str)
                .unwrap_or("")
                .to_owned(),
            aud_tag: access
                .get("audTag")
                .and_then(Json::as_arr)
                .map_or_default(|items| {
                    items
                        .iter()
                        .filter_map(Json::as_str)
                        .map(str::to_owned)
                        .collect()
                }),
            environment: access
                .get("environment")
                .and_then(Json::as_str)
                .unwrap_or("")
                .to_owned(),
        };
    }
    Ok(base)
}

fn parse_ip_rule(raw: &Json) -> Result<IpRule, String> {
    if !matches!(raw, Json::Obj(_)) {
        return Err("ipRule must be an object".to_owned());
    }
    let prefix = match raw.get("prefix") {
        None | Some(Json::Null) => String::new(),
        Some(value) => value
            .as_str()
            .ok_or_else(|| "ip_rule prefix must be a string".to_owned())?
            .to_owned(),
    };
    let allow = match raw.get("allow") {
        None | Some(Json::Null) => false,
        Some(value) => value
            .as_bool()
            .ok_or_else(|| "ip_rule allow must be a boolean".to_owned())?,
    };
    let ports = match raw.get("ports") {
        None | Some(Json::Null) => Vec::new(),
        Some(value) => {
            let items = value
                .as_arr()
                .ok_or_else(|| "ip_rule ports must be an array".to_owned())?;
            let mut ports = Vec::with_capacity(items.len());
            for item in items {
                ports.push(
                    item.as_i64()
                        .ok_or_else(|| "ip_rule port must be an integer".to_owned())?,
                );
            }
            ports
        }
    };
    Ok(IpRule {
        prefix,
        ports,
        allow,
    })
}

fn validate_access_configuration(access: &AccessConfig) -> Result<(), String> {
    if access.required && access.team_name.is_empty() && !access.aud_tag.is_empty() {
        return Err("access.team_name cannot be blank when access.aud_tag is present".to_owned());
    }
    Ok(())
}

fn text_field(raw: &Json, key: &str) -> Option<String> {
    raw.get(key)
        .and_then(Json::as_str)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
}

fn duration_field(raw: Option<&Json>, key: &str) -> Option<Duration> {
    let value = raw?.get(key)?;
    match value {
        Json::Num(seconds) if *seconds != 0.0 => Duration::try_from_secs_f64(*seconds).ok(),
        Json::Str(text) if !text.is_empty() => parse_duration(text).ok(),
        _ => None,
    }
}

fn parse_duration(text: &str) -> Result<Duration, String> {
    let mut rest = text.trim();
    let mut total = Duration::ZERO;
    let mut saw = false;
    while !rest.is_empty() {
        let end = rest
            .find(|c: char| !(c.is_ascii_digit() || c == '.'))
            .unwrap_or(rest.len());
        if end == 0 {
            return Err(format!("invalid duration: {text}"));
        }
        let number: f64 = rest[..end]
            .parse()
            .map_err(|_| format!("invalid duration: {text}"))?;
        rest = &rest[end..];
        let unit_end = rest
            .find(|c: char| c.is_ascii_digit() || c == '.')
            .unwrap_or(rest.len());
        let unit = &rest[..unit_end];
        rest = &rest[unit_end..];
        let nanos = match unit {
            "ns" => 1.0,
            "us" | "µs" => 1_000.0,
            "ms" => 1_000_000.0,
            "s" => 1_000_000_000.0,
            "m" => 60_000_000_000.0,
            "h" => 3_600_000_000_000.0,
            _ => return Err(format!("invalid duration unit: {unit}")),
        };
        let part = number * nanos / 1_000_000_000.0;
        total +=
            Duration::try_from_secs_f64(part).map_err(|_| format!("invalid duration: {text}"))?;
        saw = true;
    }
    if saw {
        Ok(total)
    } else {
        Err(format!("invalid duration: {text}"))
    }
}

#[derive(Debug, Clone)]
struct ParsedUrl {
    scheme: String,
    host: String,
    port: Option<u16>,
    authority: String,
    path: String,
    query: Option<String>,
    fragment: Option<String>,
}

impl ParsedUrl {
    fn parse(input: &str) -> Option<Self> {
        let (scheme, rest) = input.split_once("://")?;
        let scheme = scheme.to_ascii_lowercase();
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let authority = rest[..end].to_owned();
        let host_port = authority.rsplit('@').next().unwrap_or(&authority);
        let (host, port) = if let Some(stripped) = host_port.strip_prefix('[') {
            let close = stripped.find(']')?;
            let host = stripped[..close].to_owned();
            let tail = &stripped[close + 1..];
            let port = if tail.is_empty() {
                None
            } else {
                let value = tail.strip_prefix(':')?;
                if value.is_empty() {
                    None
                } else {
                    Some(value.parse::<u16>().ok()?)
                }
            };
            (host, port)
        } else if let Some((host, port)) = host_port.rsplit_once(':') {
            if host.contains(':') {
                (host_port.to_owned(), None)
            } else if port.is_empty() {
                (host.to_owned(), None)
            } else {
                (host.to_owned(), Some(port.parse::<u16>().ok()?))
            }
        } else {
            (host_port.to_owned(), None)
        };
        let mut tail = &rest[end..];
        let fragment = if let Some(at) = tail.find('#') {
            let value = tail[at + 1..].to_owned();
            tail = &tail[..at];
            Some(value)
        } else {
            None
        };
        let query = if let Some(at) = tail.find('?') {
            let value = tail[at + 1..].to_owned();
            tail = &tail[..at];
            Some(value)
        } else {
            None
        };
        Some(Self {
            scheme,
            host,
            port,
            authority,
            path: tail.to_owned(),
            query,
            fragment,
        })
    }

    fn authority(&self) -> &str {
        &self.authority
    }

    fn path(&self) -> &str {
        &self.path
    }

    fn query(&self) -> Option<&str> {
        self.query.as_deref()
    }

    fn fragment(&self) -> Option<&str> {
        self.fragment.as_deref()
    }
}

pub(crate) fn parse_token(token: &str) -> Result<Credentials, String> {
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(token.trim())
        .map_err(|error| format!("decode token: {error}"))?;
    let text = std::str::from_utf8(&decoded).map_err(|error| format!("decode token: {error}"))?;
    let root = crate::json::parse(text).map_err(|error| format!("unmarshal token: {error}"))?;
    let field = |short: &str, long: &str| {
        root.get(short)
            .or_else(|| root.get(long))
            .and_then(Json::as_str)
    };
    let account_tag = field("a", "AccountTag")
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "unmarshal token: missing account tag".to_owned())?;
    let secret = field("s", "TunnelSecret")
        .ok_or_else(|| "unmarshal token: missing tunnel secret".to_owned())?;
    let tunnel_secret = base64::engine::general_purpose::STANDARD
        .decode(secret)
        .map_err(|error| format!("unmarshal token: tunnel secret: {error}"))?;
    if tunnel_secret.is_empty() || tunnel_secret.len() > 64 {
        return Err("unmarshal token: invalid tunnel secret".to_owned());
    }
    let tunnel_id_text =
        field("t", "TunnelID").ok_or_else(|| "unmarshal token: missing tunnel id".to_owned())?;
    let tunnel_id = parse_uuid(tunnel_id_text)
        .ok_or_else(|| "unmarshal token: invalid tunnel id".to_owned())?;
    let endpoint = field("e", "Endpoint").unwrap_or_default().to_owned();
    Ok(Credentials {
        account_tag: account_tag.to_owned(),
        tunnel_secret,
        tunnel_id,
        endpoint,
    })
}

fn parse_uuid(text: &str) -> Option<[u8; 16]> {
    let compact: String = text.chars().filter(|c| *c != '-').collect();
    if compact.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    let bytes = compact.as_bytes();
    for (index, slot) in out.iter_mut().enumerate() {
        let high = hex_value(bytes[index * 2])?;
        let low = hex_value(bytes[index * 2 + 1])?;
        *slot = (high << 4) | low;
    }
    Some(out)
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[allow(clippy::too_many_lines)]
pub(crate) fn parse_inbound(inbound: &Json) -> Result<InboundConfig, String> {
    let field = |key: &str| {
        inbound
            .get("settings")
            .and_then(|settings| settings.get(key))
            .or_else(|| inbound.get(key))
    };
    let token = field("token")
        .and_then(Json::as_str)
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| "settings need a token".to_owned())?;
    let credentials = parse_token(token).map_err(|error| format!("parse token: {error}"))?;
    let ha_connections =
        field("ha_connections")
            .and_then(Json::as_i64)
            .map_or(DEFAULT_HA_CONNECTIONS, |value| {
                if value <= 0 {
                    DEFAULT_HA_CONNECTIONS
                } else {
                    usize::try_from(value).unwrap_or(DEFAULT_HA_CONNECTIONS)
                }
            });
    let raw_protocol = inbound
        .get("settings")
        .and_then(|settings| settings.get("protocol"))
        .or_else(|| {
            inbound
                .get("protocol")
                .filter(|value| value.as_str() != Some("cloudflared"))
        })
        .and_then(Json::as_str)
        .unwrap_or_default()
        .trim();
    let normalized = match raw_protocol {
        "" | "auto" => "",
        "quic" => "quic",
        "http2" | "h2mux" => "http2",
        other => {
            return Err(format!(
                "unsupported protocol: {other}, expected auto, quic, http2 or h2mux"
            ));
        }
    };
    let post_quantum = field("post_quantum")
        .and_then(Json::as_bool)
        .unwrap_or(false);
    if post_quantum && normalized == "http2" {
        return Err("post-quantum is only supported with quic transport".to_owned());
    }
    let protocol = match normalized {
        "" => ProtocolChoice::Auto,
        "quic" => ProtocolChoice::Quic,
        _ => ProtocolChoice::Http2,
    };
    let edge_ip_version = match field("edge_ip_version").and_then(Json::as_i64) {
        None | Some(0) => 0,
        Some(4) => 4,
        Some(6) => 6,
        Some(value) => {
            return Err(format!(
                "unsupported edge_ip_version: {value}, expected 0, 4 or 6"
            ));
        }
    };
    let datagram_version_raw = field("datagram_version")
        .and_then(Json::as_str)
        .unwrap_or_default()
        .trim()
        .to_owned();
    let datagram_version_auto = datagram_version_raw.is_empty();
    let datagram_version = match datagram_version_raw.as_str() {
        "" | "v2" => DatagramVersion::V2,
        "v3" => DatagramVersion::V3,
        other => {
            return Err(format!(
                "unsupported datagram_version: {other}, expected v2 or v3"
            ));
        }
    };
    let grace_period = match field("grace_period") {
        Some(Json::Str(text)) if !text.is_empty() => {
            let parsed = parse_duration(text)?;
            if parsed.is_zero() {
                DEFAULT_GRACE_PERIOD
            } else {
                parsed
            }
        }
        Some(Json::Num(seconds)) if *seconds > 0.0 => {
            Duration::try_from_secs_f64(*seconds).unwrap_or(DEFAULT_GRACE_PERIOD)
        }
        _ => DEFAULT_GRACE_PERIOD,
    };
    let region = field("region")
        .and_then(Json::as_str)
        .unwrap_or_default()
        .to_owned();
    if !region.is_empty() && !credentials.endpoint.is_empty() {
        return Err(
            "region cannot be specified when credentials already include an endpoint".to_owned(),
        );
    }
    let region = if region.is_empty() {
        credentials.endpoint.clone()
    } else {
        region
    };
    Ok(InboundConfig {
        credentials,
        ha_connections,
        protocol,
        post_quantum,
        edge_ip_version,
        datagram_version,
        datagram_version_auto,
        grace_period,
        region,
    })
}

pub(crate) fn validate_inbound(inbound: &Json) -> Result<(), String> {
    parse_inbound(inbound).map(|_| ())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EdgeAddr {
    pub(crate) address: SocketAddr,
    pub(crate) ip_version: u8,
}

pub(crate) fn build_edge_addrs(ips: &[IpAddr], port: u16) -> Vec<EdgeAddr> {
    ips.iter()
        .map(|ip| EdgeAddr {
            address: SocketAddr::new(*ip, port),
            ip_version: if ip.is_ipv4() { 4 } else { 6 },
        })
        .collect()
}

pub(crate) fn filter_edges_by_version(
    regions: Vec<Vec<EdgeAddr>>,
    version: u8,
) -> Vec<Vec<EdgeAddr>> {
    if version == 0 {
        return regions;
    }
    regions
        .into_iter()
        .filter_map(|region| {
            let filtered: Vec<EdgeAddr> = region
                .into_iter()
                .filter(|edge| edge.ip_version == version)
                .collect();
            (!filtered.is_empty()).then_some(filtered)
        })
        .collect()
}

pub(crate) fn regional_service_name(region: &str) -> String {
    if region.is_empty() {
        EDGE_SRV_SERVICE.to_owned()
    } else {
        format!("{region}-{EDGE_SRV_SERVICE}")
    }
}

pub(crate) fn effective_ha_connections(requested: usize, available: usize) -> usize {
    if available == 0 {
        0
    } else {
        requested.min(available).max(1)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct OriginPoolKey {
    kind: ServiceKind,
    unix_path: String,
    request_host: String,
    origin: OriginRequest,
}

#[derive(Default)]
struct OriginPoolState {
    idle: HashMap<OriginPoolKey, VecDeque<IdleOrigin>>,
    h2: HashMap<OriginPoolKey, Vec<Arc<H2Client>>>,
}

struct IdleOrigin {
    io: OriginIo,
    at: Instant,
}

pub(crate) struct RuntimeState {
    pub(crate) config: Arc<Mutex<RuntimeConfig>>,
    pub(crate) version: Mutex<i32>,
    pub(crate) connected: Mutex<Vec<u8>>,
    pub(crate) connector_id: [u8; 16],
    active_flows: AtomicU64,
    origin_pool: Mutex<OriginPoolState>,
    access_validators: Mutex<HashMap<AccessConfig, Arc<cloudflared_oidc::AccessValidator>>>,
}

impl RuntimeState {
    pub(crate) fn new() -> Self {
        let mut connector_id = [0u8; 16];
        let _ = crate::entropy::fill(&mut connector_id);
        Self {
            config: Arc::new(Mutex::new(RuntimeConfig::default_config())),
            version: Mutex::new(-1),
            connected: Mutex::new(Vec::new()),
            connector_id,
            active_flows: AtomicU64::new(0),
            origin_pool: Mutex::new(OriginPoolState::default()),
            access_validators: Mutex::new(HashMap::new()),
        }
    }

    fn origin_key(service: &Service, meta: &RequestMeta) -> Option<OriginPoolKey> {
        if !matches!(service.kind, ServiceKind::Unix | ServiceKind::UnixTls) {
            return None;
        }
        let request_host = if service.origin_request.http_host_header.is_empty() {
            meta.host.clone()
        } else {
            service.origin_request.http_host_header.clone()
        };
        Some(OriginPoolKey {
            kind: service.kind,
            unix_path: service.unix_path.clone(),
            request_host,
            origin: service.origin_request.clone(),
        })
    }

    fn take_idle_origin(&self, key: &OriginPoolKey) -> Option<OriginIo> {
        let timeout = key.origin.keepalive_timeout;
        loop {
            let mut pool = self
                .origin_pool
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let queue = pool.idle.get_mut(key)?;
            let Some(idle) = queue.pop_front() else {
                pool.idle.remove(key);
                return None;
            };
            #[cfg(any(unix, windows))]
            let stale = idle.io.raw.as_ref().is_some_and(|raw| raw.idle_pending());
            #[cfg(not(any(unix, windows)))]
            let stale = false;
            if !stale && (timeout.is_zero() || idle.at.elapsed() <= timeout) {
                return Some(idle.io);
            }
        }
    }

    fn put_idle_origin(&self, key: OriginPoolKey, io: OriginIo) {
        let connections = key.origin.keepalive_connections;
        let limit = if connections == 0 { 2 } else { connections };
        let mut pool = self
            .origin_pool
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let queue = pool.idle.entry(key).or_default();
        if queue.len() < limit {
            queue.push_back(IdleOrigin {
                io,
                at: Instant::now(),
            });
        }
    }

    fn take_h2_client(&self, key: &OriginPoolKey) -> Option<Arc<H2Client>> {
        let snapshot = {
            let pool = self
                .origin_pool
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            pool.h2.get(key).cloned().unwrap_or_default()
        };
        for client in &snapshot {
            client.settle();
        }
        let mut pool = self
            .origin_pool
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (selected, empty) = {
            let clients = pool.h2.get_mut(key)?;
            if clients.is_empty() {
                (None, true)
            } else {
                clients.retain(|client| client.reusable());
                let selected = clients.iter().find(|client| client.has_capacity()).cloned();
                (selected, clients.is_empty())
            }
        };
        if empty {
            pool.h2.remove(key);
        }
        selected
    }

    fn put_h2_client(&self, key: OriginPoolKey, client: Arc<H2Client>) -> Arc<H2Client> {
        let mut pool = self
            .origin_pool
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let clients = pool.h2.entry(key).or_default();
        clients.retain(|pooled| pooled.reusable());
        if let Some(existing) = clients.iter().find(|pooled| pooled.has_capacity()) {
            return Arc::clone(existing);
        }
        clients.push(Arc::clone(&client));
        client
    }

    fn reset_origin_pool(&self) {
        let mut pool = self
            .origin_pool
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        pool.idle.clear();
        pool.h2.clear();
    }

    fn access_validator(&self, access: &AccessConfig) -> Arc<cloudflared_oidc::AccessValidator> {
        let mut validators = self
            .access_validators
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(validator) = validators.get(access) {
            return Arc::clone(validator);
        }
        let validator = Arc::new(cloudflared_oidc::AccessValidator::new(access));
        validators.insert(access.clone(), Arc::clone(&validator));
        validator
    }

    fn acquire_flow(&self, limit: u64) -> bool {
        if limit == 0 {
            return true;
        }
        let mut current = self.active_flows.load(Ordering::Acquire);
        loop {
            if current >= limit {
                return false;
            }
            match self.active_flows.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(actual) => current = actual,
            }
        }
    }

    fn release_flow(&self) {
        let _ = self
            .active_flows
            .try_update(Ordering::AcqRel, Ordering::Acquire, |value| {
                Some(value.saturating_sub(1))
            });
    }

    fn try_acquire_flow(self: &Arc<Self>, limit: u64) -> Option<FlowLease> {
        if !self.acquire_flow(limit) {
            return None;
        }
        Some(FlowLease {
            state: Arc::clone(self),
            counted: limit != 0,
        })
    }

    pub(crate) fn apply_config(&self, version: i32, bytes: &[u8]) -> (i32, Option<String>) {
        let Ok(mut current) = self.version.lock() else {
            return (-1, Some("remote config is locked".to_owned()));
        };
        if version <= *current {
            return (*current, None);
        }
        let Ok(text) = std::str::from_utf8(bytes) else {
            return (*current, Some("decode remote config".to_owned()));
        };
        let parsed = match RuntimeConfig::from_remote(text) {
            Ok(config) => config,
            Err(error) => {
                eprintln!("cloudflared remote config: {error}");
                return (*current, Some(error));
            }
        };
        let applied = if let Ok(mut config) = self.config.lock() {
            *config = parsed;
            *current = version;
            true
        } else {
            false
        };
        let result = (*current, None);
        drop(current);
        if applied {
            self.reset_origin_pool();
        }
        result
    }

    pub(crate) fn snapshot(&self) -> RuntimeConfig {
        self.config
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

struct FlowLease {
    state: Arc<RuntimeState>,
    counted: bool,
}

impl Drop for FlowLease {
    fn drop(&mut self) {
        if self.counted {
            self.state.release_flow();
        }
    }
}

pub(crate) fn serialize_headers(headers: &[(&str, &str)]) -> String {
    let mut out = String::new();
    for (name, value) in headers {
        if !out.is_empty() {
            out.push(';');
        }
        out.push_str(&base64::engine::general_purpose::STANDARD_NO_PAD.encode(name.as_bytes()));
        out.push(':');
        out.push_str(&base64::engine::general_purpose::STANDARD_NO_PAD.encode(value.as_bytes()));
    }
    out
}

pub(crate) fn is_control_response_header(name: &str) -> bool {
    name.starts_with(':')
        || name.starts_with("cf-int-")
        || name.starts_with("cf-cloudflared-")
        || name.starts_with("cf-proxy-")
}

pub(crate) fn is_websocket_client_header(name: &str) -> bool {
    matches!(name, "sec-websocket-accept" | "connection" | "upgrade")
}

fn json_text(value: &Json, out: &mut String) {
    match value {
        Json::Null => out.push_str("null"),
        Json::Bool(true) => out.push_str("true"),
        Json::Bool(false) => out.push_str("false"),
        Json::Num(number) => {
            if number.fract() == 0.0 && number.abs() < 9_007_199_254_740_992.0 {
                let integer = *number as i64;
                let _ = write!(out, "{integer}");
            } else {
                let _ = write!(out, "{number}");
            }
        }
        Json::Str(text) => crate::json::write_string(text, out),
        Json::Arr(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index != 0 {
                    out.push(',');
                }
                json_text(item, out);
            }
            out.push(']');
        }
        Json::Obj(pairs) => {
            out.push('{');
            for (index, (key, item)) in pairs.iter().enumerate() {
                if index != 0 {
                    out.push(',');
                }
                crate::json::write_string(key, out);
                out.push(':');
                json_text(item, out);
            }
            out.push('}');
        }
    }
}

#[derive(Debug, Clone, Default)]
struct RequestMeta {
    method: String,
    host: String,
    scheme: String,
    path: String,
    headers: Vec<(String, String)>,
}

impl RequestMeta {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    fn destination_url(&self) -> String {
        let scheme = if self.scheme.is_empty() {
            "http"
        } else {
            self.scheme.as_str()
        };
        let path = if self.path.is_empty() {
            "/"
        } else {
            self.path.as_str()
        };
        format!("{scheme}://{}{path}", self.host)
    }

    fn origin_url(&self, service: &Service) -> Option<String> {
        service.build_request_url(&self.destination_url())
    }
}

fn parse_content_length(meta: &RequestMeta) -> Result<Option<i64>, String> {
    let Some(value) = meta.header("content-length") else {
        return Ok(None);
    };
    if value.is_empty() {
        return Ok(None);
    }
    value
        .trim()
        .parse::<i64>()
        .map(Some)
        .map_err(|_| "parse content-length".to_owned())
}

fn is_http_token(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

fn is_http_header_value(value: &str) -> bool {
    !value.bytes().any(|byte| {
        byte == 0
            || byte == b'\r'
            || byte == b'\n'
            || byte == 0x7f
            || (byte < 0x20 && byte != b'\t')
    })
}

fn valid_origin_headers(
    method: &str,
    path: &str,
    host: &str,
    headers: &[(String, String)],
) -> bool {
    is_http_token(method)
        && !path.is_empty()
        && path.bytes().all(|byte| byte > 0x20 && byte != 0x7f)
        && !host.is_empty()
        && host.bytes().all(|byte| byte > 0x20 && byte != 0x7f)
        && headers
            .iter()
            .all(|(name, value)| is_http_token(name) && is_http_header_value(value))
}

fn canonical_header_name(name: &str) -> String {
    if !is_http_token(name) {
        return name.to_owned();
    }
    let mut out = String::with_capacity(name.len());
    let mut upper = true;
    for byte in name.bytes() {
        if upper {
            out.push(byte.to_ascii_uppercase() as char);
        } else {
            out.push(byte.to_ascii_lowercase() as char);
        }
        upper = byte == b'-';
    }
    out
}

fn parse_h2_fields(conn: &H2Conn, block: &[u8]) -> RequestMeta {
    let mut meta = RequestMeta::default();
    conn.decode_block(block, |name, value| {
        let name = std::str::from_utf8(name).unwrap_or_default();
        let value = std::str::from_utf8(value).unwrap_or_default();
        match name {
            ":method" => meta.method = value.to_owned(),
            ":scheme" => meta.scheme = value.to_owned(),
            ":path" => meta.path = value.to_owned(),
            ":authority" => meta.host = value.to_owned(),
            _ if name.starts_with(':') => {}
            _ => meta
                .headers
                .push((canonical_header_name(name), value.to_owned())),
        }
    });
    meta
}

struct H2EdgeService {
    state: Arc<RuntimeState>,
    config: InboundConfig,
    out: Outbound,
    conn_index: u8,
    halted: Arc<AtomicBool>,
    registered: Arc<AtomicBool>,
    label: String,
}

impl H2Service for H2EdgeService {
    fn open(&self, conn: &Arc<H2Conn>, sid: u32, block: &[u8], end_stream: bool) -> bool {
        let meta = parse_h2_fields(conn, block);
        let Some((reader, _writer, out)) = conn.open(sid, end_stream) else {
            return false;
        };
        let upgrade = meta
            .header(H2_HEADER_UPGRADE)
            .unwrap_or_default()
            .to_ascii_lowercase();
        if upgrade == H2_UPGRADE_CONTROL {
            if !conn.respond(sid, &[(":status", "200")]) {
                out.reset();
                return false;
            }
            let state = Arc::clone(&self.state);
            let config = self.config.clone();
            let halted = Arc::clone(&self.halted);
            let registered = Arc::clone(&self.registered);
            let label = self.label.clone();
            let conn_index = self.conn_index;
            let conn = Arc::clone(conn);
            std::thread::spawn(move || {
                let io = H2TunnelIo { reader, out };
                if let Err(error) =
                    run_tunnel_rpc(io, &config, state, conn_index, &halted, registered.as_ref())
                {
                    eprintln!("cloudflared inbound in {label}: control stream: {error}");
                }
                conn.reset(sid);
            });
            return true;
        }
        let state = Arc::clone(&self.state);
        let outbound = self.out.clone();
        let config = self.config.clone();
        let halted = Arc::clone(&self.halted);
        let label = self.label.clone();
        let conn = Arc::clone(conn);
        std::thread::spawn(move || {
            handle_h2_stream(
                conn, sid, reader, out, meta, upgrade, end_stream, state, outbound, config, halted,
                &label,
            );
        });
        true
    }
}

struct H2TunnelIo {
    reader: H2StreamReader,
    out: H2StreamOut,
}

impl Read for H2TunnelIo {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.reader.read(buf)
    }
}

impl Write for H2TunnelIo {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let mut at = 0;
        while at < buf.len() {
            match self.out.data_progress(&buf[at..]) {
                Ok(0) => self.out.wait_room(Duration::from_millis(50)),
                Ok(done) => at += done,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    self.out.wait_room(Duration::from_millis(50));
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Drop for H2TunnelIo {
    fn drop(&mut self) {
        self.out.end();
    }
}

fn drain_queued_datagrams<T>(out: &mut Vec<T>, mut next: impl FnMut() -> Option<T>) {
    out.clear();
    while let Some(datagram) = next() {
        out.push(datagram);
    }
}

struct QuicEdge {
    conn: Mutex<crate::quic::QuicheConnection>,
    sock: Arc<crate::quic::Datagram>,
    local: SocketAddr,
    halted: Arc<AtomicBool>,
    closed: AtomicBool,
    next_stream: AtomicU64,
}

impl QuicEdge {
    fn pump(&self, wait: Duration) -> bool {
        let Ok(mut conn) = self.conn.lock() else {
            return false;
        };
        crate::quic::pump_once(&mut conn, &self.sock, self.local, wait)
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Relaxed)
            || self.conn.lock().map_or(true, |conn| conn.is_closed())
    }

    fn read_stream(
        &self,
        id: u64,
        buf: &mut [u8],
        peer_fin: &AtomicBool,
        halted: &AtomicBool,
    ) -> std::io::Result<usize> {
        if buf.is_empty() || peer_fin.load(Ordering::Relaxed) {
            return Ok(0);
        }
        loop {
            let result = {
                let Ok(mut conn) = self.conn.lock() else {
                    return Err(std::io::Error::other("quic connection lock poisoned"));
                };
                conn.stream_recv(id, buf)
            };
            match result {
                Ok((n, fin)) => {
                    if fin {
                        peer_fin.store(true, Ordering::Relaxed);
                    }
                    if n > 0 || fin {
                        return Ok(n);
                    }
                }
                Err(quiche::Error::Done) => {}
                Err(quiche::Error::StreamReset(code)) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::ConnectionReset,
                        format!("quic stream reset: {code}"),
                    ));
                }
                Err(error) => {
                    return Err(std::io::Error::other(format!(
                        "quic stream read: {error:?}"
                    )));
                }
            }
            if peer_fin.load(Ordering::Relaxed)
                || halted.load(Ordering::Relaxed)
                || self.is_closed()
            {
                return Ok(0);
            }
            let _ = self.pump(Duration::from_millis(5));
        }
    }

    fn write_stream(&self, id: u64, data: &[u8], fin: bool) -> bool {
        if self.closed.load(Ordering::Relaxed) {
            return false;
        }
        let Ok(mut conn) = self.conn.lock() else {
            return false;
        };
        crate::quic::stream_send_all(
            &mut conn,
            &self.sock,
            id,
            data,
            fin,
            Instant::now() + Duration::from_secs(30),
        )
    }

    fn shutdown_stream(&self, id: u64) {
        let Ok(mut conn) = self.conn.lock() else {
            return;
        };
        let _ = conn.stream_shutdown(id, quiche::Shutdown::Write, 0);
        let _ = conn.stream_shutdown(id, quiche::Shutdown::Read, 0);
        crate::quic::flush_egress(&mut conn, &self.sock);
    }

    fn shutdown(&self) {
        if self.closed.swap(true, Ordering::Relaxed) {
            return;
        }
        if let Ok(mut conn) = self.conn.lock() {
            let _ = conn.close(false, 0, b"closed");
            crate::quic::flush_egress(&mut conn, &self.sock);
        }
    }
    fn send_datagram(&self, data: &[u8]) -> bool {
        if self.closed.load(Ordering::Relaxed) {
            return false;
        }
        let Ok(mut conn) = self.conn.lock() else {
            return false;
        };
        if conn.dgram_send(data).is_err() {
            return false;
        }
        crate::quic::flush_egress(&mut conn, &self.sock);
        true
    }

    fn next_client_stream(&self) -> u64 {
        self.next_stream.fetch_add(4, Ordering::Relaxed)
    }

    fn drain_datagrams(&self, out: &mut Vec<bytes::Bytes>) {
        let Ok(mut conn) = self.conn.lock() else {
            out.clear();
            return;
        };
        drain_queued_datagrams(out, || conn.dgram_recv_buf().ok());
    }
}

#[derive(Clone)]
struct QuicTunnelIo {
    edge: Arc<QuicEdge>,
    id: u64,
    peer_fin: Arc<AtomicBool>,
    halted: Arc<AtomicBool>,
}

impl QuicTunnelIo {
    fn new(edge: Arc<QuicEdge>, id: u64, halted: Arc<AtomicBool>) -> Self {
        Self {
            edge,
            id,
            peer_fin: Arc::new(AtomicBool::new(false)),
            halted,
        }
    }

    fn finish(&mut self) -> bool {
        self.edge.write_stream(self.id, &[], true)
    }

    fn close_stream(&mut self) {
        self.edge.shutdown_stream(self.id);
    }

    fn stop_reading(&mut self) {
        self.peer_fin.store(true, Ordering::Relaxed);
    }
}

impl Read for QuicTunnelIo {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.edge
            .read_stream(self.id, buf, &self.peer_fin, &self.halted)
    }
}

impl Write for QuicTunnelIo {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.edge.write_stream(self.id, buf, false) {
            Ok(buf.len())
        } else {
            Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "quic stream write",
            ))
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        let Ok(mut conn) = self.edge.conn.lock() else {
            return Err(std::io::Error::other("quic connection lock poisoned"));
        };
        crate::quic::flush_egress(&mut conn, &self.edge.sock);
        Ok(())
    }
}

impl crate::proxy::FrameWrite for QuicTunnelIo {
    fn write_slices(&mut self, parts: &[&[u8]]) -> bool {
        parts
            .iter()
            .all(|part| self.edge.write_stream(self.id, part, false))
    }

    fn shutdown_both(&mut self) {
        self.close_stream();
    }
}

const CLOUDFLARED_UDP_IDLE: Duration = Duration::from_secs(210);

struct UdpFlow {
    socket: std::net::UdpSocket,
    target: SocketAddr,
    stop: Arc<AtomicBool>,
    idle: Duration,
    last: Mutex<Instant>,
    counted: bool,
    remote_closed: AtomicBool,
}

impl UdpFlow {
    fn touch(&self) {
        if let Ok(mut last) = self.last.lock() {
            *last = Instant::now();
        }
    }
}

struct V3Session {
    id: [u8; 16],
    socket: std::net::UdpSocket,
    target: SocketAddr,
    stop: Arc<AtomicBool>,
    idle: Duration,
    last: Mutex<Instant>,
    counted: bool,
    sender: Mutex<DatagramSender>,
}

impl V3Session {
    fn touch(&self) {
        if let Ok(mut last) = self.last.lock() {
            *last = Instant::now();
        }
    }

    fn set_sender(&self, sender: DatagramSender) {
        if let Ok(mut current) = self.sender.lock() {
            *current = sender;
        }
    }

    fn send_payload(&self, payload: &[u8], frame: &mut [u8]) -> bool {
        let Some(encoded) =
            ferrox_core::cloudflared::encode_datagram_v3_payload_into(&self.id, payload, frame)
        else {
            return false;
        };
        let sender = self
            .sender
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        sender(encoded)
    }
}

struct V3SessionManager {
    out: Outbound,
    state: Arc<RuntimeState>,
    halted: Arc<AtomicBool>,
    sessions: Mutex<std::collections::HashMap<[u8; 16], Arc<V3Session>>>,
}

impl V3SessionManager {
    fn new(out: Outbound, state: Arc<RuntimeState>, halted: Arc<AtomicBool>) -> Self {
        Self {
            out,
            state,
            halted,
            sessions: Mutex::new(std::collections::HashMap::new()),
        }
    }

    fn register(
        self: &Arc<Self>,
        id: [u8; 16],
        target: SocketAddr,
        idle: Duration,
        sender: DatagramSender,
    ) -> Result<(), String> {
        {
            let sessions = self
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(session) = sessions.get(&id) {
                session.set_sender(sender);
                session.touch();
                return Ok(());
            }
        }
        let max = self.state.snapshot().warp_max_active_flows;
        if !self.state.acquire_flow(max) {
            return Err("too many active flows".to_owned());
        }
        let counted = max != 0;
        let Some((socket, stop)) = crate::proxy::cloudflared_udp_lane(&self.out, idle) else {
            if counted {
                self.state.release_flow();
            }
            return Err("dial udp origin".to_owned());
        };
        let _ = socket.set_read_timeout(Some(Duration::from_millis(200)));
        let session = Arc::new(V3Session {
            id,
            socket,
            target,
            stop,
            idle,
            last: Mutex::new(Instant::now()),
            counted,
            sender: Mutex::new(sender),
        });
        let mut sessions = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(existing) = sessions.get(&id) {
            existing.set_sender(
                session
                    .sender
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone(),
            );
            existing.touch();
            session.stop.store(true, Ordering::Relaxed);
            if counted {
                self.state.release_flow();
            }
            return Ok(());
        }
        sessions.insert(id, Arc::clone(&session));
        drop(sessions);
        let manager = Arc::clone(self);
        let reader_session = Arc::clone(&session);
        let spawned = std::thread::Builder::new()
            .name("ferrox-cloudflared-dgram-v3".to_owned())
            .spawn(move || manager.run_reader(reader_session));
        if spawned.is_err() {
            session.stop.store(true, Ordering::Relaxed);
            if let Ok(mut sessions) = self.sessions.lock() {
                sessions.remove(&id);
            }
            if counted {
                self.state.release_flow();
            }
            return Err("start UDP reader".to_owned());
        }
        Ok(())
    }

    fn remove(&self, id: &[u8; 16], session: &Arc<V3Session>) {
        session.stop.store(true, Ordering::Relaxed);
        let mut sessions = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if sessions
            .get(id)
            .is_some_and(|current| Arc::ptr_eq(current, session))
        {
            sessions.remove(id);
            if session.counted {
                self.state.release_flow();
            }
        }
    }

    fn shutdown(&self) {
        let sessions = std::mem::take(
            &mut *self
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        for (_, session) in sessions {
            session.stop.store(true, Ordering::Relaxed);
            if session.counted {
                self.state.release_flow();
            }
        }
    }

    fn run_reader(self: Arc<Self>, session: Arc<V3Session>) {
        let mut buf = vec![0u8; 65535];
        let mut frame = [0u8; DATAGRAM_V3_PAYLOAD_PREFIX + DATAGRAM_V3_MAX_PAYLOAD];
        loop {
            if self.halted.load(Ordering::Relaxed) || session.stop.load(Ordering::Relaxed) {
                break;
            }
            match crate::proxy::cloudflared_udp_recv(&session.socket, &mut buf) {
                Ok(read) => {
                    if read > DATAGRAM_V3_MAX_PAYLOAD {
                        continue;
                    }
                    session.touch();
                    if read > 0 && !session.send_payload(&buf[..read], &mut frame) {
                        break;
                    }
                }
                Err(error)
                    if error.kind() == std::io::ErrorKind::WouldBlock
                        || error.kind() == std::io::ErrorKind::TimedOut =>
                {
                    let expired = session
                        .last
                        .lock()
                        .is_ok_and(|last| last.elapsed() >= session.idle);
                    if expired {
                        break;
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
        self.remove(&session.id, &session);
    }

    fn forward(&self, id: [u8; 16], payload: &[u8]) {
        let session = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&id)
            .cloned();
        let Some(session) = session else {
            return;
        };
        match crate::proxy::cloudflared_udp_send(&session.socket, session.target, payload) {
            Ok(()) => session.touch(),
            Err(error) if crate::proxy::is_timeout(&error) => {}
            Err(_) => self.remove(&id, &session),
        }
    }
}

fn v2_datagram_payload<'a>(id: &[u8; 16], payload: &[u8], frame: &'a mut Vec<u8>) -> &'a [u8] {
    frame.clear();
    frame.extend_from_slice(payload);
    frame.extend_from_slice(id);
    frame.push(0);
    frame
}

struct QuicDatagrams {
    edge: Arc<QuicEdge>,
    out: Outbound,
    state: Arc<RuntimeState>,
    halted: Arc<AtomicBool>,
    version: DatagramVersion,
    sender: DatagramSender,
    sessions: Mutex<std::collections::HashMap<[u8; 16], Arc<UdpFlow>>>,
    v3: Arc<V3SessionManager>,
    icmp: IcmpBridge,
}

impl QuicDatagrams {
    fn new(
        edge: Arc<QuicEdge>,
        out: Outbound,
        state: Arc<RuntimeState>,
        halted: Arc<AtomicBool>,
        version: DatagramVersion,
        v3: Arc<V3SessionManager>,
    ) -> Self {
        let sender_edge = Arc::clone(&edge);
        let sender: DatagramSender = Arc::new(move |frame: &[u8]| sender_edge.send_datagram(frame));
        Self {
            edge,
            out,
            state,
            halted,
            version,
            sender: Arc::clone(&sender),
            sessions: Mutex::new(std::collections::HashMap::new()),
            v3,
            icmp: IcmpBridge::new(version, sender),
        }
    }

    fn register(
        self: &Arc<Self>,
        id: [u8; 16],
        target: SocketAddr,
        idle: Duration,
    ) -> Result<(), String> {
        let max = self.state.snapshot().warp_max_active_flows;
        {
            let sessions = self
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(flow) = sessions.get(&id) {
                flow.touch();
                return Ok(());
            }
        }
        if !self.state.acquire_flow(max) {
            return Err("too many active flows".to_owned());
        }
        let counted = max != 0;
        let Some((socket, stop)) = crate::proxy::cloudflared_udp_lane(&self.out, idle) else {
            if counted {
                self.state.release_flow();
            }
            return Err("dial udp origin".to_owned());
        };
        let _ = socket.set_read_timeout(Some(Duration::from_millis(200)));
        let flow = Arc::new(UdpFlow {
            socket,
            target,
            stop,
            idle,
            last: Mutex::new(Instant::now()),
            counted,
            remote_closed: AtomicBool::new(false),
        });
        let mut sessions = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if sessions.contains_key(&id) {
            flow.stop.store(true, Ordering::Relaxed);
            if counted {
                self.state.release_flow();
            }
            return Ok(());
        }
        sessions.insert(id, Arc::clone(&flow));
        drop(sessions);
        let datagrams = Arc::clone(self);
        let reader_flow = Arc::clone(&flow);
        let spawned = std::thread::Builder::new()
            .name("ferrox-cloudflared-dgram".to_owned())
            .spawn(move || datagrams.run_reader(id, reader_flow));
        if spawned.is_err() {
            flow.stop.store(true, Ordering::Relaxed);
            if let Ok(mut sessions) = self.sessions.lock() {
                sessions.remove(&id);
            }
            if counted {
                self.state.release_flow();
            }
            return Err("start UDP reader".to_owned());
        }
        Ok(())
    }

    fn remove(&self, id: &[u8; 16], flow: &Arc<UdpFlow>) {
        flow.stop.store(true, Ordering::Relaxed);
        let mut sessions = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if sessions
            .get(id)
            .is_some_and(|current| Arc::ptr_eq(current, flow))
        {
            sessions.remove(id);
            if flow.counted {
                self.state.release_flow();
            }
        }
    }

    fn shutdown(&self) {
        if self.version != DatagramVersion::V2 {
            return;
        }
        let sessions = std::mem::take(
            &mut *self
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        for (_, flow) in sessions {
            flow.remote_closed.store(true, Ordering::Relaxed);
            flow.stop.store(true, Ordering::Relaxed);
            if flow.counted {
                self.state.release_flow();
            }
        }
    }

    fn unregister(&self, id: &[u8; 16]) {
        let flow = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(id);
        if let Some(flow) = flow {
            flow.remote_closed.store(true, Ordering::Relaxed);
            flow.stop.store(true, Ordering::Relaxed);
            if flow.counted {
                self.state.release_flow();
            }
        }
    }

    fn run_reader(self: Arc<Self>, id: [u8; 16], flow: Arc<UdpFlow>) {
        let mut buf = vec![0u8; 65535];
        let mut v2_frame = Vec::new();
        let mut v3_frame = [0u8; DATAGRAM_V3_PAYLOAD_PREFIX + DATAGRAM_V3_MAX_PAYLOAD];
        let mut reason = "session closed".to_owned();
        loop {
            if self.halted.load(Ordering::Relaxed) || self.edge.is_closed() {
                reason = "connection closed".to_owned();
                break;
            }
            if flow.stop.load(Ordering::Relaxed) {
                break;
            }
            match crate::proxy::cloudflared_udp_recv(&flow.socket, &mut buf) {
                Ok(read) => {
                    if self.version == DatagramVersion::V3 && read > DATAGRAM_V3_MAX_PAYLOAD {
                        continue;
                    }
                    flow.touch();
                    if read > 0
                        && !self.send_payload(id, &buf[..read], &mut v2_frame, &mut v3_frame)
                    {
                        reason = "connection closed".to_owned();
                        break;
                    }
                }
                Err(error)
                    if error.kind() == std::io::ErrorKind::WouldBlock
                        || error.kind() == std::io::ErrorKind::TimedOut =>
                {
                    let expired = flow
                        .last
                        .lock()
                        .is_ok_and(|last| last.elapsed() >= flow.idle);
                    if expired {
                        reason = "idle timeout".to_owned();
                        break;
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(error) => {
                    reason = error.to_string();
                    break;
                }
            }
        }
        let remote_closed = flow.remote_closed.load(Ordering::Relaxed);
        self.remove(&id, &flow);
        if !remote_closed && self.version == DatagramVersion::V2 {
            self.notify_unregister(&id, &reason);
        }
    }

    fn notify_unregister(&self, id: &[u8; 16], reason: &str) {
        if self.halted.load(Ordering::Relaxed) || self.edge.is_closed() {
            return;
        }
        let edge = Arc::clone(&self.edge);
        let halted = Arc::clone(&self.halted);
        let session_id = *id;
        let reason = reason.to_owned();
        let _ = std::thread::Builder::new()
            .name("ferrox-cloudflared-unreg".to_owned())
            .spawn(move || {
                use ferrox_core::cloudflared as wire;
                let stream_id = edge.next_client_stream();
                let mut io = QuicTunnelIo::new(edge, stream_id, halted);
                if io.write_all(&wire::RPC_STREAM_SIGNATURE).is_err()
                    || io.write_all(&wire::encode_bootstrap(0)).is_err()
                {
                    io.close_stream();
                    return;
                }
                match wire::CapnpMessage::read(&mut io) {
                    Ok(message) => match wire::decode_rpc_message(&message) {
                        Ok(wire::RpcMessage::Return(answer)) if answer.answer_id == 0 => {}
                        _ => {
                            io.close_stream();
                            return;
                        }
                    },
                    Err(_) => {
                        io.close_stream();
                        return;
                    }
                }
                if io
                    .write_all(&wire::encode_unregister_udp_session_call(
                        1,
                        &session_id,
                        &reason,
                        wire::CallTarget::PromisedAnswer(0),
                    ))
                    .is_ok()
                {
                    let _ = io.write_all(&wire::encode_finish(0, true));
                    while let Ok(message) = wire::CapnpMessage::read(&mut io) {
                        match wire::decode_rpc_message(&message) {
                            Ok(wire::RpcMessage::Return(answer)) if answer.answer_id == 1 => {
                                break;
                            }
                            Ok(wire::RpcMessage::Abort(_)) | Err(_) => break,
                            _ => {}
                        }
                    }
                    let _ = io.finish();
                } else {
                    io.close_stream();
                }
            });
    }

    fn send_payload(
        &self,
        id: [u8; 16],
        payload: &[u8],
        v2_frame: &mut Vec<u8>,
        v3_frame: &mut [u8],
    ) -> bool {
        match self.version {
            DatagramVersion::V2 => {
                let frame = v2_datagram_payload(&id, payload, v2_frame);
                self.edge.send_datagram(frame)
            }
            DatagramVersion::V3 => {
                let Some(encoded) = ferrox_core::cloudflared::encode_datagram_v3_payload_into(
                    &id, payload, v3_frame,
                ) else {
                    return false;
                };
                self.edge.send_datagram(encoded)
            }
        }
    }

    fn forward(&self, id: [u8; 16], payload: &[u8]) {
        if self.version == DatagramVersion::V3 {
            self.v3.forward(id, payload);
            return;
        }
        let flow = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&id)
            .cloned();
        let Some(flow) = flow else {
            return;
        };
        flow.touch();
        let _ = crate::proxy::cloudflared_udp_send(&flow.socket, flow.target, payload);
    }

    fn handle(self: &Arc<Self>, data: &[u8]) {
        match self.version {
            DatagramVersion::V2 => self.handle_v2(data),
            DatagramVersion::V3 => self.handle_v3(data),
        }
    }

    fn handle_v2(&self, data: &[u8]) {
        use ferrox_core::cloudflared as wire;
        let Some((&datagram_type, payload)) = data.split_last() else {
            return;
        };
        match datagram_type {
            wire::DATAGRAM_V2_TYPE_UDP => {
                if payload.len() < 16 {
                    return;
                }
                let mut id = [0u8; 16];
                id.copy_from_slice(&payload[payload.len() - 16..]);
                self.forward(id, &payload[..payload.len() - 16]);
            }
            wire::DATAGRAM_V2_TYPE_IP | wire::DATAGRAM_V2_TYPE_IP_WITH_TRACE => {
                let _ = self.icmp.handle_v2(datagram_type, payload);
            }
            _ => {}
        }
    }

    fn handle_v3(self: &Arc<Self>, data: &[u8]) {
        use ferrox_core::cloudflared as wire;
        let Some((&kind, body)) = data.split_first() else {
            return;
        };
        match kind {
            wire::DATAGRAM_V3_TYPE_REGISTRATION => {
                if body.len() < 21 {
                    return;
                }
                let flags = body[0];
                let port = u16::from_be_bytes([body[1], body[2]]);
                let idle_seconds = u16::from_be_bytes([body[3], body[4]]);
                let mut id = [0u8; 16];
                id.copy_from_slice(&body[5..21]);
                let ipv6 = flags & wire::DATAGRAM_V3_FLAG_IPV6 != 0;
                let addr_len = if ipv6 { 16 } else { 4 };
                if body.len() < 21 + addr_len {
                    let _ = self.edge.send_datagram(&wire::encode_datagram_v3_response(
                        wire::DATAGRAM_V3_RESPONSE_ERROR_WITH_MESSAGE,
                        &id,
                        if ipv6 {
                            "registration too short for IPv6"
                        } else {
                            "registration too short for IPv4"
                        },
                    ));
                    return;
                }
                let ip = if ipv6 {
                    let mut addr = [0u8; 16];
                    addr.copy_from_slice(&body[21..37]);
                    IpAddr::V6(std::net::Ipv6Addr::from(addr))
                } else {
                    let mut addr = [0u8; 4];
                    addr.copy_from_slice(&body[21..25]);
                    IpAddr::V4(std::net::Ipv4Addr::from(addr))
                };
                if ip.is_unspecified() || port == 0 {
                    let _ = self.edge.send_datagram(&wire::encode_datagram_v3_response(
                        wire::DATAGRAM_V3_RESPONSE_DESTINATION_UNREACHABLE,
                        &id,
                        "",
                    ));
                    return;
                }
                let idle = if idle_seconds == 0 {
                    CLOUDFLARED_UDP_IDLE
                } else {
                    Duration::from_secs(u64::from(idle_seconds))
                };
                let response = match self.v3.register(
                    id,
                    SocketAddr::new(ip, port),
                    idle,
                    Arc::clone(&self.sender),
                ) {
                    Ok(()) => wire::DATAGRAM_V3_RESPONSE_OK,
                    Err(error) if error == "too many active flows" => {
                        wire::DATAGRAM_V3_RESPONSE_TOO_MANY_ACTIVE_FLOWS
                    }
                    Err(_) => wire::DATAGRAM_V3_RESPONSE_UNABLE_TO_BIND_SOCKET,
                };
                let _ = self
                    .edge
                    .send_datagram(&wire::encode_datagram_v3_response(response, &id, ""));
                if flags & wire::DATAGRAM_V3_FLAG_BUNDLE != 0 && body.len() > 21 + addr_len {
                    self.forward(id, &body[21 + addr_len..]);
                }
            }
            wire::DATAGRAM_V3_TYPE_PAYLOAD => {
                if body.len() < 16 || body.len() > 16 + DATAGRAM_V3_MAX_PAYLOAD {
                    return;
                }
                let mut id = [0u8; 16];
                id.copy_from_slice(&body[..16]);
                self.forward(id, &body[16..]);
            }
            wire::DATAGRAM_V3_TYPE_ICMP => {
                let _ = self.icmp.handle_v3(body);
            }
            _ => {}
        }
    }
}

fn write_connect_response(
    io: &mut QuicTunnelIo,
    error: Option<&str>,
    status: Option<u16>,
    headers: &[(String, String)],
) -> bool {
    write_connect_response_with_metadata(io, error, status, headers, &[])
}

fn write_connect_response_with_metadata(
    io: &mut QuicTunnelIo,
    error: Option<&str>,
    status: Option<u16>,
    headers: &[(String, String)],
    extra_metadata: &[(&str, &str)],
) -> bool {
    use ferrox_core::cloudflared as wire;
    let mut metadata = Vec::new();
    if let Some(status) = status {
        metadata.push(wire::Metadata {
            key: "HttpStatus".to_owned(),
            val: status.to_string(),
        });
        for (name, value) in headers {
            metadata.push(wire::Metadata {
                key: format!("HttpHeader:{name}"),
                val: value.clone(),
            });
        }
    }
    for (key, val) in extra_metadata {
        metadata.push(wire::Metadata {
            key: (*key).to_owned(),
            val: (*val).to_owned(),
        });
    }
    let payload = wire::encode_connect_response(&wire::ConnectResponse {
        error: error.unwrap_or_default().to_owned(),
        metadata,
    });
    io.write_all(&payload).is_ok()
}

#[allow(clippy::too_many_arguments)]
fn serve_quic_connection(
    edge: &EdgeAddr,
    config: &InboundConfig,
    state: &Arc<RuntimeState>,
    out: &Outbound,
    conn_index: u8,
    halted: &Arc<AtomicBool>,
    label: &str,
    registered: &Arc<AtomicBool>,
    v3: &Arc<V3SessionManager>,
) -> Result<(), String> {
    let (socket, peer, local) =
        crate::quic::udp_to_server_with(&edge.address.ip().to_string(), edge.address.port(), None)
            .ok_or_else(|| "bind QUIC edge socket".to_owned())?;
    let sock = Arc::new(crate::quic::Datagram::plain(socket));
    let roots = (*edge_roots()).to_vec();
    let mut qconfig =
        crate::quic::quiche_config_alpn_without_early_data(&roots, None, &[b"argotunnel"])
            .ok_or_else(|| "build QUIC edge config".to_owned())?;
    qconfig.set_max_idle_timeout(5_000);
    qconfig.set_initial_max_streams_bidi(1 << 60);
    qconfig.set_initial_max_streams_uni(1 << 60);
    qconfig.enable_dgram(true, 1024, 1024);
    qconfig.set_max_send_udp_payload_size(if edge.ip_version == 4 { 1232 } else { 1252 });
    qconfig.set_max_recv_udp_payload_size(crate::quic::MAX_DATAGRAM);
    let curves = if config.post_quantum {
        "X25519MLKEM768"
    } else {
        "P-256"
    };
    qconfig
        .set_curves_list(curves)
        .map_err(|error| format!("QUIC edge curves: {error:?}"))?;
    let mut scid = [0u8; 16];
    crate::entropy::fill(&mut scid).ok_or_else(|| "QUIC connection id entropy".to_owned())?;
    let cid = quiche::ConnectionId::from_ref(&scid);
    let mut conn = quiche::connect_with_buffer_factory::<crate::quic::BytesBufFactory>(
        Some(QUIC_EDGE_SNI),
        &cid,
        local,
        peer,
        &mut qconfig,
    )
    .map_err(|error| format!("create QUIC edge connection: {error:?}"))?;
    crate::quic::drive_handshake_by(&mut conn, &sock, local, DEFAULT_EDGE_CONNECT_TIMEOUT)
        .ok_or_else(|| "QUIC edge handshake".to_owned())?;
    let edge_conn = Arc::new(QuicEdge {
        conn: Mutex::new(conn),
        sock,
        local,
        halted: Arc::clone(halted),
        closed: AtomicBool::new(false),
        next_stream: AtomicU64::new(4),
    });
    let driver_edge = Arc::clone(&edge_conn);
    let driver_state = Arc::clone(state);
    let driver_config = config.clone();
    let driver_out = out.clone();
    let driver_halted = Arc::clone(halted);
    let driver_v3 = Arc::clone(v3);
    let driver_label = label.to_owned();
    let driver = std::thread::Builder::new()
        .name("ferrox-cloudflared-quic".to_owned())
        .spawn(move || {
            run_quic_driver(
                driver_edge,
                driver_state,
                driver_config,
                driver_out,
                conn_index,
                driver_halted,
                &driver_label,
                driver_v3,
            );
        })
        .map_err(|error| format!("start QUIC driver: {error}"))?;
    let control = QuicTunnelIo::new(Arc::clone(&edge_conn), 0, Arc::clone(halted));
    let result = run_tunnel_rpc(
        control,
        config,
        Arc::clone(state),
        conn_index,
        halted,
        registered.as_ref(),
    );
    edge_conn.shutdown();
    let _ = driver.join();
    result
}

#[allow(clippy::too_many_arguments)]
fn run_quic_driver(
    edge: Arc<QuicEdge>,
    state: Arc<RuntimeState>,
    config: InboundConfig,
    out: Outbound,
    conn_index: u8,
    halted: Arc<AtomicBool>,
    label: &str,
    v3: Arc<V3SessionManager>,
) {
    let mut accepted = std::collections::HashSet::new();
    let datagrams = Arc::new(QuicDatagrams::new(
        Arc::clone(&edge),
        out.clone(),
        Arc::clone(&state),
        Arc::clone(&halted),
        config.datagram_version,
        v3,
    ));
    let mut received = Vec::new();
    while !halted.load(Ordering::Relaxed) && !edge.is_closed() {
        let _ = edge.pump(Duration::from_millis(10));
        edge.drain_datagrams(&mut received);
        for data in &received {
            QuicDatagrams::handle(&datagrams, data);
        }
        let readable: Vec<u64> = edge
            .conn
            .lock()
            .map_or_default(|conn| conn.readable().collect());
        for id in readable {
            if id % 4 != 1 || !accepted.insert(id) {
                continue;
            }
            let io = QuicTunnelIo::new(Arc::clone(&edge), id, Arc::clone(&halted));
            let state = Arc::clone(&state);
            let config = config.clone();
            let out = out.clone();
            let halted = Arc::clone(&halted);
            let label = label.to_owned();
            let datagrams = Arc::clone(&datagrams);
            let spawned = std::thread::Builder::new()
                .name(format!("ferrox-cloudflared-q{id}"))
                .spawn(move || {
                    handle_quic_incoming_stream(
                        io, state, config, out, conn_index, halted, datagrams, &label,
                    );
                });
            if spawned.is_err() {
                edge.shutdown_stream(id);
            }
        }
    }
    datagrams.shutdown();
}

#[allow(clippy::too_many_arguments)]
fn handle_quic_incoming_stream(
    mut io: QuicTunnelIo,
    state: Arc<RuntimeState>,
    config: InboundConfig,
    out: Outbound,
    conn_index: u8,
    halted: Arc<AtomicBool>,
    datagrams: Arc<QuicDatagrams>,
    label: &str,
) {
    use ferrox_core::cloudflared as wire;
    let mut signature = [0u8; 6];
    if io.read_exact(&mut signature).is_err() {
        io.close_stream();
        return;
    }
    match wire::StreamType::from_signature(signature) {
        Ok(wire::StreamType::Data) => match wire::read_connect_request_body(&mut io) {
            Ok(request) => {
                handle_quic_request(io, request, state, config, out, conn_index, halted, label)
            }
            Err(error) => {
                eprintln!("cloudflared inbound in {label}: QUIC connect request: {error}");
                let _ = write_connect_response(&mut io, Some(&error.to_string()), None, &[]);
                io.finish();
            }
        },
        Ok(wire::StreamType::Rpc) => {
            let _ = (conn_index, label);
            handle_quic_rpc(io, &config, &state, &halted, &datagrams);
        }
        Err(_) => {
            io.close_stream();
        }
    }
}

fn parse_destination_ip(bytes: &[u8]) -> Option<IpAddr> {
    match bytes.len() {
        4 => {
            let mut ip = [0u8; 4];
            ip.copy_from_slice(bytes);
            Some(IpAddr::V4(std::net::Ipv4Addr::from(ip)))
        }
        16 => {
            let mut ip = [0u8; 16];
            ip.copy_from_slice(bytes);
            Some(IpAddr::V6(std::net::Ipv6Addr::from(ip)))
        }
        _ => None,
    }
}

fn handle_quic_rpc(
    mut io: QuicTunnelIo,
    _config: &InboundConfig,
    state: &Arc<RuntimeState>,
    halted: &Arc<AtomicBool>,
    datagrams: &Arc<QuicDatagrams>,
) {
    use ferrox_core::cloudflared as wire;
    while !halted.load(Ordering::Relaxed) {
        let message = match wire::CapnpMessage::read(&mut io) {
            Ok(message) => message,
            Err(_) => break,
        };
        if let Ok(Some(question_id)) = wire::decode_bootstrap_question_id(&message) {
            if io
                .write_all(&wire::encode_bootstrap_return(question_id))
                .is_err()
            {
                break;
            }
            continue;
        }
        if let Ok(Some(call)) = wire::decode_update_configuration_call(&message) {
            let (last, error) = state.apply_config(call.version, &call.config);
            let reply = wire::encode_update_configuration_return(
                call.question_id,
                last,
                error.as_deref().unwrap_or(""),
            );
            if io.write_all(&reply).is_err() {
                break;
            }
            continue;
        }
        match wire::decode_session_manager_call(&message) {
            Ok(Some(wire::SessionManagerCall::Register {
                question_id,
                session_id,
                dst_ip,
                dst_port,
                close_after_idle_hint,
            })) => {
                let error = if dst_ip.is_empty() {
                    Some("missing destination IP".to_owned())
                } else if let Some(ip) = parse_destination_ip(&dst_ip) {
                    let idle = if close_after_idle_hint > 0 {
                        Duration::from_nanos(u64::try_from(close_after_idle_hint).unwrap_or(0))
                    } else {
                        CLOUDFLARED_UDP_IDLE
                    };
                    QuicDatagrams::register(
                        datagrams,
                        session_id,
                        SocketAddr::new(ip, dst_port),
                        idle,
                    )
                    .err()
                } else {
                    Some("invalid destination IP".to_owned())
                };
                let reply = wire::encode_register_udp_session_return(
                    question_id,
                    error.as_deref().unwrap_or(""),
                );
                if io.write_all(&reply).is_err() {
                    break;
                }
                continue;
            }
            Ok(Some(wire::SessionManagerCall::Unregister {
                question_id,
                session_id,
                ..
            })) => {
                datagrams.unregister(&session_id);
                let reply = wire::encode_void_return(question_id);
                if io.write_all(&reply).is_err() {
                    break;
                }
                continue;
            }
            Ok(None) | Err(_) => {}
        }
        if let Ok(wire::RpcMessage::Abort(abort)) = wire::decode_rpc_message(&message) {
            let _ = abort.reason;
            break;
        }
    }
    io.finish();
}

fn quic_request_meta(
    request: &ferrox_core::cloudflared::ConnectRequest,
) -> Option<(RequestMeta, ParsedUrl)> {
    let parsed = ParsedUrl::parse(&request.dest)?;
    let mut method = String::new();
    let mut host = String::new();
    let mut headers = Vec::new();
    for entry in &request.metadata {
        match entry.key.as_str() {
            "HttpMethod" => method = entry.val.clone(),
            "HttpHost" => host = entry.val.clone(),
            key if key.starts_with("HttpHeader:") => {
                let name = canonical_header_name(&key["HttpHeader:".len()..]);
                headers.push((name, entry.val.clone()));
            }
            _ => {}
        }
    }
    if method.is_empty() {
        method = "GET".to_owned();
    }
    if host.is_empty() {
        host = parsed.authority.clone();
    }
    let mut path = parsed.path.clone();
    if let Some(query) = parsed.query() {
        path.push('?');
        path.push_str(query);
    }
    Some((
        RequestMeta {
            method,
            host,
            scheme: parsed.scheme.clone(),
            path,
            headers,
        },
        parsed,
    ))
}

#[allow(clippy::too_many_arguments)]
fn handle_quic_request(
    mut io: QuicTunnelIo,
    request: ferrox_core::cloudflared::ConnectRequest,
    state: Arc<RuntimeState>,
    _config: InboundConfig,
    out: Outbound,
    _conn_index: u8,
    _halted: Arc<AtomicBool>,
    _label: &str,
) {
    use ferrox_core::cloudflared as wire;
    let connection_type = match request.connection_type() {
        Ok(kind) => kind,
        Err(error) => {
            let _ = write_connect_response(&mut io, Some(&error.to_string()), None, &[]);
            io.finish();
            return;
        }
    };
    if connection_type == wire::ConnectionType::Tcp {
        let Some(target) = parse_host_port(&request.dest) else {
            let _ = write_connect_response(&mut io, Some("invalid TCP destination"), None, &[]);
            io.finish();
            return;
        };
        let snapshot = state.snapshot();
        let Some(_flow_lease) = state.try_acquire_flow(snapshot.warp_max_active_flows) else {
            let _ = write_connect_response_with_metadata(
                &mut io,
                Some("too many active flows"),
                None,
                &[],
                &[("FlowConnectRateLimited", "true")],
            );
            io.finish();
            return;
        };
        let timeout = snapshot.warp_connect_timeout;
        let connect = match crate::proxy::cloudflared_dial_tcp(&out, &target, timeout) {
            Ok(connect) => connect,
            Err(error) => {
                let _ = write_connect_response(&mut io, Some(&error), None, &[]);
                io.finish();
                return;
            }
        };
        if !write_connect_response(&mut io, None, None, &[]) {
            io.close_stream();
            return;
        }
        let Ok(writer) = connect.try_clone() else {
            io.finish();
            return;
        };
        relay_quic_io(
            io,
            OriginIo {
                reader: Box::new(connect),
                writer: Box::new(writer),
                alpn: None,
                raw: None,
            },
        );
        return;
    }
    let Some((meta, parsed)) = quic_request_meta(&request) else {
        let _ = write_connect_response(&mut io, Some("invalid request URL"), None, &[]);
        io.finish();
        return;
    };
    let Some(service) = state
        .snapshot()
        .resolve(&parsed.host, parsed.path())
        .cloned()
    else {
        let _ = write_connect_response(
            &mut io,
            Some("no ingress rule matched request host/path"),
            None,
            &[],
        );
        io.finish();
        return;
    };
    let parsed_content_length = match parse_content_length(&meta) {
        Ok(length) => length,
        Err(_) => {
            let _ = write_connect_response(&mut io, Some("parse content-length"), None, &[]);
            io.finish();
            return;
        }
    };
    if access_denied(&meta, &service.origin_request.access, &out, &state) {
        let _ = write_connect_response(&mut io, None, Some(403), &[]);
        io.finish();
        return;
    }
    if service.kind == ServiceKind::Status {
        let _ = write_connect_response(&mut io, None, Some(service.status_code), &[]);
        io.finish();
        return;
    }
    let Some(origin_url) = service
        .build_request_url(&request.dest)
        .and_then(|url| ParsedUrl::parse(&url))
    else {
        let _ = write_connect_response(&mut io, Some("build origin request URL"), None, &[]);
        io.finish();
        return;
    };
    let is_websocket_request = connection_type == wire::ConnectionType::WebSocket;
    if matches!(
        service.kind,
        ServiceKind::Stream | ServiceKind::Bastion | ServiceKind::SocksProxy
    ) {
        if !is_websocket_request {
            let message = match service.kind {
                ServiceKind::Stream => "stream service requires websocket request type",
                ServiceKind::Bastion => "bastion service requires websocket request type",
                _ => "socks-proxy service requires websocket request type",
            };
            let _ = write_connect_response(&mut io, Some(message), None, &[]);
            io.finish();
            return;
        }
        let target = match service.kind {
            ServiceKind::Stream => {
                if !service.stream_has_port {
                    let message = format!("address {}: missing port in address", service.host);
                    let _ = write_connect_response(&mut io, Some(&message), None, &[]);
                    io.finish();
                    return;
                }
                Some(service.destination())
            }
            ServiceKind::Bastion => {
                let Some(destination) = bastion_destination(&meta) else {
                    let _ = write_connect_response(
                        &mut io,
                        Some("missing Cf-Access-Jump-Destination header"),
                        None,
                        &[],
                    );
                    io.finish();
                    return;
                };
                let Some(target) = parse_host_port(&destination) else {
                    let _ = write_connect_response(
                        &mut io,
                        Some("invalid bastion destination"),
                        None,
                        &[],
                    );
                    io.finish();
                    return;
                };
                Some(target)
            }
            _ => None,
        };
        let origin = if let Some(target) = target {
            let timeout = service.origin_request.connect_timeout;
            let connect = match crate::proxy::cloudflared_dial_tcp(&out, &target, timeout) {
                Ok(connect) => connect,
                Err(error) => {
                    let _ = write_connect_response(&mut io, Some(&error), None, &[]);
                    io.finish();
                    return;
                }
            };
            let Ok(writer) = connect.try_clone() else {
                io.finish();
                return;
            };
            Some(OriginIo {
                reader: Box::new(connect),
                writer: Box::new(writer),
                alpn: None,
                raw: None,
            })
        } else {
            None
        };
        let headers = websocket_response_headers(&meta);
        if !write_connect_response(&mut io, None, Some(101), &headers) {
            io.close_stream();
            return;
        }
        let finish_io = io.clone();
        let (ws_reader, ws_writer) =
            crate::ws::split_halves(io.clone(), io, Vec::new(), Vec::new(), 0, false);
        let finish = move || {
            let mut finisher = finish_io;
            finisher.finish();
            finisher.stop_reading();
        };
        if let Some(origin) = origin {
            if is_socks_proxy_type(&service.origin_request.proxy_type) {
                relay_fixed_socks(ws_reader, ws_writer, origin, finish);
            } else {
                relay_websocket(ws_reader, ws_writer, origin, finish);
            }
        } else {
            relay_dynamic_socks(
                ws_reader,
                ws_writer,
                out,
                &service.origin_request.ip_rules,
                finish,
            );
        }
        return;
    }
    handle_quic_http_origin(
        io,
        meta,
        service,
        origin_url,
        out,
        &state,
        is_websocket_request,
        parsed_content_length,
    );
}

fn relay_quic_io(io: QuicTunnelIo, io_origin: OriginIo) {
    let mut down_reader = io_origin.reader;
    let mut up_writer = io_origin.writer;
    let mut up_reader = io.clone();
    let upstream = std::thread::spawn(move || {
        let _ = copy_reader_writer(&mut up_reader, &mut *up_writer);
    });
    let mut down_writer = io;
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        let read = match down_reader.read(&mut buf) {
            Ok(0) => break,
            Ok(read) => read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        };
        if down_writer.write_all(&buf[..read]).is_err() {
            break;
        }
    }
    down_writer.finish();
    down_writer.stop_reading();
    let _ = upstream.join();
}

struct H2FrameWrite(H2StreamOut);

impl Write for H2FrameWrite {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if h2_write_all(&self.0, buf) {
            Ok(buf.len())
        } else {
            Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl crate::proxy::FrameWrite for H2FrameWrite {
    fn write_slices(&mut self, parts: &[&[u8]]) -> bool {
        parts.iter().all(|part| h2_write_all(&self.0, part))
    }

    fn shutdown_both(&mut self) {
        self.0.end();
    }
}

fn access_issuer_url(team_name: &str, environment: &str) -> String {
    if environment.eq_ignore_ascii_case("fed") || environment.eq_ignore_ascii_case("fips") {
        format!("https://{team_name}.fed.cloudflareaccess.com")
    } else {
        format!("https://{team_name}.cloudflareaccess.com")
    }
}

fn access_denied(
    meta: &RequestMeta,
    access: &AccessConfig,
    outbound: &Outbound,
    state: &RuntimeState,
) -> bool {
    if !access.required {
        return false;
    }
    let Some(token) = meta.header("Cf-Access-Jwt-Assertion") else {
        return true;
    };
    state
        .access_validator(access)
        .validate(token, outbound)
        .is_err()
}

fn is_socks_proxy_type(proxy_type: &str) -> bool {
    let lower = proxy_type.trim().to_ascii_lowercase();
    lower == "socks" || lower == "socks5"
}

fn read_socks_u8(reader: &mut dyn Read) -> Result<u8, String> {
    let mut byte = [0u8; 1];
    reader
        .read_exact(&mut byte)
        .map_err(|error| format!("read socks handshake: {error}"))?;
    Ok(byte[0])
}

fn read_socks_u16(reader: &mut dyn Read) -> Result<u16, String> {
    let mut bytes = [0u8; 2];
    reader
        .read_exact(&mut bytes)
        .map_err(|error| format!("read socks port: {error}"))?;
    Ok(u16::from_be_bytes(bytes))
}

fn write_socks_reply(writer: &mut dyn Write, code: u8) -> Result<(), String> {
    writer
        .write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0])
        .map_err(|error| format!("write socks reply: {error}"))
}

fn socks_reply_for_dial_error(error: &str) -> u8 {
    let lower = error.to_ascii_lowercase();
    if lower.contains("refused") {
        5
    } else if lower.contains("network is unreachable") || lower.contains("unreachable at") {
        3
    } else {
        4
    }
}

fn host_string(host: Vec<u8>) -> String {
    match String::from_utf8(host) {
        Ok(host) => host,
        Err(error) => String::from_utf8_lossy(error.as_bytes()).into_owned(),
    }
}

fn socks_handshake(reader: &mut dyn Read, writer: &mut dyn Write) -> Result<String, String> {
    let version = read_socks_u8(reader)?;
    if version != 5 {
        return Err(format!("unsupported SOCKS version: {version}"));
    }
    let count = read_socks_u8(reader)?;
    let mut methods = vec![0u8; usize::from(count)];
    reader
        .read_exact(&mut methods)
        .map_err(|error| format!("read socks methods: {error}"))?;
    if !methods.contains(&0) {
        writer
            .write_all(&[5, 255])
            .map_err(|error| format!("write socks auth reply: {error}"))?;
        return Err("unknown authentication type".to_owned());
    }
    writer
        .write_all(&[5, 0])
        .map_err(|error| format!("write socks auth reply: {error}"))?;
    let mut request = [0u8; 4];
    reader
        .read_exact(&mut request)
        .map_err(|error| format!("read socks request: {error}"))?;
    if request[0] != 5 {
        return Err(format!("unsupported SOCKS request version: {}", request[0]));
    }
    if request[1] != 1 {
        write_socks_reply(writer, 7)?;
        return Err(format!("unsupported SOCKS command: {}", request[1]));
    }
    let host = match request[3] {
        1 => {
            let mut addr = [0u8; 4];
            reader
                .read_exact(&mut addr)
                .map_err(|error| format!("read socks IPv4: {error}"))?;
            IpAddr::V4(std::net::Ipv4Addr::from(addr)).to_string()
        }
        3 => {
            let length = read_socks_u8(reader)?;
            let mut host = vec![0u8; usize::from(length)];
            reader
                .read_exact(&mut host)
                .map_err(|error| format!("read socks host: {error}"))?;
            host_string(host)
        }
        4 => {
            let mut addr = [0u8; 16];
            reader
                .read_exact(&mut addr)
                .map_err(|error| format!("read socks IPv6: {error}"))?;
            IpAddr::V6(std::net::Ipv6Addr::from(addr)).to_string()
        }
        kind => return Err(format!("unsupported SOCKS address type: {kind}")),
    };
    let port = read_socks_u16(reader)?;
    if host.contains(':') {
        Ok(format!("[{host}]:{port}"))
    } else {
        Ok(format!("{host}:{port}"))
    }
}

fn relay_websocket<R, F>(
    ws_reader: crate::ws::WsReader<R>,
    mut ws_writer: crate::ws::WsWriter,
    io: OriginIo,
    finish: F,
) where
    R: Read + Send + 'static,
    F: FnOnce() + Send + 'static,
{
    let mut down_reader = io.reader;
    let mut up_writer = io.writer;
    let mut up_reader = ws_reader;
    let upstream = std::thread::spawn(move || {
        let _ = copy_reader_writer(&mut up_reader, &mut *up_writer);
    });
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        let read = match down_reader.read(&mut buf) {
            Ok(0) => break,
            Ok(read) => read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        };
        if ws_writer.write_all(&buf[..read]).is_err() {
            break;
        }
    }
    ws_writer.close();
    finish();
    let _ = upstream.join();
}

fn relay_fixed_socks<R, F>(
    mut ws_reader: crate::ws::WsReader<R>,
    mut ws_writer: crate::ws::WsWriter,
    io: OriginIo,
    finish: F,
) where
    R: Read + Send + 'static,
    F: FnOnce() + Send + 'static,
{
    if socks_handshake(&mut ws_reader, &mut ws_writer).is_err() {
        ws_writer.close();
        finish();
        return;
    }
    if write_socks_reply(&mut ws_writer, 0).is_err() {
        ws_writer.close();
        finish();
        return;
    }
    relay_websocket(ws_reader, ws_writer, io, finish);
}

fn relay_dynamic_socks<R, F>(
    mut ws_reader: crate::ws::WsReader<R>,
    mut ws_writer: crate::ws::WsWriter,
    outbound: Outbound,
    ip_rules: &[IpRule],
    finish: F,
) where
    R: Read + Send + 'static,
    F: FnOnce() + Send + 'static,
{
    let destination = match socks_handshake(&mut ws_reader, &mut ws_writer) {
        Ok(destination) => destination,
        Err(_) => {
            ws_writer.close();
            finish();
            return;
        }
    };
    let Some(target) = parse_host_port(&destination) else {
        let _ = write_socks_reply(&mut ws_writer, 4);
        ws_writer.close();
        finish();
        return;
    };
    let allowed = match ip_rules_allow(ip_rules, &target) {
        Ok(allowed) => allowed,
        Err(_) => {
            let _ = write_socks_reply(&mut ws_writer, 2);
            ws_writer.close();
            finish();
            return;
        }
    };
    if !allowed {
        let _ = write_socks_reply(&mut ws_writer, 2);
        ws_writer.close();
        finish();
        return;
    }
    let connect =
        match crate::proxy::cloudflared_dial_tcp(&outbound, &target, DEFAULT_CONNECT_TIMEOUT) {
            Ok(connect) => connect,
            Err(error) => {
                let _ = write_socks_reply(&mut ws_writer, socks_reply_for_dial_error(&error));
                ws_writer.close();
                finish();
                return;
            }
        };
    let Ok(writer) = connect.try_clone() else {
        let _ = write_socks_reply(&mut ws_writer, 4);
        ws_writer.close();
        finish();
        return;
    };
    if write_socks_reply(&mut ws_writer, 0).is_err() {
        ws_writer.close();
        finish();
        return;
    }
    relay_websocket(
        ws_reader,
        ws_writer,
        OriginIo {
            reader: Box::new(connect),
            writer: Box::new(writer),
            alpn: None,
            raw: None,
        },
        finish,
    );
}

#[allow(clippy::too_many_arguments)]
fn handle_quic_http_origin(
    mut io: QuicTunnelIo,
    meta: RequestMeta,
    service: Service,
    origin_url: ParsedUrl,
    out: Outbound,
    state: &RuntimeState,
    is_websocket_request: bool,
    parsed_content_length: Option<i64>,
) {
    let origin = service.origin_request.clone();
    let mut host = meta.host.clone();
    let method = meta.method.as_str();
    let mut path = origin_url.path.clone();
    if path.is_empty() {
        path.push('/');
    }
    if let Some(query) = origin_url.query.as_deref() {
        path.push('?');
        path.push_str(query);
    }
    let mut headers: Vec<(String, String)> = Vec::new();
    let content_length = meta.header("content-length").map(str::to_owned);
    let request_chunked = meta
        .header("transfer-encoding")
        .is_some_and(|value| value.to_ascii_lowercase().contains("chunked"));
    let has_body = !is_websocket_request
        && (parsed_content_length.is_some_and(|length| length != 0) || request_chunked);
    let header_content_length = if is_websocket_request {
        Some(0)
    } else {
        parsed_content_length
    };
    if !origin.http_host_header.is_empty() {
        headers.push(("X-Forwarded-Host".to_owned(), host.clone()));
        host = origin.http_host_header.clone();
    }
    for (name, value) in &meta.headers {
        let lower = name.to_ascii_lowercase();
        if lower == "host"
            || lower == "connection"
            || lower == "keep-alive"
            || lower == "proxy-connection"
            || lower == "transfer-encoding"
            || lower == "content-length"
            || lower == "upgrade"
            || lower == H2_HEADER_UPGRADE
            || lower == H2_HEADER_TCP_SRC
            || (!origin.http_host_header.is_empty() && lower == "x-forwarded-host")
        {
            continue;
        }
        headers.push((name.clone(), value.clone()));
    }
    if is_websocket_request {
        headers.push(("Connection".to_owned(), "Upgrade".to_owned()));
        headers.push(("Upgrade".to_owned(), "websocket".to_owned()));
        headers.push(("Sec-Websocket-Version".to_owned(), "13".to_owned()));
    } else {
        headers.push(("Connection".to_owned(), "keep-alive".to_owned()));
    }
    if !headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("user-agent"))
    {
        headers.push(("User-Agent".to_owned(), String::new()));
    }
    if has_body {
        if parsed_content_length.is_some_and(|length| length > 0) {
            if let Some(length) = content_length.as_deref() {
                headers.push(("Content-Length".to_owned(), length.to_owned()));
            }
        } else if origin.disable_chunked_encoding {
            headers.push(("Transfer-Encoding".to_owned(), "gzip, deflate".to_owned()));
        } else {
            headers.push(("Transfer-Encoding".to_owned(), "chunked".to_owned()));
        }
    } else if header_content_length == Some(0) {
        headers.push(("Content-Length".to_owned(), "0".to_owned()));
    }
    if !valid_origin_headers(method, &path, &host, &headers) {
        let _ = write_connect_response(&mut io, Some("invalid origin request headers"), None, &[]);
        io.finish();
        return;
    }
    let key = RuntimeState::origin_key(&service, &meta);
    let want_h2 = origin.http2_origin && !is_websocket_request;
    if want_h2
        && let Some(key) = &key
        && let Some(client) = state.take_h2_client(key)
    {
        handle_quic_h2_origin(
            io,
            &client,
            method,
            &path,
            &host,
            &headers,
            content_length.as_deref(),
            has_body,
            &origin,
        );
        return;
    }
    let mut origin_io = match dial_origin_io(&out, state, &service, &origin_url, &meta) {
        Ok(io) => io,
        Err(error) => {
            let _ = write_connect_response(&mut io, Some(&error), None, &[]);
            io.finish();
            return;
        }
    };
    let use_h2 = want_h2 && origin_io.alpn.as_deref() == Some(&b"h2"[..]);
    if use_h2 {
        let client = match start_h2_origin_client(origin_io) {
            Ok(client) => client,
            Err(error) => {
                let _ = write_connect_response(&mut io, Some(&error), None, &[]);
                io.finish();
                return;
            }
        };
        let client = match key.as_ref() {
            Some(key) => state.put_h2_client(key.clone(), client),
            None => client,
        };
        handle_quic_h2_origin(
            io,
            &client,
            method,
            &path,
            &host,
            &headers,
            content_length.as_deref(),
            has_body,
            &origin,
        );
        return;
    }
    let mut head = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\n");
    for (name, value) in &headers {
        head.push_str(name);
        head.push_str(": ");
        head.push_str(value);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    if origin_io.writer.write_all(head.as_bytes()).is_err() {
        let _ = write_connect_response(&mut io, Some("write origin request"), None, &[]);
        io.finish();
        return;
    }
    if has_body {
        let sent_ok = if let Some(length) = parsed_content_length
            .filter(|&length| length > 0)
            .and_then(|length| u64::try_from(length).ok())
        {
            copy_length_body_with(&mut io, length, |data| {
                origin_io.writer.write_all(data).is_ok()
            })
        } else if origin.disable_chunked_encoding {
            let mut buf = vec![0u8; 16 * 1024];
            let mut ok = true;
            loop {
                match io.read(&mut buf) {
                    Ok(0) => break,
                    Ok(read) => {
                        if origin_io.writer.write_all(&buf[..read]).is_err() {
                            ok = false;
                            break;
                        }
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(_) => {
                        ok = false;
                        break;
                    }
                }
            }
            ok
        } else {
            let mut buf = vec![0u8; 16 * 1024];
            let mut ok = true;
            loop {
                match io.read(&mut buf) {
                    Ok(0) => {
                        if origin_io.writer.write_all(b"0\r\n\r\n").is_err() {
                            ok = false;
                        }
                        break;
                    }
                    Ok(read) => {
                        let prefix = format!("{read:x}\r\n");
                        if origin_io.writer.write_all(prefix.as_bytes()).is_err()
                            || origin_io.writer.write_all(&buf[..read]).is_err()
                            || origin_io.writer.write_all(b"\r\n").is_err()
                        {
                            ok = false;
                            break;
                        }
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(_) => {
                        ok = false;
                        break;
                    }
                }
            }
            ok
        };
        if !sent_ok {
            let _ = write_connect_response(&mut io, Some("write origin request body"), None, &[]);
            io.finish();
            return;
        }
    }
    let mut origin_reader = OriginReader::new(&mut *origin_io.reader);
    let (status, response_headers) = match read_http_response_head(&mut origin_reader) {
        Ok(result) => result,
        Err(error) => {
            let _ = write_connect_response(&mut io, Some(&error), None, &[]);
            io.finish();
            return;
        }
    };
    let response_headers = quic_response_headers(&response_headers);
    if is_websocket_request && status == 101 {
        if !write_connect_response(&mut io, None, Some(status), &response_headers) {
            io.close_stream();
            return;
        }
        let tail = origin_reader.tail().to_vec();
        let inner = std::mem::replace(&mut origin_io.reader, Box::new(std::io::empty()));
        origin_io.reader = prefix_reader(inner, tail);
        relay_quic_io(io, origin_io);
        return;
    }
    if !write_connect_response(&mut io, None, Some(status), &response_headers) {
        io.close_stream();
        return;
    }
    let mut reusable = key.is_some()
        && !is_websocket_request
        && status != 101
        && !header_value(&response_headers, "connection")
            .is_some_and(|value| value.to_ascii_lowercase().contains("close"));
    if method.eq_ignore_ascii_case("HEAD")
        || status == 204
        || status == 304
        || (100..200).contains(&status)
    {
        reusable &= origin_reader.tail().is_empty();
        io.finish();
        if reusable && let Some(key) = key.as_ref() {
            state.put_idle_origin(key.clone(), origin_io);
        }
        return;
    }
    let chunked = header_value(&response_headers, "transfer-encoding")
        .is_some_and(|value| value.to_ascii_lowercase().contains("chunked"));
    if chunked {
        reusable &= copy_chunked_body_with(&mut origin_reader, |data| io.write_all(data).is_ok());
    } else if let Some(length) = header_value(&response_headers, "content-length")
        .and_then(|length| length.trim().parse::<u64>().ok())
    {
        reusable &= copy_length_body_with(&mut origin_reader, length, |data| {
            io.write_all(data).is_ok()
        });
    } else {
        copy_to_eof_with(&mut origin_reader, |data| io.write_all(data).is_ok());
        reusable = false;
    }
    reusable &= origin_reader.tail().is_empty();
    io.finish();
    if reusable && let Some(key) = key.as_ref() {
        state.put_idle_origin(key.clone(), origin_io);
    }
}
fn account_enabled(account_tag: &str, percentage: u32) -> bool {
    if percentage == 0 {
        return false;
    }
    let mut hash = 2_166_136_261u32;
    for byte in account_tag.bytes() {
        hash ^= u32::from(byte);
        hash = hash.wrapping_mul(16_777_619);
    }
    percentage > hash % 100
}

fn resolve_remote_datagram_version(
    account_tag: &str,
    record: &str,
) -> Result<DatagramVersion, String> {
    let root = crate::json::parse(record)?;
    let percentage = match &root {
        Json::Null => 0,
        Json::Obj(_) => match root.get("dv3_2") {
            Some(Json::Null) | None => 0,
            Some(value) => value.as_u32().ok_or_else(|| "invalid dv3_2".to_owned())?,
        },
        _ => return Err("decode feature record".to_owned()),
    };
    Ok(if account_enabled(account_tag, percentage) {
        DatagramVersion::V3
    } else {
        DatagramVersion::V2
    })
}

struct FeatureSelector {
    account_tag: String,
    configured: bool,
    current: AtomicU8,
}

impl FeatureSelector {
    fn new(account_tag: &str, version: DatagramVersion, automatic: bool) -> Self {
        Self {
            account_tag: account_tag.to_owned(),
            configured: !automatic,
            current: AtomicU8::new(match version {
                DatagramVersion::V2 => 2,
                DatagramVersion::V3 => 3,
            }),
        }
    }

    fn snapshot(&self) -> DatagramVersion {
        if self.current.load(Ordering::Acquire) == 3 {
            DatagramVersion::V3
        } else {
            DatagramVersion::V2
        }
    }

    fn apply_record(&self, record: &str) -> Result<(), String> {
        let version = resolve_remote_datagram_version(&self.account_tag, record)?;
        self.current.store(
            match version {
                DatagramVersion::V2 => 2,
                DatagramVersion::V3 => 3,
            },
            Ordering::Release,
        );
        Ok(())
    }

    fn refresh(&self, halted: &AtomicBool) {
        if self.configured || halted.load(Ordering::Relaxed) {
            return;
        }
        let Some(records) = crate::address_port::txt_records(FEATURE_SELECTOR_HOSTNAME) else {
            return;
        };
        let Some(record) = records.first() else {
            return;
        };
        let _ = self.apply_record(record);
    }

    fn refresh_loop(self: Arc<Self>, halted: Arc<AtomicBool>) {
        let mut waited = Duration::ZERO;
        while !halted.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_millis(200));
            if halted.load(Ordering::Relaxed) {
                break;
            }
            waited += Duration::from_millis(200);
            if waited >= DEFAULT_FEATURE_REFRESH_INTERVAL {
                waited = Duration::ZERO;
                self.refresh(&halted);
            }
        }
    }
}

fn default_features(version: DatagramVersion) -> Vec<String> {
    let mut features = vec![
        "serialized_headers".to_owned(),
        "support_datagram_v2".to_owned(),
        "support_quic_eof".to_owned(),
        "allow_remote_config".to_owned(),
    ];
    if version == DatagramVersion::V3 {
        features.push("support_datagram_v3_2".to_owned());
    }
    features
}

fn platform_arch() -> String {
    let os = if cfg!(target_os = "macos") {
        "darwin"
    } else if cfg!(target_os = "windows") {
        "windows"
    } else if cfg!(target_os = "linux") {
        "linux"
    } else {
        std::env::consts::OS
    };
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    };
    format!("{os}_{arch}")
}

fn hex_id(id: &[u8; 16]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(36);
    for (index, byte) in id.iter().enumerate() {
        if matches!(index, 4 | 6 | 8 | 10) {
            out.push('-');
        }
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[allow(clippy::too_many_lines)]
fn run_tunnel_rpc<T: Read + Write>(
    mut io: T,
    config: &InboundConfig,
    state: Arc<RuntimeState>,
    conn_index: u8,
    halted: &AtomicBool,
    registered: &AtomicBool,
) -> Result<(), String> {
    use ferrox_core::cloudflared as wire;
    io.write_all(&wire::encode_bootstrap(0))
        .map_err(|error| error.to_string())?;
    let first = wire::CapnpMessage::read(&mut io).map_err(|error| error.to_string())?;
    match wire::decode_rpc_message(&first) {
        Ok(wire::RpcMessage::Return(answer)) if answer.answer_id == 0 => {}
        Ok(other) => return Err(format!("unexpected bootstrap response: {other:?}")),
        Err(error) => return Err(format!("decode bootstrap response: {error}")),
    }
    let mut features = default_features(config.datagram_version);
    if config.post_quantum {
        features.push("postquantum".to_owned());
    }
    let request = wire::RegistrationRequest {
        auth: wire::TunnelAuth {
            account_tag: config.credentials.account_tag.clone(),
            tunnel_secret: config.credentials.tunnel_secret.clone(),
        },
        tunnel_id: config.credentials.tunnel_id,
        conn_index,
        options: wire::RegistrationOptions {
            client: wire::RegistrationClientInfo {
                client_id: state.connector_id,
                features,
                version: "sing-cloudflared".to_owned(),
                arch: platform_arch(),
            },
            origin_local_ip: Vec::new(),
            replace_existing: false,
            compression_quality: 0,
            num_previous_attempts: 0,
        },
    };
    io.write_all(&wire::encode_register_call(
        1,
        &request,
        wire::CallTarget::PromisedAnswer(0),
    ))
    .map_err(|error| error.to_string())?;
    io.write_all(&wire::encode_finish(0, true))
        .map_err(|error| error.to_string())?;
    loop {
        if halted.load(Ordering::Relaxed) {
            return Ok(());
        }
        let message = wire::CapnpMessage::read(&mut io).map_err(|error| error.to_string())?;
        match wire::decode_registration_return(&message) {
            Ok(wire::RegistrationReturn::Result {
                answer_id: 1,
                result,
            }) => {
                match result {
                    wire::RegistrationResult::ConnectionDetails(details) => {
                        if !details.tunnel_is_remotely_managed {
                            return Err(
                                "cloudflared only supports remote-managed tunnels".to_owned()
                            );
                        }
                        registered.store(true, Ordering::Relaxed);
                        if let Ok(mut connected) = state.connected.lock()
                            && !connected.contains(&conn_index)
                        {
                            connected.push(conn_index);
                        }
                        eprintln!(
                            "cloudflared inbound: connection {conn_index} registered to {} ({})",
                            details.location_name,
                            hex_id(&details.uuid)
                        );
                    }
                    wire::RegistrationResult::Error(error) => {
                        return Err(format!(
                            "register connection: {} (retry={}, after={})",
                            error.cause, error.should_retry, error.retry_after
                        ));
                    }
                }
                break;
            }
            Ok(wire::RegistrationReturn::Exception { message, .. }) => {
                return Err(format!("register connection: {message}"));
            }
            Ok(wire::RegistrationReturn::Result { answer_id, .. }) => {
                return Err(format!("unexpected registration answer {answer_id}"));
            }
            Err(_) => match wire::decode_rpc_message(&message) {
                Ok(wire::RpcMessage::Finish(_)) | Ok(wire::RpcMessage::Release(_, _)) => continue,
                Ok(wire::RpcMessage::Abort(abort)) => return Err(abort.reason),
                Ok(wire::RpcMessage::Return(ret)) => {
                    if ret.answer_id == 1
                        && let wire::ReturnAnswer::Exception(error) = ret.answer
                    {
                        return Err(error);
                    }
                }
                Err(error) => return Err(format!("decode control message: {error}")),
            },
        }
    }
    io.write_all(&wire::encode_finish(1, true))
        .map_err(|error| error.to_string())?;
    while !halted.load(Ordering::Relaxed) {
        let message = match wire::CapnpMessage::read(&mut io) {
            Ok(message) => message,
            Err(_) => break,
        };
        if let Ok(wire::RpcMessage::Abort(abort)) = wire::decode_rpc_message(&message) {
            return Err(abort.reason);
        }
    }
    if halted.load(Ordering::Relaxed) {
        io.write_all(&wire::encode_unregister_call(
            1,
            wire::CallTarget::ImportedCap(0),
        ))
        .map_err(|error| error.to_string())?;
        io.write_all(&wire::encode_finish(1, true))
            .map_err(|error| error.to_string())?;
        while let Ok(message) = wire::CapnpMessage::read(&mut io) {
            match wire::decode_rpc_message(&message) {
                Ok(wire::RpcMessage::Return(ret)) if ret.answer_id == 1 => break,
                Ok(wire::RpcMessage::Abort(_)) => break,
                _ => {}
            }
        }
    }
    Ok(())
}

fn h2_write_all(out: &H2StreamOut, mut data: &[u8]) -> bool {
    while !data.is_empty() {
        match out.data_progress(data) {
            Ok(0) => out.wait_room(Duration::from_millis(50)),
            Ok(done) => data = &data[done..],
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                out.wait_room(Duration::from_millis(50));
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return false,
        }
    }
    true
}

fn h2_respond(conn: &H2Conn, sid: u32, status: u16, headers: &[(String, String)]) -> bool {
    let final_status = if status == 101 { 200 } else { status };
    let status_text = final_status.to_string();
    let mut user_headers = Vec::new();
    let mut content_length: Option<String> = None;
    for (name, value) in headers {
        let lower = name.to_ascii_lowercase();
        if lower == "content-length" {
            content_length = Some(value.clone());
        }
        if lower == "transfer-encoding" || (lower == "connection" && status != 101) {
            continue;
        }
        if is_control_response_header(&lower) && !is_websocket_client_header(&lower) {
            continue;
        }
        user_headers.push((name.as_str(), value.as_str()));
    }
    let serialized = serialize_headers(&user_headers);
    let mut fields: Vec<(&str, &str)> = Vec::with_capacity(6);
    fields.push((":status", &status_text));
    if let Some(length) = content_length.as_deref() {
        fields.push(("content-length", length));
    }
    fields.push((H2_HEADER_RESPONSE_USER, &serialized));
    fields.push((H2_HEADER_RESPONSE_META, H2_RESPONSE_META_ORIGIN));
    conn.respond(sid, &fields)
}

fn h2_respond_error(conn: &H2Conn, sid: u32, limited: bool) -> bool {
    conn.respond(
        sid,
        &[
            (":status", "502"),
            (
                H2_HEADER_RESPONSE_META,
                if limited {
                    H2_RESPONSE_META_LIMITED
                } else {
                    H2_RESPONSE_META
                },
            ),
        ],
    )
}

fn h2_respond_plain(conn: &H2Conn, sid: u32, status: u16) -> bool {
    let code = status.to_string();
    conn.respond(
        sid,
        &[
            (":status", code.as_str()),
            (H2_HEADER_RESPONSE_USER, ""),
            (H2_HEADER_RESPONSE_META, H2_RESPONSE_META_ORIGIN),
        ],
    )
}

struct OriginIo {
    reader: Box<dyn Read + Send>,
    writer: Box<dyn crate::proxy::FrameWrite + Send>,
    alpn: Option<Vec<u8>>,
    raw: Option<Arc<crate::conn::Connection>>,
}

struct FrameWriter(Box<dyn crate::proxy::FrameWrite + Send>);

impl Write for FrameWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

impl crate::proxy::FrameWrite for FrameWriter {
    fn write_slices(&mut self, parts: &[&[u8]]) -> bool {
        self.0.write_slices(parts)
    }

    fn write_ready(&mut self, parts: &[&[u8]]) -> Option<std::io::Result<usize>> {
        self.0.write_ready(parts)
    }

    fn ready_is_partial(&self) -> bool {
        self.0.ready_is_partial()
    }

    fn offer_slices(&mut self, parts: &[&[u8]]) -> crate::proxy::Accepted {
        self.0.offer_slices(parts)
    }

    fn room(&self) -> u64 {
        self.0.room()
    }

    fn wait_room(&self, turn: Duration) {
        self.0.wait_room(turn);
    }

    fn settle(&mut self) -> crate::proxy::Settle {
        self.0.settle()
    }

    fn arm_write(&mut self, timeout: Duration) {
        self.0.arm_write(timeout);
    }

    fn clear_write_timeout(&mut self) {
        self.0.clear_write_timeout();
    }

    fn shutdown_both(&mut self) {
        self.0.shutdown_both();
    }
}

fn parse_pem_certificates(pem: &[u8]) -> Vec<Vec<u8>> {
    const BEGIN: &[u8] = b"-----BEGIN CERTIFICATE-----";
    const END: &[u8] = b"-----END CERTIFICATE-----";
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(start) = ferrox_core::foxy::bytes_in(&pem[at..], 0, BEGIN) {
        let body_start = at + start + BEGIN.len();
        let Some(end) = ferrox_core::foxy::bytes_in(&pem[body_start..], 0, END) else {
            break;
        };
        let body = &pem[body_start..body_start + end];
        let cleaned: Vec<u8> = body
            .iter()
            .copied()
            .filter(|byte| !byte.is_ascii_whitespace())
            .collect();
        if let Ok(der) = base64::engine::general_purpose::STANDARD.decode(cleaned)
            && !der.is_empty()
        {
            out.push(der);
        }
        at = body_start + end + END.len();
    }
    out
}

fn edge_roots() -> ferrox_core::tls::Anchors {
    static ROOTS: std::sync::OnceLock<ferrox_core::tls::Anchors> = std::sync::OnceLock::new();
    Arc::clone(ROOTS.get_or_init(|| {
        let mut roots: Vec<Vec<u8>> = (*crate::quic::system_roots()).to_vec();
        roots.extend(parse_pem_certificates(CLOUDFLARE_CA_PEM));
        Arc::from(roots)
    }))
}

fn meta_is_websocket(meta: &RequestMeta) -> bool {
    meta.header("upgrade")
        .is_some_and(|value| value.eq_ignore_ascii_case(H2_UPGRADE_WEBSOCKET))
        || meta
            .header(H2_HEADER_UPGRADE)
            .is_some_and(|value| value.eq_ignore_ascii_case(H2_UPGRADE_WEBSOCKET))
}

fn origin_tls_config(
    origin: &OriginRequest,
    origin_host: &str,
    request_host: &str,
    http2: bool,
) -> Result<ferrox_core::tls::TlsConfig, String> {
    let mut roots: Vec<Vec<u8>> = (*edge_roots()).to_vec();
    if !origin.ca_pool.is_empty() {
        let bytes = std::fs::read(&origin.ca_pool)
            .map_err(|error| format!("read origin ca pool: {error}"))?;
        let parsed = parse_pem_certificates(&bytes);
        if parsed.is_empty() {
            return Err("parse origin ca pool".to_owned());
        }
        roots.extend(parsed);
    }
    let server_name = if !origin.origin_server_name.is_empty() {
        origin.origin_server_name.clone()
    } else if origin.match_sni_to_host {
        strip_port(request_host).to_owned()
    } else {
        origin_host.to_owned()
    };
    Ok(ferrox_core::tls::TlsConfig {
        server_name,
        alpn: if http2 {
            std::sync::Arc::from([b"h2".to_vec(), b"http/1.1".to_vec()])
        } else {
            std::sync::Arc::from([])
        },
        roots: std::sync::Arc::from(roots),
        insecure: origin.no_tls_verify,
        ..Default::default()
    })
}

fn h2_origin_block(
    method: &str,
    path: &str,
    authority: &str,
    headers: &[(String, String)],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(128 + headers.len() * 32);
    crate::h2::push_lower(&mut out, ":method", method);
    crate::h2::push_header(&mut out, ":path", path);
    crate::h2::push_header(&mut out, ":scheme", "https");
    crate::h2::push_header(&mut out, ":authority", authority);
    for (name, value) in headers {
        let lower = name.to_ascii_lowercase();
        if lower.starts_with(':')
            || lower == "connection"
            || lower == "keep-alive"
            || lower == "proxy-connection"
            || lower == "transfer-encoding"
            || lower == "upgrade"
            || lower == "host"
            || lower == "te"
        {
            continue;
        }
        crate::h2::push_lower(&mut out, &lower, value);
    }
    out
}

fn h2_send_origin_body(
    reader: &mut dyn Read,
    out: &H2StreamOut,
    has_body: bool,
    content_length: Option<&str>,
) -> bool {
    if !has_body {
        return true;
    }
    let mut buf = vec![0u8; 16 * 1024];
    if let Some(length) = content_length
        .and_then(|value| value.trim().parse::<u64>().ok())
        .filter(|&length| length > 0)
    {
        let mut remaining = length;
        let mut ok = true;
        while remaining > 0 {
            let want = usize::try_from(remaining)
                .unwrap_or(usize::MAX)
                .min(buf.len());
            match reader.read(&mut buf[..want]) {
                Ok(0) => {
                    ok = false;
                    break;
                }
                Ok(read) => {
                    if !h2_write_all(out, &buf[..read]) {
                        ok = false;
                        break;
                    }
                    remaining -= read as u64;
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => {
                    ok = false;
                    break;
                }
            }
        }
        return ok;
    }
    loop {
        match reader.read(&mut buf) {
            Ok(0) => return true,
            Ok(read) => {
                if !h2_write_all(out, &buf[..read]) {
                    return false;
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return false,
        }
    }
}

fn open_h2_origin_request(
    client: &H2Client,
    block: &[u8],
    end_request: bool,
    deadline: Instant,
) -> Result<(H2StreamReader, H2StreamOut), String> {
    client
        .open_unowned_result(block, end_request, deadline)
        .map_err(|error| format!("open origin HTTP/2 stream: {error:?}"))
}

fn start_h2_origin_client(io: OriginIo) -> Result<Arc<H2Client>, String> {
    let OriginIo {
        reader,
        writer,
        raw,
        ..
    } = io;
    H2Client::new(reader, FrameWriter(writer), raw).ok_or_else(|| "start origin HTTP/2".to_owned())
}

fn canonical_response_headers(headers: Vec<(String, String)>) -> Vec<(String, String)> {
    headers
        .into_iter()
        .map(|(name, value)| (canonical_header_name(&name), value))
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn handle_quic_h2_origin(
    mut io: QuicTunnelIo,
    client: &H2Client,
    method: &str,
    path: &str,
    host: &str,
    headers: &[(String, String)],
    content_length: Option<&str>,
    has_body: bool,
    origin: &OriginRequest,
) {
    let block = h2_origin_block(method, path, host, headers);
    let deadline = Instant::now()
        + origin
            .tls_timeout
            .max(origin.connect_timeout)
            .max(Duration::from_secs(1));
    let (mut resp_reader, origin_out) =
        match open_h2_origin_request(client, &block, !has_body, deadline) {
            Ok(streams) => streams,
            Err(error) => {
                let _ = write_connect_response(&mut io, Some(&error), None, &[]);
                io.finish();
                return;
            }
        };
    if !h2_send_origin_body(&mut io, &origin_out, has_body, content_length) {
        resp_reader.abort();
        origin_out.end();
        let _ = write_connect_response(&mut io, Some("write origin request body"), None, &[]);
        io.finish();
        return;
    }
    if has_body {
        origin_out.end();
    }
    let Some((status, _)) = resp_reader.wait_head(deadline) else {
        resp_reader.abort();
        let _ = write_connect_response(&mut io, Some("origin response"), None, &[]);
        io.finish();
        return;
    };
    let response_headers = canonical_response_headers(resp_reader.response_headers());
    if !write_connect_response(&mut io, None, Some(status), &response_headers) {
        resp_reader.abort();
        io.close_stream();
        return;
    }
    if method.eq_ignore_ascii_case("HEAD")
        || status == 204
        || status == 304
        || (100..200).contains(&status)
    {
        io.finish();
        return;
    }
    if !copy_to_eof_with(&mut resp_reader, |data| io.write_all(data).is_ok()) {
        resp_reader.abort();
        io.close_stream();
        return;
    }
    io.finish();
}

#[allow(clippy::too_many_arguments)]
fn handle_h2_origin_h2(
    conn: &H2Conn,
    sid: u32,
    h2_reader: H2StreamReader,
    h2_out: H2StreamOut,
    client: &H2Client,
    method: &str,
    path: &str,
    host: &str,
    headers: &[(String, String)],
    content_length: Option<&str>,
    has_body: bool,
    origin: &OriginRequest,
) {
    let block = h2_origin_block(method, path, host, headers);
    let deadline = Instant::now()
        + origin
            .tls_timeout
            .max(origin.connect_timeout)
            .max(Duration::from_secs(1));
    let (mut resp_reader, origin_out) =
        match open_h2_origin_request(client, &block, !has_body, deadline) {
            Ok(streams) => streams,
            Err(_) => {
                h2_respond_error(conn, sid, false);
                h2_out.end();
                return;
            }
        };
    let mut h2_read = h2_reader;
    if !h2_send_origin_body(&mut h2_read, &origin_out, has_body, content_length) {
        resp_reader.abort();
        origin_out.end();
        h2_respond_error(conn, sid, false);
        h2_out.end();
        return;
    }
    if has_body {
        origin_out.end();
    }
    let Some((status, _)) = resp_reader.wait_head(deadline) else {
        resp_reader.abort();
        h2_respond_error(conn, sid, false);
        h2_out.end();
        return;
    };
    let response_headers = canonical_response_headers(resp_reader.response_headers());
    if !h2_respond(conn, sid, status, &response_headers) {
        resp_reader.abort();
        h2_out.end();
        return;
    }
    if method.eq_ignore_ascii_case("HEAD")
        || status == 204
        || status == 304
        || (100..200).contains(&status)
    {
        h2_out.end();
        return;
    }
    if !copy_to_eof(&mut resp_reader, &h2_out) {
        resp_reader.abort();
        h2_out.end();
        return;
    }
    let trailers = resp_reader.response_trailers();
    if !trailers.is_empty() && h2_send_trailers(&h2_out, &trailers) {
        return;
    }
    h2_out.end();
}

fn dial_origin_io(
    outbound: &Outbound,
    state: &RuntimeState,
    service: &Service,
    destination: &ParsedUrl,
    meta: &RequestMeta,
) -> Result<OriginIo, String> {
    let key = RuntimeState::origin_key(service, meta);
    if let Some(key) = &key
        && let Some(io) = state.take_idle_origin(key)
    {
        return Ok(io);
    }
    let tls = destination.scheme.eq_ignore_ascii_case("https")
        || destination.scheme.eq_ignore_ascii_case("wss");
    let origin = &service.origin_request;
    let effective_host = if origin.http_host_header.is_empty() {
        meta.host.as_str()
    } else {
        origin.http_host_header.as_str()
    };
    if matches!(service.kind, ServiceKind::Unix | ServiceKind::UnixTls) {
        #[cfg(unix)]
        {
            let want_h2 = origin.http2_origin && !meta_is_websocket(meta);
            let stream = std::os::unix::net::UnixStream::connect(&service.unix_path)
                .map_err(|error| format!("dial unix origin: {error}"))?;
            let raw = stream
                .try_clone()
                .map(|clone| Arc::new(crate::conn::Connection::from(clone)))
                .map_err(|error| format!("clone unix origin: {error}"))?;
            if tls || matches!(service.kind, ServiceKind::UnixTls) {
                let conn = crate::conn::Connection::from(stream);
                let config = origin_tls_config(origin, &service.host, effective_host, want_h2)?;
                let _ = raw.set_read_timeout(Some(origin.tls_timeout.max(origin.connect_timeout)));
                let _ = raw.set_write_timeout(Some(origin.connect_timeout));
                let mut session = ferrox_core::tls::connect(&config, conn)
                    .map_err(|error| format!("origin TLS: {error:?}"))?;
                session
                    .handshake()
                    .map_err(|error| format!("origin TLS handshake: {error:?}"))?;
                let _ = raw.set_read_timeout(None);
                let _ = raw.set_write_timeout(None);
                let alpn = ferrox_core::tls::TlsProvider::alpn(&session).map(<[u8]>::to_vec);
                let (reader, writer) = crate::proxy::tls_client_halves(session)
                    .ok_or_else(|| "split origin TLS".to_owned())?;
                return Ok(OriginIo {
                    reader,
                    writer: Box::new(FrameWriter(writer)),
                    alpn,
                    raw: Some(raw),
                });
            }
            let writer = stream
                .try_clone()
                .map_err(|error| format!("clone unix origin: {error}"))?;
            return Ok(OriginIo {
                reader: Box::new(stream),
                writer: Box::new(writer),
                alpn: None,
                raw: Some(raw),
            });
        }
        #[cfg(not(unix))]
        {
            let _ = (outbound, destination, meta, origin, state);
            return Err("unix origin is not supported on this platform".to_owned());
        }
    }
    let port = destination.port.unwrap_or(if tls { 443 } else { 80 });
    let target = if let Ok(ip) = destination.host.parse::<IpAddr>() {
        Destination::Address(SocketAddr::new(ip, port))
    } else {
        Destination::Name(destination.host.clone(), port)
    };
    let connect = crate::proxy::cloudflared_dial_tcp(outbound, &target, origin.connect_timeout)?;
    if !tls {
        let raw = connect
            .try_clone()
            .map_err(|error| format!("clone origin: {error}"))?;
        let writer = connect
            .try_clone()
            .map_err(|error| format!("clone origin: {error}"))?;
        return Ok(OriginIo {
            reader: Box::new(connect),
            writer: Box::new(writer),
            alpn: None,
            raw: Some(Arc::new(raw)),
        });
    }
    let handshake_raw = connect
        .try_clone()
        .map_err(|error| format!("clone origin: {error}"))?;
    let _ = handshake_raw.set_read_timeout(Some(origin.tls_timeout.max(origin.connect_timeout)));
    let _ = handshake_raw.set_write_timeout(Some(origin.connect_timeout));
    let config = origin_tls_config(
        origin,
        &destination.host,
        effective_host,
        origin.http2_origin && !meta_is_websocket(meta),
    )?;
    let mut session = ferrox_core::tls::connect(&config, connect)
        .map_err(|error| format!("origin TLS: {error:?}"))?;
    session
        .handshake()
        .map_err(|error| format!("origin TLS handshake: {error:?}"))?;
    let _ = handshake_raw.set_read_timeout(None);
    let _ = handshake_raw.set_write_timeout(None);
    let alpn = ferrox_core::tls::TlsProvider::alpn(&session).map(<[u8]>::to_vec);
    let (reader, writer) =
        crate::proxy::tls_client_halves(session).ok_or_else(|| "split origin TLS".to_owned())?;
    Ok(OriginIo {
        reader,
        writer: Box::new(FrameWriter(writer)),
        alpn,
        raw: Some(Arc::new(handshake_raw)),
    })
}
fn copy_reader_writer(reader: &mut dyn Read, writer: &mut dyn Write) -> std::io::Result<u64> {
    let mut buf = vec![0u8; 16 * 1024];
    let mut total = 0u64;
    loop {
        let read = match reader.read(&mut buf) {
            Ok(0) => return Ok(total),
            Ok(read) => read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        writer.write_all(&buf[..read])?;
        total += read as u64;
    }
}

fn relay_h2_io(reader: H2StreamReader, out: H2StreamOut, io: OriginIo) {
    let mut down_reader = io.reader;
    let mut up_writer = io.writer;
    let mut up_reader = reader;
    let abort = up_reader.reset_handle();
    let upstream = std::thread::spawn(move || {
        let _ = copy_reader_writer(&mut up_reader, &mut *up_writer);
    });
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        let read = match down_reader.read(&mut buf) {
            Ok(0) => break,
            Ok(read) => read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        };
        if !h2_write_all(&out, &buf[..read]) {
            break;
        }
    }
    out.end();
    abort();
    let _ = upstream.join();
}

const ORIGIN_READ_BUFFER: usize = 8 * 1024;

struct OriginReader<'a> {
    inner: &'a mut dyn Read,
    buf: [u8; ORIGIN_READ_BUFFER],
    start: usize,
    end: usize,
}

impl<'a> OriginReader<'a> {
    fn new(inner: &'a mut dyn Read) -> Self {
        Self {
            inner,
            buf: [0u8; ORIGIN_READ_BUFFER],
            start: 0,
            end: 0,
        }
    }

    fn fill(&mut self) -> std::io::Result<usize> {
        while self.start == self.end {
            match self.inner.read(&mut self.buf) {
                Ok(0) => return Ok(0),
                Ok(read) => {
                    self.start = 0;
                    self.end = read;
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
        Ok(self.end - self.start)
    }

    fn read_line(&mut self, out: &mut Vec<u8>) -> std::io::Result<()> {
        out.clear();
        while out.len() < 64 * 1024 {
            if self.start == self.end && self.fill()? == 0 {
                return Ok(());
            }
            let available = &self.buf[self.start..self.end];
            let limit = available.len().min(64 * 1024 - out.len());
            let bytes = &available[..limit];
            if out.last() == Some(&b'\r') && bytes.first() == Some(&b'\n') {
                out.pop();
                self.start += 1;
                return Ok(());
            }
            let mut scan = 0;
            while let Some(at) = ferrox_core::foxy::octet_in(bytes, scan, b'\n') {
                if at > 0 && bytes[at - 1] == b'\r' {
                    out.extend_from_slice(&bytes[..at - 1]);
                    self.start += at + 1;
                    return Ok(());
                }
                scan = at + 1;
            }
            out.extend_from_slice(bytes);
            self.start += limit;
        }
        Ok(())
    }

    fn tail(&self) -> &[u8] {
        &self.buf[self.start..self.end]
    }
}

impl Read for OriginReader<'_> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        if self.start == self.end {
            if out.len() >= ORIGIN_READ_BUFFER {
                return self.inner.read(out);
            }
            if self.fill()? == 0 {
                return Ok(0);
            }
        }
        let count = (self.end - self.start).min(out.len());
        out[..count].copy_from_slice(&self.buf[self.start..self.start + count]);
        self.start += count;
        Ok(count)
    }
}

fn prefix_reader(inner: Box<dyn Read + Send>, tail: Vec<u8>) -> Box<dyn Read + Send> {
    if tail.is_empty() {
        inner
    } else {
        Box::new(std::io::Cursor::new(tail).chain(inner))
    }
}

fn read_http_response_head(
    reader: &mut OriginReader<'_>,
) -> Result<(u16, Vec<(String, String)>), String> {
    let mut line = Vec::new();
    loop {
        reader
            .read_line(&mut line)
            .map_err(|error| format!("read origin response: {error}"))?;
        if line.is_empty() {
            return Err("empty origin response".to_owned());
        }
        let first = std::str::from_utf8(&line).map_err(|_| "origin response line".to_owned())?;
        let status = first
            .split_ascii_whitespace()
            .nth(1)
            .and_then(|code| code.parse::<u16>().ok())
            .ok_or_else(|| "origin status line".to_owned())?;
        let mut headers = Vec::new();
        loop {
            reader
                .read_line(&mut line)
                .map_err(|error| format!("read origin headers: {error}"))?;
            if line.is_empty() {
                break;
            }
            let text = std::str::from_utf8(&line).map_err(|_| "origin header".to_owned())?;
            let Some((name, value)) = text.split_once(':') else {
                continue;
            };
            headers.push((canonical_header_name(name.trim()), value.trim().to_owned()));
        }
        if (100..200).contains(&status) && status != 101 {
            continue;
        }
        return Ok((status, headers));
    }
}

fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

fn quic_response_headers(headers: &[(String, String)]) -> Vec<(String, String)> {
    let chunked = header_value(headers, "transfer-encoding")
        .is_some_and(|value| value.to_ascii_lowercase().contains("chunked"));
    headers
        .iter()
        .filter_map(|(name, value)| {
            let lower = name.to_ascii_lowercase();
            if lower == "transfer-encoding"
                || (chunked && lower == "content-length")
                || (lower == "connection" && value.to_ascii_lowercase().contains("close"))
            {
                return None;
            }
            Some((name.clone(), value.clone()))
        })
        .collect()
}

fn copy_chunked_body(reader: &mut OriginReader<'_>, out: &H2StreamOut) -> bool {
    copy_chunked_body_with(reader, |data| h2_write_all(out, data))
}

fn copy_chunked_body_with(reader: &mut OriginReader<'_>, write: impl FnMut(&[u8]) -> bool) -> bool {
    copy_chunked_body_with_trailers(reader, write).is_some()
}

fn copy_chunked_body_with_trailers(
    reader: &mut OriginReader<'_>,
    mut write: impl FnMut(&[u8]) -> bool,
) -> Option<Vec<(String, String)>> {
    let mut line = Vec::new();
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        if reader.read_line(&mut line).is_err() {
            return None;
        }
        let text = std::str::from_utf8(&line).unwrap_or_default();
        let size_text = text.split(';').next().unwrap_or_default().trim();
        let Ok(mut remaining) = usize::from_str_radix(size_text, 16) else {
            return None;
        };
        if remaining == 0 {
            let mut trailers = Vec::new();
            loop {
                if reader.read_line(&mut line).is_err() {
                    return None;
                }
                if line.is_empty() {
                    return Some(trailers);
                }
                if let Ok(text) = std::str::from_utf8(&line)
                    && let Some((name, value)) = text.split_once(':')
                {
                    trailers.push((canonical_header_name(name.trim()), value.trim().to_owned()));
                }
            }
        }
        while remaining > 0 {
            let want = remaining.min(buf.len());
            match reader.read(&mut buf[..want]) {
                Ok(0) => return None,
                Ok(read) => {
                    if !write(&buf[..read]) {
                        return None;
                    }
                    remaining -= read;
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => return None,
            }
        }
        let mut crlf = [0u8; 2];
        if reader.read_exact(&mut crlf).is_err() {
            return None;
        }
    }
}

fn h2_send_trailers(out: &H2StreamOut, trailers: &[(String, String)]) -> bool {
    let mut block = Vec::new();
    for (name, value) in trailers {
        crate::h2::push_lower(&mut block, name, value);
    }
    out.trailers(&block)
}

fn copy_length_body(reader: &mut dyn Read, out: &H2StreamOut, remaining: u64) -> bool {
    copy_length_body_with(reader, remaining, |data| h2_write_all(out, data))
}

fn copy_length_body_with(
    reader: &mut dyn Read,
    mut remaining: u64,
    mut write: impl FnMut(&[u8]) -> bool,
) -> bool {
    let mut buf = vec![0u8; 16 * 1024];
    while remaining > 0 {
        let want = usize::try_from(remaining)
            .unwrap_or(usize::MAX)
            .min(buf.len());
        match reader.read(&mut buf[..want]) {
            Ok(0) => return false,
            Ok(read) => {
                if !write(&buf[..read]) {
                    return false;
                }
                remaining -= read as u64;
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return false,
        }
    }
    true
}

fn copy_to_eof(reader: &mut dyn Read, out: &H2StreamOut) -> bool {
    copy_to_eof_with(reader, |data| h2_write_all(out, data))
}

fn copy_to_eof_with(reader: &mut dyn Read, mut write: impl FnMut(&[u8]) -> bool) -> bool {
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => return true,
            Ok(read) => {
                if !write(&buf[..read]) {
                    return false;
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return false,
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn relay_websocket_h2(
    conn: &H2Conn,
    sid: u32,
    status: u16,
    headers: &[(String, String)],
    h2_reader: H2StreamReader,
    h2_out: H2StreamOut,
    io: OriginIo,
) {
    if !h2_respond(conn, sid, status, headers) {
        h2_out.end();
        return;
    }
    relay_h2_io(h2_reader, h2_out, io);
}

fn relay_raw_tcp_h2(
    conn: &H2Conn,
    sid: u32,
    h2_reader: H2StreamReader,
    h2_out: H2StreamOut,
    outbound: &Outbound,
    target: Destination,
    timeout: Duration,
) {
    let connect = match crate::proxy::cloudflared_dial_tcp(outbound, &target, timeout) {
        Ok(connect) => connect,
        Err(_) => {
            if !h2_respond_error(conn, sid, false) {
                conn.reset(sid);
            }
            h2_out.end();
            return;
        }
    };
    if !h2_respond_plain(conn, sid, 200) {
        h2_out.end();
        return;
    }
    let Ok(writer) = connect.try_clone() else {
        h2_out.end();
        return;
    };
    relay_h2_io(
        h2_reader,
        h2_out,
        OriginIo {
            reader: Box::new(connect),
            writer: Box::new(writer),
            alpn: None,
            raw: None,
        },
    );
}

fn request_has_body(meta: &RequestMeta, end_stream: bool) -> bool {
    if end_stream {
        return false;
    }
    if let Some(length) = meta.header("content-length") {
        return length.trim().parse::<i64>().is_ok_and(|length| length != 0);
    }
    meta.header("transfer-encoding")
        .is_some_and(|value| value.to_ascii_lowercase().contains("chunked"))
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn handle_http_origin_h2(
    conn: &H2Conn,
    sid: u32,
    h2_reader: H2StreamReader,
    h2_out: H2StreamOut,
    meta: RequestMeta,
    service: Service,
    origin_url: ParsedUrl,
    outbound: &Outbound,
    state: &RuntimeState,
    end_stream: bool,
) {
    let origin = service.origin_request.clone();
    let is_websocket_request = meta
        .header(H2_HEADER_UPGRADE)
        .is_some_and(|value| value.eq_ignore_ascii_case(H2_UPGRADE_WEBSOCKET));
    let mut host = meta.host.clone();
    let method = if meta.method.is_empty() {
        "GET"
    } else {
        meta.method.as_str()
    };
    let mut path = origin_url.path.clone();
    if path.is_empty() {
        path.push('/');
    }
    if let Some(query) = origin_url.query.as_deref() {
        path.push('?');
        path.push_str(query);
    }
    let mut headers: Vec<(String, String)> = Vec::new();
    let content_length = meta.header("content-length").map(str::to_owned);
    let parsed_content_length = parse_content_length(&meta).ok().flatten();
    let has_body = request_has_body(&meta, end_stream) && !is_websocket_request;
    let header_content_length = if is_websocket_request {
        Some(0)
    } else {
        parsed_content_length
    };
    if !origin.http_host_header.is_empty() {
        headers.push(("X-Forwarded-Host".to_owned(), host.clone()));
        host = origin.http_host_header.clone();
    }
    for (name, value) in &meta.headers {
        let lower = name.to_ascii_lowercase();
        if lower == "host"
            || lower == "connection"
            || lower == "keep-alive"
            || lower == "proxy-connection"
            || lower == "transfer-encoding"
            || lower == "content-length"
            || lower == "upgrade"
            || lower == H2_HEADER_UPGRADE
            || lower == H2_HEADER_TCP_SRC
            || (!origin.http_host_header.is_empty() && lower == "x-forwarded-host")
        {
            continue;
        }
        headers.push((name.clone(), value.clone()));
    }
    if is_websocket_request {
        headers.push(("Connection".to_owned(), "Upgrade".to_owned()));
        headers.push(("Upgrade".to_owned(), "websocket".to_owned()));
        headers.push(("Sec-Websocket-Version".to_owned(), "13".to_owned()));
    } else {
        headers.push(("Connection".to_owned(), "keep-alive".to_owned()));
    }
    if !headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("user-agent"))
    {
        headers.push(("User-Agent".to_owned(), String::new()));
    }
    if has_body {
        if parsed_content_length.is_some_and(|length| length > 0) {
            if let Some(length) = content_length.as_deref() {
                headers.push(("Content-Length".to_owned(), length.to_owned()));
            }
        } else if origin.disable_chunked_encoding {
            headers.push(("Transfer-Encoding".to_owned(), "gzip, deflate".to_owned()));
        } else {
            headers.push(("Transfer-Encoding".to_owned(), "chunked".to_owned()));
        }
    } else if header_content_length == Some(0) {
        headers.push(("Content-Length".to_owned(), "0".to_owned()));
    }
    if !valid_origin_headers(method, &path, &host, &headers) {
        h2_respond_error(conn, sid, false);
        h2_out.end();
        return;
    }
    let key = RuntimeState::origin_key(&service, &meta);
    let want_h2 = origin.http2_origin && !is_websocket_request;
    if want_h2
        && let Some(key) = &key
        && let Some(client) = state.take_h2_client(key)
    {
        handle_h2_origin_h2(
            conn,
            sid,
            h2_reader,
            h2_out,
            &client,
            method,
            &path,
            &host,
            &headers,
            content_length.as_deref(),
            has_body,
            &origin,
        );
        return;
    }
    let mut origin_io = match dial_origin_io(outbound, state, &service, &origin_url, &meta) {
        Ok(io) => io,
        Err(_) => {
            h2_respond_error(conn, sid, false);
            h2_out.end();
            return;
        }
    };
    let use_h2 = want_h2 && origin_io.alpn.as_deref() == Some(&b"h2"[..]);
    if use_h2 {
        let client = match start_h2_origin_client(origin_io) {
            Ok(client) => client,
            Err(_) => {
                h2_respond_error(conn, sid, false);
                h2_out.end();
                return;
            }
        };
        let client = match key.as_ref() {
            Some(key) => state.put_h2_client(key.clone(), client),
            None => client,
        };
        handle_h2_origin_h2(
            conn,
            sid,
            h2_reader,
            h2_out,
            &client,
            method,
            &path,
            &host,
            &headers,
            content_length.as_deref(),
            has_body,
            &origin,
        );
        return;
    }
    let mut head = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\n");
    for (name, value) in &headers {
        head.push_str(name);
        head.push_str(": ");
        head.push_str(value);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    if origin_io.writer.write_all(head.as_bytes()).is_err() {
        h2_respond_error(conn, sid, false);
        h2_out.end();
        return;
    }
    let mut h2_read = h2_reader;
    if has_body {
        let sent_ok = if let Some(length) = parsed_content_length
            .filter(|&length| length > 0)
            .and_then(|length| u64::try_from(length).ok())
        {
            copy_length_body_with(&mut h2_read, length, |data| {
                origin_io.writer.write_all(data).is_ok()
            })
        } else if origin.disable_chunked_encoding {
            let mut buf = vec![0u8; 16 * 1024];
            let mut ok = true;
            loop {
                match h2_read.read(&mut buf) {
                    Ok(0) => break,
                    Ok(read) => {
                        if origin_io.writer.write_all(&buf[..read]).is_err() {
                            ok = false;
                            break;
                        }
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(_) => {
                        ok = false;
                        break;
                    }
                }
            }
            ok
        } else {
            let mut buf = vec![0u8; 16 * 1024];
            let mut ok = true;
            loop {
                match h2_read.read(&mut buf) {
                    Ok(0) => {
                        if origin_io.writer.write_all(b"0\r\n\r\n").is_err() {
                            ok = false;
                        }
                        break;
                    }
                    Ok(read) => {
                        let prefix = format!("{read:x}\r\n");
                        if origin_io.writer.write_all(prefix.as_bytes()).is_err()
                            || origin_io.writer.write_all(&buf[..read]).is_err()
                            || origin_io.writer.write_all(b"\r\n").is_err()
                        {
                            ok = false;
                            break;
                        }
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(_) => {
                        ok = false;
                        break;
                    }
                }
            }
            ok
        };
        if !sent_ok {
            h2_respond_error(conn, sid, false);
            h2_out.end();
            return;
        }
    }
    let mut origin_reader = OriginReader::new(&mut *origin_io.reader);
    let (status, response_headers) = match read_http_response_head(&mut origin_reader) {
        Ok(result) => result,
        Err(_) => {
            h2_respond_error(conn, sid, false);
            h2_out.end();
            return;
        }
    };
    if is_websocket_request && status == 101 {
        let tail = origin_reader.tail().to_vec();
        let inner = std::mem::replace(&mut origin_io.reader, Box::new(std::io::empty()));
        origin_io.reader = prefix_reader(inner, tail);
        relay_websocket_h2(
            conn,
            sid,
            status,
            &response_headers,
            h2_read,
            h2_out,
            origin_io,
        );
        return;
    }
    if !h2_respond(conn, sid, status, &response_headers) {
        h2_out.end();
        return;
    }
    let mut reusable = key.is_some()
        && !is_websocket_request
        && status != 101
        && !header_value(&response_headers, "connection")
            .is_some_and(|value| value.to_ascii_lowercase().contains("close"));
    if method.eq_ignore_ascii_case("HEAD")
        || status == 204
        || status == 304
        || (100..200).contains(&status)
    {
        reusable &= origin_reader.tail().is_empty();
        h2_out.end();
        if reusable && let Some(key) = key.as_ref() {
            state.put_idle_origin(key.clone(), origin_io);
        }
        return;
    }
    let chunked = header_value(&response_headers, "transfer-encoding")
        .is_some_and(|value| value.to_ascii_lowercase().contains("chunked"));
    let mut trailers = Vec::new();
    if chunked {
        match copy_chunked_body_with_trailers(&mut origin_reader, |data| {
            h2_write_all(&h2_out, data)
        }) {
            Some(found) => trailers = found,
            None => {
                h2_out.end();
                return;
            }
        }
    } else if let Some(length) = header_value(&response_headers, "content-length")
        .and_then(|length| length.trim().parse::<u64>().ok())
    {
        reusable &= copy_length_body_with(&mut origin_reader, length, |data| {
            h2_write_all(&h2_out, data)
        });
    } else {
        copy_to_eof(&mut origin_reader, &h2_out);
        reusable = false;
    }
    reusable &= origin_reader.tail().is_empty();
    if !trailers.is_empty() && h2_send_trailers(&h2_out, &trailers) {
        if reusable && let Some(key) = key.as_ref() {
            state.put_idle_origin(key.clone(), origin_io);
        }
        return;
    }
    h2_out.end();
    if reusable && let Some(key) = key.as_ref() {
        state.put_idle_origin(key.clone(), origin_io);
    }
}
#[derive(Clone, Copy)]
struct IpPrefix {
    addr: IpAddr,
    bits: u8,
}

fn parse_ip_prefix(raw: &str) -> Result<IpPrefix, String> {
    let (host, bits) = raw
        .split_once('/')
        .ok_or_else(|| format!("parse ip_rule prefix {raw}"))?;
    let addr: IpAddr = host
        .parse()
        .map_err(|_| format!("parse ip_rule prefix {raw}"))?;
    let bits: u8 = bits
        .parse()
        .map_err(|_| format!("parse ip_rule prefix {raw}"))?;
    let max = if addr.is_ipv4() { 32 } else { 128 };
    if bits > max {
        return Err(format!("parse ip_rule prefix {raw}"));
    }
    Ok(IpPrefix { addr, bits })
}

fn validate_ip_rules(rules: &[IpRule]) -> Result<(), String> {
    for rule in rules {
        if rule.prefix.is_empty() {
            return Err("ip_rule prefix cannot be blank".to_owned());
        }
        parse_ip_prefix(&rule.prefix)?;
        for port in &rule.ports {
            if !(1..=65535).contains(port) {
                return Err(format!("invalid ip_rule port: {port}"));
            }
        }
    }
    Ok(())
}

fn unmap_ip(ip: IpAddr) -> IpAddr {
    let IpAddr::V6(v6) = ip else {
        return ip;
    };
    let segments = v6.segments();
    if segments[..5] == [0, 0, 0, 0, 0] && segments[5] == 0xffff {
        return IpAddr::V4(std::net::Ipv4Addr::new(
            (segments[6] >> 8) as u8,
            segments[6] as u8,
            (segments[7] >> 8) as u8,
            segments[7] as u8,
        ));
    }
    ip
}

fn ip_prefix_contains(prefix: IpPrefix, ip: IpAddr) -> bool {
    match (prefix.addr, ip) {
        (IpAddr::V4(net), IpAddr::V4(ip)) => {
            if prefix.bits == 0 {
                return true;
            }
            let mask = u32::MAX << (32 - u32::from(prefix.bits));
            (u32::from(net) & mask) == (u32::from(ip) & mask)
        }
        (IpAddr::V6(net), IpAddr::V6(ip)) => {
            if prefix.bits == 0 {
                return true;
            }
            let mask = u128::MAX << (128 - u32::from(prefix.bits));
            (u128::from(net) & mask) == (u128::from(ip) & mask)
        }
        _ => false,
    }
}

fn valid_policy_domain(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    let host = host.strip_suffix('.').unwrap_or(host);
    !host.is_empty()
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        })
}

fn policy_destination_ip(destination: &Destination) -> Result<IpAddr, String> {
    match destination {
        Destination::Address(address) => Ok(unmap_ip(address.ip())),
        Destination::Name(host, _) => {
            if !valid_policy_domain(host) {
                return Err("destination is neither IP nor FQDN".to_owned());
            }
            let mut addresses = (host.as_str(), 0)
                .to_socket_addrs()
                .map_err(|error| format!("resolve destination: {error}"))?;
            let address = addresses
                .next()
                .ok_or_else(|| "resolved destination is empty".to_owned())?;
            Ok(unmap_ip(address.ip()))
        }
    }
}

fn ip_rules_allow(rules: &[IpRule], destination: &Destination) -> Result<bool, String> {
    let ip = policy_destination_ip(destination)?;
    let port = match destination {
        Destination::Address(address) => u32::from(address.port()),
        Destination::Name(_, port) => u32::from(*port),
    };
    for rule in rules {
        let prefix = parse_ip_prefix(&rule.prefix)?;
        if !ip_prefix_contains(prefix, ip) {
            continue;
        }
        if rule.ports.is_empty() {
            return Ok(rule.allow);
        }
        if rule.ports.contains(&i64::from(port)) {
            return Ok(rule.allow);
        }
    }
    Ok(false)
}

fn bastion_destination(meta: &RequestMeta) -> Option<String> {
    let raw = meta.header("Cf-Access-Jump-Destination")?.trim();
    if raw.is_empty() {
        return None;
    }
    let value = match ParsedUrl::parse(raw) {
        Some(parsed) if !parsed.authority().is_empty() => {
            if parsed.host.contains(':') {
                match parsed.port {
                    Some(port) => format!("[{}]:{port}", parsed.host),
                    None => format!("[{}]", parsed.host),
                }
            } else {
                match parsed.port {
                    Some(port) => format!("{}:{port}", parsed.host),
                    None => parsed.host.clone(),
                }
            }
        }
        _ => raw.split('/').next().unwrap_or(raw).to_owned(),
    };
    if value.is_empty() { None } else { Some(value) }
}

fn parse_host_port(destination: &str) -> Option<Destination> {
    if let Ok(ip) = destination.parse::<IpAddr>() {
        return Some(Destination::Address(SocketAddr::new(ip, 0)));
    }
    let host_port = destination
        .split_once("://")
        .map_or(destination, |(_, rest)| rest);
    let host_port = host_port.split('/').next().unwrap_or(host_port);
    if let Some(stripped) = host_port.strip_prefix('[') {
        let close = stripped.find(']')?;
        let host = &stripped[..close];
        let port = stripped[close + 1..]
            .strip_prefix(':')
            .and_then(|port| port.parse::<u16>().ok())
            .unwrap_or(0);
        let ip = host.parse::<IpAddr>().ok()?;
        return Some(Destination::Address(SocketAddr::new(ip, port)));
    }
    if let Some((host, port)) = host_port.rsplit_once(':') {
        let port = port.parse::<u16>().ok()?;
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Some(Destination::Address(SocketAddr::new(ip, port)));
        }
        return Some(Destination::Name(host.to_owned(), port));
    }
    Some(Destination::Name(host_port.to_owned(), 0))
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn handle_h2_stream(
    conn: Arc<H2Conn>,
    sid: u32,
    reader: H2StreamReader,
    out: H2StreamOut,
    meta: RequestMeta,
    upgrade: String,
    end_stream: bool,
    state: Arc<RuntimeState>,
    outbound: Outbound,
    _config: InboundConfig,
    _halted: Arc<AtomicBool>,
    _label: &str,
) {
    let websocket_upgrade = upgrade == H2_UPGRADE_WEBSOCKET;
    let tcp_source = meta
        .header(H2_HEADER_TCP_SRC)
        .is_some_and(|value| !value.is_empty());
    if !websocket_upgrade && !tcp_source && upgrade == H2_UPGRADE_CONFIGURATION {
        let mut body = Vec::new();
        let mut reader = reader;
        if reader.read_to_end(&mut body).is_err() {
            h2_respond_error(&conn, sid, false);
            out.end();
            return;
        }
        let parsed = match std::str::from_utf8(&body)
            .ok()
            .and_then(|text| crate::json::parse(text).ok())
        {
            Some(parsed) => parsed,
            None => {
                h2_respond_error(&conn, sid, false);
                out.end();
                return;
            }
        };
        if !matches!(parsed, Json::Null | Json::Obj(_)) {
            h2_respond_error(&conn, sid, false);
            out.end();
            return;
        }
        let version = match parsed.get("version") {
            None | Some(Json::Null) => 0,
            Some(value) => match value.as_i64().and_then(|number| i32::try_from(number).ok()) {
                Some(version) => version,
                None => {
                    h2_respond_error(&conn, sid, false);
                    out.end();
                    return;
                }
            },
        };
        let mut config_text = String::new();
        if let Some(value) = parsed.get("config") {
            json_text(value, &mut config_text);
        }
        let (last, error) = state.apply_config(version, config_text.as_bytes());
        let mut response = format!("{{\"lastAppliedVersion\":{last},\"err\":");
        if let Some(error) = error.as_deref() {
            crate::json::write_string(error, &mut response);
        } else {
            response.push_str("null");
        }
        response.push('}');
        if !conn.respond(sid, &[(":status", "200")]) {
            out.end();
            return;
        }
        h2_write_all(&out, response.as_bytes());
        out.end();
        return;
    }
    let connection_type = if websocket_upgrade {
        ferrox_core::cloudflared::ConnectionType::WebSocket
    } else if tcp_source {
        ferrox_core::cloudflared::ConnectionType::Tcp
    } else {
        ferrox_core::cloudflared::ConnectionType::Http
    };
    if connection_type == ferrox_core::cloudflared::ConnectionType::Tcp {
        let destination = if !meta.host.is_empty() {
            meta.host.clone()
        } else {
            meta.destination_url()
        };
        let Some(target) = parse_host_port(&destination) else {
            h2_respond_error(&conn, sid, false);
            out.end();
            return;
        };
        let snapshot = state.snapshot();
        let Some(_flow_lease) = state.try_acquire_flow(snapshot.warp_max_active_flows) else {
            h2_respond_error(&conn, sid, true);
            out.end();
            return;
        };
        let timeout = snapshot.warp_connect_timeout;
        relay_raw_tcp_h2(&conn, sid, reader, out, &outbound, target, timeout);
        return;
    }
    let request_url = meta.destination_url();
    let Some(parsed_request) = ParsedUrl::parse(&request_url) else {
        h2_respond_error(&conn, sid, false);
        out.end();
        return;
    };
    let Some(service) = state
        .snapshot()
        .resolve(&parsed_request.host, &parsed_request.path)
        .cloned()
    else {
        h2_respond_error(&conn, sid, false);
        out.end();
        return;
    };
    if let Some(length) = meta.header("content-length")
        && !length.is_empty()
        && length.trim().parse::<i64>().is_err()
    {
        h2_respond_error(&conn, sid, false);
        out.end();
        return;
    }
    if access_denied(&meta, &service.origin_request.access, &outbound, &state) {
        h2_respond_plain_code(&conn, sid, 403);
        out.end();
        return;
    }
    if service.kind == ServiceKind::Status {
        h2_respond_plain_code(&conn, sid, service.status_code);
        out.end();
        return;
    }
    let Some(origin_url) = service
        .build_request_url(&request_url)
        .and_then(|url| ParsedUrl::parse(&url))
    else {
        h2_respond_error(&conn, sid, false);
        out.end();
        return;
    };
    if matches!(
        service.kind,
        ServiceKind::Stream | ServiceKind::Bastion | ServiceKind::SocksProxy
    ) {
        if connection_type != ferrox_core::cloudflared::ConnectionType::WebSocket {
            h2_respond_error(&conn, sid, false);
            out.end();
            return;
        }
        let target = match service.kind {
            ServiceKind::Stream => {
                if !service.stream_has_port {
                    h2_respond_error(&conn, sid, false);
                    out.end();
                    return;
                }
                Some(service.destination())
            }
            ServiceKind::Bastion => {
                let Some(destination) = bastion_destination(&meta) else {
                    h2_respond_error(&conn, sid, false);
                    out.end();
                    return;
                };
                let Some(target) = parse_host_port(&destination) else {
                    h2_respond_error(&conn, sid, false);
                    out.end();
                    return;
                };
                Some(target)
            }
            _ => None,
        };
        let origin = if let Some(target) = target {
            let timeout = service.origin_request.connect_timeout;
            let connect = match crate::proxy::cloudflared_dial_tcp(&outbound, &target, timeout) {
                Ok(connect) => connect,
                Err(_) => {
                    h2_respond_error(&conn, sid, false);
                    out.end();
                    return;
                }
            };
            let Ok(writer) = connect.try_clone() else {
                out.end();
                return;
            };
            Some(OriginIo {
                reader: Box::new(connect),
                writer: Box::new(writer),
                alpn: None,
                raw: None,
            })
        } else {
            None
        };
        let headers = websocket_response_headers(&meta);
        if !h2_respond(&conn, sid, 101, &headers) {
            out.end();
            return;
        }
        let finish_out = out.clone();
        let (ws_reader, ws_writer) = crate::ws::split_halves(
            reader,
            H2FrameWrite(out.clone()),
            Vec::new(),
            Vec::new(),
            0,
            false,
        );
        let finish = move || finish_out.end();
        if let Some(origin) = origin {
            if is_socks_proxy_type(&service.origin_request.proxy_type) {
                relay_fixed_socks(ws_reader, ws_writer, origin, finish);
            } else {
                relay_websocket(ws_reader, ws_writer, origin, finish);
            }
        } else {
            relay_dynamic_socks(
                ws_reader,
                ws_writer,
                outbound,
                &service.origin_request.ip_rules,
                finish,
            );
        }
        return;
    }
    handle_http_origin_h2(
        &conn, sid, reader, out, meta, service, origin_url, &outbound, &state, end_stream,
    );
}

fn h2_respond_plain_code(conn: &H2Conn, sid: u32, status: u16) {
    let code = status.to_string();
    conn.respond(
        sid,
        &[
            (":status", code.as_str()),
            (H2_HEADER_RESPONSE_USER, ""),
            (H2_HEADER_RESPONSE_META, H2_RESPONSE_META_ORIGIN),
        ],
    );
}

fn websocket_response_headers(meta: &RequestMeta) -> Vec<(String, String)> {
    let mut headers = vec![
        ("Connection".to_owned(), "Upgrade".to_owned()),
        ("Upgrade".to_owned(), "websocket".to_owned()),
    ];
    if let Some(key) = meta.header("Sec-Websocket-Key") {
        use sha1::Digest as _;
        let mut input = key.as_bytes().to_vec();
        input.extend_from_slice(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
        let digest = sha1::Sha1::digest(&input);
        headers.push((
            "Sec-Websocket-Accept".to_owned(),
            base64::engine::general_purpose::STANDARD.encode(digest),
        ));
    }
    headers
}

pub(crate) fn serve_inbound(
    _address: &str,
    inbound: &Json,
    label: &str,
    out: &Outbound,
    stop: Option<&Arc<crate::proxy::Stop>>,
) -> bool {
    let config = match parse_inbound(inbound) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("cloudflared inbound in {label}: {error}");
            return false;
        }
    };
    let state = Arc::new(RuntimeState::new());
    let out = out.clone();
    let halted = stop.map_or_else(
        || Arc::new(std::sync::atomic::AtomicBool::new(false)),
        |stop| stop.shared(),
    );
    let edges = match discover_edges(&config, &halted) {
        Ok(edges) => edges,
        Err(error) => {
            eprintln!("cloudflared inbound in {label}: {error}");
            return false;
        }
    };
    let stop = stop.cloned();
    let label = label.to_owned();
    let thread_label = label.clone();
    let spawned = std::thread::Builder::new()
        .name("ferrox-cloudflared".to_owned())
        .spawn(move || {
            run_service(config, state, out, halted, edges, &thread_label);
            if let Some(stop) = stop {
                stop.mark_closed();
            }
        });
    match spawned {
        Ok(_) => true,
        Err(error) => {
            eprintln!("cloudflared inbound in {label}: cannot start: {error}");
            false
        }
    }
}

fn run_service(
    config: InboundConfig,
    state: Arc<RuntimeState>,
    out: Outbound,
    halted: Arc<AtomicBool>,
    edges: Vec<EdgeAddr>,
    label: &str,
) {
    let count = effective_ha_connections(config.ha_connections, edges.len());
    if count == 0 {
        eprintln!("cloudflared inbound in {label}: edge discovery: no edge addresses found");
        return;
    }
    let features = Arc::new(FeatureSelector::new(
        &config.credentials.account_tag,
        config.datagram_version,
        config.datagram_version_auto,
    ));
    if config.datagram_version_auto {
        features.refresh(&halted);
    }
    eprintln!(
        "cloudflared inbound in {label}: discovered {} edges, {} HA connections",
        edges.len(),
        count
    );
    let datagram_v3 = Arc::new(V3SessionManager::new(
        out.clone(),
        Arc::clone(&state),
        Arc::clone(&halted),
    ));
    let mut workers = Vec::with_capacity(count);
    for index in 0..count {
        let config = config.clone();
        let state = Arc::clone(&state);
        let out = out.clone();
        let halted = Arc::clone(&halted);
        let edges = edges.clone();
        let features = Arc::clone(&features);
        let datagram_v3 = Arc::clone(&datagram_v3);
        let worker_label = label.to_owned();
        let conn_index = u8::try_from(index).unwrap_or(u8::MAX);
        let worker = std::thread::Builder::new()
            .name(format!("ferrox-cloudflared-{conn_index}"))
            .spawn(move || {
                supervise_connection(ConnectionSupervisor {
                    conn_index,
                    edges,
                    config,
                    state,
                    out,
                    halted,
                    features,
                    datagram_v3,
                    label: worker_label,
                });
            });
        match worker {
            Ok(worker) => workers.push(worker),
            Err(error) => {
                eprintln!("cloudflared inbound in {label}: cannot start connection: {error}")
            }
        }
    }
    if workers.is_empty() {
        eprintln!("cloudflared inbound in {label}: no connection workers started");
        return;
    }
    let refresh = if config.datagram_version_auto && !halted.load(Ordering::Relaxed) {
        let features = Arc::clone(&features);
        let halted = Arc::clone(&halted);
        match std::thread::Builder::new()
            .name("ferrox-cloudflared-features".to_owned())
            .spawn(move || features.refresh_loop(halted))
        {
            Ok(thread) => Some(thread),
            Err(error) => {
                eprintln!("cloudflared inbound in {label}: cannot start feature refresh: {error}");
                None
            }
        }
    } else {
        None
    };
    while !halted.load(Ordering::Relaxed) {
        std::thread::sleep(Duration::from_millis(50));
    }
    for worker in workers {
        let _ = worker.join();
    }
    if let Some(refresh) = refresh {
        let _ = refresh.join();
    }
    datagram_v3.shutdown();
}

struct ConnectionSupervisor {
    conn_index: u8,
    edges: Vec<EdgeAddr>,
    config: InboundConfig,
    state: Arc<RuntimeState>,
    out: Outbound,
    halted: Arc<AtomicBool>,
    features: Arc<FeatureSelector>,
    datagram_v3: Arc<V3SessionManager>,
    label: String,
}

fn supervise_connection(supervisor: ConnectionSupervisor) {
    let ConnectionSupervisor {
        conn_index,
        edges,
        config,
        state,
        out,
        halted,
        features,
        datagram_v3,
        label,
    } = supervisor;
    let mut cursor = usize::from(conn_index) % edges.len().max(1);
    let mut attempt = 0u32;
    let has_fallback = config.protocol == ProtocolChoice::Auto && !config.post_quantum;
    let mut use_quic = config.protocol != ProtocolChoice::Http2;
    let mut consecutive_failures = 0usize;
    while !halted.load(Ordering::Relaxed) {
        let edge = &edges[cursor % edges.len()];
        let mut current_config = config.clone();
        current_config.datagram_version = features.snapshot();
        let registered = Arc::new(AtomicBool::new(false));
        let result = if use_quic {
            let result = serve_quic_connection(
                edge,
                &current_config,
                &state,
                &out,
                conn_index,
                &halted,
                &label,
                &registered,
                &datagram_v3,
            );
            if registered.load(Ordering::Relaxed) {
                consecutive_failures = 0;
            }
            if result.is_ok() {
                result
            } else if has_fallback {
                consecutive_failures += 1;
                if consecutive_failures >= 5 {
                    use_quic = false;
                    eprintln!(
                        "cloudflared inbound in {label}: switching connection {conn_index} to HTTP/2"
                    );
                    let h2_registered = Arc::new(AtomicBool::new(false));
                    let result = serve_h2_connection(
                        edge,
                        &current_config,
                        &state,
                        &out,
                        conn_index,
                        &halted,
                        &label,
                        &h2_registered,
                    );
                    if h2_registered.load(Ordering::Relaxed) {
                        consecutive_failures = 0;
                    }
                    result
                } else {
                    result
                }
            } else {
                result
            }
        } else {
            let result = serve_h2_connection(
                edge,
                &current_config,
                &state,
                &out,
                conn_index,
                &halted,
                &label,
                &registered,
            );
            if registered.load(Ordering::Relaxed) {
                consecutive_failures = 0;
            }
            result
        };
        if result.is_ok() {
            consecutive_failures = 0;
        }
        if halted.load(Ordering::Relaxed) {
            break;
        }
        if let Err(error) = result {
            eprintln!(
                "cloudflared inbound in {label}: connection {conn_index} to {} failed: {error}",
                edge.address
            );
        }
        attempt = attempt.saturating_add(1);
        cursor = cursor.wrapping_add(1);
        let shift = attempt.min(7);
        let delay = Duration::from_secs(1u64 << shift).min(Duration::from_secs(120));
        let mut waited = Duration::ZERO;
        while waited < delay && !halted.load(Ordering::Relaxed) {
            let step = Duration::from_millis(50).min(delay - waited);
            std::thread::sleep(step);
            waited += step;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn serve_h2_connection(
    edge: &EdgeAddr,
    config: &InboundConfig,
    state: &Arc<RuntimeState>,
    out: &Outbound,
    conn_index: u8,
    halted: &Arc<AtomicBool>,
    label: &str,
    registered: &Arc<AtomicBool>,
) -> Result<(), String> {
    let deadline = Instant::now() + DEFAULT_EDGE_CONNECT_TIMEOUT;
    let curves: std::sync::Arc<[u16]> = if config.post_quantum {
        std::sync::Arc::from(vec![0x11ecu16])
    } else {
        std::sync::Arc::from(vec![0x0017u16])
    };
    let tls = ferrox_core::tls::TlsConfig {
        server_name: H2_EDGE_SNI.to_owned(),
        alpn: std::sync::Arc::from(vec![b"h2".to_vec()]),
        roots: edge_roots(),
        curves,
        ..Default::default()
    };
    let mut session =
        crate::proxy::dial_tls_session_until(&edge.address, &tls, None, Some(deadline))
            .ok_or_else(|| "dial edge".to_owned())?;
    session
        .handshake()
        .map_err(|error| format!("edge TLS handshake: {error:?}"))?;
    let raw = session
        .get_ref()
        .try_clone()
        .map_err(|error| format!("clone edge socket: {error}"))?;
    let (reader, writer) =
        crate::proxy::tls_client_halves(session).ok_or_else(|| "split edge TLS".to_owned())?;
    let done = Arc::new(AtomicBool::new(false));
    let watcher_done = Arc::clone(&done);
    let watcher_halted = Arc::clone(halted);
    let watcher = std::thread::Builder::new()
        .name("ferrox-cloudflared-stop".to_owned())
        .spawn(move || {
            while !watcher_halted.load(Ordering::Relaxed) && !watcher_done.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(50));
            }
            if watcher_halted.load(Ordering::Relaxed) {
                let _ = raw.shutdown(Shutdown::Both);
            }
        });
    let service = H2EdgeService {
        state: Arc::clone(state),
        config: config.clone(),
        out: out.clone(),
        conn_index,
        halted: Arc::clone(halted),
        registered: Arc::clone(registered),
        label: label.to_owned(),
    };
    let opened = Arc::new(AtomicBool::new(false));
    crate::xhttp_h2::serve_h2_service_until(
        reader,
        FrameWriter(writer),
        &service,
        None,
        Some((deadline, opened)),
        None,
    );
    done.store(true, Ordering::Relaxed);
    if let Ok(watcher) = watcher {
        let _ = watcher.join();
    }
    if halted.load(Ordering::Relaxed) {
        Ok(())
    } else {
        Err("edge connection closed".to_owned())
    }
}

fn discover_edges(
    config: &InboundConfig,
    halted: &std::sync::atomic::AtomicBool,
) -> Result<Vec<EdgeAddr>, String> {
    let service = regional_service_name(&config.region);
    let mut rows = crate::address_port::srv_rows(
        &crate::address_port::system_servers(),
        &service,
        "tcp",
        EDGE_SRV_NAME,
    );
    if rows.is_empty() {
        rows = query_srv_dot(&service, halted)?;
    }
    let mut regions = Vec::new();
    for (_priority, _weight, port, target) in rows {
        if halted.load(std::sync::atomic::Ordering::Relaxed) {
            return Err("stopped".to_owned());
        }
        let Some(addresses) = crate::proxy::resolve_edge_addrs(&target, port) else {
            continue;
        };
        let ips: Vec<IpAddr> = addresses.into_iter().map(|address| address.ip()).collect();
        let edges = build_edge_addrs(&ips, port);
        if !edges.is_empty() {
            regions.push(edges);
        }
    }
    let regions = filter_edges_by_version(regions, config.edge_ip_version);
    let flat: Vec<EdgeAddr> = regions.into_iter().flatten().collect();
    if flat.is_empty() {
        return Err("edge discovery: no edge addresses found".to_owned());
    }
    Ok(flat)
}

fn query_srv_dot(
    service: &str,
    halted: &std::sync::atomic::AtomicBool,
) -> Result<Vec<(u16, u16, u16, String)>, String> {
    let address: SocketAddr = DOT_SERVER_ADDR
        .parse()
        .map_err(|_| "invalid DoT address".to_owned())?;
    let target = Target::Ip(address);
    let tcp = crate::conn::connect(&target, DEFAULT_EDGE_CONNECT_TIMEOUT)
        .map_err(|error| format!("edge discovery: dial DoT: {error}"))?;
    let tls_config = ferrox_core::tls::TlsConfig {
        server_name: DOT_SERVER_NAME.to_owned(),
        roots: crate::quic::system_roots(),
        ..Default::default()
    };
    let mut session = ferrox_core::tls::connect(&tls_config, tcp)
        .map_err(|error| format!("edge discovery: DoT TLS: {error}"))?;
    session
        .handshake()
        .map_err(|error| format!("edge discovery: DoT handshake: {error}"))?;
    let name = format!("_{service}._tcp.{EDGE_SRV_NAME}.");
    let mut id_bytes = [0u8; 2];
    crate::entropy::fill(&mut id_bytes).ok_or_else(|| "edge discovery: entropy".to_owned())?;
    let id = u16::from_be_bytes(id_bytes);
    let query = ferrox_core::dns::build_query(id, name.as_bytes(), 33, None)
        .ok_or_else(|| "edge discovery: build SRV query".to_owned())?;
    let length = u16::try_from(query.len()).map_err(|_| "edge discovery: SRV query".to_owned())?;
    session
        .write_all(&length.to_be_bytes())
        .and_then(|()| session.write_all(&query))
        .map_err(|error| format!("edge discovery: write DoT: {error}"))?;
    let mut head = [0u8; 2];
    if halted.load(std::sync::atomic::Ordering::Relaxed) {
        return Err("stopped".to_owned());
    }
    session
        .read_exact(&mut head)
        .map_err(|error| format!("edge discovery: read DoT: {error}"))?;
    let mut packet = vec![0u8; usize::from(u16::from_be_bytes(head))];
    session
        .read_exact(&mut packet)
        .map_err(|error| format!("edge discovery: read DoT: {error}"))?;
    let answer = ferrox_core::dns::parse_answer(&packet)
        .ok_or_else(|| "edge discovery: invalid DoT answer".to_owned())?;
    if answer.id != id || answer.rcode != 0 {
        return Err(format!("edge discovery: DoT rcode {}", answer.rcode));
    }
    let mut rows = Vec::new();
    for record in answer.records {
        if record.kind != 33 || record.class != 1 || record.rdata.len() < 7 {
            continue;
        }
        let priority = u16::from_be_bytes([record.rdata[0], record.rdata[1]]);
        let weight = u16::from_be_bytes([record.rdata[2], record.rdata[3]]);
        let port = u16::from_be_bytes([record.rdata[4], record.rdata[5]]);
        let Some(target) = wire_name(&record.rdata[6..]) else {
            continue;
        };
        if target.is_empty() || target == "." {
            continue;
        }
        rows.push((
            priority,
            weight,
            port,
            target.trim_end_matches('.').to_owned(),
        ));
    }
    Ok(rows)
}

fn wire_name(data: &[u8]) -> Option<String> {
    let mut at = 0;
    let mut out = String::new();
    loop {
        let span = usize::from(*data.get(at)?);
        at += 1;
        if span == 0 {
            break;
        }
        if span & 0xc0 != 0 {
            return None;
        }
        let label = data.get(at..at.checked_add(span)?)?;
        if label.contains(&b'.') {
            return None;
        }
        if !out.is_empty() {
            out.push('.');
        }
        out.push_str(std::str::from_utf8(label).ok()?);
        at += span;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inbound(json: &str) -> Json {
        crate::json::parse(json).expect("json")
    }

    fn token(account: &str, secret: &[u8], id: &str, endpoint: &str) -> String {
        let secret = base64::engine::general_purpose::STANDARD.encode(secret);
        let payload = format!(
            "{{\"a\":\"{account}\",\"t\":\"{id}\",\"s\":\"{secret}\",\"e\":\"{endpoint}\"}}"
        );
        base64::engine::general_purpose::STANDARD.encode(payload)
    }

    #[test]
    fn token_parses_short_fields() {
        let token = token(
            "account",
            b"secret-bytes",
            "00112233-4455-6677-8899-aabbccddeeff",
            "",
        );
        let credentials = parse_token(&token).expect("parses");
        assert_eq!(credentials.account_tag, "account");
        assert_eq!(credentials.tunnel_secret.as_slice(), b"secret-bytes");
        assert_eq!(
            credentials.tunnel_id,
            [
                0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
                0xee, 0xff
            ]
        );
    }

    #[test]
    fn token_rejects_bad_base64() {
        assert!(parse_token("not-valid-base64!!!").is_err());
    }

    #[test]
    fn protocol_selector_matches_reference() {
        let base = format!(
            "{{\"protocol\":\"cloudflared\",\"settings\":{{\"token\":\"{}\"}}}}",
            token("a", b"s", "00112233-4455-6677-8899-aabbccddeeff", "")
        );
        assert_eq!(
            parse_inbound(&inbound(&base)).expect("auto").protocol,
            ProtocolChoice::Auto
        );
        let h2 = base.replace("\"token\"", "\"protocol\":\"h2mux\",\"token\"");
        assert_eq!(
            parse_inbound(&inbound(&h2)).expect("h2mux").protocol,
            ProtocolChoice::Http2
        );
        let quic = base.replace("\"token\"", "\"protocol\":\"quic\",\"token\"");
        assert_eq!(
            parse_inbound(&inbound(&quic)).expect("quic").protocol,
            ProtocolChoice::Quic
        );
        let pq_quic = base.replace(
            "\"token\"",
            "\"protocol\":\"quic\",\"post_quantum\":true,\"token\"",
        );
        let parsed = parse_inbound(&inbound(&pq_quic)).expect("quic post quantum");
        assert_eq!(parsed.protocol, ProtocolChoice::Quic);
        assert!(parsed.post_quantum);
        let pq = base.replace(
            "\"token\"",
            "\"protocol\":\"http2\",\"post_quantum\":true,\"token\"",
        );
        assert!(parse_inbound(&inbound(&pq)).is_err());
    }

    #[test]
    fn ingress_matches_wildcard_like_reference() {
        let config = RuntimeConfig::from_remote(
            r#"{"ingress":[{"hostname":"*.example.com","service":"http://127.0.0.1:8080"},{"service":"http_status:404"}]}"#,
        )
        .expect("config");
        assert!(
            config
                .resolve("example.com", "/")
                .is_some_and(|s| s.kind == ServiceKind::Status)
        );
        assert!(
            config
                .resolve("a.example.com", "/")
                .is_some_and(|s| s.kind == ServiceKind::Http)
        );
        assert!(
            config
                .resolve("badexample.com", "/")
                .is_some_and(|s| s.kind == ServiceKind::Status)
        );
    }

    #[test]
    fn ingress_service_defaults_ports() {
        let config = RuntimeConfig::from_remote(
            r#"{"ingress":[{"hostname":"a","service":"https://example.org"},{"hostname":"b","service":"ssh://example.org"},{"service":"http_status:503"}]}"#,
        )
        .expect("config");
        let a = config.resolve("a", "/").expect("a");
        assert_eq!((a.port, a.base_scheme.as_str()), (443, "https"));
        let b = config.resolve("b", "/").expect("b");
        assert_eq!((b.kind, b.port), (ServiceKind::Stream, 22));
    }

    #[test]
    fn last_rule_must_be_catch_all() {
        assert!(
            RuntimeConfig::from_remote(
                r#"{"ingress":[{"hostname":"a","service":"http_status:200"}]}"#
            )
            .is_err()
        );
    }

    #[test]
    fn build_request_url_replaces_path_query() {
        let config = RuntimeConfig::from_remote(
            r#"{"ingress":[{"service":"https://origin.example:8443"}]}"#,
        )
        .expect("config");
        let service = config.resolve("x", "/").expect("service");
        assert_eq!(
            service
                .build_request_url("http://edge/a/b?q=1#f")
                .as_deref(),
            Some("https://origin.example:8443/a/b?q=1#f")
        );
    }

    #[test]
    fn headers_serialize_raw_std_base64() {
        assert_eq!(
            serialize_headers(&[("content-type", "text/plain")]),
            "Y29udGVudC10eXBl:dGV4dC9wbGFpbg"
        );
    }

    #[test]
    fn duration_parser_accepts_go_units() {
        assert_eq!(
            parse_duration("1m30s").expect("duration"),
            Duration::from_secs(90)
        );
        assert_eq!(
            parse_duration("250ms").expect("duration"),
            Duration::from_millis(250)
        );
    }

    #[test]
    fn cloudflare_ca_bundle_has_three_roots() {
        assert_eq!(parse_pem_certificates(CLOUDFLARE_CA_PEM).len(), 3);
    }

    struct MemorySource {
        data: Vec<u8>,
        at: usize,
        chunk: usize,
        reads: std::rc::Rc<std::cell::Cell<usize>>,
    }

    impl Read for MemorySource {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            self.reads.set(self.reads.get() + 1);
            let left = self.data.len() - self.at;
            let count = left.min(out.len()).min(self.chunk);
            out[..count].copy_from_slice(&self.data[self.at..self.at + count]);
            self.at += count;
            Ok(count)
        }
    }

    #[test]
    fn an_origin_response_head_is_one_buffered_read_and_leaves_the_body() {
        let reads = std::rc::Rc::new(std::cell::Cell::new(0));
        let mut source = MemorySource {
            data: b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nX-Test: y\r\n\r\nhello".to_vec(),
            at: 0,
            chunk: usize::MAX,
            reads: std::rc::Rc::clone(&reads),
        };
        let mut origin = OriginReader::new(&mut source);
        let (status, headers) = read_http_response_head(&mut origin).expect("head");
        assert_eq!(status, 200);
        assert_eq!(
            headers,
            vec![
                ("Content-Length".to_owned(), "5".to_owned()),
                ("X-Test".to_owned(), "y".to_owned()),
            ]
        );
        assert_eq!(reads.get(), 1, "one buffered read covers the whole head");
        assert_eq!(origin.tail(), b"hello".as_slice());
        let mut body = Vec::new();
        assert!(copy_length_body_with(&mut origin, 5, |data| {
            body.extend_from_slice(data);
            true
        }));
        assert_eq!(body, b"hello".as_slice());
        assert_eq!(origin.tail(), []);
    }

    #[test]
    fn a_crlf_split_across_source_chunks_stays_a_line_ending() {
        let mut source = MemorySource {
            data: b"one\r\ntwo\r\n".to_vec(),
            at: 0,
            chunk: 1,
            reads: std::rc::Rc::new(std::cell::Cell::new(0)),
        };
        let mut origin = OriginReader::new(&mut source);
        let mut line = Vec::new();
        origin.read_line(&mut line).expect("first");
        assert_eq!(line, b"one".as_slice());
        origin.read_line(&mut line).expect("second");
        assert_eq!(line, b"two".as_slice());
        origin.read_line(&mut line).expect("eof");
        assert_eq!(line, b"".as_slice());
    }

    #[test]
    fn a_line_at_the_64k_cap_leaves_the_rest_for_the_next_read() {
        let mut data = vec![b'a'; 64 * 1024];
        data.extend_from_slice(b"\r\ntail");
        let mut source = MemorySource {
            data,
            at: 0,
            chunk: 1024,
            reads: std::rc::Rc::new(std::cell::Cell::new(0)),
        };
        let mut origin = OriginReader::new(&mut source);
        let mut line = Vec::new();
        origin.read_line(&mut line).expect("capped");
        assert_eq!(line, vec![b'a'; 64 * 1024]);
        origin.read_line(&mut line).expect("empty");
        assert_eq!(line, b"".as_slice());
        origin.read_line(&mut line).expect("tail");
        assert_eq!(line, b"tail".as_slice());
    }

    #[inline(never)]
    fn read_line_bytewise(reader: &mut OriginReader<'_>, out: &mut Vec<u8>) {
        out.clear();
        while out.len() < 64 * 1024 {
            if reader.start == reader.end && reader.fill().expect("fill") == 0 {
                break;
            }
            let byte = reader.buf[reader.start];
            reader.start += 1;
            out.push(byte);
            if out.ends_with(b"\r\n") {
                out.truncate(out.len() - 2);
                break;
            }
        }
    }

    #[inline(never)]
    fn line_byte_probe(source: &[u8]) -> usize {
        let mut total = 0usize;
        let mut line = Vec::new();
        for _ in 0..64 {
            let mut cursor = std::io::Cursor::new(source);
            let mut origin = OriginReader::new(&mut cursor);
            loop {
                read_line_bytewise(&mut origin, &mut line);
                if line.is_empty() {
                    break;
                }
                total = total.wrapping_add(line.len());
            }
        }
        total
    }

    #[inline(never)]
    fn line_scan_probe(source: &[u8]) -> usize {
        let mut total = 0usize;
        let mut line = Vec::new();
        for _ in 0..64 {
            let mut cursor = std::io::Cursor::new(source);
            let mut origin = OriginReader::new(&mut cursor);
            loop {
                origin.read_line(&mut line).expect("line");
                if line.is_empty() {
                    break;
                }
                total = total.wrapping_add(line.len());
            }
        }
        total
    }

    #[test]
    fn the_buffered_line_scan_costs_less_than_the_byte_loop() {
        let payload = b"Content-Length: 5\r\nX-Test: y\r\n".as_slice().repeat(200);
        let source = std::hint::black_box(payload.as_slice());
        assert_eq!(line_byte_probe(source), line_scan_probe(source));
    }

    #[test]
    fn a_chunked_origin_response_reads_in_the_source_chunks_not_bytes() {
        let payload = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\nX-Trailer: y\r\n\r\n";
        let reads = std::rc::Rc::new(std::cell::Cell::new(0));
        let mut source = MemorySource {
            data: payload.to_vec(),
            at: 0,
            chunk: 3,
            reads: std::rc::Rc::clone(&reads),
        };
        let mut origin = OriginReader::new(&mut source);
        let (status, _) = read_http_response_head(&mut origin).expect("head");
        assert_eq!(status, 200);
        let mut body = Vec::new();
        let trailers = copy_chunked_body_with_trailers(&mut origin, |data| {
            body.extend_from_slice(data);
            true
        })
        .expect("chunked");
        assert_eq!(body, b"hello world".as_slice());
        assert_eq!(trailers, vec![("X-Trailer".to_owned(), "y".to_owned())]);
        assert_eq!(
            reads.get(),
            payload.len().div_ceil(3),
            "the reader consumes each source chunk once"
        );
    }

    #[test]
    fn an_upgraded_origin_keeps_the_tail_read_past_the_head() {
        let mut reader = prefix_reader(
            Box::new(std::io::Cursor::new(b"world".to_vec())),
            b"hello ".to_vec(),
        );
        let mut all = Vec::new();
        reader.read_to_end(&mut all).expect("read");
        assert_eq!(all, b"hello world".as_slice());
    }
    fn encode_v3_payload_vec_old(request_id: &[u8; 16], payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(17 + payload.len());
        out.push(ferrox_core::cloudflared::DATAGRAM_V3_TYPE_PAYLOAD);
        out.extend_from_slice(request_id);
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn v3_payload_encoding_writes_the_callers_buffer_without_allocating() {
        let id = [0x5au8; 16];
        for len in [0usize, 1, 2, 15, 64, 1279, 1280] {
            let payload: Vec<u8> = (0..len).map(|at| (at * 31 + 7) as u8).collect();
            let expected = encode_v3_payload_vec_old(&id, &payload);
            let mut frame = [0u8; DATAGRAM_V3_PAYLOAD_PREFIX + DATAGRAM_V3_MAX_PAYLOAD];
            let frame_base = frame.as_ptr() as usize;
            let ((encoded_base, encoded_len), counts) = ferrox_core::alloc_count::measure(|| {
                let encoded = ferrox_core::cloudflared::encode_datagram_v3_payload_into(
                    &id, &payload, &mut frame,
                )
                .expect("frame has room");
                (encoded.as_ptr() as usize, encoded.len())
            });
            assert_eq!(counts.allocs, 0, "len {len} allocated: {counts:?}");
            assert_eq!(
                encoded_base, frame_base,
                "len {len} did not return the caller buffer"
            );
            assert_eq!(&frame[..encoded_len], expected.as_slice(), "len {len}");
        }
        let mut too_small = [0u8; DATAGRAM_V3_PAYLOAD_PREFIX];
        assert!(
            ferrox_core::cloudflared::encode_datagram_v3_payload_into(&id, b"x", &mut too_small)
                .is_none()
        );
    }

    #[test]
    fn v2_datagram_payload_reuses_the_frame_and_keeps_the_wire_bytes() {
        let id = [0x9au8; 16];
        let payload = b"dns query payload";
        let mut frame = Vec::new();
        let first = v2_datagram_payload(&id, payload, &mut frame);
        let expected = [payload.as_slice(), &id[..], &[0u8]].concat();
        assert_eq!(first, expected.as_slice());
        let base = frame.as_ptr() as usize;
        let capacity = frame.capacity();
        let ((second_base, second_len), counts) = ferrox_core::alloc_count::measure(|| {
            let encoded = v2_datagram_payload(&id, payload, &mut frame);
            (encoded.as_ptr() as usize, encoded.len())
        });
        assert_eq!(counts.allocs, 0, "reused frame allocated: {counts:?}");
        assert_eq!(second_base, base, "the frame moved on reuse");
        assert_eq!(frame.as_ptr() as usize, base, "the frame moved on reuse");
        assert_eq!(frame.capacity(), capacity, "the frame grew on reuse");
        assert_eq!(&frame[..second_len], expected.as_slice());
    }

    #[test]
    fn draining_queued_datagrams_reuses_the_queue_and_keeps_slice_bases() {
        let backing = bytes::Bytes::from(vec![0u8; 96]);
        let slices: Vec<bytes::Bytes> = [0..16, 16..48, 48..96]
            .into_iter()
            .map(|range| backing.slice(range))
            .collect();
        let expected: Vec<*const u8> = slices.iter().map(|datagram| datagram.as_ptr()).collect();
        let mut queued: std::collections::VecDeque<bytes::Bytes> = slices.into_iter().collect();
        let mut out = Vec::new();
        let ((), first) = ferrox_core::alloc_count::measure(|| {
            drain_queued_datagrams(&mut out, || queued.pop_front());
        });
        assert_eq!(out.len(), 3);
        assert_eq!(
            out.iter()
                .map(|datagram| datagram.as_ptr())
                .collect::<Vec<_>>(),
            expected,
            "draining copied the datagram bytes"
        );
        assert_eq!(first.allocs, 1, "only the reused Vec grows: {first:?}");
        let capacity = out.capacity();
        let base = out.as_ptr();
        let again: Vec<bytes::Bytes> = (0..2).map(|at| backing.slice(at..at + 8)).collect();
        let expected_again: Vec<*const u8> =
            again.iter().map(|datagram| datagram.as_ptr()).collect();
        queued.extend(again);
        let ((), second) = ferrox_core::alloc_count::measure(|| {
            drain_queued_datagrams(&mut out, || queued.pop_front());
        });
        assert_eq!(out.len(), 2);
        assert_eq!(
            out.iter()
                .map(|datagram| datagram.as_ptr())
                .collect::<Vec<_>>(),
            expected_again
        );
        assert_eq!(second.allocs, 0, "a reused queue allocated: {second:?}");
        assert_eq!(out.capacity(), capacity, "the queue grew on reuse");
        assert_eq!(out.as_ptr(), base, "the queue moved on reuse");
    }

    #[inline(never)]
    fn v3_payload_vec_probe(id: &[u8; 16], payload: &[u8], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let encoded = encode_v3_payload_vec_old(id, payload);
            total = total.wrapping_add(std::hint::black_box(encoded.as_slice()).len());
        }
        total
    }

    #[inline(never)]
    fn v3_payload_stack_probe(
        id: &[u8; 16],
        payload: &[u8],
        frame: &mut [u8],
        rounds: usize,
    ) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let encoded =
                ferrox_core::cloudflared::encode_datagram_v3_payload_into(id, payload, frame)
                    .expect("frame has room");
            total = total.wrapping_add(std::hint::black_box(encoded).len());
        }
        total
    }

    #[test]
    fn the_stack_v3_payload_skips_the_heap_frame() {
        let id = [0x5au8; 16];
        let payload = vec![0xa5u8; 1280];
        let mut frame = [0u8; DATAGRAM_V3_PAYLOAD_PREFIX + DATAGRAM_V3_MAX_PAYLOAD];
        let (old_total, old_counts) =
            ferrox_core::alloc_count::measure(|| v3_payload_vec_probe(&id, &payload, 64));
        let (new_total, new_counts) = ferrox_core::alloc_count::measure(|| {
            v3_payload_stack_probe(&id, &payload, &mut frame, 64)
        });
        assert_eq!(old_total, new_total);
        assert!(
            old_counts.allocs >= 64,
            "the old probe allocated: {old_counts:?}"
        );
        assert_eq!(
            new_counts.allocs, 0,
            "the stack probe allocated: {new_counts:?}"
        );
    }

    #[inline(never)]
    fn datagram_drain_copy_probe(backing: &bytes::Bytes, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let mut buf = vec![0u8; 65535];
            let mut out = Vec::new();
            for range in [0..16, 16..48, 48..96] {
                let part = &backing[range];
                buf[..part.len()].copy_from_slice(part);
                out.push(buf[..part.len()].to_vec());
                total = total.wrapping_add(part.len());
            }
            std::hint::black_box(&out);
        }
        total
    }

    #[inline(never)]
    fn datagram_drain_move_probe(backing: &bytes::Bytes, rounds: usize) -> usize {
        let mut total = 0usize;
        let mut queued = std::collections::VecDeque::new();
        let mut out = Vec::new();
        for _ in 0..rounds {
            for range in [0..16, 16..48, 48..96] {
                queued.push_back(backing.slice(range));
            }
            drain_queued_datagrams(&mut out, || queued.pop_front());
            for datagram in &out {
                total = total.wrapping_add(datagram.len());
            }
        }
        total
    }

    #[test]
    fn the_datagram_queue_drain_moves_bytes_instead_of_copying_them() {
        let backing = bytes::Bytes::from(vec![0u8; 96]);
        assert_eq!(
            datagram_drain_copy_probe(&backing, 64),
            datagram_drain_move_probe(&backing, 64)
        );
    }
}

#[cfg(test)]
mod pem_cost {
    const BEGIN: &[u8] = b"-----BEGIN CERTIFICATE-----";
    const END: &[u8] = b"-----END CERTIFICATE-----";

    fn needle_old(haystack: &[u8], needle: &[u8]) -> Option<usize> {
        haystack
            .windows(needle.len())
            .position(|window| window == needle)
    }

    #[inline(never)]
    fn pem_old(pem: &[u8], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let mut rest = std::hint::black_box(pem);
            while let Some(start) = needle_old(rest, BEGIN) {
                let after = &rest[start + BEGIN.len()..];
                let Some(end) = needle_old(after, END) else {
                    break;
                };
                total = total.wrapping_add(start + end);
                rest = &after[end + END.len()..];
            }
        }
        total
    }

    #[inline(never)]
    fn pem_new(pem: &[u8], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let mut rest = std::hint::black_box(pem);
            while let Some(start) = ferrox_core::foxy::bytes_in(rest, 0, BEGIN) {
                let after = &rest[start + BEGIN.len()..];
                let Some(end) = ferrox_core::foxy::bytes_in(after, 0, END) else {
                    break;
                };
                total = total.wrapping_add(start + end);
                rest = &after[end + END.len()..];
            }
        }
        total
    }

    #[test]
    fn the_pem_needle_scan_costs_the_word_scan() {
        let pem = super::CLOUDFLARE_CA_PEM;
        assert_eq!(pem_old(pem, 2), pem_new(pem, 2));
        for length in 0..pem.len().min(200) {
            assert_eq!(pem_old(&pem[..length], 1), pem_new(&pem[..length], 1));
        }
        assert_eq!(pem_old(pem, 16), pem_new(pem, 16));
    }
}

#[cfg(test)]
mod socks_host_cost {
    use super::host_string;

    const HOST: &str = "a-long-subdomain-for-a-socks-destination.example.com";

    fn old_host(host: Vec<u8>) -> String {
        String::from_utf8_lossy(&host).into_owned()
    }

    #[inline(never)]
    fn host_fast(rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let host = std::hint::black_box(HOST.as_bytes().to_vec());
            total = total.wrapping_add(host_string(host).len());
        }
        total
    }

    #[inline(never)]
    fn host_old(rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let host = std::hint::black_box(HOST.as_bytes().to_vec());
            total = total.wrapping_add(old_host(host).len());
        }
        total
    }

    #[test]
    fn the_socks_host_costs_one_buffer() {
        assert_eq!(host_fast(4), host_old(4));
        let want = old_host(HOST.as_bytes().to_vec());
        let (host, counts) =
            ferrox_core::alloc_count::measure(|| host_string(HOST.as_bytes().to_vec()));
        assert_eq!(host, want);
        assert_eq!(
            counts.allocs, 1,
            "only the caller's buffer is allocated; it moves into the host string: {counts:?}"
        );
        assert_eq!(
            host.capacity(),
            HOST.len(),
            "the input-sized buffer is kept"
        );
        let (_, old_counts) =
            ferrox_core::alloc_count::measure(|| old_host(HOST.as_bytes().to_vec()));
        assert_eq!(
            old_counts.allocs, 2,
            "the old lossy copy allocated twice: {old_counts:?}"
        );
        for value in [
            b"".as_slice(),
            b"plain.example",
            b"\xFF",
            b"host\xE2\x82\xAC",
            b"broken\xE2\x82",
        ] {
            let value = value.to_vec();
            assert_eq!(host_string(value.clone()), old_host(value));
        }
    }
}
