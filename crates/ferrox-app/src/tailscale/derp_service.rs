//! Embedded Tailscale DERP relay service.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, ToSocketAddrs as _, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{RecvTimeoutError, SyncSender, sync_channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ferrox_core::tls::TlsProvider as _;
use x25519_dalek::{PublicKey, StaticSecret};

use crate::conn::Connection;
use crate::json::Json;
use crate::proxy::FrameWrite;
use crate::psiphon_box::CryptoBox;
use crate::ws::WsWriter;
use crate::xhttp_h2::{self, H2Conn, H2Service};

use super::control::{self, PrefixReader};
use super::derp::{
    DERP_MAGIC, DerpClient, DerpEvent, FRAME_CLIENT_INFO, FRAME_CLOSE_PEER, FRAME_FORWARD_PACKET,
    FRAME_KEEP_ALIVE, FRAME_PEER_GONE, FRAME_PEER_PRESENT, FRAME_PING, FRAME_PONG,
    FRAME_RECV_PACKET, FRAME_SEND_PACKET, FRAME_SERVER_INFO, FRAME_SERVER_KEY, FRAME_WATCH_CONNS,
    FrameRead, MAX_PACKET_SIZE, PROTOCOL_VERSION, RELAY_DEPTH, encode_frame, parse_public,
    read_frame, write_frame,
};
use super::keys::KeyPair;
use super::stun;

const MAX_CLIENT_INFO: usize = 256 << 10;
const KEEPALIVE: Duration = Duration::from_secs(60);
const READ_WINDOW: Duration = Duration::from_secs(30);
const WRITE_TIMEOUT: Duration = Duration::from_secs(2);
const HOME_PAGE: &str = "<!doctype html><html><body><h1>DERP</h1><p>This is a Tailscale DERP server.</p></body></html>\n";

static NEXT_CLIENT: AtomicU64 = AtomicU64::new(1);

#[derive(Clone)]
struct MeshTarget {
    server: String,
    port: u16,
    host: String,
    tls: Option<Arc<ferrox_core::tls::TlsConfig>>,
}

enum Home {
    Page,
    Blank,
    Redirect(String),
}

struct ServiceConfig {
    listen: String,
    port: u16,
    tls: Arc<ferrox_core::tls::TlsServerConfig>,
    key: KeyPair,
    stun: Option<(String, u16)>,
    home: Home,
    mesh_key: Option<[u8; 32]>,
    mesh_with: Vec<MeshTarget>,
    verify_keys: Vec<[u8; 32]>,
    verify_urls: Vec<VerifyUrl>,
    verify_endpoints: Vec<String>,
    state: Mutex<State>,
}

struct VerifyUrl {
    url: crate::conn::HttpUrl,
    tls: Option<Arc<ferrox_core::tls::TlsConfig>>,
    headers: Vec<(String, String)>,
    connect_timeout: Duration,
    timeout: Duration,
    source4: Option<IpAddr>,
    source6: Option<IpAddr>,
    sockopts: Option<crate::sockopt::SocketOptions>,
    fast: bool,
    detour: Option<String>,
    http10: bool,
    route: Option<Arc<crate::proxy::RouteShared>>,
}

#[derive(Clone)]
struct ClientEntry {
    id: u64,
    sender: SyncSender<Vec<u8>>,
    addr: SocketAddr,
    flags: u8,
    watching: bool,
    close: Arc<AtomicBool>,
}

#[derive(Clone)]
struct Forwarder {
    id: u64,
    sender: SyncSender<MeshCommand>,
}

enum MeshCommand {
    Forward {
        src: [u8; 32],
        dst: [u8; 32],
        payload: Vec<u8>,
    },
}

#[derive(Default)]
struct State {
    clients: HashMap<[u8; 32], ClientEntry>,
    forwarders: HashMap<[u8; 32], Vec<Forwarder>>,
    sent: HashMap<[u8; 32], HashSet<u64>>,
}

struct ClientAuth {
    key: [u8; 32],
    flags: u8,
    can_mesh: bool,
}

struct HttpRequest {
    method: String,
    path: String,
    query: String,
    headers: Vec<(String, String)>,
    head: Vec<u8>,
    rest: Vec<u8>,
}

impl HttpRequest {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

fn service_str<'a>(value: &'a Json, key: &str) -> Result<Option<&'a str>, String> {
    match value.get(key) {
        None | Some(Json::Null) => Ok(None),
        Some(Json::Str(text)) => Ok(Some(text)),
        Some(_) => Err(format!("derp service: `{key}` is not a string")),
    }
}

fn service_port(value: &Json, key: &str) -> Result<Option<u16>, String> {
    match value.get(key) {
        None | Some(Json::Null) => Ok(None),
        Some(item) => item
            .as_port()
            .map(Some)
            .ok_or_else(|| format!("derp service: `{key}` is not a port")),
    }
}

fn service_list(value: &Json, key: &str) -> Result<Vec<String>, String> {
    match value.get(key) {
        None | Some(Json::Null) => Ok(Vec::new()),
        Some(Json::Str(text)) => Ok(vec![text.clone()]),
        Some(Json::Arr(items)) => items
            .iter()
            .map(|item| {
                item.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| format!("derp service: `{key}` is not a string"))
            })
            .collect(),
        Some(_) => Err(format!("derp service: `{key}` is not a string or array")),
    }
}

fn decode_hex64(text: &str, what: &str) -> Result<[u8; 32], String> {
    let text = text.trim();
    let bytes = text.as_bytes();
    if bytes.len() != 64 {
        return Err(format!(
            "derp service: {what} must contain exactly 64 hex digits"
        ));
    }
    let mut out = [0u8; 32];
    for (at, pair) in bytes.as_chunks::<2>().0.iter().enumerate() {
        let nibble = |byte: u8| match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            b'A'..=b'F' => Some(byte - b'A' + 10),
            _ => None,
        };
        let high =
            nibble(pair[0]).ok_or_else(|| format!("derp service: {what} is not hexadecimal"))?;
        let low =
            nibble(pair[1]).ok_or_else(|| format!("derp service: {what} is not hexadecimal"))?;
        out[at] = (high << 4) | low;
    }
    Ok(out)
}

fn constant_time_eq(left: &[u8; 32], right: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right) {
        diff |= a ^ b;
    }
    diff == 0
}

fn hex32(key: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &byte in key {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

fn decode_verify_key(text: &str) -> Result<[u8; 32], String> {
    let text = text.trim();
    let raw = text
        .strip_prefix("nodekey:")
        .or_else(|| text.strip_prefix("pubkey:"))
        .unwrap_or(text);
    if raw.len() == 64 && raw.as_bytes().iter().all(u8::is_ascii_hexdigit) {
        return decode_hex64(raw, "verify_client_key");
    }
    let decoded = ferrox_core::b64::decode(raw.as_bytes()).ok_or_else(|| {
        "derp service: verify_client_key is not base64 or 64 hex digits".to_owned()
    })?;
    decoded
        .try_into()
        .map_err(|_| "derp service: verify_client_key must decode to exactly 32 bytes".to_owned())
}

#[allow(clippy::too_many_lines, clippy::cast_precision_loss)]
fn parse_verify_urls(
    service: &Json,
    route: Option<&Arc<crate::proxy::RouteShared>>,
) -> Result<Vec<VerifyUrl>, String> {
    let Some(value) = service.get("verify_client_url") else {
        return Ok(Vec::new());
    };
    if matches!(value, Json::Null) {
        return Ok(Vec::new());
    }
    let items: Vec<&Json> = match value {
        Json::Str(_) | Json::Obj(_) => vec![value],
        Json::Arr(items) => items.iter().collect(),
        _ => {
            return Err(
                "derp service: `verify_client_url` is not a string, object or array".to_owned(),
            );
        }
    };
    let mut urls = Vec::with_capacity(items.len());
    for item in items {
        let (text, tls, object): (String, Option<&Json>, Option<&Json>) = match item {
            Json::Str(text) if !text.is_empty() => (text.clone(), None, None),
            Json::Str(_) => continue,
            Json::Obj(_) => {
                let text = service_str(item, "url")?
                    .filter(|text| !text.is_empty())
                    .ok_or_else(|| "derp service: verify_client_url object needs `url`".to_owned())?
                    .to_owned();
                let tls = match item.get("tls") {
                    Some(tls) if tls.get("enabled").and_then(Json::as_bool).unwrap_or(false) => {
                        Some(tls)
                    }
                    _ => None,
                };
                (text, tls, Some(item))
            }
            _ => {
                return Err(
                    "derp service: verify_client_url entry is not a string or object".to_owned(),
                );
            }
        };
        let url = crate::conn::HttpUrl::parse(&text)
            .map_err(|error| format!("derp service: verify_client_url `{text}`: {error}"))?;
        let tls = match tls {
            Some(tls) if url.tls => Some(client_tls(tls, &url.host)?),
            _ => None,
        };
        let mut headers = Vec::new();
        let mut connect_timeout = Duration::from_secs(5);
        let mut timeout = Duration::from_secs(5);
        let mut source4 = None;
        let mut source6 = None;
        let mut sockopts = None;
        let mut fast = false;
        let mut detour = None;
        let mut http10 = false;
        if let Some(object) = object {
            if let Some(headers_node) = object.get("headers") {
                match headers_node {
                    Json::Null => {}
                    Json::Obj(entries) => {
                        for (name, value) in entries {
                            let value = value.as_str().ok_or_else(|| {
                                format!("derp service: verify_client_url headers[{name}] is not a string")
                            })?;
                            if name.contains('\r')
                                || name.contains('\n')
                                || name.contains(':')
                                || value.contains('\r')
                                || value.contains('\n')
                            {
                                return Err("derp service: verify_client_url header has a newline"
                                    .to_owned());
                            }
                            headers.push((name.clone(), value.to_owned()));
                        }
                    }
                    _ => {
                        return Err(
                            "derp service: verify_client_url `headers` is not an object".to_owned()
                        );
                    }
                }
            }
            for (key, slot) in [
                ("connect_timeout", &mut connect_timeout),
                ("timeout", &mut timeout),
            ] {
                if let Some(node) = object.get(key) {
                    if matches!(node, Json::Null) {
                        continue;
                    }
                    let millis = crate::config::duration_ms(node).ok_or_else(|| {
                        format!("derp service: verify_client_url `{key}` is not a duration")
                    })?;
                    if millis > 0 {
                        *slot = Duration::from_millis(millis);
                    }
                }
            }
            let parse_bind = |key: &str| -> Result<Option<IpAddr>, String> {
                match object.get(key) {
                    None | Some(Json::Null) => Ok(None),
                    Some(Json::Str(text)) if text.is_empty() => Ok(None),
                    Some(Json::Str(text)) => text.parse::<IpAddr>().map(Some).map_err(|_| {
                        format!("derp service: verify_client_url `{key}` is not an IP address")
                    }),
                    Some(_) => Err(format!(
                        "derp service: verify_client_url `{key}` is not a string"
                    )),
                }
            };
            source4 = parse_bind("inet4_bind_address")?;
            source6 = parse_bind("inet6_bind_address")?;
            let mut options = Vec::new();
            if let Some(interface) =
                service_str(object, "bind_interface")?.filter(|name| !name.is_empty())
            {
                options.push(("interface".to_owned(), Json::Str(interface.to_owned())));
            }
            if let Some(mark) = object.get("routing_mark").and_then(Json::as_i64)
                && mark != 0
            {
                options.push(("mark".to_owned(), Json::Num(mark as f64)));
            }
            if let Some(flag) = object.get("tcp_fast_open").and_then(Json::as_bool) {
                options.push(("tcpFastOpen".to_owned(), Json::Bool(flag)));
                fast = flag;
            }
            if let Some(flag) = object.get("tcp_multi_path").and_then(Json::as_bool) {
                options.push(("tcpMptcp".to_owned(), Json::Bool(flag)));
            }
            if let Some(node) = object.get("keep_alive")
                && !matches!(node, Json::Null)
            {
                let millis = crate::config::duration_ms(node).ok_or_else(|| {
                    "derp service: verify_client_url `keep_alive` is not a duration".to_owned()
                })?;
                if millis > 0 {
                    options.push((
                        "tcpKeepAliveIdle".to_owned(),
                        Json::Num((millis / 1000).max(1) as f64),
                    ));
                }
            }
            if !options.is_empty() {
                let node = Json::Obj(options);
                sockopts = crate::sockopt::parse_outbound(Some(&node))
                    .map_err(|error| format!("derp service: verify_client_url: {error}"))?;
            }
            if let Some(tag) = service_str(object, "detour")?.filter(|tag| !tag.is_empty()) {
                if route.is_none() {
                    return Err(format!(
                        "derp service: verify_client_url detour `{tag}` needs routing"
                    ));
                }
                detour = Some(tag.to_owned());
            }
            if let Some(version) = service_str(object, "version")?.filter(|v| !v.is_empty()) {
                match version {
                    "1.1" => {}
                    "1.0" => http10 = true,
                    other => {
                        return Err(format!(
                            "derp service: verify_client_url HTTP version `{other}` is not supported"
                        ));
                    }
                }
            }
        }
        urls.push(VerifyUrl {
            url,
            tls,
            headers,
            connect_timeout,
            timeout,
            source4,
            source6,
            sockopts,
            fast,
            detour,
            http10,
            route: route.cloned(),
        });
    }
    Ok(urls)
}

fn tls_identity(service: &Json) -> Result<Arc<ferrox_core::tls::TlsServerConfig>, String> {
    let tls = service
        .get("tls")
        .ok_or_else(|| "derp service: TLS is required for a DERP server".to_owned())?;
    if !tls.get("enabled").and_then(Json::as_bool).unwrap_or(false) {
        return Err("derp service: TLS is required for a DERP server".to_owned());
    }
    let cert_path = service_str(tls, "certificate_path")?.filter(|path| !path.is_empty());
    let key_path = service_str(tls, "key_path")?.filter(|path| !path.is_empty());
    let cert_inline = service_list(tls, "certificate")?;
    let key_inline = service_list(tls, "key")?;
    let mut entry = Vec::new();
    if let Some(path) = cert_path {
        entry.push(("certificateFile".to_owned(), Json::Str(path.to_owned())));
    } else if !cert_inline.is_empty() {
        entry.push((
            "certificate".to_owned(),
            Json::Arr(cert_inline.into_iter().map(Json::Str).collect()),
        ));
    } else {
        return Err("derp service: tls.certificate_path or tls.certificate is required".to_owned());
    }
    if let Some(path) = key_path {
        entry.push(("keyFile".to_owned(), Json::Str(path.to_owned())));
    } else if !key_inline.is_empty() {
        entry.push((
            "key".to_owned(),
            Json::Arr(key_inline.into_iter().map(Json::Str).collect()),
        ));
    } else {
        return Err("derp service: tls.key_path or tls.key is required".to_owned());
    }
    let mut settings = vec![
        ("certificates".to_owned(), Json::Arr(vec![Json::Obj(entry)])),
        (
            "alpn".to_owned(),
            Json::Arr(vec![
                Json::Str("h2".to_owned()),
                Json::Str("http/1.1".to_owned()),
            ]),
        ),
    ];
    if let Some(min) = service_str(tls, "min_version")? {
        settings.push(("minVersion".to_owned(), Json::Str(min.to_owned())));
    }
    if let Some(max) = service_str(tls, "max_version")? {
        settings.push(("maxVersion".to_owned(), Json::Str(max.to_owned())));
    }
    let stream = Json::Obj(vec![
        ("security".to_owned(), Json::Str("tls".to_owned())),
        ("tlsSettings".to_owned(), Json::Obj(settings)),
    ]);
    crate::config::tls_identity_from_settings(&stream)
        .ok_or_else(|| "derp service: TLS identity is invalid".to_owned())
}

fn decode_private(value: &str) -> Result<KeyPair, String> {
    let hex = value.strip_prefix("privkey:").unwrap_or(value);
    decode_hex64(hex, "private key").map(KeyPair::from_private)
}

fn encode_private(key: &KeyPair) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &byte in &key.private {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    format!("privkey:{out}")
}

fn load_key(service: &Json, test: bool) -> Result<KeyPair, String> {
    if let Some(text) = service_str(service, "private_key")?.filter(|text| !text.is_empty()) {
        return decode_private(text);
    }
    let path = service_str(service, "config_path")?
        .filter(|path| !path.is_empty())
        .ok_or_else(|| "derp service: missing config_path".to_owned())?;
    match std::fs::read_to_string(path) {
        Ok(raw) => {
            let value = crate::json::parse_expanded(&raw, false)
                .map_err(|error| format!("derp service: config_path: {error}"))?;
            let key_text = value
                .get("PrivateKey")
                .or_else(|| value.get("private_key"))
                .and_then(Json::as_str)
                .ok_or_else(|| "derp service: config_path has no PrivateKey".to_owned())?;
            decode_private(key_text)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let key = KeyPair::random()?;
            if !test {
                if let Some(parent) = std::path::Path::new(path).parent()
                    && !parent.as_os_str().is_empty()
                {
                    std::fs::create_dir_all(parent).map_err(|error| {
                        format!("derp service: create config directory: {error}")
                    })?;
                }
                let body = format!("{{\"PrivateKey\":\"{}\"}}\n", encode_private(&key));
                std::fs::write(path, body)
                    .map_err(|error| format!("derp service: write config_path: {error}"))?;
            }
            Ok(key)
        }
        Err(error) => Err(format!("derp service: read config_path: {error}")),
    }
}

fn parse_listen(value: Option<&Json>) -> Result<String, String> {
    match value {
        None | Some(Json::Null) => Ok("::".to_owned()),
        Some(Json::Str(text)) if text.is_empty() => Ok("::".to_owned()),
        Some(Json::Str(text)) => Ok(text.clone()),
        Some(Json::Arr(items)) => items
            .iter()
            .find_map(Json::as_str)
            .map(str::to_owned)
            .ok_or_else(|| "derp service: listen is not a string".to_owned()),
        Some(_) => Err("derp service: listen is not a string".to_owned()),
    }
}

fn host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn parse_home(service: &Json) -> Result<Home, String> {
    match service_str(service, "home")? {
        None | Some("") => Ok(Home::Page),
        Some("blank") => Ok(Home::Blank),
        Some(url) if url.starts_with("http://") || url.starts_with("https://") => {
            Ok(Home::Redirect(url.to_owned()))
        }
        Some(_) => Err("derp service: invalid home value".to_owned()),
    }
}

fn add_certificates(text: &str, roots: &mut Vec<Vec<u8>>) -> Result<(), String> {
    let bytes = if text.contains("BEGIN CERTIFICATE") {
        text.as_bytes().to_vec()
    } else {
        std::fs::read(text)
            .map_err(|error| format!("derp service: read TLS certificate `{text}`: {error}"))?
    };
    let parsed = crate::quic::parse_ca_pem(&bytes);
    if parsed.is_empty() {
        return Err(format!(
            "derp service: TLS certificate `{text}` contains no certificate"
        ));
    }
    roots.extend(parsed);
    Ok(())
}

fn client_tls(tls: &Json, hostname: &str) -> Result<Arc<ferrox_core::tls::TlsConfig>, String> {
    let server_name = service_str(tls, "server_name")?
        .or(service_str(tls, "serverName")?)
        .filter(|name| !name.is_empty())
        .unwrap_or(hostname)
        .to_owned();
    let insecure = tls.get("insecure").and_then(Json::as_bool).unwrap_or(false)
        || tls
            .get("allowInsecure")
            .and_then(Json::as_bool)
            .unwrap_or(false);
    let disable_system_root = tls
        .get("disable_system_root")
        .and_then(Json::as_bool)
        .unwrap_or(false);
    let mut named = Vec::new();
    for path in service_list(tls, "certificate_path")? {
        if !path.is_empty() {
            add_certificates(&path, &mut named)?;
        }
    }
    match tls.get("certificate") {
        None | Some(Json::Null) => {}
        Some(Json::Str(text)) if !text.is_empty() => add_certificates(text, &mut named)?,
        Some(Json::Arr(items)) => {
            for item in items {
                let text = item
                    .as_str()
                    .ok_or_else(|| "derp service: tls.certificate is not a string".to_owned())?;
                if !text.is_empty() {
                    add_certificates(text, &mut named)?;
                }
            }
        }
        Some(_) => {
            return Err("derp service: tls.certificate is not a string or array".to_owned());
        }
    }
    let mut roots = Vec::new();
    if !insecure && !disable_system_root {
        roots.extend(crate::quic::system_roots().iter().cloned());
    }
    roots.extend(named);
    Ok(Arc::new(ferrox_core::tls::TlsConfig {
        server_name,
        roots: roots.into(),
        alpn: Arc::from(vec![b"http/1.1".to_vec()]),
        insecure,
        ..Default::default()
    }))
}

fn parse_mesh_with(service: &Json) -> Result<Vec<MeshTarget>, String> {
    let value = match service.get("mesh_with") {
        None | Some(Json::Null) => return Ok(Vec::new()),
        Some(value) => value,
    };
    let items: Vec<&Json> = match value {
        Json::Arr(items) => items.iter().collect(),
        Json::Obj(_) => vec![value],
        _ => return Err("derp service: mesh_with is not an object or array".to_owned()),
    };
    let mut targets = Vec::with_capacity(items.len());
    for item in items {
        if !matches!(item, Json::Obj(_)) {
            return Err("derp service: mesh_with entry is not an object".to_owned());
        }
        let server = service_str(item, "server")?
            .filter(|text| !text.is_empty())
            .ok_or_else(|| "derp service: mesh_with entry needs a server".to_owned())?
            .to_owned();
        let port = service_port(item, "server_port")?.unwrap_or(443);
        let host = service_str(item, "host")?
            .filter(|text| !text.is_empty())
            .unwrap_or(&server)
            .to_owned();
        let tls = match item.get("tls") {
            Some(tls) if tls.get("enabled").and_then(Json::as_bool).unwrap_or(false) => {
                Some(client_tls(tls, &host)?)
            }
            _ => None,
        };
        targets.push(MeshTarget {
            server,
            port,
            host,
            tls,
        });
    }
    Ok(targets)
}

fn parse_service(
    root: Option<&Json>,
    service: &Json,
    route: Option<&Arc<crate::proxy::RouteShared>>,
    test: bool,
) -> Result<ServiceConfig, String> {
    let listen = parse_listen(service.get("listen"))?;
    let port = service_port(service, "listen_port")?.unwrap_or(443);
    let tls = tls_identity(service)?;
    let key = load_key(service, test)?;
    let stun = match service.get("stun") {
        None | Some(Json::Null) => None,
        Some(value) => {
            if let Some(port) = value.as_port() {
                Some(("::".to_owned(), port))
            } else if value
                .get("enabled")
                .and_then(Json::as_bool)
                .unwrap_or(false)
            {
                let host = parse_listen(value.get("listen"))?;
                let port = service_port(value, "listen_port")?.unwrap_or(3478);
                Some((host, port))
            } else {
                None
            }
        }
    };
    let home = parse_home(service)?;
    let mesh_key =
        if let Some(text) = service_str(service, "mesh_psk")?.filter(|text| !text.is_empty()) {
            Some(decode_hex64(text, "mesh_psk")?)
        } else if let Some(path) =
            service_str(service, "mesh_psk_file")?.filter(|text| !text.is_empty())
        {
            let raw = std::fs::read_to_string(path)
                .map_err(|error| format!("derp service: read mesh_psk_file: {error}"))?;
            Some(decode_hex64(&raw, "mesh_psk_file")?)
        } else {
            None
        };
    let mesh_with = parse_mesh_with(service)?;
    if !mesh_with.is_empty() && mesh_key.is_none() {
        return Err("derp service: mesh_with requires mesh_psk".to_owned());
    }
    let mut verify_keys = service_list(service, "verify_client_key")?
        .into_iter()
        .filter(|text| !text.trim().is_empty())
        .map(|text| decode_verify_key(&text))
        .collect::<Result<Vec<_>, _>>()?;
    let verify_urls = parse_verify_urls(service, route)?;
    let verify_endpoints = service_list(service, "verify_client_endpoint")?
        .into_iter()
        .filter(|tag| !tag.trim().is_empty())
        .collect();
    let verify_inbounds: Vec<String> = service_list(service, "verify_client_inbound")?
        .into_iter()
        .filter(|tag| !tag.trim().is_empty())
        .collect();
    for tag in &verify_inbounds {
        let inbounds = root
            .and_then(|root| root.get("inbounds"))
            .and_then(Json::as_arr)
            .unwrap_or(&[]);
        let Some(inbound) = inbounds
            .iter()
            .find(|inbound| inbound.get("tag").and_then(Json::as_str) == Some(tag.as_str()))
        else {
            return Err(format!("verify_client_inbound: inbound not found: {tag}"));
        };
        let protocol = inbound
            .get("protocol")
            .and_then(Json::as_str)
            .unwrap_or_default();
        if !protocol.eq_ignore_ascii_case("tailcat") {
            return Err(format!(
                "verify_client_inbound: inbound is not Tailcat: {tag}"
            ));
        }
        let settings = inbound.get("settings").unwrap_or(inbound);
        let (public, users) = super::tailcat::inbound_public_keys(settings)
            .map_err(|error| format!("verify_client_inbound `{tag}`: {error}"))?;
        if users.is_empty() {
            return Err(format!(
                "verify_client_inbound: inbound has no users: {tag}"
            ));
        }
        verify_keys.push(public);
        verify_keys.extend(users);
    }
    Ok(ServiceConfig {
        listen,
        port,
        tls,
        key,
        stun,
        home,
        mesh_key,
        mesh_with,
        verify_keys,
        verify_urls,
        verify_endpoints,
        state: Mutex::new(State::default()),
    })
}

pub(crate) fn serve(
    root: Option<&Json>,
    service: &Json,
    route: Option<&Arc<crate::proxy::RouteShared>>,
    test: bool,
) -> Result<(), String> {
    let config = Arc::new(parse_service(root, service, route, test)?);
    if test {
        return Ok(());
    }
    for tag in &config.verify_endpoints {
        if super::registered(tag).is_none() {
            return Err(format!(
                "derp service: verify_client_endpoint: endpoint not found: {tag}"
            ));
        }
    }
    let address = host_port(&config.listen, config.port);
    let listener = crate::sockopt::bind_tcp_address(&address, false, false)
        .map_err(|error| format!("derp service: listen {address}: {error}"))?;
    if let Some((host, port)) = &config.stun {
        let address = host_port(host, *port);
        let socket = address
            .to_socket_addrs()
            .map_err(|error| format!("derp service: resolve STUN {address}: {error}"))?
            .next()
            .ok_or_else(|| format!("derp service: STUN {address} resolves to nothing"))?;
        let socket = UdpSocket::bind(socket)
            .map_err(|error| format!("derp service: bind STUN {address}: {error}"))?;
        std::thread::Builder::new()
            .name("ferrox-derp-stun".to_owned())
            .spawn(move || serve_stun(socket))
            .map_err(|error| format!("derp service: start STUN: {error}"))?;
    }
    if let Some(mesh_key) = config.mesh_key {
        for target in &config.mesh_with {
            let config = Arc::clone(&config);
            let target = target.clone();
            std::thread::Builder::new()
                .name("ferrox-derp-mesh".to_owned())
                .spawn(move || mesh_client_loop(config, target, mesh_key))
                .map_err(|error| format!("derp service: start mesh client: {error}"))?;
        }
    }
    std::thread::Builder::new()
        .name("ferrox-derp-service".to_owned())
        .spawn(move || accept_loop(listener, config))
        .map_err(|error| format!("derp service: start listener: {error}"))?;
    Ok(())
}

#[allow(clippy::needless_pass_by_value)]
fn serve_stun(socket: UdpSocket) {
    let mut buffer = [0u8; 2048];
    loop {
        let Ok((length, peer)) = socket.recv_from(&mut buffer) else {
            return;
        };
        if let Some(reply) = stun::binding_reply(&buffer[..length], peer) {
            let _ = socket.send_to(&reply, peer);
        }
    }
}

#[allow(clippy::needless_pass_by_value)]
fn accept_loop(listener: TcpListener, config: Arc<ServiceConfig>) {
    for incoming in listener.incoming() {
        let Ok(stream) = incoming else {
            continue;
        };
        let _ = stream.set_nodelay(true);
        let peer = stream
            .peer_addr()
            .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)));
        let config = Arc::clone(&config);
        let _ = std::thread::Builder::new()
            .name("ferrox-derp-conn".to_owned())
            .spawn(move || {
                if let Err(error) = serve_connection(stream, peer, &config) {
                    eprintln!("derp service: {error}");
                }
            });
    }
}

fn read_request<R: Read + ?Sized>(
    reader: &mut R,
    deadline: Instant,
) -> Result<HttpRequest, String> {
    const MAX_HEAD: usize = 32 << 10;
    let mut bytes = Vec::with_capacity(512);
    let mut chunk = [0u8; 512];
    let end = loop {
        if let Some(at) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
            break at;
        }
        if bytes.len() >= MAX_HEAD {
            return Err("HTTP request head is too long".to_owned());
        }
        match reader.read(&mut chunk) {
            Ok(0) => return Err("HTTP request ended before its head".to_owned()),
            Ok(count) => bytes.extend_from_slice(&chunk[..count]),
            Err(error) if control::is_retryable(&error) => {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Err("HTTP request head timed out".to_owned());
                }
                std::thread::sleep(left.min(crate::budgets::RELAY_POLL));
            }
            Err(error) => return Err(format!("HTTP request head: {error}")),
        }
    };
    let at = end + 4;
    let head = bytes[..at].to_vec();
    let rest = bytes[at..].to_vec();
    let text = std::str::from_utf8(&bytes[..end])
        .map_err(|_| "HTTP request head is not utf-8".to_owned())?;
    let mut lines = text.split("\r\n");
    let request = lines.next().unwrap_or_default();
    let mut parts = request.split_whitespace();
    let method = parts.next().unwrap_or_default().to_owned();
    let target = parts.next().unwrap_or_default();
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let mut headers = Vec::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_owned(), value.trim().to_owned()));
        }
    }
    Ok(HttpRequest {
        method,
        path: path.to_owned(),
        query: query.to_owned(),
        headers,
        head,
        rest,
    })
}

fn write_raw<W: FrameWrite + ?Sized>(writer: &mut W, bytes: &[u8]) -> Result<(), String> {
    writer.arm_write(WRITE_TIMEOUT);
    writer
        .write_all(bytes)
        .map_err(|error| format!("DERP write: {error}"))?;
    writer
        .flush()
        .map_err(|error| format!("DERP flush: {error}"))
}

struct HttpReply {
    status: &'static str,
    content_type: Option<&'static str>,
    extra: Vec<(&'static str, String)>,
    body: String,
    head_only: bool,
}

impl HttpReply {
    fn text(status: &'static str, body: &str) -> Self {
        Self {
            status,
            content_type: Some("text/plain; charset=utf-8"),
            extra: Vec::new(),
            body: body.to_owned(),
            head_only: false,
        }
    }
}

fn write_http_reply<W: FrameWrite + ?Sized>(
    writer: &mut W,
    reply: &HttpReply,
) -> Result<(), String> {
    let mut response = format!("HTTP/1.1 {}\r\n", reply.status);
    if let Some(content_type) = reply.content_type {
        let _ = write!(response, "Content-Type: {content_type}\r\n");
    }
    for (name, value) in &reply.extra {
        let _ = write!(response, "{name}: {value}\r\n");
    }
    let _ = write!(
        response,
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        reply.body.len()
    );
    if !reply.head_only {
        response.push_str(&reply.body);
    }
    write_raw(writer, response.as_bytes())
}

fn probe_reply(method: &str) -> HttpReply {
    if method.eq_ignore_ascii_case("GET") || method.eq_ignore_ascii_case("HEAD") {
        HttpReply {
            status: "200 OK",
            content_type: None,
            extra: vec![("Access-Control-Allow-Origin", "*".to_owned())],
            body: String::new(),
            head_only: method.eq_ignore_ascii_case("HEAD"),
        }
    } else {
        HttpReply::text("405 Method Not Allowed", "bogus probe method\n")
    }
}

fn query_value(query: &str, name: &str) -> Option<String> {
    for pair in query.split('&') {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        if key == name {
            let mut out = Vec::with_capacity(value.len());
            let bytes = value.as_bytes();
            let mut at = 0;
            while at < bytes.len() {
                match bytes[at] {
                    b'%' if at + 2 < bytes.len() => {
                        let nibble = |byte: u8| match byte {
                            b'0'..=b'9' => Some(byte - b'0'),
                            b'a'..=b'f' => Some(byte - b'a' + 10),
                            b'A'..=b'F' => Some(byte - b'A' + 10),
                            _ => None,
                        };
                        if let (Some(high), Some(low)) =
                            (nibble(bytes[at + 1]), nibble(bytes[at + 2]))
                        {
                            out.push((high << 4) | low);
                            at += 3;
                            continue;
                        }
                        out.push(bytes[at]);
                        at += 1;
                    }
                    b'+' => {
                        out.push(b' ');
                        at += 1;
                    }
                    byte => {
                        out.push(byte);
                        at += 1;
                    }
                }
            }
            return Some(String::from_utf8_lossy(&out).into_owned());
        }
    }
    None
}

fn http_route(request: &HttpRequest, config: &ServiceConfig) -> HttpReply {
    let path = request.path.as_str();
    if path == "/derp/probe" || path == "/derp/latency-check" {
        return probe_reply(&request.method);
    }
    if path == "/generate_204" {
        let mut extra = vec![(
            "Cache-Control",
            "no-cache, no-store, must-revalidate, no-transform, max-age=0".to_owned(),
        )];
        if let Some(challenge) = request.header("x-tailscale-challenge")
            && challenge.len() <= 64
            && challenge.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b':')
            })
        {
            extra.push(("X-Tailscale-Response", format!("response {challenge}")));
        }
        return HttpReply {
            status: "204 No Content",
            content_type: None,
            extra,
            body: String::new(),
            head_only: false,
        };
    }
    if path == "/robots.txt" {
        return HttpReply {
            status: "200 OK",
            content_type: Some("text/plain; charset=utf-8"),
            extra: vec![("X-Content-Type-Options", "nosniff".to_owned())],
            body: "User-agent: *\nDisallow: /\n".to_owned(),
            head_only: request.method.eq_ignore_ascii_case("HEAD"),
        };
    }
    if path == "/bootstrap-dns" {
        let body = match query_value(&request.query, "q").filter(|name| !name.is_empty()) {
            None => "{}".to_owned(),
            Some(name) => {
                let mut addresses = Vec::new();
                if let Ok(found) = (name.as_str(), 0u16).to_socket_addrs() {
                    for address in found {
                        let ip = address.ip().to_string();
                        if !addresses.contains(&ip) {
                            addresses.push(ip);
                        }
                    }
                }
                let mut out = String::from("{");
                crate::json::write_string(&name, &mut out);
                out.push_str(":[");
                for (at, address) in addresses.iter().enumerate() {
                    if at > 0 {
                        out.push(',');
                    }
                    crate::json::write_string(address, &mut out);
                }
                out.push_str("]}");
                out
            }
        };
        return HttpReply {
            status: "200 OK",
            content_type: Some("application/json"),
            extra: Vec::new(),
            body,
            head_only: request.method.eq_ignore_ascii_case("HEAD"),
        };
    }
    match &config.home {
        Home::Page => HttpReply {
            status: "200 OK",
            content_type: Some("text/html; charset=utf-8"),
            extra: Vec::new(),
            body: HOME_PAGE.to_owned(),
            head_only: request.method.eq_ignore_ascii_case("HEAD"),
        },
        Home::Blank => HttpReply {
            status: "200 OK",
            content_type: Some("text/html; charset=utf-8"),
            extra: Vec::new(),
            body: String::new(),
            head_only: request.method.eq_ignore_ascii_case("HEAD"),
        },
        Home::Redirect(url) => HttpReply {
            status: "302 Found",
            content_type: Some("text/html; charset=utf-8"),
            extra: vec![("Location", url.clone())],
            body: format!("<a href=\"{url}\">Found</a>.\n\n"),
            head_only: request.method.eq_ignore_ascii_case("HEAD"),
        },
    }
}

fn write_derp_upgrade<W: FrameWrite + ?Sized>(
    writer: &mut W,
    config: &ServiceConfig,
) -> Result<(), String> {
    let public = hex32(&config.key.public);
    let response = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: DERP\r\nConnection: Upgrade\r\nDerp-Version: {PROTOCOL_VERSION}\r\nDerp-Public-Key: {public}\r\n\r\n"
    );
    write_raw(writer, response.as_bytes())
}

fn serve_http1(
    request: HttpRequest,
    reader: Box<dyn Read + Send>,
    mut writer: Box<dyn FrameWrite + Send>,
    peer: SocketAddr,
    config: &Arc<ServiceConfig>,
) -> Result<(), String> {
    if request.path == "/derp" {
        let upgrade = request
            .header("upgrade")
            .unwrap_or_default()
            .to_ascii_lowercase();
        let websocket = upgrade == "websocket"
            && request
                .header("sec-websocket-protocol")
                .is_some_and(|value| {
                    value
                        .split(',')
                        .any(|token| token.trim().eq_ignore_ascii_case("derp"))
                });
        if websocket {
            let (ws_reader, ws_writer) = crate::ws::accept_split_with_protocol_rest(
                reader,
                writer,
                &request.head,
                request.rest,
                "/derp",
                "derp",
            )
            .ok_or_else(|| "WebSocket handshake failed".to_owned())?;
            let reader: Box<dyn Read + Send> = Box::new(ws_reader);
            let writer: Box<dyn FrameWrite + Send> = Box::new(WsFrameWrite::new(ws_writer));
            return serve_session(PrefixReader::new(Vec::new(), reader), writer, peer, config);
        }
        if upgrade == "derp" || upgrade == "websocket" {
            if request.header("derp-fast-start") != Some("1") {
                write_derp_upgrade(&mut *writer, config)?;
            }
            return serve_session(
                PrefixReader::new(request.rest, reader),
                writer,
                peer,
                config,
            );
        }
        let reply = HttpReply::text("426 Upgrade Required", "DERP requires connection upgrade\n");
        write_http_reply(&mut *writer, &reply)?;
        return Ok(());
    }
    let mut reply = http_route(&request, config);
    reply.head_only = request.method.eq_ignore_ascii_case("HEAD");
    write_http_reply(&mut *writer, &reply)?;
    Ok(())
}

struct WsFrameWrite {
    inner: WsWriter,
    buffer: Vec<u8>,
}

impl WsFrameWrite {
    fn new(inner: WsWriter) -> Self {
        Self {
            inner,
            buffer: Vec::new(),
        }
    }
}

impl Write for WsFrameWrite {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.buffer.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        if self.buffer.is_empty() {
            return Ok(());
        }
        if self.inner.write_all(&self.buffer).is_ok() {
            self.buffer.clear();
            Ok(())
        } else {
            self.buffer.clear();
            Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
        }
    }
}

impl FrameWrite for WsFrameWrite {
    fn write_slices(&mut self, parts: &[&[u8]]) -> bool {
        for part in parts {
            self.buffer.extend_from_slice(part);
        }
        true
    }

    fn arm_write(&mut self, timeout: Duration) {
        self.inner.set_write_timeout(Some(timeout));
    }

    fn clear_write_timeout(&mut self) {
        self.inner.set_write_timeout(None);
    }

    fn shutdown_write(&mut self) {
        let _ = self.flush();
    }

    fn shutdown_both(&mut self) {
        let _ = self.flush();
        self.inner.close();
    }
}

struct DerpH2Service {
    config: Arc<ServiceConfig>,
}

fn h2_reply(conn: &Arc<H2Conn>, sid: u32, end_stream: bool, reply: &HttpReply) -> bool {
    let Some((_, _, out)) = conn.open(sid, end_stream) else {
        conn.reset(sid);
        return false;
    };
    let length = reply.body.len().to_string();
    let extra_names: Vec<String> = reply
        .extra
        .iter()
        .map(|(name, _)| name.to_ascii_lowercase())
        .collect();
    let mut fields: Vec<(&str, &str)> = Vec::new();
    fields.push((
        ":status",
        reply.status.split_whitespace().next().unwrap_or("200"),
    ));
    if let Some(content_type) = reply.content_type {
        fields.push(("content-type", content_type));
    }
    for (at, (_, value)) in reply.extra.iter().enumerate() {
        fields.push((extra_names[at].as_str(), value.as_str()));
    }
    fields.push(("content-length", &length));
    if !conn.respond(sid, &fields) {
        out.reset();
        return false;
    }
    if !reply.head_only && !reply.body.is_empty() && !out.data(reply.body.as_bytes()) {
        out.reset();
        return false;
    }
    out.end();
    if !end_stream {
        conn.reset(sid);
    }
    true
}

impl H2Service for DerpH2Service {
    fn open(&self, conn: &Arc<H2Conn>, sid: u32, block: &[u8], end_stream: bool) -> bool {
        let mut fields: Vec<(String, String)> = Vec::new();
        let decoded = conn.decode_block(block, |name, value| {
            fields.push((
                String::from_utf8_lossy(name).to_ascii_lowercase(),
                String::from_utf8_lossy(value).into_owned(),
            ));
        });
        if !decoded {
            conn.compression_error();
            return false;
        }
        let header = |name: &str| {
            fields
                .iter()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value.as_str())
        };
        let method = header(":method").unwrap_or_default().to_owned();
        let target = header(":path").unwrap_or("/");
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        let headers = fields.clone();
        let request = HttpRequest {
            method,
            path: path.to_owned(),
            query: query.to_owned(),
            headers,
            head: Vec::new(),
            rest: Vec::new(),
        };
        if request.path == "/derp" {
            let upgrade = request.header("upgrade").unwrap_or_default();
            let reply = if upgrade.is_empty() {
                HttpReply::text("426 Upgrade Required", "DERP requires connection upgrade\n")
            } else {
                HttpReply::text(
                    "500 Internal Server Error",
                    "HTTP does not support general TCP support\n",
                )
            };
            return h2_reply(conn, sid, end_stream, &reply);
        }
        let mut reply = http_route(&request, &self.config);
        reply.head_only = request.method.eq_ignore_ascii_case("HEAD");
        h2_reply(conn, sid, end_stream, &reply)
    }
}

fn serve_connection(
    stream: std::net::TcpStream,
    peer: SocketAddr,
    config: &Arc<ServiceConfig>,
) -> Result<(), String> {
    let _ = stream.set_read_timeout(Some(crate::budgets::handshake()));
    let _ = stream.set_write_timeout(Some(crate::budgets::handshake()));
    let mut session = ferrox_core::tls::accept(&config.tls, Connection::Tcp(stream))
        .map_err(|error| format!("TLS accept: {error}"))?;
    session
        .handshake()
        .map_err(|error| format!("TLS handshake: {error}"))?;
    let h2 = session.alpn() == Some(b"h2".as_slice());
    let ((mut reader, mut writer), _driven) =
        crate::proxy::tls_server_halves(session).ok_or_else(|| "TLS split failed".to_owned())?;
    if h2 {
        let service = DerpH2Service {
            config: Arc::clone(config),
        };
        xhttp_h2::serve_h2_service_open(reader, writer, &service, None, || {});
        return Ok(());
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    let request = match read_request(&mut *reader, deadline) {
        Ok(request) => request,
        Err(error) => {
            let reply = HttpReply::text("400 Bad Request", "DERP server\n");
            let _ = write_http_reply(&mut *writer, &reply);
            return Err(error);
        }
    };
    serve_http1(request, reader, writer, peer, config)
}

fn encode_peer_present(key: &[u8; 32], addr: SocketAddr, flags: u8) -> Result<Vec<u8>, String> {
    let ip = match addr.ip() {
        IpAddr::V4(ip) => ip.to_ipv6_mapped().octets(),
        IpAddr::V6(ip) => ip.octets(),
    };
    let port = addr.port().to_be_bytes();
    encode_frame(FRAME_PEER_PRESENT, &[key, &ip, &port, &[flags]])
}

fn broadcast_present(state: &State, key: &[u8; 32], addr: SocketAddr, flags: u8) {
    let Ok(frame) = encode_peer_present(key, addr, flags) else {
        return;
    };
    for client in state.clients.values() {
        if client.watching {
            let _ = client.sender.try_send(frame.clone());
        }
    }
}

fn broadcast_gone(state: &State, key: &[u8; 32], reason: u8) {
    let Ok(frame) = encode_frame(FRAME_PEER_GONE, &[key, &[reason]]) else {
        return;
    };
    for client in state.clients.values() {
        if client.watching {
            let _ = client.sender.try_send(frame.clone());
        }
    }
}

fn notify_peer_gone_to_senders(state: &mut State, dst: &[u8; 32], reason: u8) {
    let Some(senders) = state.sent.remove(dst) else {
        return;
    };
    let Ok(frame) = encode_frame(FRAME_PEER_GONE, &[dst, &[reason]]) else {
        return;
    };
    for id in senders {
        if let Some(client) = state.clients.values().find(|client| client.id == id) {
            let _ = client.sender.try_send(frame.clone());
        }
    }
}

fn remove_forwarders(state: &mut State, id: u64) {
    let mut empty = Vec::new();
    for (dst, entries) in &mut state.forwarders {
        entries.retain(|entry| entry.id != id);
        if entries.is_empty() {
            empty.push(*dst);
        }
    }
    for dst in empty {
        state.forwarders.remove(&dst);
        if state.clients.contains_key(&dst) {
            continue;
        }
        notify_peer_gone_to_senders(state, &dst, 0);
    }
}

fn verify_request(
    url: &crate::conn::HttpUrl,
    body: &str,
    headers: &[(String, String)],
    http10: bool,
) -> Vec<u8> {
    let version = if http10 { "1.0" } else { "1.1" };
    let mut request = format!(
        "POST {} HTTP/{version}\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        url.path,
        url.authority,
        body.len()
    );
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("host")
            || name.eq_ignore_ascii_case("content-length")
            || name.eq_ignore_ascii_case("connection")
        {
            continue;
        }
        request.push_str(name);
        request.push_str(": ");
        request.push_str(value);
        request.push_str("\r\n");
    }
    if let Some(userinfo) = &url.userinfo {
        request.push_str("Authorization: Basic ");
        request.push_str(&ferrox_core::b64::encode(userinfo));
        request.push_str("\r\n");
    }
    request.push_str("\r\n");
    request.push_str(body);
    request.into_bytes()
}

fn exchange_verify_request<R: Read + Write>(
    stream: &mut R,
    request: &[u8],
) -> Result<(u16, Vec<u8>), String> {
    stream
        .write_all(request)
        .map_err(|error| format!("verify_client_url write: {error}"))?;
    stream
        .flush()
        .map_err(|error| format!("verify_client_url flush: {error}"))?;
    let mut raw = Vec::new();
    let mut chunk = [0u8; 1024];
    let head_end = loop {
        if let Some(position) = raw.windows(4).position(|window| window == b"\r\n\r\n") {
            break position;
        }
        if raw.len() >= 32 << 10 {
            return Err("verify_client_url response head is too long".to_owned());
        }
        let count = stream
            .read(&mut chunk)
            .map_err(|error| format!("verify_client_url read: {error}"))?;
        if count == 0 {
            return Err("verify_client_url response ended before its head".to_owned());
        }
        raw.extend_from_slice(&chunk[..count]);
    };
    let head = std::str::from_utf8(&raw[..head_end])
        .map_err(|_| "verify_client_url response head is not utf-8".to_owned())?;
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| "verify_client_url response has no status".to_owned())?;
    let content_length = head.lines().skip(1).find_map(|line| {
        let (name, value) = line.split_once(':')?;
        if name.eq_ignore_ascii_case("content-length") {
            value.trim().parse::<usize>().ok()
        } else {
            None
        }
    });
    let limit = content_length.unwrap_or(4096).min(4096);
    let mut body = raw[head_end + 4..].to_vec();
    body.truncate(limit);
    while body.len() < limit {
        let mut rest = vec![0u8; limit - body.len()];
        let count = stream
            .read(&mut rest)
            .map_err(|error| format!("verify_client_url body: {error}"))?;
        if count == 0 {
            break;
        }
        body.extend_from_slice(&rest[..count]);
    }
    body.truncate(limit);
    Ok((status, body))
}

fn resolve_verify_address(url: &crate::conn::HttpUrl) -> Result<SocketAddr, String> {
    if let Ok(ip) = url.host.trim_matches(['[', ']']).parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, url.port));
    }
    if let Some(address) = crate::proxy::resolve_outbound(&url.host, url.port) {
        return Ok(address);
    }
    (url.host.as_str(), url.port)
        .to_socket_addrs()
        .ok()
        .and_then(|mut addresses| addresses.next())
        .ok_or_else(|| format!("verify_client_url {} resolves to no address", url.authority))
}

fn verify_admission_url(verify: &VerifyUrl, body: &str) -> Result<bool, String> {
    let address = resolve_verify_address(&verify.url)?;
    let connection = if let Some(detour) = &verify.detour {
        let Some(route) = verify.route.clone() else {
            return Err("verify_client_url detour has no routing table".to_owned());
        };
        let options = verify.sockopts.clone().unwrap_or_default();
        options.install_route(&route);
        crate::proxy::dial_through_proxy(
            address,
            detour,
            &options,
            Some(Instant::now() + verify.connect_timeout),
        )
        .map_err(|error| format!("verify_client_url {}: {error}", verify.url.authority))?
    } else {
        let source = if address.is_ipv4() {
            verify.source4.or(verify.source6)
        } else {
            verify.source6.or(verify.source4)
        };
        let (stream, _) = crate::proxy::dial_from_stopping(
            &address,
            source.map(|ip| SocketAddr::new(ip, 0)),
            verify.sockopts.as_ref(),
            verify.fast,
            verify.connect_timeout,
            None,
        )
        .map_err(|error| format!("verify_client_url {}: {error}", verify.url.authority))?;
        crate::conn::Connection::Tcp(stream)
    };
    let _ = connection.set_read_timeout(Some(verify.timeout));
    let _ = connection.set_write_timeout(Some(verify.timeout));
    let request = verify_request(&verify.url, body, &verify.headers, verify.http10);
    let (status, response_body) = if verify.url.tls {
        let config = match &verify.tls {
            Some(config) => Arc::clone(config),
            None => Arc::new(ferrox_core::tls::TlsConfig {
                server_name: verify.url.host.clone(),
                roots: crate::quic::system_roots()
                    .iter()
                    .cloned()
                    .collect::<Vec<_>>()
                    .into(),
                alpn: Vec::new().into(),
                ..Default::default()
            }),
        };
        let mut session = ferrox_core::tls::RustlsProvider::connect(&config, connection)
            .map_err(|error| format!("verify_client_url {} TLS: {error}", verify.url.authority))?;
        session
            .handshake()
            .map_err(|error| format!("verify_client_url {} TLS: {error}", verify.url.authority))?;
        exchange_verify_request(&mut session, &request)?
    } else {
        let mut connection = connection;
        exchange_verify_request(&mut connection, &request)?
    };
    if status != 200 {
        return Err(format!("admission controller: HTTP {status}"));
    }
    let text = std::str::from_utf8(&response_body)
        .map_err(|_| "admission controller response is not utf-8".to_owned())?;
    let document = crate::json::parse_expanded(text, false)
        .map_err(|error| format!("admission controller response: {error}"))?;
    document
        .get("Allow")
        .or_else(|| document.get("allow"))
        .and_then(Json::as_bool)
        .ok_or_else(|| "admission controller response has no Allow boolean".to_owned())
}

fn verify_client(
    config: &ServiceConfig,
    client_key: &[u8; 32],
    peer: SocketAddr,
    can_mesh: bool,
) -> Result<(), String> {
    if can_mesh {
        return Ok(());
    }
    let has_keys = !config.verify_keys.is_empty();
    let has_urls = !config.verify_urls.is_empty();
    let has_endpoints = !config.verify_endpoints.is_empty();
    if !has_keys && !has_urls && !has_endpoints {
        return Ok(());
    }
    let mut errors = Vec::new();
    if has_keys {
        if config
            .verify_keys
            .iter()
            .any(|key| constant_time_eq(key, client_key))
        {
            return Ok(());
        }
        errors.push(format!(
            "client nodekey:{} is not in verify_client_key",
            hex32(client_key)
        ));
    }
    for tag in &config.verify_endpoints {
        match super::endpoint_has_node_key(tag, client_key) {
            Ok(true) => return Ok(()),
            Ok(false) => errors.push(format!(
                "client nodekey:{} is not a peer of endpoint `{tag}`",
                hex32(client_key)
            )),
            Err(error) => errors.push(error),
        }
    }
    if has_urls {
        let mut body = String::from("{\"NodePublic\":");
        crate::json::write_string(&format!("nodekey:{}", hex32(client_key)), &mut body);
        body.push_str(",\"Source\":");
        crate::json::write_string(&peer.ip().to_string(), &mut body);
        body.push('}');
        for verify in &config.verify_urls {
            match verify_admission_url(verify, &body) {
                Ok(true) => return Ok(()),
                Ok(false) => errors.push(format!(
                    "admission controller denied client nodekey:{} from {}",
                    hex32(client_key),
                    peer.ip()
                )),
                Err(error) => errors.push(error),
            }
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}

#[allow(clippy::too_many_lines)]
fn serve_session(
    mut reader: PrefixReader<Box<dyn Read + Send>>,
    mut writer: Box<dyn FrameWrite + Send>,
    peer: SocketAddr,
    config: &Arc<ServiceConfig>,
) -> Result<(), String> {
    let auth = handshake(
        &mut reader,
        &mut *writer,
        peer,
        config,
        Instant::now() + Duration::from_secs(10),
    )?;
    let id = NEXT_CLIENT.fetch_add(1, Ordering::Relaxed);
    let (tx, rx) = sync_channel::<Vec<u8>>(RELAY_DEPTH);
    let stop = Arc::new(AtomicBool::new(false));
    let close = Arc::new(AtomicBool::new(false));
    let writer_stop = Arc::clone(&stop);
    let writer_close = Arc::clone(&close);
    let writer_thread = std::thread::Builder::new()
        .name("ferrox-derp-writer".to_owned())
        .spawn(move || writer_loop(writer, rx, writer_stop, writer_close))
        .map_err(|error| format!("start writer: {error}"))?;
    let entry = ClientEntry {
        id,
        sender: tx.clone(),
        addr: peer,
        flags: auth.flags,
        watching: false,
        close: Arc::clone(&close),
    };
    {
        let mut state = config
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(old) = state.clients.insert(auth.key, entry.clone()) {
            old.close.store(true, Ordering::Relaxed);
            let _ = old.sender.try_send(Vec::new());
        }
        broadcast_present(&state, &auth.key, peer, auth.flags);
    }
    let result = reader_loop(
        &mut reader,
        &tx,
        config,
        id,
        auth.key,
        auth.can_mesh,
        &close,
    );
    {
        let mut state = config
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state
            .clients
            .get(&auth.key)
            .is_some_and(|current| current.id == id)
        {
            state.clients.remove(&auth.key);
            remove_forwarders(&mut state, id);
            broadcast_gone(&state, &auth.key, 0);
        }
        for senders in state.sent.values_mut() {
            senders.remove(&id);
        }
    }
    stop.store(true, Ordering::Relaxed);
    drop(tx);
    let _ = writer_thread.join();
    result
}

fn handshake<W: FrameWrite + ?Sized>(
    reader: &mut PrefixReader<Box<dyn Read + Send>>,
    writer: &mut W,
    peer: SocketAddr,
    config: &ServiceConfig,
    deadline: Instant,
) -> Result<ClientAuth, String> {
    write_frame(
        writer,
        FRAME_SERVER_KEY,
        &[&DERP_MAGIC[..], &config.key.public[..]],
        deadline,
    )?;
    let frame = match read_frame(reader, deadline)? {
        FrameRead::Frame(frame) => frame,
        FrameRead::Eof => return Err("stream ended before client info".to_owned()),
        FrameRead::Timeout => return Err("client info timed out".to_owned()),
    };
    if frame.kind != FRAME_CLIENT_INFO || frame.body.len() < 56 {
        return Err("expected client info".to_owned());
    }
    if frame.body.len() > MAX_CLIENT_INFO {
        return Err("client info is too large".to_owned());
    }
    let client_key = parse_public(&frame.body[..32])?;
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&frame.body[32..56]);
    let secret = StaticSecret::from(config.key.private);
    let cipher = CryptoBox::new(&PublicKey::from(client_key), &secret);
    let plain = cipher
        .decrypt(&nonce, &frame.body[56..])
        .ok_or_else(|| "client info decryption failed".to_owned())?;
    let info = crate::json::parse_expanded(
        std::str::from_utf8(&plain).map_err(|_| "client info is not utf-8".to_owned())?,
        false,
    )
    .map_err(|error| format!("parse client info: {error}"))?;
    let mesh = match info.get("meshKey").or_else(|| info.get("mesh_key")) {
        None | Some(Json::Null) => None,
        Some(Json::Str(text)) if text.is_empty() => None,
        Some(Json::Str(text)) => Some(
            decode_hex64(text, "client meshKey")
                .map_err(|_| "client info has an invalid meshKey".to_owned())?,
        ),
        Some(_) => return Err("client info meshKey is not a string".to_owned()),
    };
    let can_mesh = mesh.is_some_and(|key| {
        config
            .mesh_key
            .is_some_and(|expected| constant_time_eq(&key, &expected))
    });
    verify_client(config, &client_key, peer, can_mesh)?;
    let is_prober = info
        .get("is_prober")
        .or_else(|| info.get("IsProber"))
        .and_then(Json::as_bool)
        .unwrap_or(false);
    let mut flags = 0u8;
    if is_prober {
        flags |= 1 << 2;
    }
    if can_mesh {
        flags |= 1 << 1;
    }
    if flags == 0 {
        flags = 1;
    }
    let mut server_nonce = [0u8; 24];
    getrandom::fill(&mut server_nonce).map_err(|error| format!("server nonce: {error}"))?;
    let info = format!("{{\"version\":{PROTOCOL_VERSION}}}");
    let encrypted = cipher
        .encrypt(&server_nonce, info.as_bytes())
        .ok_or_else(|| "server info encryption failed".to_owned())?;
    write_frame(
        writer,
        FRAME_SERVER_INFO,
        &[&server_nonce[..], &encrypted[..]],
        deadline,
    )?;
    Ok(ClientAuth {
        key: client_key,
        flags,
        can_mesh,
    })
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn reader_loop<R: Read + ?Sized>(
    reader: &mut R,
    tx: &SyncSender<Vec<u8>>,
    config: &ServiceConfig,
    client_id: u64,
    client_key: [u8; 32],
    can_mesh: bool,
    close: &AtomicBool,
) -> Result<(), String> {
    loop {
        if close.load(Ordering::Relaxed) {
            return Ok(());
        }
        let deadline = Instant::now() + READ_WINDOW;
        let frame = match read_frame(reader, deadline)? {
            FrameRead::Frame(frame) => frame,
            FrameRead::Eof => return Ok(()),
            FrameRead::Timeout => continue,
        };
        match frame.kind {
            FRAME_SEND_PACKET => {
                if frame.body.len() < 32 {
                    return Err("send packet has no destination".to_owned());
                }
                let dest = parse_public(&frame.body[..32])?;
                let payload = &frame.body[32..];
                if payload.len() > MAX_PACKET_SIZE {
                    return Err("DERP packet is too large".to_owned());
                }
                let (local, forwarder, missing) = {
                    let mut state = config
                        .state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    state.sent.entry(dest).or_default().insert(client_id);
                    if let Some(entry) = state.clients.get(&dest) {
                        (Some(entry.sender.clone()), None, false)
                    } else if let Some(forwarder) = state
                        .forwarders
                        .get(&dest)
                        .and_then(|entries| entries.first())
                        .map(|entry| entry.sender.clone())
                    {
                        (None, Some(forwarder), false)
                    } else {
                        (None, None, true)
                    }
                };
                if let Some(destination) = local {
                    let frame = encode_frame(FRAME_RECV_PACKET, &[&client_key[..], payload])?;
                    let _ = destination.send(frame);
                } else if let Some(forwarder) = forwarder {
                    let _ = forwarder.try_send(MeshCommand::Forward {
                        src: client_key,
                        dst: dest,
                        payload: payload.to_vec(),
                    });
                } else if missing {
                    let gone = encode_frame(FRAME_PEER_GONE, &[&dest[..], &[1u8]])?;
                    let _ = tx.send(gone);
                }
            }
            FRAME_FORWARD_PACKET => {
                if !can_mesh {
                    return Err("insufficient permissions".to_owned());
                }
                if frame.body.len() < 64 {
                    return Err("forward packet has no source or destination".to_owned());
                }
                let src = parse_public(&frame.body[..32])?;
                let dst = parse_public(&frame.body[32..64])?;
                let payload = &frame.body[64..];
                if payload.len() > MAX_PACKET_SIZE {
                    return Err("DERP packet is too large".to_owned());
                }
                let destination = config
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clients
                    .get(&dst)
                    .map(|entry| entry.sender.clone());
                if let Some(destination) = destination {
                    let frame = encode_frame(FRAME_RECV_PACKET, &[&src[..], payload])?;
                    let _ = destination.send(frame);
                } else {
                    let gone = encode_frame(FRAME_PEER_GONE, &[&dst[..], &[1u8]])?;
                    let _ = tx.send(gone);
                }
            }
            FRAME_WATCH_CONNS => {
                if !can_mesh {
                    return Err("insufficient permissions".to_owned());
                }
                if !frame.body.is_empty() {
                    return Err("watch conns must be empty".to_owned());
                }
                if client_key == config.key.public {
                    continue;
                }
                let mut targets = Vec::new();
                {
                    let mut state = config
                        .state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if let Some(entry) = state.clients.get_mut(&client_key)
                        && entry.id == client_id
                    {
                        entry.watching = true;
                    }
                    for (key, entry) in &state.clients {
                        if let Ok(frame) = encode_peer_present(key, entry.addr, entry.flags) {
                            targets.push((entry.sender.clone(), frame));
                        }
                    }
                }
                for (sender, frame) in targets {
                    let _ = sender.try_send(frame);
                }
            }
            FRAME_CLOSE_PEER => {
                if !can_mesh {
                    return Err("insufficient permissions".to_owned());
                }
                if frame.body.len() != 32 {
                    return Err("close peer has the wrong length".to_owned());
                }
                let target = parse_public(&frame.body)?;
                let victim = config
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clients
                    .get(&target)
                    .cloned();
                if let Some(victim) = victim {
                    victim.close.store(true, Ordering::Relaxed);
                    let _ = victim.sender.try_send(Vec::new());
                }
            }
            FRAME_PING if frame.body.len() >= 8 => {
                let pong = encode_frame(FRAME_PONG, &[&frame.body[..8]])?;
                let _ = tx.try_send(pong);
            }
            _ => {}
        }
    }
}

#[allow(clippy::needless_pass_by_value)]
fn writer_loop(
    mut writer: Box<dyn FrameWrite + Send>,
    rx: std::sync::mpsc::Receiver<Vec<u8>>,
    stop: Arc<AtomicBool>,
    close: Arc<AtomicBool>,
) {
    let mut last = Instant::now();
    loop {
        if stop.load(Ordering::Relaxed) || close.load(Ordering::Relaxed) {
            break;
        }
        match rx.recv_timeout(Duration::from_secs(1)) {
            Ok(frame) if frame.is_empty() => break,
            Ok(frame) => {
                let mut batch = frame;
                let mut closing = false;
                for _ in 0..63 {
                    match rx.try_recv() {
                        Ok(next) if next.is_empty() => {
                            closing = true;
                            break;
                        }
                        Ok(next) => batch.extend_from_slice(&next),
                        Err(_) => break,
                    }
                }
                if write_raw(&mut *writer, &batch).is_err() || closing {
                    break;
                }
                last = Instant::now();
            }
            Err(RecvTimeoutError::Timeout) => {
                if close.load(Ordering::Relaxed) {
                    break;
                }
                if last.elapsed() >= KEEPALIVE {
                    let Ok(frame) = encode_frame(FRAME_KEEP_ALIVE, &[]) else {
                        break;
                    };
                    if write_raw(&mut *writer, &frame).is_err() {
                        break;
                    }
                    last = Instant::now();
                }
            }
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }
    writer.shutdown_both();
}

#[allow(clippy::needless_pass_by_value)]
fn mesh_client_loop(config: Arc<ServiceConfig>, target: MeshTarget, mesh_key: [u8; 32]) {
    loop {
        let address = crate::proxy::resolve_outbound(&target.server, target.port).or_else(|| {
            (target.server.as_str(), target.port)
                .to_socket_addrs()
                .ok()
                .and_then(|mut addresses| addresses.next())
        });
        let Some(address) = address else {
            eprintln!("derp service: cannot resolve mesh peer `{}`", target.server);
            std::thread::sleep(Duration::from_millis(500));
            continue;
        };
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut client = match DerpClient::connect_to(
            &target.host,
            address,
            target.port,
            target.tls.clone(),
            &config.key,
            Some(mesh_key),
            deadline,
        ) {
            Ok(client) => client,
            Err(error) => {
                eprintln!("derp service: mesh connect to `{}`: {error}", target.host);
                std::thread::sleep(Duration::from_millis(500));
                continue;
            }
        };
        if let Err(error) = client.watch_connections(Instant::now() + Duration::from_secs(5)) {
            eprintln!("derp service: mesh watch to `{}`: {error}", target.host);
            std::thread::sleep(Duration::from_millis(500));
            continue;
        }
        let id = NEXT_CLIENT.fetch_add(1, Ordering::Relaxed);
        let (command_tx, command_rx) = sync_channel::<MeshCommand>(256);
        let result = run_mesh(&mut client, &command_rx, &config, id, &command_tx);
        if let Err(error) = result {
            eprintln!("derp service: mesh `{}` failed: {error}", target.host);
        }
        {
            let mut state = config
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            remove_forwarders(&mut state, id);
        }
        let _ = command_tx;
        std::thread::sleep(Duration::from_millis(500));
    }
}

fn run_mesh(
    client: &mut DerpClient,
    commands: &std::sync::mpsc::Receiver<MeshCommand>,
    config: &Arc<ServiceConfig>,
    id: u64,
    command_tx: &SyncSender<MeshCommand>,
) -> Result<(), String> {
    loop {
        loop {
            match commands.try_recv() {
                Ok(MeshCommand::Forward { src, dst, payload }) => {
                    client.forward_packet(
                        src,
                        dst,
                        &payload,
                        Instant::now() + Duration::from_secs(5),
                    )?;
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => break,
                Err(std::sync::mpsc::TryRecvError::Disconnected) => return Ok(()),
            }
        }
        match client.receive_step(Instant::now() + Duration::from_millis(50)) {
            Ok(Some(DerpEvent::PeerPresent { key, .. })) => {
                let mut state = config
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let entries = state.forwarders.entry(key).or_default();
                entries.retain(|entry| entry.id != id);
                entries.push(Forwarder {
                    id,
                    sender: command_tx.clone(),
                });
            }
            Ok(Some(DerpEvent::PeerGone { key, .. })) => {
                let mut state = config
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let mut empty = false;
                if let Some(entries) = state.forwarders.get_mut(&key) {
                    entries.retain(|entry| entry.id != id);
                    empty = entries.is_empty();
                }
                if empty {
                    state.forwarders.remove(&key);
                    if !state.clients.contains_key(&key) {
                        notify_peer_gone_to_senders(&mut state, &key, 0);
                    }
                }
            }
            Ok(Some(DerpEvent::Closed | DerpEvent::Restarting { .. })) => {
                return Err("mesh peer closed the connection".to_owned());
            }
            Ok(Some(DerpEvent::Health(text))) => {
                eprintln!("derp service: mesh health: {text}");
            }
            Ok(Some(DerpEvent::Packet { .. }) | None) => {}
            Err(error) => return Err(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_client_keys_accept_reference_base64_and_hex() {
        let bytes = [0xABu8; 32];
        let base64 = ferrox_core::b64::encode(&bytes);
        assert_eq!(decode_verify_key(&base64).expect("base64"), bytes);
        let hex = hex32(&bytes);
        assert_eq!(decode_verify_key(&hex).expect("hex"), bytes);
        assert_eq!(
            decode_verify_key(&format!("nodekey:{hex}")).expect("nodekey"),
            bytes
        );
        assert!(decode_verify_key("not-a-key").is_err());
    }

    #[test]
    fn verify_client_urls_accept_strings_objects_and_arrays() {
        let object = crate::json::parse(
            r#"{"verify_client_url":[{"url":"https://example.test/admit","timeout":"5s"},{"url":"http://127.0.0.1:8080/admit"}]}"#,
        )
        .expect("json");
        let urls = parse_verify_urls(&object, None).expect("urls");
        assert_eq!(urls.len(), 2);
        assert_eq!(urls[0].url.host, "example.test");
        assert_eq!(urls[0].url.path, "/admit");
        assert_eq!(urls[1].url.port, 8080);
        let single = crate::json::parse(r#"{"verify_client_url":"https://example.test/admit"}"#)
            .expect("json");
        assert_eq!(parse_verify_urls(&single, None).expect("single").len(), 1);
    }
}
