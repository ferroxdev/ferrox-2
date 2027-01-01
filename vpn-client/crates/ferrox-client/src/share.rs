//! Compose a share link from form fields, and read one back to prefill a form.
//!
//! The desktop GUIs and the Android editor let a person add or edit a profile
//! without pasting a whole URL. The link they build here is the same URL the
//! import path and the engine already understand, so a manually typed profile
//! and a pasted one travel the same route.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use std::collections::BTreeMap;

use crate::model::Protocol;

/// One profile as the fields a person types, not as a URL.
#[derive(Clone, Debug)]
pub struct LinkFields {
    pub protocol: Protocol,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub userinfo: String,
    pub params: BTreeMap<String, String>,
}

impl LinkFields {
    /// A blank field set for a protocol, with its default port.
    #[must_use]
    pub fn new(protocol: Protocol) -> Self {
        Self {
            protocol,
            name: String::new(),
            host: String::new(),
            port: default_port(protocol),
            userinfo: String::new(),
            params: BTreeMap::new(),
        }
    }

    /// A query parameter, or an empty string.
    #[must_use]
    pub fn param(&self, key: &str) -> &str {
        self.params.get(key).map_or("", String::as_str)
    }

    /// Set a query parameter, dropping it when the value is empty.
    pub fn set_param(&mut self, key: &str, value: &str) {
        if value.is_empty() {
            self.params.remove(key);
        } else {
            self.params.insert(key.to_owned(), value.to_owned());
        }
    }
}

/// The port a scheme uses when a link omits one.
#[must_use]
pub fn default_port(protocol: Protocol) -> u16 {
    match protocol {
        Protocol::Shadowsocks | Protocol::Shadowsocks2022 | Protocol::Snell => 8388,
        Protocol::Wireguard => 51_820,
        Protocol::Ssh => 22,
        Protocol::Socks => 1080,
        Protocol::Http => 8080,
        Protocol::OpenVpn => 1194,
        Protocol::Slipstream => 53,
        Protocol::Ikev2 => 500,
        Protocol::Unknown
        | Protocol::Vless
        | Protocol::Vmess
        | Protocol::Trojan
        | Protocol::Hysteria
        | Protocol::Hysteria2
        | Protocol::Tuic
        | Protocol::Juicity
        | Protocol::AnyTls
        | Protocol::ShadowTls
        | Protocol::Naive
        | Protocol::OpenConnect
        | Protocol::Sstp => 443,
    }
}

fn scheme(protocol: Protocol) -> Result<&'static str, String> {
    match protocol {
        Protocol::Vless => Ok("vless"),
        Protocol::Vmess => Ok("vmess"),
        Protocol::Trojan => Ok("trojan"),
        Protocol::Shadowsocks => Ok("ss"),
        Protocol::Shadowsocks2022 => Ok("ss2022"),
        Protocol::Hysteria => Ok("hysteria"),
        Protocol::Hysteria2 => Ok("hysteria2"),
        Protocol::Tuic => Ok("tuic"),
        Protocol::Juicity => Ok("juicity"),
        Protocol::AnyTls => Ok("anytls"),
        Protocol::ShadowTls => Ok("shadowtls"),
        Protocol::Snell => Ok("snell"),
        Protocol::Naive => Ok("naive"),
        Protocol::Wireguard => Ok("wireguard"),
        Protocol::Ssh => Ok("ssh"),
        Protocol::Socks => Ok("socks"),
        Protocol::Http => Ok("http"),
        Protocol::OpenConnect => Ok("openconnect"),
        Protocol::OpenVpn | Protocol::Sstp | Protocol::Slipstream | Protocol::Ikev2 => {
            Err("this protocol carries a raw outbound, not a share link".to_owned())
        }
        Protocol::Unknown => Err("an unknown protocol cannot be built from fields".to_owned()),
    }
}

fn protocol_from_scheme(text: &str) -> Option<Protocol> {
    let protocol = match text {
        "vless" => Protocol::Vless,
        "vmess" => Protocol::Vmess,
        "trojan" => Protocol::Trojan,
        "ss" | "shadowsocks" => Protocol::Shadowsocks,
        "ss2022" => Protocol::Shadowsocks2022,
        "hysteria" | "hy" => Protocol::Hysteria,
        "hysteria2" | "hy2" => Protocol::Hysteria2,
        "tuic" => Protocol::Tuic,
        "juicity" => Protocol::Juicity,
        "anytls" => Protocol::AnyTls,
        "shadowtls" | "shadow-tls" => Protocol::ShadowTls,
        "snell" => Protocol::Snell,
        "naive" | "naive+https" | "naive+http" => Protocol::Naive,
        "wireguard" | "wg" => Protocol::Wireguard,
        "ssh" => Protocol::Ssh,
        "socks" | "socks5" | "socks5h" => Protocol::Socks,
        "http" | "https" => Protocol::Http,
        "openconnect" => Protocol::OpenConnect,
        _ => return None,
    };
    Some(protocol)
}

fn safe(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~')
}

fn encode(text: &str, extra_safe: &[u8]) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if safe(byte) || extra_safe.contains(&byte) {
            out.push(char::from(byte));
        } else {
            out.push('%');
            let hex = format!("{byte:02X}");
            out.push_str(&hex);
        }
    }
    out
}

fn drop_empty(params: BTreeMap<String, String>) -> BTreeMap<String, String> {
    params
        .into_iter()
        .filter(|(_, value)| !value.is_empty())
        .collect()
}

/// Build a share URL from the fields a form collected.
pub fn compose(fields: &LinkFields) -> Result<String, String> {
    if fields.host.trim().is_empty() {
        return Err("an address is required".to_owned());
    }
    // A credential-bearing protocol composed without its credential would save a silently broken profile (the legacy-SS/VMess decompose gaps used to feed exactly that): refuse here so every editor surfaces it.
    let needs_credential = matches!(
        fields.protocol,
        Protocol::Vless
            | Protocol::Vmess
            | Protocol::Trojan
            | Protocol::Shadowsocks
            | Protocol::Shadowsocks2022
            | Protocol::Tuic
            | Protocol::Juicity
            | Protocol::Hysteria
            | Protocol::Hysteria2
            | Protocol::AnyTls
            | Protocol::ShadowTls
            | Protocol::Naive
            | Protocol::Snell
            | Protocol::Wireguard
    );
    if needs_credential && fields.userinfo.trim().is_empty() {
        return Err("a credential is required for this protocol".to_owned());
    }
    let host = fields.host.trim();
    let host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    let port = if fields.port == 0 {
        default_port(fields.protocol)
    } else {
        fields.port
    };
    let name = fields.name.trim();
    if fields.protocol == Protocol::Vmess {
        return Ok(compose_vmess(fields, port, name));
    }
    let scheme = scheme(fields.protocol)?;
    let userinfo = fields.userinfo.trim();
    let mut query = String::new();
    for (key, value) in drop_empty(fields.params.clone()) {
        if !query.is_empty() {
            query.push('&');
        }
        query.push_str(&encode(&key, &[]));
        query.push('=');
        query.push_str(&encode(&value, &[]));
    }
    let mut link = format!("{scheme}://");
    if !userinfo.is_empty() {
        link.push_str(&encode(userinfo, b":+=!$*'(),;"));
        link.push('@');
    }
    link.push_str(&host);
    link.push(':');
    link.push_str(&port.to_string());
    if !query.is_empty() {
        link.push('?');
        link.push_str(&query);
    }
    if !name.is_empty() {
        link.push('#');
        link.push_str(&encode(name, &[]));
    }
    Ok(link)
}

fn compose_vmess(fields: &LinkFields, port: u16, name: &str) -> String {
    let mut value = json!({
        "v": "2",
        "ps": name,
        "add": fields.host.trim(),
        "port": port.to_string(),
        "id": fields.userinfo.trim(),
        "aid": fields
            .params
            .get("aid")
            .and_then(|text| text.parse::<u64>().ok())
            .unwrap_or(0),
        "scy": fields.params.get("scy").map_or("auto", String::as_str),
    });
    for (key, target) in [
        ("type", "net"),
        ("net", "net"),
        ("host", "host"),
        ("path", "path"),
        ("sni", "sni"),
        ("tls", "tls"),
        ("security", "tls"),
        ("alpn", "alpn"),
        ("fp", "fp"),
        ("headertype", "type"),
        ("method", "method"),
    ] {
        if let Some(text) = fields.params.get(key).filter(|text| !text.is_empty()) {
            value[target] = Value::String(text.clone());
        }
    }
    if let Some(text) = fields.params.get("headers").filter(|text| !text.is_empty()) {
        value["headers"] =
            serde_json::from_str(text).unwrap_or_else(|_| Value::String(text.clone()));
    }
    let body = STANDARD.encode(value.to_string().as_bytes());
    let mut link = format!("vmess://{body}");
    if !name.is_empty() {
        link.push('#');
        link.push_str(&encode(name, &[]));
    }
    link
}

struct Split {
    scheme: String,
    userinfo: String,
    host: String,
    port: u16,
    params: BTreeMap<String, String>,
    name: String,
}

fn split(link: &str) -> Result<Split, String> {
    let (scheme, rest) = link
        .split_once("://")
        .ok_or_else(|| "a share link needs a scheme; nothing was started.".to_owned())?;
    let (before_hash, name) = match rest.split_once('#') {
        Some((body, fragment)) => (body, decode(fragment)),
        None => (rest, String::new()),
    };
    let (before_query, query) = match before_hash.split_once('?') {
        Some((body, query)) => (body, query),
        None => (before_hash, ""),
    };
    let (userinfo, hostport) = match before_query.rsplit_once('@') {
        Some((user, host)) => (decode(user), host),
        None => (String::new(), before_query),
    };
    let (host, port) = match hostport.rsplit_once(':') {
        Some((host, text)) => (
            host,
            text.parse::<u16>()
                .map_err(|_| format!("`{text}` is not a port; nothing was started."))?,
        ),
        None => (hostport, 0),
    };
    let host = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host)
        .to_owned();
    let mut params = BTreeMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        params.insert(decode(key), decode(value));
    }
    Ok(Split {
        scheme: scheme.to_ascii_lowercase(),
        userinfo,
        host,
        port,
        params,
        name,
    })
}

fn decode(text: &str) -> String {
    percent_encoding::percent_decode_str(text)
        .decode_utf8_lossy()
        .into_owned()
}

/// Read a share URL back into the fields a form knows, best effort.
pub fn decompose(link: &str) -> Result<LinkFields, String> {
    let link = link.trim();
    let split = split(link)?;
    let protocol = protocol_from_scheme(&split.scheme)
        .ok_or_else(|| format!("`{}://` is not a known scheme", split.scheme))?;
    if protocol == Protocol::Vmess {
        let body = link
            .split_once("://")
            .map_or(link, |(_, rest)| rest)
            .split('#')
            .next()
            .unwrap_or(link);
        if body.split('?').next().unwrap_or(body).contains('@') {
            let mut fields = LinkFields {
                protocol,
                name: split.name,
                host: split.host,
                port: split.port,
                userinfo: split.userinfo,
                params: split.params,
            };
            if fields.port == 0 {
                fields.port = 443;
            }
            return Ok(fields);
        }
        return decompose_vmess(link, split.name);
    }
    let mut fields = LinkFields {
        protocol,
        name: split.name,
        host: split.host,
        port: split.port,
        userinfo: split.userinfo,
        params: split.params,
    };
    if protocol == Protocol::Shadowsocks {
        // Legacy `ss://base64(method:password@host:port)` has no `@` for split to find: the whole blob landed in `host`. SIP002 `ss://base64(method:password)@host:port` leaves an encoded userinfo without a colon.
        let decoded_body = fields.userinfo.is_empty() && fields.port == 0;
        let blob = if decoded_body {
            fields.host.clone()
        } else {
            fields.userinfo.clone()
        };
        if let Some(decoded) = decode_base64(&blob).and_then(|bytes| String::from_utf8(bytes).ok())
        {
            if decoded_body {
                if let Some((credentials, hostport)) = decoded.rsplit_once('@')
                    && let Some((host, port)) = hostport.rsplit_once(':')
                    && let Ok(port) = port.parse::<u16>()
                {
                    credentials.clone_into(&mut fields.userinfo);
                    host.clone_into(&mut fields.host);
                    fields.port = port;
                }
            } else if decoded.contains(':') {
                fields.userinfo = decoded;
            }
        }
    }
    if fields.port == 0 {
        fields.port = default_port(protocol);
    }
    Ok(fields)
}

fn decompose_vmess(link: &str, name: String) -> Result<LinkFields, String> {
    let body = link
        .split_once("://")
        .map_or(link, |(_, rest)| rest)
        .split('#')
        .next()
        .unwrap_or_default();
    let bytes = decode_base64(body)
        .ok_or_else(|| "a vmess link body is not base64; nothing was started.".to_owned())?;
    let value: Value = serde_json::from_slice(&bytes)
        .map_err(|error| format!("a vmess link body is not JSON: {error}"))?;
    let text = |key: &str| {
        value
            .get(key)
            .and_then(Value::as_str)
            .map_or_else(String::new, str::to_owned)
    };
    let port = value
        .get("port")
        .and_then(|port| {
            port.as_u64()
                .or_else(|| port.as_str().and_then(|text| text.parse().ok()))
        })
        .and_then(|port| u16::try_from(port).ok())
        .unwrap_or(443);
    let mut params = BTreeMap::new();
    for (source, target) in [
        ("net", "type"),
        ("type", "headertype"),
        ("host", "host"),
        ("path", "path"),
        ("sni", "sni"),
        ("tls", "security"),
        ("alpn", "alpn"),
        ("fp", "fp"),
        ("scy", "scy"),
        ("method", "method"),
    ] {
        let value = text(source);
        if !value.is_empty() {
            params.insert(target.to_owned(), value);
        }
    }
    if let Some(headers) = value.get("headers").filter(|value| !value.is_null()) {
        let raw = match headers {
            Value::String(text) => text.clone(),
            other => other.to_string(),
        };
        if !raw.is_empty() {
            params.insert("headers".to_owned(), raw);
        }
    }
    if let Some(aid) = value.get("aid").and_then(|aid| {
        aid.as_u64()
            .map(|n| n.to_string())
            .or_else(|| aid.as_str().map(str::to_owned))
    }) {
        params.insert("aid".to_owned(), aid);
    }
    Ok(LinkFields {
        protocol: Protocol::Vmess,
        name: if name.is_empty() { text("ps") } else { name },
        host: text("add")
            .trim_matches(|c| c == '[' || c == ']')
            .to_owned(),
        port,
        userinfo: text("id"),
        params,
    })
}

fn decode_base64(text: &str) -> Option<Vec<u8>> {
    let trimmed: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    for engine in [
        &STANDARD,
        &base64::engine::general_purpose::URL_SAFE,
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
    ] {
        if let Ok(bytes) = engine.decode(trimmed.as_str()) {
            return Some(bytes);
        }
    }
    let mut padded = trimmed;
    while !padded.len().is_multiple_of(4) {
        padded.push('=');
    }
    STANDARD.decode(padded).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::outbound_from_link;
    use crate::import::parse_link;

    /// A legacy whole-body-base64 Shadowsocks link decomposes to its credential, host and port instead of an empty credential over the blob as host.
    #[test]
    fn a_legacy_shadowsocks_link_decomposes_its_credential() {
        let body = STANDARD.encode(b"aes-128-gcm:secret@edge.example:8388");
        let fields = decompose(&format!("ss://{body}")).expect("decomposes");
        assert_eq!(fields.userinfo, "aes-128-gcm:secret");
        assert_eq!(fields.host, "edge.example");
        assert_eq!(fields.port, 8388);
        // And a rename-only editor save keeps a usable link.
        let link = compose(&fields).expect("recomposes with credential");
        let outbound = outbound_from_link(&link, Protocol::Shadowsocks).expect("usable");
        assert_eq!(outbound["protocol"], "shadowsocks");
    }

    /// Composing a credential-bearing protocol without a credential is refused instead of saving a broken profile.
    #[test]
    fn compose_refuses_an_empty_credential() {
        let mut fields = fields(Protocol::Shadowsocks, "");
        fields.host = "edge.example".to_owned();
        fields.port = 8388;
        assert!(compose(&fields).is_err());
    }

    #[test]
    fn an_ssh_link_builds_a_password_outbound() {
        let mut fields = fields(Protocol::Ssh, "bob:secret");
        fields.host = "edge.example".to_owned();
        fields.port = 2222;
        let link = compose(&fields).expect("composes");
        assert_eq!(link, "ssh://bob:secret@edge.example:2222#manual");
        let outbound = outbound_from_link(&link, Protocol::Ssh).expect("usable");
        assert_eq!(outbound["protocol"], "ssh");
        let server = &outbound["settings"]["servers"][0];
        assert_eq!(server["address"], "edge.example");
        assert_eq!(server["port"], 2222);
        assert_eq!(server["user"], "bob");
        assert_eq!(server["password"], "secret");
    }

    #[test]
    fn an_ssh_link_carries_key_material_and_pins() {
        let mut fields = fields(Protocol::Ssh, "root");
        fields.host = "edge.example".to_owned();
        fields.set_param("private_key", "ssh-ed25519-key-material");
        fields.set_param("host_key", "ssh-ed25519 AAAA");
        let link = compose(&fields).expect("composes");
        let outbound = outbound_from_link(&link, Protocol::Ssh).expect("usable");
        let server = &outbound["settings"]["servers"][0];
        assert_eq!(server["private_key"], "ssh-ed25519-key-material");
        assert_eq!(server["host_key"], "ssh-ed25519 AAAA");
        assert_eq!(server["user"], "root");
    }

    /// A numeric `VMess` alterId survives decompose→compose instead of resetting to 0.
    #[test]
    fn a_vmess_alter_id_round_trips() {
        let mut fields = fields(Protocol::Vmess, "11111111-1111-1111-1111-111111111111");
        fields.params.insert("aid".to_owned(), "64".to_owned());
        let link = compose(&fields).expect("composes");
        let back = decompose(&link).expect("decomposes");
        assert_eq!(back.params.get("aid").map(String::as_str), Some("64"));
        let outbound = outbound_from_link(&link, Protocol::Vmess).expect("usable");
        assert_eq!(outbound["settings"]["vnext"][0]["users"][0]["alterId"], 64);
    }

    fn round_trip(fields: &LinkFields) {
        let link = compose(fields).expect("composes");
        let back = decompose(&link).expect("decomposes");
        assert_eq!(back.protocol, fields.protocol, "{link}");
        assert_eq!(back.host, fields.host, "{link}");
        assert_eq!(back.port, fields.port, "{link}");
        assert_eq!(back.userinfo, fields.userinfo, "{link}");
        let outbound = outbound_from_link(&link, fields.protocol).expect("a usable outbound");
        let expected = match fields.protocol {
            Protocol::Shadowsocks | Protocol::Shadowsocks2022 => "shadowsocks",
            Protocol::Hysteria | Protocol::Hysteria2 => "hysteria",
            _ => scheme(fields.protocol).unwrap(),
        };
        assert_eq!(outbound["protocol"].as_str(), Some(expected));
        let profile = parse_link(&link).expect("imports");
        assert_eq!(profile.protocol, fields.protocol, "{link}");
        assert_eq!(profile.address, fields.host, "{link}");
    }

    fn fields(protocol: Protocol, userinfo: &str) -> LinkFields {
        LinkFields {
            protocol,
            name: "manual".to_owned(),
            host: "host.test".to_owned(),
            port: default_port(protocol),
            userinfo: userinfo.to_owned(),
            params: BTreeMap::new(),
        }
    }

    #[test]
    fn every_native_protocol_round_trips() {
        round_trip(&fields(
            Protocol::Vless,
            "11111111-2222-3333-4444-555555555555",
        ));
        round_trip(&fields(Protocol::Trojan, "the-password"));
        round_trip(&fields(Protocol::Shadowsocks, "aes-256-gcm:the-password"));
        round_trip(&fields(
            Protocol::Shadowsocks2022,
            "2022-blake3-aes-128-gcm:the-key",
        ));
        round_trip(&fields(Protocol::Hysteria, "the-auth"));
        round_trip(&fields(Protocol::Hysteria2, "the-auth"));
        round_trip(&fields(Protocol::Tuic, "uuid:the-password"));
        round_trip(&fields(Protocol::Juicity, "uuid:the-password"));
        round_trip(&fields(Protocol::AnyTls, "user:the-password"));
        round_trip(&fields(Protocol::ShadowTls, "the-password"));
        round_trip(&fields(Protocol::Snell, "the-psk"));
        round_trip(&fields(Protocol::Naive, "user:the-password"));
        round_trip(&fields(Protocol::Socks, "user:the-password"));
        round_trip(&fields(Protocol::Http, "user:the-password"));
    }

    #[test]
    fn a_vmess_link_round_trips() {
        let mut fields = fields(Protocol::Vmess, "11111111-2222-3333-4444-555555555555");
        fields.set_param("type", "ws");
        fields.set_param("path", "/ws");
        round_trip(&fields);
    }

    #[test]
    fn stream_fields_survive_a_vless_round_trip() {
        let mut fields = fields(Protocol::Vless, "11111111-2222-3333-4444-555555555555");
        fields.set_param("security", "tls");
        fields.set_param("type", "ws");
        fields.set_param("sni", "front.test");
        fields.set_param("path", "/ws");
        round_trip(&fields);
    }

    #[test]
    fn http_method_and_headers_survive_a_vmess_round_trip() {
        let mut fields = fields(Protocol::Vmess, "11111111-2222-3333-4444-555555555555");
        fields.set_param("type", "http");
        fields.set_param("method", "POST");
        fields.set_param("headers", r#"{"X-Test":"yes","X-List":["one","two"]}"#);
        let link = compose(&fields).expect("composes");
        let back = decompose(&link).expect("decomposes");
        assert_eq!(back.param("method"), "POST");
        assert_eq!(
            serde_json::from_str::<Value>(back.param("headers")).expect("headers stay JSON"),
            serde_json::json!({"X-Test":"yes","X-List":["one","two"]})
        );
        let outbound = outbound_from_link(&link, Protocol::Vmess).expect("usable");
        let http = &outbound["streamSettings"]["httpSettings"];
        assert_eq!(http["method"], "POST");
        assert_eq!(http["headers"]["X-Test"], "yes");
        assert_eq!(http["headers"]["X-List"], serde_json::json!(["one", "two"]));
    }

    #[test]
    fn http_method_and_headers_survive_a_query_link_round_trip() {
        let mut fields = fields(Protocol::Vless, "11111111-2222-3333-4444-555555555555");
        fields.set_param("type", "http");
        fields.set_param("security", "none");
        fields.set_param("method", "PATCH");
        fields.set_param("headers", r#"{"X-Test":"yes"}"#);
        round_trip(&fields);
        let link = compose(&fields).expect("composes");
        let back = decompose(&link).expect("decomposes");
        assert_eq!(back.param("method"), "PATCH");
        assert_eq!(back.param("headers"), r#"{"X-Test":"yes"}"#);
        let outbound = outbound_from_link(&link, Protocol::Vless).expect("usable");
        let http = &outbound["streamSettings"]["httpSettings"];
        assert_eq!(http["method"], "PATCH");
        assert_eq!(http["headers"]["X-Test"], "yes");
    }

    #[test]
    fn query_vmess_decomposes_http_method_and_headers() {
        let uuid = "11111111-2222-3333-4444-555555555555";
        let link = format!(
            "vmess://{uuid}@example.com:80?type=http&security=none&path=%2Ftunnel&host=carrier.test&method=POST&headers=%7B%22X-Test%22%3A%22yes%22%7D#V"
        );
        let back = decompose(&link).expect("decomposes");
        assert_eq!(back.protocol, Protocol::Vmess);
        assert_eq!(back.host, "example.com");
        assert_eq!(back.port, 80);
        assert_eq!(back.userinfo, uuid);
        assert_eq!(back.param("type"), "http");
        assert_eq!(back.param("method"), "POST");
        assert_eq!(back.param("headers"), r#"{"X-Test":"yes"}"#);
    }

    #[test]
    fn a_password_with_an_at_sign_is_percent_encoded() {
        let fields = fields(Protocol::Trojan, "pass@word");
        let link = compose(&fields).expect("composes");
        assert!(link.contains("pass%40word@host.test"), "{link}");
        assert_eq!(decompose(&link).expect("decomposes").userinfo, "pass@word");
    }

    #[test]
    fn an_empty_host_is_rejected() {
        let mut fields = fields(Protocol::Vless, "id");
        fields.host.clear();
        assert!(compose(&fields).is_err());
    }
}
