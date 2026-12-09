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
        Protocol::Socks => 1080,
        Protocol::Http => 8080,
        Protocol::Unknown
        | Protocol::Vless
        | Protocol::Vmess
        | Protocol::Trojan
        | Protocol::Hysteria
        | Protocol::Hysteria2
        | Protocol::Tuic
        | Protocol::AnyTls
        | Protocol::ShadowTls
        | Protocol::Naive => 443,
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
        Protocol::AnyTls => Ok("anytls"),
        Protocol::ShadowTls => Ok("shadowtls"),
        Protocol::Snell => Ok("snell"),
        Protocol::Naive => Ok("naive"),
        Protocol::Wireguard => Ok("wireguard"),
        Protocol::Socks => Ok("socks"),
        Protocol::Http => Ok("http"),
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
        "anytls" => Protocol::AnyTls,
        "shadowtls" => Protocol::ShadowTls,
        "snell" => Protocol::Snell,
        "naive" | "naive+https" | "naive+http" => Protocol::Naive,
        "wireguard" | "wg" => Protocol::Wireguard,
        "socks" | "socks5" | "socks5h" => Protocol::Socks,
        "http" | "https" => Protocol::Http,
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
        "aid": "0",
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
    ] {
        if let Some(text) = fields.params.get(key).filter(|text| !text.is_empty()) {
            value[target] = Value::String(text.clone());
        }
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
        ("aid", "aid"),
    ] {
        let value = text(source);
        if !value.is_empty() {
            params.insert(target.to_owned(), value);
        }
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
