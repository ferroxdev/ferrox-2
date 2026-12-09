//! Share-link and subscription import.
//!
//! Three subscription shapes are understood because the three competitor
//! families use them: a v2rayN/v2rayNG body (plain or base64 links), a
//! Clash/Mihomo YAML document, and a sing-box JSON document. A single pasted
//! link, a pasted list, or a pasted config all take the same path.

use crate::model::{Profile, Protocol, SubscriptionFormat};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Debug, Clone)]
pub struct ImportError(pub String);

impl std::fmt::Display for ImportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ImportError {}

impl From<String> for ImportError {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for ImportError {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

/// Decodes a base64 body in any of the spellings subscriptions use.
fn decode_base64(text: &str) -> Option<Vec<u8>> {
    let trimmed: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    for engine in [&STANDARD, &URL_SAFE, &URL_SAFE_NO_PAD] {
        if let Ok(bytes) = engine.decode(trimmed.as_str()) {
            return Some(bytes);
        }
    }
    // Some panels omit padding on the standard alphabet.
    let mut padded = trimmed;
    while !padded.len().is_multiple_of(4) {
        padded.push('=');
    }
    STANDARD.decode(padded).ok()
}

fn percent_decode(text: &str) -> String {
    percent_encoding::percent_decode_str(text)
        .decode_utf8_lossy()
        .into_owned()
}

pub(crate) struct Share {
    pub(crate) userinfo: String,
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) params: BTreeMap<String, String>,
    pub(crate) name: String,
}

pub(crate) fn split_share(link: &str) -> Result<Share, ImportError> {
    let (_scheme, rest) = link
        .split_once("://")
        .ok_or_else(|| ImportError("a share link needs a scheme".to_owned()))?;
    let (before_hash, name) = match rest.split_once('#') {
        Some((a, b)) => (a, percent_decode(b)),
        None => (rest, String::new()),
    };
    let (before_query, query) = match before_hash.split_once('?') {
        Some((a, b)) => (a, b),
        None => (before_hash, ""),
    };
    let (userinfo, hostport) = match before_query.rsplit_once('@') {
        Some((a, b)) => (a, b),
        None => ("", before_query),
    };
    let (host, port) = match hostport.rsplit_once(':') {
        Some((host, port_text)) => {
            let port = port_text
                .parse()
                .map_err(|_| ImportError(format!("`{port_text}` is not a port")))?;
            (host, port)
        }
        None => (hostport, 0),
    };
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    let mut params = BTreeMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        params.insert(percent_decode(key), percent_decode(value));
    }
    Ok(Share {
        userinfo: userinfo.to_owned(),
        host: host.to_owned(),
        port,
        params,
        name,
    })
}

fn pick_name(share: &Share, fallback: &str) -> String {
    if share.name.is_empty() {
        if share.host.is_empty() {
            fallback.to_owned()
        } else {
            format!("{fallback} {}", share.host)
        }
    } else {
        share.name.clone()
    }
}

/// Parses one share link. A recognised scheme whose fields do not parse is an
/// error; an unknown scheme is reported by name, never dialled as direct.
pub fn parse_link(link: &str) -> Result<Profile, ImportError> {
    let link = link.trim();
    let scheme = link
        .split_once("://")
        .map(|(scheme, _)| scheme.to_ascii_lowercase())
        .ok_or_else(|| ImportError("a share link needs a scheme".to_owned()))?;
    if scheme == "vmess" {
        return parse_vmess(link);
    }
    let share = split_share(link)?;
    let mut profile = match scheme.as_str() {
        "vless" => {
            let parsed = ferrox_core::vless::VlessLink::parse(link)
                .map_err(|error| ImportError(format!("vless: {error:?}")))?;
            let mut profile = Profile::new(pick_name(&share, "VLESS"), Protocol::Vless);
            profile.address.clone_from(&parsed.host);
            profile.port = parsed.port;
            profile
        }
        "trojan" => {
            let parsed = ferrox_core::trojan::TrojanLink::parse(link)
                .map_err(|error| ImportError(format!("trojan: {error:?}")))?;
            let mut profile = Profile::new(pick_name(&share, "Trojan"), Protocol::Trojan);
            profile.address.clone_from(&parsed.host);
            profile.port = parsed.port;
            profile
        }
        "ss" | "shadowsocks" => parse_shadowsocks(link)?,
        "ss2022" => {
            let mut profile = parse_shadowsocks(link)?;
            profile.protocol = Protocol::Shadowsocks2022;
            profile
        }
        "hysteria2" | "hy2" => {
            let mut profile = Profile::new(pick_name(&share, "Hysteria2"), Protocol::Hysteria2);
            profile.address.clone_from(&share.host);
            profile.port = share.port;
            profile
        }
        "hysteria" | "hy" => {
            let mut profile = Profile::new(pick_name(&share, "Hysteria"), Protocol::Hysteria);
            profile.address.clone_from(&share.host);
            profile.port = share.port;
            profile
        }
        "tuic" => {
            let mut profile = Profile::new(pick_name(&share, "TUIC"), Protocol::Tuic);
            profile.address.clone_from(&share.host);
            profile.port = share.port;
            profile
        }
        "anytls" => {
            let mut profile = Profile::new(pick_name(&share, "AnyTLS"), Protocol::AnyTls);
            profile.address.clone_from(&share.host);
            profile.port = share.port;
            profile
        }
        "shadowtls" => {
            let mut profile = Profile::new(pick_name(&share, "ShadowTLS"), Protocol::ShadowTls);
            profile.address.clone_from(&share.host);
            profile.port = share.port;
            profile
        }
        "snell" => {
            let mut profile = Profile::new(pick_name(&share, "Snell"), Protocol::Snell);
            profile.address.clone_from(&share.host);
            profile.port = share.port;
            profile
        }
        "naive+https" | "naive+http" | "naive" => {
            let mut profile = Profile::new(pick_name(&share, "Naive"), Protocol::Naive);
            profile.address.clone_from(&share.host);
            profile.port = share.port;
            profile
        }
        "wireguard" | "wg" => {
            let mut profile = Profile::new(pick_name(&share, "WireGuard"), Protocol::Wireguard);
            profile.address.clone_from(&share.host);
            profile.port = share.port;
            profile
        }
        "socks" | "socks5" | "socks5h" => {
            let mut profile = Profile::new(pick_name(&share, "SOCKS"), Protocol::Socks);
            profile.address.clone_from(&share.host);
            profile.port = share.port;
            profile
        }
        "http" | "https" => {
            let mut profile = Profile::new(pick_name(&share, "HTTP"), Protocol::Http);
            profile.address.clone_from(&share.host);
            profile.port = share.port;
            profile
        }
        other => {
            return Err(ImportError(format!(
                "unsupported share scheme `{other}`: add it as a raw outbound"
            )));
        }
    };
    profile.link = Some(link.to_owned());
    if profile.name.is_empty() {
        profile.name = profile.endpoint();
    }
    Ok(profile)
}

fn parse_vmess(link: &str) -> Result<Profile, ImportError> {
    let body = link.trim_start_matches("vmess://");
    let body = body.split('#').next().unwrap_or(body);
    let bytes =
        decode_base64(body).ok_or_else(|| ImportError("vmess: body is not base64".into()))?;
    let value: Value = serde_json::from_slice(&bytes)
        .map_err(|error| ImportError(format!("vmess: body is not JSON: {error}")))?;
    let text = |key: &str| value.get(key).and_then(Value::as_str).unwrap_or_default();
    let number = |key: &str| value.get(key).and_then(Value::as_u64).unwrap_or_default();
    let address = text("add").to_owned();
    let port = u16::try_from(number("port")).unwrap_or(0);
    let name = {
        let ps = text("ps");
        if ps.is_empty() {
            format!("VMess {address}")
        } else {
            ps.to_owned()
        }
    };
    let mut profile = Profile::new(name, Protocol::Vmess);
    profile.address = address;
    profile.port = port;
    Ok(profile)
}

fn parse_shadowsocks(link: &str) -> Result<Profile, ImportError> {
    let share = split_share(link)?;
    let (userinfo, host, port): (String, String, u16) = if share.userinfo.is_empty() {
        // Legacy `ss://base64(method:password@host:port)`.
        let bytes = decode_base64(&share.host)
            .ok_or_else(|| ImportError("ss: body is not base64".into()))?;
        let text = String::from_utf8(bytes)
            .map_err(|_| ImportError("ss: body is not UTF-8".to_owned()))?;
        let (credentials, hostport) = text
            .rsplit_once('@')
            .ok_or_else(|| ImportError("ss: legacy body needs method:password@host:port".into()))?;
        let (host, port) = hostport
            .rsplit_once(':')
            .ok_or_else(|| ImportError("ss: legacy body needs a port".into()))?;
        let port = port
            .parse()
            .map_err(|_| ImportError("ss: legacy port is not a number".into()))?;
        (credentials.to_owned(), host.to_owned(), port)
    } else {
        let decoded = decode_base64(&share.userinfo).map_or_else(
            || share.userinfo.clone(),
            |bytes| String::from_utf8_lossy(&bytes).into_owned(),
        );
        (decoded, share.host.clone(), share.port)
    };
    let method = userinfo.split(':').next().unwrap_or_default();
    let protocol = if method.contains("2022") {
        Protocol::Shadowsocks2022
    } else {
        Protocol::Shadowsocks
    };
    let mut profile = Profile::new(pick_name(&share, "Shadowsocks"), protocol);
    profile.address = host;
    profile.port = port;
    Ok(profile)
}

const MAX_SUBSCRIPTION_BYTES: usize = 10 * 1024 * 1024;
const MAX_PROFILES: usize = 4096;
const MAX_RAW_PROFILE_BYTES: usize = 64 * 1024;
const MAX_YAML_FLOW_DEPTH: usize = 64;

/// Shapes the YAML deserializer cannot be trusted with: aliases used before their anchor (or as a mapping key) and flow nesting past the depth a Clash document needs. Detected without parsing, so the guard itself never recurses.
pub(crate) fn yaml_unsafe_shape(text: &str) -> bool {
    let mut depth = 0usize;
    let mut quote: Option<u8> = None;
    let bytes = text.as_bytes();
    let mut at = 0;
    while at < bytes.len() {
        let byte = bytes[at];
        if let Some(open) = quote {
            if byte == open {
                if open == b'\'' && bytes.get(at + 1) == Some(&b'\'') {
                    at += 1;
                } else {
                    quote = None;
                }
            }
        } else {
            match byte {
                b'\'' | b'"' => quote = Some(byte),
                b'[' | b'{' => {
                    depth += 1;
                    if depth > MAX_YAML_FLOW_DEPTH {
                        return true;
                    }
                }
                b']' | b'}' => depth = depth.saturating_sub(1),
                _ => {}
            }
        }
        at += 1;
    }
    let mut anchors: Vec<String> = Vec::new();
    let mut chars = text.chars().peekable();
    let mut previous = ' ';
    while let Some(ch) = chars.next() {
        if ch != '&' && ch != '*' {
            previous = ch;
            continue;
        }
        if previous.is_ascii_alphanumeric() {
            previous = ch;
            continue;
        }
        let mut name = String::new();
        while let Some(&next) = chars.peek() {
            if next.is_ascii_alphanumeric() || next == '_' || next == '-' {
                name.push(chars.next().unwrap_or_default());
            } else {
                break;
            }
        }
        if ch == '&' {
            if !name.is_empty() {
                anchors.push(name);
            }
        } else if !name.is_empty() && !anchors.iter().any(|anchor| anchor == &name) {
            return true;
        }
        previous = ' ';
    }
    for line in text.lines() {
        let key = line.split(':').next().unwrap_or("");
        if key.trim_start_matches("- ").trim_start().starts_with('*') {
            return true;
        }
    }
    false
}

/// Detects the subscription body shape. A body that parses as YAML with a
/// `proxies:` key is Clash; one that parses as JSON with `outbounds` is
/// sing-box; anything else is the v2rayN link list.
pub fn detect_format(text: &str) -> SubscriptionFormat {
    let trimmed = text.trim_start();
    if trimmed.starts_with('{')
        && let Ok(value) = serde_json::from_str::<Value>(trimmed)
        && value.get("outbounds").is_some()
    {
        return SubscriptionFormat::SingBox;
    }
    if !yaml_unsafe_shape(trimmed)
        && let Ok(value) = serde_yaml_ng::from_str::<serde_yaml_ng::Value>(trimmed)
        && let Some(mapping) = value.as_mapping()
        && mapping.contains_key(serde_yaml_ng::Value::String("proxies".to_owned()))
    {
        return SubscriptionFormat::Clash;
    }
    SubscriptionFormat::V2ray
}

/// Parses a subscription body into profiles.
pub fn parse_subscription(
    text: &str,
    format: SubscriptionFormat,
) -> Result<Vec<Profile>, ImportError> {
    if text.len() > MAX_SUBSCRIPTION_BYTES {
        return Err(ImportError("subscription is too large".to_owned()));
    }
    match format {
        SubscriptionFormat::V2ray => parse_v2ray_list(text),
        SubscriptionFormat::Clash => parse_clash(text),
        SubscriptionFormat::SingBox => parse_singbox(text),
    }
}

fn parse_v2ray_list(text: &str) -> Result<Vec<Profile>, ImportError> {
    let decoded = decode_base64(text)
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .unwrap_or_else(|| text.to_owned());
    let mut profiles = Vec::new();
    let mut errors = Vec::new();
    for line in decoded.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        if line.len() > 8192 {
            errors.push("share link is too long".to_owned());
            continue;
        }
        match parse_link(line) {
            Ok(profile) => {
                if profiles.len() >= MAX_PROFILES {
                    return Err(ImportError("subscription has too many profiles".to_owned()));
                }
                profiles.push(profile);
            }
            Err(error) => errors.push(error.0),
        }
    }
    if profiles.is_empty() && !errors.is_empty() {
        return Err(ImportError(errors.join("; ")));
    }
    Ok(profiles)
}

fn yaml_str<'a>(value: &'a serde_yaml_ng::Value, key: &str) -> Option<&'a str> {
    value.get(key).and_then(serde_yaml_ng::Value::as_str)
}

fn yaml_u16(value: &serde_yaml_ng::Value, key: &str) -> Option<u16> {
    value
        .get(key)
        .and_then(serde_yaml_ng::Value::as_u64)
        .and_then(|n| u16::try_from(n).ok())
}

fn parse_clash(text: &str) -> Result<Vec<Profile>, ImportError> {
    if yaml_unsafe_shape(text) {
        return Err(ImportError(
            "clash: unsupported YAML alias or nesting".to_owned(),
        ));
    }
    let value: serde_yaml_ng::Value =
        serde_yaml_ng::from_str(text).map_err(|error| ImportError(format!("clash: {error}")))?;
    let proxies = value
        .get("proxies")
        .and_then(serde_yaml_ng::Value::as_sequence)
        .ok_or_else(|| ImportError("clash: no `proxies:` list".to_owned()))?;
    let mut profiles = Vec::new();
    for proxy in proxies {
        let kind = yaml_str(proxy, "type")
            .unwrap_or("unknown")
            .to_ascii_lowercase();
        let protocol = match kind.as_str() {
            "vless" => Protocol::Vless,
            "vmess" => Protocol::Vmess,
            "trojan" => Protocol::Trojan,
            "ss" | "shadowsocks" => Protocol::Shadowsocks,
            "hysteria" => Protocol::Hysteria,
            "hysteria2" | "hy2" => Protocol::Hysteria2,
            "tuic" => Protocol::Tuic,
            "anytls" => Protocol::AnyTls,
            "shadowtls" => Protocol::ShadowTls,
            "snell" => Protocol::Snell,
            "naive" => Protocol::Naive,
            "wireguard" => Protocol::Wireguard,
            "socks5" | "socks" => Protocol::Socks,
            "http" => Protocol::Http,
            _ => Protocol::Unknown,
        };
        let mut profile = Profile::new(
            yaml_str(proxy, "name").unwrap_or(&kind).to_owned(),
            protocol,
        );
        yaml_str(proxy, "server")
            .unwrap_or_default()
            .clone_into(&mut profile.address);
        profile.port = yaml_u16(proxy, "port").unwrap_or(0);
        profile.raw = serde_json::to_string(proxy)
            .ok()
            .filter(|raw| raw.len() <= MAX_RAW_PROFILE_BYTES);
        if profiles.len() >= MAX_PROFILES {
            return Err(ImportError("clash: too many proxies".to_owned()));
        }
        profiles.push(profile);
    }
    Ok(profiles)
}

fn parse_singbox(text: &str) -> Result<Vec<Profile>, ImportError> {
    let value: Value =
        serde_json::from_str(text).map_err(|error| ImportError(format!("sing-box: {error}")))?;
    let outbounds = value
        .get("outbounds")
        .and_then(Value::as_array)
        .ok_or_else(|| ImportError("sing-box: no `outbounds` array".to_owned()))?;
    let mut profiles = Vec::new();
    for outbound in outbounds {
        let kind = outbound
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_ascii_lowercase();
        let protocol = match kind.as_str() {
            "vless" => Protocol::Vless,
            "vmess" => Protocol::Vmess,
            "trojan" => Protocol::Trojan,
            "shadowsocks" => Protocol::Shadowsocks,
            "hysteria" => Protocol::Hysteria,
            "hysteria2" => Protocol::Hysteria2,
            "tuic" => Protocol::Tuic,
            "anytls" => Protocol::AnyTls,
            "shadowtls" => Protocol::ShadowTls,
            "snell" => Protocol::Snell,
            "naive" => Protocol::Naive,
            "wireguard" => Protocol::Wireguard,
            "socks" => Protocol::Socks,
            "http" => Protocol::Http,
            "direct" | "block" | "dns" | "selector" | "urltest" => continue,
            _ => Protocol::Unknown,
        };
        let mut profile = Profile::new(
            outbound
                .get("tag")
                .and_then(Value::as_str)
                .unwrap_or(&kind)
                .to_owned(),
            protocol,
        );
        outbound
            .get("server")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .clone_into(&mut profile.address);
        profile.port = outbound
            .get("server_port")
            .and_then(Value::as_u64)
            .and_then(|n| u16::try_from(n).ok())
            .unwrap_or(0);
        profile.raw = Some(outbound.to_string()).filter(|raw| raw.len() <= MAX_RAW_PROFILE_BYTES);
        if profiles.len() >= MAX_PROFILES {
            return Err(ImportError("sing-box: too many outbounds".to_owned()));
        }
        profiles.push(profile);
    }
    Ok(profiles)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_vless_link_parses() {
        let profile = parse_link(
            "vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls&type=ws&path=%2Fws#Node",
        )
        .expect("vless");
        assert_eq!(profile.protocol, Protocol::Vless);
        assert_eq!(profile.address, "example.com");
        assert_eq!(profile.port, 443);
        assert_eq!(profile.name, "Node");
    }

    #[test]
    fn a_trojan_link_parses() {
        let profile =
            parse_link("trojan://secret@example.com:443?sni=example.com#T").expect("trojan");
        assert_eq!(profile.protocol, Protocol::Trojan);
        assert_eq!(profile.port, 443);
    }

    #[test]
    fn a_snell_link_parses() {
        let profile =
            parse_link("snell://the-psk@example.com:8388?version=5#S").expect("snell");
        assert_eq!(profile.protocol, Protocol::Snell);
        assert_eq!(profile.address, "example.com");
        assert_eq!(profile.port, 8388);
    }

    #[test]
    fn a_vmess_link_parses() {
        let body = serde_json::json!({
            "v": "2", "ps": "V", "add": "example.com", "port": "443",
            "id": "11111111-1111-1111-1111-111111111111", "aid": "0", "net": "ws"
        });
        let link = format!(
            "vmess://{}",
            STANDARD.encode(serde_json::to_vec(&body).expect("json"))
        );
        let profile = parse_link(&link).expect("vmess");
        assert_eq!(profile.protocol, Protocol::Vmess);
        assert_eq!(profile.address, "example.com");
        assert_eq!(profile.name, "V");
    }

    #[test]
    fn a_v2ray_subscription_decodes_links() {
        let links = "vless://11111111-1111-1111-1111-111111111111@a.example:443#A\n\
                     trojan://secret@b.example:443#B";
        let encoded = STANDARD.encode(links);
        let profiles = parse_subscription(&encoded, SubscriptionFormat::V2ray).expect("list");
        assert_eq!(profiles.len(), 2);
        assert_eq!(profiles[0].name, "A");
    }

    #[test]
    fn a_clash_document_parses() {
        let yaml =
            "proxies:\n  - name: C\n    type: trojan\n    server: c.example\n    port: 443\n";
        let profiles = parse_subscription(yaml, SubscriptionFormat::Clash).expect("clash");
        assert_eq!(profiles.len(), 1);
        assert_eq!(profiles[0].protocol, Protocol::Trojan);
        assert_eq!(profiles[0].port, 443);
    }

    #[test]
    fn a_singbox_document_parses() {
        let json = r#"{"outbounds":[{"type":"vless","tag":"S","server":"s.example","server_port":443},{"type":"direct","tag":"direct"}]}"#;
        let profiles = parse_subscription(json, SubscriptionFormat::SingBox).expect("sing-box");
        assert_eq!(profiles.len(), 1);
        assert_eq!(profiles[0].protocol, Protocol::Vless);
    }

    #[test]
    fn subscription_profile_count_is_capped() {
        let many = "ss://a@b.example:1\n".repeat(MAX_PROFILES + 1);
        assert!(parse_subscription(&many, SubscriptionFormat::V2ray).is_err());
        let deep = format!("proxies: [{}]", "[".repeat(200));
        assert!(parse_subscription(&deep, SubscriptionFormat::Clash).is_err());
        assert!(yaml_unsafe_shape("proxies:\n  - *missing\n"));
        assert!(!yaml_unsafe_shape(
            "proxies:\n  - &a\n    name: x\n  - *a\n"
        ));
    }

    #[test]
    fn format_detection_separates_the_three_families() {
        assert_eq!(
            detect_format("proxies:\n  - {}\n"),
            SubscriptionFormat::Clash
        );
        assert_eq!(
            detect_format(r#"{"outbounds":[]}"#),
            SubscriptionFormat::SingBox
        );
        assert_eq!(
            detect_format("vless://a@example.com:1"),
            SubscriptionFormat::V2ray
        );
    }
}
