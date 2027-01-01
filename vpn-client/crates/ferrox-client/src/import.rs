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
pub(crate) fn decode_base64(text: &str) -> Option<Vec<u8>> {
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

#[derive(Clone)]
pub(crate) struct Share {
    pub(crate) userinfo: String,
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) params: BTreeMap<String, String>,
    pub(crate) name: String,
}

pub(crate) fn split_share(link: &str) -> Result<Share, ImportError> {
    let (scheme, rest) = link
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
    let (host, port) = host_port(
        hostport,
        default_port_for_scheme(&scheme.to_ascii_lowercase()),
    )?;
    if host.is_empty() {
        return Err(ImportError("a share link needs a host".to_owned()));
    }
    let scheme_lower = scheme.to_ascii_lowercase();
    if (matches!(
        scheme_lower.as_str(),
        "vless" | "trojan" | "tuic" | "juicity" | "anytls" | "shadowtls" | "shadow-tls" | "naive"
    ) || scheme_lower.starts_with("naive+"))
        && userinfo.is_empty()
    {
        return Err(ImportError(
            "a share link needs credentials for this scheme".to_owned(),
        ));
    }
    let mut params = BTreeMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        params.insert(
            percent_decode(key).to_ascii_lowercase(),
            percent_decode(value),
        );
    }
    Ok(Share {
        userinfo: percent_decode(userinfo),
        host,
        port,
        params,
        name,
    })
}

/// Split a link's hostport the way Go's `SplitHostPort` does: brackets name an IPv6 host, one colon splits host/port, anything else is the host at the default port. An explicit port must be 1..=65535.
pub(crate) fn host_port(hostport: &str, default_port: u16) -> Result<(String, u16), ImportError> {
    let parse_port = |text: &str| -> Result<u16, ImportError> {
        let port: u16 = text
            .parse()
            .map_err(|_| ImportError(format!("`{text}` is not a port")))?;
        if port == 0 {
            return Err(ImportError(format!("`{text}` is not a port")));
        }
        Ok(port)
    };
    if let Some(rest) = hostport.strip_prefix('[') {
        return match rest.split_once(']') {
            Some((inside, "")) => Ok((inside.to_owned(), default_port)),
            Some((inside, after)) => match after.strip_prefix(':') {
                Some(text) => Ok((inside.to_owned(), parse_port(text)?)),
                None => Err(ImportError(format!("`{hostport}` is not a host:port"))),
            },
            None => Err(ImportError(format!("`{hostport}` is not a host:port"))),
        };
    }
    if hostport.matches(':').count() == 1 {
        let (host, text) = hostport.split_once(':').expect("one colon counted");
        return Ok((host.to_owned(), parse_port(text)?));
    }
    Ok((hostport.to_owned(), default_port))
}

fn default_port_for_scheme(scheme: &str) -> u16 {
    match scheme {
        "snell" | "ss" | "ss2022" | "shadowsocks" => 8388,
        "wg" | "wireguard" => 51820,
        "ssh" => 22,
        "socks" | "socks5" | "socks5h" => 1080,
        "http" => 80,
        _ => 443,
    }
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

fn plain_profile(share: &Share, name: &str, protocol: Protocol) -> Profile {
    let mut profile = Profile::new(pick_name(share, name), protocol);
    profile.address.clone_from(&share.host);
    profile.port = share.port;
    profile
}

/// Parses one share link. A recognised scheme whose fields do not parse is an
/// error; an unknown scheme is reported by name, never dialled as direct.
pub fn parse_link(link: &str) -> Result<Profile, ImportError> {
    if link.len() > MAX_RAW_PROFILE_BYTES {
        return Err(ImportError(
            "a share link above 64 KiB is refused".to_owned(),
        ));
    }
    let link = link.trim();
    let scheme = link
        .split_once("://")
        .map(|(scheme, _)| scheme.to_ascii_lowercase())
        .ok_or_else(|| ImportError("a share link needs a scheme".to_owned()))?;
    if scheme == "vmess" {
        return parse_vmess(link);
    }
    if scheme == "openconnect" {
        return parse_openconnect(link);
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
        "hysteria2" | "hy2" => plain_profile(&share, "Hysteria2", Protocol::Hysteria2),
        "hysteria" | "hy" => plain_profile(&share, "Hysteria", Protocol::Hysteria),
        "tuic" => plain_profile(&share, "TUIC", Protocol::Tuic),
        "juicity" => plain_profile(&share, "Juicity", Protocol::Juicity),
        "anytls" => plain_profile(&share, "AnyTLS", Protocol::AnyTls),
        "shadowtls" | "shadow-tls" => plain_profile(&share, "ShadowTLS", Protocol::ShadowTls),
        "snell" => plain_profile(&share, "Snell", Protocol::Snell),
        "naive+https" | "naive+http" | "naive" => plain_profile(&share, "Naive", Protocol::Naive),
        "wireguard" | "wg" => plain_profile(&share, "WireGuard", Protocol::Wireguard),
        "ssh" => plain_profile(&share, "SSH", Protocol::Ssh),
        "socks" | "socks5" | "socks5h" => plain_profile(&share, "SOCKS", Protocol::Socks),
        "http" | "https" => plain_profile(&share, "HTTP", Protocol::Http),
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
    let body = link.split_once("://").map_or(link, |(_, rest)| rest);
    let body = body.split('#').next().unwrap_or(body);
    if body
        .split_once('?')
        .map_or(body, |(head, _)| head)
        .contains('@')
    {
        let share = split_share(link)?;
        let mut profile = Profile::new(pick_name(&share, "VMess"), Protocol::Vmess);
        profile.address = share.host;
        profile.port = share.port;
        profile.link = Some(link.to_owned());
        return Ok(profile);
    }
    let bytes =
        decode_base64(body).ok_or_else(|| ImportError("vmess: body is not base64".into()))?;
    let value: Value = serde_json::from_slice(&bytes)
        .map_err(|error| ImportError(format!("vmess: body is not JSON: {error}")))?;
    let text = |key: &str| value.get(key).and_then(Value::as_str).unwrap_or_default();
    let address = text("add").to_owned();
    // A vmess link spells the port as a string; a numeric port is the same value.
    let port = value
        .get("port")
        .and_then(|port| {
            port.as_u64()
                .or_else(|| port.as_str().and_then(|text| text.parse().ok()))
        })
        .and_then(|port| u16::try_from(port).ok())
        .filter(|port| *port != 0)
        .ok_or_else(|| ImportError("vmess: a port is required".to_owned()))?;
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
    // Keep the original link: without it the editor decomposes an empty credential and a rename-only save silently destroys the profile.
    profile.link = Some(link.to_owned());
    Ok(profile)
}

/// Whether the text carries the directives only an `OpenVPN` client profile has: at least one `remote` plus embedded material or user auth.
pub fn looks_like_openvpn(text: &str) -> bool {
    let mut remote = false;
    let mut marker = false;
    for line in text.lines() {
        let line = line.trim_start();
        if line.starts_with("remote ") {
            remote = true;
        }
        if line.starts_with("<ca>")
            || line.starts_with("<tls-auth>")
            || line.starts_with("auth-user-pass")
        {
            marker = true;
        }
    }
    remote && marker
}

/// Parse when the text looks like an `.ovpn` profile; `None` leaves the other importers in charge.
pub fn parse_openvpn_if(text: &str) -> Option<Result<Profile, ImportError>> {
    looks_like_openvpn(text).then(|| parse_openvpn(text))
}

/// Parses a pasted/file `.ovpn` client profile into a raw-outbound `OpenVPN` profile. Interactive credentials (`auth-user-pass`) stay empty for the editor to fill; embedded `<ca>`/`<cert>`/`<key>`/`<tls-auth>` blocks carry over verbatim.
#[allow(clippy::too_many_lines)]
pub fn parse_openvpn(text: &str) -> Result<Profile, ImportError> {
    if text.len() > 1024 * 1024 {
        return Err(ImportError("OpenVPN profile is too large".to_owned()));
    }
    let mut form = crate::config::OpenVpnForm::default();
    let mut block: Option<(&str, String)> = None;
    let mut network_directive = String::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if let Some((tag, body)) = &mut block {
            if line == format!("</{tag}>") {
                let body = body.trim_end().to_owned();
                match *tag {
                    "ca" => form.ca_cert = body,
                    "cert" => form.client_cert = body,
                    "key" => form.client_key = body,
                    "tls-auth" => form.auth_key = body,
                    _ => {}
                }
                block = None;
            } else if !body.is_empty() {
                body.push('\n');
                body.push_str(line);
            } else {
                body.push_str(line);
            }
            continue;
        }
        if line.starts_with('<') && line.ends_with('>') && !line.starts_with("</") {
            block = Some((
                match line {
                    "<ca>" => "ca",
                    "<cert>" => "cert",
                    "<key>" => "key",
                    "<tls-auth>" => "tls-auth",
                    _ => "",
                },
                String::new(),
            ));
            continue;
        }
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        let mut words = line.split_whitespace();
        let Some(directive) = words.next() else {
            continue;
        };
        let args: Vec<&str> = words.collect();
        match directive {
            "remote" => {
                let Some(host) = args.first() else { continue };
                let port = args
                    .get(1)
                    .and_then(|text| text.parse().ok())
                    .unwrap_or(1194);
                let network = args.get(2).map_or("", |proto| proto).to_owned();
                if form.server.is_empty() {
                    form.server.clear();
                    form.server.push_str(host);
                    form.port = port;
                    if !network.is_empty() {
                        form.network = network;
                    }
                } else {
                    form.extra_servers.push(((*host).to_owned(), port, network));
                }
            }
            "proto" => {
                if let Some(proto) = args.first() {
                    network_directive.clear();
                    network_directive.push_str(proto);
                }
            }
            "auth" => {
                if let Some(digest) = args.first() {
                    form.auth.clear();
                    form.auth.push_str(digest);
                }
            }
            "data-ciphers" => {
                if let Some(list) = args.first() {
                    form.data_ciphers.clear();
                    form.data_ciphers.push_str(list);
                }
            }
            "key-direction" => {
                if let Some(dir) = args.first() {
                    form.auth_direction.clear();
                    form.auth_direction.push_str(dir);
                }
            }
            _ => {}
        }
    }
    if form.server.is_empty() {
        return Err(ImportError(
            "OpenVPN profile has no `remote` directive".to_owned(),
        ));
    }
    if form.network.is_empty() {
        form.network = network_directive;
    }
    let mut profile = Profile::new(format!("OpenVPN {}", form.server), Protocol::OpenVpn);
    profile.address.clone_from(&form.server);
    profile.port = form.port;
    profile.raw = Some(crate::config::openvpn_outbound_json(&form));
    Ok(profile)
}

fn parse_openconnect(link: &str) -> Result<Profile, ImportError> {
    // `openconnect://[user[:pass]@]host[:port][/path][?group=G][#name]`
    let rest = link.split_once("://").map_or("", |(_, rest)| rest);
    let (rest, name) = match rest.split_once('#') {
        Some((before, frag)) => (before, percent_decode(frag)),
        None => (rest, String::new()),
    };
    let (before_query, query) = match rest.split_once('?') {
        Some((before, q)) => (before, q),
        None => (rest, ""),
    };
    let (userinfo, hostpath) = match before_query.rsplit_once('@') {
        Some((info, hp)) => (percent_decode(info), hp),
        None => (String::new(), before_query),
    };
    let (hostport, path) = match hostpath.split_once('/') {
        Some((head, tail)) => (head, format!("/{tail}")),
        None => (hostpath, String::new()),
    };
    let (host, port) = host_port(hostport, 443)?;
    let (username, password) = match userinfo.split_once(':') {
        Some((user, pass)) => (user.to_owned(), pass.to_owned()),
        None => (userinfo, String::new()),
    };
    let mut auth_group = String::new();
    for pair in query.split('&') {
        if let Some((key, value)) = pair.split_once('=')
            && key == "group"
        {
            auth_group = percent_decode(value);
        }
    }
    let display_host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.clone()
    };
    let form = crate::config::OpenConnectForm {
        server: format!("https://{display_host}:{port}{path}"),
        username,
        password,
        auth_group,
        cookie: String::new(),
    };
    let mut profile = Profile::new(
        if name.is_empty() {
            format!("OpenConnect {host}")
        } else {
            name
        },
        Protocol::OpenConnect,
    );
    profile.address = host;
    profile.port = port;
    profile.raw = Some(crate::config::openconnect_outbound_json(&form));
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
        let (host, port) = host_port(hostport, 8388)?;
        (credentials.to_owned(), host, port)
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

/// Expanded-node budget for YAML documents: alias replay is counted as the deserializer emits it, so a billion-laughs document aborts during the counting pass instead of materializing gigabytes first.
const MAX_YAML_EXPANDED_NODES: usize = 200_000;
const MAX_YAML_PARSE_DEPTH: usize = 64;

struct YamlBudget {
    nodes: std::cell::Cell<usize>,
}

impl YamlBudget {
    fn step(&self) -> Result<(), String> {
        let next = self.nodes.get() + 1;
        if next > MAX_YAML_EXPANDED_NODES {
            return Err("yaml: expanded node budget exceeded".to_owned());
        }
        self.nodes.set(next);
        Ok(())
    }
}

use ::serde::de::{DeserializeSeed as _, VariantAccess as _};

struct BudgetSeed<'a> {
    budget: &'a YamlBudget,
    depth: usize,
}

struct BudgetVisitor<'a> {
    budget: &'a YamlBudget,
    depth: usize,
}

impl<'de> ::serde::de::Visitor<'de> for BudgetVisitor<'_> {
    type Value = ();

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("any YAML value")
    }

    fn visit_bool<E: ::serde::de::Error>(self, _value: bool) -> Result<(), E> {
        self.budget.step().map_err(E::custom)
    }

    fn visit_i64<E: ::serde::de::Error>(self, _value: i64) -> Result<(), E> {
        self.budget.step().map_err(E::custom)
    }

    fn visit_u64<E: ::serde::de::Error>(self, _value: u64) -> Result<(), E> {
        self.budget.step().map_err(E::custom)
    }

    fn visit_f64<E: ::serde::de::Error>(self, _value: f64) -> Result<(), E> {
        self.budget.step().map_err(E::custom)
    }

    fn visit_str<E: ::serde::de::Error>(self, _value: &str) -> Result<(), E> {
        self.budget.step().map_err(E::custom)
    }

    fn visit_string<E: ::serde::de::Error>(self, _value: String) -> Result<(), E> {
        self.budget.step().map_err(E::custom)
    }

    fn visit_unit<E: ::serde::de::Error>(self) -> Result<(), E> {
        self.budget.step().map_err(E::custom)
    }

    fn visit_none<E: ::serde::de::Error>(self) -> Result<(), E> {
        self.budget.step().map_err(E::custom)
    }

    fn visit_some<D>(self, deserializer: D) -> Result<(), D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        self.budget.step().map_err(::serde::de::Error::custom)?;
        BudgetSeed {
            budget: self.budget,
            depth: self.depth,
        }
        .deserialize(deserializer)
    }

    fn visit_seq<A: ::serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        self.budget.step().map_err(::serde::de::Error::custom)?;
        if self.depth > MAX_YAML_PARSE_DEPTH {
            return Err(::serde::de::Error::custom("yaml: nesting too deep"));
        }
        while seq
            .next_element_seed(BudgetSeed {
                budget: self.budget,
                depth: self.depth + 1,
            })?
            .is_some()
        {}
        Ok(())
    }

    fn visit_map<A: ::serde::de::MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        self.budget.step().map_err(::serde::de::Error::custom)?;
        if self.depth > MAX_YAML_PARSE_DEPTH {
            return Err(::serde::de::Error::custom("yaml: nesting too deep"));
        }
        while let Some(()) = map.next_key_seed::<BudgetSeed<'_>>(BudgetSeed {
            budget: self.budget,
            depth: self.depth + 1,
        })? {
            map.next_value_seed(BudgetSeed {
                budget: self.budget,
                depth: self.depth + 1,
            })?;
        }
        Ok(())
    }

    fn visit_enum<A: ::serde::de::EnumAccess<'de>>(self, data: A) -> Result<(), A::Error> {
        self.budget.step().map_err(::serde::de::Error::custom)?;
        let (_variant, access) = data.variant::<String>()?;
        access.newtype_variant_seed(BudgetSeed {
            budget: self.budget,
            depth: self.depth + 1,
        })
    }
}

impl<'de> ::serde::de::DeserializeSeed<'de> for BudgetSeed<'_> {
    type Value = ();

    fn deserialize<D>(self, deserializer: D) -> Result<(), D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(BudgetVisitor {
            budget: self.budget,
            depth: self.depth,
        })
    }
}

/// Parse YAML into a `Value` only after a counting pass proves the alias-expanded document fits the node/depth budget. Used at every remote-content YAML entry (subscriptions, raw config launch).
pub(crate) fn yaml_value_budgeted(text: &str) -> Result<serde_yaml_ng::Value, String> {
    let budget = YamlBudget {
        nodes: std::cell::Cell::new(0),
    };
    for document in serde_yaml_ng::Deserializer::from_str(text) {
        BudgetSeed {
            budget: &budget,
            depth: 0,
        }
        .deserialize(document)
        .map_err(|error| error.to_string())?;
    }
    serde_yaml_ng::from_str(text).map_err(|error| error.to_string())
}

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
    {
        if value.get("protocol").is_some() && value.get("type").is_none() {
            return SubscriptionFormat::Xray;
        }
        if value.get("outbounds").is_some() {
            let xray = value
                .get("outbounds")
                .and_then(Value::as_array)
                .is_some_and(|outbounds| {
                    outbounds.iter().any(|outbound| {
                        outbound.get("protocol").is_some() && outbound.get("type").is_none()
                    })
                });
            return if xray {
                SubscriptionFormat::Xray
            } else {
                SubscriptionFormat::SingBox
            };
        }
    }
    if !yaml_unsafe_shape(trimmed)
        && let Ok(value) = yaml_value_budgeted(trimmed)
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
        SubscriptionFormat::Xray => parse_xray(text),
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
        yaml_value_budgeted(text).map_err(|error| ImportError(format!("clash: {error}")))?;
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
            "hysteria" | "hy" => Protocol::Hysteria,
            "hysteria2" | "hy2" => Protocol::Hysteria2,
            "tuic" => Protocol::Tuic,
            "juicity" => Protocol::Juicity,
            "anytls" => Protocol::AnyTls,
            "shadowtls" | "shadow-tls" => Protocol::ShadowTls,
            "snell" => Protocol::Snell,
            "naive" | "naive+https" | "naive+http" => Protocol::Naive,
            "wireguard" => Protocol::Wireguard,
            "ssh" => Protocol::Ssh,
            "socks5" | "socks" => Protocol::Socks,
            "http" => Protocol::Http,
            "sstp" | "sstp-client" => Protocol::Sstp,
            "slipstream" => Protocol::Slipstream,
            "openvpn" => Protocol::OpenVpn,
            "openconnect" => Protocol::OpenConnect,
            "ikev2" | "ikev2-client" => Protocol::Ikev2,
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

/// A document runs whole when it carries entry points, routing or a balancer (or fakeDns/reverse shaping): splitting those to fit the per-outbound cap would drop their rules. Bare metadata keys (`stats`, `dns`, `policy`, observatories) alone do not collapse a multi-proxy import into one profile.
fn xray_runs_whole(value: &Value) -> bool {
    let non_empty_array = |key: &str| {
        value
            .get(key)
            .and_then(Value::as_array)
            .is_some_and(|items| !items.is_empty())
    };
    non_empty_array("routing")
        || non_empty_array("inbounds")
        || non_empty_array("balancers")
        || value.get("fakeDns").is_some()
        || value.get("reverse").is_some()
}

/// An xray document: one that carries entry points, routing, DNS or a balancer runs as one profile
/// so none of it is dropped; a bare `outbounds` list splits into per-outbound profiles.
fn parse_xray(text: &str) -> Result<Vec<Profile>, ImportError> {
    let value: Value =
        serde_json::from_str(text).map_err(|error| ImportError(format!("xray: {error}")))?;
    let outbounds: Vec<&Value> = match value.get("outbounds").and_then(Value::as_array) {
        Some(outbounds) => outbounds.iter().collect(),
        None if value.get("protocol").is_some() => vec![&value],
        None => return Err(ImportError("xray: no `outbounds` array".to_owned())),
    };
    if xray_runs_whole(&value)
        && let Some(profile) = whole_xray_profile(&value, &outbounds)
    {
        return Ok(vec![profile]);
    }
    let mut profiles = Vec::new();
    for outbound in outbounds {
        let name = outbound
            .get("protocol")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_ascii_lowercase();
        let Some(protocol) = xray_protocol(&name) else {
            continue;
        };
        let Some((address, port)) = xray_endpoint(protocol, outbound.get("settings")) else {
            continue;
        };
        let mut profile = Profile::new(
            outbound
                .get("tag")
                .and_then(Value::as_str)
                .filter(|tag| !tag.is_empty())
                .unwrap_or(protocol.label())
                .to_owned(),
            protocol,
        );
        profile.address = address;
        profile.port = port;
        let mut raw_outbound = (*outbound).clone();
        normalize_xray_outbound(&mut raw_outbound);
        profile.raw =
            Some(raw_outbound.to_string()).filter(|raw| raw.len() <= MAX_RAW_PROFILE_BYTES);
        if profiles.len() >= MAX_PROFILES {
            return Err(ImportError("xray: too many outbounds".to_owned()));
        }
        profiles.push(profile);
    }
    if profiles.is_empty() {
        return Err(ImportError("No usable xray outbounds".to_owned()));
    }
    Ok(profiles)
}

fn whole_xray_profile(value: &Value, outbounds: &[&Value]) -> Option<Profile> {
    // A document with routing runs whole; splitting it to fit the per-outbound cap would drop the rules.
    let mut whole = value.clone();
    normalize_xray_document(&mut whole);
    let serialized = whole.to_string();
    for (index, outbound) in outbounds.iter().enumerate() {
        let name = outbound
            .get("protocol")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_ascii_lowercase();
        let Some(protocol) = xray_protocol(&name) else {
            continue;
        };
        let Some((address, port)) = xray_endpoint(protocol, outbound.get("settings")) else {
            continue;
        };
        let mut profile = Profile::new(
            outbound
                .get("tag")
                .and_then(Value::as_str)
                .filter(|tag| !tag.is_empty())
                .unwrap_or("Imported config")
                .to_owned(),
            protocol,
        );
        profile.address = address;
        profile.port = port;
        profile.chosen_outbound = Some(index);
        profile.raw = Some(serialized);
        return Some(profile);
    }
    None
}

pub(crate) fn normalize_xray_outbound(outbound: &mut Value) {
    let Some(object) = outbound.as_object_mut() else {
        return;
    };
    let Some(name) = object
        .get("protocol")
        .and_then(Value::as_str)
        .map(str::to_ascii_lowercase)
    else {
        return;
    };
    let canonical = match name.as_str() {
        "ss" | "ss2022" => "shadowsocks",
        "hy" | "hysteria2" | "hy2" => "hysteria",
        "shadow-tls" => "shadowtls",
        "naive+https" | "naive+http" => "naive",
        "wg" => "wireguard",
        _ => return,
    };
    object.insert("protocol".to_owned(), Value::String(canonical.to_owned()));
}

pub(crate) fn normalize_xray_document(value: &mut Value) {
    if let Some(outbounds) = value.get_mut("outbounds").and_then(Value::as_array_mut) {
        for outbound in outbounds {
            normalize_xray_outbound(outbound);
        }
    } else {
        normalize_xray_outbound(value);
    }
}

fn xray_protocol(name: &str) -> Option<Protocol> {
    match name {
        "vless" => Some(Protocol::Vless),
        "vmess" => Some(Protocol::Vmess),
        "trojan" => Some(Protocol::Trojan),
        "shadowsocks" | "ss" => Some(Protocol::Shadowsocks),
        "ss2022" => Some(Protocol::Shadowsocks2022),
        "hysteria" | "hy" => Some(Protocol::Hysteria),
        "hysteria2" | "hy2" => Some(Protocol::Hysteria2),
        "tuic" => Some(Protocol::Tuic),
        "juicity" => Some(Protocol::Juicity),
        "anytls" => Some(Protocol::AnyTls),
        "shadowtls" | "shadow-tls" => Some(Protocol::ShadowTls),
        "snell" => Some(Protocol::Snell),
        "naive" | "naive+https" | "naive+http" => Some(Protocol::Naive),
        "wireguard" | "wg" => Some(Protocol::Wireguard),
        "ssh" => Some(Protocol::Ssh),
        "socks" => Some(Protocol::Socks),
        "http" => Some(Protocol::Http),
        "openvpn" => Some(Protocol::OpenVpn),
        "openconnect" => Some(Protocol::OpenConnect),
        "sstp" | "sstp-client" => Some(Protocol::Sstp),
        "slipstream" => Some(Protocol::Slipstream),
        "ikev2" | "ikev2-client" => Some(Protocol::Ikev2),
        _ => None,
    }
}

/// The dial pair: `peers[0]` for `WireGuard`, xray's simplified `settings.address` whenever it is
/// set (it wins even beside a `vnext`), else `vnext[0]`/`servers[0]`.
fn xray_endpoint(protocol: Protocol, settings: Option<&Value>) -> Option<(String, u16)> {
    let settings = settings?;
    if matches!(protocol, Protocol::Wireguard) {
        let endpoint = settings
            .get("peers")
            .and_then(Value::as_array)?
            .first()?
            .get("endpoint")
            .and_then(Value::as_str)?;
        return parse_host_port(endpoint);
    }
    if matches!(protocol, Protocol::Slipstream) {
        return slipstream_endpoint(settings);
    }
    if matches!(
        protocol,
        Protocol::Sstp | Protocol::OpenVpn | Protocol::OpenConnect | Protocol::Ikev2
    ) {
        return tunnel_endpoint(settings, protocol);
    }
    let vnext = matches!(protocol, Protocol::Vless | Protocol::Vmess);
    // A flat `address` on settings is authoritative: without a valid flat port there is no usable endpoint, never a silent fall-through to vnext.
    if settings
        .get("address")
        .and_then(Value::as_str)
        .is_some_and(|address| !address.trim().is_empty())
    {
        return endpoint_of(settings);
    }
    let key = if vnext { "vnext" } else { "servers" };
    endpoint_of(settings.get(key).and_then(Value::as_array)?.first()?)
}

fn host_port_or_default(text: &str, default_port: u16) -> Option<(String, u16)> {
    let text = text.trim();
    if text.is_empty() {
        return None;
    }
    if text.contains("://") || text.contains(['/', '?', '#', '@']) {
        return None;
    }
    if let Some(endpoint) = parse_host_port(text) {
        return Some(endpoint);
    }
    if text.contains(':') && !text.starts_with('[') {
        return None;
    }
    let host = text
        .strip_prefix('[')
        .map_or(text, |rest| rest.strip_suffix(']').unwrap_or(rest));
    (!host.is_empty()).then(|| (host.to_owned(), default_port))
}

fn tunnel_endpoint(settings: &Value, protocol: Protocol) -> Option<(String, u16)> {
    let default_port = if protocol == Protocol::OpenVpn {
        1194
    } else if protocol == Protocol::Ikev2 {
        let transport = settings
            .get("transport")
            .and_then(Value::as_str)
            .unwrap_or_default();
        crate::config::ikev2_default_port(transport)
    } else {
        443
    };
    let first_server = settings
        .get("servers")
        .and_then(Value::as_array)
        .and_then(|servers| servers.first());
    let server = settings
        .get("server")
        .filter(|server| server.is_object())
        .or(first_server);
    let address = server
        .and_then(|server| server.get("address").or_else(|| server.get("server")))
        .or_else(|| settings.get("address"))
        .or_else(|| settings.get("server").filter(|server| server.is_string()))
        .and_then(Value::as_str)?;
    let port = server
        .and_then(|server| {
            server
                .get("port")
                .or_else(|| server.get("server_port"))
                .or_else(|| server.get("serverPort"))
        })
        .or_else(|| settings.get("port"))
        .or_else(|| settings.get("server_port"))
        .or_else(|| settings.get("serverPort"))
        .and_then(|port| {
            port.as_u64()
                .or_else(|| port.as_str().and_then(|text| text.parse().ok()))
        })
        .and_then(|port| u16::try_from(port).ok())
        .filter(|port| *port != 0)
        .unwrap_or(default_port);
    if protocol == Protocol::OpenConnect {
        let address = address.trim();
        let rest = if let Some(rest) = address.strip_prefix("https://") {
            rest
        } else if address.contains("://") {
            return None;
        } else {
            address
        };
        let authority = rest.split('/').next().unwrap_or(rest);
        if authority.contains(['?', '#', '@']) {
            return None;
        }
        return host_port_or_default(authority, port);
    }
    if let Some((host, embedded)) = parse_host_port(address) {
        return Some((host, embedded));
    }
    host_port_or_default(address, port)
}

fn slipstream_endpoint(settings: &Value) -> Option<(String, u16)> {
    let port = settings
        .get("port")
        .and_then(|port| {
            port.as_u64()
                .or_else(|| port.as_str().and_then(|text| text.parse().ok()))
        })
        .and_then(|port| u16::try_from(port).ok())
        .filter(|port| *port != 0)
        .unwrap_or(53);
    let address = settings
        .get("address")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|address| !address.is_empty())
        .map(ToOwned::to_owned)
        .or_else(|| {
            let listed = settings
                .get("resolvers")
                .or_else(|| settings.get("resolver"))?;
            match listed {
                Value::String(text) => text
                    .split(',')
                    .map(str::trim)
                    .find(|resolver| !resolver.is_empty())
                    .map(ToOwned::to_owned),
                Value::Array(items) => items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::trim)
                    .find(|resolver| !resolver.is_empty())
                    .map(ToOwned::to_owned),
                _ => None,
            }
        })
        .or_else(|| {
            settings
                .get("domain")
                .or_else(|| settings.get("zone"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|domain| !domain.is_empty())
                .map(ToOwned::to_owned)
        })?;
    host_port_or_default(&address, port)
}

fn endpoint_of(entry: &Value) -> Option<(String, u16)> {
    let address = entry
        .get("address")
        .and_then(Value::as_str)
        .filter(|address| !address.trim().is_empty())?;
    let port = entry
        .get("port")
        .and_then(Value::as_u64)
        .and_then(|port| u16::try_from(port).ok())
        .or_else(|| {
            entry
                .get("port")
                .and_then(Value::as_str)
                .and_then(|port| port.parse::<u16>().ok())
        })
        .filter(|port| *port != 0)?;
    Some((address.to_owned(), port))
}

fn parse_host_port(text: &str) -> Option<(String, u16)> {
    let text = text.trim();
    let (host, port) = if let Some(rest) = text.strip_prefix('[') {
        let (host, port) = rest.split_once("]:")?;
        (host, port)
    } else {
        text.rsplit_once(':')?
    };
    let port = port.parse::<u16>().ok()?;
    if host.is_empty() || port == 0 {
        return None;
    }
    Some((host.to_owned(), port))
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
            "hysteria" | "hy" => Protocol::Hysteria,
            "hysteria2" | "hy2" => Protocol::Hysteria2,
            "tuic" => Protocol::Tuic,
            "juicity" => Protocol::Juicity,
            "anytls" => Protocol::AnyTls,
            "shadowtls" | "shadow-tls" => Protocol::ShadowTls,
            "snell" => Protocol::Snell,
            "naive" | "naive+https" | "naive+http" => Protocol::Naive,
            "wireguard" => Protocol::Wireguard,
            "ssh" => Protocol::Ssh,
            "socks" => Protocol::Socks,
            "http" => Protocol::Http,
            "openvpn" => Protocol::OpenVpn,
            "openconnect" => Protocol::OpenConnect,
            "sstp" | "sstp-client" => Protocol::Sstp,
            "slipstream" => Protocol::Slipstream,
            "ikev2" | "ikev2-client" => Protocol::Ikev2,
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
        if protocol == Protocol::Slipstream {
            let settings = outbound.get("settings").unwrap_or(outbound);
            if let Some((address, port)) = slipstream_endpoint(settings) {
                profile.address = address;
                profile.port = port;
            }
        } else if matches!(
            protocol,
            Protocol::Sstp | Protocol::OpenVpn | Protocol::OpenConnect | Protocol::Ikev2
        ) {
            let settings = outbound.get("settings").unwrap_or(outbound);
            if let Some((address, port)) = tunnel_endpoint(settings, protocol) {
                profile.address = address;
                profile.port = port;
            }
        } else {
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
        }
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
    fn yaml_budget_rejects_alias_expansion_and_accepts_plain_documents() {
        use std::fmt::Write as _;
        let plain = "proxies:\n  - name: a\n    type: socks5\n";
        assert!(yaml_value_budgeted(plain).is_ok());
        // Billion-laughs shape: each level references the previous anchor nine times.
        let mut doc = String::from("a: &a [\"lol\"]\n");
        let mut prev = "a".to_owned();
        for level in 0..12 {
            let name = format!("l{level}");
            let _ = writeln!(
                doc,
                "{name}: &{name} [{}]",
                vec![format!("*{prev}"); 9].join(",")
            );
            prev = name;
        }
        doc.push_str("proxies: [*l11]\n");
        assert!(
            yaml_value_budgeted(&doc).is_err(),
            "alias expansion past the node budget must be refused before materialization"
        );
    }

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
    fn raw_protocol_endpoints_keep_hosts_and_default_ports() {
        let raw = r#"{"outbounds":[
            {"protocol":"sstp","tag":"S","settings":{"server":"sstp.example.com","server_port":444}},
            {"protocol":"openvpn","tag":"O","settings":{"servers":[{"address":"ovpn.example.com:1195"}]}},
            {"protocol":"openconnect","tag":"C","settings":{"server":"https://oc.example.com:8443/group"}},
            {"protocol":"slipstream","tag":"L","settings":{"domain":"tunnel.example.com","resolvers":["192.0.2.9"]}},
            {"protocol":"ikev2","tag":"I","settings":{"server":"ike.example.com","transport":"udp_encapsulation"}}
        ]}"#;
        let profiles = parse_xray(raw).expect("xray");
        let endpoints: Vec<(Protocol, &str, u16)> = profiles
            .iter()
            .map(|profile| (profile.protocol, profile.address.as_str(), profile.port))
            .collect();
        assert_eq!(
            endpoints,
            vec![
                (Protocol::Sstp, "sstp.example.com", 444),
                (Protocol::OpenVpn, "ovpn.example.com", 1195),
                (Protocol::OpenConnect, "oc.example.com", 8443),
                (Protocol::Slipstream, "192.0.2.9", 53),
                (Protocol::Ikev2, "ike.example.com", 4500),
            ]
        );
        let fallback =
            slipstream_endpoint(&serde_json::json!({"domain":"tunnel.example.com","port":5353}))
                .expect("domain fallback");
        assert_eq!(fallback, ("tunnel.example.com".to_owned(), 5353));
    }

    #[test]
    fn a_snell_link_parses() {
        let profile = parse_link("snell://the-psk@example.com:8388?version=5#S").expect("snell");
        assert_eq!(profile.protocol, Protocol::Snell);
        assert_eq!(profile.address, "example.com");
        assert_eq!(profile.port, 8388);
    }

    #[test]
    fn a_juicity_link_parses() {
        let profile = parse_link(
            "juicity://11111111-1111-1111-1111-111111111111:pw@example.com:443?peer=edge.example#J",
        )
        .expect("juicity");
        assert_eq!(profile.protocol, Protocol::Juicity);
        assert_eq!(profile.address, "example.com");
        assert_eq!(profile.port, 443);
        assert_eq!(profile.name, "J");
    }

    #[test]
    fn a_portless_snell_link_uses_the_snell_default() {
        let profile = parse_link("snell://the-psk@example.com#S").expect("snell");
        assert_eq!(profile.protocol, Protocol::Snell);
        assert_eq!(profile.port, 8388);
    }

    #[test]
    fn a_legacy_shadowsocks_link_keeps_its_whole_body() {
        let body = STANDARD.encode("aes-256-gcm:the-password@example.com:8388");
        let profile = parse_link(&format!("ss://{body}#L")).expect("ss");
        assert_eq!(profile.protocol, Protocol::Shadowsocks);
        assert_eq!(profile.address, "example.com");
        assert_eq!(profile.port, 8388);
    }

    #[test]
    fn portless_links_get_their_scheme_defaults() {
        let ss = STANDARD.encode("aes-256-gcm:the-password@example.com:8388");
        for (link, port) in [
            ("snell://the-psk@example.com#S".to_owned(), 8388),
            (format!("ss://{ss}#L"), 8388),
            ("wireguard://private-key@example.com#W".to_owned(), 51_820),
            ("socks://example.com#S".to_owned(), 1080),
            ("http://example.com#H".to_owned(), 80),
            ("https://example.com#H".to_owned(), 443),
            (
                "juicity://11111111-1111-1111-1111-111111111111:pw@example.com#J".to_owned(),
                443,
            ),
            (
                "vless://11111111-1111-1111-1111-111111111111@example.com#V".to_owned(),
                443,
            ),
            (
                "vless://11111111-1111-1111-1111-111111111111@[::1]#V".to_owned(),
                443,
            ),
        ] {
            assert_eq!(split_share(&link).expect("share").port, port, "{link}");
        }
    }

    #[test]
    fn a_standard_vmess_link_parses() {
        let profile = parse_link(
            "vmess://11111111-1111-1111-1111-111111111111@example.com:443?security=tls&type=ws#S",
        )
        .expect("standard vmess");
        assert_eq!(profile.protocol, Protocol::Vmess);
        assert_eq!(profile.address, "example.com");
        assert_eq!(profile.port, 443);
        assert_eq!(profile.name, "S");
    }

    #[test]
    fn a_legacy_shadowsocks_ipv6_host_loses_its_brackets() {
        let body = STANDARD.encode("aes-256-gcm:the-password@[::1]:8388");
        let profile = parse_link(&format!("ss://{body}#L")).expect("ss");
        assert_eq!(profile.address, "::1");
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
        assert_eq!(profile.port, 443);
        assert_eq!(profile.name, "V");
    }

    #[test]
    fn a_link_needs_a_host_and_credentials() {
        assert!(parse_link("vless://11111111-1111-1111-1111-111111111111@:443").is_err());
        assert!(parse_link("trojan://@example.com:443").is_err());
        assert!(parse_link("vless://@example.com:443").is_err());
        assert!(parse_link("juicity://@example.com:443").is_err());
        assert!(parse_link("vless://11111111-1111-1111-1111-111111111111@example.com:0").is_err());
    }

    #[test]
    fn an_oversized_link_is_refused() {
        let link = format!("vless://{}@example.com:443", "u".repeat(70_000));
        assert!(parse_link(&link).is_err());
    }

    #[test]
    fn a_bare_ipv6_host_keeps_the_scheme_default_port() {
        let share = split_share("vless://11111111-1111-1111-1111-111111111111@2001:db8::1#V")
            .expect("share");
        assert_eq!(share.host, "2001:db8::1");
        assert_eq!(share.port, 443);
    }

    #[test]
    fn a_vmess_link_without_a_port_is_refused() {
        let body = serde_json::json!({
            "add": "example.com", "id": "11111111-1111-1111-1111-111111111111"
        });
        let link = format!(
            "vmess://{}",
            STANDARD.encode(serde_json::to_vec(&body).expect("json"))
        );
        assert!(parse_link(&link).is_err());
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
    fn juicity_imports_from_clash_and_singbox() {
        let clash =
            "proxies:\n  - name: J\n    type: juicity\n    server: j.example\n    port: 443\n";
        let profiles = parse_subscription(clash, SubscriptionFormat::Clash).expect("clash");
        assert_eq!(profiles[0].protocol, Protocol::Juicity);
        assert_eq!(profiles[0].address, "j.example");
        let singbox = r#"{"outbounds":[{"type":"juicity","tag":"J","server":"j.example","server_port":443}]}"#;
        let profiles = parse_subscription(singbox, SubscriptionFormat::SingBox).expect("sing-box");
        assert_eq!(profiles[0].protocol, Protocol::Juicity);
        assert_eq!(profiles[0].address, "j.example");
        assert_eq!(profiles[0].port, 443);
    }

    #[test]
    fn xray_flat_vless_settings_import() {
        let json = r#"{"protocol":"vless","tag":"flat","settings":{"address":"edge.example","port":443,"id":"11111111-1111-1111-1111-111111111111"}}"#;
        assert_eq!(detect_format(json), SubscriptionFormat::Xray);
        let profiles = parse_subscription(json, SubscriptionFormat::Xray).expect("xray");
        assert_eq!(profiles.len(), 1);
        assert_eq!(profiles[0].protocol, Protocol::Vless);
        assert_eq!(profiles[0].address, "edge.example");
        assert_eq!(profiles[0].port, 443);
    }

    #[test]
    fn xray_snell_outbounds_import() {
        let bodies = [
            r#"{"protocol":"snell","tag":"snell","settings":{"servers":[{"address":"edge.example","port":8388}]}}"#,
            r#"{"protocol":"snell","tag":"snell","settings":{"address":"edge.example","port":8388,"psk":"the-psk"}}"#,
        ];
        for body in bodies {
            let profiles = parse_subscription(body, SubscriptionFormat::Xray).expect("xray");
            assert_eq!(profiles.len(), 1);
            assert_eq!(profiles[0].protocol, Protocol::Snell);
            assert_eq!(profiles[0].address, "edge.example");
            assert_eq!(profiles[0].port, 8388);
        }
    }

    #[test]
    fn xray_newer_protocols_import_with_flat_or_listed_endpoints() {
        let body = r#"{"outbounds":[
            {"protocol":"juicity","tag":"J","settings":{"address":"j.example","port":443}},
            {"protocol":"hysteria2","tag":"H","settings":{"servers":[{"address":"h.example","port":8443}]}},
            {"protocol":"tuic","tag":"T","settings":{"address":"t.example","port":443}},
            {"protocol":"anytls","tag":"A","settings":{"servers":[{"address":"a.example","port":443}]}},
            {"protocol":"shadow-tls","tag":"S","settings":{"address":"s.example","port":443}},
            {"protocol":"naive","tag":"N","settings":{"servers":[{"address":"n.example","port":443}]}}
        ]}"#;
        let profiles = parse_subscription(body, SubscriptionFormat::Xray).expect("xray");
        let endpoints: Vec<(Protocol, &str, u16)> = profiles
            .iter()
            .map(|profile| (profile.protocol, profile.address.as_str(), profile.port))
            .collect();
        assert_eq!(
            endpoints,
            vec![
                (Protocol::Juicity, "j.example", 443),
                (Protocol::Hysteria2, "h.example", 8443),
                (Protocol::Tuic, "t.example", 443),
                (Protocol::AnyTls, "a.example", 443),
                (Protocol::ShadowTls, "s.example", 443),
                (Protocol::Naive, "n.example", 443),
            ]
        );
    }

    #[test]
    fn xray_flat_settings_win_beside_vnext() {
        let json = r#"{"protocol":"vless","settings":{"address":"edge.example","port":8443,"vnext":[{"address":"other.example","port":443}]}}"#;
        let profiles = parse_subscription(json, SubscriptionFormat::Xray).expect("xray");
        assert_eq!(profiles[0].address, "edge.example");
        assert_eq!(profiles[0].port, 8443);
    }

    #[test]
    fn an_xray_document_with_routing_imports_as_one_profile() {
        let json = r#"{"inbounds":[{"protocol":"mixed","port":10808}],"outbounds":[{"tag":"proxy","protocol":"vless","settings":{"address":"edge.example","port":443}},{"protocol":"freedom"}],"routing":{"rules":[]},"balancers":[{"tag":"all"}]}"#;
        assert_eq!(detect_format(json), SubscriptionFormat::Xray);
        let profiles = parse_subscription(json, SubscriptionFormat::Xray).expect("xray");
        assert_eq!(profiles.len(), 1);
        let raw = profiles[0].raw.as_deref().expect("whole config kept");
        assert!(raw.contains("\"routing\""));
        assert!(raw.contains("\"balancers\""));
    }

    #[test]
    fn a_large_xray_document_keeps_its_routing() {
        let rules =
            r#"{"type":"field","domain":["example.com"],"outboundTag":"proxy"},"#.repeat(3000);
        let json = format!(
            r#"{{"inbounds":[{{"protocol":"mixed","port":10808}}],"outbounds":[{{"tag":"proxy","protocol":"vless","settings":{{"address":"edge.example","port":443}}}}],"routing":{{"rules":[{}]}}}}"#,
            rules.trim_end_matches(',')
        );
        assert!(json.len() > MAX_RAW_PROFILE_BYTES);
        let profiles = parse_subscription(&json, SubscriptionFormat::Xray).expect("xray");
        assert_eq!(profiles.len(), 1);
        let raw = profiles[0].raw.as_deref().expect("whole config kept");
        assert!(raw.contains("\"routing\""));
    }

    #[test]
    fn a_bare_xray_outbound_list_splits() {
        let json = r#"{"outbounds":[{"tag":"one","protocol":"vless","settings":{"vnext":[{"address":"a.example","port":443}]}},{"tag":"two","protocol":"vless","settings":{"address":"b.example","port":443}}]}"#;
        let profiles = parse_subscription(json, SubscriptionFormat::Xray).expect("xray");
        assert_eq!(profiles.len(), 2);
        assert_eq!(profiles[1].address, "b.example");
    }

    #[test]
    fn format_detection_recognises_xray() {
        assert_eq!(
            detect_format(r#"{"outbounds":[{"protocol":"vless","settings":{"vnext":[]}}]}"#),
            SubscriptionFormat::Xray
        );
        assert_eq!(
            detect_format(
                r#"{"outbounds":[{"type":"vless","server":"s.example","server_port":443}]}"#
            ),
            SubscriptionFormat::SingBox
        );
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
    fn an_ovpn_profile_imports_its_remote_and_embedded_material() {
        let text = "\
client\ndev tun\nremote vpn.example.com 1194 udp\nauth-user-pass\n<ca>\n-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----\n</ca>\n<tls-auth>\nKEYLINE\n</tls-auth>\nkey-direction 1\n";
        assert!(looks_like_openvpn(text));
        let profile = parse_openvpn(text).expect("ovpn parses");
        assert_eq!(profile.protocol, Protocol::OpenVpn);
        assert_eq!(profile.address, "vpn.example.com");
        assert_eq!(profile.port, 1194);
        let raw = profile.raw.as_deref().expect("raw outbound carried");
        let value: serde_json::Value = serde_json::from_str(raw).expect("raw json");
        assert_eq!(value["protocol"], "openvpn");
        assert_eq!(value["settings"]["server"], "vpn.example.com");
        assert_eq!(value["settings"]["server_port"], 1194);
        assert!(
            value["settings"]["tls"]["certificate"][0]
                .as_str()
                .expect("ca pem")
                .contains("BEGIN CERTIFICATE")
        );
        assert_eq!(value["settings"]["tls"]["control_wrap"]["type"], "tls_auth");
        assert_eq!(value["settings"]["tls"]["control_wrap"]["direction"], "1");
        // And the built document carries the outbound.
        let settings = crate::model::Settings {
            tun: false,
            ..crate::model::Settings::default()
        };
        let built = crate::config::build(&profile, &settings, 1080).expect("builds");
        let document: serde_json::Value = serde_json::from_str(&built.json).expect("document");
        assert_eq!(document["outbounds"][0]["protocol"], "openvpn");
    }

    #[test]
    fn an_openconnect_link_imports_as_a_raw_outbound_profile() {
        let profile =
            parse_link("openconnect://alice:s%40cret@vpn.example.com:8443/group?group=staff#Work")
                .expect("openconnect link parses");
        assert_eq!(profile.protocol, Protocol::OpenConnect);
        assert_eq!(profile.name, "Work");
        assert_eq!(profile.address, "vpn.example.com");
        assert_eq!(profile.port, 8443);
        let raw = profile.raw.as_deref().expect("raw outbound carried");
        let value: serde_json::Value = serde_json::from_str(raw).expect("raw json");
        assert_eq!(value["protocol"], "openconnect");
        assert_eq!(
            value["settings"]["server"],
            "https://vpn.example.com:8443/group"
        );
        assert_eq!(value["settings"]["username"], "alice");
        assert_eq!(value["settings"]["password"], "s@cret");
        assert_eq!(value["settings"]["auth_group"], "staff");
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
