//! Opera free-VPN (`SurfEasy`) shared arithmetic: Digest headers, anonymous identities, discovery shapes,
//! session state, CONNECT requests, DNS filtering and the UDP relay frame.

use crate::b64;
use crate::foxy;
use crate::hex;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fmt::Write as _;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};

pub const API_HOST: &str = "api2.sec-tunnel.com";
pub const API_USER: &str = "se0316";
pub const API_PASS: &str = "SILrMEPBmJuhomxWkfm3JalqHX2Eheg1YhlEZiMh8II";
pub const CLIENT_TYPE: &str = "se0316";
pub const CLIENT_VERSION: &str = "Stable 114.0.5282.21";
pub const OPERATING_SYSTEM: &str = "Windows";
pub const DEVICE_NAME: &str = "Opera-Browser-Client";
pub const USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36 OPR/114.0.0.0";
pub const PROXY_SUFFIX: &str = "sec-tunnel.com";
/// One Digest challenge answered by one authenticated retry: a second 401 is a refusal, not a loop.
pub const DIGEST_ATTEMPTS: u32 = 2;
pub const DEFAULT_SNI_HOSTS: &[&str] = &[
    "www.opera.com",
    "www.cloudflare.com",
    "www.microsoft.com",
    "www.apple.com",
    "www.google.com",
];
pub const FALLBACK_SERVERS: &str = "\
EU,Europe,eu5.sec-tunnel.com,77.111.247.23,443
EU,Europe,eu7.sec-tunnel.com,77.111.247.36,443
EU,Europe,eu8.sec-tunnel.com,77.111.247.80,443
EU,Europe,eu6.sec-tunnel.com,77.111.247.25,443
AM,Americas,am0.sec-tunnel.com,77.111.246.21,443
AM,Americas,am3.sec-tunnel.com,77.111.246.64,443
AM,Americas,am2.sec-tunnel.com,77.111.246.63,443
AM,Americas,am1.sec-tunnel.com,77.111.246.27,443
AS,Asia,as4.sec-tunnel.com,77.111.245.14,443";

/// One discovered `SurfEasy` proxy: the country/region code, the TLS certificate name and the address dialled.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Endpoint {
    pub cc: String,
    pub name: String,
    pub addr: SocketAddr,
}

impl Endpoint {
    /// Normalises a discovered entry. A host is trusted only under `.sec-tunnel.com`; anything else maps to `{cc}0.sec-tunnel.com`.
    #[must_use]
    pub fn from_discovery(ip: IpAddr, port: u16, cc: &str, host: &str) -> Self {
        let cc = cc.trim().to_ascii_uppercase();
        let cc_owned = if cc.len() == 2 && cc.bytes().all(|byte| byte.is_ascii_alphabetic()) {
            cc
        } else {
            "EU".to_owned()
        };
        let named = host.trim().trim_end_matches('.').to_ascii_lowercase();
        let suffix = format!(".{PROXY_SUFFIX}");
        let valid_host = named.len() <= 253
            && named.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            });
        let name = if valid_host && named.ends_with(&suffix) && named.len() > suffix.len() {
            named
        } else {
            format!("{}0.{PROXY_SUFFIX}", cc_owned.to_ascii_lowercase())
        };
        Self {
            cc: cc_owned,
            name,
            addr: SocketAddr::new(ip, if port == 0 { 443 } else { port }),
        }
    }

    /// The TLS authority a CONNECT request names.
    #[must_use]
    pub fn authority(&self) -> String {
        self.authority_for(&self.advertised_host())
    }

    #[must_use]
    pub fn advertised_host(&self) -> String {
        self.name
            .trim_end_matches('.')
            .strip_suffix(&format!(".{PROXY_SUFFIX}"))
            .filter(|host| !host.is_empty())
            .unwrap_or(&self.name)
            .to_owned()
    }

    #[must_use]
    pub fn authority_for(&self, host: &str) -> String {
        if host.is_empty()
            || host
                .bytes()
                .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
        {
            return String::new();
        }
        if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]:{}", self.addr.port())
        } else {
            format!("{host}:{}", self.addr.port())
        }
    }

    /// `SurfEasy` refuses CONNECT to its own hosts; the answer is a fact about the target, not the credential.
    #[must_use]
    pub fn refuses_target(target: &str) -> bool {
        let host = target_host(target)
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        host == PROXY_SUFFIX || host.ends_with(&format!(".{PROXY_SUFFIX}"))
    }
}

#[must_use]
pub fn target_host(target: &str) -> &str {
    let target = target.trim();
    if let Some(rest) = target.strip_prefix('[') {
        return rest.split(']').next().unwrap_or(rest);
    }
    if target.matches(':').count() > 1 {
        return target;
    }
    match target.rsplit_once(':') {
        Some((host, _)) if !host.is_empty() => host,
        _ => target,
    }
}

/// The bundled fallback list, parsed once by the lane when discovery answers nothing.
#[must_use]
pub fn fallback_endpoints() -> Vec<Endpoint> {
    let mut out = Vec::new();
    for line in FALLBACK_SERVERS.lines() {
        let fields: Vec<&str> = line.split(',').map(str::trim).collect();
        if fields.len() < 5 {
            continue;
        }
        let Ok(ip) = fields[3].parse::<IpAddr>() else {
            continue;
        };
        let Ok(port) = fields[4].parse::<u16>() else {
            continue;
        };
        out.push(Endpoint::from_discovery(ip, port, fields[0], fields[2]));
    }
    out
}

/// The random subscriber and device material drawn before registration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subscriber {
    pub email: String,
    pub password: String,
    pub device_hash: String,
}

/// A registered anonymous device: the API identity, its Basic CONNECT pair and the cookies the API issued.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Session {
    pub email: String,
    pub password: String,
    pub device_hash: String,
    pub assigned_id: String,
    pub assigned_hash: String,
    pub device_password: String,
    pub cookies: Vec<(String, String)>,
}

impl Session {
    /// Builds a fresh subscriber from 52 bytes of caller-provided entropy.
    #[must_use]
    pub fn from_entropy(entropy: &[u8]) -> Option<(Self, Subscriber)> {
        if entropy.len() < 52 {
            return None;
        }
        let email = format!("{}@{CLIENT_TYPE}.best.vpn", b64::encode(&entropy[..32]));
        let password = sha1_upper(&email);
        let device_hash = hex_upper(&entropy[32..52]);
        let subscriber = Subscriber {
            email: email.clone(),
            password: password.clone(),
            device_hash: device_hash.clone(),
        };
        Some((
            Self {
                email,
                password,
                device_hash,
                ..Self::default()
            },
            subscriber,
        ))
    }

    #[must_use]
    pub fn proxy_creds(&self) -> (&str, &str) {
        (&self.assigned_hash, &self.device_password)
    }

    /// The device registration answer completes the identity: `assigned_hash` is the upper-case SHA-1 of `assigned_id`.
    pub fn register_device(&mut self, device_id: &str, device_password: &str) {
        device_id.clone_into(&mut self.assigned_id);
        self.assigned_hash = sha1_upper(device_id);
        device_password.clone_into(&mut self.device_password);
    }

    pub fn update_cookies(&mut self, set_cookie: &str) {
        let mut quoted = false;
        let mut end = set_cookie.len();
        for (at, ch) in set_cookie.char_indices() {
            match ch {
                '"' => quoted = !quoted,
                ';' if !quoted => {
                    end = at;
                    break;
                }
                _ => {}
            }
        }
        let Some((name, value)) = set_cookie[..end].split_once('=') else {
            return;
        };
        let (name, value) = (name.trim(), value.trim());
        let name_ok = !name.is_empty()
            && name.bytes().all(|byte| {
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
            });
        if !name_ok || value.chars().any(char::is_control) {
            return;
        }
        match self.cookies.iter_mut().find(|(have, _)| have == name) {
            Some(entry) => value.clone_into(&mut entry.1),
            None => self.cookies.push((name.to_owned(), value.to_owned())),
        }
    }

    #[must_use]
    pub fn cookie_header(&self) -> String {
        let mut out = String::new();
        for (index, (name, value)) in self.cookies.iter().enumerate() {
            if index != 0 {
                out.push_str("; ");
            }
            out.push_str(name);
            out.push('=');
            out.push_str(value);
        }
        out
    }
}

#[must_use]
pub fn random_bytes<const N: usize>() -> Option<[u8; N]> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).ok()?;
    Some(bytes)
}

#[must_use]
pub fn new_session() -> Option<Session> {
    let entropy = random_bytes::<52>()?;
    Session::from_entropy(&entropy).map(|(session, _)| session)
}

#[must_use]
pub fn hex_upper(bytes: &[u8]) -> String {
    hex::encode(bytes).to_ascii_uppercase()
}

#[must_use]
pub fn sha1_upper(text: &str) -> String {
    hex_upper(&Sha1::digest(text.as_bytes()))
}

/// One parsed `WWW-Authenticate: Digest` challenge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DigestChallenge {
    pub realm: String,
    pub nonce: String,
    pub opaque: Option<String>,
    pub algorithm: String,
    pub qop_auth: bool,
    pub stale: bool,
}

impl DigestChallenge {
    #[must_use]
    pub fn parse(header: &str) -> Option<Self> {
        let trimmed = header.trim();
        let (scheme, rest) = trimmed.split_once(char::is_whitespace)?;
        if !scheme.eq_ignore_ascii_case("Digest") {
            return None;
        }
        let mut realm = String::new();
        let mut nonce = None;
        let mut opaque = None;
        let mut algorithm = String::from("MD5");
        let mut qop_auth = false;
        let mut stale = false;
        for (key, value) in parse_digest_params(rest.trim_start())? {
            match key.as_str() {
                "realm" => realm = value,
                "nonce" => nonce = Some(value),
                "opaque" => opaque = Some(value),
                "algorithm" => algorithm = value.to_ascii_uppercase(),
                "qop" => {
                    qop_auth = value
                        .split(',')
                        .any(|item| item.trim().eq_ignore_ascii_case("auth"));
                }
                "stale" => stale = value.eq_ignore_ascii_case("true"),
                _ => {}
            }
        }
        if !matches!(
            algorithm.as_str(),
            "MD5" | "MD5-SESS" | "SHA-256" | "SHA-256-SESS"
        ) {
            return None;
        }
        Some(Self {
            realm,
            nonce: nonce?,
            opaque,
            algorithm,
            qop_auth,
            stale,
        })
    }

    #[must_use]
    pub fn authorization(
        &self,
        username: &str,
        password: &str,
        method: &str,
        uri: &str,
        cnonce: &str,
        nc: u32,
    ) -> String {
        let alg = match self.algorithm.to_ascii_uppercase().as_str() {
            "MD5-SESS" => "MD5-SESS",
            "SHA-256" => "SHA-256",
            "SHA-256-SESS" => "SHA-256-SESS",
            _ => "MD5",
        };
        let nc_text = format!("{nc:08x}");
        let mut ha1 = digest_hex(alg, &format!("{username}:{}:{password}", self.realm));
        if alg.ends_with("-SESS") {
            ha1 = digest_hex(alg, &format!("{ha1}:{}:{cnonce}", self.nonce));
        }
        let ha2 = digest_hex(alg, &format!("{method}:{uri}"));
        let response = if self.qop_auth {
            digest_hex(
                alg,
                &format!("{ha1}:{}:{nc_text}:{cnonce}:auth:{ha2}", self.nonce),
            )
        } else {
            digest_hex(alg, &format!("{ha1}:{}:{ha2}", self.nonce))
        };
        let quote = |value: &str| {
            let mut escaped = String::with_capacity(value.len());
            for ch in value.chars() {
                if ch.is_control() {
                    continue;
                }
                if matches!(ch, '"' | '\\') {
                    escaped.push('\\');
                }
                escaped.push(ch);
            }
            escaped
        };
        let mut out = format!(
            "Digest username=\"{}\", realm=\"{}\", nonce=\"{}\", uri=\"{}\", algorithm={alg}, response=\"{response}\"",
            quote(username),
            quote(&self.realm),
            quote(&self.nonce),
            quote(uri),
        );
        if self.qop_auth {
            let _ = write!(
                out,
                ", qop=auth, nc={nc_text}, cnonce=\"{}\"",
                quote(cnonce)
            );
        }
        if let Some(opaque) = &self.opaque {
            let _ = write!(out, ", opaque=\"{}\"", quote(opaque));
        }
        out
    }
}

fn digest_hex(algorithm: &str, text: &str) -> String {
    if algorithm.starts_with("SHA-256") {
        hex::encode(&Sha256::digest(text.as_bytes()))
    } else {
        hex::encode(&md5::compute(text.as_bytes()).0)
    }
}

fn parse_digest_params(input: &str) -> Option<Vec<(String, String)>> {
    let mut out = Vec::new();
    let bytes = input.as_bytes();
    let mut at = 0usize;
    while at < bytes.len() {
        while at < bytes.len() && (bytes[at] == b',' || bytes[at].is_ascii_whitespace()) {
            at += 1;
        }
        if at >= bytes.len() {
            break;
        }
        let key_start = at;
        while at < bytes.len() && !matches!(bytes[at], b'=' | b',' | b' ' | b'\t') {
            at += 1;
        }
        if at == key_start {
            return None;
        }
        let key = std::str::from_utf8(&bytes[key_start..at])
            .ok()?
            .trim()
            .to_ascii_lowercase();
        while at < bytes.len() && bytes[at].is_ascii_whitespace() {
            at += 1;
        }
        if bytes.get(at) != Some(&b'=') {
            return None;
        }
        at += 1;
        while at < bytes.len() && bytes[at].is_ascii_whitespace() {
            at += 1;
        }
        let mut raw = Vec::new();
        if bytes.get(at) == Some(&b'"') {
            at += 1;
            let mut closed = false;
            while at < bytes.len() {
                match bytes[at] {
                    b'\\' => {
                        at += 1;
                        let escaped = *bytes.get(at)?;
                        if escaped != b'"' && escaped != b'\\' {
                            return None;
                        }
                        raw.push(escaped);
                        at += 1;
                    }
                    b'"' => {
                        at += 1;
                        closed = true;
                        break;
                    }
                    byte if byte < 0x20 || byte == 0x7f => return None,
                    byte => {
                        raw.push(byte);
                        at += 1;
                    }
                }
            }
            if !closed {
                return None;
            }
        } else {
            let start = at;
            while at < bytes.len() && bytes[at] != b',' {
                at += 1;
            }
            let token = std::str::from_utf8(&bytes[start..at]).ok()?.trim();
            if token.is_empty() || token.chars().any(char::is_control) {
                return None;
            }
            raw.extend_from_slice(token.as_bytes());
        }
        let value = String::from_utf8(raw).ok()?;
        out.push((key, value));
        while at < bytes.len() && bytes[at].is_ascii_whitespace() {
            at += 1;
        }
    }
    Some(out)
}

#[must_use]
pub fn urlencode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char);
            }
            b' ' => out.push('+'),
            _ => {
                const HEX: &[u8; 16] = b"0123456789ABCDEF";
                out.push('%');
                out.push(HEX[usize::from(byte >> 4)] as char);
                out.push(HEX[usize::from(byte & 0x0f)] as char);
            }
        }
    }
    out
}

#[must_use]
pub fn form_body(params: &[(&str, &str)]) -> String {
    let mut out = String::new();
    for (index, (key, value)) in params.iter().enumerate() {
        if index != 0 {
            out.push('&');
        }
        out.push_str(&urlencode(key));
        out.push('=');
        out.push_str(&urlencode(value));
    }
    out
}

#[must_use]
pub fn form_content_len(params: &[(&str, &str)]) -> usize {
    form_body(params).len()
}

#[must_use]
pub fn register_subscriber_body(email: &str, password: &str) -> String {
    form_body(&[("email", email), ("password", password)])
}

#[must_use]
pub fn register_device_body(device_hash: &str) -> String {
    form_body(&[
        ("client_type", CLIENT_TYPE),
        ("device_hash", device_hash),
        ("device_name", DEVICE_NAME),
    ])
}

#[must_use]
pub fn login_body(email: &str, password: &str) -> String {
    form_body(&[
        ("login", email),
        ("password", password),
        ("client_type", CLIENT_TYPE),
    ])
}

#[must_use]
pub fn generate_password_body(device_id: &str) -> String {
    form_body(&[("device_id", device_id)])
}

#[must_use]
pub fn geo_list_body(assigned_hash: &str) -> String {
    form_body(&[("device_id", assigned_hash)])
}

#[must_use]
pub fn discover_body(assigned_hash: &str, geo: &str) -> String {
    let requested = format!("\"{geo}\",,");
    form_body(&[("serial_no", assigned_hash), ("requested_geo", &requested)])
}

/// `Proxy-Authorization` header value for the assigned pair.
#[must_use]
pub fn basic_authorization(user: &str, password: &str) -> String {
    let needed = b64::encoded_len(user.len() + 1 + password.len());
    let mut coded = vec![0u8; needed];
    let written = b64::encode_parts_into(&[user.as_bytes(), b":", password.as_bytes()], &mut coded)
        .unwrap_or(0);
    coded.truncate(written);
    let mut out = String::with_capacity(6 + written);
    out.push_str("Basic ");
    out.push_str(&String::from_utf8_lossy(&coded));
    out
}

/// The exact CONNECT request bytes the `SurfEasy` edge reads; invalid header material answers empty.
#[must_use]
pub fn connect_request(target: &str, authorization: &str) -> String {
    let target_ok = !target.is_empty()
        && !target
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace());
    let authorization_ok =
        !authorization.is_empty() && !authorization.bytes().any(|byte| byte.is_ascii_control());
    if !target_ok || !authorization_ok {
        return String::new();
    }
    format!(
        "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Authorization: {authorization}\r\n\r\n"
    )
}

/// The status code of a CONNECT answer, or `None` when the first line is not HTTP.
#[must_use]
pub fn connect_status(head: &[u8]) -> Option<u16> {
    foxy::connect_status(head).ok()
}

/// One session record, written at 0600 by the app and read back without any API call.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct State {
    pub version: u8,
    pub cc: String,
    pub endpoint_name: String,
    pub endpoint_ip: String,
    pub endpoint_port: u16,
    pub fake_sni: Option<String>,
    pub email: String,
    pub password: String,
    pub device_hash: String,
    pub assigned_id: String,
    pub assigned_hash: String,
    pub device_password: String,
    pub region: String,
    pub expires_at: u64,
    pub api_address: Option<String>,
    pub cookies: String,
    pub feed: String,
}

impl State {
    pub const CURRENT_VERSION: u8 = 2;

    #[must_use]
    pub fn from_session(
        session: &Session,
        endpoint: &Endpoint,
        region: &str,
        fake_sni: Option<&str>,
        expires_at: u64,
        api_address: Option<&str>,
    ) -> Self {
        Self {
            version: Self::CURRENT_VERSION,
            cc: endpoint.cc.clone(),
            endpoint_name: endpoint.name.clone(),
            endpoint_ip: endpoint.addr.ip().to_string(),
            endpoint_port: endpoint.addr.port(),
            fake_sni: fake_sni.map(str::to_owned),
            email: session.email.clone(),
            password: session.password.clone(),
            device_hash: session.device_hash.clone(),
            assigned_id: session.assigned_id.clone(),
            assigned_hash: session.assigned_hash.clone(),
            device_password: session.device_password.clone(),
            region: region.to_owned(),
            expires_at,
            api_address: api_address.map(str::to_owned),
            cookies: session.cookie_header(),
            feed: String::new(),
        }
    }

    #[must_use]
    pub fn endpoint(&self) -> Option<Endpoint> {
        let ip: IpAddr = self.endpoint_ip.parse().ok()?;
        if !trusted_endpoint_name(&self.endpoint_name) || self.endpoint_port == 0 {
            return None;
        }
        Some(Endpoint {
            cc: self.cc.clone(),
            name: self.endpoint_name.clone(),
            addr: SocketAddr::new(ip, self.endpoint_port),
        })
    }

    #[must_use]
    pub fn session(&self) -> Session {
        let cookies = self
            .cookies
            .split(';')
            .filter_map(|part| part.trim().split_once('='))
            .map(|(name, value)| (name.to_owned(), value.to_owned()))
            .collect();
        Session {
            email: self.email.clone(),
            password: self.password.clone(),
            device_hash: self.device_hash.clone(),
            assigned_id: self.assigned_id.clone(),
            assigned_hash: self.assigned_hash.clone(),
            device_password: self.device_password.clone(),
            cookies,
        }
    }

    #[must_use]
    pub fn is_expired(&self, now: u64) -> bool {
        self.expires_at != 0 && now >= self.expires_at
    }

    #[must_use]
    pub fn encode(&self, feed: &Feed) -> String {
        let mut out = String::new();
        out.push_str("opera-state=2\n");
        field(&mut out, "cc", &self.cc);
        field(&mut out, "endpoint_name", &self.endpoint_name);
        field(&mut out, "endpoint_ip", &self.endpoint_ip);
        field(&mut out, "endpoint_port", &self.endpoint_port.to_string());
        field(&mut out, "fake_sni", self.fake_sni.as_deref().unwrap_or(""));
        field(&mut out, "email", &self.email);
        field(&mut out, "password", &self.password);
        field(&mut out, "device_hash", &self.device_hash);
        field(&mut out, "assigned_id", &self.assigned_id);
        field(&mut out, "assigned_hash", &self.assigned_hash);
        field(&mut out, "device_password", &self.device_password);
        field(&mut out, "region", &self.region);
        field(&mut out, "expires_at", &self.expires_at.to_string());
        field(
            &mut out,
            "api_address",
            self.api_address.as_deref().unwrap_or(""),
        );
        field(&mut out, "cookies", &self.cookie_header());
        field(&mut out, "feed", &feed.encode());
        out
    }

    /// Parses the current `key=value` shape and the legacy tab-separated first shape.
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn decode(text: &str) -> Option<(Self, Feed)> {
        let mut state = Self {
            version: Self::CURRENT_VERSION,
            ..Self::default()
        };
        let mut feed = Feed::default();
        let mut seen_any = false;
        let marked = text.lines().any(|line| line.starts_with("opera-state="));
        if !marked {
            return decode_legacy(text);
        }
        let mut declared_version = None;
        for line in text.lines() {
            let line = line.trim_end_matches('\r');
            if line.trim().is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some(version) = line.strip_prefix("opera-state=") {
                if declared_version.is_some()
                    || version.parse::<u8>().ok() != Some(Self::CURRENT_VERSION)
                {
                    return None;
                }
                declared_version = Some(version.to_owned());
                continue;
            }
            if line.chars().any(char::is_control) {
                return None;
            }
            let (key, value) = line.split_once('=')?;
            if value.chars().any(char::is_control) {
                return None;
            }
            seen_any = true;
            match key {
                "cc" => value.clone_into(&mut state.cc),
                "endpoint_name" => value.clone_into(&mut state.endpoint_name),
                "endpoint_ip" => value.clone_into(&mut state.endpoint_ip),
                "endpoint_port" => state.endpoint_port = value.parse().ok()?,
                "fake_sni" => state.fake_sni = (!value.is_empty()).then(|| value.to_owned()),
                "email" => value.clone_into(&mut state.email),
                "password" => value.clone_into(&mut state.password),
                "device_hash" => value.clone_into(&mut state.device_hash),
                "assigned_id" => value.clone_into(&mut state.assigned_id),
                "assigned_hash" => value.clone_into(&mut state.assigned_hash),
                "device_password" => value.clone_into(&mut state.device_password),
                "region" => value.clone_into(&mut state.region),
                "expires_at" => state.expires_at = value.parse().ok()?,
                "api_address" => state.api_address = (!value.is_empty()).then(|| value.to_owned()),
                "cookies" => value.clone_into(&mut state.cookies),
                "feed" => feed = Feed::decode(value),
                _ => {}
            }
        }
        if declared_version.is_none()
            || !seen_any
            || state.endpoint().is_none()
            || !state_hostname_valid(&state.endpoint_name)
            || state
                .fake_sni
                .as_deref()
                .is_some_and(|sni| !state_hostname_valid(sni))
            || state
                .api_address
                .as_deref()
                .is_some_and(|address| address.parse::<IpAddr>().is_err())
            || state.assigned_hash.is_empty()
            || state.cc.len() > 8
            || state.assigned_hash.len() > 256
            || state.device_password.len() > 1024
            || state.email.len() > 512
            || state.password.len() > 512
            || state.region.len() > 64
        {
            return None;
        }
        Some((state, feed))
    }
}

impl State {
    fn cookie_header(&self) -> String {
        self.cookies.clone()
    }
}

fn state_hostname_valid(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 253
        && !value.starts_with('.')
        && value.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

fn trusted_endpoint_name(value: &str) -> bool {
    state_hostname_valid(value)
        && value
            .trim_end_matches('.')
            .strip_suffix(&format!(".{PROXY_SUFFIX}"))
            .is_some_and(|host| !host.is_empty())
}

fn field(out: &mut String, key: &str, value: &str) {
    out.push_str(key);
    out.push('=');
    for ch in value.chars() {
        if ch.is_control() {
            continue;
        }
        out.push(ch);
    }
    out.push('\n');
}

/// Legacy state shape: one line of tab-separated fields, before feed and SNI were added.
fn decode_legacy(text: &str) -> Option<(State, Feed)> {
    let line = text.lines().find(|line| !line.trim().is_empty())?;
    if line.chars().any(|ch| ch.is_control() && ch != '\t') {
        return None;
    }
    let parts: Vec<&str> = line.split('\t').collect();
    if parts.len() < 8
        || parts.len() > 32
        || !trusted_endpoint_name(parts[1])
        || parts[3].parse::<u16>().ok().is_none_or(|port| port == 0)
        || parts
            .get(4)
            .is_some_and(|sni| !sni.is_empty() && !state_hostname_valid(sni))
    {
        return None;
    }
    let endpoint = Endpoint {
        cc: parts[0].to_owned(),
        name: parts[1].to_owned(),
        addr: SocketAddr::new(parts[2].parse().ok()?, parts[3].parse().ok()?),
    };
    let state = State {
        version: 1,
        cc: endpoint.cc,
        endpoint_name: endpoint.name,
        endpoint_ip: endpoint.addr.ip().to_string(),
        endpoint_port: endpoint.addr.port(),
        fake_sni: (!parts[4].is_empty()).then(|| parts[4].to_owned()),
        email: parts[5].to_owned(),
        assigned_id: parts[6].to_owned(),
        assigned_hash: parts[7].to_owned(),
        device_password: parts.get(8).copied().unwrap_or_default().to_owned(),
        password: parts.get(9).copied().unwrap_or_default().to_owned(),
        device_hash: parts.get(10).copied().unwrap_or_default().to_owned(),
        region: parts.get(11).copied().unwrap_or_default().to_owned(),
        expires_at: parts.get(12).and_then(|v| v.parse().ok()).unwrap_or(0),
        ..State::default()
    };
    if state.assigned_hash.is_empty() {
        return None;
    }
    Some((state, Feed::default()))
}

/// Probe selection mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Selection {
    First,
    Random,
    Fastest,
}

impl Selection {
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "" | "fastest" => Some(Self::Fastest),
            "first" => Some(Self::First),
            "random" => Some(Self::Random),
            _ => None,
        }
    }
}

/// Per-endpoint fake-SNI learning: a working host is kept, failures rotate to the next and are remembered.
#[derive(Debug, Default)]
pub struct SniLearning {
    choices: Vec<(String, String)>,
    fails: Vec<(String, String, u32)>,
    cursor: AtomicUsize,
}

impl SniLearning {
    pub fn choose(&self, endpoint: &str, hosts: &[String]) -> Option<String> {
        if hosts.is_empty() {
            return None;
        }
        if let Some((_, host)) = self.choices.iter().find(|(name, _)| name == endpoint)
            && hosts.iter().any(|candidate| candidate == host)
        {
            return Some(host.clone());
        }
        let start = self.cursor.fetch_add(1, Ordering::Relaxed) % hosts.len();
        let failure_count = |candidate: &String| {
            self.fails
                .iter()
                .find(|(name, host, _)| name == endpoint && host == candidate)
                .map_or(0u32, |(_, _, count)| *count)
        };
        for offset in 0..hosts.len() {
            let candidate = &hosts[(start + offset) % hosts.len()];
            if failure_count(candidate) == 0 {
                return Some(candidate.clone());
            }
        }
        let mut ranked: Vec<&String> = hosts.iter().collect();
        ranked.sort_by_key(|candidate| failure_count(candidate));
        ranked.first().map(|candidate| (*candidate).clone())
    }

    pub fn succeeded(&mut self, endpoint: &str, host: &str) {
        if let Some(entry) = self.choices.iter_mut().find(|(name, _)| name == endpoint) {
            host.clone_into(&mut entry.1);
        } else {
            self.choices.push((endpoint.to_owned(), host.to_owned()));
        }
        if let Some(entry) = self
            .fails
            .iter_mut()
            .find(|(name, have, _)| name == endpoint && have == host)
        {
            entry.2 = 0;
        }
    }

    pub fn failed(&mut self, endpoint: &str, host: &str) {
        if self
            .choices
            .iter()
            .any(|(name, chosen)| name == endpoint && chosen == host)
        {
            self.choices.retain(|(name, _)| name != endpoint);
        }
        if let Some(entry) = self
            .fails
            .iter_mut()
            .find(|(name, have, _)| name == endpoint && have == host)
        {
            entry.2 = entry.2.saturating_add(1);
        } else {
            self.fails.push((endpoint.to_owned(), host.to_owned(), 1));
        }
    }

    pub fn choice(&self, endpoint: &str) -> Option<&str> {
        self.choices
            .iter()
            .find(|(name, _)| name == endpoint)
            .map(|(_, host)| host.as_str())
    }
}

/// One cached feed row: cooldown until a failed endpoint may be chosen again, and the time it has survived.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FeedEntry {
    pub endpoint: String,
    pub failures: u32,
    pub cooldown_until: u64,
    pub survived_since: u64,
    pub promoted: bool,
}

/// Endpoint feed cache: failures cool down, a 20-second survivor is promoted into the launch plan.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Feed {
    pub entries: Vec<FeedEntry>,
    pub ttl: u64,
    pub stamp: u64,
}

impl Feed {
    pub const PROMOTE_SECS: u64 = 20;

    pub fn entry(&mut self, endpoint: &str) -> &mut FeedEntry {
        if let Some(at) = self
            .entries
            .iter()
            .position(|entry| entry.endpoint == endpoint)
        {
            return &mut self.entries[at];
        }
        self.entries.push(FeedEntry {
            endpoint: endpoint.to_owned(),
            ..FeedEntry::default()
        });
        self.entries.last_mut().expect("just inserted")
    }

    pub fn note_failure(&mut self, endpoint: &str, now: u64, base_cooldown: u64) {
        let entry = self.entry(endpoint);
        entry.failures = entry.failures.saturating_add(1);
        let shift = entry.failures.saturating_sub(1).min(6);
        entry.cooldown_until = now.saturating_add(base_cooldown.saturating_mul(1u64 << shift));
        entry.survived_since = 0;
        entry.promoted = false;
    }

    /// Records a success and reports whether the persisted feed changed.
    pub fn note_success(&mut self, endpoint: &str, now: u64) -> bool {
        let at = self
            .entries
            .iter()
            .position(|entry| entry.endpoint == endpoint);
        let Some(at) = at else {
            let mut entry = FeedEntry {
                endpoint: endpoint.to_owned(),
                ..FeedEntry::default()
            };
            entry.survived_since = now;
            self.entries.push(entry);
            return true;
        };
        let entry = &mut self.entries[at];
        let mut changed = entry.failures != 0 || entry.cooldown_until != 0;
        entry.failures = 0;
        entry.cooldown_until = 0;
        if entry.survived_since == 0 {
            entry.survived_since = now;
            changed = true;
        }
        if !entry.promoted && now.saturating_sub(entry.survived_since) >= Self::PROMOTE_SECS {
            entry.promoted = true;
            changed = true;
        }
        changed
    }

    #[must_use]
    pub fn order(
        &self,
        candidates: Vec<Endpoint>,
        now: u64,
        selection: Selection,
    ) -> Vec<Endpoint> {
        let mut ordered: Vec<(bool, bool, Endpoint)> = candidates
            .into_iter()
            .map(|endpoint| {
                let key = endpoint.name.clone();
                let entry = self.entries.iter().find(|entry| entry.endpoint == key);
                let promoted = entry.is_some_and(|entry| entry.promoted);
                let cooling = entry.is_some_and(|entry| entry.cooldown_until > now);
                (cooling, !promoted, endpoint)
            })
            .collect();
        if selection == Selection::Random {
            let seed = now
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            ordered.sort_by_key(|(cooling, unpromoted, endpoint)| {
                let mut hash = seed;
                for byte in endpoint.name.bytes() {
                    hash = hash.wrapping_mul(1_099_511_628_211) ^ u64::from(byte);
                }
                (*cooling, *unpromoted, hash)
            });
            return ordered.into_iter().map(|(_, _, e)| e).collect();
        }
        ordered.sort_by_key(|(cooling, unpromoted, _)| (*cooling, *unpromoted));
        ordered.into_iter().map(|(_, _, e)| e).collect()
    }

    #[must_use]
    pub fn encode(&self) -> String {
        let mut out = format!("{}:{}", self.stamp, self.ttl);
        for entry in &self.entries {
            out.push('|');
            let _ = write!(
                out,
                "{}:{}:{}:{}:{}",
                entry.endpoint,
                entry.failures,
                entry.cooldown_until,
                entry.survived_since,
                u8::from(entry.promoted)
            );
        }
        out
    }

    #[must_use]
    pub fn decode(text: &str) -> Self {
        let mut parts = text.split('|');
        let Some(head) = parts.next() else {
            return Self::default();
        };
        let Some((stamp, ttl)) = head.split_once(':') else {
            return Self::default();
        };
        let mut feed = Self {
            stamp: stamp.parse().unwrap_or(0),
            ttl: ttl.parse().unwrap_or(0),
            entries: Vec::new(),
        };
        for part in parts.take(1024) {
            let fields: Vec<&str> = part.rsplitn(5, ':').collect();
            if fields.len() != 5 {
                continue;
            }
            let endpoint = fields[4];
            if endpoint.is_empty() {
                continue;
            }
            feed.entries.push(FeedEntry {
                endpoint: endpoint.to_owned(),
                failures: fields[3].parse().unwrap_or(0),
                cooldown_until: fields[2].parse().unwrap_or(0),
                survived_since: fields[1].parse().unwrap_or(0),
                promoted: fields[0] == "1",
            });
        }
        feed
    }
}

/// DNS policy: allow rules win, block rules refuse, and everything else passes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DnsPolicy {
    pub allow: Vec<String>,
    pub block: Vec<String>,
}

impl DnsPolicy {
    #[must_use]
    pub fn classify(&self, name: &str) -> DnsVerdict {
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        if self.allow.iter().any(|rule| domain_matches(&name, rule)) {
            return DnsVerdict::Allow;
        }
        if self.block.iter().any(|rule| domain_matches(&name, rule)) {
            return DnsVerdict::Block;
        }
        DnsVerdict::Allow
    }
}

/// Parses a hosts-style or one-domain-per-line block list into normalized rules, skipping comments.
#[must_use]
pub fn parse_blocklist(text: &str) -> Vec<String> {
    const MAX_RULES: usize = 200_000;
    const MAX_INPUT: usize = 32 * 1024 * 1024;
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let text = if text.len() > MAX_INPUT {
        let mut end = MAX_INPUT;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        &text[..end]
    } else {
        text
    };
    for line in text.lines() {
        if out.len() >= MAX_RULES {
            break;
        }
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('!') {
            continue;
        }
        let line = line.split('#').next().unwrap_or(line).trim();
        for token in line.split_whitespace() {
            if token.eq_ignore_ascii_case("localhost") || token.parse::<IpAddr>().is_ok() {
                continue;
            }
            let rule = token
                .trim()
                .trim_end_matches('.')
                .trim_start_matches("*.")
                .to_ascii_lowercase();
            if rule.is_empty()
                || rule.len() > 253
                || !rule.contains('.')
                || rule.starts_with('.')
                || rule.starts_with('-')
                || rule.ends_with('-')
                || rule.contains(['/', ':', ' ', '\\'])
                || !rule
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
            {
                continue;
            }
            if seen.insert(rule.clone()) {
                out.push(rule);
            }
        }
    }
    out
}

/// Whether a rule matches a domain or one of its parents; a leading `*.` and a bare `domain` match suffixes.
#[must_use]
pub fn domain_matches(name: &str, rule: &str) -> bool {
    let rule = rule
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase()
        .trim_start_matches("*.")
        .to_owned();
    if rule.is_empty() {
        return false;
    }
    name == rule || name.ends_with(&format!(".{rule}"))
}

/// DNS filtering verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsVerdict {
    Allow,
    Block,
}

/// Extracts the question name and type from a DNS query.
#[must_use]
pub fn dns_query_name(query: &[u8]) -> Option<(String, u16)> {
    if query.len() < 12 {
        return None;
    }
    if u16::from_be_bytes([query[4], query[5]]) != 1 {
        return None;
    }
    let mut labels = Vec::new();
    let mut at = 12usize;
    loop {
        if at >= query.len() {
            return None;
        }
        let len = query[at] as usize;
        at += 1;
        if len == 0 {
            break;
        }
        if len & 0xc0 != 0 || len > 63 || at + len > query.len() {
            return None;
        }
        let label = &query[at..at + len];
        if !label
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return None;
        }
        labels.push(String::from_utf8_lossy(label).to_ascii_lowercase());
        at += len;
    }
    if at + 4 > query.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([query[at], query[at + 1]]);
    Some((labels.join("."), qtype))
}

/// Builds a synthetic refusal answering the query locally: A/AAAA get `0.0.0.0`/`::`, everything else an empty NOERROR answer.
#[must_use]
pub fn dns_synthetic_refusal(query: &[u8]) -> Option<Vec<u8>> {
    if query.len() < 12
        || query[2] & 0x80 != 0
        || query[2] & 0x78 != 0
        || u16::from_be_bytes([query[4], query[5]]) != 1
    {
        return None;
    }
    let (name, qtype) = dns_query_name(query)?;
    let mut at = 12usize;
    while at < query.len() {
        let len = query[at] as usize;
        at += 1;
        if len == 0 {
            break;
        }
        if len & 0xc0 != 0 {
            return None;
        }
        at += len;
    }
    if at + 4 > query.len() {
        return None;
    }
    let question_end = at + 4;
    let mut out = Vec::with_capacity(question_end + 32 + name.len());
    out.extend_from_slice(&query[..question_end]);
    out[2] = 0x80 | (query[2] & 0x01);
    out[3] = 0x80;
    out[6] = 0;
    out[7] = 1;
    out[8] = 0;
    out[9] = 0;
    out[10] = 0;
    out[11] = 0;
    match qtype {
        1 => out.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 0, 0, 0, 0]),
        28 => out.extend_from_slice(&[
            0xc0, 0x0c, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0,
        ]),
        _ => {
            out[7] = 0;
        }
    }
    Some(out)
}

/// Whether an address is globally routable enough to carry a bootstrap answer.
#[must_use]
pub fn public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_unspecified()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_multicast()
                || o[0] == 0
                || (o[0] == 100 && (64..=127).contains(&o[1]))
                || (o[0] == 192 && o[1] == 0 && (o[2] == 0 || o[2] == 2))
                || (o[0] == 192 && o[1] == 88 && o[2] == 99)
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
                || (o[0] == 198 && o[1] == 51 && o[2] == 100)
                || (o[0] == 203 && o[1] == 0 && o[2] == 113)
                || o[0] >= 240)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return public_ip(IpAddr::V4(v4));
            }
            let seg = v6.segments();
            if seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2..6].iter().all(|seg| *seg == 0) {
                let o = v6.octets();
                return public_ip(IpAddr::V4(std::net::Ipv4Addr::new(
                    o[12], o[13], o[14], o[15],
                )));
            }
            if seg[0] == 0x2002 {
                let v4 = std::net::Ipv4Addr::new(
                    (seg[1] >> 8) as u8,
                    seg[1] as u8,
                    (seg[2] >> 8) as u8,
                    seg[2] as u8,
                );
                return public_ip(IpAddr::V4(v4));
            }
            seg[0] & 0xe000 == 0x2000
                && !(seg[0] == 0x2001 && seg[1] == 0x0db8)
                && !(seg[0] == 0x2001 && seg[1] == 0x0000)
                && !(seg[0] == 0x2001 && (seg[1] & 0xfff0) == 0x0010)
                && !(seg[0] == 0x2001 && (seg[1] & 0xfff0) == 0x0020)
                && !(seg[0] == 0x2001 && seg[1] == 0x0002 && seg[2] == 0)
                && !(seg[0] == 0x3fff && (seg[1] & 0xf000) == 0)
        }
    }
}

fn json_object_field_string(object: &str, name: &str) -> Option<String> {
    let needle = format!("\"{name}\"");
    let at = object.find(&needle)?;
    let rest = object[at + needle.len()..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let bytes = rest.as_bytes();
    if bytes.first() != Some(&b'"') {
        return None;
    }
    let mut out = String::new();
    let mut at = 1usize;
    while at < bytes.len() {
        match bytes[at] {
            b'"' => return Some(out),
            b'\\' => {
                at += 1;
                let escaped = *bytes.get(at)?;
                match escaped {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    _ => return None,
                }
                at += 1;
            }
            byte if !(0x20..0x80).contains(&byte) => return None,
            byte => {
                out.push(byte as char);
                at += 1;
            }
        }
    }
    None
}

fn json_object_field_u64(object: &str, name: &str) -> Option<u64> {
    let needle = format!("\"{name}\"");
    let at = object.find(&needle)?;
    let rest = object[at + needle.len()..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let end = rest
        .find(|ch: char| !ch.is_ascii_digit())
        .unwrap_or(rest.len());
    if end == 0 {
        return None;
    }
    rest[..end].parse().ok()
}

fn json_array_objects<'a>(text: &'a str, key: &str) -> Option<Vec<&'a str>> {
    let needle = format!("\"{key}\"");
    let at = text.find(&needle)?;
    let rest = &text[at + needle.len()..];
    let open = rest.find('[')?;
    let bytes = rest.as_bytes();
    let mut at = open + 1;
    let mut objects = Vec::new();
    while at < bytes.len() {
        while at < bytes.len() && (bytes[at].is_ascii_whitespace() || bytes[at] == b',') {
            at += 1;
        }
        if at >= bytes.len() || bytes[at] == b']' {
            return Some(objects);
        }
        if bytes[at] != b'{' {
            return None;
        }
        let start = at;
        let mut depth = 0usize;
        let mut in_string = false;
        let mut escaped = false;
        while at < bytes.len() {
            let byte = bytes[at];
            if in_string {
                if escaped {
                    escaped = false;
                } else if byte == b'\\' {
                    escaped = true;
                } else if byte == b'"' {
                    in_string = false;
                }
            } else if byte == b'"' {
                in_string = true;
            } else if byte == b'{' {
                depth += 1;
            } else if byte == b'}' {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    objects.push(&rest[start..=at]);
                    at += 1;
                    break;
                }
            }
            at += 1;
        }
        if depth != 0 {
            return None;
        }
    }
    None
}

fn public_dns_answer_inner(text: &str, expected: Option<&str>) -> Vec<IpAddr> {
    if text.len() > 1024 * 1024 {
        return Vec::new();
    }
    let Some(status) = ({
        let needle = "\"Status\"";
        text.find(needle).and_then(|at| {
            let rest = text[at + needle.len()..].trim_start();
            let rest = rest.strip_prefix(':')?.trim_start();
            let end = rest
                .find(|ch: char| !ch.is_ascii_digit())
                .unwrap_or(rest.len());
            (end > 0).then(|| rest[..end].parse::<u64>().ok()).flatten()
        })
    }) else {
        return Vec::new();
    };
    if status != 0 {
        return Vec::new();
    }
    let Some(questions) = json_array_objects(text, "Question") else {
        return Vec::new();
    };
    let Some(question) = questions.first() else {
        return Vec::new();
    };
    let Some(question_name) = json_object_field_string(question, "name") else {
        return Vec::new();
    };
    let question_name = question_name.trim_end_matches('.').to_ascii_lowercase();
    if let Some(expected) = expected
        && question_name != expected.trim_end_matches('.').to_ascii_lowercase()
    {
        return Vec::new();
    }
    let Some(question_type) = json_object_field_u64(question, "type") else {
        return Vec::new();
    };
    if !matches!(question_type, 1 | 28) {
        return Vec::new();
    }
    let Some(answers) = json_array_objects(text, "Answer") else {
        return Vec::new();
    };
    let mut out: Vec<IpAddr> = Vec::new();
    for answer in answers {
        let Some(kind) = json_object_field_u64(answer, "type") else {
            continue;
        };
        if kind != question_type {
            continue;
        }
        let Some(name) = json_object_field_string(answer, "name") else {
            return Vec::new();
        };
        if name.trim_end_matches('.').to_ascii_lowercase() != question_name {
            return Vec::new();
        }
        let Some(data) = json_object_field_string(answer, "data") else {
            return Vec::new();
        };
        let Ok(ip) = data.parse::<IpAddr>() else {
            return Vec::new();
        };
        let family_ok = matches!((kind, ip), (1, IpAddr::V4(_)) | (28, IpAddr::V6(_)));
        if !family_ok || !public_ip(ip) {
            continue;
        }
        if !out.contains(&ip) {
            out.push(ip);
        }
    }
    out
}

/// Leading block of a `DoH` JSON answer whose `Status` is success and whose A/AAAA records answer the question.
#[must_use]
pub fn public_dns_answer(text: &str) -> Vec<IpAddr> {
    public_dns_answer_inner(text, None)
}

/// The same `DoH` parse, additionally binding the question name to the name the resolver was asked for.
#[must_use]
pub fn public_dns_answer_for(text: &str, expected: &str) -> Vec<IpAddr> {
    public_dns_answer_inner(text, Some(expected))
}

/// Length-prefixed UDP relay frame: a type byte and payload after a 16-bit big-endian length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum UdpKind {
    Auth = 1,
    Datagram = 2,
    Close = 3,
    Error = 4,
}

impl UdpKind {
    #[must_use]
    pub fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            1 => Some(Self::Auth),
            2 => Some(Self::Datagram),
            3 => Some(Self::Close),
            4 => Some(Self::Error),
            _ => None,
        }
    }
}

/// One relay frame; `encode_into` writes into the caller's buffer to keep allocations off the relay path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpFrame {
    pub kind: UdpKind,
    pub target: String,
    pub payload: Vec<u8>,
}

pub const MAX_UDP_PAYLOAD: usize = 65_520;

impl UdpFrame {
    #[must_use]
    pub fn datagram(target: &str, payload: &[u8]) -> Self {
        Self {
            kind: UdpKind::Datagram,
            target: target.to_owned(),
            payload: payload.to_vec(),
        }
    }

    #[must_use]
    pub fn auth(user: &str, password: &str) -> Self {
        let mut payload = Vec::with_capacity(user.len() + 1 + password.len());
        payload.extend_from_slice(user.as_bytes());
        payload.push(0);
        payload.extend_from_slice(password.as_bytes());
        Self {
            kind: UdpKind::Auth,
            target: String::new(),
            payload,
        }
    }

    /// Frame: `u16 len` (type + target + NUL + payload), type, target, NUL, payload.
    #[must_use]
    pub fn encoded_len(&self) -> usize {
        2 + 1 + self.target.len() + 1 + self.payload.len()
    }

    pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), &'static str> {
        let body = 1 + self.target.len() + 1 + self.payload.len();
        if self.target.as_bytes().contains(&0) {
            return Err("udp frame target has a NUL byte");
        }
        if body > MAX_UDP_PAYLOAD || self.target.len() > u16::MAX as usize {
            return Err("udp frame too large");
        }
        out.clear();
        out.extend_from_slice(&(body as u16).to_be_bytes());
        out.push(self.kind as u8);
        out.extend_from_slice(self.target.as_bytes());
        out.push(0);
        out.extend_from_slice(&self.payload);
        Ok(())
    }

    #[must_use]
    pub fn encode(&self) -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity(self.encoded_len());
        self.encode_into(&mut out).ok()?;
        Some(out)
    }

    /// Parses one complete frame; extra bytes after the frame are rejected as a framing error.
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 4 {
            return None;
        }
        let len = usize::from(u16::from_be_bytes([bytes[0], bytes[1]]));
        if bytes.len() != len + 2 || len < 2 {
            return None;
        }
        let kind = UdpKind::from_byte(bytes[2])?;
        let rest = &bytes[3..2 + len];
        let nul = rest.iter().position(|byte| *byte == 0)?;
        let target = String::from_utf8(rest[..nul].to_vec()).ok()?;
        let payload = rest[nul + 1..].to_vec();
        Some(Self {
            kind,
            target,
            payload,
        })
    }

    /// Reads exactly one frame from a stream, returning `None` on a clean EOF at frame boundary.
    pub fn read_from<R: std::io::Read>(io: &mut R) -> std::io::Result<Option<Self>> {
        let mut len = [0u8; 2];
        match io.read_exact(&mut len[..1]) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(error) => return Err(error),
        }
        io.read_exact(&mut len[1..])?;
        let size = usize::from(u16::from_be_bytes(len));
        if size == 0 || size > MAX_UDP_PAYLOAD {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "udp frame length out of range",
            ));
        }
        let mut body = vec![0u8; size + 2];
        body[..2].copy_from_slice(&len);
        io.read_exact(&mut body[2..])?;
        Self::decode(&body)
            .map(Some)
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "bad udp frame"))
    }
}

pub fn write_udp_frame<W: std::io::Write>(io: &mut W, frame: &UdpFrame) -> std::io::Result<()> {
    let mut bytes = Vec::with_capacity(frame.encoded_len());
    frame
        .encode_into(&mut bytes)
        .map_err(|why| std::io::Error::new(std::io::ErrorKind::InvalidInput, why))?;
    io.write_all(&bytes)
}

/// `ICMPv4` echo request bytes with the checksum filled in, for the reachability probe carried through the tunnel.
#[must_use]
pub fn icmp_echo_request(identifier: u16, sequence: u16, payload: &[u8]) -> Vec<u8> {
    let total = 8 + payload.len();
    let mut packet = Vec::with_capacity(total);
    packet.push(8);
    packet.push(0);
    packet.extend_from_slice(&[0, 0]);
    packet.extend_from_slice(&identifier.to_be_bytes());
    packet.extend_from_slice(&sequence.to_be_bytes());
    packet.extend_from_slice(payload);
    let checksum = ones_complement_checksum(&packet);
    packet[2..4].copy_from_slice(&checksum.to_be_bytes());
    packet
}

/// Whether an `ICMPv4` reply carries the echoed identifier and sequence.
#[must_use]
pub fn icmp_echo_reply(packet: &[u8], identifier: u16, sequence: u16) -> bool {
    packet.len() >= 8
        && packet[0] == 0
        && packet[1] == 0
        && u16::from_be_bytes([packet[4], packet[5]]) == identifier
        && u16::from_be_bytes([packet[6], packet[7]]) == sequence
        && ones_complement_checksum(packet) == 0
}

fn ones_complement_checksum(bytes: &[u8]) -> u16 {
    let mut sum = 0u32;
    let (chunks, remainder) = bytes.as_chunks::<2>();
    for chunk in chunks {
        sum += u32::from(u16::from_be_bytes(*chunk));
    }
    if let Some(byte) = remainder.first() {
        sum += u32::from(*byte) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Exponential retry delay with a ceiling, used for refresh, initial connect and health retries.
#[must_use]
pub fn retry_delay(attempt: u32, base_secs: u64, max_secs: u64) -> u64 {
    let factor = 1u64.checked_shl(attempt.min(63)).unwrap_or(u64::MAX);
    base_secs
        .saturating_mul(factor)
        .min(max_secs.max(base_secs))
}

/// Bounded worker count for each fixed pool.
#[must_use]
pub fn pool_workers(setting: usize, default: usize, max: usize) -> usize {
    let max = max.max(1);
    if setting == 0 {
        default.min(max).max(1)
    } else {
        setting.min(max).max(1)
    }
}

/// Parses a JSON-ish string field from an API body without a serializer, matching the flat fields the `SurfEasy` API publishes.
#[must_use]
pub fn json_string_field<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    let needle = format!("\"{name}\"");
    let mut from = 0usize;
    loop {
        let at = text[from..].find(&needle)?;
        from += at + needle.len();
        let rest = text[from..].trim_start();
        let Some(rest) = rest.strip_prefix(':') else {
            continue;
        };
        let rest = rest.trim_start();
        let Some(quoted) = rest.strip_prefix('"') else {
            continue;
        };
        let mut escaped = false;
        for (index, ch) in quoted.char_indices() {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                return Some(&quoted[..index]);
            }
        }
        return None;
    }
}

/// The `return_code` object's numeric key and message, or `None` when absent.
#[must_use]
pub fn return_code(body: &str) -> Option<(i64, String)> {
    let at = body.find("\"return_code\"")?;
    let rest = &body[at + 13..];
    let open = rest.find('{')?;
    let rest = &rest[open + 1..];
    let close = rest.find('}')?;
    let pair = rest[..close].trim();
    let (key, value) = pair.split_once(':')?;
    let code = key.trim().trim_matches('"').parse().ok()?;
    let message = value.trim().trim().trim_matches('"').to_owned();
    Some((code, message))
}

/// True when `return_code` reports success (`"0"`).
#[must_use]
pub fn return_ok(body: &str) -> bool {
    return_code(body).is_some_and(|(code, _)| code == 0)
}

/// The default bypass file the reference reads from the working directory.
pub const DEFAULT_PROXY_BYPASS: &str = "proxy-bypass.txt";

/// One proxy row from the live discovery API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyEntry {
    pub cc: String,
    pub country: String,
    pub host: String,
    pub ip: String,
    pub port: u16,
}

impl ProxyEntry {
    #[must_use]
    pub fn endpoint(&self, index: usize) -> Option<Endpoint> {
        let ip = self.ip.parse::<IpAddr>().ok()?;
        if self.port == 0 {
            return None;
        }
        let host = if self.host.is_empty() {
            format!("{}{index}.{PROXY_SUFFIX}", self.cc.to_ascii_lowercase())
        } else {
            self.host.clone()
        };
        Some(Endpoint::from_discovery(ip, self.port, &self.cc, &host))
    }

    #[must_use]
    pub fn address(&self) -> String {
        join_host_port(&self.ip, self.port)
    }
}

#[must_use]
pub fn join_host_port(host: &str, port: u16) -> String {
    let bare = host.trim_matches(['[', ']']);
    if bare.contains(':') {
        format!("[{bare}]:{port}")
    } else {
        format!("{bare}:{port}")
    }
}

fn strip_comment(line: &str) -> &str {
    match line.find('#') {
        Some(at) => line[..at].trim(),
        None => line.trim(),
    }
}

/// Splits one comma-separated line into fields, honouring quoted fields and doubled quotes.
fn csv_fields(line: &str) -> Result<Vec<String>, String> {
    let mut fields = Vec::new();
    let mut field = String::new();
    let mut chars = line.chars().peekable();
    let mut quoted = false;
    let mut at_start = true;
    while let Some(ch) = chars.next() {
        if quoted {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    field.push('"');
                } else {
                    quoted = false;
                }
            } else {
                field.push(ch);
            }
        } else if ch == ',' {
            fields.push(field.trim().to_owned());
            field.clear();
            at_start = true;
        } else if at_start && ch == ' ' {
        } else if ch == '"' && at_start {
            quoted = true;
            at_start = false;
        } else if ch == '"' {
            return Err("a bare quote in a comma-separated field".to_owned());
        } else {
            field.push(ch);
            at_start = false;
        }
    }
    if quoted {
        return Err("an unterminated quoted field".to_owned());
    }
    fields.push(field.trim().to_owned());
    Ok(fields)
}

/// Splits a comma-separated country filter; `ALL` or `*` asks for every country.
#[must_use]
pub fn parse_country_filters(raw: &str) -> (Vec<String>, bool) {
    let mut filters = Vec::new();
    for part in raw.split(',') {
        let country = part.trim().to_ascii_uppercase();
        if country.is_empty() {
            continue;
        }
        if country == "ALL" || country == "*" {
            return (Vec::new(), true);
        }
        if !filters.contains(&country) {
            filters.push(country);
        }
    }
    (filters, false)
}

/// Reads a blacklist file: one `host[:port]` per line, `#` comments stripped, default port 443.
#[must_use]
fn sanitize_fixed_proxy_address(line: &str) -> Option<String> {
    let line = line.trim();
    if let Some(rest) = line.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            return None;
        }
        if tail.is_empty() {
            return Some(join_host_port(host, 443));
        }
        let port = tail.strip_prefix(':')?;
        if !valid_port_text(port) {
            return None;
        }
        return Some(line.to_owned());
    }
    if let Some((host, port)) = line.split_once(':') {
        if host.is_empty() || host.contains(':') || !valid_port_text(port) {
            return None;
        }
        return Some(line.to_owned());
    }
    if line.is_empty()
        || line
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
    {
        return None;
    }
    Some(join_host_port(line, 443))
}

pub fn parse_proxy_blacklist(text: &str) -> Vec<String> {
    const MAX_ENTRIES: usize = 200_000;
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for raw in text.lines().take(MAX_ENTRIES.saturating_mul(4)) {
        if out.len() >= MAX_ENTRIES {
            break;
        }
        let line = strip_comment(raw);
        if line.is_empty() || line.chars().any(char::is_control) {
            continue;
        }
        let Some(entry) = sanitize_fixed_proxy_address(line) else {
            continue;
        };
        if seen.insert(entry.clone()) {
            out.push(entry);
        }
    }
    out
}

fn blacklist_hits(ip: &str, ports: &[u16], blacklist: &[String]) -> bool {
    if ports.is_empty() {
        return blacklist.contains(&join_host_port(ip, 443));
    }
    ports
        .iter()
        .any(|port| blacklist.contains(&join_host_port(ip, *port)))
}

fn keep_blacklisted(
    entries: Vec<ProxyEntry>,
    blacklist: &[String],
) -> (Vec<ProxyEntry>, Vec<String>) {
    if blacklist.is_empty() {
        return (entries, Vec::new());
    }
    let mut kept = Vec::new();
    let mut blocked = Vec::new();
    for entry in entries {
        let address = entry.address();
        if blacklisted_exact(blacklist, &entry) {
            if !blocked.contains(&address) {
                blocked.push(address);
            }
        } else {
            kept.push(entry);
        }
    }
    (kept, blocked)
}

fn blacklisted_exact(blacklist: &[String], entry: &ProxyEntry) -> bool {
    blacklist_hits(&entry.ip, &[entry.port], blacklist)
}

/// Filters already-loaded entries against a blacklist and names what was dropped.
#[must_use]
pub fn filter_blacklisted_entries(
    entries: Vec<ProxyEntry>,
    blacklist: &[String],
) -> (Vec<ProxyEntry>, Vec<String>) {
    keep_blacklisted(entries, blacklist)
}

/// Normalizes one bypass pattern to a lowercase host glob: URL patterns keep only the host.
pub fn normalize_bypass_pattern(raw: &str) -> Result<String, String> {
    let pattern = raw.trim();
    if pattern.is_empty() {
        return Err("invalid proxy bypass pattern \"\": empty pattern".to_owned());
    }
    let mut host = if pattern.contains("://") {
        url_host(pattern)?
    } else if let Some(rest) = pattern.strip_prefix("//") {
        url_host(&format!("https://{rest}"))?
    } else if pattern.contains('/') {
        url_host(&format!("https://{}", pattern.trim_start_matches('/')))?
    } else if let Some(host) = split_host_lenient(pattern) {
        host
    } else {
        pattern.to_owned()
    };
    host = host
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if host.is_empty() {
        return Err(format!(
            "invalid proxy bypass pattern {raw:?}: empty host pattern"
        ));
    }
    if host.contains(':') && host.parse::<std::net::Ipv6Addr>().is_err() {
        return Err(format!(
            "invalid proxy bypass pattern {raw:?}: unexpected colon in host"
        ));
    }
    validate_glob(&host).map_err(|why| format!("invalid proxy bypass pattern {raw:?}: {why}"))?;
    Ok(host)
}

fn valid_port_text(port: &str) -> bool {
    !port.is_empty()
        && port.bytes().all(|byte| byte.is_ascii_digit())
        && port.parse::<u16>().is_ok_and(|port| port != 0)
}

fn url_host(url: &str) -> Result<String, String> {
    if url.chars().any(|ch| ch.is_control() || ch.is_whitespace()) {
        return Err(format!(
            "URL contains whitespace or a control character: {url:?}"
        ));
    }
    let rest = url.split_once("://").map_or(url, |(_, after)| after);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let authority = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    if authority.is_empty() {
        return Err(format!("URL does not contain a host: {url:?}"));
    }
    let host = if let Some(inner) = authority.strip_prefix('[') {
        let Some((host, tail)) = inner.split_once(']') else {
            return Err(format!("URL has an unterminated IPv6 host: {url:?}"));
        };
        if host.is_empty()
            || host.parse::<std::net::Ipv6Addr>().is_err()
            || !(tail.is_empty() || tail.strip_prefix(':').is_some_and(valid_port_text))
        {
            return Err(format!("URL has an invalid host: {url:?}"));
        }
        host
    } else {
        if authority.contains(['[', ']']) {
            return Err(format!("URL has an invalid host: {url:?}"));
        }
        match authority.split_once(':') {
            Some((host, port)) if !host.is_empty() && valid_port_text(port) => host,
            Some(_) => return Err(format!("URL has an invalid host or port: {url:?}")),
            None => authority,
        }
    };
    if host.is_empty() {
        return Err(format!("URL does not contain a host: {url:?}"));
    }
    Ok(host.to_owned())
}

fn split_host_lenient(value: &str) -> Option<String> {
    if let Some(inner) = value.strip_prefix('[') {
        let (host, tail) = inner.split_once(']')?;
        if host.is_empty()
            || host.parse::<std::net::Ipv6Addr>().is_err()
            || !(tail.is_empty() || tail.strip_prefix(':').is_some_and(valid_port_text))
        {
            return None;
        }
        return Some(host.to_owned());
    }
    if value.contains(['[', ']']) {
        return None;
    }
    if value.parse::<std::net::Ipv6Addr>().is_ok() {
        return Some(value.to_owned());
    }
    match value.split_once(':') {
        Some((host, port)) if !host.is_empty() && valid_port_text(port) => Some(host.to_owned()),
        Some(_) | None => None,
    }
}

fn validate_glob(pattern: &str) -> Result<(), String> {
    let bytes = pattern.as_bytes();
    let mut at = 0;
    while at < bytes.len() {
        match bytes[at] {
            b'\\' => {
                if at + 1 >= bytes.len() {
                    return Err("trailing escape".to_owned());
                }
                at += 2;
            }
            b'[' => {
                let mut end = at + 1;
                if end < bytes.len() && bytes[end] == b'^' {
                    end += 1;
                }
                let start = end;
                while end < bytes.len() && bytes[end] != b']' {
                    if bytes[end] == b'\\' {
                        end += 1;
                        if end >= bytes.len() {
                            return Err("unterminated character class".to_owned());
                        }
                    }
                    end += 1;
                }
                if end >= bytes.len() || end == start {
                    return Err("unterminated character class".to_owned());
                }
                at = end + 1;
            }
            b']' => return Err("unmatched character class close".to_owned()),
            _ => at += 1,
        }
    }
    Ok(())
}

/// Matches a host against a normalized bypass glob (`*`, `?`, `[class]`; case-insensitive).
#[must_use]
pub fn bypass_matches(patterns: &[String], address: &str) -> bool {
    let Some(host) = normalize_dial_target(address) else {
        return false;
    };
    if host.is_empty() {
        return false;
    }
    patterns
        .iter()
        .any(|pattern| glob_matches(pattern.as_bytes(), host.as_bytes()))
}

/// Normalizes a dial target to its lowercase host.
#[must_use]
pub fn normalize_dial_target(address: &str) -> Option<String> {
    let target = address.trim();
    if target.is_empty() {
        return None;
    }
    let host = if target.contains("://") {
        url_host(target).ok()?
    } else if let Some(rest) = target.strip_prefix("//") {
        url_host(&format!("https://{rest}")).ok()?
    } else if let Some(host) = split_host_lenient(target) {
        host
    } else if target.contains(':') && target.parse::<std::net::Ipv6Addr>().is_err() {
        return None;
    } else {
        target.to_owned()
    };
    Some(
        host.trim_matches(['[', ']'])
            .trim_end_matches('.')
            .to_ascii_lowercase(),
    )
}

fn glob_matches(pattern: &[u8], text: &[u8]) -> bool {
    fn visit(
        pattern: &[u8],
        text: &[u8],
        p: usize,
        t: usize,
        seen: &mut Vec<(usize, usize)>,
    ) -> bool {
        if seen.contains(&(p, t)) {
            return false;
        }
        seen.push((p, t));
        if p == pattern.len() {
            return t == text.len();
        }
        match pattern[p] {
            b'*' => {
                let mut next = p;
                while next < pattern.len() && pattern[next] == b'*' {
                    next += 1;
                }
                (t..=text.len()).any(|at| visit(pattern, text, next, at, seen))
            }
            b'?' => t < text.len() && visit(pattern, text, p + 1, t + 1, seen),
            b'\\' if p + 1 < pattern.len() => {
                t < text.len()
                    && pattern[p + 1].eq_ignore_ascii_case(&text[t])
                    && visit(pattern, text, p + 2, t + 1, seen)
            }
            b'[' => {
                if t >= text.len() {
                    return false;
                }
                let mut end = p + 1;
                let negated = end < pattern.len() && pattern[end] == b'^';
                if negated {
                    end += 1;
                }
                let mut matched = false;
                let ch = text[t];
                let mut items: Vec<(u8, Option<u8>)> = Vec::new();
                while end < pattern.len() && pattern[end] != b']' {
                    let first = if pattern[end] == b'\\' {
                        end += 1;
                        *pattern.get(end).unwrap_or(&b']')
                    } else {
                        pattern[end]
                    };
                    end += 1;
                    if end + 1 < pattern.len() && pattern[end] == b'-' && pattern[end + 1] != b']' {
                        end += 1;
                        let second = if pattern[end] == b'\\' {
                            end += 1;
                            *pattern.get(end).unwrap_or(&b']')
                        } else {
                            pattern[end]
                        };
                        end += 1;
                        items.push((first, Some(second)));
                    } else {
                        items.push((first, None));
                    }
                }
                for (lo, hi) in items {
                    if hi.map_or(ch == lo, |hi| lo <= ch && ch <= hi) {
                        matched = true;
                    }
                }
                end < pattern.len()
                    && matched != negated
                    && visit(pattern, text, end + 1, t + 1, seen)
            }
            literal => {
                t < text.len()
                    && literal.eq_ignore_ascii_case(&text[t])
                    && visit(pattern, text, p + 1, t + 1, seen)
            }
        }
    }
    visit(pattern, text, 0, 0, &mut Vec::new())
}

/// Splits a bypass file into normalized patterns, stripping `#` comments and deduplicating.
pub fn parse_bypass_list(text: &str) -> Result<Vec<String>, String> {
    let mut patterns: Vec<String> = Vec::new();
    for raw in text.lines() {
        let line = strip_comment(raw);
        if line.is_empty() {
            continue;
        }
        let values = csv_fields(line)
            .map_err(|error| format!("unable to parse proxy bypass entry {line:?}: {error}"))?;
        for value in values {
            let pattern = value.trim();
            if pattern.is_empty() {
                continue;
            }
            let normalized = normalize_bypass_pattern(pattern)?;
            if !patterns.contains(&normalized) {
                patterns.push(normalized);
            }
        }
    }
    Ok(patterns)
}

/// Parses one comma-separated CSV bypass entry into normalized host globs, deduplicating raw values first.
pub fn parse_bypass_entry(line: &str) -> Result<Vec<String>, String> {
    let values = csv_fields(line)
        .map_err(|error| format!("unable to parse proxy bypass entry {line:?}: {error}"))?;
    let mut out = Vec::new();
    for value in values {
        let pattern = value.trim();
        if pattern.is_empty() {
            continue;
        }
        let normalized = normalize_bypass_pattern(pattern)?;
        if !out.contains(&normalized) {
            out.push(normalized);
        }
    }
    Ok(out)
}

/// Compiles raw bypass flag entries (each one CSV record) into normalized host globs.
pub fn compile_bypass_patterns(raw: &[String]) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for raw_line in raw {
        for normalized in parse_bypass_entry(raw_line)? {
            if !out.contains(&normalized) {
                out.push(normalized);
            }
        }
    }
    Ok(out)
}

fn validate_proxy_host(host: &str) -> Result<(), String> {
    if host.is_empty()
        || host.len() > 253
        || host
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
        || host.contains(['/', '@', '[', ']'])
    {
        return Err("invalid proxy host".to_owned());
    }
    if host.parse::<std::net::Ipv6Addr>().is_ok() || host.parse::<std::net::Ipv4Addr>().is_ok() {
        return Ok(());
    }
    if host.contains(':') {
        return Err("invalid proxy host".to_owned());
    }
    let valid = host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    });
    if valid {
        Ok(())
    } else {
        Err("invalid proxy host".to_owned())
    }
}

fn split_proxy_host_port(text: &str) -> Result<(&str, Option<&str>), String> {
    if let Some(inner) = text.strip_prefix('[') {
        let (host, tail) = inner
            .split_once(']')
            .ok_or_else(|| "invalid proxy IPv6 host".to_owned())?;
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            return Err("invalid proxy IPv6 host".to_owned());
        }
        if tail.is_empty() {
            return Ok((host, None));
        }
        let port = tail
            .strip_prefix(':')
            .ok_or_else(|| "invalid proxy port".to_owned())?;
        return Ok((host, Some(port)));
    }
    if text.contains(['[', ']']) {
        return Err("invalid proxy host".to_owned());
    }
    if let Some((host, port)) = text.split_once(':') {
        if host.contains(':') {
            return Err("invalid proxy port".to_owned());
        }
        return Ok((host, Some(port)));
    }
    Ok((text, None))
}

fn validate_proxy_userinfo(userinfo: &str) -> Result<(), String> {
    if userinfo.is_empty()
        || userinfo.bytes().any(|byte| {
            byte.is_ascii_control() || matches!(byte, b'/' | b'?' | b'#' | b'\\' | b'@')
        })
    {
        return Err("invalid proxy credentials".to_owned());
    }
    let (user, _) = userinfo.split_once(':').unwrap_or((userinfo, ""));
    if user.is_empty() {
        return Err("invalid proxy credentials".to_owned());
    }
    Ok(())
}

fn validate_url_userinfo(userinfo: &str) -> Result<(), String> {
    validate_proxy_userinfo(userinfo)?;
    let bytes = userinfo.as_bytes();
    let mut at = 0usize;
    while at < bytes.len() {
        let byte = bytes[at];
        if byte == b'%' {
            let valid = at + 2 < bytes.len()
                && bytes[at + 1].is_ascii_hexdigit()
                && bytes[at + 2].is_ascii_hexdigit();
            if !valid {
                return Err("invalid proxy credentials".to_owned());
            }
            at += 3;
            continue;
        }
        if byte.is_ascii_whitespace()
            || !(byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'-' | b'.'
                        | b'_'
                        | b'~'
                        | b'!'
                        | b'$'
                        | b'&'
                        | b'\''
                        | b'('
                        | b')'
                        | b'*'
                        | b'+'
                        | b','
                        | b';'
                        | b'='
                        | b':'
                ))
        {
            return Err("invalid proxy credentials".to_owned());
        }
        at += 1;
    }
    Ok(())
}

/// Normalizes one candidate API proxy (`URL`, `user:pass@host:port`, `host:port:user:pass`, `host:port`).
pub fn normalize_api_proxy(raw: &str) -> Result<String, String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Ok(String::new());
    }
    if raw.chars().any(char::is_control) {
        return Err("invalid proxy entry: control character".to_owned());
    }
    if let Some((scheme, rest)) = raw.split_once("://") {
        return normalize_proxy_url(raw, scheme, rest);
    }
    if let Some((userinfo, hostport)) = raw.rsplit_once('@') {
        validate_proxy_userinfo(userinfo)?;
        let (host, port) = split_proxy_host_port(hostport)?;
        validate_proxy_host(host)?;
        let Some(port) = port else {
            return Err(format!("invalid proxy entry {raw:?}"));
        };
        if !valid_port_text(port) {
            return Err(format!("invalid proxy port in {raw:?}"));
        }
        let (user, password) = userinfo.split_once(':').unwrap_or((userinfo, ""));
        return Ok(http_proxy_url(host, port, user, password));
    }
    let (host, port, credentials) = parse_proxy_host_port_creds(raw)?;
    if !valid_port_text(port) {
        return Err(format!("invalid proxy entry {raw:?}"));
    }
    if let Some(credentials) = credentials {
        let (user, password) = credentials
            .split_once(':')
            .ok_or_else(|| format!("invalid proxy entry {raw:?}"))?;
        if user.is_empty() || credentials.chars().any(char::is_control) {
            return Err(format!("invalid proxy entry {raw:?}"));
        }
        return Ok(http_proxy_url(host, port, user, password));
    }
    let host_part = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    Ok(format!("http://{host_part}:{port}"))
}

fn normalize_proxy_url(raw: &str, scheme: &str, rest: &str) -> Result<String, String> {
    let scheme = scheme.to_ascii_lowercase();
    if !matches!(
        scheme.as_str(),
        "http" | "https" | "socks4" | "socks4a" | "socks5" | "socks5h"
    ) {
        return Err(format!("unsupported proxy scheme in {raw:?}"));
    }
    if rest.is_empty() || rest.chars().any(char::is_whitespace) {
        return Err(format!("invalid proxy entry {raw:?}"));
    }
    let (userinfo, hostport) = match rest.split_once('@') {
        Some((userinfo, hostport)) => (Some(userinfo), hostport),
        None => (None, rest),
    };
    if hostport.contains(['/', '?', '#', '@']) {
        return Err(format!("invalid proxy entry {raw:?}"));
    }
    if let Some(userinfo) = userinfo {
        validate_url_userinfo(userinfo)?;
    }
    let (host, port) = split_proxy_host_port(hostport)?;
    validate_proxy_host(host)?;
    if let Some(port) = port
        && !valid_port_text(port)
    {
        return Err(format!("invalid proxy port in {raw:?}"));
    }
    let host_part = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    let mut out = format!("{scheme}://");
    if let Some(userinfo) = userinfo {
        out.push_str(userinfo);
        out.push('@');
    }
    out.push_str(&host_part);
    if let Some(port) = port {
        out.push(':');
        out.push_str(port);
    }
    Ok(out)
}

fn parse_proxy_host_port_creds(raw: &str) -> Result<(&str, &str, Option<&str>), String> {
    if let Some(inner) = raw.strip_prefix('[') {
        let (host, tail) = inner
            .split_once(']')
            .ok_or_else(|| format!("invalid proxy entry {raw:?}"))?;
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(format!("invalid proxy IPv6 host {raw:?}"));
        }
        let rest = tail
            .strip_prefix(':')
            .ok_or_else(|| format!("invalid proxy entry {raw:?}"))?;
        let (port, credentials) = match rest.split_once(':') {
            Some((port, credentials)) => (port.trim(), Some(credentials)),
            None => (rest.trim(), None),
        };
        if port.is_empty() {
            return Err(format!("invalid proxy entry {raw:?}"));
        }
        validate_proxy_host(host)?;
        return Ok((host, port, credentials));
    }
    let (host, rest) = raw
        .split_once(':')
        .ok_or_else(|| format!("unsupported proxy entry format {raw:?}"))?;
    let (port, credentials) = match rest.split_once(':') {
        Some((port, credentials)) => (port.trim(), Some(credentials)),
        None => (rest.trim(), None),
    };
    let host = host.trim();
    if host.is_empty() || port.is_empty() {
        return Err(format!("invalid proxy entry {raw:?}"));
    }
    validate_proxy_host(host)?;
    Ok((host, port, credentials))
}

fn http_proxy_url(host: &str, port: &str, user: &str, password: &str) -> String {
    let host_part = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    format!(
        "http://{}:{}@{host_part}:{port}",
        percent_userinfo(user),
        percent_userinfo(password)
    )
}

fn percent_userinfo(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

/// Parses a newline-delimited API proxy list (`#` comments, blank lines skipped, duplicates removed).
pub fn parse_api_proxy_list(text: &str, source: &str) -> Result<Vec<String>, String> {
    const MAX_ENTRIES: usize = 4096;
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for raw in text.lines().take(MAX_ENTRIES.saturating_mul(4)) {
        if out.len() >= MAX_ENTRIES {
            break;
        }
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let proxy = normalize_api_proxy(line)
            .map_err(|error| format!("invalid API proxy entry {line:?} from {source}: {error}"))?;
        if proxy.is_empty() {
            return Err(format!("invalid API proxy entry {line:?} from {source}"));
        }
        if seen.insert(proxy.clone()) {
            out.push(proxy);
        }
    }
    if out.is_empty() {
        return Err(format!("no API proxies found in {source}"));
    }
    Ok(out)
}

/// Extracts one HTML `data-ip`/`data-port` pair list from an advanced.name freeproxy page.
pub fn parse_freeproxy_page(body: &str) -> Result<Vec<String>, String> {
    const MAX_ROWS: usize = 4096;
    fn attr<'a>(tag: &'a str, name: &str) -> Option<&'a str> {
        let needle = format!("{name}=\"");
        let at = tag.find(&needle)?;
        let start = at + needle.len();
        let end = tag[start..].find('"')?;
        Some(&tag[start..start + end])
    }
    fn decode(value: &str, what: &str, row: usize) -> Result<String, String> {
        let bytes = b64::decode(value.as_bytes())
            .ok_or_else(|| format!("decode {what} on row {row}: invalid base64"))?;
        String::from_utf8(bytes).map_err(|_| format!("decode {what} on row {row}: not UTF-8"))
    }
    let mut segments: Vec<&str> = Vec::new();
    let mut from = 0usize;
    while let Some(at) = body[from..].find("<tr") {
        let start = from + at;
        let after = start + 3;
        let end = body[after..]
            .find("</tr>")
            .map_or(body.len(), |end| after + end);
        segments.push(&body[start..end]);
        from = end.min(body.len());
        if segments.len() > MAX_ROWS.saturating_mul(4) {
            break;
        }
    }
    if segments.is_empty() {
        segments.push(body);
    }
    let mut out = Vec::new();
    for (index, segment) in segments.into_iter().enumerate() {
        if out.len() >= MAX_ROWS {
            break;
        }
        let Some(ip) = attr(segment, "data-ip") else {
            continue;
        };
        let Some(port) = attr(segment, "data-port") else {
            continue;
        };
        let row = index + 1;
        let ip_text = decode(ip, "ip", row)?;
        let port_text = decode(port, "port", row)?;
        let ip: IpAddr = ip_text
            .parse()
            .map_err(|_| format!("decode ip on row {row}: not an address"))?;
        if !public_ip(ip) {
            continue;
        }
        let port: u16 = port_text
            .parse()
            .ok()
            .filter(|port| *port != 0)
            .ok_or_else(|| format!("decode port on row {row}: not a port"))?;
        let address = match ip {
            IpAddr::V4(ip) => format!("{ip}:{port}"),
            IpAddr::V6(ip) => format!("[{ip}]:{port}"),
        };
        if !out.contains(&address) {
            out.push(address);
        }
    }
    Ok(out)
}

/// Builds the pagination URL the freeproxy fetcher requests (`page` omitted on the first page).
#[must_use]
pub fn freeproxy_page_url(raw: &str, page: u32) -> String {
    let raw = raw.split('#').next().unwrap_or(raw);
    let (base, query) = raw.split_once('?').unwrap_or((raw, ""));
    let mut pairs: Vec<(String, String)> = Vec::new();
    if !query.is_empty() {
        for part in query.split('&') {
            if part.is_empty() {
                continue;
            }
            let (key, value) = part.split_once('=').unwrap_or((part, ""));
            if key != "page" {
                pairs.push((key.to_owned(), value.to_owned()));
            }
        }
    }
    if page > 1 {
        pairs.push(("page".to_owned(), page.to_string()));
    }
    if pairs.is_empty() {
        return base.to_owned();
    }
    pairs.sort_by(|left, right| left.0.cmp(&right.0));
    let mut out = String::from(base);
    out.push('?');
    for (index, (key, value)) in pairs.iter().enumerate() {
        if index > 0 {
            out.push('&');
        }
        out.push_str(key);
        out.push('=');
        out.push_str(value);
    }
    out
}

/// The lane's own flag: `--list-countries` and `--list-proxies` print the catalogue without connecting.
#[must_use]
pub fn catalogue() -> Vec<Endpoint> {
    fallback_endpoints()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_matches_the_rfc_2617_md5_example() {
        let challenge = DigestChallenge::parse(
            "Digest realm=\"testrealm@host.com\", qop=\"auth,auth-int\", \
             nonce=\"dcd98b7102dd2f0e8b11d0f600bfb0c093\", \
             opaque=\"5ccc069c403ebaf9f0171e9517f40e41\"",
        )
        .expect("challenge");
        assert_eq!(challenge.realm, "testrealm@host.com");
        assert!(challenge.qop_auth);
        let header = challenge.authorization(
            "Mufasa",
            "Circle Of Life",
            "GET",
            "/dir/index.html",
            "0a4f113b",
            1,
        );
        assert!(
            header.contains("response=\"6629fae49393a05397450978507c4ef1\""),
            "{header}"
        );
        assert!(header.contains("qop=auth, nc=00000001, cnonce=\"0a4f113b\""));
        assert!(header.contains("opaque=\"5ccc069c403ebaf9f0171e9517f40e41\""));
    }

    #[test]
    fn digest_handles_sha256_and_sess_without_qop() {
        let challenge = DigestChallenge::parse(
            "Digest realm=\"r\", nonce=\"n\", algorithm=SHA-256-sess, qop=auth",
        )
        .expect("challenge");
        assert_eq!(challenge.algorithm, "SHA-256-SESS");
        let header = challenge.authorization("u", "p", "POST", "/v4/discover", "00000000", 7);
        assert!(header.contains("algorithm=SHA-256-SESS"));
        assert_eq!(header.len(), header.trim().len());
        assert!(header.contains("nc=00000007"));
        assert!(DigestChallenge::parse("Basic abc").is_none());
        let mut forged = challenge.clone();
        forged.algorithm = "SHA-256\r\nX-Injected: 1".to_owned();
        let header = forged.authorization("u", "p", "GET", "/", "00000000", 1);
        assert!(
            !header.contains("\r\n"),
            "algorithm must not inject headers: {header}"
        );
        assert!(header.contains("algorithm=MD5"));
    }

    #[test]
    fn subscriber_and_device_identity_match_the_reference_shapes() {
        let entropy = [7u8; 52];
        let (mut session, subscriber) = Session::from_entropy(&entropy).expect("enough entropy");
        assert_eq!(
            subscriber.email,
            format!("{}@se0316.best.vpn", b64::encode(&[7u8; 32]))
        );
        assert_eq!(subscriber.password, sha1_upper(&subscriber.email));
        assert_eq!(subscriber.device_hash.len(), 40);
        assert_eq!(
            subscriber.device_hash,
            subscriber.device_hash.to_uppercase()
        );
        session.register_device("device-123", "pass-9");
        assert_eq!(session.assigned_hash, sha1_upper("device-123"));
        assert_eq!(
            session.proxy_creds(),
            (session.assigned_hash.as_str(), "pass-9")
        );
        assert!(Session::from_entropy(&[0u8; 51]).is_none());
    }

    #[test]
    fn discovery_trusts_only_sec_tunnel_names_and_builds_fallback() {
        let endpoint = Endpoint::from_discovery(
            "192.0.2.14".parse().unwrap(),
            443,
            "as",
            "AS4.sec-tunnel.com.",
        );
        assert_eq!(endpoint.cc, "AS");
        assert_eq!(endpoint.name, "as4.sec-tunnel.com");
        let fake =
            Endpoint::from_discovery("192.0.2.14".parse().unwrap(), 8443, "EU", "evil.example");
        assert_eq!(fake.name, "eu0.sec-tunnel.com");
        let fallback = fallback_endpoints();
        assert_eq!(fallback.len(), 9);
        assert!(
            fallback
                .iter()
                .any(|endpoint| endpoint.name == "eu5.sec-tunnel.com")
        );
        assert!(Endpoint::refuses_target("foo.sec-tunnel.com:443"));
        assert!(Endpoint::refuses_target("api2.sec-tunnel.com:443"));
        assert!(!Endpoint::refuses_target("cp.cloudflare.com:80"));
    }

    #[test]
    fn form_shapes_are_the_reference_wire_bodies() {
        assert_eq!(
            discover_body("HASH", "EU"),
            "serial_no=HASH&requested_geo=%22EU%22%2C%2C"
        );
        assert_eq!(
            register_device_body("ABC"),
            "client_type=se0316&device_hash=ABC&device_name=Opera-Browser-Client"
        );
        assert_eq!(
            register_subscriber_body("a@b", "P"),
            "email=a%40b&password=P"
        );
        assert_eq!(
            login_body("a@b", "P"),
            "login=a%40b&password=P&client_type=se0316"
        );
    }

    #[test]
    fn connect_request_is_byte_identical_to_the_front() {
        let auth = basic_authorization("user", "pass");
        assert_eq!(auth, "Basic dXNlcjpwYXNz");
        let request = connect_request("example.com:80", &auth);
        assert_eq!(
            request,
            "CONNECT example.com:80 HTTP/1.1\r\nHost: example.com:80\r\nProxy-Authorization: Basic dXNlcjpwYXNz\r\n\r\n"
        );
        assert_eq!(
            connect_status(b"HTTP/1.1 200 Connection established\r\n\r\n"),
            Some(200)
        );
        assert_eq!(
            connect_status(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n"),
            Some(407)
        );
        assert!(
            connect_request("example.com:443\r\nX-Injected: 1", &auth).is_empty(),
            "a target carrying CRLF must not build a CONNECT request"
        );
        assert_eq!(connect_request("example.com:443", "Basic x\r\nX: y"), "");
        let endpoint = Endpoint::from_discovery(
            "192.0.2.14".parse().unwrap(),
            443,
            "EU",
            "eu5.sec-tunnel.com",
        );
        assert_eq!(endpoint.authority_for("a.example\r\nX: y"), "");
        assert_eq!(endpoint.authority_for("a.example"), "a.example:443");
    }

    #[test]
    fn opera_connect_head_gathers_without_a_heap_buffer() {
        let auth = basic_authorization("user", "pass");
        let credential = auth.strip_prefix("Basic ").unwrap_or_default();
        let head: &'static [u8] = b"\r\nProxy-Authorization: Basic ";
        let (parts, counts) = crate::alloc_count::measure(|| {
            foxy::connect_request("example.com:80", head, credential)
        });
        assert_eq!(counts.allocs, 0, "seven-run gather counted {counts:?}");
        let gathered = parts.concat();
        assert_eq!(
            String::from_utf8(gathered).unwrap(),
            connect_request("example.com:80", &auth)
        );
    }

    #[test]
    fn digest_retry_budget_is_one_retry_after_a_401() {
        assert_eq!(
            DIGEST_ATTEMPTS, 2,
            "the API answers one challenge with one retry"
        );
        let replies = [401u16, 200];
        let mut attempts = 0;
        let mut authenticated = false;
        for attempt in 0..DIGEST_ATTEMPTS {
            attempts += 1;
            let status = replies.get(attempt as usize).copied().unwrap_or(401);
            if status == 401 && !authenticated {
                authenticated = true;
                continue;
            }
            if status == 200 {
                break;
            }
        }
        assert_eq!(attempts, 2);
    }

    #[test]
    fn state_round_trips_and_migrates_legacy() {
        let endpoint = Endpoint::from_discovery(
            "192.0.2.23".parse().unwrap(),
            443,
            "EU",
            "eu5.sec-tunnel.com",
        );
        let mut session = Session::from_entropy(&[3u8; 52]).unwrap().0;
        session.register_device("id-1", "pw-1");
        let state = State::from_session(
            &session,
            &endpoint,
            "eu",
            Some("www.opera.com"),
            99,
            Some("192.0.2.53"),
        );
        let text = state.encode(&Feed::default());
        let (back, _) = State::decode(&text).expect("decodes");
        assert_eq!(back.endpoint(), Some(endpoint));
        assert_eq!(back.email, session.email);
        assert_eq!(back.assigned_hash, session.assigned_hash);
        assert_eq!(back.fake_sni.as_deref(), Some("www.opera.com"));
        assert!(back.is_expired(100));
        let legacy = "EU\teu5.sec-tunnel.com\t192.0.2.23\t443\twww.opera.com\te@x\tid\tHASH\tPW\tPASS\tDH\teu\t500";
        let (migrated, _) = State::decode(legacy).expect("legacy decodes");
        assert_eq!(migrated.version, 1);
        assert_eq!(migrated.endpoint().unwrap().name, "eu5.sec-tunnel.com");
        assert_eq!(migrated.assigned_hash, "HASH");
        assert!(State::decode("garbage").is_none());
        let mut untrusted = state.clone();
        untrusted.endpoint_name = "evil.example".to_owned();
        assert!(untrusted.endpoint().is_none());
        assert!(State::decode(&untrusted.encode(&Feed::default())).is_none());
        let mut spoofed = state.clone();
        spoofed.endpoint_name = "evilsec-tunnel.com".to_owned();
        assert!(State::decode(&spoofed.encode(&Feed::default())).is_none());
        assert!(
            State::decode(
                "EU\tevil.example\t192.0.2.23\t443\twww.opera.com\te@x\tid\tHASH\tPW\tPASS\tDH\teu\t500"
            )
            .is_none()
        );
        assert_eq!(back.endpoint().unwrap().advertised_host(), "eu5");
        let bare =
            Endpoint::from_discovery("192.0.2.14".parse().unwrap(), 443, "EU", "sec-tunnel.com");
        assert_eq!(bare.name, "eu0.sec-tunnel.com");
    }

    #[test]
    fn feed_cools_down_failures_and_promotes_survivors() {
        let mut feed = Feed::default();
        let server = Endpoint::from_discovery(
            "192.0.2.23".parse().unwrap(),
            443,
            "EU",
            "eu5.sec-tunnel.com",
        );
        let other = Endpoint::from_discovery(
            "192.0.2.36".parse().unwrap(),
            443,
            "EU",
            "eu7.sec-tunnel.com",
        );
        feed.note_failure("eu5.sec-tunnel.com", 100, 30);
        assert_eq!(feed.entries[0].cooldown_until, 130);
        let ordered = feed.order(vec![server.clone(), other.clone()], 110, Selection::Fastest);
        assert_eq!(ordered[0].name, other.name);
        let decoded = Feed::decode(&feed.encode());
        assert_eq!(decoded.entries.len(), 1);
        assert!(feed.note_success("eu5.sec-tunnel.com", 200));
        assert!(feed.note_success("eu5.sec-tunnel.com", 221));
        assert!(feed.entry("eu5.sec-tunnel.com").promoted);
        assert!(!feed.note_success("eu5.sec-tunnel.com", 222));
        let ordered = feed.order(vec![server, other], 221, Selection::Fastest);
        assert_eq!(ordered[0].name, "eu5.sec-tunnel.com");
    }

    #[test]
    fn sni_learning_keeps_working_hosts_and_rotates_failures() {
        let hosts: Vec<String> = vec!["a.example".into(), "b.example".into()];
        let mut learning = SniLearning::default();
        let first = learning.choose("ep", &hosts).unwrap();
        learning.succeeded("ep", &first);
        assert_eq!(learning.choose("ep", &hosts).unwrap(), first);
        learning.failed("ep", &first);
        assert!(learning.choose("ep", &hosts).is_some());
        assert!(learning.choice("ep").is_none());
        for _ in 0..3 {
            learning.failed("ep", &first);
        }
        let picked = learning.choose("ep", &hosts).unwrap();
        assert_ne!(picked, first);
    }

    #[test]
    fn blocklist_parses_hosts_and_domain_lines() {
        let rules = parse_blocklist(
            "# comment\n0.0.0.0 Ads.Example. tracker.example tracker-two.example\n127.0.0.1 localhost tracked.example # inline\n*.wild.example\nbad//rule\n0.0.0.0\n\nads.example\n",
        );
        assert_eq!(
            rules,
            vec![
                "ads.example".to_owned(),
                "tracker.example".to_owned(),
                "tracker-two.example".to_owned(),
                "tracked.example".to_owned(),
                "wild.example".to_owned()
            ]
        );
        let policy = DnsPolicy {
            allow: Vec::new(),
            block: rules,
        };
        assert_eq!(policy.classify("x.ads.example"), DnsVerdict::Block);
        assert_eq!(policy.classify("notads.example"), DnsVerdict::Allow);
    }

    #[test]
    fn dns_filter_and_synthetic_refusal_answer_locally() {
        let policy = DnsPolicy {
            allow: vec!["safe.ads.example".into()],
            block: vec!["ads.example".into()],
        };
        assert_eq!(policy.classify("ads.example"), DnsVerdict::Block);
        assert_eq!(policy.classify("x.ads.example"), DnsVerdict::Block);
        assert_eq!(policy.classify("safe.ads.example"), DnsVerdict::Allow);
        assert_eq!(policy.classify("example.com"), DnsVerdict::Allow);
        let query = [
            0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 3, b'a', b'd', b's', 7, b'e', b'x',
            b'a', b'm', b'p', b'l', b'e', 0, 0, 1, 0, 1,
        ];
        let (name, qtype) = dns_query_name(&query).unwrap();
        assert_eq!(name, "ads.example");
        assert_eq!(qtype, 1);
        let reply = dns_synthetic_refusal(&query).unwrap();
        assert_eq!(dns_query_name(&reply).unwrap().0, "ads.example");
        assert_eq!(&reply[reply.len() - 4..], &[0, 0, 0, 0]);
        assert_eq!(reply[7], 1);
        let mut no_rd = query;
        no_rd[2] = 0;
        let reply = dns_synthetic_refusal(&no_rd).unwrap();
        assert_eq!(reply[2] & 0x01, 0, "the refusal copies the query's RD bit");
    }

    #[test]
    fn doh_answer_parser_keeps_only_public_addresses() {
        let public = std::net::Ipv4Addr::new(93, 184, 216, 34);
        let body = format!(
            r#"{{"Status":0,"Question":[{{"name":"api2.sec-tunnel.com","type":1}}],"Answer":[{{"name":"api2.sec-tunnel.com","type":1,"data":"{public}"}},{{"name":"api2.sec-tunnel.com","type":1,"data":"10.0.0.1"}},{{"name":"api2.sec-tunnel.com","type":28,"data":"2606:4700::1"}},{{"name":"api2.sec-tunnel.com","type":1,"data":"192.0.2.23"}}]}}"#
        );
        assert_eq!(public_dns_answer(&body), vec![IpAddr::V4(public)]);
        assert_eq!(
            public_dns_answer(&body.replace("\"type\":1}", "\"type\":28}")),
            vec!["2606:4700::1".parse::<IpAddr>().unwrap()],
            "only answers matching the question family are accepted"
        );
        let v6_body = r#"{"Status":0,"Question":[{"name":"api2.sec-tunnel.com","type":28}],"Answer":[{"name":"api2.sec-tunnel.com","type":28,"data":"2606:4700::1"}]}"#;
        assert_eq!(
            public_dns_answer_for(v6_body, "API2.sec-tunnel.com."),
            vec!["2606:4700::1".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(
            public_dns_answer_for(&body, "other.example"),
            Vec::<std::net::IpAddr>::new()
        );
        assert!(!public_ip("192.168.1.1".parse().unwrap()));
        assert!(!public_ip("192.0.2.1".parse().unwrap()));
        assert!(!public_ip(IpAddr::V4(std::net::Ipv4Addr::new(
            100, 64, 0, 1
        ))));
        assert!(!public_ip("::ffff:10.0.0.1".parse().unwrap()));
        assert!(!public_ip("2001:20::1".parse().unwrap()));
        assert!(!public_ip("2001:2::1".parse().unwrap()));
        assert!(!public_ip("3fff::1".parse().unwrap()));
        assert!(public_ip("2606:4700::1".parse().unwrap()));
    }

    #[test]
    fn udp_frame_round_trips_and_rejects_tampering() {
        let frame = UdpFrame::datagram("example.com:53", b"query");
        let bytes = frame.encode().unwrap();
        assert_eq!(UdpFrame::decode(&bytes), Some(frame.clone()));
        assert_eq!(bytes[0..2], (bytes.len() as u16 - 2).to_be_bytes());
        assert!(UdpFrame::decode(&bytes[..bytes.len() - 1]).is_none());
        let mut forged = bytes.clone();
        forged[2] = 9;
        assert!(UdpFrame::decode(&forged).is_none());
        let auth = UdpFrame::auth("u", "p");
        assert_eq!(UdpFrame::decode(&auth.encode().unwrap()), Some(auth));
        let mut empty = std::io::empty();
        assert_eq!(UdpFrame::read_from(&mut empty).unwrap(), None);
        let mut truncated = std::io::Cursor::new(vec![0u8]);
        assert!(UdpFrame::read_from(&mut truncated).is_err());
    }

    #[test]
    fn icmp_echo_packet_verifies_its_checksum() {
        let packet = icmp_echo_request(0x1234, 1, b"ping");
        assert_eq!(packet[0], 8);
        assert_eq!(ones_complement_checksum(&packet), 0);
        let mut reply = packet.clone();
        reply[0] = 0;
        reply[2..4].fill(0);
        let checksum = ones_complement_checksum(&reply);
        reply[2..4].copy_from_slice(&checksum.to_be_bytes());
        assert!(icmp_echo_reply(&reply, 0x1234, 1));
        assert!(!icmp_echo_reply(&reply, 0x1234, 2));
    }

    #[test]
    fn blacklist_entries_normalize_and_filter_api_entries() {
        let blacklist = parse_proxy_blacklist(
            "# skip\n192.0.2.2\n[2001:db8::1]:8443\n[2001:db8::1]:0\n[2001:db8::1]:bad\n[bad]:443\nproxy.test:bad\nproxy.test:0\nplain.test\n",
        );
        assert_eq!(
            blacklist,
            [
                "192.0.2.2:443".to_owned(),
                "[2001:db8::1]:8443".to_owned(),
                "plain.test:443".to_owned()
            ]
        );
        let entries = vec![
            ProxyEntry {
                cc: "EU".to_owned(),
                country: String::new(),
                host: String::new(),
                ip: "192.0.2.2".to_owned(),
                port: 443,
            },
            ProxyEntry {
                cc: "EU".to_owned(),
                country: String::new(),
                host: String::new(),
                ip: "192.0.2.3".to_owned(),
                port: 443,
            },
        ];
        let (kept, blocked) = filter_blacklisted_entries(entries, &blacklist);
        assert_eq!(blocked, ["192.0.2.2:443"]);
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].ip, "192.0.2.3");
    }

    #[test]
    fn bypass_list_and_glob_match_hosts() {
        let list = "# comment only\napi2.sec-tunnel.com\n*.example.com, https://download.test.local/list.txt\napi2.sec-tunnel.com # duplicate\n";
        let patterns = parse_bypass_list(list).expect("patterns");
        assert_eq!(
            patterns,
            [
                "api2.sec-tunnel.com",
                "*.example.com",
                "download.test.local"
            ]
        );
        assert!(bypass_matches(&patterns, "API2.sec-tunnel.com:443"));
        assert!(bypass_matches(&patterns, "a.example.com:8080"));
        assert!(bypass_matches(&patterns, "DOWNLOAD.TEST.LOCAL:443"));
        assert!(bypass_matches(&patterns, "//A.EXAMPLE.COM:443/ignored"));
        assert!(bypass_matches(&patterns, "a.example.com.:443"));
        assert!(!bypass_matches(&patterns, "sec-tunnel.com:443"));
        assert_eq!(
            normalize_bypass_pattern("example.com.").unwrap(),
            "example.com"
        );
        assert_eq!(
            normalize_dial_target("example.com.:443").unwrap(),
            "example.com"
        );
        assert!(parse_bypass_list("a[b\n").is_err());
        let entries = vec![
            "\"a, b.example\", *.example.com".to_owned(),
            "https://a.example/path, a.example".to_owned(),
        ];
        assert_eq!(
            compile_bypass_patterns(&entries).unwrap(),
            ["a, b.example", "*.example.com", "a.example"]
        );
        assert!(compile_bypass_patterns(&["\"unterminated".to_owned()]).is_err());
        assert_eq!(
            normalize_dial_target("https://Example.COM:443/path").unwrap(),
            "example.com"
        );
        assert_eq!(
            normalize_dial_target("[2001:db8::1]:443").unwrap(),
            "2001:db8::1"
        );
        assert_eq!(
            parse_proxy_blacklist("proxy.test:8080\n")[0],
            "proxy.test:8080"
        );
        let globs =
            parse_bypass_list("a*.example.com, host[0-9].test, literal\\*name.test").unwrap();
        assert!(bypass_matches(&globs, "a1.example.com:443"));
        assert!(bypass_matches(&globs, "a12.example.com:443"));
        assert!(!bypass_matches(&globs, "b.example.com:443"));
        assert!(bypass_matches(&globs, "host7.test:443"));
        assert!(!bypass_matches(&globs, "hosta.test:443"));
        assert!(bypass_matches(&globs, "literal*name.test:443"));
        assert!(!bypass_matches(&globs, "literalXname.test:443"));
        assert_eq!(
            normalize_bypass_pattern("http://[2001:DB8::1]:8443/p").unwrap(),
            "2001:db8::1"
        );
        assert!(normalize_bypass_pattern("host[abc").is_err());
        assert!(normalize_bypass_pattern("host\\").is_err());
    }

    #[test]
    fn api_proxy_entries_normalize_and_dedupe() {
        assert_eq!(
            normalize_api_proxy("http://u:p@host:8080").unwrap(),
            "http://u:p@host:8080"
        );
        assert_eq!(
            normalize_api_proxy("u:p@host:8080").unwrap(),
            "http://u:p@host:8080"
        );
        assert_eq!(
            normalize_api_proxy("host:8080:u:p").unwrap(),
            "http://u:p@host:8080"
        );
        assert_eq!(
            normalize_api_proxy("host:8080").unwrap(),
            "http://host:8080"
        );
        assert!(normalize_api_proxy("one:two:three").is_err());
        assert_eq!(
            normalize_api_proxy("http://u%40x:p%3Ay@host:8080").unwrap(),
            "http://u%40x:p%3Ay@host:8080"
        );
        assert_eq!(
            normalize_api_proxy("host:8080:a b:c d").unwrap(),
            "http://a%20b:c%20d@host:8080"
        );
        assert_eq!(
            normalize_api_proxy("a b:c@host:8080").unwrap(),
            "http://a%20b:c@host:8080"
        );
        assert!(normalize_api_proxy("http://host:0").is_err());
        assert!(normalize_api_proxy("http://host:bad").is_err());
        assert!(normalize_api_proxy("http://user@host:80\r\nX: y").is_err());
        assert!(normalize_api_proxy("http://:pass@host:80").is_err());
        assert_eq!(
            normalize_api_proxy("HTTP://Host:8080").unwrap(),
            "http://Host:8080"
        );
        for bad in [
            "http://u/pass@host:8080",
            "http://evil.com\\@good.com:8080",
            "http://u@evil.com@host:8080",
            "http://u%zz:p@host:8080",
        ] {
            assert!(normalize_api_proxy(bad).is_err(), "{bad}");
        }
        assert!(normalize_api_proxy("[::1]").is_err());
        assert!(normalize_api_proxy("host:abc").is_err());
        assert_eq!(
            normalize_api_proxy("[2001:db8::1]:8080").unwrap(),
            "http://[2001:db8::1]:8080"
        );
        assert_eq!(
            normalize_api_proxy("[2001:db8::1]:8080:u:p").unwrap(),
            "http://u:p@[2001:db8::1]:8080"
        );
        assert_eq!(
            normalize_api_proxy("u:p@[2001:db8::1]:8080").unwrap(),
            "http://u:p@[2001:db8::1]:8080"
        );
        for bad in [
            "[2001:db8::1]",
            "[2001:db8::1]:",
            "[]:8080",
            "[2001:db8::1:8080",
            "host:8080:user",
        ] {
            assert!(normalize_api_proxy(bad).is_err(), "{bad}");
        }
        assert_eq!(normalize_api_proxy("  ").unwrap(), "");
        let list = parse_api_proxy_list(
            "# comment\nhost:1:u:p\n\nhttp://u:p@host:1\nhost:2\n",
            "file",
        )
        .unwrap();
        assert_eq!(list, ["http://u:p@host:1", "http://host:2"]);
        assert!(parse_api_proxy_list("# only\n", "file").is_err());
    }

    #[test]
    fn freeproxy_pages_decode_base64_rows() {
        let page = "<tr data-ip=\"OTMuMTg0LjIxNi4zNA==\" data-port=\"ODA4MA==\"></tr>\
<tr data-ip=\"OC44LjguOA==\" data-port=\"NDQ5\"></tr>\
<tr data-ip=\"MTI3LjAuMC4x\" data-port=\"ODA4MA==\"></tr>";
        assert_eq!(
            parse_freeproxy_page(page).unwrap(),
            ["93.184.216.34:8080", "8.8.8.8:449"]
        );
        assert!(parse_freeproxy_page("data-ip=\"%%\" data-port=\"JDQ0Mw==\"").is_err());
        assert_eq!(
            parse_freeproxy_page(
                "data-ip=\"OTMuMTg0LjIxNi4zNA==\" data-port=\"ODA4MA==\" data-port=\"ODQ0Mw==\""
            )
            .unwrap(),
            ["93.184.216.34:8080"]
        );
        assert_eq!(
            freeproxy_page_url("https://example.test/list", 1),
            "https://example.test/list"
        );
        assert_eq!(
            freeproxy_page_url("https://example.test/list?b=2&page=4&a=1", 2),
            "https://example.test/list?a=1&b=2&page=2"
        );
        assert_eq!(
            freeproxy_page_url("https://example.test/list?a=1#frag", 2),
            "https://example.test/list?a=1&page=2"
        );
        assert_eq!(
            parse_freeproxy_page(
                "<tr data-ip=\"MTkyLjAuMi4x\"></tr><tr data-port=\"ODA4MA==\"></tr>"
            )
            .unwrap(),
            Vec::<String>::new()
        );
    }

    #[test]
    fn return_code_checks_and_retry_backoff_are_bounded() {
        assert!(return_ok(r#"{"return_code":{"0":"ok"},"data":{}}"#));
        assert!(!return_ok(r#"{"return_code":{"12":"bad"}}"#));
        assert_eq!(
            return_code(r#"{"return_code":{"12":"bad"}}"#),
            Some((12, "bad".into()))
        );
        assert_eq!(retry_delay(0, 30, 7200), 30);
        assert_eq!(retry_delay(3, 30, 7200), 240);
        assert_eq!(retry_delay(20, 30, 7200), 7200);
        assert_eq!(pool_workers(0, 8, 64), 8);
        assert_eq!(pool_workers(200, 8, 64), 64);
        assert_eq!(
            json_string_field(r#"{"data":{"device_id":"abc"}}"#, "device_id"),
            Some("abc")
        );
    }
}
