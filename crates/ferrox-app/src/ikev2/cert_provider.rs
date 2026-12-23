use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use boring::ec::{EcGroup, EcKey};
use boring::nid::Nid;
use boring::pkey::PKey;
use boring::rsa::Rsa;
use sha2::{Digest as _, Sha256};

use crate::foxy_account::{Endpoint, ask_within};
use crate::ikev2::acme::{AcmeOptions, DnsOptions, DnsProvider, KeyType, issue as issue_acme};
use crate::ikev2::cert::{
    CertificateCredentials, IssuedCertificate, KeyUsageRole, load_credentials,
    load_issued_credentials,
};
use crate::json::{self, Json};

const ORIGIN_CA_ENDPOINT: &str = "https://api.cloudflare.com";
const ORIGIN_CA_PATH: &str = "/client/v4/certificates";
const DEFAULT_REQUESTED_VALIDITY: u16 = 5475;
const DEFAULT_RENEW_BEFORE: i64 = 30 * 24 * 60 * 60;
const MINIMUM_RENEW_RETRY: i64 = 60;
const MAXIMUM_RENEW_RETRY: i64 = 60 * 60;
const REQUEST_BUDGET: Duration = Duration::from_secs(30);
const LETS_ENCRYPT_DIRECTORY: &str = "https://acme-v02.api.letsencrypt.org/directory";
const ZEROSSL_DIRECTORY: &str = "https://acme.zerossl.com/v2/DV90";
const DEFAULT_PROPAGATION_DELAY: Duration = Duration::ZERO;
const DEFAULT_PROPAGATION_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Clone, Copy, PartialEq, Eq)]
enum RequestType {
    OriginRsa,
    OriginEcc,
}

impl RequestType {
    fn as_str(self) -> &'static str {
        match self {
            Self::OriginRsa => "origin-rsa",
            Self::OriginEcc => "origin-ecc",
        }
    }
}

struct CachedCredentials {
    certificate_pem: Vec<u8>,
    private_key_pem: Vec<u8>,
    not_before: i64,
    not_after: i64,
}

struct AcmeProvider {
    options: AcmeOptions,
}

struct TailscaleProvider {
    endpoint: String,
    domains: Mutex<Vec<String>>,
}

pub(crate) struct CertificateProvider {
    domain: Vec<String>,
    request_type: RequestType,
    requested_validity: u16,
    data_directory: Option<PathBuf>,
    endpoint: Endpoint,
    headers: Vec<(String, String)>,
    acme: Option<AcmeProvider>,
    tailscale: Option<TailscaleProvider>,
    current: Mutex<Option<CachedCredentials>>,
    issue_lock: Mutex<()>,
    started: AtomicBool,
}

#[derive(Default)]
pub(crate) struct CertificateProviders {
    providers: HashMap<String, Arc<CertificateProvider>>,
    http_clients: HashMap<String, Json>,
}

fn now_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            i64::try_from(duration.as_secs()).unwrap_or(i64::MAX)
        })
}

fn field<'a>(value: &'a Json, names: &[&str]) -> Option<&'a Json> {
    names.iter().find_map(|name| value.get(name))
}

fn string_field(value: &Json, names: &[&str]) -> Option<String> {
    field(value, names)
        .and_then(Json::as_str)
        .map(str::to_owned)
}

fn normalize_domains(hostnames: &[String], allow_ip: bool) -> Result<Vec<String>, String> {
    let mut normalized = Vec::with_capacity(hostnames.len());
    let mut seen = HashSet::new();
    for raw in hostnames {
        let trimmed = raw.trim();
        let without_suffix = trimmed.strip_suffix('.').unwrap_or(trimmed);
        if let Ok(address) = without_suffix.parse::<IpAddr>() {
            if !allow_ip {
                return Err(format!(
                    "hostname cannot be an IP address: {}",
                    without_suffix.to_lowercase()
                ));
            }
            let address = address.to_string();
            if seen.insert(address.clone()) {
                normalized.push(address);
            }
            continue;
        }
        let mut hostname = without_suffix.to_lowercase();
        if hostname.is_empty() {
            return Err("hostname is empty".to_owned());
        }
        if hostname.contains('*') {
            if !hostname.starts_with("*.") || hostname.matches('*').count() != 1 {
                return Err(format!("invalid wildcard hostname: {hostname}"));
            }
            let suffix = hostname.strip_prefix("*.").unwrap_or_default();
            if !suffix.contains('.') {
                return Err(format!(
                    "wildcard hostname must cover a multi-label domain: {hostname}"
                ));
            }
            hostname = format!("*.{suffix}");
        }
        if seen.insert(hostname.clone()) {
            normalized.push(hostname);
        }
    }
    normalized.sort();
    Ok(normalized)
}

fn normalize_hostnames(hostnames: &[String]) -> Result<Vec<String>, String> {
    normalize_domains(hostnames, false)
}

fn normalize_acme_domains(hostnames: &[String]) -> Result<Vec<String>, String> {
    normalize_domains(hostnames, true)
}

fn parse_domain_strings(value: Option<&Json>) -> Result<Vec<String>, String> {
    match value {
        None | Some(Json::Null) => Ok(Vec::new()),
        Some(Json::Str(hostname)) => Ok(vec![hostname.clone()]),
        Some(Json::Arr(items)) => items
            .iter()
            .map(|item| {
                item.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| "domain contains a non-string".to_owned())
            })
            .collect(),
        Some(_) => Err("domain is not an array".to_owned()),
    }
}

fn parse_acme_domain(value: Option<&Json>) -> Result<Vec<String>, String> {
    let raw = parse_domain_strings(value)?;
    let domain = normalize_acme_domains(&raw)?;
    if domain.is_empty() {
        return Err("missing domain".to_owned());
    }
    Ok(domain)
}

fn parse_domain(value: Option<&Json>) -> Result<Vec<String>, String> {
    let raw = parse_domain_strings(value)?;
    let domain = normalize_hostnames(&raw)?;
    if domain.is_empty() {
        return Err("missing domain".to_owned());
    }
    Ok(domain)
}

fn parse_request_type(value: Option<&Json>) -> Result<RequestType, String> {
    let Some(value) = value.filter(|value| !matches!(value, Json::Null)) else {
        return Ok(RequestType::OriginRsa);
    };
    let text = value
        .as_str()
        .ok_or_else(|| "unsupported Cloudflare Origin CA request type: ".to_owned())?
        .to_lowercase();
    match text.as_str() {
        "" | "origin-rsa" => Ok(RequestType::OriginRsa),
        "origin-ecc" => Ok(RequestType::OriginEcc),
        _ => Err(format!(
            "unsupported Cloudflare Origin CA request type: {text}"
        )),
    }
}

fn parse_requested_validity(value: Option<&Json>) -> Result<u16, String> {
    let Some(value) = value.filter(|value| !matches!(value, Json::Null)) else {
        return Ok(DEFAULT_REQUESTED_VALIDITY);
    };
    let number = value
        .as_i64()
        .ok_or_else(|| "unsupported Cloudflare Origin CA requested validity: ".to_owned())?;
    match number {
        0 => Ok(DEFAULT_REQUESTED_VALIDITY),
        7 | 30 | 90 | 365 | 730 | 1095 | 5475 => Ok(u16::try_from(number).unwrap_or_default()),
        _ => Err(format!(
            "unsupported Cloudflare Origin CA requested validity: {number}"
        )),
    }
}

fn set_header(headers: &mut Vec<(String, String)>, name: &str, values: &[String]) {
    headers.retain(|(key, _)| !key.eq_ignore_ascii_case(name));
    for value in values {
        headers.push((name.to_owned(), value.clone()));
    }
}

fn listable_strings(value: &Json, label: &str) -> Result<Vec<String>, String> {
    match value {
        Json::Str(text) => Ok(vec![text.clone()]),
        Json::Arr(items) => items
            .iter()
            .map(|item| {
                item.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| format!("{label} contains a non-string"))
            })
            .collect(),
        _ => Err(format!("{label} is not a string or array")),
    }
}

fn parse_http_client<'a>(
    value: Option<&'a Json>,
    http_clients: &'a HashMap<String, Json>,
) -> Result<Option<&'a Json>, String> {
    let Some(value) = value.filter(|value| !matches!(value, Json::Null)) else {
        return Ok(None);
    };
    match value {
        Json::Str(tag) => http_clients
            .get(tag)
            .map(Some)
            .ok_or_else(|| format!("http_client not found: {tag}")),
        Json::Obj(_) => Ok(Some(value)),
        _ => Err("http_client is not a string or object".to_owned()),
    }
}

fn apply_tls(tls: &Json, endpoint: &mut Endpoint) -> Result<(), String> {
    if tls.get("insecure").and_then(Json::as_bool) == Some(true) {
        endpoint.insecure = true;
    }
    if let Some(server_name) =
        string_field(tls, &["server_name", "serverName"]).filter(|value| !value.is_empty())
    {
        endpoint.server_name = Some(server_name);
    }
    let mut anchors = Vec::new();
    let mut named = false;
    for name in [
        "certificate_path",
        "certificatePath",
        "ca_cert_path",
        "caCertFile",
    ] {
        if let Some(path) = string_field(tls, &[name]).filter(|path| !path.is_empty()) {
            named = true;
            let pem = crate::config::read_cert_file(&path)
                .ok_or_else(|| format!("tls {name} `{path}` cannot be read"))?;
            anchors.extend(crate::quic::parse_ca_pem(&pem));
        }
    }
    if let Some(certificate) = field(tls, &["certificate", "ca_cert"]) {
        named = true;
        for pem in listable_strings(certificate, "tls certificate")? {
            anchors.extend(crate::quic::parse_ca_pem(pem.as_bytes()));
        }
    }
    if named {
        if anchors.is_empty() {
            return Err("tls certificate anchors do not parse".to_owned());
        }
        endpoint.roots = ferrox_core::tls::Anchors::from(anchors);
    }
    Ok(())
}

fn apply_http_client(
    http: Option<&Json>,
    api_token: Option<&str>,
    origin_ca_key: Option<&str>,
    endpoint: &mut Endpoint,
    headers: &mut Vec<(String, String)>,
) -> Result<(), String> {
    set_header(headers, "Accept", &["application/json".to_owned()]);
    set_header(headers, "Content-Type", &["application/json".to_owned()]);
    set_header(headers, "User-Agent", &["sing-box/unknown".to_owned()]);
    if let Some(token) = api_token {
        set_header(headers, "Authorization", &[format!("Bearer {token}")]);
    } else if let Some(key) = origin_ca_key {
        set_header(headers, "X-Auth-User-Service-Key", &[key.to_owned()]);
    }
    let Some(http) = http else {
        return Ok(());
    };
    if let Some(custom) = http.get("headers") {
        let Json::Obj(pairs) = custom else {
            return Err("http_client headers is not an object".to_owned());
        };
        for (name, value) in pairs {
            let values = listable_strings(value, "http_client header")?;
            set_header(headers, name, &values);
        }
    }
    if let Some(tls) = http.get("tls").filter(|value| !matches!(value, Json::Null)) {
        if !matches!(tls, Json::Obj(_)) {
            return Err("http_client tls is not an object".to_owned());
        }
        apply_tls(tls, endpoint)?;
    }
    Ok(())
}

fn parse_cloudflare(
    value: &Json,
    http_clients: &HashMap<String, Json>,
) -> Result<CertificateProvider, String> {
    let domain = parse_domain(value.get("domain"))?;
    let api_token = string_field(value, &["api_token", "apiToken"])
        .map(|text| text.trim().to_owned())
        .filter(|text| !text.is_empty());
    let origin_ca_key = string_field(value, &["origin_ca_key", "originCaKey"])
        .map(|text| text.trim().to_owned())
        .filter(|text| !text.is_empty());
    match (&api_token, &origin_ca_key) {
        (None, None) => return Err("api_token or origin_ca_key is required".to_owned()),
        (Some(_), Some(_)) => {
            return Err("api_token and origin_ca_key are mutually exclusive".to_owned());
        }
        _ => {}
    }
    let request_type = parse_request_type(field(value, &["request_type", "requestType"]))?;
    let requested_validity =
        parse_requested_validity(field(value, &["requested_validity", "requestedValidity"]))?;
    let http = parse_http_client(field(value, &["http_client", "httpClient"]), http_clients)
        .map_err(|error| format!("create Cloudflare Origin CA http client: {error}"))?;
    let mut endpoint = Endpoint::parse(ORIGIN_CA_ENDPOINT, crate::quic::system_roots())
        .ok_or_else(|| "create Cloudflare Origin CA http client: invalid endpoint".to_owned())?;
    let mut headers = Vec::new();
    apply_http_client(
        http,
        api_token.as_deref(),
        origin_ca_key.as_deref(),
        &mut endpoint,
        &mut headers,
    )
    .map_err(|error| format!("create Cloudflare Origin CA http client: {error}"))?;
    let data_directory = string_field(value, &["data_directory", "dataDirectory"])
        .filter(|path| !path.is_empty())
        .map(PathBuf::from);
    Ok(CertificateProvider {
        domain,
        request_type,
        requested_validity,
        data_directory,
        endpoint,
        headers,
        acme: None,
        tailscale: None,
        current: Mutex::new(None),
        issue_lock: Mutex::new(()),
        started: AtomicBool::new(false),
    })
}

#[allow(clippy::too_many_lines)]
fn parse_duration_text(text: &str) -> Option<f64> {
    if text.is_empty() {
        return None;
    }
    let (negative, unsigned) = match text.as_bytes()[0] {
        b'-' => (true, &text[1..]),
        b'+' => (false, &text[1..]),
        _ => (false, text),
    };
    if unsigned == "0" {
        return Some(0.0);
    }
    if unsigned.is_empty() {
        return None;
    }
    let mut rest = unsigned;
    let mut total_nanos = 0.0f64;
    let mut matched = false;
    while !rest.is_empty() {
        let mut split = 0usize;
        let mut dot = false;
        for (at, byte) in rest.bytes().enumerate() {
            if byte.is_ascii_digit() {
                split = at + 1;
            } else if byte == b'.' && !dot {
                dot = true;
                split = at + 1;
            } else {
                break;
            }
        }
        if split == 0 {
            return None;
        }
        let token = &rest[..split];
        if token == "." {
            return None;
        }
        let numeric = if token.starts_with('.') || token.ends_with('.') {
            let mut text = String::with_capacity(token.len() + 2);
            if token.starts_with('.') {
                text.push('0');
            }
            text.push_str(token);
            if token.ends_with('.') {
                text.push('0');
            }
            text
        } else {
            token.to_owned()
        };
        let number: f64 = numeric.parse().ok()?;
        rest = &rest[split..];
        let units = [
            ("ms", 1_000_000.0),
            ("us", 1_000.0),
            ("µs", 1_000.0),
            ("μs", 1_000.0),
            ("ns", 1.0),
            ("s", 1_000_000_000.0),
            ("m", 60_000_000_000.0),
            ("h", 3_600_000_000_000.0),
        ];
        let (after, nanos_per_unit) = units
            .iter()
            .find_map(|(unit, factor)| rest.strip_prefix(*unit).map(|after| (after, *factor)))?;
        rest = after;
        total_nanos += number * nanos_per_unit;
        matched = true;
    }
    if !matched || !total_nanos.is_finite() || total_nanos.abs() > 9.0e18 {
        return None;
    }
    Some(if negative { -total_nanos } else { total_nanos })
}

fn duration_from_nanos(nanos: f64, label: &str, text: &str) -> Result<Duration, String> {
    if nanos < 0.0 {
        return Err(format!("invalid ACME DNS01 {label}: {text}"));
    }
    Ok(Duration::from_nanos(nanos as u64))
}

fn parse_duration(
    value: Option<&Json>,
    label: &str,
    default: Duration,
) -> Result<Duration, String> {
    let Some(value) = value.filter(|value| !matches!(value, Json::Null)) else {
        return Ok(default);
    };
    let text = value
        .as_str()
        .ok_or_else(|| format!("invalid ACME DNS01 {label}: expected a duration string"))?
        .trim();
    let nanos =
        parse_duration_text(text).ok_or_else(|| format!("invalid ACME DNS01 {label}: {text}"))?;
    duration_from_nanos(nanos, label, text)
}

fn parse_signed_duration(
    value: Option<&Json>,
    label: &str,
    default: Option<Duration>,
) -> Result<Option<Duration>, String> {
    let Some(value) = value.filter(|value| !matches!(value, Json::Null)) else {
        return Ok(default);
    };
    let text = value
        .as_str()
        .ok_or_else(|| format!("invalid ACME DNS01 {label}: expected a duration string"))?
        .trim();
    let nanos =
        parse_duration_text(text).ok_or_else(|| format!("invalid ACME DNS01 {label}: {text}"))?;
    if nanos.to_bits() == (-1.0_f64).to_bits() {
        return Ok(None);
    }
    Ok(Some(duration_from_nanos(nanos, label, text)?))
}

fn expand_env(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let chars: Vec<char> = text.chars().collect();
    let mut at = 0usize;
    while at < chars.len() {
        if chars[at] != '$' {
            out.push(chars[at]);
            at += 1;
            continue;
        }
        at += 1;
        let name = if chars.get(at) == Some(&'{') {
            at += 1;
            let start = at;
            while at < chars.len() && chars[at] != '}' {
                at += 1;
            }
            let name: String = chars[start..at].iter().collect();
            if at < chars.len() {
                at += 1;
            }
            name
        } else {
            let start = at;
            while at < chars.len() && (chars[at].is_ascii_alphanumeric() || chars[at] == '_') {
                at += 1;
            }
            chars[start..at].iter().collect()
        };
        if !name.is_empty()
            && let Ok(value) = std::env::var(&name)
        {
            out.push_str(&value);
        }
    }
    out
}

fn default_acme_data_directory() -> PathBuf {
    if let Some(root) = std::env::var_os("XDG_DATA_HOME").filter(|value| !value.is_empty()) {
        return PathBuf::from(root).join("certmagic");
    }
    let home = match std::env::var_os("HOME").filter(|value| !value.is_empty()) {
        Some(home) => PathBuf::from(home),
        None => {
            #[cfg(windows)]
            {
                let drive = std::env::var_os("HOMEDRIVE").filter(|value| !value.is_empty());
                let path = std::env::var_os("HOMEPATH").filter(|value| !value.is_empty());
                if let (Some(drive), Some(path)) = (drive, path) {
                    let mut full = std::ffi::OsString::from(drive);
                    full.push(path);
                    PathBuf::from(full)
                } else {
                    std::env::var_os("USERPROFILE")
                        .filter(|value| !value.is_empty())
                        .map(PathBuf::from)
                        .unwrap_or_else(|| PathBuf::from("."))
                }
            }
            #[cfg(not(windows))]
            {
                PathBuf::from(".")
            }
        }
    };
    home.join(".local").join("share").join("certmagic")
}

#[allow(clippy::too_many_lines)]
fn parse_acme_options(
    value: &Json,
    http_clients: &HashMap<String, Json>,
) -> Result<CertificateProvider, String> {
    let domain = parse_acme_domain(value.get("domain"))?;
    let provider = string_field(value, &["provider"])
        .map_or_else(String::new, |value| value.trim().to_owned());
    let directory_url = match provider.as_str() {
        "" | "letsencrypt" => LETS_ENCRYPT_DIRECTORY.to_owned(),
        "zerossl" => ZEROSSL_DIRECTORY.to_owned(),
        other if other.starts_with("https://") => other.to_owned(),
        other => return Err(format!("unsupported ACME provider: {other}")),
    };
    let email =
        string_field(value, &["email"]).map_or_else(String::new, |value| value.trim().to_owned());
    let account_key = string_field(value, &["account_key", "accountKey"])
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty());
    let external_account = match field(value, &["external_account", "externalAccount"]) {
        None | Some(Json::Null) => None,
        Some(Json::Obj(_)) => {
            let object = field(value, &["external_account", "externalAccount"]).unwrap_or(value);
            let key_id = string_field(object, &["key_id", "keyId"])
                .map_or_else(String::new, |text| text.trim().to_owned());
            if key_id.is_empty() {
                None
            } else {
                let mac_key = string_field(object, &["mac_key", "macKey"])
                    .map_or_else(String::new, |text| text.trim().to_owned());
                Some((key_id, mac_key))
            }
        }
        Some(_) => return Err("ACME external_account is not an object".to_owned()),
    };
    if directory_url == ZEROSSL_DIRECTORY
        && external_account.is_none()
        && email.is_empty()
        && account_key.is_none()
    {
        return Err(
            "email is required to use the ZeroSSL ACME endpoint without external_account or account_key"
                .to_owned(),
        );
    }
    let data_directory = match string_field(value, &["data_directory", "dataDirectory"])
        .filter(|path| !path.is_empty())
    {
        Some(path) => {
            let expanded = expand_env(&path);
            if expanded.trim().is_empty() {
                default_acme_data_directory()
            } else {
                PathBuf::from(expanded)
            }
        }
        None => default_acme_data_directory(),
    };
    let default_server_name =
        string_field(value, &["default_server_name", "defaultServerName"]).unwrap_or_default();
    let disable_http_challenge = field(value, &["disable_http_challenge", "disableHttpChallenge"])
        .and_then(Json::as_bool)
        .unwrap_or(false);
    let disable_tls_alpn_challenge = field(
        value,
        &["disable_tls_alpn_challenge", "disableTlsAlpnChallenge"],
    )
    .and_then(Json::as_bool)
    .unwrap_or(false);
    let alternative_http_port =
        match field(value, &["alternative_http_port", "alternativeHttpPort"])
            .filter(|value| !matches!(value, Json::Null))
        {
            None => None,
            Some(value) => {
                let port = value
                    .as_u32()
                    .and_then(|port| u16::try_from(port).ok())
                    .ok_or_else(|| "invalid ACME alternative_http_port".to_owned())?;
                (port != 0).then_some(port)
            }
        };
    let alternative_tls_port = match field(value, &["alternative_tls_port", "alternativeTlsPort"])
        .filter(|value| !matches!(value, Json::Null))
    {
        None => None,
        Some(value) => {
            let port = value
                .as_u32()
                .and_then(|port| u16::try_from(port).ok())
                .ok_or_else(|| "invalid ACME alternative_tls_port".to_owned())?;
            (port != 0).then_some(port)
        }
    };
    let key_type_text = string_field(value, &["key_type", "keyType"])
        .unwrap_or_default()
        .to_lowercase();
    let key_type = match key_type_text.as_str() {
        "" | "p256" => KeyType::P256,
        "ed25519" => KeyType::Ed25519,
        "p384" => KeyType::P384,
        "rsa2048" => KeyType::Rsa2048,
        "rsa4096" => KeyType::Rsa4096,
        other => return Err(format!("unknown ACME key type: {other}")),
    };
    let mut profile = string_field(value, &["profile"]).unwrap_or_default();
    if profile.is_empty()
        && directory_url == LETS_ENCRYPT_DIRECTORY
        && domain.iter().any(|name| name.parse::<IpAddr>().is_ok())
    {
        "shortlived".clone_into(&mut profile);
    }
    let dns = match field(value, &["dns01_challenge", "dns01Challenge"]) {
        None | Some(Json::Null) => None,
        Some(Json::Obj(_)) => {
            let object = field(value, &["dns01_challenge", "dns01Challenge"]).unwrap_or(value);
            let provider = string_field(object, &["provider"])
                .unwrap_or_default()
                .trim()
                .to_lowercase();
            let provider = match provider.as_str() {
                "cloudflare" => DnsProvider::Cloudflare {
                    api_token: string_field(object, &["api_token", "apiToken"])
                        .unwrap_or_default()
                        .trim()
                        .to_owned(),
                    zone_token: string_field(object, &["zone_token", "zoneToken"])
                        .unwrap_or_default()
                        .trim()
                        .to_owned(),
                },
                "alidns" | "aliyun" => DnsProvider::AliDns {
                    access_key_id: string_field(object, &["access_key_id", "accessKeyId"])
                        .unwrap_or_default()
                        .trim()
                        .to_owned(),
                    access_key_secret: string_field(
                        object,
                        &["access_key_secret", "accessKeySecret"],
                    )
                    .unwrap_or_default()
                    .trim()
                    .to_owned(),
                    region_id: string_field(object, &["region_id", "regionId"])
                        .unwrap_or_default()
                        .trim()
                        .to_owned(),
                    security_token: string_field(object, &["security_token", "securityToken"])
                        .unwrap_or_default()
                        .trim()
                        .to_owned(),
                },
                "acmedns" => DnsProvider::AcmeDns {
                    username: string_field(object, &["username"])
                        .unwrap_or_default()
                        .trim()
                        .to_owned(),
                    password: string_field(object, &["password"])
                        .unwrap_or_default()
                        .trim()
                        .to_owned(),
                    subdomain: string_field(object, &["subdomain"])
                        .unwrap_or_default()
                        .trim()
                        .to_owned(),
                    server_url: string_field(object, &["server_url", "serverUrl"])
                        .unwrap_or_default()
                        .trim()
                        .to_owned(),
                },
                "" => return Err("missing ACME DNS01 provider".to_owned()),
                other => return Err(format!("unsupported ACME DNS01 provider type: {other}")),
            };
            let resolvers = field(object, &["resolvers"])
                .filter(|value| !matches!(value, Json::Null))
                .map(|value| listable_strings(value, "ACME DNS01 resolvers"))
                .transpose()?
                .unwrap_or_default()
                .into_iter()
                .map(|server| server.trim().to_owned())
                .filter(|server| !server.is_empty())
                .collect();
            Some(DnsOptions {
                ttl: parse_duration(field(object, &["ttl"]), "ttl", Duration::ZERO)?
                    .as_secs()
                    .try_into()
                    .map_err(|_| "ACME DNS01 ttl is too large".to_owned())?,
                propagation_delay: parse_duration(
                    field(object, &["propagation_delay", "propagationDelay"]),
                    "propagation_delay",
                    DEFAULT_PROPAGATION_DELAY,
                )?,
                propagation_timeout: parse_signed_duration(
                    field(object, &["propagation_timeout", "propagationTimeout"]),
                    "propagation_timeout",
                    Some(DEFAULT_PROPAGATION_TIMEOUT),
                )?,
                resolvers,
                override_domain: string_field(object, &["override_domain", "overrideDomain"])
                    .unwrap_or_default()
                    .trim()
                    .to_owned(),
                provider,
            })
        }
        Some(_) => return Err("ACME dns01_challenge is not an object".to_owned()),
    };
    let http = parse_http_client(field(value, &["http_client", "httpClient"]), http_clients)
        .map_err(|error| format!("create ACME http client: {error}"))?;
    let mut endpoint = Endpoint::parse(&directory_url, crate::quic::system_roots())
        .ok_or_else(|| "create ACME http client: invalid endpoint".to_owned())?;
    let mut headers = Vec::new();
    if let Some(http) = http {
        if let Some(custom) = http.get("headers") {
            let Json::Obj(pairs) = custom else {
                return Err("create ACME http client: headers is not an object".to_owned());
            };
            for (name, value) in pairs {
                let values = listable_strings(value, "ACME http_client header")
                    .map_err(|error| format!("create ACME http client: {error}"))?;
                set_header(&mut headers, name, &values);
            }
        }
        if let Some(tls) = http.get("tls").filter(|value| !matches!(value, Json::Null)) {
            if !matches!(tls, Json::Obj(_)) {
                return Err("create ACME http client: tls is not an object".to_owned());
            }
            apply_tls(tls, &mut endpoint)
                .map_err(|error| format!("create ACME http client: {error}"))?;
        }
    }
    Ok(CertificateProvider {
        domain: domain.clone(),
        request_type: RequestType::OriginRsa,
        requested_validity: DEFAULT_REQUESTED_VALIDITY,
        data_directory: Some(data_directory.clone()),
        endpoint: endpoint.clone(),
        headers: Vec::new(),
        acme: Some(AcmeProvider {
            options: AcmeOptions {
                domains: domain,
                directory_url,
                data_directory,
                default_server_name,
                email,
                account_key,
                disable_http_challenge,
                disable_tls_alpn_challenge,
                alternative_http_port,
                alternative_tls_port,
                external_account,
                dns,
                key_type,
                profile,
                endpoint,
                headers,
            },
        }),
        tailscale: None,
        current: Mutex::new(None),
        issue_lock: Mutex::new(()),
        started: AtomicBool::new(false),
    })
}

fn parse_tailscale(value: &Json) -> Result<CertificateProvider, String> {
    let endpoint = string_field(value, &["endpoint"])
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "missing tailscale endpoint tag".to_owned())?;
    let placeholder = Endpoint::parse("https://api.cloudflare.com", crate::quic::system_roots())
        .ok_or_else(|| "create Tailscale certificate provider: invalid endpoint".to_owned())?;
    Ok(CertificateProvider {
        domain: Vec::new(),
        request_type: RequestType::OriginRsa,
        requested_validity: DEFAULT_REQUESTED_VALIDITY,
        data_directory: Some(default_acme_data_directory()),
        endpoint: placeholder,
        headers: Vec::new(),
        acme: None,
        tailscale: Some(TailscaleProvider {
            endpoint,
            domains: Mutex::new(Vec::new()),
        }),
        current: Mutex::new(None),
        issue_lock: Mutex::new(()),
        started: AtomicBool::new(false),
    })
}

fn parse_provider_by_type(
    provider_type: &str,
    value: &Json,
    http_clients: &HashMap<String, Json>,
) -> Result<CertificateProvider, String> {
    match provider_type {
        "cloudflare-origin-ca" => parse_cloudflare(value, http_clients),
        "acme" => parse_acme_options(value, http_clients),
        "tailscale" => parse_tailscale(value),
        _ => Err(format!(
            "unknown certificate provider type: {provider_type}"
        )),
    }
}

impl CertificateProviders {
    pub(crate) fn parse(root: &Json) -> Result<Self, String> {
        let mut http_clients = HashMap::new();
        if let Some(clients) = field(root, &["http_clients", "httpClients"])
            .filter(|value| !matches!(value, Json::Null))
        {
            let Json::Arr(items) = clients else {
                return Err("http_clients is not an array".to_owned());
            };
            for client in items {
                let Json::Obj(_) = client else {
                    return Err("http client is not an object".to_owned());
                };
                let tag = string_field(client, &["tag"])
                    .filter(|tag| !tag.is_empty())
                    .ok_or_else(|| "missing http client tag".to_owned())?;
                if http_clients.insert(tag.clone(), client.clone()).is_some() {
                    return Err(format!("duplicate http client tag: {tag}"));
                }
            }
        }
        let mut providers = HashMap::new();
        let entries = match field(root, &["certificate_providers", "certificateProviders"]) {
            None | Some(Json::Null) => {
                return Ok(Self {
                    providers,
                    http_clients,
                });
            }
            Some(Json::Arr(items)) => items,
            Some(_) => return Err("certificate_providers is not an array".to_owned()),
        };
        let mut entries_with_tags = Vec::with_capacity(entries.len());
        let mut tags = Vec::with_capacity(entries.len());
        for (index, entry) in entries.iter().enumerate() {
            let Json::Obj(_) = entry else {
                return Err(format!(
                    "initialize certificate provider[{index}]: certificate provider is not an object"
                ));
            };
            let tag = string_field(entry, &["tag"])
                .filter(|tag| !tag.is_empty())
                .unwrap_or_else(|| index.to_string());
            if tags.contains(&tag) {
                return Err(format!("duplicate certificate provider tag: {tag}"));
            }
            tags.push(tag.clone());
            entries_with_tags.push((entry, tag));
        }
        for (index, (entry, tag)) in entries_with_tags.into_iter().enumerate() {
            let provider_type = string_field(entry, &["type"]).unwrap_or_default();
            let provider = parse_provider_by_type(&provider_type, entry, &http_clients)
                .map_err(|error| format!("initialize certificate provider[{index}]: {error}"))?;
            providers.insert(tag, Arc::new(provider));
        }
        Ok(Self {
            providers,
            http_clients,
        })
    }

    pub(crate) fn resolve(&self, value: &Json) -> Result<Arc<CertificateProvider>, String> {
        match value {
            Json::Str(tag) => self
                .providers
                .get(tag)
                .cloned()
                .ok_or_else(|| format!("certificate provider not found: {tag}")),
            Json::Obj(_) => {
                let provider_type = string_field(value, &["type"]).unwrap_or_default();
                if provider_type.is_empty() {
                    return Err("missing certificate provider type".to_owned());
                }
                if !matches!(
                    provider_type.as_str(),
                    "cloudflare-origin-ca" | "acme" | "tailscale"
                ) {
                    return Err(format!(
                        "unknown certificate provider type: {provider_type}"
                    ));
                }
                let provider = parse_provider_by_type(&provider_type, value, &self.http_clients)
                    .map_err(|error| format!("create inline certificate provider: {error}"))?;
                Ok(Arc::new(provider))
            }
            _ => Err("empty certificate_provider value".to_owned()),
        }
    }
}

fn write_private(path: &Path, contents: &[u8]) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| "cache path has no parent".to_owned())?;
    if !parent.exists() {
        fs::create_dir_all(parent).map_err(|error| format!("create data directory: {error}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .map_err(|error| format!("open {0}: {error}", path.display()))?;
    file.write_all(contents)
        .map_err(|error| format!("write {0}: {error}", path.display()))?;
    file.flush()
        .map_err(|error| format!("flush {0}: {error}", path.display()))
}

impl CertificateProvider {
    fn label(&self) -> &'static str {
        if self.acme.is_some() {
            "ACME"
        } else if self.tailscale.is_some() {
            "Tailscale"
        } else {
            "Cloudflare Origin CA"
        }
    }

    fn cache_prefix(&self) -> &'static str {
        if self.acme.is_some() {
            "acme"
        } else if self.tailscale.is_some() {
            "tailscale"
        } else {
            "cloudflare-origin-ca"
        }
    }

    fn cache_path(&self) -> Option<PathBuf> {
        let directory = self.data_directory.as_ref()?;
        let mut hasher = Sha256::new();
        hasher.update(self.cache_prefix().as_bytes());
        hasher.update(b"\n");
        if self.acme.is_none() && self.tailscale.is_none() {
            hasher.update(self.request_type.as_str().as_bytes());
            hasher.update(b"\n");
        }
        if let Some(tailscale) = &self.tailscale {
            let domains = tailscale
                .domains
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if domains.is_empty() {
                return None;
            }
            for hostname in domains.iter() {
                hasher.update(hostname.as_bytes());
                hasher.update(b"\n");
            }
        } else {
            for hostname in &self.domain {
                hasher.update(hostname.as_bytes());
                hasher.update(b"\n");
            }
        }
        let digest = hasher.finalize();
        let mut name = String::with_capacity(64);
        for byte in digest {
            let _ = write!(name, "{byte:02x}");
        }
        Some(directory.join(format!("{}-{name}.json", self.cache_prefix())))
    }

    fn matches(&self, issued: &IssuedCertificate) -> bool {
        if let Some(acme) = &self.acme {
            let mut identifiers = issued.hostnames.clone();
            identifiers.extend(issued.ip_addresses.iter().map(ToString::to_string));
            let Ok(identifiers) = normalize_acme_domains(&identifiers) else {
                return false;
            };
            if identifiers != self.domain {
                return false;
            }
            return match acme.options.key_type {
                KeyType::P256 | KeyType::P384 => issued.key_is_ecdsa,
                KeyType::Rsa2048 | KeyType::Rsa4096 => issued.key_is_rsa,
                KeyType::Ed25519 => !issued.key_is_rsa && !issued.key_is_ecdsa,
            };
        }
        if let Some(tailscale) = &self.tailscale {
            if !issued.ip_addresses.is_empty() {
                return false;
            }
            let Ok(hostnames) = normalize_hostnames(&issued.hostnames) else {
                return false;
            };
            let domains = tailscale
                .domains
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            return hostnames == *domains && issued.key_is_ecdsa;
        }
        let Ok(hostnames) = normalize_hostnames(&issued.hostnames) else {
            return false;
        };
        if hostnames != self.domain {
            return false;
        }
        match self.request_type {
            RequestType::OriginRsa => issued.key_is_rsa,
            RequestType::OriginEcc => issued.key_is_ecdsa,
        }
    }

    fn load_cache(&self) -> Option<CachedCredentials> {
        let path = self.cache_path()?;
        let text = fs::read_to_string(path).ok()?;
        let value = json::parse_expanded(&text, false).ok()?;
        let certificate_pem = value.get("certificate")?.as_str()?.as_bytes().to_vec();
        let private_key_pem = value.get("private_key")?.as_str()?.as_bytes().to_vec();
        let issued = load_issued_credentials(&certificate_pem, &private_key_pem).ok()?;
        if !self.matches(&issued) {
            return None;
        }
        if now_seconds() > issued.not_after {
            return None;
        }
        Some(CachedCredentials {
            certificate_pem,
            private_key_pem,
            not_before: issued.not_before,
            not_after: issued.not_after,
        })
    }

    fn store_cache(&self, certificate_pem: &[u8], private_key_pem: &[u8]) -> Result<(), String> {
        let Some(path) = self.cache_path() else {
            return Ok(());
        };
        let certificate = std::str::from_utf8(certificate_pem)
            .map_err(|error| format!("encode {} certificate: {error}", self.label()))?;
        let private_key = std::str::from_utf8(private_key_pem)
            .map_err(|error| format!("encode {} private key: {error}", self.label()))?;
        let mut body = String::new();
        json::write(
            &Json::Obj(vec![
                ("certificate".to_owned(), Json::Str(certificate.to_owned())),
                ("private_key".to_owned(), Json::Str(private_key.to_owned())),
            ]),
            &mut body,
        );
        write_private(&path, body.as_bytes())
    }

    fn effective_renew_before(not_before: i64, not_after: i64) -> i64 {
        let lifetime = not_after.saturating_sub(not_before);
        if lifetime <= 0 {
            return 0;
        }
        (lifetime / 3).min(DEFAULT_RENEW_BEFORE)
    }

    fn should_renew(not_before: i64, not_after: i64, now: i64) -> bool {
        now >= not_after.saturating_sub(Self::effective_renew_before(not_before, not_after))
    }

    fn leaf(&self) -> Option<(i64, i64)> {
        let guard = self
            .current
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .as_ref()
            .map(|cached| (cached.not_before, cached.not_after))
    }

    pub(crate) fn credentials(&self) -> Result<CertificateCredentials, String> {
        let cached = {
            let guard = self
                .current
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(cached) = guard.as_ref() else {
                return Err(format!("{} certificate is unavailable", self.label()));
            };
            (
                cached.certificate_pem.clone(),
                cached.private_key_pem.clone(),
            )
        };
        load_credentials(&cached.0, &cached.1, KeyUsageRole::Server)
    }

    fn generate_key(&self) -> Result<Vec<u8>, String> {
        let key = match self.request_type {
            RequestType::OriginRsa => {
                let rsa = Rsa::generate(2048).map_err(|error| {
                    format!("generate Cloudflare Origin CA private key: {error}")
                })?;
                PKey::from_rsa(rsa).map_err(|error| {
                    format!("generate Cloudflare Origin CA private key: {error}")
                })?
            }
            RequestType::OriginEcc => {
                let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).map_err(|error| {
                    format!("generate Cloudflare Origin CA private key: {error}")
                })?;
                let ec = EcKey::generate(&group).map_err(|error| {
                    format!("generate Cloudflare Origin CA private key: {error}")
                })?;
                PKey::from_ec_key(ec).map_err(|error| {
                    format!("generate Cloudflare Origin CA private key: {error}")
                })?
            }
        };
        key.private_key_to_pem_pkcs8()
            .map_err(|error| format!("encode Cloudflare Origin CA private key: {error}"))
    }

    fn create_csr(&self, private_key_pem: &[u8]) -> Result<String, String> {
        let key_pem = std::str::from_utf8(private_key_pem)
            .map_err(|error| format!("encode Cloudflare Origin CA private key: {error}"))?;
        let key = rcgen::KeyPair::from_pem(key_pem)
            .map_err(|error| format!("parse generated private key: {error}"))?;
        let mut params = rcgen::CertificateParams::new(self.domain.clone())
            .map_err(|error| format!("create certificate request: {error}"))?;
        let mut name = rcgen::DistinguishedName::new();
        name.push(
            rcgen::DnType::CommonName,
            self.domain.first().cloned().unwrap_or_default(),
        );
        params.distinguished_name = name;
        params
            .serialize_request(&key)
            .map_err(|error| format!("create certificate request: {error}"))?
            .pem()
            .map_err(|error| format!("encode certificate request: {error}"))
    }

    fn origin_ca_error(status: u16, envelope: Option<&Json>, body: &[u8]) -> String {
        let mut messages = Vec::new();
        if let Some(errors) = envelope
            .and_then(|value| value.get("errors"))
            .and_then(Json::as_arr)
        {
            for error in errors {
                let message = error.get("message").and_then(Json::as_str).unwrap_or("");
                if message.is_empty() {
                    continue;
                }
                let code = error.get("code").and_then(Json::as_i64).unwrap_or(0);
                if code != 0 {
                    messages.push(format!("{message} (code {code})"));
                } else {
                    messages.push(message.to_owned());
                }
            }
        }
        if !messages.is_empty() {
            return format!(
                "Cloudflare Origin CA request failed: HTTP {status} {}",
                messages.join(", ")
            );
        }
        let text = String::from_utf8_lossy(body);
        let text = text.trim();
        if text.is_empty() {
            format!("Cloudflare Origin CA request failed: HTTP {status}")
        } else {
            format!("Cloudflare Origin CA request failed: HTTP {status} {text}")
        }
    }

    fn tailscale_acme_options(&self, provider: &TailscaleProvider) -> Result<AcmeOptions, String> {
        let domains = provider
            .domains
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if domains.is_empty() {
            return Err("Tailscale certificate domains are unavailable".to_owned());
        }
        let data_directory = self
            .data_directory
            .clone()
            .unwrap_or_else(default_acme_data_directory);
        let endpoint = Endpoint::parse(LETS_ENCRYPT_DIRECTORY, crate::quic::system_roots())
            .ok_or_else(|| "create Tailscale ACME endpoint: invalid endpoint".to_owned())?;
        Ok(AcmeOptions {
            domains,
            directory_url: LETS_ENCRYPT_DIRECTORY.to_owned(),
            data_directory,
            default_server_name: String::new(),
            email: String::new(),
            account_key: None,
            disable_http_challenge: true,
            disable_tls_alpn_challenge: true,
            alternative_http_port: None,
            alternative_tls_port: None,
            external_account: None,
            dns: Some(DnsOptions {
                ttl: 0,
                propagation_delay: DEFAULT_PROPAGATION_DELAY,
                propagation_timeout: Some(DEFAULT_PROPAGATION_TIMEOUT),
                resolvers: Vec::new(),
                override_domain: String::new(),
                provider: DnsProvider::Tailscale {
                    endpoint: provider.endpoint.clone(),
                },
            }),
            key_type: KeyType::P256,
            profile: String::new(),
            endpoint,
            headers: Vec::new(),
        })
    }

    fn request_certificate(&self) -> Result<(Vec<u8>, Vec<u8>), String> {
        if let Some(acme) = &self.acme {
            return issue_acme(&acme.options);
        }
        if let Some(tailscale) = &self.tailscale {
            let options = self.tailscale_acme_options(tailscale)?;
            return issue_acme(&options);
        }
        let private_key_pem = self.generate_key()?;
        let csr = self.create_csr(&private_key_pem)?;
        let mut body = String::new();
        json::write(
            &Json::Obj(vec![
                ("csr".to_owned(), Json::Str(csr)),
                (
                    "hostnames".to_owned(),
                    Json::Arr(self.domain.iter().cloned().map(Json::Str).collect()),
                ),
                (
                    "request_type".to_owned(),
                    Json::Str(self.request_type.as_str().to_owned()),
                ),
                (
                    "requested_validity".to_owned(),
                    Json::Num(f64::from(self.requested_validity)),
                ),
            ]),
            &mut body,
        );
        let header_refs: Vec<(&str, &str)> = self
            .headers
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect();
        let reply = ask_within(
            &self.endpoint,
            "POST",
            ORIGIN_CA_PATH,
            &header_refs,
            body.as_bytes(),
            REQUEST_BUDGET,
        )
        .map_err(|error| format!("request certificate from Cloudflare: {error}"))?;
        let envelope = json::parse_expanded(&String::from_utf8_lossy(&reply.body), false).ok();
        let success_status = (200..300).contains(&reply.status);
        if !success_status {
            return Err(Self::origin_ca_error(
                reply.status,
                envelope.as_ref(),
                &reply.body,
            ));
        }
        let envelope = envelope.ok_or_else(|| "decode Cloudflare response".to_owned())?;
        if envelope.get("success").and_then(Json::as_bool) != Some(true) {
            return Err(Self::origin_ca_error(
                reply.status,
                Some(&envelope),
                &reply.body,
            ));
        }
        let certificate = envelope
            .get("result")
            .and_then(|result| result.get("certificate"))
            .and_then(Json::as_str)
            .filter(|certificate| !certificate.is_empty())
            .ok_or_else(|| {
                "Cloudflare Origin CA response is missing certificate data".to_owned()
            })?;
        Ok((certificate.as_bytes().to_vec(), private_key_pem))
    }

    fn set_current(&self, cached: CachedCredentials) {
        let mut current = self
            .current
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *current = Some(cached);
    }

    fn issue_and_store(&self) -> Result<(), String> {
        let _guard = self
            .issue_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(cached) = self.load_cache()
            && !Self::should_renew(cached.not_before, cached.not_after, now_seconds())
        {
            self.set_current(cached);
            return Ok(());
        }
        let (certificate_pem, private_key_pem) = self.request_certificate()?;
        let issued = load_issued_credentials(&certificate_pem, &private_key_pem)
            .map_err(|error| format!("parse issued certificate: {error}"))?;
        if !self.matches(&issued) {
            return Err(format!(
                "issued {} certificate does not match requested hostnames or key type",
                self.label()
            ));
        }
        self.store_cache(&certificate_pem, &private_key_pem)
            .map_err(|error| format!("store {} certificate: {error}", self.label()))?;
        self.set_current(CachedCredentials {
            certificate_pem,
            private_key_pem,
            not_before: issued.not_before,
            not_after: issued.not_after,
        });
        Ok(())
    }

    fn wait_or_stop(stop: &AtomicBool, seconds: i64) -> bool {
        if stop.load(Ordering::Relaxed) {
            return false;
        }
        std::thread::sleep(Duration::from_secs(
            u64::try_from(seconds.max(1)).unwrap_or(u64::MAX),
        ));
        !stop.load(Ordering::Relaxed)
    }

    fn refresh_loop(&self, stop: &AtomicBool) {
        let mut retry_delay = 0i64;
        while !stop.load(Ordering::Relaxed) {
            let wait = if retry_delay != 0 {
                retry_delay
            } else {
                match self.leaf() {
                    None => MINIMUM_RENEW_RETRY,
                    Some((not_before, not_after)) => {
                        let refresh_at = not_after
                            .saturating_sub(Self::effective_renew_before(not_before, not_after));
                        refresh_at
                            .saturating_sub(now_seconds())
                            .max(MINIMUM_RENEW_RETRY)
                    }
                }
            };
            if !Self::wait_or_stop(stop, wait) {
                return;
            }
            match self.issue_and_store() {
                Ok(()) => retry_delay = 0,
                Err(error) => {
                    eprintln!("renew {} certificate: {error}", self.label());
                    retry_delay = match self.leaf() {
                        None => MINIMUM_RENEW_RETRY,
                        Some((_, not_after)) => {
                            let remaining = not_after.saturating_sub(now_seconds());
                            if remaining <= MINIMUM_RENEW_RETRY {
                                MINIMUM_RENEW_RETRY
                            } else if remaining < MAXIMUM_RENEW_RETRY {
                                (remaining / 2).max(MINIMUM_RENEW_RETRY)
                            } else {
                                MAXIMUM_RENEW_RETRY
                            }
                        }
                    };
                }
            }
        }
    }

    pub(crate) fn start(self: &Arc<Self>, stop: Option<Arc<AtomicBool>>) -> Result<(), String> {
        if self
            .started
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Ok(());
        }
        if let Some(tailscale) = &self.tailscale {
            let deadline = std::time::Instant::now() + Duration::from_secs(60);
            let domains = loop {
                let domains = crate::tailscale::certificate_domains(&tailscale.endpoint).map_err(
                    |error| format!("initialize {} certificate provider: {error}", self.label()),
                )?;
                if !domains.is_empty() || std::time::Instant::now() >= deadline {
                    break domains;
                }
                std::thread::sleep(Duration::from_millis(200));
            };
            if domains.is_empty() {
                return Err("Tailscale certificate domains are unavailable".to_owned());
            }
            let domains = normalize_hostnames(&domains)
                .map_err(|error| format!("invalid Tailscale certificate domain: {error}"))?;
            *tailscale
                .domains
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = domains;
        }
        if let Some(cached) = self.load_cache() {
            let renew = Self::should_renew(cached.not_before, cached.not_after, now_seconds());
            self.set_current(cached);
            if renew && let Err(error) = self.issue_and_store() {
                eprintln!("renew cached {} certificate: {error}", self.label());
            }
        } else {
            self.issue_and_store()?;
        }
        let stop = stop.unwrap_or_else(|| Arc::new(AtomicBool::new(false)));
        let provider = Arc::clone(self);
        std::thread::Builder::new()
            .name("ferrox-ikev2-cert".to_owned())
            .spawn(move || provider.refresh_loop(&stop))
            .map_err(|error| format!("start {} refresh: {error}", self.label()))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn value(text: &str) -> Json {
        json::parse(text).expect("parses")
    }

    #[test]
    fn hostnames_normalize_sort_and_validate() {
        let domain = normalize_hostnames(&[
            "Example.COM.".to_owned(),
            "*.Example.com".to_owned(),
            "example.com".to_owned(),
            "b.example".to_owned(),
        ])
        .expect("normalizes");
        assert_eq!(
            domain,
            vec![
                "*.example.com".to_owned(),
                "b.example".to_owned(),
                "example.com".to_owned()
            ]
        );
        assert_eq!(
            normalize_hostnames(&[" ".to_owned()]).err().as_deref(),
            Some("hostname is empty")
        );
        assert_eq!(
            normalize_hostnames(&["127.0.0.1".to_owned()])
                .err()
                .as_deref(),
            Some("hostname cannot be an IP address: 127.0.0.1")
        );
        assert_eq!(
            normalize_hostnames(&["*".to_owned()]).err().as_deref(),
            Some("invalid wildcard hostname: *")
        );
        assert_eq!(
            normalize_hostnames(&["*.com".to_owned()]).err().as_deref(),
            Some("wildcard hostname must cover a multi-label domain: *.com")
        );
    }

    #[test]
    fn registry_parses_tagged_and_inline_providers() {
        let root = value(
            r#"{
                "http_clients": [{"tag": "c", "headers": {"X-Test": ["a", "b"]}}],
                "certificate_providers": [{
                    "tag": "cf",
                    "type": "cloudflare-origin-ca",
                    "domain": ["Example.COM.", "*.example.com"],
                    "api_token": " token ",
                    "http_client": "c",
                    "data_directory": "/tmp/certs"
                }]
            }"#,
        );
        let providers = CertificateProviders::parse(&root).expect("parses providers");
        let tagged = providers
            .resolve(&Json::Str("cf".to_owned()))
            .expect("finds tagged provider");
        assert_eq!(
            tagged.domain,
            vec!["*.example.com".to_owned(), "example.com".to_owned()]
        );
        assert_eq!(tagged.requested_validity, 5475);
        let inline = providers
            .resolve(&value(
                r#"{"type":"cloudflare-origin-ca","domain":"x.example","origin_ca_key":"key"}"#,
            ))
            .expect("parses inline provider");
        assert_eq!(inline.domain, vec!["x.example".to_owned()]);
        assert_eq!(
            providers
                .resolve(&Json::Str("missing".to_owned()))
                .err()
                .as_deref(),
            Some("certificate provider not found: missing")
        );
        assert_eq!(
            providers.resolve(&value("{}")).err().as_deref(),
            Some("missing certificate provider type")
        );
    }

    #[test]
    fn registry_reports_invalid_entries() {
        let duplicate = value(
            r#"{"certificate_providers":[
                {"type":"cloudflare-origin-ca","domain":"a.example","api_token":"a"},
                {"tag":"0","type":"cloudflare-origin-ca","domain":"b.example","api_token":"b"}
            ]}"#,
        );
        assert_eq!(
            CertificateProviders::parse(&duplicate).err().as_deref(),
            Some("duplicate certificate provider tag: 0")
        );
        let acme = value(r#"{"certificate_providers":[{"type":"acme"}]}"#);
        assert_eq!(
            CertificateProviders::parse(&acme).err().as_deref(),
            Some("initialize certificate provider[0]: missing domain")
        );
        let tailscale = value(r#"{"certificate_providers":[{"type":"tailscale"}]}"#);
        assert_eq!(
            CertificateProviders::parse(&tailscale).err().as_deref(),
            Some("initialize certificate provider[0]: missing tailscale endpoint tag")
        );
        let http =
            value(r#"{"http_clients":[{"tag":"c"},{"tag":"c"}],"certificate_providers":[]}"#);
        assert_eq!(
            CertificateProviders::parse(&http).err().as_deref(),
            Some("duplicate http client tag: c")
        );
        let missing = value(
            r#"{"certificate_providers":[{"type":"cloudflare-origin-ca","domain":"a.example"}]}"#,
        );
        assert_eq!(
            CertificateProviders::parse(&missing).err().as_deref(),
            Some("initialize certificate provider[0]: api_token or origin_ca_key is required")
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn acme_and_tailscale_options_parse() {
        let root = value(
            r#"{
                "http_clients": [{"tag": "c", "headers": {"X-Test": "yes"}}],
                "certificate_providers": [{
                    "tag": "acme",
                    "type": "acme",
                    "domain": ["Example.COM."],
                    "provider": "letsencrypt",
                    "data_directory": "/tmp/acme",
                    "email": " ops@example.com ",
                    "disable_http_challenge": true,
                    "alternative_tls_port": 8443,
                    "external_account": {"key_id": "kid", "mac_key": "secret"},
                    "dns01_challenge": {
                        "provider": "cloudflare",
                        "ttl": "2m",
                        "propagation_delay": "1500ms",
                        "propagation_timeout": "2m",
                        "resolvers": ["192.0.2.53:53", " 192.0.2.54 "],
                        "api_token": "token"
                    },
                    "key_type": "rsa2048",
                    "profile": "shortlived",
                    "http_client": "c"
                }, {
                    "tag": "ts",
                    "type": "tailscale",
                    "endpoint": "tailscale-out"
                }]
            }"#,
        );
        let providers = CertificateProviders::parse(&root).expect("parses ACME and Tailscale");
        let acme = providers
            .resolve(&Json::Str("acme".to_owned()))
            .expect("resolves ACME");
        let options = &acme.acme.as_ref().expect("ACME backend").options;
        assert_eq!(options.domains, vec!["example.com".to_owned()]);
        assert_eq!(options.directory_url, LETS_ENCRYPT_DIRECTORY);
        assert_eq!(options.email, "ops@example.com");
        assert!(options.disable_http_challenge);
        assert_eq!(options.alternative_tls_port, Some(8443));
        assert_eq!(
            options.external_account,
            Some(("kid".to_owned(), "secret".to_owned()))
        );
        assert_eq!(options.key_type, KeyType::Rsa2048);
        assert_eq!(options.profile, "shortlived");
        assert_eq!(options.dns.as_ref().map(|dns| dns.ttl), Some(120));
        assert_eq!(
            options.dns.as_ref().map(|dns| dns.propagation_delay),
            Some(Duration::from_millis(1500))
        );
        assert_eq!(
            options.dns.as_ref().map(|dns| dns.resolvers.clone()),
            Some(vec!["192.0.2.53:53".to_owned(), "192.0.2.54".to_owned()])
        );
        assert_eq!(options.endpoint.host, "acme-v02.api.letsencrypt.org");
        assert!(
            options
                .headers
                .iter()
                .any(|(name, value)| name == "X-Test" && value == "yes")
        );
        let tailscale = providers
            .resolve(&Json::Str("ts".to_owned()))
            .expect("resolves Tailscale");
        assert_eq!(
            tailscale
                .tailscale
                .as_ref()
                .expect("Tailscale backend")
                .endpoint,
            "tailscale-out"
        );
        let missing_email = value(
            r#"{
                "certificate_providers": [{
                    "type": "acme",
                    "domain": "example.com",
                    "provider": "zerossl"
                }]
            }"#,
        );
        assert_eq!(
            CertificateProviders::parse(&missing_email).err().as_deref(),
            Some(
                "initialize certificate provider[0]: email is required to use the ZeroSSL ACME endpoint without external_account or account_key"
            )
        );
        let bad_key = value(
            r#"{
                "certificate_providers": [{
                    "type": "acme",
                    "domain": "example.com",
                    "key_type": "rsa8192"
                }]
            }"#,
        );
        assert_eq!(
            CertificateProviders::parse(&bad_key).err().as_deref(),
            Some("initialize certificate provider[0]: unknown ACME key type: rsa8192")
        );
        let bad_dns = value(
            r#"{
                "certificate_providers": [{
                    "type": "acme",
                    "domain": "example.com",
                    "dns01_challenge": {"provider": "route53"}
                }]
            }"#,
        );
        assert_eq!(
            CertificateProviders::parse(&bad_dns).err().as_deref(),
            Some(
                "initialize certificate provider[0]: unsupported ACME DNS01 provider type: route53"
            )
        );
    }

    #[test]
    fn request_options_validate() {
        assert_eq!(
            parse_request_type(Some(&Json::Str("ORIGIN-ECC".to_owned())))
                .expect("parses")
                .as_str(),
            "origin-ecc"
        );
        assert_eq!(
            parse_request_type(Some(&Json::Str("bad".to_owned())))
                .err()
                .as_deref(),
            Some("unsupported Cloudflare Origin CA request type: bad")
        );
        assert_eq!(
            parse_requested_validity(Some(&Json::Num(0.0))).expect("parses"),
            5475
        );
        assert_eq!(
            parse_requested_validity(Some(&Json::Num(14.0)))
                .err()
                .as_deref(),
            Some("unsupported Cloudflare Origin CA requested validity: 14")
        );
    }
}
