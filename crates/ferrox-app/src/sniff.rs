use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use aes::cipher::{BlockCipherEncrypt, KeyInit};
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes128Gcm, Nonce};
use hkdf::Hkdf;
use sha2::Sha256;

use crate::json::Json;
use crate::proxy::Destination;
use crate::router::{self, DomainMatcher, IpMatcher, Network};

const SNIFF_WAIT: Duration = Duration::from_millis(200);
const SNIFF_LIMIT: usize = 32 * 1024;

static CONFIGS: OnceLock<Mutex<HashMap<String, Arc<Sniffing>>>> = OnceLock::new();
thread_local! {
    static CURRENT: std::cell::RefCell<Option<Arc<Sniffing>>> = const { std::cell::RefCell::new(None) };
    static PROBE: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
}

pub(crate) fn register(address: &str, config: Option<Arc<Sniffing>>) {
    if let Ok(mut configs) = CONFIGS.get_or_init(|| Mutex::new(HashMap::new())).lock() {
        match config {
            Some(config) => {
                configs.insert(address.to_owned(), config);
            }
            None => {
                configs.remove(address);
            }
        }
    }
}

pub(crate) fn for_listener(local: Option<SocketAddr>, address: &str) -> Option<Arc<Sniffing>> {
    let configs = CONFIGS.get()?.lock().ok()?;
    local
        .and_then(|local| configs.get(&local.to_string()))
        .or_else(|| configs.get(address))
        .cloned()
}

pub(crate) fn install_current(config: Option<Arc<Sniffing>>) {
    CURRENT.with(|current| {
        *current.borrow_mut() = config;
    });
}

pub(crate) fn current() -> Option<Arc<Sniffing>> {
    CURRENT.with(|current| current.borrow().clone())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Protocol {
    Http,
    Tls,
    Quic,
    Bittorrent,
    FakeDns,
}

fn protocol_named(name: &str) -> Option<Protocol> {
    if name.eq_ignore_ascii_case("http") {
        Some(Protocol::Http)
    } else if name.eq_ignore_ascii_case("tls")
        || name.eq_ignore_ascii_case("https")
        || name.eq_ignore_ascii_case("ssl")
    {
        Some(Protocol::Tls)
    } else if name.eq_ignore_ascii_case("quic") {
        Some(Protocol::Quic)
    } else if name.eq_ignore_ascii_case("bittorrent") {
        Some(Protocol::Bittorrent)
    } else if name.eq_ignore_ascii_case("fakedns") || name.eq_ignore_ascii_case("fakedns+others") {
        Some(Protocol::FakeDns)
    } else {
        None
    }
}

#[derive(Debug)]
pub(crate) struct Sniffing {
    enabled: bool,
    protocols: Vec<Protocol>,
    domains_excluded: Option<DomainMatcher>,
    ips_excluded: Option<IpMatcher>,
    metadata_only: bool,
    route_only: bool,
}

#[derive(Debug)]
pub(crate) struct Sniffed {
    pub(crate) protocol: &'static str,
    pub(crate) domain: String,
    pub(crate) override_destination: bool,
    pub(crate) fake_ip: bool,
}

impl Sniffing {
    pub(crate) fn enabled(&self) -> bool {
        self.enabled
    }

    pub(crate) fn should_dial_override(&self, found: &Sniffed) -> bool {
        found.override_destination && (!self.route_only || found.fake_ip)
    }

    pub(crate) fn inspect(
        &self,
        asked: &Destination,
        network: Network,
        client: &crate::conn::Connection,
        want_attrs: bool,
    ) -> (Option<Sniffed>, Vec<(String, String)>) {
        if !self.enabled || network != Network::Tcp {
            return (None, Vec::new());
        }
        let fake = match asked {
            Destination::Address(address) => crate::dnsapp::installed().and_then(|resolver| {
                if let Some(domain) = resolver.domain_of(address.ip()) {
                    Some((domain, true))
                } else {
                    resolver
                        .in_fake_pool(address.ip())
                        .then_some((String::new(), false))
                }
            }),
            Destination::Name(_, _) => None,
        };
        if let Some((domain, mapped_domain)) = fake {
            let mapped = self.result_for(asked, "fakedns", "fakedns", domain.clone(), true);
            if self.metadata_only {
                return (Some(mapped), Vec::new());
            }
            return PROBE.with(|probe| {
                let mut buffer = probe.borrow_mut();
                if buffer.len() < SNIFF_LIMIT {
                    buffer.resize(SNIFF_LIMIT, 0);
                }
                let (detected, attrs) = self.probe_tcp(asked, client, want_attrs, &mut buffer);
                let found = detected.map_or(mapped, |found| {
                    let domain = if mapped_domain {
                        domain
                    } else {
                        found.domain.clone()
                    };
                    self.result_for(asked, found.protocol, "fakedns", domain, true)
                });
                (Some(found), attrs)
            });
        }
        if self.metadata_only {
            return (None, Vec::new());
        }
        PROBE.with(|probe| {
            let mut buffer = probe.borrow_mut();
            if buffer.len() < SNIFF_LIMIT {
                buffer.resize(SNIFF_LIMIT, 0);
            }
            self.probe_tcp(asked, client, want_attrs, &mut buffer)
        })
    }

    /// The probe's wait: one buffer the worker thread keeps, filled by `peek` and read only up to
    /// what it filled, so a flow neither allocates nor zeroes one.
    fn probe_tcp(
        &self,
        asked: &Destination,
        client: &crate::conn::Connection,
        want_attrs: bool,
        buffer: &mut [u8],
    ) -> (Option<Sniffed>, Vec<(String, String)>) {
        let Ok(prior) = client.read_timeout() else {
            return (None, Vec::new());
        };
        if client.set_read_timeout(Some(SNIFF_WAIT)).is_err() {
            return (None, Vec::new());
        }
        let mut attrs = Vec::new();
        let deadline = Instant::now() + SNIFF_WAIT;
        let found = loop {
            // Arm each peek with only the time left to the deadline, so a byte arriving just before it cannot buy a full extra socket timeout of probe time.
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break None;
            }
            let _ = client.set_read_timeout(Some(remaining.min(SNIFF_WAIT)));
            match client.peek(buffer) {
                Ok(0) => break None,
                Ok(n) => {
                    if let Some(found) =
                        self.sniff_bytes(asked, &buffer[..n], want_attrs, &mut attrs)
                    {
                        break Some(found);
                    }
                    if n == buffer.len() || Instant::now() >= deadline {
                        break None;
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    if Instant::now() >= deadline {
                        break None;
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(_) => break None,
            }
        };
        let _ = client.set_read_timeout(prior);
        (found, attrs)
    }

    fn sniff_bytes(
        &self,
        asked: &Destination,
        bytes: &[u8],
        want_attrs: bool,
        attrs: &mut Vec<(String, String)>,
    ) -> Option<Sniffed> {
        if let Some((protocol, domain)) = sniff_http(bytes, want_attrs.then_some(attrs)) {
            return Some(self.result(asked, protocol, domain, false));
        }
        if let Some(domain) = sniff_tls(bytes) {
            return Some(self.result(asked, "tls", domain, false));
        }
        if sniff_bittorrent(bytes) {
            return Some(self.result(asked, "bittorrent", String::new(), false));
        }
        None
    }

    pub(crate) fn inspect_udp(&self, asked: &Destination, bytes: &mut [u8]) -> Option<Sniffed> {
        if !self.enabled {
            return None;
        }
        if let Destination::Address(address) = asked
            && let Some(resolver) = crate::dnsapp::installed()
            && let Some(domain) = resolver
                .domain_of(address.ip())
                .or_else(|| resolver.in_fake_pool(address.ip()).then_some(String::new()))
        {
            return Some(self.result(asked, "fakedns", domain, true));
        }
        if self.metadata_only {
            return None;
        }
        if sniff_bittorrent(bytes) || sniff_utp(bytes) {
            return Some(self.result(asked, "bittorrent", String::new(), false));
        }
        if let Some(domain) = sniff_quic(bytes) {
            return Some(self.result(asked, "quic", domain, false));
        }
        None
    }

    fn result(
        &self,
        asked: &Destination,
        protocol: &'static str,
        domain: String,
        fake_ip: bool,
    ) -> Sniffed {
        self.result_for(asked, protocol, protocol, domain, fake_ip)
    }

    fn result_for(
        &self,
        asked: &Destination,
        protocol: &'static str,
        permission: &'static str,
        domain: String,
        fake_ip: bool,
    ) -> Sniffed {
        let mut override_destination = !domain.is_empty() && self.permits(permission);
        if override_destination && let Some(domains) = &self.domains_excluded {
            let lower = domain.to_ascii_lowercase();
            override_destination = !domains.matches(&lower, &lower);
        }
        if override_destination
            && let (Destination::Address(address), Some(ips)) = (asked, &self.ips_excluded)
        {
            override_destination = !ips.matches(address.ip());
        }
        Sniffed {
            protocol,
            domain,
            override_destination,
            fake_ip,
        }
    }

    fn permits(&self, protocol: &'static str) -> bool {
        self.protocols.iter().any(|listed| {
            let listed = match listed {
                Protocol::Http => "http",
                Protocol::Tls => "tls",
                Protocol::Quic => "quic",
                Protocol::Bittorrent => "bittorrent",
                Protocol::FakeDns => "fakedns",
            };
            protocol.starts_with(listed) || listed.starts_with(protocol)
        })
    }
}

fn strings(value: &Json, field: &str) -> Result<Option<Vec<String>>, String> {
    if matches!(value, Json::Null) {
        return Ok(None);
    }
    let items = if let Some(text) = value.as_str() {
        text.split(',').map(str::to_owned).collect()
    } else if let Some(items) = value.as_arr() {
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            out.push(
                item.as_str()
                    .ok_or_else(|| format!("sniffing {field} has a value that is not a string"))?
                    .to_owned(),
            );
        }
        out
    } else {
        return Err(format!("sniffing {field} is not a string or array"));
    };
    Ok((!items.is_empty()).then_some(items))
}

pub(crate) fn parse(value: Option<&Json>) -> Result<Option<Arc<Sniffing>>, String> {
    let Some(value) = value else {
        return Ok(None);
    };
    if matches!(value, Json::Null) {
        return Ok(None);
    }
    let Json::Obj(pairs) = value else {
        return Err("sniffing is not an object".into());
    };
    let mut enabled = false;
    let mut protocols = Vec::new();
    let mut domains_value = None;
    let mut ips_value = None;
    let mut metadata_only = false;
    let mut route_only = false;
    for (key, field) in pairs {
        match key.as_str() {
            "enabled" => {
                enabled = field
                    .as_bool()
                    .ok_or_else(|| "sniffing enabled is not a boolean".to_owned())?;
            }
            "destOverride" | "destinationOverride" => {
                let Some(list) = strings(field, "destOverride")? else {
                    continue;
                };
                for item in list {
                    let Some(protocol) = protocol_named(&item) else {
                        return Err(format!(
                            "sniffing destOverride `{}` is not http, tls, quic, bittorrent, fakedns or fakedns+others",
                            item.to_ascii_lowercase()
                        ));
                    };
                    protocols.push(protocol);
                }
            }
            "domainsExcluded" => domains_value = Some(field),
            "ipsExcluded" => ips_value = Some(field),
            "metadataOnly" => {
                metadata_only = field
                    .as_bool()
                    .ok_or_else(|| "sniffing metadataOnly is not a boolean".to_owned())?;
            }
            "routeOnly" => {
                route_only = field
                    .as_bool()
                    .ok_or_else(|| "sniffing routeOnly is not a boolean".to_owned())?;
            }
            _ => {}
        }
    }
    let mut assets = router::Assets::new(router::asset_dirs());
    let domains_excluded = match domains_value {
        Some(value) => match strings(value, "domainsExcluded")? {
            Some(items) => {
                let mut matcher = DomainMatcher::new();
                for item in items {
                    router::add_domain(&mut matcher, &item, &mut assets)?;
                }
                matcher.finish()?;
                Some(matcher)
            }
            None => None,
        },
        None => None,
    };
    let ips_excluded = match ips_value {
        Some(value) => {
            let items = strings(value, "ipsExcluded")?.unwrap_or_default();
            if items.is_empty() {
                None
            } else {
                let json = Json::Arr(items.into_iter().map(Json::Str).collect());
                Some(router::ip_matcher(
                    &json,
                    &mut assets,
                    "sniffing ipsExcluded",
                )?)
            }
        }
        None => None,
    };
    Ok(Some(Arc::new(Sniffing {
        enabled,
        protocols,
        domains_excluded,
        ips_excluded,
        metadata_only,
        route_only,
    })))
}

/// The domain a request head names, and — when a rule reads them — the attributes the reference's
/// sniffer copies onto the content: every header, then `:method` and `:path` from the request line.
fn sniff_http(
    bytes: &[u8],
    attrs: Option<&mut Vec<(String, String)>>,
) -> Option<(&'static str, String)> {
    let end = ferrox_core::foxy::octet_in(bytes, 0, b'\n')?;
    let first = &bytes[..end];
    let method = first.split(|byte| *byte == b' ').next()?;
    let known = [
        b"GET".as_slice(),
        b"POST",
        b"HEAD",
        b"PUT",
        b"DELETE",
        b"OPTIONS",
        b"CONNECT",
    ];
    if !known.iter().any(|name| method.eq_ignore_ascii_case(name)) {
        return None;
    }
    let mut attrs = attrs;
    if let Some(attrs) = attrs.as_deref_mut() {
        attrs.clear();
    }
    let mut host = None;
    let mut complete = false;
    let mut at = end + 1;
    while at < bytes.len() {
        let Some(line_end) = ferrox_core::foxy::octet_in(bytes, at, b'\n') else {
            break;
        };
        let line = &bytes[at..line_end];
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            complete = true;
            break;
        }
        if let Some(colon) = ferrox_core::foxy::octet_in(line, 0, b':') {
            let name = line[..colon].trim_ascii();
            let value = std::str::from_utf8(&line[colon + 1..]).ok().map(str::trim);
            if let (Ok(name), Some(value)) = (std::str::from_utf8(name), value) {
                if let Some(attrs) = attrs.as_deref_mut()
                    && attrs.len() < 128
                {
                    set_attr(attrs, name, value);
                }
                if name.eq_ignore_ascii_case("host") {
                    if host.is_some() {
                        // A second Host header is a parser-differential trap: fail closed instead of selecting first or last.
                        if let Some(attrs) = attrs.as_deref_mut() {
                            attrs.clear();
                        }
                        return None;
                    }
                    let Some(host_value) = http_host(value) else {
                        if let Some(attrs) = attrs.as_deref_mut() {
                            attrs.clear();
                        }
                        return None;
                    };
                    host = Some(("http1", host_value.to_ascii_lowercase()));
                }
            } else if name.eq_ignore_ascii_case(b"host") {
                if let Some(attrs) = attrs.as_deref_mut() {
                    attrs.clear();
                }
                return None;
            }
        }
        at = line_end + 1;
    }
    if attrs.is_some() && !complete {
        if let Some(attrs) = attrs.as_deref_mut() {
            attrs.clear();
        }
        return None;
    }
    if let Some(attrs) = attrs {
        let mut parts = first.split(|byte| *byte == b' ');
        if let (Some(method), Some(path), Some(_), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
            && let (Ok(method), Ok(path)) = (std::str::from_utf8(method), std::str::from_utf8(path))
        {
            attrs.push((":method".to_owned(), method.to_owned()));
            attrs.push((":path".to_owned(), path.to_owned()));
        }
    }
    host
}

/// Sets a header the way the reference's sniffer map does: a later line for the same name wins.
fn set_attr(attrs: &mut Vec<(String, String)>, name: &str, value: &str) {
    match attrs
        .iter_mut()
        .find(|(sent, _)| sent.eq_ignore_ascii_case(name))
    {
        Some(entry) => value.clone_into(&mut entry.1),
        None => attrs.push((name.to_owned(), value.to_owned())),
    }
}

#[cfg(test)]
fn set_attr_linear(attrs: &mut Vec<(String, String)>, name: &str, value: &str) {
    match attrs
        .iter_mut()
        .find(|(sent, _)| sent.eq_ignore_ascii_case(name))
    {
        Some(entry) => value.clone_into(&mut entry.1),
        None => attrs.push((name.to_owned(), value.to_owned())),
    }
}

fn sniff_name_ok(name: &str) -> bool {
    if name.is_empty() || name.len() > 255 {
        return false;
    }
    if name.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    crate::proxy::wire_name_ok(name)
        && name
            .split('.')
            .all(|label| !label.is_empty() && label.len() <= 63)
}

fn http_host(value: &str) -> Option<&str> {
    if value.is_empty() || value.starts_with('/') {
        return None;
    }
    let host = if let Some(rest) = value.strip_prefix('[') {
        let close = rest.find(']')?;
        let inside = &rest[..close];
        let after = &rest[close + 1..];
        // Brackets spell an IP literal and may only be followed by end-of-value or a valid :port — trailing junk (or a DNS name in brackets) is not a host this parser may invent a verdict for.
        let valid_tail = after.is_empty()
            || after
                .strip_prefix(':')
                .is_some_and(|port| port.parse::<u16>().is_ok());
        if !valid_tail || inside.parse::<std::net::IpAddr>().is_err() {
            return None;
        }
        inside
    } else if let Some((host, port)) = value.rsplit_once(':') {
        if host.contains(':') || (!port.is_empty() && port.parse::<u16>().is_err()) {
            return None;
        }
        host
    } else {
        value
    };
    // The sniffed name becomes a dial target and, on the HTTP outbound lane, request-line bytes: whitespace, controls and authority delimiters have no place in it.
    if host
        .bytes()
        .any(|byte| byte <= b' ' || byte == 0x7f || byte == b'@' || byte == b'/' || byte == b'\\')
    {
        return None;
    }
    sniff_name_ok(host).then_some(host)
}

fn sniff_tls(bytes: &[u8]) -> Option<String> {
    let mut at = 0;
    let mut handshake: Vec<u8> = Vec::new();
    while at + 5 <= bytes.len() && bytes[at] == 0x16 && bytes[at + 1] == 3 {
        let length = usize::from(u16::from_be_bytes([bytes[at + 3], bytes[at + 4]]));
        let body = bytes.get(at + 5..at + 5 + length)?;
        if handshake.is_empty()
            && let Some(domain) = sniff_client_hello(body)
        {
            // A ClientHello inside one record stays a borrow: nothing is copied.
            return Some(domain);
        }
        handshake.extend_from_slice(body);
        if handshake.first().copied() == Some(0x01) && handshake.len() >= 4 {
            let hello_len = usize::from(handshake[1]) << 16
                | usize::from(handshake[2]) << 8
                | usize::from(handshake[3]);
            if handshake.len() >= 4 + hello_len {
                // The declared hello is fully assembled: later records cannot change its verdict, so stop rescanning it per trailing record.
                return sniff_client_hello(&handshake);
            }
        }
        if let Some(domain) = sniff_client_hello(&handshake) {
            return Some(domain);
        }
        at += 5 + length;
    }
    None
}

fn sniff_client_hello(body: &[u8]) -> Option<String> {
    if body.first().copied()? != 0x01 {
        return None;
    }
    if body.len() < 4 {
        return None;
    }
    let hello_len = usize::from(body[1]) << 16 | usize::from(body[2]) << 8 | usize::from(body[3]);
    if body.len() < 4 + hello_len {
        return None;
    }
    let hello = &body[4..4 + hello_len];
    if hello.len() < 34 {
        return None;
    }
    let mut at = 34;
    let session = usize::from(*hello.get(at)?);
    at += 1 + session;
    let suites = usize::from(u16::from_be_bytes([*hello.get(at)?, *hello.get(at + 1)?]));
    at += 2 + suites;
    let compression = usize::from(*hello.get(at)?);
    at += 1 + compression;
    let extensions = usize::from(u16::from_be_bytes([*hello.get(at)?, *hello.get(at + 1)?]));
    at += 2;
    if hello.len() < at + extensions {
        return None;
    }
    let mut data = &hello[at..at + extensions];
    while !data.is_empty() {
        if data.len() < 4 {
            return None;
        }
        let kind = u16::from_be_bytes([data[0], data[1]]);
        let length = usize::from(u16::from_be_bytes([data[2], data[3]]));
        data = &data[4..];
        if data.len() < length {
            return None;
        }
        if kind == 0 {
            let extension = &data[..length];
            if extension.len() < 2 {
                return None;
            }
            let names_len = usize::from(u16::from_be_bytes([extension[0], extension[1]]));
            let mut names = extension.get(2..2 + names_len)?;
            if names.len() != names_len {
                return None;
            }
            while !names.is_empty() {
                if names.len() < 3 {
                    return None;
                }
                let kind = names[0];
                let length = usize::from(u16::from_be_bytes([names[1], names[2]]));
                names = &names[3..];
                if names.len() < length {
                    return None;
                }
                if kind == 0 {
                    let name = std::str::from_utf8(&names[..length]).ok()?;
                    if !sniff_name_ok(name) {
                        return None;
                    }
                    return Some(name.to_owned());
                }
                names = &names[length..];
            }
        }
        data = &data[length..];
    }
    None
}

fn sniff_bittorrent(bytes: &[u8]) -> bool {
    bytes.len() >= 20 && bytes[0] == 19 && &bytes[1..20] == b"BitTorrent protocol"
}

fn sniff_utp(bytes: &[u8]) -> bool {
    if bytes.len() < 20 || bytes[0] != 0x41 || bytes[8..12] != [0, 0, 0, 0] {
        return false;
    }
    let mut extension = bytes[1];
    let mut at = 20;
    while extension != 0 {
        let Some(next) = bytes.get(at).copied() else {
            return false;
        };
        let Some(length) = bytes.get(at + 1).copied() else {
            return false;
        };
        let length = usize::from(length);
        match extension {
            1 if length >= 4 && length % 4 == 0 => {}
            2 if length == 8 => {}
            _ => return false,
        }
        at += 2 + length;
        if bytes.len() < at {
            return false;
        }
        extension = next;
    }
    at == bytes.len()
}

struct QuicVersion {
    number: u32,
    initial: u8,
    salt: [u8; 20],
    label: &'static str,
}

const QUIC_VERSIONS: [QuicVersion; 3] = [
    QuicVersion {
        number: 0x0000_0001,
        initial: 0,
        salt: [
            0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8,
            0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
        ],
        label: "quic",
    },
    QuicVersion {
        number: 0x6b33_43cf,
        initial: 1,
        salt: [
            0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26,
            0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9,
        ],
        label: "quicv2",
    },
    QuicVersion {
        number: 0xff00_001d,
        initial: 0,
        salt: [
            0xaf, 0xbf, 0xec, 0x28, 0x99, 0x93, 0xd2, 0x4c, 0x9e, 0x97, 0x86, 0xf1, 0x9c, 0x61,
            0x11, 0xe0, 0x43, 0x90, 0xa8, 0x99,
        ],
        label: "quic",
    },
];

/// The QUIC Initial's header protection is unmasked in the datagram it arrived in and `XORed` back
/// before the packet is left, so sniffing costs no copy of a packet the caller forwards unchanged.
fn sniff_quic(mut bytes: &mut [u8]) -> Option<String> {
    while !bytes.is_empty() {
        let first = *bytes.first()?;
        if first & 0xc0 != 0xc0 {
            return None;
        }
        let version = u32::from_be_bytes(bytes.get(1..5)?.try_into().ok()?);
        let spec = QUIC_VERSIONS.iter().find(|spec| spec.number == version)?;
        let mut at = 5;
        let dcid_len = usize::from(*bytes.get(at)?);
        at += 1;
        let dcid = bytes.get(at..at + dcid_len)?;
        at += dcid_len;
        let scid_len = usize::from(*bytes.get(at)?);
        at += 1;
        at += scid_len;
        if at > bytes.len() {
            return None;
        }
        let packet_type = (first & 0x30) >> 4;
        if packet_type != spec.initial {
            let (length, used) = quic_varint(bytes, at)?;
            bytes = bytes.get_mut(at + used + usize::try_from(length).ok()?..)?;
            continue;
        }
        let (token_len, used) = quic_varint(bytes, at)?;
        at += used;
        at += usize::try_from(token_len).ok()?;
        let (length, used) = quic_varint(bytes, at)?;
        at += used;
        let length = usize::try_from(length).ok()?;
        let packet_end = at.checked_add(length)?;
        if length < 4 || packet_end > bytes.len() {
            return None;
        }
        let mut sample = [0u8; 16];
        sample.copy_from_slice(bytes.get(at + 4..at + 20)?);
        let (prk, _) = Hkdf::<Sha256>::extract(Some(&spec.salt), dcid);
        let secret = hkdf_label(prk.as_slice(), "client in", "", 32)?;
        let hp_key = hkdf_label(&secret, spec.label, " hp", 16)?;
        let head = bytes.get_mut(..packet_end)?;
        let mut block = aes::Block::try_from(&sample[..]).expect("length");
        aes::Aes128::new_from_slice(&hp_key)
            .ok()?
            .encrypt_block(&mut block);
        head[0] ^= block[0] & 0x0f;
        let packet_number_len = usize::from(head[0] & 0x03) + 1;
        let header = at + packet_number_len;
        for index in 0..packet_number_len {
            *head.get_mut(at + index)? ^= block[index + 1];
        }
        let key = hkdf_label(&secret, spec.label, " key", 16)?;
        let iv = hkdf_label(&secret, spec.label, " iv", 12)?;
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&iv);
        for (index, byte) in head.get(at..header)?.iter().enumerate() {
            nonce[12 - packet_number_len + index] ^= byte;
        }
        let cipher = Aes128Gcm::new_from_slice(&key).ok()?;
        let answer = cipher.decrypt(
            &Nonce::try_from(&nonce[..]).expect("length"),
            Payload {
                msg: head.get(header..)?,
                aad: head.get(..header)?,
            },
        );
        head[0] ^= block[0] & 0x0f;
        for index in 0..packet_number_len {
            *head.get_mut(at + index)? ^= block[index + 1];
        }
        let plain = answer.ok()?;
        if let Some(domain) = quic_crypto_domain(&plain) {
            return Some(domain);
        }
        bytes = bytes.get_mut(packet_end..)?;
    }
    None
}

fn hkdf_label(secret: &[u8], prefix: &str, suffix: &str, length: usize) -> Option<Vec<u8>> {
    let label = prefix.len() + suffix.len();
    let info_len = 2 + 1 + 6 + label + 1;
    if info_len > 64 {
        return None;
    }
    let mut info = [0u8; 64];
    info[..2].copy_from_slice(&u16::try_from(length).ok()?.to_be_bytes());
    info[2] = u8::try_from(6 + label).ok()?;
    info[3..9].copy_from_slice(b"tls13 ");
    info[9..9 + prefix.len()].copy_from_slice(prefix.as_bytes());
    let start = 9 + prefix.len();
    info[start..start + suffix.len()].copy_from_slice(suffix.as_bytes());
    info[info_len - 1] = 0;
    let mut out = vec![0u8; length];
    Hkdf::<Sha256>::from_prk(secret)
        .ok()?
        .expand(&info[..info_len], &mut out)
        .ok()?;
    Some(out)
}

fn quic_varint(bytes: &[u8], at: usize) -> Option<(u64, usize)> {
    let first = *bytes.get(at)?;
    match first >> 6 {
        0 => Some((u64::from(first & 0x3f), 1)),
        1 => {
            let word = bytes.get(at..at + 2)?;
            Some((
                u64::from(u16::from_be_bytes([word[0], word[1]]) & 0x3fff),
                2,
            ))
        }
        2 => {
            let word = bytes.get(at..at + 4)?;
            Some((
                u64::from(u32::from_be_bytes([word[0], word[1], word[2], word[3]]) & 0x3fff_ffff),
                4,
            ))
        }
        _ => {
            let word = bytes.get(at..at + 8)?;
            Some((
                u64::from_be_bytes([
                    word[0], word[1], word[2], word[3], word[4], word[5], word[6], word[7],
                ]) & 0x3fff_ffff_ffff_ffff,
                8,
            ))
        }
    }
}

fn quic_crypto_domain(plain: &[u8]) -> Option<String> {
    let mut crypto: Vec<(u64, &[u8])> = Vec::new();
    let mut at = 0;
    while at < plain.len() {
        let frame = plain[at];
        at += 1;
        match frame {
            0x00 | 0x01 => {}
            0x02 | 0x03 => {
                for _ in 0..2 {
                    let (_, used) = quic_varint(plain, at)?;
                    at += used;
                }
                let (ranges, used) = quic_varint(plain, at)?;
                at += used;
                let (_, used) = quic_varint(plain, at)?;
                at += used;
                for _ in 0..ranges {
                    for _ in 0..2 {
                        let (_, used) = quic_varint(plain, at)?;
                        at += used;
                    }
                }
                if frame == 0x03 {
                    for _ in 0..3 {
                        let (_, used) = quic_varint(plain, at)?;
                        at += used;
                    }
                }
            }
            0x06 => {
                let (offset, used) = quic_varint(plain, at)?;
                at += used;
                let (length, used) = quic_varint(plain, at)?;
                at += used;
                let data = plain.get(at..at + usize::try_from(length).ok()?)?;
                if offset == 0
                    && let Some(domain) = sniff_client_hello(data)
                {
                    return Some(domain);
                }
                crypto.push((offset, data));
                at += usize::try_from(length).ok()?;
            }
            0x1c => {
                for _ in 0..2 {
                    let (_, used) = quic_varint(plain, at)?;
                    at += used;
                }
                let (length, used) = quic_varint(plain, at)?;
                at += used;
                at += usize::try_from(length).ok()?;
            }
            _ => return None,
        }
    }
    if crypto.is_empty() || crypto.iter().all(|(offset, _)| *offset != 0) {
        return None;
    }
    crypto.sort_by_key(|(offset, _)| *offset);
    let mut end = 0u64;
    for (offset, data) in &crypto {
        if *offset > end {
            break;
        }
        end = end.max(offset.saturating_add(u64::try_from(data.len()).ok()?));
    }
    let mut hello = vec![0u8; usize::try_from(end).ok()?];
    for (offset, data) in crypto {
        if offset > end {
            break;
        }
        let start = usize::try_from(offset).ok()?;
        let stop = start.checked_add(data.len())?;
        hello.get_mut(start..stop)?.copy_from_slice(data);
    }
    sniff_client_hello(&hello)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tls_hello(server_name: &str) -> Vec<u8> {
        let name = server_name.as_bytes();
        let mut extensions = Vec::new();
        extensions.extend_from_slice(&[0, 0]);
        let extension_len = 2 + 1 + 2 + name.len();
        extensions.extend_from_slice(&(extension_len as u16).to_be_bytes());
        extensions.extend_from_slice(&((name.len() + 3) as u16).to_be_bytes());
        extensions.push(0);
        extensions.extend_from_slice(&(name.len() as u16).to_be_bytes());
        extensions.extend_from_slice(name);
        let mut hello = Vec::new();
        hello.extend_from_slice(&[3, 3]);
        hello.extend_from_slice(&[0u8; 32]);
        hello.push(0);
        hello.extend_from_slice(&[0, 2, 0x13, 0x01]);
        hello.extend_from_slice(&[1, 0]);
        hello.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        hello.extend_from_slice(&extensions);
        let mut handshake = vec![1];
        handshake.extend_from_slice(&(hello.len() as u32).to_be_bytes()[1..]);
        handshake.extend_from_slice(&hello);
        let mut record = vec![0x16, 3, 1];
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);
        record
    }

    fn quic_varint_bytes(value: u64) -> Vec<u8> {
        if value < 64 {
            return vec![value as u8];
        }
        let width = if value < 16_384 { 2 } else { 8 };
        let prefix = if width == 2 { 0x40 } else { 0xc0 };
        let mut out = vec![prefix | ((value >> (8 * (width - 1))) as u8 & 0x3f)];
        for shift in (0..width - 1).rev() {
            out.push((value >> (8 * shift)) as u8);
        }
        out
    }

    fn unhex(text: &str) -> Vec<u8> {
        text.as_bytes()
            .chunks(2)
            .map(|pair| {
                let hi = (pair[0] as char).to_digit(16).unwrap();
                let lo = (pair[1] as char).to_digit(16).unwrap();
                (hi * 16 + lo) as u8
            })
            .collect()
    }

    #[test]
    fn sniffed_names_obey_the_wire_name_limits() {
        assert_eq!(
            sniff_tls(&tls_hello("ok.example")).as_deref(),
            Some("ok.example")
        );
        let long = format!("{}.test", "a".repeat(300));
        assert!(sniff_tls(&tls_hello(&long)).is_none());
        assert!(sniff_tls(&tls_hello("bad/name.example")).is_none());
        assert_eq!(http_host(":443"), None);
        assert_eq!(http_host(&"a".repeat(300)), None);
        assert_eq!(http_host("ok.example:443"), Some("ok.example"));
    }

    #[test]
    fn reads_bittorrent_and_utp() {
        assert!(sniff_bittorrent(b"\x13BitTorrent protocol"));
        assert!(!sniff_bittorrent(b"GET / HTTP/1.1\r\n"));
        assert!(sniff_utp(&[
            0x41, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0
        ]));
        assert!(!sniff_utp(&[0x41; 20]));
    }

    #[test]
    fn reads_a_quic_initial_sni() {
        assert_eq!(
            sniff_quic(&mut unhex("cd0000000108f1fb7bcc78aa5e7203a8f86400421531fe825b19541876db6c55c38890cd73149d267a084afee6087304095417a3033df6a81bbb71d8512e7a3e16df1e277cae5df3182cb214b8fe982ba3fdffbaa9ffec474547d55945f0fddbeadfb0b5243890b2fa3da45169e2bd34ec04b2e29382f48d612b28432a559757504d158e9e505407a77dd34f4b60b8d3b555ee85aacd6648686802f4de25e7216b19e54c5f78e8a5963380c742d861306db4c16e4f7fc94957aa50b9578a0b61f1e406b2ad5f0cd3cd271c4d99476409797b0c3cb3efec256118912d4b7e4fd79d9cb9016b6e5eaa4f5e57b637b217755daf8968a4092bed0ed5413f5d04904b3a61e4064f9211b2629e5b52a89c7b19f37a713e41e27743ea6dfa736dfa1bb0a4b2bc8c8dc632c6ce963493a20c550e6fdb2475213665e9a85cfc394da9cec0cf41f0c8abed3fc83be5245b2b5aa5e825d29349f721d30774ef5bf965b540f3d8d98febe20956b1fc8fa047e10e7d2f921c9c6622389e02322e80621a1cf5264e245b7276966eb02932584e3f7038bd36aa908766ad3fb98344025dec18670d6db43a1c5daac00937fce7b7c7d61ff4e6efd01a2bdee0ee183108b926393df4f3d74bbcbb015f240e7e346b7d01c41111a401225ce3b095ab4623a5836169bf9599eeca79d1d2e9b2202b5960a09211e978058d6fc0484eff3e91ce4649a5e3ba15b906d334cf66e28d9ff575406e1ae1ac2febafd72870b6f5d58fc5fb949cb1f40feb7c1d9ce5e71b")).as_deref(),
            Some("www.google.com")
        );
        let mut other = *b"not quic";
        assert!(sniff_quic(&mut other).is_none());
    }

    #[test]
    fn assembles_a_client_hello_split_across_crypto_frames() {
        let record = tls_hello("split.test");
        let hello = &record[5..];
        let (first, second) = hello.split_at(10.min(hello.len()));
        let mut plain = vec![0x06];
        plain.extend(quic_varint_bytes(0));
        plain.extend(quic_varint_bytes(first.len() as u64));
        plain.extend_from_slice(first);
        plain.push(0x06);
        plain.extend(quic_varint_bytes(first.len() as u64));
        plain.extend(quic_varint_bytes(second.len() as u64));
        plain.extend_from_slice(second);
        assert_eq!(
            quic_crypto_domain(&plain).as_deref(),
            Some("split.test"),
            "a continuation frame carries the rest of the same ClientHello"
        );
    }

    #[test]
    fn a_crypto_frame_past_a_gap_does_not_hide_the_prefix() {
        let record = tls_hello("split.test");
        let hello = &record[5..];
        let (first, second) = hello.split_at(10.min(hello.len()));
        let mut plain = vec![0x06];
        plain.extend(quic_varint_bytes(0));
        plain.extend(quic_varint_bytes(first.len() as u64));
        plain.extend_from_slice(first);
        plain.push(0x06);
        plain.extend(quic_varint_bytes(first.len() as u64));
        plain.extend(quic_varint_bytes(second.len() as u64));
        plain.extend_from_slice(second);
        plain.push(0x06);
        plain.extend(quic_varint_bytes(1_000));
        plain.extend(quic_varint_bytes(1));
        plain.push(0xff);
        assert_eq!(
            quic_crypto_domain(&plain).as_deref(),
            Some("split.test"),
            "a frame after a gap is outside the contiguous prefix"
        );
    }

    /// The sniff unmasks the Initial's header where it lies and puts the mask back, so the datagram
    /// the caller forwards is the one that arrived and no packet-sized buffer is built for it.
    #[test]
    fn sniffing_a_quic_initial_leaves_the_datagram_untouched() {
        let mut packet = unhex(
            "cd0000000108f1fb7bcc78aa5e7203a8f86400421531fe825b19541876db6c55c38890cd73149d267a084afee6087304095417a3033df6a81bbb71d8512e7a3e16df1e277cae5df3182cb214b8fe982ba3fdffbaa9ffec474547d55945f0fddbeadfb0b5243890b2fa3da45169e2bd34ec04b2e29382f48d612b28432a559757504d158e9e505407a77dd34f4b60b8d3b555ee85aacd6648686802f4de25e7216b19e54c5f78e8a5963380c742d861306db4c16e4f7fc94957aa50b9578a0b61f1e406b2ad5f0cd3cd271c4d99476409797b0c3cb3efec256118912d4b7e4fd79d9cb9016b6e5eaa4f5e57b637b217755daf8968a4092bed0ed5413f5d04904b3a61e4064f9211b2629e5b52a89c7b19f37a713e41e27743ea6dfa736dfa1bb0a4b2bc8c8dc632c6ce963493a20c550e6fdb2475213665e9a85cfc394da9cec0cf41f0c8abed3fc83be5245b2b5aa5e825d29349f721d30774ef5bf965b540f3d8d98febe20956b1fc8fa047e10e7d2f921c9c6622389e02322e80621a1cf5264e245b7276966eb02932584e3f7038bd36aa908766ad3fb98344025dec18670d6db43a1c5daac00937fce7b7c7d61ff4e6efd01a2bdee0ee183108b926393df4f3d74bbcbb015f240e7e346b7d01c41111a401225ce3b095ab4623a5836169bf9599eeca79d1d2e9b2202b5960a09211e978058d6fc0484eff3e91ce4649a5e3ba15b906d334cf66e28d9ff575406e1ae1ac2febafd72870b6f5d58fc5fb949cb1f40feb7c1d9ce5e71b",
        );
        let arrived = packet.clone();
        let (found, base) = ferrox_core::alloc_count::measure(|| sniff_quic(&mut packet));
        assert_eq!(found.as_deref(), Some("www.google.com"));
        assert_eq!(packet, arrived, "the header mask is put back byte for byte");
        let mut tailed = arrived.clone();
        tailed.extend(std::iter::repeat_n(0xa5u8, 4096));
        let (found, counts) = ferrox_core::alloc_count::measure(|| sniff_quic(&mut tailed));
        assert_eq!(found.as_deref(), Some("www.google.com"));
        assert_eq!(
            &tailed[..arrived.len()],
            &arrived[..],
            "the initial leaves the buffer as it arrived"
        );
        assert_eq!(
            (counts.allocs, counts.bytes),
            (base.allocs, base.bytes),
            "the sniff's cost does not follow the datagram's size, so the packet is not copied"
        );
    }

    #[test]
    fn an_unmapped_fake_pool_address_still_overrides_on_fakedns() {
        let name = "sniff::tests::an_unmapped_fake_pool_address_still_overrides_on_fakedns";
        if !crate::conn::in_a_quiet_process(name) {
            return;
        }
        let root = crate::json::parse(
            r#"{"dns":{"servers":["fakedns"],"queryStrategy":"UseIP4"},"fakeDns":{"ipPool":"198.18.0.0/15","poolSize":32768}}"#,
        )
        .expect("root");
        crate::dnsapp::install(&root).expect("installs the pool");
        let value = crate::json::parse(
            r#"{"enabled":true,"destOverride":["fakedns+others"],"metadataOnly":false,"routeOnly":false}"#,
        )
        .expect("sniffing");
        let sniffing = parse(Some(&value)).expect("parses").expect("configured");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("binds");
        let address = listener.local_addr().expect("addr");
        let writer = std::thread::spawn(move || {
            let (mut peer, _) = listener.accept().expect("accepts");
            std::io::Write::write_all(&mut peer, b"GET / HTTP/1.1\r\nHost: unmapped.test\r\n\r\n")
                .expect("writes");
        });
        let client =
            crate::conn::Connection::from(std::net::TcpStream::connect(address).expect("connects"));
        let asked = Destination::Address("198.18.200.7:80".parse().expect("fake address"));
        let (found, _) = sniffing.inspect(&asked, Network::Tcp, &client, false);
        writer.join().expect("joins");
        let found = found.expect("the probe recovers the name");
        assert_eq!(found.domain, "unmapped.test");
        assert!(
            found.fake_ip,
            "membership in the fake pool is what marks the address fake"
        );
        assert!(
            found.override_destination,
            "an evicted reverse mapping must not lose the fakedns override"
        );
    }

    #[test]
    fn a_fake_dns_hit_reports_the_payload_protocol_and_overrides_on_fakedns() {
        let value = crate::json::parse(
            r#"{"enabled":true,"destOverride":["fakedns+others"],"metadataOnly":false,"routeOnly":false}"#,
        )
        .unwrap();
        let sniffing = parse(Some(&value)).unwrap().unwrap();
        let asked = Destination::Address("127.0.0.1:443".parse().unwrap());
        let found = sniffing.result_for(&asked, "http", "fakedns", "mapped.test".to_owned(), true);
        assert_eq!(found.protocol, "http");
        assert_eq!(found.domain, "mapped.test");
        assert!(found.fake_ip);
        assert!(
            found.override_destination,
            "the mapped IP may override on the fakedns permission"
        );
    }

    #[test]
    fn parses_the_fields_xray_names() {
        let value = crate::json::parse(
            r#"{"enabled":true,"destOverride":["tls","fakedns+others"],"domainsExcluded":["full:excluded.test"],"ipsExcluded":["127.0.0.0/8"],"metadataOnly":true,"routeOnly":true}"#,
        )
        .unwrap();
        let sniffing = parse(Some(&value)).unwrap().unwrap();
        assert!(sniffing.enabled);
        assert!(sniffing.metadata_only);
        assert!(sniffing.route_only);
        assert!(sniffing.domains_excluded.is_some());
        assert!(sniffing.ips_excluded.is_some());
    }

    #[test]
    fn exclusions_keep_the_original_destination() {
        let asked = Destination::Address("127.0.0.1:443".parse().unwrap());
        let value = crate::json::parse(
            r#"{"enabled":true,"destOverride":["http"],"domainsExcluded":["full:example.test"]}"#,
        )
        .unwrap();
        let sniffing = parse(Some(&value)).unwrap().unwrap();
        let found = sniffing
            .sniff_bytes(
                &asked,
                b"GET / HTTP/1.1\r\nHost: example.test\r\n\r\n",
                false,
                &mut Vec::new(),
            )
            .unwrap();
        assert_eq!(found.protocol, "http1");
        assert!(!found.override_destination);

        let value = crate::json::parse(
            r#"{"enabled":true,"destOverride":["http"],"ipsExcluded":["127.0.0.1/32"]}"#,
        )
        .unwrap();
        let sniffing = parse(Some(&value)).unwrap().unwrap();
        let found = sniffing
            .sniff_bytes(
                &asked,
                b"GET / HTTP/1.1\r\nHost: example.test\r\n\r\n",
                false,
                &mut Vec::new(),
            )
            .unwrap();
        assert!(!found.override_destination);
    }

    fn probe_once(sniffing: &Sniffing, request: &'static [u8]) -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("binds");
        let address = listener.local_addr().expect("addr");
        let writer = std::thread::spawn(move || {
            let (mut peer, _) = listener.accept().expect("accepts");
            std::io::Write::write_all(&mut peer, request).expect("writes");
        });
        let client =
            crate::conn::Connection::from(std::net::TcpStream::connect(address).expect("connects"));
        let asked = Destination::Address("127.0.0.1:80".parse().expect("address"));
        let (found, _) = sniffing.inspect(&asked, Network::Tcp, &client, false);
        writer.join().expect("joins");
        found.expect("sniffs").domain
    }

    /// The documented instruction count is one pre-warmed inspection: the buffer is already the
    /// worker thread's, so the row prices one probe rather than a probe and its warm-up.
    #[test]
    fn a_warm_probe_costs_the_documented_instructions() {
        let value = crate::json::parse(r#"{"enabled":true,"destOverride":["http"]}"#).unwrap();
        let sniffing = parse(Some(&value)).unwrap().unwrap();
        PROBE.with(|probe| probe.borrow_mut().resize(SNIFF_LIMIT, 0));

        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("binds");
        let address = listener.local_addr().expect("addr");
        let writer = std::thread::spawn(move || {
            let (mut peer, _) = listener.accept().expect("accepts");
            std::io::Write::write_all(&mut peer, b"GET / HTTP/1.1\r\nHost: warm.test\r\n\r\n")
                .expect("writes");
        });
        let client =
            crate::conn::Connection::from(std::net::TcpStream::connect(address).expect("connects"));
        writer.join().expect("joins");
        let asked = Destination::Address("127.0.0.1:80".parse().expect("address"));
        let (found, counts) = ferrox_core::alloc_count::measure(|| {
            let found = sniffing
                .inspect(&asked, Network::Tcp, &client, false)
                .0
                .expect("sniffs");
            found.domain
        });
        assert_eq!(found, "warm.test");
        assert!(
            counts.allocs <= 1,
            "a warm probe allocates the domain and nothing else: {counts:?}"
        );
    }

    #[test]
    fn the_probe_buffer_is_the_worker_threads_not_the_flows() {
        let value = crate::json::parse(r#"{"enabled":true,"destOverride":["http"]}"#).unwrap();
        let sniffing = parse(Some(&value)).unwrap().unwrap();
        assert_eq!(
            probe_once(&sniffing, b"GET / HTTP/1.1\r\nHost: one.test\r\n\r\n"),
            "one.test"
        );
        let (base, capacity) = PROBE.with(|probe| {
            let probe = probe.borrow();
            (probe.as_ptr(), probe.capacity())
        });
        assert_eq!(capacity, SNIFF_LIMIT);

        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("binds");
        let address = listener.local_addr().expect("addr");
        let writer = std::thread::spawn(move || {
            let (mut peer, _) = listener.accept().expect("accepts");
            std::io::Write::write_all(&mut peer, b"GET / HTTP/1.1\r\nHost: two.test\r\n\r\n")
                .expect("writes");
        });
        let client =
            crate::conn::Connection::from(std::net::TcpStream::connect(address).expect("connects"));
        let asked = Destination::Address("127.0.0.1:80".parse().expect("address"));
        let (found, counts) = ferrox_core::alloc_count::measure(|| {
            let found = sniffing
                .inspect(&asked, Network::Tcp, &client, false)
                .0
                .expect("sniffs");
            found.domain
        });
        writer.join().expect("joins");
        assert_eq!(found, "two.test");
        assert_eq!(counts.zeroed, 0, "the probe buffer is not zeroed again");
        assert!(
            counts.allocs <= 1,
            "only the domain is allocated, not the buffer: {counts:?}"
        );
        PROBE.with(|probe| {
            let probe = probe.borrow();
            assert_eq!(probe.as_ptr(), base, "the same buffer, on the same thread");
            assert_eq!(probe.capacity(), capacity, "and it did not grow");
        });
    }

    #[test]
    fn reads_http_host_and_tls_sni() {
        assert_eq!(
            sniff_http(b"GET / HTTP/1.1\r\nHost: Example.Test\r\n\r\n", None).unwrap(),
            ("http1", "example.test".to_owned())
        );
        assert_eq!(
            sniff_http(b"GET / HTTP/1.1\r\nHost: Example.Test:8443\r\n\r\n", None).unwrap(),
            ("http1", "example.test".to_owned())
        );
        assert_eq!(
            sniff_http(b"GET / HTTP/1.1\r\nHost: [::1]:8443\r\n\r\n", None).unwrap(),
            ("http1", "::1".to_owned())
        );
        assert_eq!(
            sniff_tls(&tls_hello("example.test")).unwrap(),
            "example.test"
        );
        assert!(sniff_tls(&tls_hello("example.test")[..20]).is_none());
    }

    #[test]
    fn a_client_hello_split_across_records_is_reassembled() {
        let single = tls_hello("split.test");
        let handshake = &single[5..];
        let cut = handshake.len() / 2;
        let mut records = vec![0x16, 3, 1];
        records.extend_from_slice(&(cut as u16).to_be_bytes());
        records.extend_from_slice(&handshake[..cut]);
        records.extend_from_slice(&[0x16, 3, 3]);
        let rest = &handshake[cut..];
        records.extend_from_slice(&(rest.len() as u16).to_be_bytes());
        records.extend_from_slice(rest);
        assert_eq!(sniff_tls(&records).unwrap(), "split.test");
    }

    /// A byte landing just before the sniff deadline must not buy a full extra socket timeout: each peek is armed with only the time remaining.
    #[test]
    fn a_probe_ends_at_its_deadline_not_one_timeout_later() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("binds");
        let address = listener.local_addr().expect("addr");
        let writer = std::thread::spawn(move || {
            let (mut peer, _) = listener.accept().expect("accepts");
            std::thread::sleep(Duration::from_millis(180));
            let _ = std::io::Write::write_all(&mut peer, b"G");
            std::thread::sleep(Duration::from_secs(2));
        });
        let client =
            crate::conn::Connection::from(std::net::TcpStream::connect(address).expect("connects"));
        let sniffing = Sniffing {
            enabled: true,
            protocols: Vec::new(),
            domains_excluded: None,
            ips_excluded: None,
            metadata_only: false,
            route_only: false,
        };
        let mut buffer = vec![0u8; SNIFF_LIMIT];
        let started = Instant::now();
        let (found, _) = sniffing.probe_tcp(
            &Destination::Address("192.0.2.1:80".parse().expect("parses")),
            &client,
            false,
            &mut buffer,
        );
        assert!(found.is_none());
        assert!(
            started.elapsed() < Duration::from_millis(350),
            "the probe ended at its deadline, not a full timeout later: {:?}",
            started.elapsed()
        );
        writer.join().expect("joins");
    }

    #[test]
    fn a_probe_restores_the_timeout_it_found() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("binds");
        let address = listener.local_addr().expect("addr");
        let stream = std::net::TcpStream::connect(address).expect("connects");
        let (server, _) = listener.accept().expect("accepts");
        drop(server);
        let client = crate::conn::Connection::Tcp(stream);
        let five = Duration::from_secs(5);
        client.set_read_timeout(Some(five)).expect("sets");
        let sniffing = Sniffing {
            enabled: true,
            protocols: Vec::new(),
            domains_excluded: None,
            ips_excluded: None,
            metadata_only: false,
            route_only: false,
        };
        let mut buffer = vec![0u8; SNIFF_LIMIT];
        let _ = sniffing.probe_tcp(
            &Destination::Address("192.0.2.1:80".parse().expect("parses")),
            &client,
            false,
            &mut buffer,
        );
        assert_eq!(
            client.read_timeout().expect("reads"),
            Some(five),
            "the probe puts the caller's timeout back"
        );
    }

    #[test]
    fn an_incomplete_http_head_publishes_no_attributes() {
        let head = b"GET / HTTP/1.1\r\nHost: example.test\r\n";
        let mut attrs = Vec::new();
        assert!(sniff_http(head, Some(&mut attrs)).is_none());
        assert!(attrs.is_empty(), "a partial head left {attrs:?}");
        assert!(
            sniff_http(head, None).is_some(),
            "the host is still sniffed when attributes are not collected"
        );
    }

    #[test]
    fn duplicate_host_headers_fail_closed_in_both_modes() {
        let head = b"GET / HTTP/1.1\r\nHost: a.test\r\nHost: b.test\r\n\r\n";
        assert_eq!(sniff_http(head, None), None);
        let mut attrs = Vec::new();
        assert_eq!(sniff_http(head, Some(&mut attrs)), None);
        assert!(attrs.is_empty(), "attributes are cleared on the duplicate");
    }

    #[test]
    fn a_bracketed_host_with_trailing_junk_is_not_a_sniffed_name() {
        assert_eq!(
            sniff_http(b"GET / HTTP/1.1\r\nHost: [::1]@evil.test:443\r\n\r\n", None),
            None
        );
        assert_eq!(
            sniff_http(b"GET / HTTP/1.1\r\nHost: [::1]:999999\r\n\r\n", None),
            None
        );
        assert_eq!(
            sniff_http(b"GET / HTTP/1.1\r\nHost: [not-an-ip]\r\n\r\n", None),
            None
        );
        assert_eq!(
            sniff_http(b"GET / HTTP/1.1\r\nHost: [::1]:8443\r\n\r\n", None),
            Some(("http1", "::1".to_owned()))
        );
    }

    #[test]
    fn a_utp_header_that_announces_an_extension_needs_it() {
        let mut packet = [0u8; 20];
        packet[0] = 0x41;
        packet[1] = 1;
        assert!(!sniff_utp(&packet));
        packet[1] = 0;
        assert!(sniff_utp(&packet));
        let mut payload = packet.to_vec();
        payload.extend_from_slice(&[1, 2, 3]);
        assert!(!sniff_utp(&payload), "a ST_SYN ends at its extensions");
        let mut missing = packet.to_vec();
        missing[1] = 1;
        missing.push(0);
        assert!(
            !sniff_utp(&missing),
            "the announced extension header is short"
        );
    }

    fn sniff_http_staged(
        bytes: &[u8],
        attrs: Option<&mut Vec<(String, String)>>,
    ) -> Option<(&'static str, String)> {
        let end = ferrox_core::foxy::octet_in(bytes, 0, b'\n')?;
        let first = &bytes[..end];
        let method = first.split(|byte| *byte == b' ').next()?;
        if ![
            b"GET".as_slice(),
            b"POST",
            b"HEAD",
            b"PUT",
            b"DELETE",
            b"OPTIONS",
            b"CONNECT",
        ]
        .iter()
        .any(|name| method.eq_ignore_ascii_case(name))
        {
            return None;
        }
        let want_attrs = attrs.is_some();
        let mut staged = Vec::new();
        let mut host = None;
        let mut complete = false;
        let mut at = end + 1;
        while at < bytes.len() {
            let Some(line_end) = ferrox_core::foxy::octet_in(bytes, at, b'\n') else {
                break;
            };
            let line = &bytes[at..line_end];
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if line.is_empty() {
                complete = true;
                break;
            }
            if let Some(colon) = ferrox_core::foxy::octet_in(line, 0, b':') {
                let name = line[..colon].trim_ascii();
                let value = std::str::from_utf8(&line[colon + 1..]).ok().map(str::trim);
                if let (Ok(name), Some(value)) = (std::str::from_utf8(name), value) {
                    if want_attrs {
                        set_attr_linear(&mut staged, name, value);
                    }
                    if name.eq_ignore_ascii_case("host") {
                        host = Some(("http1", http_host(value)?.to_ascii_lowercase()));
                    }
                } else if name.eq_ignore_ascii_case(b"host") {
                    return None;
                }
            }
            at = line_end + 1;
        }
        if want_attrs && !complete {
            return None;
        }
        if let Some(attrs) = attrs {
            attrs.clear();
            attrs.extend(staged);
            let mut parts = first.split(|byte| *byte == b' ');
            if let (Some(method), Some(path), Some(_), None) =
                (parts.next(), parts.next(), parts.next(), parts.next())
                && let (Ok(method), Ok(path)) =
                    (std::str::from_utf8(method), std::str::from_utf8(path))
            {
                attrs.push((":method".to_owned(), method.to_owned()));
                attrs.push((":path".to_owned(), path.to_owned()));
            }
        }
        host
    }

    fn http_head(width: usize) -> Vec<u8> {
        let mut head = b"GET /asset HTTP/1.1\r\nHost: edge.test\r\n".to_vec();
        for index in 0..width {
            head.extend_from_slice(format!("X-Header-{index:02}: value-{index:02}\r\n").as_bytes());
        }
        head.extend_from_slice(b"\r\n");
        head
    }

    #[inline(never)]
    fn http_attrs_fast(head: &[u8], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let mut attrs = Vec::new();
            let host = sniff_http(std::hint::black_box(head), Some(&mut attrs));
            total = total.wrapping_add(host.map_or(0, |(_, host)| host.len()) + attrs.len());
        }
        total
    }

    #[inline(never)]
    fn http_attrs_staged(head: &[u8], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let mut attrs = Vec::new();
            let host = sniff_http_staged(std::hint::black_box(head), Some(&mut attrs));
            total = total.wrapping_add(host.map_or(0, |(_, host)| host.len()) + attrs.len());
        }
        total
    }

    #[test]
    fn a_host_with_request_line_bytes_is_not_a_sniffed_name() {
        for head in [
            "GET / HTTP/1.1\r\nHost: a b:443\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: user@evil.test:443\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: a\tb:443\r\n\r\n",
        ] {
            assert!(
                sniff_http(head.as_bytes(), None).is_none(),
                "host in {head:?} must not become a dial name"
            );
        }
        assert_eq!(
            sniff_http(b"GET / HTTP/1.1\r\nHost: edge.test:443\r\n\r\n", None),
            Some(("http1", "edge.test".to_owned()))
        );
    }

    #[test]
    fn a_head_with_thousands_of_headers_collects_a_bounded_attribute_set() {
        let head = http_head(6000);
        let mut attrs = Vec::new();
        let host = sniff_http(&head, Some(&mut attrs));
        assert_eq!(host, Some(("http1", "edge.test".to_owned())));
        assert!(
            attrs.len() <= 130,
            "attribute collection is capped, {} entries collected",
            attrs.len()
        );
    }

    #[test]
    fn the_http_head_fills_the_callers_attributes() {
        let head = http_head(48);
        let mut fast = Vec::new();
        let mut staged = Vec::new();
        assert_eq!(
            sniff_http(&head, Some(&mut fast)),
            sniff_http_staged(&head, Some(&mut staged))
        );
        assert_eq!(fast, staged);
        assert_eq!(http_attrs_fast(&head, 4), http_attrs_staged(&head, 4));
        let repeated =
            b"GET / HTTP/1.1\r\nX-Same: first\r\nX-Same: last\r\nHost: edge.test\r\n\r\n";
        let mut filtered = Vec::new();
        let mut scanned = Vec::new();
        assert_eq!(
            sniff_http(repeated, Some(&mut filtered)),
            sniff_http_staged(repeated, Some(&mut scanned))
        );
        assert_eq!(filtered, scanned);
        assert!(
            filtered
                .iter()
                .any(|(name, value)| name == "X-Same" && value == "last"),
            "a later line still wins"
        );
    }

    #[inline(never)]
    fn quic_varint_fast(bytes: &[u8], at: usize, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(
                quic_varint(std::hint::black_box(bytes), std::hint::black_box(at))
                    .map_or(0, |(value, used)| value as usize + used),
            );
        }
        total
    }

    #[inline(never)]
    fn quic_varint_old(bytes: &[u8], at: usize, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let bytes = std::hint::black_box(bytes);
            let at = std::hint::black_box(at);
            let Some(first) = bytes.get(at) else {
                continue;
            };
            let length = 1usize << (first >> 6);
            if at + length > bytes.len() {
                continue;
            }
            let mut value = u64::from(first & 0x3f);
            for byte in &bytes[at + 1..at + length] {
                value = (value << 8) | u64::from(*byte);
            }
            total = total.wrapping_add(value as usize + length);
        }
        total
    }

    #[test]
    fn the_quic_varint_costs_one_read_per_width() {
        for (bytes, want) in [
            (vec![0x05], Some((5, 1))),
            (vec![0x7f, 0xff], Some((0x3fff, 2))),
            (vec![0xbf, 0xff, 0xff, 0xff], Some((0x3fff_ffff, 4))),
            (
                vec![0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
                Some((0x3fff_ffff_ffff_ffff, 8)),
            ),
            (vec![0x40], None),
            (vec![0x7f], None),
        ] {
            assert_eq!(quic_varint(&bytes, 0), want, "{bytes:?}");
            if let Some((_, used)) = want {
                assert_eq!(
                    quic_varint_old(&bytes, 0, 1),
                    want.map_or(0, |(value, _)| value as usize + used)
                );
            }
        }
        let bytes = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
        assert_eq!(
            quic_varint_fast(&bytes, 0, 8),
            quic_varint_old(&bytes, 0, 8)
        );
        assert_eq!(quic_varint(&bytes, 8), None);
    }
    fn hkdf_label_old(secret: &[u8], label: &str, length: usize) -> Option<Vec<u8>> {
        let mut info = Vec::with_capacity(2 + 1 + 6 + label.len() + 1);
        info.extend_from_slice(&u16::try_from(length).ok()?.to_be_bytes());
        info.push(u8::try_from(6 + label.len()).ok()?);
        info.extend_from_slice(b"tls13 ");
        info.extend_from_slice(label.as_bytes());
        info.push(0);
        let mut out = vec![0u8; length];
        Hkdf::<Sha256>::from_prk(secret)
            .ok()?
            .expand(&info, &mut out)
            .ok()?;
        Some(out)
    }

    #[inline(never)]
    fn hkdf_new(secret: &[u8], prefix: &str, suffix: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(
                hkdf_label(
                    std::hint::black_box(secret),
                    std::hint::black_box(prefix),
                    std::hint::black_box(suffix),
                    16,
                )
                .map_or(0, |label| label.len()),
            );
        }
        total
    }

    #[inline(never)]
    fn hkdf_old(secret: &[u8], prefix: &str, suffix: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let label = format!(
                "{}{}",
                std::hint::black_box(prefix),
                std::hint::black_box(suffix)
            );
            total = total.wrapping_add(
                hkdf_label_old(std::hint::black_box(secret), &label, 16)
                    .map_or(0, |label| label.len()),
            );
        }
        total
    }

    #[test]
    fn the_hkdf_label_costs_no_formatted_string() {
        let secret = [7u8; 32];
        for (prefix, suffix) in [("client in", ""), ("quic", " hp"), ("quic", " key")] {
            assert_eq!(
                hkdf_label(&secret, prefix, suffix, 16),
                hkdf_label_old(&secret, &format!("{prefix}{suffix}"), 16)
            );
        }
        assert_eq!(
            hkdf_new(&secret, "quic", " hp", 8),
            hkdf_old(&secret, "quic", " hp", 8)
        );
    }

    fn protocol_old(name: &str) -> Option<&'static str> {
        Some(match name.to_ascii_lowercase().as_str() {
            "http" => "http",
            "tls" | "https" | "ssl" => "tls",
            "quic" => "quic",
            "bittorrent" => "bittorrent",
            "fakedns" | "fakedns+others" => "fakedns",
            _ => return None,
        })
    }

    fn protocol_fast(name: &str) -> Option<&'static str> {
        protocol_named(name).map(|protocol| match protocol {
            Protocol::Http => "http",
            Protocol::Tls => "tls",
            Protocol::Quic => "quic",
            Protocol::Bittorrent => "bittorrent",
            Protocol::FakeDns => "fakedns",
        })
    }

    #[inline(never)]
    fn protocol_fast_probe(rounds: usize) -> usize {
        let names = [
            "HTTP",
            "Tls",
            "https",
            "SSL",
            "Quic",
            "BitTorrent",
            "fakeDNS",
        ];
        let mut total = 0usize;
        for _ in 0..rounds {
            for name in std::hint::black_box(names) {
                total += protocol_fast(name).map_or(0, str::len);
            }
        }
        total
    }

    #[inline(never)]
    fn protocol_old_probe(rounds: usize) -> usize {
        let names = [
            "HTTP",
            "Tls",
            "https",
            "SSL",
            "Quic",
            "BitTorrent",
            "fakeDNS",
        ];
        let mut total = 0usize;
        for _ in 0..rounds {
            for name in std::hint::black_box(names) {
                total += protocol_old(name).map_or(0, str::len);
            }
        }
        total
    }

    #[test]
    fn the_dest_override_costs_no_lowercase() {
        for name in [
            "HTTP",
            "tLs",
            "https",
            "SSL",
            "QUIC",
            "BitTorrent",
            "fakeDNS",
            "nope",
        ] {
            assert_eq!(protocol_fast(name), protocol_old(name));
        }
        assert_eq!(protocol_fast_probe(8), protocol_old_probe(8));
    }
}
