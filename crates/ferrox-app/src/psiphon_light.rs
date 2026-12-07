//! The reference's `LightProxy` lane: a pinned TLS proxy that carries a
//! destination without an SSH tunnel, framed by a CBOR header and initial
//! padding so the first records look like ordinary browser traffic.

use std::fmt::Write as _;

use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ferrox_core::tls::{TlsConfig, TlsProvider as _};

use crate::psiphon_broker::{Value, decode, encode};

const PROTOCOL: &str = "TLS";
const VERSION: u8 = 0x01;
const STOP_PADDING: u16 = 0xffff;
const PADDING_MIN: usize = 900;
const PADDING_MAX: usize = 1400;
const MAX_RECORD: usize = 16 * 1024;
const POLL: Duration = Duration::from_millis(50);
const IO_TIMEOUT: Duration = Duration::from_secs(1);
const DRAIN: Duration = Duration::from_secs(30);
const BUFFER: usize = 16 * 1024;
const FAILURE_COOLDOWN: Duration = Duration::from_secs(5);

/// The configuration of one `LightProxy` client.
#[derive(Clone, Debug)]
pub(crate) struct Config {
    pub(crate) entry: String,
    pub(crate) tracker: i64,
    pub(crate) sponsor: String,
    pub(crate) platform: String,
    pub(crate) build_rev: String,
    pub(crate) device_region: Option<String>,
    pub(crate) session_id: String,
    pub(crate) network_type: String,
    pub(crate) recommended_probability: f64,
    pub(crate) custom_probability: f64,
    pub(crate) custom_hostnames: Vec<String>,
    pub(crate) inactive: Duration,
    pub(crate) dial_timeout: Duration,
    pub(crate) test_fetch_address: Option<String>,
    pub(crate) tls_shape: crate::psiphon_ssh::TlsShape,
}

#[derive(Clone, Debug)]
struct ProxyEntry {
    dial_ipv4: SocketAddr,
    dial_ipv6: Option<SocketAddr>,
    recommended_sni: String,
    recommended_sni_regex: String,
    obfuscation_key: Vec<u8>,
    verify_pin: Vec<u8>,
    verify_server_name: String,
}

/// One configured proxy; concurrent dials share its counters and replay slot.
pub(crate) struct Client {
    config: Config,
    entry: ProxyEntry,
    sponsor: Vec<u8>,
    platform: u8,
    build_rev: Vec<u8>,
    session_id: Vec<u8>,
    network: u8,
    connection: AtomicI64,
    dial_state: Mutex<DialState>,
}

#[derive(Default)]
struct DialState {
    replay: Option<String>,
    failed_until: Option<Instant>,
}

/// The passthrough value rides only on a shaped hello; a stock draw falls back to the shaped default.
fn shaped_fallback(fingerprint: ferrox_core::tls::Fingerprint) -> ferrox_core::tls::Fingerprint {
    if fingerprint.is_shaped() {
        fingerprint
    } else {
        ferrox_core::tls::Fingerprint::default()
    }
}

/// A dial socket that re-arms its timeouts from the establishment deadline before every operation.
struct EstablishmentTcp {
    io: TcpStream,
    deadline: Instant,
    active: Arc<AtomicBool>,
}

impl EstablishmentTcp {
    fn new(io: TcpStream, deadline: Instant) -> Self {
        Self {
            io,
            deadline,
            active: Arc::new(AtomicBool::new(true)),
        }
    }

    fn arm(&self) -> io::Result<()> {
        if !self.active.load(Ordering::Acquire) {
            return Ok(());
        }
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "psiphon light: establishment deadline expired",
            ));
        }
        self.io
            .set_read_timeout(Some(left))
            .and_then(|()| self.io.set_write_timeout(Some(left)))
    }

    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.active.store(false, Ordering::Release);
        self.io.set_read_timeout(timeout)
    }

    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.active.store(false, Ordering::Release);
        self.io.set_write_timeout(timeout)
    }
}

impl Read for EstablishmentTcp {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.arm()?;
        self.io.read(buffer)
    }
}

impl Write for EstablishmentTcp {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.arm()?;
        self.io.write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.io.flush()
    }
}

impl ferrox_core::tls::RecordAlignment for EstablishmentTcp {}

impl Client {
    /// Decode and validate the signed entry once, so a bad entry is one line at startup.
    pub(crate) fn new(config: Config) -> Result<Self, String> {
        let encoded = ferrox_core::b64::decode(config.entry.trim().as_bytes())
            .ok_or_else(|| "psiphon light: LightProxyEntry is not base64".to_owned())?;
        let entry = decode_entry(&encoded)?;
        let sponsor = crate::psiphon::hex_decode(&config.sponsor)
            .ok_or_else(|| "psiphon light: SponsorId is not hex".to_owned())?;
        let build_rev = crate::psiphon::hex_decode(&config.build_rev)
            .ok_or_else(|| "psiphon light: ClientBuildRev is not hex".to_owned())?;
        let session_id = crate::psiphon::hex_decode(&config.session_id)
            .ok_or_else(|| "psiphon light: SessionID is not hex".to_owned())?;
        Ok(Self {
            platform: encode_platform(&config.platform),
            network: encode_network(&config.network_type),
            sponsor,
            build_rev,
            session_id,
            config,
            entry,
            connection: AtomicI64::new(0),
            dial_state: Mutex::new(DialState::default()),
        })
    }

    /// The tunnel liveness threshold the reference applies before falling back.
    pub(crate) fn inactive(&self) -> Duration {
        self.config.inactive
    }

    /// In test-fetch mode only that address is routed through the proxy.
    pub(crate) fn routes(&self, host: &str, port: u16) -> bool {
        match self.config.test_fetch_address.as_deref() {
            Some(address) => normalize_destination(host, port).is_ok_and(|target| {
                normalize_configured_address(address).is_some_and(|configured| configured == target)
            }),
            None => true,
        }
    }

    /// Dial the destination through the proxy and return the loopback socket the
    /// existing direct relay copies to and from.
    pub(crate) fn dial(
        &self,
        host: &str,
        port: u16,
        proxy: Option<&crate::psiphon_ssh::Proxy>,
    ) -> Result<TcpStream, String> {
        if lock(&self.dial_state)
            .failed_until
            .is_some_and(|until| Instant::now() < until)
        {
            return Err("psiphon light: cooling down after a failed dial".to_owned());
        }
        let result = self.dial_once(host, port, proxy);
        {
            let mut state = lock(&self.dial_state);
            if let Ok((_, sni)) = &result {
                state.replay = Some(sni.clone());
                state.failed_until = None;
            } else {
                state.replay = None;
                state.failed_until = Some(Instant::now() + FAILURE_COOLDOWN);
            }
        }
        result.map(|(stream, _)| stream)
    }

    /// The dial body, after the failure cooldown check.
    fn dial_once(
        &self,
        host: &str,
        port: u16,
        proxy: Option<&crate::psiphon_ssh::Proxy>,
    ) -> Result<(TcpStream, String), String> {
        let destination = normalize_destination(host, port)?;
        let connection = self.connection.fetch_add(1, Ordering::Relaxed) + 1;
        let started = Instant::now();
        let (tcp, ipv6) = self.tcp_connect(proxy)?;
        let tcp_duration = started.elapsed();
        let _ = tcp.set_nodelay(true);
        let deadline = started + self.config.dial_timeout;
        let tcp = EstablishmentTcp::new(tcp, deadline);

        let passthrough =
            crate::psiphon_ssh::tls_passthrough(&crate::psiphon::hex(&self.entry.obfuscation_key))?;
        let sni = self.select_sni();
        let tls = TlsConfig {
            server_name: sni.clone(),
            insecure: true,
            fingerprint: Some(shaped_fallback(
                self.config.tls_shape.fingerprint(false, None),
            )),
            client_random: Some(passthrough),
            ..TlsConfig::default()
        };
        let tls_started = Instant::now();
        let mut session = ferrox_core::tls::connect(&tls, tcp)
            .map_err(|error| format!("psiphon light TLS: {error}"))?;
        session
            .handshake()
            .map_err(|error| format!("psiphon light TLS handshake: {error}"))?;
        let tls_duration = tls_started.elapsed();
        let leaf = session
            .peer_leaf()
            .ok_or_else(|| "psiphon light: the proxy presented no certificate".to_owned())?;
        let digest = ferrox_core::foxy::pin::digest(leaf)
            .ok_or_else(|| "psiphon light: the proxy certificate has no key".to_owned())?;
        if digest.as_slice() != self.entry.verify_pin.as_slice() {
            return Err("psiphon light: the proxy certificate pin does not match".to_owned());
        }
        if !self.entry.verify_server_name.is_empty()
            && !verify_name(leaf, &self.entry.verify_server_name)
        {
            return Err(format!(
                "psiphon light: the proxy certificate does not name {}",
                self.entry.verify_server_name
            ));
        }
        let _ = session.get_ref().set_read_timeout(Some(POLL));
        let _ = session.get_ref().set_write_timeout(Some(IO_TIMEOUT));

        let header = self.header(connection, &destination, tcp_duration, tls_duration)?;
        let stream = LightStream::new(session, header);
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err("psiphon light: dial deadline expired".to_owned());
        }
        let local = loopback(stream, remaining)?;
        let _ = ipv6;
        Ok((local, sni))
    }

    /// Dial the proxy, racing the v4 and v6 addresses when both are configured.
    fn tcp_connect(
        &self,
        proxy: Option<&crate::psiphon_ssh::Proxy>,
    ) -> Result<(TcpStream, bool), String> {
        if let Some(ipv6) = self.entry.dial_ipv6 {
            let done = Arc::new(AtomicBool::new(false));
            let (sender, receiver) = std::sync::mpsc::channel();
            for (address, is_ipv6) in [(self.entry.dial_ipv4, false), (ipv6, true)] {
                let sender = sender.clone();
                let done = Arc::clone(&done);
                let proxy = proxy.cloned();
                let timeout = self.config.dial_timeout;
                let _ = crate::psiphon::dial_thread("psiphon-light-dial").spawn(move || {
                    let result = connect_one(address, proxy.as_ref(), timeout);
                    if done.load(Ordering::Acquire) {
                        return;
                    }
                    if result.is_ok() {
                        done.store(true, Ordering::Release);
                    }
                    let _ = sender.send((result, is_ipv6));
                });
            }
            drop(sender);
            let mut last = "psiphon light: no address answered".to_owned();
            for _ in 0..2 {
                match receiver.recv_timeout(self.config.dial_timeout + Duration::from_millis(100)) {
                    Ok((Ok(stream), is_ipv6)) => {
                        done.store(true, Ordering::Release);
                        return Ok((stream, is_ipv6));
                    }
                    Ok((Err(error), _)) => last = error,
                    Err(_) => break,
                }
            }
            return Err(last);
        }
        connect_one(self.entry.dial_ipv4, proxy, self.config.dial_timeout)
            .map(|stream| (stream, false))
    }

    /// Draw the cover name, reusing the name a successful dial remembered.
    fn select_sni(&self) -> String {
        if let Some(replay) = lock(&self.dial_state).replay.clone() {
            return replay;
        }
        let has_recommended =
            !self.entry.recommended_sni_regex.is_empty() || !self.entry.recommended_sni.is_empty();
        if has_recommended && coin(self.config.recommended_probability) {
            if !self.entry.recommended_sni_regex.is_empty() {
                return crate::psiphon_ssh::random_hostname(&self.entry.recommended_sni_regex)
                    .unwrap_or_else(fallback_hostname);
            }
            return self.entry.recommended_sni.clone();
        }
        if coin(self.config.custom_probability) && !self.config.custom_hostnames.is_empty() {
            let draw = usize::from(u16::from_be_bytes(crate::psiphon_ssh::dial_random::<2>()));
            let index = draw % self.config.custom_hostnames.len();
            if let Some(name) =
                crate::psiphon_ssh::random_hostname(&self.config.custom_hostnames[index])
            {
                return name;
            }
        }
        fallback_hostname()
    }

    /// Build the versioned CBOR header the first write carries.
    fn header(
        &self,
        connection: i64,
        destination: &str,
        tcp_duration: Duration,
        tls_duration: Duration,
    ) -> Result<Vec<u8>, String> {
        let mut fields = Vec::with_capacity(12);
        if !self.sponsor.is_empty() {
            fields.push((Value::UInt(1), Value::Bytes(self.sponsor.clone())));
        }
        if self.platform != 0 {
            fields.push((Value::UInt(2), Value::UInt(u64::from(self.platform))));
        }
        if !self.build_rev.is_empty() {
            fields.push((Value::UInt(3), Value::Bytes(self.build_rev.clone())));
        }
        if let Some(region) = self.config.device_region.as_deref() {
            let region: String = region.chars().take(2).collect();
            if !region.is_empty() {
                fields.push((Value::UInt(4), Value::Text(region)));
            }
        }
        if !self.session_id.is_empty() {
            fields.push((Value::UInt(5), Value::Bytes(self.session_id.clone())));
        }
        if self.config.tracker != 0 {
            fields.push((Value::UInt(6), Value::Int(self.config.tracker)));
        }
        if self.network != 0 {
            fields.push((Value::UInt(7), Value::UInt(u64::from(self.network))));
        }
        if connection != 0 {
            fields.push((Value::UInt(8), Value::Int(connection)));
        }
        fields.push((Value::UInt(9), Value::Text(destination.to_owned())));
        let tcp_nanos = i64::try_from(tcp_duration.as_nanos()).unwrap_or(i64::MAX);
        if tcp_nanos != 0 {
            fields.push((Value::UInt(11), Value::Int(tcp_nanos)));
        }
        let tls_nanos = i64::try_from(tls_duration.as_nanos()).unwrap_or(i64::MAX);
        if tls_nanos != 0 {
            fields.push((Value::UInt(12), Value::Int(tls_nanos)));
        }
        let cbor = encode(&Value::Map(fields));
        let size = u16::try_from(cbor.len())
            .map_err(|_| "psiphon light: header exceeds 65535 bytes".to_owned())?;
        let mut wire = Vec::with_capacity(3 + cbor.len());
        wire.push(VERSION);
        wire.extend_from_slice(&size.to_be_bytes());
        wire.extend_from_slice(&cbor);
        Ok(wire)
    }
}

/// Decode the signed entry's proxy fields and TLS pin.
fn decode_entry(encoded: &[u8]) -> Result<ProxyEntry, String> {
    let (value, used) =
        decode(encoded).ok_or_else(|| "psiphon light: LightProxyEntry is not CBOR".to_owned())?;
    if used != encoded.len() {
        return Err("psiphon light: LightProxyEntry has trailing bytes".to_owned());
    }
    let entry = value
        .get(2)
        .ok_or_else(|| "psiphon light: LightProxyEntry has no proxy entry".to_owned())?;
    let protocol = entry.get(1).and_then(Value::text).unwrap_or_default();
    if protocol != PROTOCOL {
        return Err(format!(
            "psiphon light: proxy protocol {protocol:?} is not {PROTOCOL}"
        ));
    }
    let dial_ipv4 = parse_address(
        entry.get(2).and_then(Value::text).unwrap_or_default(),
        false,
    )?;
    let dial_ipv6 = match entry.get(7).and_then(Value::text).unwrap_or_default() {
        "" => None,
        text => Some(parse_address(text, true)?),
    };
    let obfuscation_key = entry
        .get(4)
        .and_then(Value::bytes)
        .filter(|key| !key.is_empty())
        .ok_or_else(|| "psiphon light: proxy entry has no obfuscation key".to_owned())?
        .to_vec();
    let verify_pin = entry
        .get(5)
        .and_then(Value::bytes)
        .filter(|pin| !pin.is_empty())
        .ok_or_else(|| "psiphon light: proxy entry has no verify pin".to_owned())?
        .to_vec();
    Ok(ProxyEntry {
        dial_ipv4,
        dial_ipv6,
        recommended_sni: entry
            .get(3)
            .and_then(Value::text)
            .unwrap_or_default()
            .to_owned(),
        recommended_sni_regex: entry
            .get(8)
            .and_then(Value::text)
            .unwrap_or_default()
            .to_owned(),
        obfuscation_key,
        verify_pin,
        verify_server_name: entry
            .get(6)
            .and_then(Value::text)
            .unwrap_or_default()
            .to_owned(),
    })
}

/// The reference's pins-only verifier still checks `VerifyServerName` against
/// the leaf's SANs, then its CN; dates are not checked.
fn verify_name(leaf: &[u8], expected: &str) -> bool {
    let mut names = Vec::new();
    let mut san_present = false;
    collect_names(leaf, &mut san_present, &mut names);
    if names.is_empty() {
        if san_present {
            return false;
        }
        let mut common_name = None;
        collect_subject_common_name(leaf, &mut common_name);
        common_name.is_some_and(|name| matches_name(&name, expected))
    } else {
        names.iter().any(|name| matches_name(name, expected))
    }
}

/// Collect every DNS name in the certificate's subjectAltName extension, if it has one.
fn collect_names(der: &[u8], san_present: &mut bool, out: &mut Vec<String>) {
    let Some((0x30, certificate, _)) = element(der, 0) else {
        return;
    };
    let Some((0x30, tbs, tbs_end)) = element(der, certificate) else {
        return;
    };
    let mut at = tbs;
    while at < tbs_end {
        let Some((tag, body, next)) = element(der, at) else {
            return;
        };
        if tag == 0xa3 {
            let Some((0x30, seq, seq_end)) = element(der, body) else {
                return;
            };
            let mut at = seq;
            while at < seq_end {
                let Some((0x30, extension, extension_end)) = element(der, at) else {
                    return;
                };
                if let Some((0x06, oid, oid_end)) = element(der, extension)
                    && der.get(oid..oid_end) == Some(&[0x55, 0x1d, 0x11][..])
                {
                    *san_present = true;
                    let mut value_at = oid_end;
                    if let Some((0x01, _, bool_end)) = element(der, value_at) {
                        value_at = bool_end;
                    }
                    if let Some((0x04, value_body, value_end)) = element(der, value_at) {
                        collect_general_names(der, value_body, value_end, out);
                    }
                }
                at = extension_end;
            }
            return;
        }
        at = next;
    }
}

/// Read the common name from the certificate's subject, never its issuer.
fn collect_subject_common_name(der: &[u8], out: &mut Option<String>) {
    let Some((0x30, certificate, _)) = element(der, 0) else {
        return;
    };
    let Some((0x30, tbs, _)) = element(der, certificate) else {
        return;
    };
    let mut at = tbs;
    let Some((tag, _, next)) = element(der, at) else {
        return;
    };
    if tag == 0xa0 {
        at = next;
    }
    for _ in 0..4 {
        let Some((_, _, next)) = element(der, at) else {
            return;
        };
        at = next;
    }
    let Some((0x30, subject, subject_end)) = element(der, at) else {
        return;
    };
    let mut at = subject;
    while at < subject_end {
        let Some((0x31, set, set_end)) = element(der, at) else {
            return;
        };
        let mut attribute = set;
        while attribute < set_end {
            let Some((0x30, pair, pair_end)) = element(der, attribute) else {
                return;
            };
            if let Some((0x06, oid, oid_end)) = element(der, pair)
                && der.get(oid..oid_end) == Some(&[0x55, 0x04, 0x03][..])
                && let Some((0x0c | 0x13 | 0x16, body, end)) = element(der, oid_end)
            {
                *out = Some(String::from_utf8_lossy(&der[body..end]).into_owned());
            }
            attribute = pair_end;
        }
        at = set_end;
    }
}

/// Collect the DNS names in one `GeneralNames` sequence.
fn collect_general_names(der: &[u8], at: usize, end: usize, out: &mut Vec<String>) {
    let (mut at, end) = match element(der, at) {
        Some((0x30, body, next)) => (body, next),
        _ => (at, end),
    };
    while at < end {
        let Some((tag, body, next)) = element(der, at) else {
            return;
        };
        if tag == 0x82 {
            out.push(String::from_utf8_lossy(&der[body..next]).into_owned());
        }
        at = next;
    }
}

/// Read one DER tag and its body bounds.
fn element(der: &[u8], at: usize) -> Option<(u8, usize, usize)> {
    let tag = *der.get(at)?;
    let first = *der.get(at + 1)?;
    let (length, body) = if first < 0x80 {
        (usize::from(first), at + 2)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 8 {
            return None;
        }
        let mut length = 0usize;
        for index in 0..count {
            length = length
                .checked_mul(256)?
                .checked_add(usize::from(*der.get(at + 2 + index)?))?;
        }
        (length, at + 2 + count)
    };
    let end = body.checked_add(length)?;
    (end <= der.len()).then_some((tag, body, end))
}

/// Match a certificate name, including a one-label wildcard.
fn matches_name(pattern: &str, name: &str) -> bool {
    let pattern = pattern.trim_end_matches('.');
    let name = name.trim_end_matches('.');
    if let Some(suffix) = pattern.strip_prefix("*.") {
        let Some(at) = name.len().checked_sub(suffix.len()) else {
            return false;
        };
        if !name.is_char_boundary(at) || !name[at..].eq_ignore_ascii_case(suffix) {
            return false;
        }
        return name[..at]
            .strip_suffix('.')
            .is_some_and(|label| !label.is_empty() && !label.contains('.'));
    }
    pattern.eq_ignore_ascii_case(name)
}

/// Parse a configured proxy address and check its IP family.
fn parse_address(text: &str, ipv6: bool) -> Result<SocketAddr, String> {
    let address: SocketAddr = text
        .parse()
        .map_err(|_| format!("psiphon light: proxy address {text:?} is not host:port"))?;
    if ipv6 != address.is_ipv6() {
        return Err(format!(
            "psiphon light: proxy address {text:?} is the wrong IP family"
        ));
    }
    Ok(address)
}

/// Connect one proxy address, directly or through the configured upstream proxy.
fn connect_one(
    address: SocketAddr,
    proxy: Option<&crate::psiphon_ssh::Proxy>,
    timeout: Duration,
) -> Result<TcpStream, String> {
    match proxy {
        Some(proxy) => {
            if proxy.has_credentials() && !proxy.host_is_loopback() {
                return Err(
                    "psiphon light: refuses upstream proxy credentials over plaintext TCP"
                        .to_owned(),
                );
            }
            proxy.connect(address, Instant::now() + timeout)
        }
        None => TcpStream::connect_timeout(&address, timeout)
            .map_err(|error| format!("psiphon light: connect {address}: {error}")),
    }
}

/// Normalize a configured destination before comparing it.
fn normalize_configured_address(text: &str) -> Option<String> {
    let text = text.trim();
    if let Ok(address) = text.parse::<SocketAddr>() {
        return Some(address.to_string());
    }
    let (host, port) = text.rsplit_once(':')?;
    let port = port.parse::<u16>().ok()?;
    normalize_destination(host.trim_matches(|ch| ch == '[' || ch == ']'), port).ok()
}

/// Normalize a runtime destination to lowercase host and decimal port.
fn normalize_destination(host: &str, port: u16) -> Result<String, String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(format_socket(ip, port));
    }
    let host = host.trim_end_matches('.');
    if host.is_empty() {
        return Err("psiphon light: destination host is empty".to_owned());
    }
    let mut target = String::with_capacity(host.len() + 6);
    target.push_str(host);
    target.make_ascii_lowercase();
    target.push(':');
    push_port(&mut target, port);
    Ok(target)
}

fn format_socket(ip: IpAddr, port: u16) -> String {
    let mut out = String::with_capacity(48);
    match ip {
        IpAddr::V4(ip) => {
            for (at, octet) in ip.octets().iter().enumerate() {
                if at > 0 {
                    out.push('.');
                }
                push_octet(&mut out, *octet);
            }
        }
        IpAddr::V6(ip) => {
            out.push('[');
            let _ = write!(out, "{ip}");
            out.push(']');
        }
    }
    out.push(':');
    push_port(&mut out, port);
    out
}

fn push_octet(out: &mut String, octet: u8) {
    if octet >= 100 {
        let rest = octet % 100;
        out.push(char::from(b'0' + octet / 100));
        out.push(char::from(b'0' + rest / 10));
        out.push(char::from(b'0' + rest % 10));
    } else if octet >= 10 {
        out.push(char::from(b'0' + octet / 10));
        out.push(char::from(b'0' + octet % 10));
    } else {
        out.push(char::from(b'0' + octet));
    }
}

fn push_port(out: &mut String, port: u16) {
    let mut digits = [0u8; 5];
    let mut at = digits.len();
    let mut value = port;
    loop {
        at -= 1;
        digits[at] = b'0' + (value % 10) as u8;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    for &digit in &digits[at..] {
        out.push(char::from(digit));
    }
}

/// Map the reference platform name to its header code.
fn encode_platform(platform: &str) -> u8 {
    if contains_ignore_ascii_case(platform, b"ios") {
        1
    } else if contains_ignore_ascii_case(platform, b"android") {
        2
    } else if contains_ignore_ascii_case(platform, b"windows") {
        3
    } else {
        0
    }
}

fn contains_ignore_ascii_case(text: &str, needle: &[u8]) -> bool {
    let bytes = text.as_bytes();
    bytes.len() >= needle.len()
        && bytes
            .windows(needle.len())
            .any(|window| window.eq_ignore_ascii_case(needle))
}

/// Map the reference network type to its header code.
fn encode_network(network: &str) -> u8 {
    if network.eq_ignore_ascii_case("WIFI") {
        1
    } else if network.eq_ignore_ascii_case("MOBILE") {
        2
    } else if network.eq_ignore_ascii_case("WIRED") {
        3
    } else if network.eq_ignore_ascii_case("VPN") {
        4
    } else if network.eq_ignore_ascii_case("UNKNOWN") {
        5
    } else {
        0
    }
}

/// Draw the fallback cover name.
fn fallback_hostname() -> String {
    crate::psiphon_ssh::random_hostname(r"[a-z]{8,16}\.(com|net|org)")
        .unwrap_or_else(|| "www.example.com".to_owned())
}

/// Draw one probability coin from the dial seed.
fn coin(probability: f64) -> bool {
    if probability >= 1.0 {
        return true;
    }
    if probability <= 0.0 {
        return false;
    }
    f64::from(u16::from_be_bytes(crate::psiphon_ssh::dial_random::<2>())) / 65_536.0 < probability
}

/// Take a lock, recovering the guard after a panic.
fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The loopback side of a light connection: a local socket the direct relay
/// already knows how to copy, so no new flow kind is needed.
fn loopback<T: Read + Write + Queued + HalfClose + Send + 'static>(
    stream: T,
    timeout: Duration,
) -> Result<TcpStream, String> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .map_err(|error| format!("psiphon light loopback bind: {error}"))?;
    let address = listener
        .local_addr()
        .map_err(|error| format!("psiphon light loopback address: {error}"))?;
    let local = TcpStream::connect_timeout(&address, timeout)
        .map_err(|error| format!("psiphon light loopback connect: {error}"))?;
    let _ = local.set_nodelay(true);
    let _ = local.set_read_timeout(None);
    let _ = local.set_write_timeout(None);
    let local_address = local
        .local_addr()
        .map_err(|error| format!("psiphon light loopback local address: {error}"))?;
    crate::psiphon::dial_thread("psiphon-light-relay")
        .spawn(move || {
            loop {
                let Ok((peer, _)) = listener.accept() else {
                    return;
                };
                if peer.peer_addr().ok() != Some(local_address) {
                    continue;
                }
                relay(stream, peer);
                return;
            }
        })
        .map_err(|error| format!("psiphon light loopback thread: {error}"))?;
    Ok(local)
}

/// A relay stream that can report framed bytes not yet handed to the TLS writer.
trait Queued {
    fn queued(&self) -> usize;
}

impl<T> Queued for LightStream<T> {
    fn queued(&self) -> usize {
        self.pending_len()
    }
}

/// A framed stream that can close its write direction while reads continue.
trait HalfClose {
    fn shutdown_write(&mut self) -> io::Result<()>;
}

impl<T: ferrox_core::tls::TlsProvider> HalfClose for LightStream<T> {
    fn shutdown_write(&mut self) -> io::Result<()> {
        if !self.drain()? {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "psiphon light: upload is still pending",
            ));
        }
        self.inner.close_notify().map_err(io::Error::other)
    }
}

/// Close the proxy write side once the local peer has ended and its frames drained.
fn half_close<T: HalfClose>(
    stream: &mut T,
    peer_eof: bool,
    upload_blocked: bool,
    half_closed: &mut bool,
) -> bool {
    if peer_eof && !upload_blocked && !*half_closed {
        match stream.shutdown_write() {
            Ok(()) => *half_closed = true,
            Err(error) if idle(&error) => return true,
            Err(_) => return false,
        }
    }
    true
}

/// The loopback peer's socket operations, so a test peer can drive the relay.
trait Peer: Read + Write {
    fn peek(&self, buf: &mut [u8]) -> io::Result<usize>;
    fn set_nodelay(&self, nodelay: bool) -> io::Result<()>;
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()>;
    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()>;
    fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()>;
    fn shutdown_write(&self) -> io::Result<()>;
}

impl Peer for TcpStream {
    fn peek(&self, buf: &mut [u8]) -> io::Result<usize> {
        TcpStream::peek(self, buf)
    }

    fn set_nodelay(&self, nodelay: bool) -> io::Result<()> {
        TcpStream::set_nodelay(self, nodelay)
    }

    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        TcpStream::set_read_timeout(self, timeout)
    }

    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        TcpStream::set_write_timeout(self, timeout)
    }

    fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        TcpStream::set_nonblocking(self, nonblocking)
    }

    fn shutdown_write(&self) -> io::Result<()> {
        self.shutdown(std::net::Shutdown::Write)
    }
}

/// Flush the TLS writer; an idle timeout means upload is still pending, not failed.
fn flush_upload<T: Write>(stream: &mut T) -> io::Result<bool> {
    match stream.flush() {
        Ok(()) => Ok(true),
        Err(error) if idle(&error) => Ok(false),
        Err(error) => Err(error),
    }
}

/// Deliver EOF to the loopback peer once the downstream bytes are all handed over.
fn note_downstream_eof<P: Peer>(peer: &P, drained: bool, sent: &mut bool) -> Option<Instant> {
    if drained && !*sent {
        let _ = peer.shutdown_write();
        *sent = true;
        return Some(Instant::now());
    }
    None
}

/// Write buffered downstream bytes to the peer; false means the relay should return.
fn write_down<P: Peer>(
    peer: &mut P,
    down: &[u8],
    at: &mut usize,
    len: &mut usize,
    last_upload: &mut Instant,
    drained: &mut Instant,
) -> bool {
    if *at >= *len {
        return true;
    }
    match peer.write(&down[*at..*len]) {
        Ok(0) => false,
        Ok(count) => {
            *at += count;
            *last_upload = Instant::now();
            *drained = Instant::now();
            if *at == *len {
                *at = 0;
                *len = 0;
            }
            true
        }
        Err(error) if idle(&error) => {
            std::thread::sleep(POLL);
            true
        }
        Err(_) => false,
    }
}

/// Service both directions over one framed TLS stream, keeping partial writes.
#[allow(clippy::too_many_lines)]
fn relay<T: Read + Write + Queued + HalfClose, P: Peer>(mut stream: T, mut peer: P) {
    let _ = peer.set_nodelay(true);
    let _ = peer.set_read_timeout(Some(POLL));
    let _ = peer.set_write_timeout(Some(POLL));
    let _ = peer.set_nonblocking(true);
    let mut up = vec![0u8; BUFFER];
    let mut down = vec![0u8; BUFFER];
    let (mut down_at, mut down_len) = (0usize, 0usize);
    let mut peer_eof = false;
    let mut stream_eof = false;
    let mut last_down = Instant::now();
    let mut last_upload = Instant::now();
    let mut drained = Instant::now();
    let mut draining = false;
    let mut half_closed = false;
    let mut down_eof_sent = false;
    let mut down_eof_at = Instant::now();
    loop {
        let queued = stream.queued();
        if peer_eof && queued > 0 && last_upload.elapsed() >= DRAIN {
            return;
        }
        if peer_eof && queued == 0 && draining && drained.elapsed() >= DRAIN {
            return;
        }
        if !write_down(
            &mut peer,
            &down,
            &mut down_at,
            &mut down_len,
            &mut last_upload,
            &mut drained,
        ) {
            return;
        }
        let Ok(upload_flushed) = flush_upload(&mut stream) else {
            return;
        };
        if stream.queued() < queued {
            last_upload = Instant::now();
        }
        let upload_blocked = stream.queued() > 0;
        if !half_close(&mut stream, peer_eof, upload_blocked, &mut half_closed) {
            return;
        }
        if peer_eof && !upload_blocked && !draining {
            draining = true;
            drained = Instant::now();
        }
        let Ok(mut peer_state) = peer_ready(peer_eof, &peer) else {
            return;
        };
        peer_eof |= peer_state == Some(false);
        if !upload_blocked && peer_state == Some(true) {
            match peer.read(&mut up) {
                Ok(0) => {
                    peer_eof = true;
                }
                Ok(count) => {
                    if stream.write_all(&up[..count]).is_err() {
                        return;
                    }
                    last_upload = Instant::now();
                    let Ok(state) = peer_ready(peer_eof, &peer) else {
                        return;
                    };
                    peer_state = state;
                    peer_eof |= peer_state == Some(false);
                }
                Err(error) if idle(&error) => {}
                Err(_) => return,
            }
        }
        let down_due = last_down.elapsed() >= IO_TIMEOUT;
        if down_at == down_len
            && !stream_eof
            && (upload_blocked || peer_state != Some(true) || down_due)
        {
            last_down = Instant::now();
            match stream.read(&mut down) {
                Ok(0) => stream_eof = true,
                Ok(count) => {
                    down_len = count;
                    down_at = 0;
                    last_upload = Instant::now();
                    drained = Instant::now();
                }
                Err(error) if idle(&error) => {}
                Err(_) => return,
            }
        }
        if let Some(at) =
            note_downstream_eof(&peer, stream_eof && down_at == down_len, &mut down_eof_sent)
        {
            down_eof_at = at;
        }
        if down_eof_sent
            && stream.queued() == 0
            && upload_flushed
            && (peer_eof || down_eof_at.elapsed() >= DRAIN)
        {
            return;
        }
    }
}

/// Whether the loopback peer has bytes ready (`Some(true)`), reached EOF
/// (`Some(false)`), or has nothing to report yet (`None`), without consuming.
fn ready<P: Peer>(peer: &P) -> io::Result<Option<bool>> {
    match peer.peek(&mut [0u8; 1]) {
        Ok(0) => Ok(Some(false)),
        Ok(_) => Ok(Some(true)),
        Err(error) if idle(&error) => Ok(None),
        Err(error) => Err(error),
    }
}

/// Whether the loopback peer has bytes ready, reached EOF, or is unchanged.
fn peer_ready<P: Peer>(peer_eof: bool, peer: &P) -> io::Result<Option<bool>> {
    if peer_eof {
        return Ok(None);
    }
    ready(peer)
}

/// Whether a read timeout means the other direction should get a turn.
fn idle(error: &io::Error) -> bool {
    ferrox_core::tls::TlsError::is_timeout(error)
}

/// The reference's light framing: a first write carries the header and a padded
/// payload, then a stop sentinel and ordinary payload; reads mirror it.
pub(crate) struct LightStream<T> {
    inner: T,
    header_left: usize,
    read_padding_done: bool,
    write_padding_done: bool,
    wire: Vec<u8>,
    wire_len: usize,
    wire_at: usize,
    payload: std::ops::Range<usize>,
    pending: Vec<u8>,
    pending_at: usize,
    deferred: Option<io::Error>,
}

impl<T> LightStream<T> {
    /// Wrap the TLS stream with the header its first write must carry.
    fn new(inner: T, header: Vec<u8>) -> Self {
        Self {
            inner,
            header_left: header.len(),
            read_padding_done: false,
            write_padding_done: false,
            wire: {
                let mut wire = Vec::with_capacity(BUFFER);
                wire.resize(BUFFER, 0);
                wire
            },
            wire_len: 0,
            wire_at: 0,
            payload: 0..0,
            pending: header,
            pending_at: 0,
            deferred: None,
        }
    }

    /// The number of framed bytes not yet handed to the TLS writer.
    fn pending_len(&self) -> usize {
        self.pending.len() - self.pending_at
    }
}

impl<T: Read> Read for LightStream<T> {
    /// Read framed payload, keeping the wire buffer's consumed prefix as an offset.
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        loop {
            if !self.payload.is_empty() {
                let count = (self.payload.end - self.payload.start).min(out.len());
                out[..count]
                    .copy_from_slice(&self.wire[self.payload.start..self.payload.start + count]);
                self.payload.start += count;
                return Ok(count);
            }
            self.compact();
            if self.read_padding_done {
                if self.wire_at == self.wire_len {
                    return self.inner.read(out);
                }
                let count = (self.wire_len - self.wire_at).min(out.len());
                out[..count].copy_from_slice(&self.wire[self.wire_at..self.wire_at + count]);
                self.wire_at += count;
                return Ok(count);
            }
            let at = self.wire_at;
            if self.wire_len - at < 2 {
                if !self.refill()? {
                    return if at == self.wire_len {
                        Ok(0)
                    } else {
                        Err(truncated_frame())
                    };
                }
                continue;
            }
            let padding = u16::from_be_bytes([self.wire[at], self.wire[at + 1]]);
            if padding == STOP_PADDING {
                self.wire_at += 2;
                self.read_padding_done = true;
                continue;
            }
            if self.wire_len - at < 4 {
                if !self.refill()? {
                    return Err(truncated_frame());
                }
                continue;
            }
            let payload = u16::from_be_bytes([self.wire[at + 2], self.wire[at + 3]]);
            if payload == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "psiphon light: zero payload",
                ));
            }
            let frame = 4 + usize::from(padding) + usize::from(payload);
            if self.wire_len - at < frame {
                if !self.refill()? {
                    return Err(truncated_frame());
                }
                continue;
            }
            let start = at + 4 + usize::from(padding);
            self.payload = start..start + usize::from(payload);
            self.wire_at = self.payload.end;
        }
    }
}

impl<T: Read> LightStream<T> {
    /// Append one read to the wire's own room, returning whether more bytes arrived.
    fn refill(&mut self) -> io::Result<bool> {
        if self.wire_len == self.wire.len() {
            self.compact();
            if self.wire_len == self.wire.len() {
                let grown = self.wire.len().saturating_add(BUFFER);
                self.wire.resize(grown, 0);
            }
        }
        let base = self.wire_len;
        let count = fill(&mut self.inner, &mut self.wire, base)?;
        if count == 0 {
            return Ok(false);
        }
        self.wire_len = base + count;
        Ok(true)
    }

    /// Drop the consumed prefix once the wire is full, so a long run of frames
    /// does not carry every byte it has already returned.
    fn compact(&mut self) {
        if self.wire_at == 0 {
            return;
        }
        if self.wire_at == self.wire_len {
            self.wire_at = 0;
            self.wire_len = 0;
            return;
        }
        if self.wire_len < self.wire.len() {
            return;
        }
        let live = self.wire_len - self.wire_at;
        self.wire.copy_within(self.wire_at..self.wire_len, 0);
        self.wire_len = live;
        self.wire_at = 0;
    }
}

/// A frame that began but never finished is a truncated stream, not EOF.
fn truncated_frame() -> io::Error {
    io::Error::new(
        io::ErrorKind::UnexpectedEof,
        "psiphon light: truncated frame",
    )
}

/// Read into the wire's own room at `base`, returning how many bytes arrived.
fn fill<T: Read>(inner: &mut T, wire: &mut [u8], base: usize) -> io::Result<usize> {
    inner.read(&mut wire[base..])
}

impl<T: Write> Write for LightStream<T> {
    /// Queue payload, padding the first write and splitting large records.
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if let Some(error) = &self.deferred {
            return Err(io::Error::new(error.kind(), error.to_string()));
        }
        if buf.is_empty() {
            return Ok(0);
        }
        if self.write_padding_done {
            if self.pending_len() == 0 && self.header_left == 0 && buf.len() <= MAX_RECORD {
                return self.write_direct(buf);
            }
            self.pending.extend_from_slice(buf);
            return self.drain_after(buf.len());
        }
        let mut size = self.header_left + buf.len() + 2 + 17;
        if size > PADDING_MAX {
            self.pending.extend_from_slice(&STOP_PADDING.to_be_bytes());
            self.write_padding_done = true;
        } else {
            size += 2;
            let min = PADDING_MIN.saturating_sub(size);
            let max = PADDING_MAX.saturating_sub(size).max(min);
            let draw = usize::from(u16::from_be_bytes(crate::psiphon_ssh::dial_random::<2>()));
            let padding = min + draw % (max - min + 1);
            if padding >= usize::from(STOP_PADDING) || buf.len() > usize::from(u16::MAX) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "psiphon light: oversized frame",
                ));
            }
            self.pending
                .extend_from_slice(&(padding as u16).to_be_bytes());
            self.pending
                .extend_from_slice(&(buf.len() as u16).to_be_bytes());
            let end = self.pending.len() + padding;
            self.pending.resize(end, 0);
        }
        self.pending.extend_from_slice(buf);
        self.drain_after(buf.len())
    }

    /// Flush queued bytes and the TLS writer.
    fn flush(&mut self) -> io::Result<()> {
        if let Some(error) = self.deferred.take() {
            return Err(error);
        }
        if !self.drain()? {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "psiphon light: upload is still pending",
            ));
        }
        self.inner.flush()
    }
}

impl<T: Write> LightStream<T> {
    /// A drain error after the caller's bytes were accepted is deferred to the next call or flush.
    fn drain_after(&mut self, accepted: usize) -> io::Result<usize> {
        match self.drain() {
            Ok(_) => Ok(accepted),
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock
                    || error.kind() == io::ErrorKind::TimedOut =>
            {
                Err(error)
            }
            Err(error) => {
                self.deferred = Some(error);
                Ok(accepted)
            }
        }
    }

    /// Hand a record straight to the writer, staging only what it does not take, so an accepted write copies nothing.
    fn write_direct(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self.inner.write(buf) {
            Ok(0) => Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "psiphon light: TLS writer accepted no bytes",
            )),
            Ok(written) => {
                if written < buf.len() {
                    self.pending.extend_from_slice(&buf[written..]);
                    return self.drain_after(buf.len());
                }
                Ok(buf.len())
            }
            Err(error) if idle(&error) => {
                self.pending.extend_from_slice(buf);
                self.drain_after(buf.len())
            }
            Err(error) => Err(error),
        }
    }

    /// Hand queued bytes to the TLS writer in 8-16 KiB records; false means a timeout.
    fn drain(&mut self) -> io::Result<bool> {
        while self.pending_at < self.pending.len() {
            let rest = &self.pending[self.pending_at..];
            let count = if rest.len() > MAX_RECORD {
                let min = MAX_RECORD / 2;
                let draw = usize::from(u16::from_be_bytes(crate::psiphon_ssh::dial_random::<2>()));
                min + draw % (MAX_RECORD - min + 1)
            } else {
                rest.len()
            };
            match self.inner.write(&rest[..count]) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "psiphon light: TLS writer accepted no bytes",
                    ));
                }
                Ok(written) => {
                    self.header_left = self.header_left.saturating_sub(written);
                    self.pending_at += written;
                }
                Err(error) if idle(&error) => return Ok(false),
                Err(error) => return Err(error),
            }
        }
        self.pending.clear();
        self.pending_at = 0;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credentialed_plaintext_proxy_is_refused_off_loopback() {
        let dns = crate::psiphon_dns::Config::from_servers(&[]);
        let target: SocketAddr = "127.0.0.1:9".parse().expect("target");
        let remote = crate::psiphon_ssh::Proxy::parse("http://user:pass@example.com:8080", &dns)
            .expect("proxy");
        let error = connect_one(target, Some(&remote), Duration::from_millis(50))
            .expect_err("refuses the credential");
        assert!(error.contains("plaintext"), "{error}");
        let local =
            crate::psiphon_ssh::Proxy::parse("http://user:pass@127.0.0.1:9", &dns).expect("proxy");
        let error = connect_one(target, Some(&local), Duration::from_millis(50))
            .expect_err("nothing listens");
        assert!(
            !error.contains("plaintext"),
            "a loopback proxy stays allowed: {error}"
        );
    }

    /// A partial plain write stages only the remainder and retries it, with no byte lost or repeated.
    #[test]
    fn a_partial_plain_write_is_staged_and_retried() {
        struct Partial {
            out: Vec<u8>,
        }
        impl Write for Partial {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                let take = if self.out.is_empty() {
                    2.min(buf.len())
                } else {
                    buf.len()
                };
                self.out.extend_from_slice(&buf[..take]);
                Ok(take)
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut stream = LightStream::new(Partial { out: Vec::new() }, Vec::new());
        stream.write_padding_done = true;
        let data = b"payload";
        assert_eq!(stream.write(data).expect("writes"), data.len());
        assert_eq!(stream.inner.out.as_slice(), &data[..]);
        assert!(stream.pending.is_empty(), "the remainder was retried");
    }

    #[test]
    fn a_drain_error_after_an_accepted_write_is_deferred_to_flush() {
        struct PrefixThenFail {
            calls: usize,
            out: Vec<u8>,
        }
        impl Write for PrefixThenFail {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                if self.calls > 0 {
                    return Err(io::ErrorKind::PermissionDenied.into());
                }
                self.calls += 1;
                self.out.push(buf[0]);
                Ok(1)
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut stream = LightStream::new(
            PrefixThenFail {
                calls: 0,
                out: Vec::new(),
            },
            Vec::new(),
        );
        stream.write_padding_done = true;
        let data = b"payload";
        assert_eq!(
            stream.write(data).expect("the write was accepted"),
            data.len(),
            "a later drain error does not reject the accepted input"
        );
        assert_eq!(stream.pending, b"ayload");
        let error = stream
            .write(b"more")
            .expect_err("the deferred error surfaces");
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        let error = stream
            .flush()
            .expect_err("flush surfaces the deferred error");
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(stream.deferred.is_none(), "flush clears the deferred error");
    }

    #[inline(never)]
    fn normalize_one_probe() -> usize {
        let mut sum = 0;
        for _ in 0..4096 {
            let target = normalize_destination("Example.COM.", 443).expect("destination");
            sum += std::hint::black_box(&target).len();
        }
        sum
    }

    #[inline(never)]
    fn normalize_two_probe() -> usize {
        let mut sum = 0;
        for _ in 0..4096 {
            let host = std::hint::black_box("Example.COM.")
                .trim_end_matches('.')
                .to_ascii_lowercase();
            let target = format!("{host}:443");
            sum += std::hint::black_box(&target).len();
        }
        sum
    }

    #[inline(never)]
    fn normalize_ip_previous_probe() -> usize {
        let mut sum = 0;
        for _ in 0..4096 {
            let host = std::hint::black_box("192.0.2.123");
            let ip = host.parse::<IpAddr>().expect("an address");
            sum += std::hint::black_box(SocketAddr::new(ip, 443).to_string()).len();
        }
        sum
    }

    #[inline(never)]
    fn normalize_ip_new_probe() -> usize {
        let mut sum = 0;
        for _ in 0..4096 {
            let host = std::hint::black_box("192.0.2.123");
            sum += std::hint::black_box(normalize_destination(host, 443).expect("a destination"))
                .len();
        }
        sum
    }

    /// A literal destination is written into the target, where the old shape formatted a socket into a second string.
    #[test]
    fn a_literal_destination_costs_the_octets() {
        assert_eq!(normalize_ip_previous_probe(), normalize_ip_new_probe());
        assert_eq!(
            normalize_destination("2001:db8::1", 443).expect("a destination"),
            "[2001:db8::1]:443"
        );
    }

    /// The normalized destination is one allocation, where the old shape paid for the lowercased host and the formatted target.
    #[test]
    fn the_one_allocation_destination_costs_less_than_the_two_allocation_one() {
        assert_eq!(normalize_one_probe(), normalize_two_probe());
    }

    /// A destination is normalized into one allocation, with the lowercasing done in place.
    #[test]
    fn normalize_destination_allocates_once() {
        let (target, counts) = ferrox_core::alloc_count::measure(|| {
            normalize_destination("Example.COM.", 443).expect("destination")
        });
        assert_eq!(target, "example.com:443");
        assert_eq!(counts.allocs, 1, "the target string is the only allocation");
    }

    #[inline(never)]
    fn platform_previous_probe(platform: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let platform = std::hint::black_box(platform).to_ascii_lowercase();
            total += if platform.contains("ios") {
                1usize
            } else if platform.contains("android") {
                2usize
            } else if platform.contains("windows") {
                3usize
            } else {
                0usize
            };
        }
        total
    }

    #[inline(never)]
    fn platform_new_probe(platform: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total += usize::from(encode_platform(std::hint::black_box(platform)));
        }
        total
    }

    #[inline(never)]
    fn network_previous_probe(network: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let network = std::hint::black_box(network).to_ascii_uppercase();
            total += match network.as_str() {
                "WIFI" => 1usize,
                "MOBILE" => 2usize,
                "WIRED" => 3usize,
                "VPN" => 4usize,
                "UNKNOWN" => 5usize,
                _ => 0usize,
            };
        }
        total
    }

    #[inline(never)]
    fn network_new_probe(network: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total += usize::from(encode_network(std::hint::black_box(network)));
        }
        total
    }

    #[test]
    fn the_platform_and_network_codes_cost_no_case_copy() {
        for platform in ["iOS", "Android", "Windows", "Linux", ""] {
            assert_eq!(
                platform_previous_probe(platform, 1),
                platform_new_probe(platform, 1),
                "{platform}"
            );
        }
        for network in ["WiFi", "mobile", "WIRED", "vpn", "Unknown", "other"] {
            assert_eq!(
                network_previous_probe(network, 1),
                network_new_probe(network, 1),
                "{network}"
            );
        }
        assert_eq!(
            platform_previous_probe("Android", 4096),
            platform_new_probe("Android", 4096)
        );
        assert_eq!(
            network_previous_probe("WiFi", 4096),
            network_new_probe("WiFi", 4096)
        );
    }

    struct Discard(usize);

    impl Write for Discard {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0 += buf.len();
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[inline(never)]
    fn write_direct_probe() -> usize {
        let mut stream = LightStream::new(Discard(0), Vec::new());
        stream.write_padding_done = true;
        let data = [0x5Au8; 1024];
        for _ in 0..4096 {
            stream
                .write_all(std::hint::black_box(&data))
                .expect("writes");
        }
        stream.inner.0
    }

    #[inline(never)]
    fn write_staged_probe() -> usize {
        let mut stream = LightStream::new(Discard(0), Vec::new());
        stream.write_padding_done = true;
        let data = [0x5Au8; 1024];
        for _ in 0..4096 {
            stream
                .pending
                .extend_from_slice(std::hint::black_box(&data));
            stream.drain().expect("drains");
        }
        stream.inner.0
    }

    /// A plain write reaches the writer without the staging copy the old path paid.
    #[test]
    fn the_direct_write_costs_no_stage_where_the_staged_one_does() {
        assert_eq!(write_direct_probe(), write_staged_probe());
    }

    /// A write after the opening goes straight to the writer, so the writer sees the caller's bytes rather than a staged copy.
    #[test]
    fn a_plain_write_goes_straight_to_the_writer() {
        struct Once {
            seen: *const u8,
        }
        impl Write for Once {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.seen = buf.as_ptr();
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut stream = LightStream::new(
            Once {
                seen: std::ptr::null(),
            },
            Vec::new(),
        );
        stream.write_padding_done = true;
        let data = b"payload";
        let (written, counts) = ferrox_core::alloc_count::measure(|| stream.write(data));
        assert_eq!(written.expect("writes"), data.len());
        assert_eq!(counts.allocs, 0, "the accepted write stages nothing");
        assert_eq!(
            stream.inner.seen,
            data.as_ptr(),
            "the writer saw the caller's buffer"
        );
        assert!(stream.pending.is_empty(), "nothing was staged");
    }

    /// A frame already in the wire reads into the spare room it has instead of growing the buffer.
    #[test]
    fn a_frame_with_a_prefix_does_not_grow_the_wire() {
        struct Once<'a> {
            payload: &'a [u8],
            sent: bool,
            seen: *const u8,
        }
        impl Read for Once<'_> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                self.seen = buf.as_ptr();
                if self.sent {
                    return Ok(0);
                }
                self.sent = true;
                let count = self.payload.len().min(buf.len());
                buf[..count].copy_from_slice(&self.payload[..count]);
                Ok(count)
            }
        }
        let mut wire = vec![0u8; BUFFER];
        wire[..4].copy_from_slice(b"head");
        let capacity = wire.capacity();
        let tail = wire.as_ptr().wrapping_add(4);
        let mut probe = Once {
            payload: b"frame",
            sent: false,
            seen: std::ptr::null(),
        };
        assert_eq!(fill(&mut probe, &mut wire, 4).expect("fills"), 5);
        assert_eq!(&wire[..9], b"headframe");
        assert_eq!(probe.seen, tail, "the reader wrote the wire's own tail");
        assert_eq!(
            wire.capacity(),
            capacity,
            "the spare room was already there"
        );
    }

    /// Readiness peeks without toggling the peer's blocking mode on every turn.
    #[cfg(unix)]
    #[test]
    fn readiness_leaves_the_peer_nonblocking() {
        use std::os::fd::AsRawFd as _;
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let peer = TcpStream::connect(listener.local_addr().expect("address")).expect("peer");
        let (_socket, _) = listener.accept().expect("accept");
        peer.set_nonblocking(true).expect("nonblocking");
        assert_eq!(ready(&peer).expect("ready"), None);
        let flags = unsafe { libc::fcntl(peer.as_raw_fd(), libc::F_GETFL) };
        assert!(flags >= 0, "the peer's flags read");
        assert_ne!(
            flags & libc::O_NONBLOCK,
            0,
            "readiness left the peer nonblocking"
        );
    }

    /// A full peer write sleeps instead of spinning the relay at full speed.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn a_blocked_peer_does_not_spin_the_relay() {
        struct Blocked {
            down: Vec<u8>,
            sent: bool,
        }
        impl Read for Blocked {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if self.sent {
                    return Ok(0);
                }
                self.sent = true;
                let count = self.down.len().min(buf.len());
                buf[..count].copy_from_slice(&self.down[..count]);
                Ok(count)
            }
        }
        impl Write for Blocked {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        impl Queued for Blocked {
            fn queued(&self) -> usize {
                0
            }
        }
        impl HalfClose for Blocked {
            fn shutdown_write(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        struct BlockedPeer {
            writes: Arc<std::sync::atomic::AtomicUsize>,
            accept: Arc<std::sync::atomic::AtomicBool>,
            shutdowns: Arc<std::sync::atomic::AtomicUsize>,
        }
        impl Read for BlockedPeer {
            fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
                Ok(0)
            }
        }
        impl Write for BlockedPeer {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                if self.accept.load(std::sync::atomic::Ordering::Relaxed) {
                    return Ok(buf.len());
                }
                self.writes
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                Err(io::Error::new(io::ErrorKind::WouldBlock, "full"))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        impl Peer for BlockedPeer {
            fn peek(&self, _buf: &mut [u8]) -> io::Result<usize> {
                if self.shutdowns.load(std::sync::atomic::Ordering::Relaxed) > 0 {
                    return Ok(0);
                }
                Err(io::Error::new(io::ErrorKind::WouldBlock, "empty"))
            }
            fn set_nodelay(&self, _nodelay: bool) -> io::Result<()> {
                Ok(())
            }
            fn set_read_timeout(&self, _timeout: Option<Duration>) -> io::Result<()> {
                Ok(())
            }
            fn set_write_timeout(&self, _timeout: Option<Duration>) -> io::Result<()> {
                Ok(())
            }
            fn set_nonblocking(&self, _nonblocking: bool) -> io::Result<()> {
                Ok(())
            }
            fn shutdown_write(&self) -> io::Result<()> {
                self.shutdowns
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                Ok(())
            }
        }

        let writes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let accept = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stream = Blocked {
            down: vec![b'x'; BUFFER],
            sent: false,
        };
        let peer = BlockedPeer {
            writes: Arc::clone(&writes),
            accept: Arc::clone(&accept),
            shutdowns: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        };
        let handle = std::thread::spawn(move || relay(stream, peer));
        std::thread::sleep(Duration::from_millis(200));
        let while_blocked = writes.load(std::sync::atomic::Ordering::Relaxed);
        accept.store(true, std::sync::atomic::Ordering::Relaxed);
        handle.join().expect("relay");
        assert!(
            while_blocked < 100,
            "the relay wrote {while_blocked} times while the peer was blocked"
        );
    }

    /// After the downstream EOF the relay half-closes the peer, then keeps draining upload.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn upload_continues_after_the_downstream_eof_half_close() {
        struct EofStream {
            down: Option<Vec<u8>>,
            written: Arc<Mutex<Vec<u8>>>,
            flushes: Arc<std::sync::atomic::AtomicUsize>,
        }
        impl Read for EofStream {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                match self.down.take() {
                    Some(down) => {
                        buf[..down.len()].copy_from_slice(&down);
                        Ok(down.len())
                    }
                    None => Ok(0),
                }
            }
        }
        impl Write for EofStream {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.written.lock().expect("written").extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                self.flushes
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                Ok(())
            }
        }
        impl Queued for EofStream {
            fn queued(&self) -> usize {
                usize::from(self.flushes.load(std::sync::atomic::Ordering::Relaxed) < 2)
            }
        }
        impl HalfClose for EofStream {
            fn shutdown_write(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        struct LatePeer {
            down_received: Arc<Mutex<Vec<u8>>>,
            shutdown_seen: Arc<std::sync::atomic::AtomicBool>,
            delivered: Arc<std::sync::atomic::AtomicBool>,
        }
        impl Read for LatePeer {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if self
                    .delivered
                    .swap(true, std::sync::atomic::Ordering::AcqRel)
                {
                    return Ok(0);
                }
                let upload = b"upload-after-eof";
                buf[..upload.len()].copy_from_slice(upload);
                Ok(upload.len())
            }
        }
        impl Write for LatePeer {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.down_received
                    .lock()
                    .expect("down")
                    .extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        impl Peer for LatePeer {
            fn peek(&self, buf: &mut [u8]) -> io::Result<usize> {
                use std::sync::atomic::Ordering;
                if !self.shutdown_seen.load(Ordering::Acquire) {
                    std::thread::sleep(Duration::from_millis(10));
                    return Err(io::Error::from(io::ErrorKind::WouldBlock));
                }
                if self.delivered.load(Ordering::Acquire) {
                    return Ok(0);
                }
                if !buf.is_empty() {
                    buf[0] = b'x';
                }
                Ok(1)
            }
            fn set_nodelay(&self, _nodelay: bool) -> io::Result<()> {
                Ok(())
            }
            fn set_read_timeout(&self, _timeout: Option<Duration>) -> io::Result<()> {
                Ok(())
            }
            fn set_write_timeout(&self, _timeout: Option<Duration>) -> io::Result<()> {
                Ok(())
            }
            fn set_nonblocking(&self, _nonblocking: bool) -> io::Result<()> {
                Ok(())
            }
            fn shutdown_write(&self) -> io::Result<()> {
                self.shutdown_seen
                    .store(true, std::sync::atomic::Ordering::Release);
                Ok(())
            }
        }

        let written = Arc::new(Mutex::new(Vec::new()));
        let flushes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let down_received = Arc::new(Mutex::new(Vec::new()));
        let shutdown_seen = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let delivered = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stream = EofStream {
            down: Some(b"down-bytes".to_vec()),
            written: Arc::clone(&written),
            flushes: Arc::clone(&flushes),
        };
        let peer = LatePeer {
            down_received: Arc::clone(&down_received),
            shutdown_seen: Arc::clone(&shutdown_seen),
            delivered: Arc::clone(&delivered),
        };
        let handle = std::thread::spawn(move || relay(stream, peer));
        handle.join().expect("relay");
        assert!(shutdown_seen.load(std::sync::atomic::Ordering::Acquire));
        assert_eq!(
            down_received.lock().expect("down").as_slice(),
            b"down-bytes"
        );
        assert_eq!(
            written.lock().expect("written").as_slice(),
            b"upload-after-eof"
        );
    }

    /// A frame lands in the wire buffer's own tail, not in a temporary the wire copies from.
    #[test]
    fn a_frame_is_read_into_the_wires_own_tail() {
        struct Probe {
            seen: *const u8,
            payload: &'static [u8],
        }
        impl Read for Probe {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                self.seen = buf.as_ptr();
                let count = self.payload.len().min(buf.len());
                buf[..count].copy_from_slice(&self.payload[..count]);
                Ok(count)
            }
        }
        let mut wire = vec![0u8; BUFFER];
        let capacity = wire.capacity();
        let base = wire.as_ptr();
        let mut probe = Probe {
            seen: std::ptr::null(),
            payload: b"frame",
        };
        assert_eq!(fill(&mut probe, &mut wire, 0).expect("fills"), 5);
        assert_eq!(probe.seen, base, "the reader wrote the wire's own room");
        assert_eq!(&wire[..5], b"frame");
        assert_eq!(wire.capacity(), capacity, "the wire keeps its allocation");
    }

    /// Encode a test proxy entry with the given fields.
    fn entry_bytes(fields: Vec<(Value, Value)>) -> Vec<u8> {
        encode(&Value::Map(vec![
            (Value::UInt(1), Value::Bytes(Vec::new())),
            (Value::UInt(2), Value::Map(fields)),
        ]))
    }

    /// The proxy fields a valid test entry carries.
    fn proxy_fields() -> Vec<(Value, Value)> {
        vec![
            (Value::UInt(1), Value::Text("TLS".to_owned())),
            (Value::UInt(2), Value::Text("192.0.2.1:443".to_owned())),
            (Value::UInt(3), Value::Text("edge.example".to_owned())),
            (Value::UInt(4), Value::Bytes(vec![1, 2, 3])),
            (Value::UInt(5), Value::Bytes(vec![7; 32])),
        ]
    }

    #[test]
    fn a_signed_proxy_entry_decodes() {
        let entry = decode_entry(&entry_bytes(proxy_fields())).expect("entry");
        assert_eq!(entry.dial_ipv4, "192.0.2.1:443".parse().expect("address"));
        assert_eq!(entry.recommended_sni, "edge.example");
        assert_eq!(entry.verify_pin, vec![7; 32]);
    }

    #[test]
    fn an_entry_with_the_wrong_protocol_is_refused() {
        let mut fields = proxy_fields();
        fields[0] = (Value::UInt(1), Value::Text("SSH".to_owned()));
        assert!(decode_entry(&entry_bytes(fields)).is_err());
    }

    #[test]
    fn an_entry_without_a_pin_is_refused() {
        let mut fields = proxy_fields();
        fields.retain(|(key, _)| key != &Value::UInt(5));
        assert!(decode_entry(&entry_bytes(fields)).is_err());
    }

    #[test]
    fn the_header_starts_with_the_version_and_round_trips() {
        let config = Config {
            entry: String::new(),
            tracker: 7,
            sponsor: "0102".to_owned(),
            platform: "Android".to_owned(),
            build_rev: String::new(),
            device_region: Some("US".to_owned()),
            session_id: String::new(),
            network_type: "WIFI".to_owned(),
            recommended_probability: 0.0,
            custom_probability: 0.0,
            custom_hostnames: Vec::new(),
            inactive: Duration::from_secs(30),
            dial_timeout: Duration::from_secs(20),
            test_fetch_address: None,
            tls_shape: crate::psiphon_ssh::TlsShape::default(),
        };
        let client = Client {
            platform: encode_platform(&config.platform),
            network: encode_network(&config.network_type),
            sponsor: vec![1, 2],
            build_rev: Vec::new(),
            session_id: Vec::new(),
            entry: ProxyEntry {
                dial_ipv4: "192.0.2.1:443".parse().expect("address"),
                dial_ipv6: None,
                recommended_sni: String::new(),
                recommended_sni_regex: String::new(),
                obfuscation_key: vec![1],
                verify_pin: vec![7; 32],
                verify_server_name: String::new(),
            },
            config,
            connection: AtomicI64::new(0),
            dial_state: Mutex::new(DialState::default()),
        };
        let header = client
            .header(
                3,
                "example.com:443",
                Duration::from_nanos(1),
                Duration::from_nanos(2),
            )
            .expect("header");
        assert_eq!(header[0], VERSION);
        let size = usize::from(u16::from_be_bytes([header[1], header[2]]));
        let (value, used) = decode(&header[3..]).expect("cbor");
        assert_eq!(used, size);
        assert_eq!(value.get(1), Some(&Value::Bytes(vec![1, 2])));
        assert_eq!(value.get(2), Some(&Value::UInt(2)));
        assert_eq!(value.get(4), Some(&Value::Text("US".to_owned())));
        assert_eq!(value.get(6), Some(&Value::UInt(7)));
        assert_eq!(value.get(7), Some(&Value::UInt(1)));
        assert_eq!(value.get(8), Some(&Value::UInt(3)));
        assert_eq!(
            value.get(9),
            Some(&Value::Text("example.com:443".to_owned()))
        );
        assert!(value.get(10).is_none());
        assert_eq!(value.get(11), Some(&Value::UInt(1)));
        assert_eq!(value.get(12), Some(&Value::UInt(2)));
    }

    /// Encode one short-or-long-form DER element for a certificate fixture.
    fn der(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if body.len() < 128 {
            out.push(body.len() as u8);
        } else {
            let bytes = body.len().to_be_bytes();
            let first = bytes.iter().position(|byte| *byte != 0).expect("length");
            out.push(0x80 | (bytes.len() - first) as u8);
            out.extend_from_slice(&bytes[first..]);
        }
        out.extend_from_slice(body);
        out
    }

    fn der_parts(tag: u8, parts: &[Vec<u8>]) -> Vec<u8> {
        der(tag, &parts.concat())
    }

    fn certificate_name(common_name: &str) -> Vec<u8> {
        der_parts(
            0x30,
            &[der_parts(
                0x31,
                &[der_parts(
                    0x30,
                    &[
                        der(0x06, &[0x55, 0x04, 0x03]),
                        der(0x0c, common_name.as_bytes()),
                    ],
                )],
            )],
        )
    }

    /// Build a leaf whose issuer and subject CNs differ, with an optional SAN.
    fn certificate_with_san(general_name: Option<Vec<u8>>) -> Vec<u8> {
        let signature = der_parts(
            0x30,
            &[
                der(
                    0x06,
                    &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b],
                ),
                der(0x05, &[]),
            ],
        );
        let mut tbs = vec![
            der(0x02, &[1]),
            signature.clone(),
            certificate_name("Example CA"),
            der_parts(
                0x30,
                &[der(0x17, b"240101000000Z"), der(0x17, b"250101000000Z")],
            ),
            certificate_name("edge.example"),
        ];
        if let Some(general_name) = general_name {
            tbs.push(der(
                0xa3,
                &der_parts(
                    0x30,
                    &[der_parts(
                        0x30,
                        &[
                            der(0x06, &[0x55, 0x1d, 0x11]),
                            der(0x04, &der_parts(0x30, &[general_name])),
                        ],
                    )],
                ),
            ));
        }
        der_parts(
            0x30,
            &[der_parts(0x30, &tbs), signature, der(0x03, &[0, 1])],
        )
    }

    fn certificate_with_extension(oid: &[u8], value: &[u8]) -> Vec<u8> {
        let signature = der_parts(
            0x30,
            &[
                der(
                    0x06,
                    &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b],
                ),
                der(0x05, &[]),
            ],
        );
        let mut tbs = vec![
            der(0x02, &[1]),
            signature.clone(),
            certificate_name("Example CA"),
            der_parts(
                0x30,
                &[der(0x17, b"240101000000Z"), der(0x17, b"250101000000Z")],
            ),
            certificate_name("edge.example"),
        ];
        tbs.push(der(
            0xa3,
            &der_parts(
                0x30,
                &[der_parts(0x30, &[der(0x06, oid), der(0x04, value)])],
            ),
        ));
        der_parts(
            0x30,
            &[der_parts(0x30, &tbs), signature, der(0x03, &[0, 1])],
        )
    }

    #[test]
    fn a_server_name_matches_san_and_cn_wildcards() {
        assert!(matches_name("edge.example", "edge.example"));
        assert!(matches_name("*.example", "edge.example"));
        assert!(!matches_name("*.example", "example"));
        assert!(!matches_name("*.example", "a.edge.example"));
    }

    #[test]
    fn a_certificate_uses_its_subject_name_and_unwraps_san_sequences() {
        let plain = certificate_with_san(None);
        assert!(verify_name(&plain, "edge.example"));
        assert!(!verify_name(&plain, "Example CA"));
        let named = certificate_with_san(Some(der(0x82, b"edge.example")));
        assert!(verify_name(&named, "edge.example"));
        assert!(!verify_name(&named, "Example CA"));
        let address = certificate_with_san(Some(der(0x87, &[192, 0, 2, 1])));
        assert!(!verify_name(&address, "edge.example"));
    }

    #[test]
    fn a_stock_fingerprint_falls_back_to_the_shaped_default() {
        assert!(super::shaped_fallback(ferrox_core::tls::Fingerprint::stock()).is_shaped());
        let shaped = ferrox_core::tls::Fingerprint::default();
        assert!(shaped.is_shaped());
        assert_eq!(super::shaped_fallback(shaped), shaped);
    }

    #[test]
    fn an_expired_establishment_deadline_refuses_the_first_read() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let tcp = TcpStream::connect(listener.local_addr().expect("address")).expect("connect");
        let past = Instant::now()
            .checked_sub(Duration::from_secs(1))
            .expect("past");
        let mut socket = super::EstablishmentTcp::new(tcp, past);
        let mut buffer = [0u8; 4];
        let error = socket.read(&mut buffer).expect_err("expired deadline");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    /// SAN OID bytes outside the extensions list do not suppress the CN fallback.
    fn san_oid_bytes_outside_the_extensions_do_not_suppress_the_cn() {
        let signature = der_parts(
            0x30,
            &[
                der(
                    0x06,
                    &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b],
                ),
                der(0x05, &[]),
            ],
        );
        let decoy_subject = der_parts(
            0x30,
            &[
                der_parts(
                    0x31,
                    &[der_parts(
                        0x30,
                        &[der(0x06, &[0x55, 0x04, 0x03]), der(0x0c, b"edge.example")],
                    )],
                ),
                der_parts(
                    0x31,
                    &[der_parts(
                        0x30,
                        &[
                            der(0x06, &[0x55, 0x1d, 0x11]),
                            der(0x04, &der_parts(0x30, &[der(0x82, b"evil.example")])),
                        ],
                    )],
                ),
            ],
        );
        let tbs = vec![
            der(0x02, &[1]),
            signature.clone(),
            certificate_name("Example CA"),
            der_parts(
                0x30,
                &[der(0x17, b"240101000000Z"), der(0x17, b"250101000000Z")],
            ),
            decoy_subject,
        ];
        let cert = der_parts(
            0x30,
            &[der_parts(0x30, &tbs), signature, der(0x03, &[0, 1])],
        );
        assert!(
            verify_name(&cert, "edge.example"),
            "a SAN-shaped value in the subject must not count as a SAN extension"
        );
        assert!(!verify_name(&cert, "evil.example"));
    }

    #[test]
    fn an_oid_that_only_shares_the_san_prefix_does_not_suppress_the_cn() {
        let decoy = certificate_with_extension(
            &[0x55, 0x1d, 0x11, 0x99],
            &der_parts(0x30, &[der(0x82, b"evil.example")]),
        );
        assert!(
            verify_name(&decoy, "edge.example"),
            "a decoy OID must not count as a real SAN extension"
        );
    }

    #[test]
    fn a_configured_test_address_is_normalized_before_it_is_compared() {
        assert_eq!(
            normalize_configured_address("Example.COM.:443").as_deref(),
            Some("example.com:443")
        );
        assert_eq!(
            normalize_configured_address("[2001:db8::1]:443").as_deref(),
            Some("[2001:db8::1]:443")
        );
    }

    #[test]
    fn destination_addresses_are_normalized() {
        assert_eq!(
            normalize_destination("Example.COM.", 443).expect("host"),
            "example.com:443"
        );
        assert_eq!(
            normalize_destination("2001:db8::1", 443).expect("ip"),
            "[2001:db8::1]:443"
        );
    }

    #[test]
    fn a_padded_frame_and_stop_sentinel_read_back_as_payload() {
        let mut wire = Vec::new();
        wire.extend_from_slice(&3u16.to_be_bytes());
        wire.extend_from_slice(&5u16.to_be_bytes());
        wire.extend_from_slice(&[0; 3]);
        wire.extend_from_slice(b"hello");
        wire.extend_from_slice(&STOP_PADDING.to_be_bytes());
        wire.extend_from_slice(b"plain");
        let mut stream = LightStream::new(io::Cursor::new(wire), Vec::new());
        let mut out = [0u8; 5];
        stream.read_exact(&mut out).expect("first");
        assert_eq!(&out, b"hello");
        let mut rest = [0u8; 5];
        stream.read_exact(&mut rest).expect("second");
        assert_eq!(&rest, b"plain");
    }

    /// The read shape before the offset cursor: each frame's payload was collected
    /// out of the wire, so every frame paid one buffer.
    fn draining_frames(wire: &mut Vec<u8>, frames: usize) -> usize {
        let mut bytes = 0;
        for _ in 0..frames {
            let padding = u16::from_be_bytes([wire[0], wire[1]]);
            assert_ne!(padding, STOP_PADDING);
            let payload = u16::from_be_bytes([wire[2], wire[3]]);
            wire.drain(..4 + usize::from(padding));
            let frame: Vec<u8> = wire.drain(..usize::from(payload)).collect();
            bytes += frame.len();
        }
        bytes
    }

    /// The offset cursor keeps one wire buffer: the old shape collected a buffer per
    /// frame, while the new read returns the frame's bytes where they already lie.
    #[test]
    fn a_frame_read_keeps_one_wire_buffer() {
        let frames = 64;
        let payload = b"data";
        let mut wire = Vec::new();
        for _ in 0..frames {
            wire.extend_from_slice(&0u16.to_be_bytes());
            wire.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            wire.extend_from_slice(payload);
        }

        let mut old = wire.clone();
        let (old_bytes, old_counts) =
            ferrox_core::alloc_count::measure(|| draining_frames(&mut old, frames));
        assert_eq!(old_bytes, frames * payload.len());
        assert_eq!(
            old_counts.allocs, frames,
            "the old read collected a buffer per frame"
        );

        let mut stream = LightStream::new(io::Cursor::new(wire), Vec::new());
        let base = stream.wire.as_ptr();
        let capacity = stream.wire.capacity();
        let mut out = [0u8; 4];
        let ((), counts) = ferrox_core::alloc_count::measure(|| {
            for _ in 0..frames {
                stream.read_exact(&mut out).expect("frame");
                assert_eq!(&out, payload);
            }
        });
        assert_eq!(
            counts.allocs, 0,
            "the offset read allocates nothing: {counts:?}"
        );
        assert_eq!(stream.wire.as_ptr(), base, "the wire buffer did not move");
        assert_eq!(stream.wire.capacity(), capacity, "the wire capacity held");
    }

    /// A TLS stand-in that records the framed bytes and the close notification.
    #[derive(Default)]
    struct FakeTls {
        written: Vec<u8>,
        closed: usize,
    }

    impl Read for FakeTls {
        fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
            Ok(0)
        }
    }

    impl Write for FakeTls {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.written.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl ferrox_core::tls::TlsProvider for FakeTls {
        fn name() -> &'static str {
            "fake"
        }

        fn suites(&self) -> Vec<String> {
            Vec::new()
        }

        fn handshake(&mut self) -> Result<(), ferrox_core::tls::TlsError> {
            Ok(())
        }

        fn alpn(&self) -> Option<&[u8]> {
            None
        }

        fn close_notify(&mut self) -> Result<(), ferrox_core::tls::TlsError> {
            self.closed += 1;
            Ok(())
        }
    }

    #[test]
    fn a_half_close_drains_the_header_before_the_notification() {
        let mut stream = LightStream::new(FakeTls::default(), vec![0xaa, 0xbb]);
        stream.shutdown_write().expect("half close");
        assert_eq!(stream.inner.written, [0xaa, 0xbb]);
        assert_eq!(stream.inner.closed, 1);
    }

    struct SlowClose {
        inner: FakeTls,
        failures: usize,
    }

    impl Read for SlowClose {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.inner.read(buf)
        }
    }

    impl Write for SlowClose {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.inner.write(buf)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            self.inner.flush()
        }
    }

    impl ferrox_core::tls::TlsProvider for SlowClose {
        fn name() -> &'static str {
            "slow-close"
        }

        fn suites(&self) -> Vec<String> {
            Vec::new()
        }

        fn handshake(&mut self) -> Result<(), ferrox_core::tls::TlsError> {
            Ok(())
        }

        fn alpn(&self) -> Option<&[u8]> {
            None
        }

        fn close_notify(&mut self) -> Result<(), ferrox_core::tls::TlsError> {
            if self.failures > 0 {
                self.failures -= 1;
                return Err(ferrox_core::tls::TlsError::Timeout);
            }
            self.inner.close_notify()
        }
    }

    #[test]
    fn a_half_close_retries_a_timed_out_notification() {
        let mut stream = LightStream::new(
            SlowClose {
                inner: FakeTls::default(),
                failures: 1,
            },
            Vec::new(),
        );
        let mut half_closed = false;
        assert!(half_close(&mut stream, true, false, &mut half_closed));
        assert!(!half_closed);
        assert!(half_close(&mut stream, true, false, &mut half_closed));
        assert!(half_closed);
        assert_eq!(stream.inner.inner.closed, 1);
    }

    /// A writer that reports one timeout before accepting bytes.
    struct SlowWriter {
        bytes: Vec<u8>,
        block: bool,
    }

    impl Write for SlowWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if self.block {
                self.block = false;
                return Err(std::io::Error::from(std::io::ErrorKind::WouldBlock));
            }
            self.bytes.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_blocked_write_resumes_without_duplicating_bytes() {
        let mut stream = LightStream::new(
            SlowWriter {
                bytes: Vec::new(),
                block: true,
            },
            vec![0xaa, 0xbb],
        );
        stream.write_all(b"hello").expect("queued");
        assert!(stream.pending_len() > 0);
        stream.flush().expect("drained");
        assert_eq!(
            stream
                .inner
                .bytes
                .windows(5)
                .filter(|window| *window == b"hello")
                .count(),
            1
        );
    }

    #[test]
    fn the_header_is_sent_before_application_data() {
        let mut stream = LightStream::new(Vec::new(), vec![0xaa, 0xbb]);
        stream.flush().expect("header");
        assert_eq!(stream.inner, vec![0xaa, 0xbb]);
        stream.write_all(b"hello").expect("first");
        assert_eq!(&stream.inner[..2], &[0xaa, 0xbb]);
        assert!(stream.inner.windows(5).any(|window| window == b"hello"));
    }

    #[test]
    fn a_flushed_header_is_not_counted_in_the_next_write_padding() {
        let header = vec![0xaa; 100];
        let mut stream = LightStream::new(Vec::new(), header.clone());
        stream.flush().expect("header");
        assert_eq!(stream.header_left, 0);
        stream.write_all(&vec![0u8; 1300]).expect("first");
        assert!(!stream.write_padding_done);
        let wire = stream.inner;
        assert_eq!(&wire[..header.len()], &header[..]);
        let frame = &wire[header.len()..];
        assert_ne!(u16::from_be_bytes([frame[0], frame[1]]), STOP_PADDING);
        assert!(frame.len() + 17 >= PADDING_MIN);
        assert!(frame.len() + 17 <= PADDING_MAX);
    }

    #[test]
    fn reads_and_writes_stop_padding_independently() {
        let mut stream = LightStream::new(io::Cursor::new(Vec::new()), Vec::new());
        stream.wire.clear();
        stream.wire.extend_from_slice(&1u16.to_be_bytes());
        stream.wire.extend_from_slice(&2u16.to_be_bytes());
        stream.wire.push(0);
        stream.wire.extend_from_slice(b"hi");
        stream.wire.extend_from_slice(&STOP_PADDING.to_be_bytes());
        stream.wire.extend_from_slice(b"rest");
        stream.wire_len = stream.wire.len();
        let mut out = [0u8; 2];
        stream.read_exact(&mut out).expect("padded");
        assert!(!stream.read_padding_done);
        assert!(!stream.write_padding_done);
        let mut first = [0u8; 1];
        stream.read_exact(&mut first).expect("stop");
        assert!(stream.read_padding_done);
        assert_eq!(&first, b"r");
        stream.write_all(b"hello").expect("write");
        assert!(!stream.write_padding_done);
        assert_ne!(stream.inner.get_ref(), b"hello");
        stream.write_all(&[0u8; PADDING_MAX]).expect("stop padding");
        assert!(stream.write_padding_done);
        let mut rest = [0u8; 3];
        stream.read_exact(&mut rest).expect("plain");
        assert_eq!(&rest, b"est");
    }

    #[test]
    fn the_first_write_pads_and_the_next_write_splits() {
        let mut stream = LightStream::new(Vec::new(), vec![0xaa, 0xbb]);
        stream.write_all(b"hello").expect("first");
        let wire = stream.inner;
        assert_eq!(&wire[..2], &[0xaa, 0xbb]);
        assert!(wire.len() + 17 >= PADDING_MIN);
        assert!(wire.len() + 17 <= PADDING_MAX);
        assert!(wire.windows(5).any(|window| window == b"hello"));
    }

    fn reference_matches(pattern: &str, name: &str) -> bool {
        let pattern = pattern.trim_end_matches('.').to_ascii_lowercase();
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        if let Some(suffix) = pattern.strip_prefix("*.") {
            return name.strip_suffix(suffix).is_some_and(|prefix| {
                prefix
                    .strip_suffix('.')
                    .is_some_and(|label| !label.is_empty() && !label.contains('.'))
            });
        }
        pattern == name
    }

    #[test]
    fn certificate_name_matching_is_unchanged() {
        let patterns = [
            "*.example.com",
            "*.example.com.",
            "edge.example",
            "EDGE.Example.",
            "*.*.example.com",
            "ü.example",
        ];
        let names = [
            "a.example.com",
            "A.Example.COM.",
            "a.b.example.com",
            "example.com",
            ".example.com",
            "edge.example",
            "other.example",
            "ü.example",
            "Ü.example",
        ];
        for pattern in patterns {
            for name in names {
                assert_eq!(
                    matches_name(pattern, name),
                    reference_matches(pattern, name),
                    "{pattern} vs {name}"
                );
            }
        }
    }
}

#[cfg(test)]
mod fill_cost {
    use super::*;

    fn old_fill<T: Read>(inner: &mut T, wire: &mut Vec<u8>) -> io::Result<bool> {
        let base = wire.len();
        let spare = wire.capacity().saturating_sub(base);
        let room = if spare == 0 {
            wire.reserve(BUFFER);
            BUFFER
        } else {
            spare.min(BUFFER)
        };
        wire.resize(base + room, 0);
        match inner.read(&mut wire[base..]) {
            Ok(0) => {
                wire.truncate(base);
                Ok(false)
            }
            Ok(count) => {
                wire.truncate(base + count);
                Ok(true)
            }
            Err(error) => {
                wire.truncate(base);
                Err(error)
            }
        }
    }

    struct Once<'a> {
        payload: &'a [u8],
        sent: bool,
    }

    impl Read for Once<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.sent {
                return Ok(0);
            }
            self.sent = true;
            let count = self.payload.len().min(buf.len());
            buf[..count].copy_from_slice(&self.payload[..count]);
            Ok(count)
        }
    }

    #[inline(never)]
    fn fill_fast(payload: &[u8], rounds: usize) -> usize {
        let mut wire = vec![0u8; BUFFER];
        let mut total = 0usize;
        for _ in 0..rounds {
            let mut probe = Once {
                payload,
                sent: false,
            };
            let count = super::fill(&mut probe, &mut wire, 0).unwrap();
            total = total.wrapping_add(count).wrapping_add(usize::from(wire[0]));
        }
        total
    }

    #[inline(never)]
    fn fill_old(payload: &[u8], rounds: usize) -> usize {
        let mut wire = Vec::with_capacity(BUFFER);
        let mut total = 0usize;
        for _ in 0..rounds {
            wire.clear();
            let mut probe = Once {
                payload,
                sent: false,
            };
            old_fill(&mut probe, &mut wire).unwrap();
            total = total
                .wrapping_add(wire.len())
                .wrapping_add(usize::from(wire[0]));
        }
        total
    }

    #[test]
    fn the_unzeroed_wire_matches_the_resized_one() {
        let payload: Vec<u8> = (0..1400).map(|at| (at * 43) as u8).collect();
        let mut fast = vec![0u8; BUFFER];
        let mut slow = Vec::with_capacity(BUFFER);
        let mut fast_probe = Once {
            payload: &payload,
            sent: false,
        };
        let mut slow_probe = Once {
            payload: &payload,
            sent: false,
        };
        let fast_count = super::fill(&mut fast_probe, &mut fast, 0).unwrap();
        old_fill(&mut slow_probe, &mut slow).unwrap();
        assert_eq!(&fast[..fast_count], &slow[..]);
        assert_eq!(fill_fast(&payload, 4), fill_old(&payload, 4));
    }
}
