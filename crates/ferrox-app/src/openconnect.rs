//! The `OpenConnect` client lane: `AnyConnect` authentication and CSTP over the userspace stack.

use std::fmt::Write as _;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, SyncSender};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ferrox_core::tls::{ClientSession, TlsConfig, TlsError, TlsProvider};
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};

use crate::conn::{Connection, dial_tcp};
use crate::json::Json;
use crate::proxy::{Destination, resolve_endpoint};
use crate::wg_stack::{self, Buf, ClientFlow, Packet, ToTunnel, UdpRoutes};
use crate::wireguard::DeviceConfig;

const HANDSHAKE_WINDOW: Duration = Duration::from_secs(60);
const DIAL_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP_TIMEOUT: Duration = Duration::from_secs(20);
const HEAD_LIMIT: usize = 64 * 1024;
const CSTP_HEADER: usize = 8;
const CSTP_MAGIC: [u8; 4] = *b"STF\x01";
const CSTP_MAX_PAYLOAD: usize = 65_535;
const CSTP_DEFAULT_MTU: u32 = 1406;
const DEFAULT_DNS: [IpAddr; 2] = [
    IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
    IpAddr::V4(Ipv4Addr::new(1, 0, 0, 1)),
];
const DEFAULT_VERSION: &str = "9.21";
const DEFAULT_AGENT: &str = "AnyConnect-compatible OpenConnect VPN Agent v9.21";
const GP_AGENT: &str = "PAN GlobalProtect";
const FORTINET_AGENT: &str = "Mozilla/5.0 SV1";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Flavor {
    AnyConnect,
    Gp,
    Fortinet,
    F5,
    Pulse,
    Nc,
}

impl Flavor {
    fn parse(raw: Option<String>) -> Result<Self, String> {
        let raw = raw.unwrap_or_else(|| "anyconnect".to_owned());
        match raw.to_ascii_lowercase().as_str() {
            "anyconnect" => Ok(Self::AnyConnect),
            "gp" => Ok(Self::Gp),
            "fortinet" => Ok(Self::Fortinet),
            "f5" => Ok(Self::F5),
            "pulse" => Ok(Self::Pulse),
            "nc" => Ok(Self::Nc),
            other => Err(format!("openconnect: unknown flavor `{other}`")),
        }
    }

    fn default_agent(self) -> &'static str {
        match self {
            Self::Gp => GP_AGENT,
            Self::Fortinet => FORTINET_AGENT,
            Self::AnyConnect | Self::F5 | Self::Pulse | Self::Nc => DEFAULT_AGENT,
        }
    }
}

fn default_reported_os() -> &'static str {
    if cfg!(target_os = "windows") {
        "win"
    } else if cfg!(target_os = "macos") {
        "mac-intel"
    } else if cfg!(target_os = "android") {
        "android"
    } else if cfg!(target_os = "ios") {
        "apple-ios"
    } else if usize::BITS == 64 {
        "linux-64"
    } else {
        "linux"
    }
}

#[derive(Clone, Debug)]
struct Mobile {
    platform_version: String,
    device_type: String,
    device_unique_id: String,
}

impl Mobile {
    fn parse(settings: &Json) -> Result<Option<Self>, String> {
        let Some(mobile) = settings.get("mobile") else {
            return Ok(None);
        };
        if !matches!(mobile, Json::Obj(_)) {
            return Err("openconnect: `mobile` is not an object".to_owned());
        }
        let field = |name: &str| {
            mobile
                .get(name)
                .and_then(Json::as_str)
                .filter(|value| !value.is_empty())
                .map(str::to_owned)
                .ok_or_else(|| format!("openconnect: `mobile.{name}` is missing"))
        };
        Ok(Some(Self {
            platform_version: field("platform_version")?,
            device_type: field("device_type")?,
            device_unique_id: field("device_unique_id")?,
        }))
    }

    fn xml(&self) -> String {
        format!(
            "<mobile><platform-version>{}</platform-version><device-type>{}</device-type><device-unique-id>{}</device-unique-id></mobile>",
            escape(&self.platform_version),
            escape(&self.device_type),
            escape(&self.device_unique_id)
        )
    }
}

#[derive(Clone, Debug)]
struct ServerUrl {
    host: String,
    port: u16,
    authority: String,
    path: String,
}

#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug)]
struct OpenConnectConfig {
    server: ServerUrl,
    username: String,
    password: String,
    auth_group: Option<String>,
    cookie: Option<String>,
    reported_os: String,
    user_agent: String,
    version: String,
    local_hostname: String,
    mobile: Option<Mobile>,
    ipv6_disabled: bool,
    xml_post_disabled: bool,
    password_authentication_disabled: bool,
    pfs: bool,
    mtu: u32,
    base_mtu: u32,
    tls: Arc<TlsConfig>,
    form_entries: Vec<(String, String)>,
    token: Option<TokenConfig>,
}

#[derive(Clone, Debug)]
struct HttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpResponse {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(have, _)| have.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

#[derive(Clone, Debug)]
struct Field {
    name: String,
    value: String,
    options: Vec<(String, String)>,
}

#[derive(Clone, Debug, Default)]
struct AuthForm {
    action: Option<String>,
    opaque: Option<String>,
    fields: Vec<Field>,
    complete: bool,
    session_token: Option<String>,
    authentication_id: Option<String>,
    message: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TokenMode {
    Totp,
    Hotp,
    Stoken,
    Oidc,
}

#[derive(Clone, Copy, Debug)]
enum OathAlgorithm {
    Sha1,
    Sha256,
    Sha512,
}

#[derive(Clone, Debug)]
struct OathConfig {
    secret: Vec<u8>,
    algorithm: OathAlgorithm,
    digits: u32,
    period: u64,
    counter: Option<u64>,
}

impl OathConfig {
    fn code(&self, counter: u64) -> String {
        let message = counter.to_be_bytes();
        let digest = match self.algorithm {
            OathAlgorithm::Sha1 => hmac_sha1(&self.secret, &message),
            OathAlgorithm::Sha256 => hmac_sha256(&self.secret, &message),
            OathAlgorithm::Sha512 => hmac_sha512(&self.secret, &message),
        };
        let offset = usize::from(digest[digest.len() - 1] & 0x0f);
        let binary = u32::from_be_bytes([
            digest[offset],
            digest[offset + 1],
            digest[offset + 2],
            digest[offset + 3],
        ]) & 0x7fff_ffff;
        let modulus = 10u32.pow(self.digits);
        format!("{:0width$}", binary % modulus, width = self.digits as usize)
    }
}

#[derive(Clone)]
struct TokenConfig {
    mode: TokenMode,
    secret: Arc<String>,
    oath: Option<OathConfig>,
    counter: Arc<AtomicU64>,
}

impl std::fmt::Debug for TokenConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenConfig")
            .field("mode", &self.mode)
            .field("secret", &"<redacted>")
            .field("counter", &self.counter.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl TokenConfig {
    fn parse(token: &Json) -> Result<Self, String> {
        if !matches!(token, Json::Obj(_)) {
            return Err("openconnect: `token` is not an object".to_owned());
        }
        let mode = token
            .get("mode")
            .and_then(Json::as_str)
            .ok_or("openconnect: `token.mode` is missing")?
            .to_ascii_lowercase();
        let mode = match mode.as_str() {
            "totp" => TokenMode::Totp,
            "hotp" => TokenMode::Hotp,
            "stoken" => TokenMode::Stoken,
            "oidc" => TokenMode::Oidc,
            other => return Err(format!("openconnect: unknown token mode `{other}`")),
        };
        let secret = match (
            token.get("secret").and_then(Json::as_str),
            token.get("secret_path").and_then(Json::as_str),
        ) {
            (Some(_), Some(_)) => {
                return Err(
                    "openconnect: set `token.secret` or `token.secret_path`, not both".to_owned(),
                );
            }
            (Some(secret), None) => secret.to_owned(),
            (None, Some(path)) => std::fs::read_to_string(path).map_err(|error| {
                format!("openconnect: cannot read `token.secret_path`: {error}")
            })?,
            (None, None) => {
                return Err(
                    "openconnect: one of `token.secret` or `token.secret_path` is required"
                        .to_owned(),
                );
            }
        };
        let secret = secret.trim().to_owned();
        if secret.is_empty() {
            return Err("openconnect: the token secret is empty".to_owned());
        }
        if secret.contains(['\r', '\n']) {
            return Err("openconnect: the token secret contains a control character".to_owned());
        }
        let configured_counter =
            token
                .get("counter")
                .and_then(Json::as_i64)
                .map_or(Ok(0), |counter| {
                    u64::try_from(counter)
                        .map_err(|_| "openconnect: `token.counter` is negative".to_owned())
                })?;
        let oath = match mode {
            TokenMode::Oidc | TokenMode::Stoken => None,
            TokenMode::Totp | TokenMode::Hotp => Some(parse_oath(&secret, mode)?),
        };
        let initial = if configured_counter != 0 {
            configured_counter
        } else {
            oath.as_ref().and_then(|oath| oath.counter).unwrap_or(0)
        };
        Ok(Self {
            mode,
            secret: Arc::new(secret),
            oath,
            counter: Arc::new(AtomicU64::new(initial)),
        })
    }

    fn is_field(&self, form: &AuthForm, field: &Field) -> bool {
        if self.mode == TokenMode::Oidc || self.mode == TokenMode::Stoken {
            return false;
        }
        let message = form.message.as_deref().unwrap_or("").to_ascii_lowercase();
        let ocserv_otp = message.contains("otp password")
            || message.contains("one time password")
            || message.contains("one time passcode");
        match field.name.as_str() {
            "secondary_password" => true,
            "password" => form.authentication_id.as_deref() == Some("challenge") || ocserv_otp,
            _ => false,
        }
    }

    fn generate(&self) -> Result<String, String> {
        self.generate_at(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
        )
    }

    fn generate_at(&self, now: u64) -> Result<String, String> {
        let oath = self
            .oath
            .as_ref()
            .ok_or("openconnect: this token has no one-time code")?;
        let counter = match self.mode {
            TokenMode::Totp => now / oath.period.max(1),
            TokenMode::Hotp => self.counter.fetch_add(1, Ordering::Relaxed),
            TokenMode::Oidc | TokenMode::Stoken => {
                return Err("openconnect: this token has no one-time code".to_owned());
            }
        };
        Ok(oath.code(counter))
    }

    fn bearer(&self) -> Option<&str> {
        (self.mode == TokenMode::Oidc).then_some(self.secret.as_str())
    }
}

fn parse_oath(secret: &str, mode: TokenMode) -> Result<OathConfig, String> {
    if secret
        .get(..10)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("otpauth://"))
    {
        return parse_otpauth(secret, mode);
    }
    Ok(OathConfig {
        secret: decode_base32(secret)?,
        algorithm: OathAlgorithm::Sha1,
        digits: 6,
        period: 30,
        counter: None,
    })
}

fn parse_otpauth(secret: &str, mode: TokenMode) -> Result<OathConfig, String> {
    let rest = secret
        .get(10..)
        .filter(|_| {
            secret
                .get(..10)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("otpauth://"))
        })
        .ok_or("openconnect: invalid `otpauth://` token URI")?;
    let (kind, query) = rest.split_once('?').unwrap_or((rest, ""));
    let kind = kind.split('/').next().unwrap_or("");
    let expected = match mode {
        TokenMode::Totp => "totp",
        TokenMode::Hotp => "hotp",
        TokenMode::Oidc => return Err("openconnect: `oidc` is not an OATH token".to_owned()),
        TokenMode::Stoken => return Err("openconnect: `stoken` is not an OATH token".to_owned()),
    };
    if !kind.eq_ignore_ascii_case(expected) {
        return Err(format!(
            "openconnect: `otpauth://{kind}` does not match token mode `{expected}`"
        ));
    }
    let mut encoded = None;
    let mut algorithm = OathAlgorithm::Sha1;
    let mut digits = 6;
    let mut period = 30;
    let mut counter = None;
    for pair in query.split('&') {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        let name = percent_decode(name).to_ascii_lowercase();
        let value = percent_decode(value);
        match name.as_str() {
            "secret" => encoded = Some(value),
            "algorithm" => {
                algorithm = match value.to_ascii_uppercase().as_str() {
                    "SHA1" => OathAlgorithm::Sha1,
                    "SHA256" => OathAlgorithm::Sha256,
                    "SHA512" => OathAlgorithm::Sha512,
                    other => {
                        return Err(format!(
                            "openconnect: unsupported otpauth algorithm `{other}`"
                        ));
                    }
                };
            }
            "digits" => {
                let parsed = value
                    .parse::<u32>()
                    .map_err(|_| "openconnect: invalid otpauth digit count".to_owned())?;
                if parsed != 6 && parsed != 8 {
                    return Err(format!(
                        "openconnect: unsupported otpauth digit count `{parsed}`"
                    ));
                }
                digits = parsed;
            }
            "period" => {
                let parsed = value
                    .parse::<u64>()
                    .map_err(|_| "openconnect: invalid otpauth period".to_owned())?;
                if parsed == 0 {
                    return Err("openconnect: otpauth period is zero".to_owned());
                }
                period = parsed;
            }
            "counter" => {
                counter = Some(
                    value
                        .parse::<u64>()
                        .map_err(|_| "openconnect: invalid otpauth counter".to_owned())?,
                );
            }
            _ => {}
        }
    }
    let encoded = encoded.ok_or("openconnect: the otpauth URI has no secret")?;
    Ok(OathConfig {
        secret: decode_base32(&encoded)?,
        algorithm,
        digits,
        period,
        counter,
    })
}

fn decode_base32(secret: &str) -> Result<Vec<u8>, String> {
    let secret = if secret
        .get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("base32:"))
    {
        &secret[7..]
    } else {
        secret
    }
    .trim()
    .trim_end_matches('=');
    if secret.is_empty() {
        return Err("openconnect: the OATH base32 secret is empty".to_owned());
    }
    let mut out = Vec::with_capacity(secret.len() * 5 / 8);
    let mut accumulator = 0u32;
    let mut bits = 0u32;
    for byte in secret.bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a',
            b'2'..=b'7' => byte - b'2' + 26,
            _ => {
                return Err("openconnect: the OATH secret is not base32".to_owned());
            }
        };
        accumulator = (accumulator << 5) | u32::from(value);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((accumulator >> bits) as u8);
            accumulator &= (1 << bits) - 1;
        }
    }
    if out.is_empty() {
        return Err("openconnect: the OATH base32 secret is empty".to_owned());
    }
    Ok(out)
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    if ferrox_core::foxy::octet_either_in(bytes, 0, b'%', b'+').is_none() {
        return value.to_owned();
    }
    let mut out = Vec::with_capacity(bytes.len());
    let ptr: *mut u8 = out.as_mut_ptr();
    let mut written = 0usize;
    let mut at = 0;
    while at < bytes.len() {
        let byte = bytes[at];
        if byte == b'+' {
            // SAFETY: `written <= at < bytes.len()`, so the slot is inside the reserved window.
            unsafe { ptr.add(written).write(b' ') };
            written += 1;
            at += 1;
        } else if byte == b'%'
            && let Some(pair) = bytes.get(at + 1..at + 3)
            && let (Some(high), Some(low)) = (
                ferrox_core::hex::digit(pair[0]),
                ferrox_core::hex::digit(pair[1]),
            )
        {
            // SAFETY: `written <= at < bytes.len()`, so the slot is inside the reserved window.
            unsafe { ptr.add(written).write(high << 4 | low) };
            written += 1;
            at += 3;
        } else {
            // SAFETY: `written <= at < bytes.len()`, so the slot is inside the reserved window.
            unsafe { ptr.add(written).write(byte) };
            written += 1;
            at += 1;
        }
    }
    // SAFETY: every written byte came from the input, a space or a decoded escape, and the capacity is the input length.
    unsafe { out.set_len(written) };
    text_from_utf8(out)
}

fn text_from_utf8(bytes: Vec<u8>) -> String {
    match String::from_utf8(bytes) {
        Ok(text) => text,
        Err(error) => String::from_utf8_lossy(error.as_bytes()).into_owned(),
    }
}

fn hmac_sha1(key: &[u8], message: &[u8]) -> Vec<u8> {
    let mut mac = Hmac::<Sha1>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(message);
    mac.finalize().into_bytes().to_vec()
}

fn hmac_sha256(key: &[u8], message: &[u8]) -> Vec<u8> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(message);
    mac.finalize().into_bytes().to_vec()
}

fn hmac_sha512(key: &[u8], message: &[u8]) -> Vec<u8> {
    let mut mac = Hmac::<Sha512>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(message);
    mac.finalize().into_bytes().to_vec()
}

type Ready = Arc<(Mutex<Option<Result<Arc<Tunnel>, String>>>, Condvar)>;

struct Tunnel {
    config: Arc<DeviceConfig>,
    tun: ToTunnel,
    routes: UdpRoutes,
    stop: Arc<AtomicBool>,
    dns_servers: Vec<IpAddr>,
    packets: SyncSender<Packet>,
}

impl std::fmt::Debug for Tunnel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tunnel")
            .field("mtu", &self.config.mtu)
            .field("dns_servers", &self.dns_servers)
            .finish_non_exhaustive()
    }
}

/// The `OpenConnect` client endpoint, ready once authentication and CSTP land.
pub(crate) struct OpenConnectOut {
    flows: Sender<ClientFlow>,
    ready: Ready,
    stop: Arc<AtomicBool>,
}

impl std::fmt::Debug for OpenConnectOut {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenConnectOut").finish_non_exhaustive()
    }
}

/// The field a config lacks, without starting the client thread a valid config owns.
pub(crate) fn refusal(settings: Option<&Json>) -> Option<String> {
    let Some(settings) = settings else {
        return Some("openconnect outbound has no settings".to_owned());
    };
    OpenConnectConfig::parse(settings)
        .err()
        .map(|reason| format!("openconnect outbound: {reason}"))
}

impl OpenConnectOut {
    pub(crate) fn new(settings: &Json) -> Result<Self, String> {
        let config = OpenConnectConfig::parse(settings)?;
        let (flows, flow_rx) = mpsc::channel();
        let (to_tunnel, from_tunnel) = mpsc::sync_channel::<Vec<u8>>(256);
        let (packets_tx, packets_rx) = mpsc::sync_channel::<Packet>(256);
        let routes: UdpRoutes = Arc::default();
        let stop = Arc::new(AtomicBool::new(false));
        let ready = Arc::new((Mutex::new(None), Condvar::new()));
        let thread_ready = Arc::clone(&ready);
        let thread_stop = Arc::clone(&stop);
        let thread_routes = Arc::clone(&routes);
        let thread_tunnel: ToTunnel = to_tunnel.into();
        std::thread::Builder::new()
            .name("ferrox-openconnect".to_owned())
            .spawn(move || {
                let outcome = run_client(
                    &config,
                    &from_tunnel,
                    packets_rx,
                    packets_tx,
                    flow_rx,
                    thread_tunnel,
                    thread_routes,
                    &thread_stop,
                    &thread_ready,
                );
                if let Err(error) = &outcome {
                    eprintln!("openconnect: {error}");
                    let (lock, condvar) = &*thread_ready;
                    let mut slot = lock
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if slot.is_none() {
                        *slot = Some(Err(error.clone()));
                        condvar.notify_all();
                    }
                }
            })
            .map_err(|error| format!("openconnect: cannot start the client thread: {error}"))?;
        Ok(Self { flows, ready, stop })
    }

    fn wait_ready(&self, timeout: Duration, cancel: Option<&AtomicBool>) -> Option<Arc<Tunnel>> {
        let (lock, condvar) = &*self.ready;
        let deadline = Instant::now() + timeout;
        let mut slot = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        loop {
            if let Some(state) = slot.as_ref() {
                return state.as_ref().ok().cloned();
            }
            if cancel.is_some_and(|cancel| cancel.load(Ordering::Relaxed)) {
                return None;
            }
            let now = Instant::now();
            if now >= deadline {
                return None;
            }
            let wait = (deadline - now).min(Duration::from_millis(50));
            let (next, _) = condvar
                .wait_timeout(slot, wait)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            slot = next;
        }
    }

    fn destinations(tunnel: &Tunnel, asked: &Destination) -> Vec<SocketAddr> {
        match asked {
            Destination::Address(address) => vec![*address],
            Destination::Name(host, port) => wg_stack::resolve_over_tunnel_within(
                &tunnel.config,
                &tunnel.tun,
                &tunnel.routes,
                &tunnel.dns_servers,
                host,
                *port,
                Duration::from_secs(5),
            )
            .into_iter()
            .collect(),
        }
    }

    pub(crate) fn serve_tcp(&self, client: Connection, asked: &Destination, prefix: &[u8]) {
        let Some(tunnel) = self.wait_ready(HANDSHAKE_WINDOW + Duration::from_secs(5), None) else {
            eprintln!("openconnect: the tunnel is not ready");
            return;
        };
        let destinations = Self::destinations(&tunnel, asked);
        if destinations.is_empty() {
            eprintln!("openconnect: cannot resolve {}", asked.authority());
            return;
        }
        if self
            .flows
            .send(ClientFlow {
                client,
                destinations,
                prefix: prefix.to_vec(),
                lease: None,
                ready: None,
                cancelled: Some(Arc::clone(&tunnel.stop)),
            })
            .is_err()
        {
            eprintln!("openconnect: the userspace stack is gone");
        }
    }

    pub(crate) fn serve_udp(
        &self,
        relay: &UdpSocket,
        associate: Option<&Connection>,
        peer: Option<IpAddr>,
        cancel: Option<&AtomicBool>,
    ) {
        if cancel.is_some_and(|cancel| cancel.load(Ordering::Relaxed)) {
            return;
        }
        let Some(tunnel) = self.wait_ready(HANDSHAKE_WINDOW + Duration::from_secs(5), cancel)
        else {
            eprintln!("openconnect: the tunnel is not ready");
            return;
        };
        let stop = Arc::clone(&tunnel.stop);
        let cancel = cancel.unwrap_or_else(|| stop.as_ref());
        let config = Arc::clone(&tunnel.config);
        let tun = tunnel.tun.clone();
        let routes = Arc::clone(&tunnel.routes);
        let servers = tunnel.dns_servers.clone();
        let _ = wg_stack::client_udp(
            relay,
            &config,
            &tun,
            &routes,
            associate,
            peer,
            &|host, port| {
                wg_stack::resolve_over_tunnel_within(
                    &config,
                    &tun,
                    &routes,
                    &servers,
                    host,
                    port,
                    Duration::from_secs(5),
                )
                .into_iter()
                .collect()
            },
            0,
            Some(cancel),
        );
    }
}

impl Drop for OpenConnectOut {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

#[allow(clippy::too_many_arguments)]
fn run_client(
    config: &OpenConnectConfig,
    from_tunnel: &Receiver<Vec<u8>>,
    packets: Receiver<Packet>,
    packets_tx: SyncSender<Packet>,
    flows: Receiver<ClientFlow>,
    to_tunnel: ToTunnel,
    routes: UdpRoutes,
    stop: &Arc<AtomicBool>,
    ready: &Ready,
) -> Result<(), String> {
    let cookie = authenticate(config)?;
    let (mut session, negotiated) = connect_cstp(config, &cookie)?;
    let mut device = DeviceConfig {
        secret: [0; 32],
        addresses: negotiated.addresses,
        peers: Vec::new(),
        mtu: negotiated.mtu as usize,
        reserved: [0; 3],
        is_client: Some(true),
        no_kernel_tun: true,
        large_segments: false,
        dns: negotiated.dns.clone(),
    };
    if device.addresses.is_empty() {
        return Err("openconnect: the server supplied no tunnel address".to_owned());
    }
    if device.mtu < 576 {
        return Err(format!(
            "openconnect: the server supplied a tunnel MTU below 576: {}",
            device.mtu
        ));
    }
    if device.dns.is_empty() {
        device.dns = DEFAULT_DNS.to_vec();
    }
    let dns_servers = device.dns.clone();
    let device = Arc::new(device);
    let stack_config = Arc::clone(&device);
    let stack_to_tunnel = to_tunnel.clone();
    let stack_routes = Arc::clone(&routes);
    std::thread::Builder::new()
        .name("ferrox-openconnect-stack".to_owned())
        .spawn(move || {
            wg_stack::client(
                (*stack_config).clone(),
                stack_to_tunnel,
                packets,
                flows,
                0,
                wg_stack::TUNNEL_FRAGMENT,
                stack_routes,
                None,
                None,
                None,
            );
        })
        .map_err(|error| format!("openconnect: cannot start the stack thread: {error}"))?;
    let tunnel = Arc::new(Tunnel {
        config: device,
        tun: to_tunnel,
        routes,
        stop: Arc::clone(stop),
        dns_servers,
        packets: packets_tx,
    });
    {
        let (lock, condvar) = &**ready;
        let mut slot = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *slot = Some(Ok(Arc::clone(&tunnel)));
        condvar.notify_all();
    }
    session
        .get_ref()
        .set_read_timeout(Some(Duration::from_millis(50)))
        .map_err(|error| format!("openconnect: cannot arm the tunnel read timeout: {error}"))?;
    session
        .get_ref()
        .set_write_timeout(Some(Duration::from_secs(10)))
        .map_err(|error| format!("openconnect: cannot arm the tunnel write timeout: {error}"))?;
    run_tunnel(
        &mut session,
        from_tunnel,
        &tunnel,
        stop,
        negotiated.keepalive,
    )
    .map_err(|error| format!("openconnect: tunnel: {error}"))?;
    Ok(())
}

impl OpenConnectConfig {
    fn parse(settings: &Json) -> Result<Self, String> {
        let flavor = Flavor::parse(string(settings, "flavor"))?;
        let server = ServerUrl::parse(
            settings
                .get("server")
                .and_then(Json::as_str)
                .ok_or("openconnect: no `server`")?,
        )?;
        let username = string(settings, "username").unwrap_or_default();
        let password = string(settings, "password").unwrap_or_default();
        let auth_group = string(settings, "auth_group").filter(|value| !value.is_empty());
        let cookie = string(settings, "cookie")
            .and_then(|raw| cookie_value(&raw, flavor))
            .filter(|value| !value.is_empty());
        let reported_os = string(settings, "reported_os")
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| default_reported_os().to_owned());
        let user_agent = string(settings, "user_agent")
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| flavor.default_agent().to_owned());
        let version = string(settings, "version").unwrap_or_else(|| DEFAULT_VERSION.to_owned());
        let local_hostname = string(settings, "local_hostname")
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| "localhost".to_owned());
        let mobile = Mobile::parse(settings)?;
        let ipv6_disabled = settings
            .get("ipv6_disabled")
            .and_then(Json::as_bool)
            .unwrap_or(false);
        let xml_post_disabled = settings
            .get("xml_post_disabled")
            .and_then(Json::as_bool)
            .unwrap_or(false);
        let password_authentication_disabled = settings
            .get("password_authentication_disabled")
            .and_then(Json::as_bool)
            .unwrap_or(false);
        let pfs = settings.get("pfs").and_then(Json::as_bool).unwrap_or(false);
        let mtu = settings.get("mtu").and_then(Json::as_u32).unwrap_or(0);
        let base_mtu = settings.get("base_mtu").and_then(Json::as_u32).unwrap_or(0);
        if mtu > u32::from(u16::MAX) || base_mtu > u32::from(u16::MAX) {
            return Err(
                "openconnect: `mtu` or `base_mtu` is past the packet path's ceiling".to_owned(),
            );
        }
        let form_entries = settings
            .get("form_entries")
            .and_then(Json::as_arr)
            .unwrap_or_default()
            .iter()
            .filter_map(|entry| {
                let name = entry.get("name").and_then(Json::as_str)?;
                let value = entry.get("value").and_then(Json::as_str).unwrap_or("");
                Some((name.to_owned(), value.to_owned()))
            })
            .collect();
        let token = settings.get("token").map(TokenConfig::parse).transpose()?;
        let tls = openconnect_tls(settings, &server)?;
        Ok(Self {
            server,
            username,
            password,
            auth_group,
            cookie,
            reported_os,
            user_agent,
            version,
            local_hostname,
            mobile,
            ipv6_disabled,
            xml_post_disabled,
            password_authentication_disabled,
            pfs,
            mtu,
            base_mtu,
            tls,
            form_entries,
            token,
        })
    }
}

fn cookie_value(raw: &str, flavor: Flavor) -> Option<String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    let named = |name: &str| {
        raw.split(';').find_map(|part| {
            let (key, value) = part.trim().split_once('=')?;
            (key.eq_ignore_ascii_case(name) && !value.is_empty()).then(|| value.to_owned())
        })
    };
    match flavor {
        Flavor::AnyConnect => {
            named("webvpn").or_else(|| (!raw.contains('=')).then(|| raw.to_owned()))
        }
        Flavor::Nc => named("DSID").or_else(|| (!raw.contains('=')).then(|| raw.to_owned())),
        Flavor::Fortinet => {
            named("SVPNCOOKIE").or_else(|| (!raw.contains('=')).then(|| raw.to_owned()))
        }
        Flavor::F5 => named("MRHSession").map(|session| match named("F5_ST") {
            Some(st) => format!("MRHSession={session}; F5_ST={st}"),
            None => format!("MRHSession={session}"),
        }),
        Flavor::Pulse | Flavor::Gp => Some(raw.to_owned()),
    }
}

impl ServerUrl {
    fn parse(raw: &str) -> Result<Self, String> {
        let raw = raw.trim();
        let with_scheme = if raw.contains("://") {
            raw.to_owned()
        } else {
            format!("https://{raw}")
        };
        let rest = with_scheme
            .strip_prefix("https://")
            .ok_or("openconnect: `server` must use https")?;
        if rest.contains('@') || rest.contains('?') || rest.contains('#') {
            return Err(
                "openconnect: `server` has user information, a query or a fragment".to_owned(),
            );
        }
        let (authority, path) = match rest.find('/') {
            Some(at) => (&rest[..at], &rest[at..]),
            None => (rest, "/"),
        };
        if authority.is_empty() {
            return Err("openconnect: `server` has no host".to_owned());
        }
        let (host, port) = split_authority(authority)?;
        Ok(Self {
            host,
            port,
            authority: authority.to_owned(),
            path: if path.is_empty() { "/" } else { path }.to_owned(),
        })
    }
}

fn split_authority(authority: &str) -> Result<(String, u16), String> {
    if let Some(rest) = authority.strip_prefix('[') {
        let end = rest
            .find(']')
            .ok_or("openconnect: the server's IPv6 literal is not closed")?;
        let host = rest[..end].to_owned();
        let port = match rest.get(end + 1..) {
            Some("") | None => 443,
            Some(rest) => rest
                .strip_prefix(':')
                .ok_or("openconnect: the server's IPv6 literal has trailing bytes")?
                .parse()
                .map_err(|_| "openconnect: the server's port is not a number".to_owned())?,
        };
        return Ok((host, port));
    }
    match authority.rsplit_once(':') {
        Some((host, port))
            if !port.is_empty() && port.bytes().all(|byte| byte.is_ascii_digit()) =>
        {
            Ok((
                host.to_owned(),
                port.parse()
                    .map_err(|_| "openconnect: the server's port is not a number".to_owned())?,
            ))
        }
        _ => Ok((authority.to_owned(), 443)),
    }
}

fn openconnect_tls(settings: &Json, server: &ServerUrl) -> Result<Arc<TlsConfig>, String> {
    let tls = settings.get("tls");
    let mut pairs = Vec::new();
    let server_name = tls
        .and_then(|tls| tls.get("server_name"))
        .and_then(Json::as_str)
        .filter(|name| !name.is_empty())
        .unwrap_or(&server.host);
    pairs.push(("serverName".to_owned(), Json::Str(server_name.to_owned())));
    if matches!(
        tls.and_then(|tls| tls.get("insecure")),
        Some(Json::Bool(true))
    ) {
        pairs.push(("allowInsecure".to_owned(), Json::Bool(true)));
    }
    if matches!(
        tls.and_then(|tls| tls.get("system_trust_disabled")),
        Some(Json::Bool(true))
    ) {
        pairs.push(("disableSystemRoot".to_owned(), Json::Bool(true)));
    }
    let pins = list(tls, "peer_fingerprint");
    if !pins.is_empty() {
        pairs.push(("pinnedPeerCertSha256".to_owned(), Json::Str(pins.join(","))));
    }
    let mut certificates = Vec::new();
    if let Some(path) = tls
        .and_then(|tls| tls.get("certificate_authority_path"))
        .and_then(Json::as_str)
        .filter(|path| !path.is_empty())
    {
        pairs.push(("caCertFile".to_owned(), Json::Str(path.to_owned())));
    }
    for authority in list(tls, "certificate_authority") {
        certificates.push(Json::Obj(vec![
            ("certificate".to_owned(), Json::Str(authority.to_owned())),
            ("usage".to_owned(), Json::Str("verify".to_owned())),
        ]));
    }
    let certificate = joined(tls, "client_certificate");
    let key = joined(tls, "client_key");
    let certificate_file = tls
        .and_then(|tls| tls.get("client_certificate_path"))
        .and_then(Json::as_str)
        .filter(|path| !path.is_empty());
    let key_file = tls
        .and_then(|tls| tls.get("client_key_path"))
        .and_then(Json::as_str)
        .filter(|path| !path.is_empty());
    if let (Some(certificate), Some(key)) = (certificate.as_deref(), key.as_deref()) {
        certificates.push(Json::Obj(vec![
            ("certificate".to_owned(), Json::Str(certificate.to_owned())),
            ("key".to_owned(), Json::Str(key.to_owned())),
            ("usage".to_owned(), Json::Str("encipherment".to_owned())),
        ]));
    } else if let (Some(certificate_file), Some(key_file)) = (certificate_file, key_file) {
        certificates.push(Json::Obj(vec![
            (
                "certificateFile".to_owned(),
                Json::Str(certificate_file.to_owned()),
            ),
            ("keyFile".to_owned(), Json::Str(key_file.to_owned())),
            ("usage".to_owned(), Json::Str("encipherment".to_owned())),
        ]));
    } else if certificate.is_some()
        || key.is_some()
        || certificate_file.is_some()
        || key_file.is_some()
    {
        return Err("openconnect: a client certificate needs both halves".to_owned());
    }
    if !certificates.is_empty() {
        pairs.push(("certificates".to_owned(), Json::Arr(certificates)));
    }
    let outbound = Json::Obj(vec![(
        "streamSettings".to_owned(),
        Json::Obj(vec![
            ("security".to_owned(), Json::Str("tls".to_owned())),
            ("tlsSettings".to_owned(), Json::Obj(pairs)),
        ]),
    )]);
    crate::config::outbound_tls(&outbound, server_name)
        .map_err(|error| format!("openconnect: TLS: {error}"))
}

fn list<'a>(settings: Option<&'a Json>, key: &str) -> Vec<&'a str> {
    match settings.and_then(|settings| settings.get(key)) {
        Some(Json::Str(value)) if !value.is_empty() => vec![value.as_str()],
        Some(Json::Arr(values)) => values.iter().filter_map(Json::as_str).collect(),
        _ => Vec::new(),
    }
}

fn joined(settings: Option<&Json>, key: &str) -> Option<String> {
    let values = list(settings, key);
    (!values.is_empty()).then(|| values.join("\n"))
}

fn string(settings: &Json, key: &str) -> Option<String> {
    settings.get(key).and_then(Json::as_str).map(str::to_owned)
}

fn connect_tls(config: &OpenConnectConfig) -> Result<ClientSession<Connection>, String> {
    let address = resolve_endpoint(&config.server.host, config.server.port).ok_or_else(|| {
        format!(
            "openconnect: cannot resolve `{}:{}`",
            config.server.host, config.server.port
        )
    })?;
    let stream = dial_tcp(&address, DIAL_TIMEOUT).map_err(|error| {
        format!(
            "openconnect: cannot connect to {}:{}: {error}",
            config.server.host, config.server.port
        )
    })?;
    stream
        .set_read_timeout(Some(HTTP_TIMEOUT))
        .map_err(|error| format!("openconnect: cannot arm the read timeout: {error}"))?;
    stream
        .set_write_timeout(Some(HTTP_TIMEOUT))
        .map_err(|error| format!("openconnect: cannot arm the write timeout: {error}"))?;
    let mut session = ferrox_core::tls::connect(&config.tls, stream)
        .map_err(|error| format!("openconnect: TLS setup: {error}"))?;
    session.handshake().map_err(|error| match error {
        TlsError::BadCertificate(reason) => {
            format!("openconnect: TLS certificate refused: {reason}")
        }
        other => format!("openconnect: TLS handshake: {other}"),
    })?;
    Ok(session)
}

fn authenticate(config: &OpenConnectConfig) -> Result<String, String> {
    if let Some(cookie) = config.cookie.as_deref() {
        return Ok(cookie.to_owned());
    }
    let mut cookie = None;
    let mut form = if config.xml_post_disabled {
        request_form(config, &config.server.path, "GET", &[], None, &mut cookie)?
    } else {
        let body = initial_xml(config);
        let form = request_form(
            config,
            &config.server.path,
            "POST",
            &[("Content-Type", "application/xml; charset=utf-8")],
            Some(&body),
            &mut cookie,
        )?;
        if form.action.is_none() && !form.complete && form.session_token.is_none() {
            request_form(config, &config.server.path, "GET", &[], None, &mut cookie)?
        } else {
            form
        }
    };
    for _ in 0..10 {
        if let Some(token) = form.session_token.as_deref() {
            return Ok(token.to_owned());
        }
        if form.complete {
            return cookie.filter(|cookie| !cookie.is_empty()).ok_or_else(|| {
                "openconnect: authentication succeeded without a webvpn cookie".to_owned()
            });
        }
        if config.password_authentication_disabled && form.action.is_some() {
            return Err("openconnect: password authentication is disabled".to_owned());
        }
        let Some(action) = form.action.as_deref() else {
            return Err("openconnect: the authentication form has no action".to_owned());
        };
        let body = reply_xml(config, &form)?;
        let headers = [("Content-Type", "application/xml; charset=utf-8")];
        form = request_form(config, action, "POST", &headers, Some(&body), &mut cookie)?;
    }
    Err("openconnect: too many authentication forms".to_owned())
}

fn request_form(
    config: &OpenConnectConfig,
    target: &str,
    method: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
    cookie: &mut Option<String>,
) -> Result<AuthForm, String> {
    let response = request(config, target, method, headers, body, cookie.as_deref())?;
    if let Some(set_cookie) = response.header("set-cookie")
        && let Some(value) = set_cookie_value(set_cookie, "webvpn")
    {
        *cookie = Some(value);
    }
    if !(200..300).contains(&response.status) {
        return Err(format!(
            "openconnect: authentication returned HTTP {}",
            response.status
        ));
    }
    let text = text_from_utf8(response.body);
    let form = parse_auth_form(&text);
    if let Some(token) = form.session_token.clone() {
        *cookie = Some(token);
    }
    Ok(form)
}

fn request(
    config: &OpenConnectConfig,
    target: &str,
    method: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
    cookie: Option<&str>,
) -> Result<HttpResponse, String> {
    let target = target_path(target, &config.server)?;
    let mut session = connect_tls(config)?;
    let mut request = String::new();
    let _ = write!(
        request,
        "{method} {target} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {}\r\nAccept: */*\r\nConnection: close\r\n",
        config.server.authority, config.user_agent
    );
    if let Some(token) = config.token.as_ref().and_then(TokenConfig::bearer) {
        let _ = write!(request, "Authorization: Bearer {token}\r\n");
    }
    for (name, value) in headers {
        let _ = write!(request, "{name}: {value}\r\n");
    }
    if let Some(cookie) = cookie {
        let _ = write!(request, "Cookie: webvpn={cookie}\r\n");
    }
    if let Some(body) = body {
        let _ = write!(request, "Content-Length: {}\r\n", body.len());
    }
    request.push_str("\r\n");
    session
        .write_all(request.as_bytes())
        .map_err(|error| format!("openconnect: HTTP request: {error}"))?;
    if let Some(body) = body {
        session
            .write_all(body)
            .map_err(|error| format!("openconnect: HTTP body: {error}"))?;
    }
    session
        .flush()
        .map_err(|error| format!("openconnect: HTTP flush: {error}"))?;
    read_response(&mut session)
}

fn target_path(target: &str, server: &ServerUrl) -> Result<String, String> {
    if let Some(rest) = target.strip_prefix("https://") {
        let (authority, path) = match rest.find('/') {
            Some(at) => (&rest[..at], &rest[at..]),
            None => (rest, "/"),
        };
        if !authority.eq_ignore_ascii_case(&server.authority) {
            return Err("openconnect: an authentication form points at another host".to_owned());
        }
        return Ok(path.to_owned());
    }
    if let Some(rest) = target.strip_prefix("//") {
        let (authority, path) = match rest.find('/') {
            Some(at) => (&rest[..at], &rest[at..]),
            None => (rest, "/"),
        };
        if !authority.eq_ignore_ascii_case(&server.authority) {
            return Err("openconnect: an authentication form points at another host".to_owned());
        }
        return Ok(path.to_owned());
    }
    if target.starts_with('/') {
        return Ok(target.to_owned());
    }
    let base = server.path.rsplit_once('/').map_or("/", |(base, _)| base);
    Ok(format!("{base}/{target}"))
}

fn read_response(session: &mut ClientSession<Connection>) -> Result<HttpResponse, String> {
    let text = text_from_utf8(read_head(session)?);
    let mut lines = text.split("\r\n");
    let status_line = lines
        .next()
        .ok_or("openconnect: the HTTP response has no status line")?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .ok_or("openconnect: the HTTP response has no status code")?
        .parse()
        .map_err(|_| "openconnect: the HTTP status is not a number".to_owned())?;
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_owned(), value.trim().to_owned()));
        }
    }
    let body = read_body(session, status, &headers)?;
    Ok(HttpResponse {
        status,
        headers,
        body,
    })
}

fn read_head(session: &mut ClientSession<Connection>) -> Result<Vec<u8>, String> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while head.len() < HEAD_LIMIT {
        session
            .read_exact(&mut byte)
            .map_err(|error| format!("openconnect: HTTP head: {error}"))?;
        head.push(byte[0]);
        if head.ends_with(b"\r\n\r\n") {
            return Ok(head);
        }
    }
    Err("openconnect: the HTTP head is too long".to_owned())
}

fn read_body(
    session: &mut ClientSession<Connection>,
    status: u16,
    headers: &[(String, String)],
) -> Result<Vec<u8>, String> {
    if matches!(status, 204 | 304) {
        return Ok(Vec::new());
    }
    let length = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .map(|(_, value)| {
            value
                .parse::<usize>()
                .map_err(|_| "openconnect: the HTTP content length is not a number".to_owned())
        })
        .transpose()?;
    let chunked = headers.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case("transfer-encoding")
            && value
                .rsplit(',')
                .next()
                .is_some_and(|token| token.trim().eq_ignore_ascii_case("chunked"))
    });
    if chunked {
        return read_chunked(session);
    }
    if let Some(length) = length {
        let mut body = vec![0u8; length];
        session
            .read_exact(&mut body)
            .map_err(|error| format!("openconnect: HTTP body: {error}"))?;
        return Ok(body);
    }
    let mut body = Vec::new();
    session
        .read_to_end(&mut body)
        .map_err(|error| format!("openconnect: HTTP body: {error}"))?;
    Ok(body)
}

fn read_chunked(session: &mut ClientSession<Connection>) -> Result<Vec<u8>, String> {
    let mut body = Vec::new();
    loop {
        let line = read_line(session)?;
        let size = usize::from_str_radix(line.split(';').next().unwrap_or("").trim(), 16)
            .map_err(|_| "openconnect: the HTTP chunk size is not hex".to_owned())?;
        if size == 0 {
            while !read_line(session)?.is_empty() {}
            return Ok(body);
        }
        let mut chunk = vec![0u8; size];
        session
            .read_exact(&mut chunk)
            .map_err(|error| format!("openconnect: HTTP chunk: {error}"))?;
        body.extend_from_slice(&chunk);
        let mut crlf = [0u8; 2];
        session
            .read_exact(&mut crlf)
            .map_err(|error| format!("openconnect: HTTP chunk end: {error}"))?;
        if crlf != *b"\r\n" {
            return Err("openconnect: the HTTP chunk is not CRLF terminated".to_owned());
        }
    }
}

fn read_line(session: &mut ClientSession<Connection>) -> Result<String, String> {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    while line.len() < HEAD_LIMIT {
        session
            .read_exact(&mut byte)
            .map_err(|error| format!("openconnect: HTTP line: {error}"))?;
        if byte[0] == b'\n' {
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            return Ok(text_from_utf8(line));
        }
        line.push(byte[0]);
    }
    Err("openconnect: the HTTP line is too long".to_owned())
}

fn set_cookie_value(header: &str, name: &str) -> Option<String> {
    header.split(';').find_map(|part| {
        let (key, value) = part.trim().split_once('=')?;
        (key.eq_ignore_ascii_case(name) && !value.is_empty()).then(|| value.to_owned())
    })
}

fn initial_xml(config: &OpenConnectConfig) -> Vec<u8> {
    let mut xml = String::new();
    let _ = write!(
        xml,
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><config-auth client=\"vpn\" type=\"init\" aggregate-auth-version=\"2\"><version who=\"vpn\">{}</version><device-id>{}</device-id><capabilities><auth-method>single-sign-on-v2</auth-method></capabilities><group-access>https://{}{}</group-access>",
        escape(&config.version),
        escape(&config.reported_os),
        config.server.authority,
        config.server.path
    );
    if let Some(group) = config.auth_group.as_deref() {
        let _ = write!(xml, "<group-select>{}</group-select>", escape(group));
    }
    if let Some(mobile) = config.mobile.as_ref() {
        xml.push_str(&mobile.xml());
    }
    xml.push_str("</config-auth>");
    xml.into_bytes()
}

fn reply_xml(config: &OpenConnectConfig, form: &AuthForm) -> Result<Vec<u8>, String> {
    let mut xml = String::new();
    let _ = write!(
        xml,
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><config-auth client=\"vpn\" type=\"auth-reply\" aggregate-auth-version=\"2\"><version who=\"vpn\">{}</version><device-id>{}</device-id><capabilities><auth-method>single-sign-on-v2</auth-method></capabilities>",
        escape(&config.version),
        escape(&config.reported_os)
    );
    if let Some(opaque) = form.opaque.as_deref() {
        xml.push_str(opaque);
    }
    xml.push_str("<auth>");
    let mut group = config.auth_group.clone();
    let mut token_value: Option<String> = None;
    for field in &form.fields {
        if field.name == "group_list" {
            group = group.or_else(|| {
                field
                    .options
                    .iter()
                    .find(|(value, _)| value == &field.value)
                    .or_else(|| field.options.first())
                    .map(|(value, _)| value.clone())
            });
            continue;
        }
        let name = match field.name.as_str() {
            "answer" | "whichpin" | "new_password" => "password",
            "verify_pin" | "verify_password" => continue,
            other => other,
        };
        let value = match config.token.as_ref() {
            Some(token) if token.is_field(form, field) => {
                if let Some(value) = &token_value {
                    value.clone()
                } else {
                    let value = token.generate()?;
                    token_value = Some(value.clone());
                    value
                }
            }
            _ => field_value(config, field),
        };
        let _ = write!(xml, "<{name}>{}</{name}>", escape(&value));
    }
    xml.push_str("</auth>");
    if let Some(group) = group.filter(|group| !group.is_empty()) {
        let _ = write!(xml, "<group-select>{}</group-select>", escape(&group));
    }
    if let Some(mobile) = config.mobile.as_ref() {
        xml.push_str(&mobile.xml());
    }
    xml.push_str("</config-auth>");
    Ok(xml.into_bytes())
}

fn field_value(config: &OpenConnectConfig, field: &Field) -> String {
    match field.name.as_str() {
        "username" => config.username.clone(),
        "password" | "answer" | "whichpin" | "new_password" => config.password.clone(),
        "group_list" => field.value.clone(),
        name => config
            .form_entries
            .iter()
            .find(|(have, _)| have == name)
            .map_or_else(|| field.value.clone(), |(_, value)| value.clone()),
    }
}

fn parse_auth_form(xml: &str) -> AuthForm {
    let authentication_id = tag_attribute(xml, "auth", "id");
    let mut form = AuthForm {
        action: tag_attribute(xml, "form", "action"),
        opaque: element(xml, "opaque"),
        complete: authentication_id.as_deref() == Some("success")
            || xml.contains("<authentication-complete"),
        session_token: element_text(xml, "session-token"),
        authentication_id,
        message: element_text(xml, "message"),
        fields: Vec::new(),
    };
    let mut rest = xml;
    while let Some(start) = rest.find("<input") {
        rest = &rest[start..];
        let Some(end) = rest.find('>') else {
            break;
        };
        let tag = &rest[..=end];
        if let Some(name) = attribute(tag, "name") {
            let value = attribute(tag, "value").unwrap_or_default();
            form.fields.push(Field {
                name,
                value,
                options: Vec::new(),
            });
        }
        rest = &rest[end + 1..];
    }
    rest = xml;
    while let Some(start) = rest.find("<select") {
        rest = &rest[start..];
        let Some(end) = rest.find("</select>") else {
            break;
        };
        let block = &rest[..end + "</select>".len()];
        let name = attribute(block, "name").unwrap_or_default();
        let mut options = Vec::new();
        let mut selected = String::new();
        let mut options_rest = block;
        while let Some(at) = options_rest.find("<option") {
            options_rest = &options_rest[at..];
            let Some(close) = options_rest.find('>') else {
                break;
            };
            let tag = &options_rest[..=close];
            let value = attribute(tag, "value").unwrap_or_default();
            if attribute(tag, "selected").is_some() {
                selected.clone_from(&value);
            }
            options.push((value, String::new()));
            options_rest = &options_rest[close + 1..];
        }
        form.fields.push(Field {
            name,
            value: selected,
            options,
        });
        rest = &rest[end + "</select>".len()..];
    }
    form
}

fn element(xml: &str, name: &str) -> Option<String> {
    let open = format!("<{name}");
    let close = format!("</{name}>");
    let start = xml.find(&open)?;
    let end = xml[start..].find(&close)? + start + close.len();
    Some(xml[start..end].to_owned())
}

fn element_text(xml: &str, name: &str) -> Option<String> {
    let open = format!("<{name}");
    let close = format!("</{name}>");
    let start = xml.find(&open)?;
    let after = xml[start..].find('>')? + start + 1;
    let end = xml[after..].find(&close)? + after;
    Some(unescape(xml[after..end].trim()))
}

fn tag_attribute(xml: &str, tag: &str, name: &str) -> Option<String> {
    let open = format!("<{tag}");
    let start = xml.find(&open)?;
    let end = xml[start..].find('>')? + start;
    attribute(&xml[start..=end], name)
}

fn attribute(tag: &str, name: &str) -> Option<String> {
    let mut rest = tag;
    loop {
        let at = rest.find(name)?;
        let before = rest[..at].chars().next_back();
        let after = rest[at + name.len()..].chars().next();
        if before.is_some_and(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_')
            || after.is_some_and(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_')
        {
            rest = &rest[at + name.len()..];
            continue;
        }
        let tail = rest[at + name.len()..].trim_start();
        let Some(tail) = tail.strip_prefix('=') else {
            return Some(String::new());
        };
        let tail = tail.trim_start();
        let quote = tail.chars().next()?;
        if quote != '"' && quote != '\'' {
            return None;
        }
        let tail = &tail[quote.len_utf8()..];
        let end = tail.find(quote)?;
        return Some(unescape(&tail[..end]));
    }
}

fn escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

fn unescape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut rest = value;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        let Some(end) = rest.find(';') else {
            out.push_str(rest);
            return out;
        };
        let entity = &rest[1..end];
        match entity {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            _ if entity.starts_with("#x") => {
                if let Ok(code) = u32::from_str_radix(&entity[2..], 16)
                    && let Some(ch) = char::from_u32(code)
                {
                    out.push(ch);
                }
            }
            _ if entity.starts_with('#') => {
                if let Ok(code) = entity[1..].parse::<u32>()
                    && let Some(ch) = char::from_u32(code)
                {
                    out.push(ch);
                }
            }
            _ => {
                out.push('&');
                out.push_str(entity);
                out.push(';');
            }
        }
        rest = &rest[end + 1..];
    }
    out.push_str(rest);
    out
}

#[derive(Clone, Debug)]
struct Negotiated {
    addresses: Vec<IpAddr>,
    dns: Vec<IpAddr>,
    mtu: u32,
    keepalive: Option<Duration>,
}

fn connect_cstp(
    config: &OpenConnectConfig,
    cookie: &str,
) -> Result<(ClientSession<Connection>, Negotiated), String> {
    let mut session = connect_tls(config)?;
    let base_mtu = if config.base_mtu == 0 {
        CSTP_DEFAULT_MTU
    } else {
        config.base_mtu.max(1280)
    };
    let mtu = if config.mtu == 0 {
        base_mtu.saturating_sub(28)
    } else {
        config.mtu
    };
    let mut request = format!(
        "CONNECT /CSCOSSLC/tunnel HTTP/1.1\r\nHost: {}\r\nUser-Agent: {}\r\nCookie: webvpn={}\r\nX-CSTP-Version: 1\r\nX-CSTP-Hostname: {}\r\nX-CSTP-Protocol: Copyright (c) 2004 Cisco Systems, Inc.\r\nX-CSTP-Base-MTU: {}\r\nX-CSTP-MTU: {}\r\n",
        config.server.authority, config.user_agent, cookie, config.local_hostname, base_mtu, mtu
    );
    if config.ipv6_disabled {
        request.push_str("X-CSTP-Address-Type: IPv4\r\n");
    } else {
        request.push_str("X-CSTP-Address-Type: IPv6,IPv4\r\nX-CSTP-Full-IPv6-Capability: true\r\n");
    }
    if config.pfs {
        request.push_str("X-CSTP-PFS: true\r\n");
    }
    request.push_str("\r\n");
    session
        .write_all(request.as_bytes())
        .map_err(|error| format!("openconnect: CSTP CONNECT: {error}"))?;
    session
        .flush()
        .map_err(|error| format!("openconnect: CSTP CONNECT flush: {error}"))?;
    let text = text_from_utf8(read_head(&mut session)?);
    let mut lines = text.split("\r\n");
    let status = lines
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|status| status.parse::<u16>().ok())
        .ok_or("openconnect: the CSTP response has no status")?;
    if status != 200 {
        return Err(format!("openconnect: CSTP CONNECT returned HTTP {status}"));
    }
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_owned(), value.trim().to_owned()));
        }
    }
    let negotiated = cstp_config(&headers)?;
    Ok((session, negotiated))
}

fn cstp_config(headers: &[(String, String)]) -> Result<Negotiated, String> {
    let mut addresses = Vec::new();
    let mut dns = Vec::new();
    let mut netmask4 = None;
    let mut netmask6 = None;
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("x-cstp-netmask") {
            if value.contains(':') {
                netmask6 = Some(value.clone());
            } else {
                netmask4 = Some(value.clone());
            }
        }
    }
    let mut metadata6 = Vec::new();
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("x-cstp-address-ip6") {
            let address = value.split('/').next().unwrap_or(value);
            if let Ok(address) = IpAddr::from_str(address.trim()) {
                metadata6.push(address);
            }
        }
    }
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("x-cstp-address") {
            let address = value.split('/').next().unwrap_or(value);
            let address = IpAddr::from_str(address.trim())
                .map_err(|_| format!("openconnect: invalid X-CSTP-Address `{value}`"))?;
            if address.is_ipv6() && metadata6.is_empty() {
                metadata6.push(address);
            } else {
                addresses.push(address);
            }
        }
    }
    if addresses.is_empty() || !addresses.iter().any(IpAddr::is_ipv6) {
        addresses.extend(metadata6);
    }
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("x-cstp-dns") || name.eq_ignore_ascii_case("x-cstp-dns-ip6") {
            for address in value.split(',') {
                if let Ok(address) = IpAddr::from_str(address.trim()) {
                    dns.push(address);
                }
            }
        }
    }
    let mtu = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("x-cstp-mtu"))
        .and_then(|(_, value)| value.trim().parse::<u32>().ok())
        .unwrap_or(CSTP_DEFAULT_MTU);
    let keepalive = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("x-cstp-keepalive"))
        .and_then(|(_, value)| value.trim().parse::<u64>().ok())
        .filter(|seconds| *seconds > 0)
        .map(Duration::from_secs);
    let _ = (netmask4, netmask6);
    Ok(Negotiated {
        addresses,
        dns,
        mtu,
        keepalive,
    })
}

struct CstpReader {
    header: [u8; CSTP_HEADER],
    at: usize,
    payload: Vec<u8>,
    want: usize,
}

impl CstpReader {
    fn new() -> Self {
        Self {
            header: [0; CSTP_HEADER],
            at: 0,
            payload: Vec::new(),
            want: 0,
        }
    }

    fn read<R: Read>(&mut self, session: &mut R) -> io::Result<Option<(u8, Vec<u8>)>> {
        while self.at < CSTP_HEADER {
            match session.read(&mut self.header[self.at..]) {
                Ok(0) => return Err(io::Error::from(io::ErrorKind::UnexpectedEof)),
                Ok(size) => self.at += size,
                Err(error) if is_timeout(&error) => return Ok(None),
                Err(error) => return Err(error),
            }
        }
        if self.header[..4] != CSTP_MAGIC || self.header[7] != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "openconnect: invalid CSTP header",
            ));
        }
        let length = usize::from(u16::from_be_bytes([self.header[4], self.header[5]]));
        if self.payload.len() < length {
            self.payload.resize(length, 0);
        }
        while self.want < length {
            match session.read(&mut self.payload[self.want..length]) {
                Ok(0) => return Err(io::Error::from(io::ErrorKind::UnexpectedEof)),
                Ok(size) => self.want += size,
                Err(error) if is_timeout(&error) => return Ok(None),
                Err(error) => return Err(error),
            }
        }
        let packet_type = self.header[6];
        let payload = self.payload[..length].to_vec();
        self.at = 0;
        self.want = 0;
        Ok(Some((packet_type, payload)))
    }
}

fn run_tunnel(
    session: &mut ClientSession<Connection>,
    from_tunnel: &Receiver<Vec<u8>>,
    tunnel: &Tunnel,
    stop: &AtomicBool,
    keepalive: Option<Duration>,
) -> io::Result<()> {
    let mut reader = CstpReader::new();
    let mut last_keepalive = Instant::now();
    loop {
        if stop.load(Ordering::Relaxed) {
            return Ok(());
        }
        for _ in 0..64 {
            match from_tunnel.try_recv() {
                Ok(packet) => write_cstp(session, 0, &packet)?,
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => return Ok(()),
            }
        }
        if keepalive.is_some_and(|interval| last_keepalive.elapsed() >= interval) {
            write_cstp(session, 7, &[])?;
            last_keepalive = Instant::now();
        }
        match reader.read(session)? {
            Some((0, payload)) => {
                if tunnel
                    .packets
                    .send(Packet {
                        peer: [0; 32],
                        bytes: Buf::Vec(payload),
                        at: 0,
                    })
                    .is_err()
                {
                    return Ok(());
                }
            }
            Some((3, _)) => write_cstp(session, 4, &[])?,
            Some((packet_type, _)) if packet_type == 5 || packet_type == 9 => return Ok(()),
            _ => {}
        }
    }
}

fn cstp_frame(packet_type: u8, payload: &[u8]) -> io::Result<Vec<u8>> {
    if payload.len() > CSTP_MAX_PAYLOAD {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "openconnect: CSTP payload is too long",
        ));
    }
    let mut packet = Vec::with_capacity(CSTP_HEADER + payload.len());
    packet.extend_from_slice(&CSTP_MAGIC);
    packet.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    packet.push(packet_type);
    packet.push(0);
    packet.extend_from_slice(payload);
    Ok(packet)
}

fn write_cstp(
    session: &mut ClientSession<Connection>,
    packet_type: u8,
    payload: &[u8],
) -> io::Result<()> {
    session.write_all(&cstp_frame(packet_type, payload)?)?;
    session.flush()
}

fn is_timeout(error: &io::Error) -> bool {
    TlsError::is_timeout(error)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_server_url_adds_https_and_keeps_its_port() {
        let server = ServerUrl::parse("https://vpn.test:8443/group").expect("parses");
        assert_eq!(server.host, "vpn.test");
        assert_eq!(server.port, 8443);
        assert_eq!(server.authority, "vpn.test:8443");
        assert_eq!(server.path, "/group");
        let server = ServerUrl::parse("vpn.test").expect("parses");
        assert_eq!(server.host, "vpn.test");
        assert_eq!(server.port, 443);
        assert_eq!(server.path, "/");
        let server = ServerUrl::parse("https://[::1]/").expect("parses");
        assert_eq!(server.host, "::1");
        assert_eq!(server.port, 443);
        assert!(ServerUrl::parse("http://vpn.test").is_err());
        assert!(ServerUrl::parse("vpn.test?group=x").is_err());
    }

    #[test]
    fn an_auth_action_resolves_against_the_server_path() {
        let server = ServerUrl::parse("vpn.test/group").expect("parses");
        assert_eq!(target_path("auth", &server).expect("path"), "/auth");
        assert_eq!(target_path("/auth", &server).expect("path"), "/auth");
        assert_eq!(
            target_path("https://vpn.test/auth", &server).expect("path"),
            "/auth"
        );
        assert!(target_path("https://other.test/auth", &server).is_err());
    }

    #[test]
    fn a_cstp_frame_is_the_magic_the_length_and_the_type() {
        assert_eq!(
            cstp_frame(0, b"abc").expect("fits"),
            b"STF\x01\x00\x03\x00\x00abc"
        );
        assert_eq!(
            cstp_frame(7, b"").expect("fits"),
            b"STF\x01\x00\x00\x07\x00"
        );
        let oversized = vec![0u8; CSTP_MAX_PAYLOAD + 1];
        assert!(cstp_frame(0, &oversized).is_err());
    }

    struct Trickle {
        data: Vec<u8>,
    }

    impl Read for Trickle {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            if self.data.is_empty() {
                return Err(io::Error::from(io::ErrorKind::WouldBlock));
            }
            let size = self.data.len().min(buffer.len());
            buffer[..size].copy_from_slice(&self.data[..size]);
            self.data.drain(..size);
            Ok(size)
        }
    }

    #[test]
    fn a_cstp_reader_waits_for_a_short_header_and_payload() {
        let mut reader = CstpReader::new();
        let frame = cstp_frame(0, b"abc").expect("fits");
        let mut wire = Trickle {
            data: frame[..5].to_vec(),
        };
        assert_eq!(reader.read(&mut wire).expect("reads"), None);
        wire.data.extend_from_slice(&frame[5..]);
        assert_eq!(
            reader.read(&mut wire).expect("reads"),
            Some((0, b"abc".to_vec()))
        );
    }

    #[test]
    fn cstp_headers_give_the_addresses_dns_mtu_and_keepalive() {
        let headers = vec![
            ("X-CSTP-Address".to_owned(), "10.8.0.2".to_owned()),
            ("X-CSTP-Address-IP6".to_owned(), "2001:db8::2/64".to_owned()),
            ("X-CSTP-DNS".to_owned(), "10.8.0.1".to_owned()),
            ("X-CSTP-MTU".to_owned(), "1399".to_owned()),
            ("X-CSTP-Keepalive".to_owned(), "30".to_owned()),
        ];
        let negotiated = cstp_config(&headers).expect("reads");
        assert_eq!(negotiated.mtu, 1399);
        assert_eq!(negotiated.keepalive, Some(Duration::from_secs(30)));
        assert!(
            negotiated
                .addresses
                .contains(&IpAddr::V4(Ipv4Addr::new(10, 8, 0, 2)))
        );
        assert!(negotiated.addresses.iter().any(IpAddr::is_ipv6));
        assert_eq!(negotiated.dns, [IpAddr::V4(Ipv4Addr::new(10, 8, 0, 1))]);
    }

    #[test]
    fn oath_codes_match_the_reference_vectors() {
        let hotp = OathConfig {
            secret: b"12345678901234567890".to_vec(),
            algorithm: OathAlgorithm::Sha1,
            digits: 6,
            period: 30,
            counter: None,
        };
        assert_eq!(hotp.code(0), "755224");
        assert_eq!(hotp.code(1), "287082");
        let totp = OathConfig { digits: 8, ..hotp };
        assert_eq!(totp.code(59 / 30), "94287082");
        assert_eq!(totp.code(1_111_111_109 / 30), "07081804");
    }

    #[test]
    fn a_totp_token_fills_the_secondary_password_field() {
        let token = TokenConfig::parse(
            &crate::json::parse(r#"{"mode":"totp","secret":"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"}"#)
                .expect("parses"),
        )
        .expect("token");
        let secondary = Field {
            name: "secondary_password".to_owned(),
            value: String::new(),
            options: Vec::new(),
        };
        let password = Field {
            name: "password".to_owned(),
            value: String::new(),
            options: Vec::new(),
        };
        let challenge = AuthForm {
            authentication_id: Some("challenge".to_owned()),
            ..AuthForm::default()
        };
        assert!(token.is_field(&challenge, &secondary));
        assert!(token.is_field(&challenge, &password));
        assert_eq!(token.generate_at(59).expect("code"), "287082");
        let stable = AuthForm {
            authentication_id: Some("main".to_owned()),
            ..AuthForm::default()
        };
        assert!(!token.is_field(&stable, &password));
    }

    #[test]
    fn an_otpauth_uri_and_an_oidc_bearer_are_read() {
        let token = TokenConfig::parse(
            &crate::json::parse(
                r#"{"mode":"hotp","secret":"otpauth://hotp/Test?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&counter=1&digits=8"}"#,
            )
            .expect("parses"),
        )
        .expect("token");
        assert_eq!(token.generate_at(0).expect("code"), "94287082");
        let bearer = TokenConfig::parse(
            &crate::json::parse(r#"{"mode":"oidc","secret":"access-token"}"#).expect("parses"),
        )
        .expect("token");
        assert_eq!(bearer.bearer(), Some("access-token"));
    }

    #[test]
    fn an_auth_form_reads_the_action_fields_and_session_token() {
        let form = parse_auth_form(
            "<form action=\"/auth\"><input name=\"username\" value=\"u\"/><select name=\"group_list\"><option value=\"g\" selected>G</option></select><session-token>tok</session-token></form>",
        );
        assert_eq!(form.action.as_deref(), Some("/auth"));
        assert_eq!(form.session_token.as_deref(), Some("tok"));
        assert_eq!(form.fields.len(), 2);
        assert_eq!(form.fields[1].value, "g");
        assert_eq!(
            set_cookie_value("webvpn=abc; path=/", "webvpn").as_deref(),
            Some("abc")
        );
    }

    #[test]
    fn every_flavor_and_stoken_configuration_is_accepted() {
        for flavor in ["anyconnect", "gp", "fortinet", "f5", "pulse", "nc", "GP"] {
            let config = OpenConnectConfig::parse(
                &crate::json::parse(&format!(r#"{{"server":"vpn.test","flavor":"{flavor}"}}"#))
                    .expect("parses"),
            )
            .expect("flavor builds");
            let expected = match flavor.to_ascii_lowercase().as_str() {
                "gp" => GP_AGENT,
                "fortinet" => FORTINET_AGENT,
                _ => DEFAULT_AGENT,
            };
            assert_eq!(config.user_agent, expected);
        }
        let config = OpenConnectConfig::parse(
            &crate::json::parse(
                r#"{"server":"vpn.test","token":{"mode":"stoken","secret":"ctf","pin":"1234"}}"#,
            )
            .expect("parses"),
        )
        .expect("stoken builds");
        assert!(config.token.is_some());
        assert!(
            OpenConnectConfig::parse(
                &crate::json::parse(r#"{"server":"vpn.test","flavor":"unknown"}"#).expect("parses")
            )
            .is_err()
        );
    }

    #[test]
    fn cookies_are_read_in_each_flavor_format() {
        assert_eq!(
            cookie_value("webvpn=abc; path=/", Flavor::AnyConnect).as_deref(),
            Some("abc")
        );
        assert_eq!(
            cookie_value("raw-cookie", Flavor::AnyConnect).as_deref(),
            Some("raw-cookie")
        );
        assert_eq!(
            cookie_value("DSID=xyz; other=1", Flavor::Nc).as_deref(),
            Some("xyz")
        );
        assert_eq!(
            cookie_value("SVPNCOOKIE=forti; path=/", Flavor::Fortinet).as_deref(),
            Some("forti")
        );
        assert_eq!(
            cookie_value("MRHSession=s; F5_ST=st", Flavor::F5).as_deref(),
            Some("MRHSession=s; F5_ST=st")
        );
        assert_eq!(cookie_value("raw", Flavor::Pulse).as_deref(), Some("raw"));
    }

    #[test]
    fn mobile_identity_requires_all_three_fields_and_enters_the_xml() {
        let config = OpenConnectConfig::parse(
            &crate::json::parse(
                r#"{"server":"vpn.test","mobile":{"platform_version":"17.1","device_type":"iPhone","device_unique_id":"dev"}}"#,
            )
            .expect("parses"),
        )
        .expect("mobile builds");
        let xml = String::from_utf8(initial_xml(&config)).expect("utf8");
        assert!(xml.contains("<platform-version>17.1</platform-version>"));
        assert!(xml.contains("<device-type>iPhone</device-type>"));
        assert!(xml.contains("<device-unique-id>dev</device-unique-id>"));
        assert!(
            OpenConnectConfig::parse(
                &crate::json::parse(
                    r#"{"server":"vpn.test","mobile":{"platform_version":"17.1"}}"#
                )
                .expect("parses")
            )
            .is_err()
        );
    }
}

#[cfg(test)]
mod percent_cost {
    fn old_decode(value: &str) -> String {
        let bytes = value.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut index = 0;
        while index < bytes.len() {
            match bytes[index] {
                b'%' if index + 2 < bytes.len() => {
                    let high = (bytes[index + 1] as char).to_digit(16);
                    let low = (bytes[index + 2] as char).to_digit(16);
                    if let (Some(high), Some(low)) = (high, low) {
                        out.push((high * 16 + low) as u8);
                        index += 3;
                        continue;
                    }
                    out.push(bytes[index]);
                }
                b'+' => out.push(b' '),
                byte => out.push(byte),
            }
            index += 1;
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    #[inline(never)]
    fn percent_fast(value: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(super::percent_decode(std::hint::black_box(value)).len());
        }
        total
    }

    #[inline(never)]
    fn percent_old(value: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(old_decode(std::hint::black_box(value)).len());
        }
        total
    }

    #[test]
    fn the_anyconnect_percent_decode_costs_the_run() {
        let plain = "a-plain-return-to-path-with-no-escape".repeat(4);
        assert_eq!(percent_fast(&plain, 4), percent_old(&plain, 4));
        let escaped = "a%20b%2Fc%3Dd+e".repeat(16);
        assert_eq!(percent_fast(&escaped, 4), percent_old(&escaped, 4));
        let (decoded, counts) =
            ferrox_core::alloc_count::measure(|| super::percent_decode(&escaped));
        assert_eq!(decoded, old_decode(&escaped));
        assert_eq!(
            counts.allocs, 1,
            "one buffer moves into the string: {counts:?}"
        );
        assert_eq!(
            decoded.capacity(),
            escaped.len(),
            "the input-sized buffer is kept"
        );
        let (_, old_counts) = ferrox_core::alloc_count::measure(|| old_decode(&escaped));
        assert_eq!(
            old_counts.allocs, 2,
            "the old lossy copy allocated twice: {old_counts:?}"
        );
        for value in [
            "",
            "%",
            "%2",
            "%2G",
            "%zz",
            "+",
            "a+b",
            "a%2fb",
            "a%2Fb",
            "%E2%82%AC",
            "%FF",
            "é",
            "a?b",
        ] {
            assert_eq!(super::percent_decode(value), old_decode(value), "{value:?}");
        }
        let alphabet = ['%', '2', 'F', 'g', '+', 'a'];
        let mut buf = String::new();
        for len in 0..=4usize {
            let count = alphabet.len().pow(u32::try_from(len).expect("fits"));
            for code in 0..count {
                let mut rest = code;
                buf.clear();
                for _ in 0..len {
                    buf.push(alphabet[rest % alphabet.len()]);
                    rest /= alphabet.len();
                }
                assert_eq!(super::percent_decode(&buf), old_decode(&buf), "{buf:?}");
            }
        }
    }
}

#[cfg(test)]
mod line_cost {
    use super::text_from_utf8;

    const LINE: &str = "Content-Security-Policy: default-src 'none'; connect-src 'self'; frame-ancestors 'none'; script-src 'nonce-1a2b3c4d5e6f'";

    #[allow(clippy::needless_pass_by_value)]
    fn old_line(line: Vec<u8>) -> String {
        String::from_utf8_lossy(&line).into_owned()
    }

    #[inline(never)]
    fn line_fast(rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let line = std::hint::black_box(LINE.as_bytes().to_vec());
            total = total.wrapping_add(text_from_utf8(line).len());
        }
        total
    }

    #[inline(never)]
    fn line_old(rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let line = std::hint::black_box(LINE.as_bytes().to_vec());
            total = total.wrapping_add(old_line(line).len());
        }
        total
    }

    #[test]
    fn the_http_head_line_costs_one_buffer() {
        assert_eq!(line_fast(4), line_old(4));
        let want = old_line(LINE.as_bytes().to_vec());
        let (line, counts) =
            ferrox_core::alloc_count::measure(|| text_from_utf8(LINE.as_bytes().to_vec()));
        assert_eq!(line, want);
        assert_eq!(
            counts.allocs, 1,
            "only the caller's buffer is allocated; it moves into the line string: {counts:?}"
        );
        assert_eq!(
            line.capacity(),
            LINE.len(),
            "the input-sized buffer is kept"
        );
        let (_, old_counts) =
            ferrox_core::alloc_count::measure(|| old_line(LINE.as_bytes().to_vec()));
        assert_eq!(
            old_counts.allocs, 2,
            "the old lossy copy allocated twice: {old_counts:?}"
        );
        for value in [
            b"".as_slice(),
            b"HTTP/1.1 200 OK",
            b"\xFF",
            b"x-\xE2\x82\xAC",
            b"broken\xE2\x82",
        ] {
            let value = value.to_vec();
            assert_eq!(text_from_utf8(value.clone()), old_line(value));
        }
    }
}
