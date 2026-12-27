use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, ToSocketAddrs, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use ferrox_core::shadowquic as wire;
use ferrox_core::shadowquic::{Address, BrutalConfigCore, BrutalCore, SocksAddr};
use ring::{digest, hmac};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::ring::{cipher_suite, default_provider};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{DigitallySignedStruct, Error as TlsError, SignatureScheme};

use crate::conn::Connection;
use crate::json::Json;
use crate::proxy::{self, Destination, Duplicate, HalfShut, LaneWrite, Push, Settle};
use crate::shadowquic_crypto::{self, QUIC_VERSION_1};
use crate::shadowquic_jls::{JlsClientConfig, JlsServerConfig, JlsUser};
use crate::shadowquic_quic::congestion::{
    Controller, ControllerFactory, ControllerMetrics, CubicConfig, NewRenoConfig,
};
use crate::shadowquic_quic::crypto::{CryptoError, HmacKey};
use crate::shadowquic_quic::{
    ClientConfig, Connection as QuicConnection, ConnectionError, ConnectionHandle, DatagramEvent,
    Dir, Endpoint, EndpointConfig, Event, IdleTimeout, MtuDiscoveryConfig, ReadError,
    ReadableError, RttEstimator, ServerConfig, StreamEvent, StreamId, Transmit, TransportConfig,
    VarInt, WriteError,
};

const POLL: Duration = Duration::from_millis(20);
const IO_WAIT: Duration = Duration::from_millis(20);
const UDP_IDLE: Duration = Duration::from_secs(60);
const FORWARD_IDLE: Duration = Duration::from_secs(120);
const MAX_UDP_FRAME: usize = 65535;
const MAX_PENDING_UDP_PER_ID: usize = 32;
const MAX_PENDING_UDP_IDS: usize = 1024;
const MAX_PENDING_UDP_BYTES: usize = 1024 * 1024;
const MAX_UDP_TARGETS: usize = 256;
const MAX_UDP_CONTROL_FRAME: usize = 2 + 255 + 2 + 2;
const MAX_WINDOW_BASE: u64 = 4 * 12_500_000 * 100 / 1000;
const MAX_STREAM_WINDOW: u64 = MAX_WINDOW_BASE;
const MAX_SEND_WINDOW: u64 = MAX_WINDOW_BASE * 8;
const MAX_DATAGRAM_WINDOW: u64 = MAX_WINDOW_BASE * 2;
const DEFAULT_OUTBOUND_STREAMS: u32 = 500;
const DEFAULT_INBOUND_STREAMS: u32 = 1000;

type Shared = Arc<std::sync::atomic::AtomicBool>;

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

const RATE_LIMIT_BURST_PERIOD: Duration = Duration::from_millis(10);
const MAX_PACKET_BUFFER_SIZE: f64 = 1452.0;

struct BitRateLimiter {
    unlimited: bool,
    rate_bytes_per_sec: f64,
    burst: f64,
    available: f64,
    last: Instant,
}

impl BitRateLimiter {
    #[allow(clippy::cast_precision_loss)]
    fn new(rate_bps: u64) -> Self {
        let now = Instant::now();
        if rate_bps == 0 || rate_bps == u64::MAX {
            return Self {
                unlimited: true,
                rate_bytes_per_sec: 0.0,
                burst: 0.0,
                available: 0.0,
                last: now,
            };
        }
        let rate_bytes_per_sec = rate_bps as f64 / 8.0;
        let burst = (rate_bytes_per_sec * RATE_LIMIT_BURST_PERIOD.as_secs_f64())
            .max(MAX_PACKET_BUFFER_SIZE);
        Self {
            unlimited: false,
            rate_bytes_per_sec,
            burst,
            available: burst,
            last: now,
        }
    }

    #[allow(clippy::cast_precision_loss)]
    fn allow(&mut self, bytes: usize) -> bool {
        if self.unlimited {
            return true;
        }
        let now = Instant::now();
        if let Some(elapsed) = now.checked_duration_since(self.last) {
            self.available =
                (self.available + elapsed.as_secs_f64() * self.rate_bytes_per_sec).min(self.burst);
            self.last = now;
        }
        let need = bytes as f64;
        if need > self.available {
            return false;
        }
        self.available -= need;
        true
    }
}

struct ResetKey(hmac::Key);

impl HmacKey for ResetKey {
    fn sign(&self, data: &[u8], out: &mut [u8]) {
        let tag = hmac::sign(&self.0, data);
        let bytes = tag.as_ref();
        let n = out.len().min(bytes.len());
        out[..n].copy_from_slice(&bytes[..n]);
    }

    fn signature_len(&self) -> usize {
        32
    }

    fn verify(&self, data: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
        hmac::verify(&self.0, data, signature).map_err(|_| CryptoError)
    }
}

fn reset_key() -> Arc<dyn HmacKey> {
    let mut bytes = [0u8; 32];
    let rng = ring::rand::SystemRandom::new();
    let _ = ring::rand::SecureRandom::fill(&rng, &mut bytes);
    Arc::new(ResetKey(hmac::Key::new(hmac::HMAC_SHA256, &bytes)))
}

#[derive(Debug)]
struct JlsVerifier;

impl ServerCertVerifier for JlsVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[derive(Clone, Debug)]
struct BrutalParams {
    bandwidth: u64,
    min_window: u64,
    cwnd_gain: f64,
    min_ack_rate: f64,
    min_sample_count: u64,
    ack_compensate: bool,
}

impl Default for BrutalParams {
    fn default() -> Self {
        Self {
            bandwidth: 10_000_000,
            min_window: 16 * 1024,
            cwnd_gain: 1.10,
            min_ack_rate: 0.8,
            min_sample_count: 50,
            ack_compensate: false,
        }
    }
}

#[derive(Clone)]
struct BrutalAdapter {
    inner: BrutalCore,
}

struct BrutalFactory {
    config: BrutalConfigCore,
}

impl ControllerFactory for BrutalFactory {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(BrutalAdapter {
            inner: BrutalCore::new(self.config.clone(), now, current_mtu),
        })
    }
}

impl Controller for BrutalAdapter {
    fn initial_window(&self) -> u64 {
        self.inner.initial_window()
    }

    fn window(&self) -> u64 {
        self.inner.window_cached()
    }

    fn on_sent(&mut self, now: Instant, bytes: u64, last_packet_number: u64) {
        let _ = (now, last_packet_number);
        self.inner.on_sent(bytes);
    }

    fn on_ack(
        &mut self,
        _now: Instant,
        _sent: Instant,
        bytes: u64,
        _app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.inner.on_ack_bytes(bytes, rtt.get());
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        _in_flight: u64,
        _app_limited: bool,
        _largest_packet_num_acked: Option<u64>,
    ) {
        self.inner.on_end_acks(now);
    }

    fn on_congestion_event(
        &mut self,
        _now: Instant,
        _sent: Instant,
        _is_persistent_congestion: bool,
        _is_ecn: bool,
        lost_bytes: u64,
    ) {
        self.inner.on_loss_bytes(lost_bytes);
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.inner.on_mtu_update(new_mtu);
    }

    fn into_any(self: Box<Self>) -> Box<dyn std::any::Any> {
        self
    }
}

const MODE_CUBIC: u8 = 0;
const MODE_NEWRENO: u8 = 1;
const MODE_BBR: u8 = 2;
const MODE_BRUTAL: u8 = 3;

fn controller_mode(cc: &str, brutal: bool) -> u8 {
    if brutal || cc == "brutal" {
        return MODE_BRUTAL;
    }
    match cc {
        "cubic" => MODE_CUBIC,
        "new_reno" | "new-reno" | "reno" => MODE_NEWRENO,
        _ => MODE_BBR,
    }
}

fn parse_quic_version(value: &str) -> Option<u32> {
    let normalized = value.trim().to_ascii_lowercase().replace('_', "-");
    match normalized.as_str() {
        "v1" | "1" | "rfc9000" | "rfc-9000" => Some(QUIC_VERSION_1),
        "v2" | "2" | "rfc9369" | "rfc-9369" => Some(shadowquic_crypto::QUIC_VERSION_2),
        _ => None,
    }
}

fn parse_quic_versions(node: Option<&Json>) -> Result<Vec<u32>, String> {
    let Some(node) = node else {
        return Ok(vec![QUIC_VERSION_1]);
    };
    let values: Vec<String> = match node {
        Json::Arr(items) => items
            .iter()
            .map(|item| {
                item.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| "shadowquic quic-versions entries must be strings".to_owned())
            })
            .collect::<Result<_, _>>()?,
        Json::Str(value) => value
            .split(|c: char| c == ',' || c.is_whitespace())
            .filter(|part| !part.trim().is_empty())
            .map(str::to_owned)
            .collect(),
        _ => {
            return Err("shadowquic quic-versions must be a string or array".to_owned());
        }
    };
    if values.is_empty() {
        return Ok(vec![QUIC_VERSION_1]);
    }
    let mut versions = Vec::new();
    for value in values {
        let Some(version) = parse_quic_version(&value) else {
            return Err(format!(
                "unsupported QUIC version {value:?} (supported: v1, v2)"
            ));
        };
        if !versions.contains(&version) {
            versions.push(version);
        }
    }
    Ok(versions)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CipherPreference {
    Aes128Gcm,
    Chacha20Poly1305,
    Aes256Gcm,
}

impl CipherPreference {
    fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().replace('_', "-").as_str() {
            "aes128-gcm" | "aes-128-gcm" | "aes128gcm" | "tls-aes-128-gcm-sha256" => {
                Some(Self::Aes128Gcm)
            }
            "chacha20-poly1305" | "chacha20poly1305" | "tls-chacha20-poly1305-sha256" => {
                Some(Self::Chacha20Poly1305)
            }
            "aes256-gcm" | "aes-256-gcm" | "aes256gcm" | "tls-aes-256-gcm-sha384" => {
                Some(Self::Aes256Gcm)
            }
            _ => None,
        }
    }

    fn suite(self) -> rustls::SupportedCipherSuite {
        match self {
            Self::Aes128Gcm => cipher_suite::TLS13_AES_128_GCM_SHA256,
            Self::Chacha20Poly1305 => cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
            Self::Aes256Gcm => cipher_suite::TLS13_AES_256_GCM_SHA384,
        }
    }
}

fn parse_cipher_preference(node: Option<&Json>) -> Vec<CipherPreference> {
    let Some(node) = node else {
        return Vec::new();
    };
    let values: Vec<&str> = match node {
        Json::Arr(items) => items.iter().filter_map(Json::as_str).collect(),
        Json::Str(text) => text
            .split(|c: char| c == ',' || c.is_whitespace())
            .filter(|part| !part.is_empty())
            .collect(),
        _ => Vec::new(),
    };
    let explicit_empty = matches!(node, Json::Arr(items) if items.is_empty());
    let mut out = Vec::new();
    for value in values {
        if let Some(preference) = CipherPreference::parse(value)
            && !out.contains(&preference)
        {
            out.push(preference);
        }
    }
    if (explicit_empty || !out.is_empty()) && !out.contains(&CipherPreference::Aes128Gcm) {
        out.push(CipherPreference::Aes128Gcm);
    }
    out
}

fn duration_field(node: Option<&Json>, default: Duration) -> Duration {
    let Some(node) = node else {
        return default;
    };
    match node {
        Json::Num(n) if *n >= 0.0 => Duration::from_millis(*n as u64),
        Json::Str(text) => {
            let text = text.trim();
            if let Some(value) = text.strip_suffix("ms") {
                return value
                    .trim()
                    .parse::<u64>()
                    .map_or(default, Duration::from_millis);
            }
            if let Some(value) = text.strip_suffix("min") {
                return value
                    .trim()
                    .parse::<u64>()
                    .map_or(default, |v| Duration::from_secs(v.saturating_mul(60)));
            }
            if let Some(value) = text.strip_suffix('s') {
                return value
                    .trim()
                    .parse::<u64>()
                    .map_or(default, Duration::from_secs);
            }
            if let Some(value) = text.strip_suffix('m') {
                return value
                    .trim()
                    .parse::<u64>()
                    .map_or(default, |v| Duration::from_secs(v.saturating_mul(60)));
            }
            text.parse::<u64>().map_or(default, Duration::from_millis)
        }
        _ => default,
    }
}

fn parse_port_hopping(node: Option<&Json>) -> (bool, Duration, Duration) {
    let default_interval = Duration::from_secs(120);
    let default_jitter = Duration::from_secs(30);
    let Some(node) = node else {
        return (false, default_interval, default_jitter);
    };
    match node {
        Json::Bool(enable) => (*enable, default_interval, default_jitter),
        Json::Obj(_) => (
            node.get("enable")
                .or_else(|| node.get("enabled"))
                .and_then(Json::as_bool)
                .unwrap_or(false),
            duration_field(
                node.get("interval")
                    .or_else(|| node.get("interval_ms"))
                    .or_else(|| node.get("intervalMs")),
                default_interval,
            ),
            duration_field(
                node.get("interval_jitter")
                    .or_else(|| node.get("interval-jitter"))
                    .or_else(|| node.get("intervalJitter"))
                    .or_else(|| node.get("jitter")),
                default_jitter,
            ),
        ),
        _ => (false, default_interval, default_jitter),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BbrProfile {
    Conservative,
    Standard,
    Aggressive,
}

#[derive(Clone, Copy)]
struct BbrTuning {
    high_gain: f64,
    high_cwnd_gain: f64,
    cwnd_gain: f64,
    startup_rounds: u64,
    loss_multiplier: f64,
    drain_to_target: bool,
    detect_overshooting: bool,
    ack_aggregation: bool,
}

impl BbrProfile {
    fn parse(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "conservative" => Self::Conservative,
            "aggressive" => Self::Aggressive,
            _ => Self::Standard,
        }
    }

    fn tuning(self) -> BbrTuning {
        match self {
            Self::Conservative => BbrTuning {
                high_gain: 2.25,
                high_cwnd_gain: 1.75,
                cwnd_gain: 1.75,
                startup_rounds: 2,
                loss_multiplier: 1.0,
                drain_to_target: true,
                detect_overshooting: true,
                ack_aggregation: false,
            },
            Self::Standard => BbrTuning {
                high_gain: 2.89,
                high_cwnd_gain: 2.0,
                cwnd_gain: 2.0,
                startup_rounds: 3,
                loss_multiplier: 2.0,
                drain_to_target: false,
                detect_overshooting: false,
                ack_aggregation: false,
            },
            Self::Aggressive => BbrTuning {
                high_gain: 3.0,
                high_cwnd_gain: 2.25,
                cwnd_gain: 2.5,
                startup_rounds: 4,
                loss_multiplier: 2.0,
                drain_to_target: false,
                detect_overshooting: false,
                ack_aggregation: true,
            },
        }
    }
}

fn bbr_profile_of(node: Option<&Json>) -> String {
    node.and_then(Json::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
}

struct SwitchState {
    mode: AtomicU8,
    bandwidth: AtomicU64,
}

impl SwitchState {
    fn new(mode: u8, bandwidth: u64) -> Self {
        Self {
            mode: AtomicU8::new(mode),
            bandwidth: AtomicU64::new(bandwidth),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BbrMode {
    Startup,
    Drain,
    ProbeDown,
    ProbeCruise,
    ProbeRefill,
    ProbeUp,
}

#[derive(Clone)]
struct ProfileBbr {
    tuning: BbrTuning,
    mtu: u64,
    cwnd: u64,
    initial: u64,
    min_cwnd: u64,
    mode: BbrMode,
    min_rtt: Duration,
    max_bandwidth: u64,
    samples: VecDeque<(Instant, u64)>,
    inflight: u64,
    inflight_hi: Option<u64>,
    inflight_lo: Option<u64>,
    round_end_packet: u64,
    max_sent_packet: u64,
    full_bw: u64,
    full_bw_rounds: u64,
    ack_epoch_start: Option<Instant>,
    ack_epoch_bytes: u64,
    ack_agg_max: u64,
}

#[allow(clippy::cast_precision_loss)]
impl ProfileBbr {
    fn new(profile: BbrProfile, cwnd: u32, initial_mtu: u16, current_mtu: u16) -> Self {
        let mtu = u64::from(current_mtu.max(1));
        let initial = if cwnd > 0 {
            u64::from(cwnd) * u64::from(initial_mtu.max(1))
        } else {
            10 * mtu
        };
        let initial = initial.max(4 * mtu);
        Self {
            tuning: profile.tuning(),
            mtu,
            cwnd: initial,
            initial,
            min_cwnd: 4 * mtu,
            mode: BbrMode::Startup,
            min_rtt: Duration::ZERO,
            max_bandwidth: 0,
            samples: VecDeque::new(),
            inflight: 0,
            inflight_hi: None,
            inflight_lo: None,
            round_end_packet: 0,
            max_sent_packet: 0,
            full_bw: 0,
            full_bw_rounds: 0,
            ack_epoch_start: None,
            ack_epoch_bytes: 0,
            ack_agg_max: 0,
        }
    }

    fn bdp(&self) -> f64 {
        self.max_bandwidth as f64 * self.min_rtt.as_secs_f64()
    }

    fn pacing_gain(&self) -> f64 {
        match self.mode {
            BbrMode::Startup => self.tuning.high_gain,
            BbrMode::Drain => 1.0 / self.tuning.high_gain,
            BbrMode::ProbeDown => 0.9,
            BbrMode::ProbeCruise | BbrMode::ProbeRefill => 1.0,
            BbrMode::ProbeUp => 1.25,
        }
    }

    fn update_bandwidth(&mut self, now: Instant, bytes: u64, sent: Instant, app_limited: bool) {
        if app_limited || self.min_rtt.is_zero() {
            return;
        }
        let elapsed = now.saturating_duration_since(sent);
        if elapsed.is_zero() {
            return;
        }
        let rate = (bytes as f64 / elapsed.as_secs_f64()) as u64;
        self.samples.push_back((now, rate));
        let window = self
            .min_rtt
            .saturating_mul(2)
            .max(Duration::from_millis(10));
        while self
            .samples
            .front()
            .is_some_and(|(at, _)| now.saturating_duration_since(*at) > window)
        {
            self.samples.pop_front();
        }
        self.max_bandwidth = self
            .samples
            .iter()
            .map(|(_, rate)| *rate)
            .max()
            .unwrap_or(0);
    }

    fn recompute_cwnd(&mut self) {
        self.min_cwnd = 4 * self.mtu;
        let bdp = self.bdp();
        let gain = if self.mode == BbrMode::Startup {
            self.tuning.high_cwnd_gain
        } else {
            self.tuning.cwnd_gain
        };
        let mut cwnd = if self.max_bandwidth == 0 || bdp == 0.0 {
            self.initial
        } else {
            (bdp * gain) as u64 + 3 * self.mtu
        };
        if self.mode == BbrMode::ProbeUp {
            cwnd = cwnd.max((bdp * 1.25) as u64 + 3 * self.mtu);
        }
        if self.tuning.ack_aggregation {
            cwnd = cwnd.saturating_add(self.ack_agg_max.min(bdp as u64));
        }
        if let Some(hi) = self.inflight_hi {
            cwnd = cwnd.min(hi.max(self.min_cwnd));
        }
        if let Some(lo) = self.inflight_lo {
            cwnd = cwnd.min(lo.max(self.min_cwnd));
        }
        self.cwnd = cwnd.max(self.min_cwnd);
    }

    fn enter(&mut self, mode: BbrMode) {
        self.mode = mode;
        if matches!(mode, BbrMode::ProbeDown | BbrMode::ProbeCruise) {
            self.inflight_hi = None;
            self.inflight_lo = None;
        }
        if mode == BbrMode::ProbeDown {
            self.full_bw_rounds = 0;
        }
        self.round_end_packet = self.max_sent_packet;
        self.recompute_cwnd();
    }

    fn round_start(&mut self) {
        let grew = self.max_bandwidth > self.full_bw;
        if grew {
            self.full_bw = self.max_bandwidth;
        }
        match self.mode {
            BbrMode::Startup => {
                if grew && self.full_bw > 0 {
                    self.full_bw_rounds = 0;
                } else {
                    self.full_bw_rounds += 1;
                }
                if self.full_bw_rounds >= self.tuning.startup_rounds {
                    self.enter(BbrMode::Drain);
                    return;
                }
            }
            BbrMode::Drain => {
                let target = self.bdp();
                if !self.tuning.drain_to_target
                    || self.max_bandwidth == 0
                    || self.inflight as f64 <= target
                {
                    self.enter(BbrMode::ProbeDown);
                    return;
                }
            }
            BbrMode::ProbeDown => {
                self.enter(BbrMode::ProbeCruise);
                return;
            }
            BbrMode::ProbeCruise => {
                self.enter(BbrMode::ProbeRefill);
                return;
            }
            BbrMode::ProbeRefill => {
                if self.inflight as f64 >= self.bdp() || self.max_bandwidth == 0 {
                    self.enter(BbrMode::ProbeUp);
                    return;
                }
            }
            BbrMode::ProbeUp => {
                self.full_bw_rounds += 1;
                if self.full_bw_rounds >= 2 || self.tuning.detect_overshooting {
                    self.enter(BbrMode::ProbeDown);
                    return;
                }
            }
        }
        self.round_end_packet = self.max_sent_packet;
        self.recompute_cwnd();
    }
}

#[allow(clippy::cast_precision_loss)]
impl Controller for ProfileBbr {
    fn initial_window(&self) -> u64 {
        self.initial
    }

    fn window(&self) -> u64 {
        self.cwnd
    }

    fn on_sent(&mut self, _now: Instant, bytes: u64, last_packet_number: u64) {
        self.inflight = self.inflight.saturating_add(bytes);
        self.max_sent_packet = self.max_sent_packet.max(last_packet_number);
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.inflight = self.inflight.saturating_sub(bytes);
        let candidate = rtt.min();
        if !candidate.is_zero() && (self.min_rtt.is_zero() || candidate < self.min_rtt) {
            self.min_rtt = candidate;
        }
        self.update_bandwidth(now, bytes, sent, app_limited);
        if self.tuning.ack_aggregation {
            let epoch = self.ack_epoch_start.get_or_insert(now);
            self.ack_epoch_bytes = self.ack_epoch_bytes.saturating_add(bytes);
            let expected = (self.max_bandwidth as f64
                * now.saturating_duration_since(*epoch).as_secs_f64())
                as u64;
            if self.ack_epoch_bytes <= expected {
                self.ack_epoch_start = Some(now);
                self.ack_epoch_bytes = bytes;
            } else {
                self.ack_agg_max = self.ack_agg_max.max(self.ack_epoch_bytes - expected);
            }
        }
        self.recompute_cwnd();
    }

    fn on_end_acks(
        &mut self,
        _now: Instant,
        in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
        self.inflight = in_flight;
        if let Some(packet) = largest_packet_num_acked
            && packet > self.round_end_packet
        {
            self.round_start();
        }
        if app_limited && self.mode == BbrMode::Drain {
            self.enter(BbrMode::ProbeDown);
        }
        self.recompute_cwnd();
    }

    fn on_congestion_event(
        &mut self,
        _now: Instant,
        _sent: Instant,
        is_persistent_congestion: bool,
        is_ecn: bool,
        lost_bytes: u64,
    ) {
        let before = self.inflight;
        self.inflight = self.inflight.saturating_sub(lost_bytes);
        if is_persistent_congestion {
            self.inflight_hi = Some(self.min_cwnd);
            self.inflight_lo = Some(self.min_cwnd);
            self.mode = BbrMode::Drain;
            self.recompute_cwnd();
            return;
        }
        if self.mode == BbrMode::Startup {
            self.mode = BbrMode::Drain;
        }
        if is_ecn {
            let cap = ((self.cwnd as f64 * 0.8) as u64).max(self.min_cwnd);
            self.inflight_hi = Some(cap);
            self.inflight_lo = Some(((cap as f64 * 0.85) as u64).max(self.min_cwnd));
        } else if lost_bytes > 0 && before > 0 {
            let fraction = lost_bytes as f64 / before as f64;
            let threshold = 0.02 * self.tuning.loss_multiplier;
            if fraction >= threshold {
                let boundary = before.saturating_sub(lost_bytes).max(self.min_cwnd);
                let reduce =
                    (self.cwnd as f64 * (1.0 - 0.3 * fraction)).max(self.min_cwnd as f64) as u64;
                self.inflight_hi = Some(self.inflight_hi.map_or(boundary, |old| old.min(boundary)));
                self.inflight_lo = Some(self.inflight_lo.map_or(reduce, |old| old.min(reduce)));
                if self.mode == BbrMode::ProbeUp {
                    self.mode = BbrMode::ProbeDown;
                }
            }
        }
        self.recompute_cwnd();
    }

    fn on_spurious_congestion_event(&mut self) {
        self.inflight_hi = None;
        self.inflight_lo = None;
        if matches!(self.mode, BbrMode::Drain | BbrMode::ProbeDown) {
            self.mode = BbrMode::ProbeRefill;
        }
        self.recompute_cwnd();
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = u64::from(new_mtu.max(1));
        self.recompute_cwnd();
    }

    #[allow(clippy::field_reassign_with_default)]
    fn metrics(&self) -> ControllerMetrics {
        let mut metrics = ControllerMetrics::default();
        metrics.congestion_window = self.cwnd;
        metrics.ssthresh = self.inflight_hi;
        metrics.pacing_rate = Some((self.max_bandwidth as f64 * self.pacing_gain()) as u64 * 8);
        metrics.bandwidth_estimate = Some(self.max_bandwidth * 8);
        metrics
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn into_any(self: Box<Self>) -> Box<dyn std::any::Any> {
        self
    }
}

struct BbrProfileFactory {
    cwnd: u32,
    profile: BbrProfile,
    initial_mtu: u16,
}

impl ControllerFactory for BbrProfileFactory {
    fn build(self: Arc<Self>, _now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(ProfileBbr::new(
            self.profile,
            self.cwnd,
            self.initial_mtu,
            current_mtu,
        ))
    }
}

fn build_controller(
    mode: u8,
    bandwidth: u64,
    brutal: Option<&BrutalParams>,
    cwnd: u32,
    profile: BbrProfile,
    now: Instant,
    mtu: u16,
) -> Box<dyn Controller> {
    match mode {
        MODE_BRUTAL => {
            let mut params = brutal.cloned().unwrap_or_default();
            if bandwidth > 0 {
                params.bandwidth = bandwidth;
            }
            if params.bandwidth == 0 {
                params.bandwidth = 10_000_000;
            }
            let config = BrutalConfigCore::new(
                params.bandwidth,
                params.min_window,
                params.cwnd_gain,
                params.min_ack_rate,
                params.min_sample_count,
                params.ack_compensate,
            );
            Arc::new(BrutalFactory { config }).build(now, mtu)
        }
        MODE_CUBIC => Arc::new(CubicConfig).build(now, mtu),
        MODE_NEWRENO => Arc::new(NewRenoConfig).build(now, mtu),
        _ => Box::new(ProfileBbr::new(profile, cwnd, mtu, mtu)),
    }
}

struct SwitchFactory {
    state: Arc<SwitchState>,
    cwnd: u32,
    profile: BbrProfile,
    brutal: Option<BrutalParams>,
}

impl ControllerFactory for SwitchFactory {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        let mode = self.state.mode.load(Ordering::Acquire);
        let bandwidth = self.state.bandwidth.load(Ordering::Acquire);
        Box::new(Switchable {
            inner: build_controller(
                mode,
                bandwidth,
                self.brutal.as_ref(),
                self.cwnd,
                self.profile,
                now,
                current_mtu,
            ),
            state: Arc::clone(&self.state),
            mode,
            bandwidth,
            mtu: current_mtu,
            cwnd: self.cwnd,
            profile: self.profile,
            brutal: self.brutal.clone(),
        })
    }
}

struct ServerSwitchFactory {
    mode: u8,
    bandwidth: u64,
    cwnd: u32,
    profile: BbrProfile,
    brutal: Option<BrutalParams>,
    last: Mutex<Option<Arc<SwitchState>>>,
}

impl ServerSwitchFactory {
    fn new(
        mode: u8,
        bandwidth: u64,
        cwnd: u32,
        profile: BbrProfile,
        brutal: Option<BrutalParams>,
    ) -> Self {
        Self {
            mode,
            bandwidth,
            cwnd,
            profile,
            brutal,
            last: Mutex::new(None),
        }
    }

    fn take_last(&self) -> Option<Arc<SwitchState>> {
        lock(&self.last).take()
    }
}

impl ControllerFactory for ServerSwitchFactory {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        let state = Arc::new(SwitchState::new(self.mode, self.bandwidth));
        *lock(&self.last) = Some(Arc::clone(&state));
        Box::new(Switchable {
            inner: build_controller(
                self.mode,
                self.bandwidth,
                self.brutal.as_ref(),
                self.cwnd,
                self.profile,
                now,
                current_mtu,
            ),
            state,
            mode: self.mode,
            bandwidth: self.bandwidth,
            mtu: current_mtu,
            cwnd: self.cwnd,
            profile: self.profile,
            brutal: self.brutal.clone(),
        })
    }
}

enum SwitchSetup {
    Shared {
        state: Arc<SwitchState>,
        profile: BbrProfile,
        brutal: Option<BrutalParams>,
    },
    Server(Arc<ServerSwitchFactory>),
}

struct Switchable {
    inner: Box<dyn Controller>,
    state: Arc<SwitchState>,
    mode: u8,
    bandwidth: u64,
    mtu: u16,
    cwnd: u32,
    profile: BbrProfile,
    brutal: Option<BrutalParams>,
}

impl Switchable {
    fn sync(&mut self, now: Instant) {
        let desired = self.state.mode.load(Ordering::Acquire);
        let bandwidth = self.state.bandwidth.load(Ordering::Acquire);
        if desired != self.mode || bandwidth != self.bandwidth {
            self.inner = build_controller(
                desired,
                bandwidth,
                self.brutal.as_ref(),
                self.cwnd,
                self.profile,
                now,
                self.mtu,
            );
            self.mode = desired;
            self.bandwidth = bandwidth;
        }
    }
}

impl Controller for Switchable {
    fn initial_window(&self) -> u64 {
        self.inner.initial_window()
    }

    fn window(&self) -> u64 {
        self.inner.window()
    }

    fn on_sent(&mut self, now: Instant, bytes: u64, last_packet_number: u64) {
        self.sync(now);
        self.inner.on_sent(now, bytes, last_packet_number);
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.sync(now);
        self.inner.on_ack(now, sent, bytes, app_limited, rtt);
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
        self.sync(now);
        self.inner
            .on_end_acks(now, in_flight, app_limited, largest_packet_num_acked);
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        is_persistent_congestion: bool,
        is_ecn: bool,
        lost_bytes: u64,
    ) {
        self.sync(now);
        self.inner
            .on_congestion_event(now, sent, is_persistent_congestion, is_ecn, lost_bytes);
    }

    fn on_spurious_congestion_event(&mut self) {
        self.sync(Instant::now());
        self.inner.on_spurious_congestion_event();
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = new_mtu;
        self.sync(Instant::now());
        self.inner.on_mtu_update(new_mtu);
    }

    fn metrics(&self) -> ControllerMetrics {
        self.inner.metrics()
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(Self {
            inner: self.inner.clone_box(),
            state: Arc::clone(&self.state),
            mode: self.mode,
            bandwidth: self.bandwidth,
            mtu: self.mtu,
            cwnd: self.cwnd,
            profile: self.profile,
            brutal: self.brutal.clone(),
        })
    }

    fn into_any(self: Box<Self>) -> Box<dyn std::any::Any> {
        self
    }
}

#[allow(clippy::too_many_arguments, clippy::fn_params_excessive_bools)]
fn transport_config(
    zero_rtt: bool,
    cc: &str,
    brutal: Option<&BrutalParams>,
    over_stream: bool,
    max_bidi: u32,
    max_uni: u32,
    initial_mtu: u16,
    min_mtu: u16,
    mtu_discovery: bool,
    gso: bool,
    blackhole_detection: bool,
    blackhole_threshold: usize,
    keep_alive: Duration,
    stream_window: Option<u64>,
    conn_window: Option<u64>,
    send_window: Option<u64>,
    datagram: bool,
    server: bool,
    max_datagram_frame_size: Option<u64>,
    max_idle: Option<Duration>,
    cwnd: u32,
    bbr_profile: BbrProfile,
    switch: Option<SwitchSetup>,
) -> Arc<TransportConfig> {
    let mut t = TransportConfig::default();
    t.max_concurrent_bidi_streams(VarInt::from_u32(max_bidi));
    t.max_concurrent_uni_streams(VarInt::from_u32(max_uni));
    t.initial_mtu(initial_mtu);
    t.min_mtu(min_mtu);
    t.enable_segmentation_offload(gso);
    if mtu_discovery {
        let mut mtu = MtuDiscoveryConfig::default();
        mtu.interval(Duration::from_secs(90));
        mtu.black_hole_cooldown(Duration::from_secs(120));
        mtu.black_hole_threshold(blackhole_threshold);
        mtu.blackhole_reset_mtu(blackhole_detection);
        t.mtu_discovery_config(Some(mtu));
    } else {
        t.mtu_discovery_config(None);
    }
    if !keep_alive.is_zero() {
        t.keep_alive_interval(Some(keep_alive));
    }
    if let Some(win) = stream_window {
        t.stream_receive_window(VarInt::from_u64(win).unwrap_or(VarInt::MAX));
    }
    if let Some(win) = conn_window {
        t.receive_window(VarInt::from_u64(win).unwrap_or(VarInt::MAX));
    }
    if let Some(win) = send_window {
        t.send_window(win);
    }
    if let Some(idle) = max_idle
        && let Ok(timeout) = IdleTimeout::try_from(idle)
    {
        t.max_idle_timeout(Some(timeout));
    }
    if datagram || over_stream {
        t.datagram_receive_buffer_size(Some(MAX_DATAGRAM_WINDOW as usize));
    } else {
        let _ = zero_rtt;
    }
    if let Some(size) = max_datagram_frame_size {
        let capped = usize::try_from(size)
            .unwrap_or(usize::MAX)
            .min(u16::MAX as usize);
        t.datagram_receive_buffer_size(Some(capped.max(MAX_DATAGRAM_WINDOW as usize)));
        t.max_datagram_frame_size(Some(size));
    }
    if server {
        t.datagram_send_buffer_size(MAX_DATAGRAM_WINDOW as usize);
    }
    if let Some(setup) = switch {
        match setup {
            SwitchSetup::Shared {
                state,
                profile,
                brutal,
            } => {
                t.congestion_controller_factory(Arc::new(SwitchFactory {
                    state,
                    cwnd,
                    profile,
                    brutal,
                }));
            }
            SwitchSetup::Server(factory) => {
                t.congestion_controller_factory(factory);
            }
        }
    } else if let Some(b) = brutal {
        let config = BrutalConfigCore::new(
            b.bandwidth,
            b.min_window,
            b.cwnd_gain,
            b.min_ack_rate,
            b.min_sample_count,
            b.ack_compensate,
        );
        t.congestion_controller_factory(Arc::new(BrutalFactory { config }));
    } else {
        match cc {
            "cubic" => {
                t.congestion_controller_factory(Arc::new(CubicConfig));
            }
            "new_reno" | "new-reno" | "reno" => {
                t.congestion_controller_factory(Arc::new(NewRenoConfig));
            }
            _ => {
                t.congestion_controller_factory(Arc::new(BbrProfileFactory {
                    cwnd,
                    profile: bbr_profile,
                    initial_mtu,
                }));
            }
        }
    }
    Arc::new(t)
}

#[allow(clippy::too_many_arguments)]
fn jls_client_config(
    username: &str,
    password: &str,
    server_name: &str,
    alpn: &[Vec<u8>],
    zero_rtt: bool,
    cipher_preference: &[CipherPreference],
    transport: Arc<TransportConfig>,
    versions: &[u32],
    max_datagram_frame_size: u64,
) -> Result<ClientConfig, String> {
    let provider = if cipher_preference.is_empty() {
        Arc::new(crate::shadowquic_jls::provider())
    } else {
        let mut provider = crate::shadowquic_jls::provider();
        provider.cipher_suites = cipher_preference.iter().map(|p| p.suite()).collect();
        Arc::new(provider)
    };
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("shadowquic client tls: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(JlsVerifier))
        .with_no_client_auth();
    tls.alpn_protocols = alpn.to_vec();
    tls.enable_early_data = zero_rtt;
    let jls = JlsClientConfig {
        enable: true,
        user: JlsUser::new(password, username),
    };
    let crypto = shadowquic_crypto::ShadowClientCrypto::from_config(
        Arc::new(tls),
        jls,
        versions.to_vec(),
        Some(max_datagram_frame_size),
    )?;
    let mut config = ClientConfig::new(crypto);
    config.transport_config(transport);
    let _ = server_name;
    Ok(config)
}

#[allow(clippy::too_many_arguments)]
fn jls_server_tls(alpn: &[Vec<u8>], zero_rtt: bool) -> Result<rustls::ServerConfig, String> {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
        .map_err(|e| format!("shadowquic cert: {e}"))?;
    let cert_der = CertificateDer::from(cert.cert);
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()));
    let provider = Arc::new(crate::shadowquic_jls::provider());
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("shadowquic server tls: {e}"))?
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key)
        .map_err(|e| format!("shadowquic server cert: {e}"))?;
    tls.alpn_protocols = alpn.to_vec();
    tls.max_early_data_size = if zero_rtt { u32::MAX } else { 0 };
    tls.send_half_rtt_data = zero_rtt;
    Ok(tls)
}

fn jls_server_jls_config(
    users: &[(String, String)],
    server_name: Option<&str>,
    jls_upstream: Option<&str>,
    jls_rate_limit: Option<u64>,
) -> JlsServerConfig {
    let mut jls = JlsServerConfig {
        enable: true,
        rate_limit: u64::MAX,
        ..JlsServerConfig::default()
    };
    for (user, password) in users {
        jls = jls.add_user(password.clone(), user.clone());
    }
    if let Some(addr) = jls_upstream {
        jls = jls.with_upstream_addr(addr.to_owned());
    }
    if let Some(limit) = jls_rate_limit {
        jls = jls.with_rate_limit(limit);
    }
    if let Some(name) = server_name {
        jls = jls.with_server_name(name.to_owned());
    }
    jls
}

#[allow(clippy::too_many_arguments)]
fn server_config_from_tls(
    tls: &rustls::ServerConfig,
    users: &[(String, String)],
    server_name: Option<&str>,
    jls_upstream: Option<&str>,
    jls_rate_limit: Option<u64>,
    transport: Arc<TransportConfig>,
    versions: &[u32],
    max_datagram_frame_size: u64,
) -> Result<ServerConfig, String> {
    let jls = jls_server_jls_config(users, server_name, jls_upstream, jls_rate_limit);
    let crypto = shadowquic_crypto::ShadowServerCrypto::from_config(
        Arc::new(tls.clone()),
        jls,
        versions.to_vec(),
        Some(max_datagram_frame_size),
    )?;
    let mut config = ServerConfig::with_crypto(crypto);
    config.transport_config(transport);
    Ok(config)
}

#[derive(Clone)]
enum UdpSink {
    Client {
        sink: Arc<ClientSink>,
        destination: SocksAddr,
        activity: Arc<AtomicU64>,
    },
    Server {
        socket: Arc<UdpSocket>,
        activity: Arc<AtomicU64>,
    },
}

struct ClientSink {
    reply: UdpSocket,
    source: OnceLock<SocketAddr>,
}

#[derive(Default)]
struct UdpState {
    sinks: HashMap<u16, UdpSink>,
    pending: HashMap<u16, VecDeque<Vec<u8>>>,
    pending_bytes: usize,
}

struct UdpIds {
    next: u16,
    used: HashSet<u16>,
}

impl UdpIds {
    fn new() -> Self {
        Self {
            next: 1,
            used: HashSet::new(),
        }
    }

    fn allocate(&mut self) -> Option<u16> {
        if self.used.len() >= MAX_UDP_TARGETS {
            return None;
        }
        for _ in 0..u16::MAX {
            let id = self.next;
            self.next = if id == u16::MAX { 1 } else { id + 1 };
            if self.used.insert(id) {
                return Some(id);
            }
        }
        None
    }

    fn release(&mut self, id: u16) {
        self.used.remove(&id);
    }
}

enum Inbox {
    Opened(StreamId),
    Datagram(Vec<u8>),
}

#[derive(Clone)]
enum Dispatch {
    Client,
    Server(Arc<ServerCtx>),
}

#[derive(Default)]
struct UserStatSlot {
    tcp_sent: AtomicU64,
    tcp_recv: AtomicU64,
    udp_sent: AtomicU64,
    udp_recv: AtomicU64,
    tcp_conns: AtomicU64,
    udp_conns: AtomicU64,
}

impl UserStatSlot {
    fn reset_traffic(&self) {
        for field in [
            &self.tcp_sent,
            &self.tcp_recv,
            &self.udp_sent,
            &self.udp_recv,
        ] {
            field.store(0, Ordering::Relaxed);
        }
    }

    fn stats(&self, username: &str, conn_num: u32) -> wire::UserStats {
        wire::UserStats {
            tcp_sent: self.tcp_sent.load(Ordering::Relaxed),
            tcp_recv: self.tcp_recv.load(Ordering::Relaxed),
            udp_sent: self.udp_sent.load(Ordering::Relaxed),
            udp_recv: self.udp_recv.load(Ordering::Relaxed),
            tcp_conns: self.tcp_conns.load(Ordering::Relaxed),
            udp_conns: self.udp_conns.load(Ordering::Relaxed),
            conn_num,
            username: username.to_owned(),
        }
    }
}

#[derive(Clone, Default)]
struct PersistedUser {
    username: String,
    password: String,
    tcp_sent: u64,
    tcp_recv: u64,
    udp_sent: u64,
    udp_recv: u64,
}

fn yaml_lookup<'a>(
    map: &'a serde_yaml_ng::Mapping,
    names: &[&str],
) -> Option<&'a serde_yaml_ng::Value> {
    names
        .iter()
        .find_map(|name| map.get(serde_yaml_ng::Value::String((*name).to_owned())))
}

fn load_user_store(path: &std::path::Path) -> Result<Option<Vec<PersistedUser>>, String> {
    if !path.exists() {
        return Ok(None);
    }
    let text = std::fs::read_to_string(path)
        .map_err(|error| format!("shadowquic user store {}: {error}", path.display()))?;
    let value: serde_yaml_ng::Value = serde_yaml_ng::from_str(&text)
        .map_err(|error| format!("shadowquic user store {}: {error}", path.display()))?;
    let Some(root) = value.as_mapping() else {
        return Err(format!(
            "shadowquic user store {}: not a mapping",
            path.display()
        ));
    };
    let Some(items) = yaml_lookup(root, &["users"]).and_then(serde_yaml_ng::Value::as_sequence)
    else {
        return Ok(Some(Vec::new()));
    };
    let mut users = Vec::with_capacity(items.len());
    for item in items {
        let Some(map) = item.as_mapping() else {
            continue;
        };
        let username = yaml_lookup(map, &["username"])
            .and_then(serde_yaml_ng::Value::as_str)
            .unwrap_or("")
            .to_owned();
        let password = yaml_lookup(map, &["password"])
            .and_then(serde_yaml_ng::Value::as_str)
            .unwrap_or("")
            .to_owned();
        let number = |names: &[&str]| {
            yaml_lookup(map, names)
                .and_then(serde_yaml_ng::Value::as_u64)
                .unwrap_or(0)
        };
        users.push(PersistedUser {
            username,
            password,
            tcp_sent: number(&["tcp-sent", "tcp_sent", "tcpSent"]),
            tcp_recv: number(&["tcp-recv", "tcp_recv", "tcpRecv"]),
            udp_sent: number(&["udp-sent", "udp_sent", "udpSent"]),
            udp_recv: number(&["udp-recv", "udp_recv", "udpRecv"]),
        });
    }
    Ok(Some(users))
}

fn save_user_store(path: &std::path::Path, users: &[PersistedUser]) -> Result<(), String> {
    let mut items = Vec::with_capacity(users.len());
    for user in users {
        let mut map = serde_yaml_ng::Mapping::new();
        map.insert("username".into(), user.username.clone().into());
        map.insert("password".into(), user.password.clone().into());
        map.insert("tcp-sent".into(), user.tcp_sent.into());
        map.insert("tcp-recv".into(), user.tcp_recv.into());
        map.insert("udp-sent".into(), user.udp_sent.into());
        map.insert("udp-recv".into(), user.udp_recv.into());
        items.push(serde_yaml_ng::Value::Mapping(map));
    }
    let mut root = serde_yaml_ng::Mapping::new();
    root.insert("users".into(), serde_yaml_ng::Value::Sequence(items));
    let text = serde_yaml_ng::to_string(&serde_yaml_ng::Value::Mapping(root))
        .map_err(|error| format!("shadowquic user store {}: {error}", path.display()))?;
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, text)
        .map_err(|error| format!("shadowquic user store {}: {error}", tmp.display()))?;
    std::fs::rename(&tmp, path)
        .map_err(|error| format!("shadowquic user store {}: {error}", path.display()))?;
    Ok(())
}

struct ServerCtx {
    freedom: bool,
    plan: Option<Arc<proxy::RoutePlan>>,
    stop: Option<Shared>,
    up_bps: u64,
    down_bps: u64,
    ignore_client_bandwidth: bool,
    switch: Arc<ServerSwitchFactory>,
    jls_rate_limit: u64,
    jls_proxy: Option<String>,
    max_datagram_frame_size: usize,
    max_datagram_frame_size_u64: u64,
    half_close: Duration,
    endpoint: Arc<Mutex<Endpoint>>,
    tls: rustls::ServerConfig,
    transport: Arc<TransportConfig>,
    versions: Vec<u32>,
    server_name: Option<String>,
    jls_upstream: Option<String>,
    users: Mutex<Vec<(String, String)>>,
    auth: Mutex<Vec<[u8; 64]>>,
    connections: Mutex<Vec<std::sync::Weak<ConnShared>>>,
    stats: Mutex<HashMap<String, Arc<UserStatSlot>>>,
    user_store: Option<PathBuf>,
    store_flush_interval: u64,
    store_lock: Mutex<()>,
}

impl ServerCtx {
    fn direct_live(&self) -> bool {
        self.freedom && self.plan.as_ref().is_none_or(|plan| plan.direct_open(true))
    }

    fn slot_for(&self, username: &str) -> Arc<UserStatSlot> {
        let mut stats = lock(&self.stats);
        Arc::clone(
            stats
                .entry(username.to_owned())
                .or_insert_with(|| Arc::new(UserStatSlot::default())),
        )
    }

    fn slot_existing(&self, username: &str) -> Option<Arc<UserStatSlot>> {
        lock(&self.stats).get(username).cloned()
    }

    fn conn_num(&self, username: &str) -> u32 {
        let mut conns = lock(&self.connections);
        conns.retain(|weak| weak.strong_count() > 0);
        conns
            .iter()
            .filter_map(std::sync::Weak::upgrade)
            .filter(|shared| {
                !shared.is_closed()
                    && shared.has_request.load(Ordering::Acquire)
                    && lock(&shared.user).as_deref() == Some(username)
            })
            .count() as u32
    }

    fn user_stats(&self, username: &str) -> wire::UserStats {
        let conn_num = self.conn_num(username);
        self.slot_existing(username).map_or_else(
            || wire::UserStats {
                conn_num,
                username: username.to_owned(),
                ..Default::default()
            },
            |slot| slot.stats(username, conn_num),
        )
    }

    fn has_user(&self, username: &str) -> bool {
        lock(&self.users).iter().any(|(user, _)| user == username)
    }

    fn user_names(&self) -> Vec<String> {
        lock(&self.users)
            .iter()
            .map(|(user, _)| user.clone())
            .collect()
    }

    fn close_user_connections(&self, username: &str) {
        let conns = std::mem::take(&mut *lock(&self.connections));
        let mut open = Vec::new();
        for weak in conns {
            let Some(shared) = weak.upgrade() else {
                continue;
            };
            if shared.is_closed() {
                continue;
            }
            if lock(&shared.user).as_deref() == Some(username) {
                shared.close_now();
            } else {
                open.push(std::sync::Arc::downgrade(&shared));
            }
        }
        lock(&self.connections).extend(open);
    }

    fn remove_user_state(&self, username: &str) {
        lock(&self.stats).remove(username);
        self.close_user_connections(username);
    }

    fn replace_users(&self, next: Vec<(String, String)>) -> Result<(), String> {
        let mut users = lock(&self.users);
        let config = server_config_from_tls(
            &self.tls,
            &next,
            self.server_name.as_deref(),
            self.jls_upstream.as_deref(),
            Some(self.jls_rate_limit),
            Arc::clone(&self.transport),
            &self.versions,
            self.max_datagram_frame_size_u64,
        )?;
        {
            let mut endpoint = lock(&self.endpoint);
            endpoint.set_server_config(Some(Arc::new(config)));
        }
        *users = next;
        *lock(&self.auth) = users
            .iter()
            .map(|(username, password)| sunny_auth_hash(username, password))
            .collect();
        Ok(())
    }

    fn persist(&self) {
        let Some(path) = &self.user_store else {
            return;
        };
        let _guard = lock(&self.store_lock);
        let users = lock(&self.users).clone();
        let stats = lock(&self.stats);
        let entries = users
            .iter()
            .map(|(username, password)| {
                let slot = stats.get(username);
                PersistedUser {
                    username: username.clone(),
                    password: password.clone(),
                    tcp_sent: slot.map_or(0, |s| s.tcp_sent.load(Ordering::Relaxed)),
                    tcp_recv: slot.map_or(0, |s| s.tcp_recv.load(Ordering::Relaxed)),
                    udp_sent: slot.map_or(0, |s| s.udp_sent.load(Ordering::Relaxed)),
                    udp_recv: slot.map_or(0, |s| s.udp_recv.load(Ordering::Relaxed)),
                }
            })
            .collect::<Vec<_>>();
        drop(stats);
        if let Err(error) = save_user_store(path, &entries) {
            eprintln!("shadowquic inbound: {error}");
        }
    }
}

struct ConnShared {
    endpoint: Arc<Mutex<Endpoint>>,
    handle: ConnectionHandle,
    conn: Mutex<QuicConnection>,
    sock: Mutex<Arc<UdpSocket>>,
    stop: Option<Shared>,
    wait_mutex: Mutex<()>,
    cv: Condvar,
    inbox_cv: Condvar,
    inbox: Mutex<Vec<Inbox>>,
    connected: AtomicBool,
    closed: AtomicBool,
    has_request: AtomicBool,
    version_mismatch: AtomicBool,
    error: Mutex<Option<String>>,
    udp: Mutex<UdpState>,
    out_ids: Mutex<UdpIds>,
    switch: Option<Arc<SwitchState>>,
    max_datagram_frame_size: usize,
    user: Mutex<Option<String>>,
    slot: OnceLock<Option<Arc<UserStatSlot>>>,
    owner: Option<Arc<ServerCtx>>,
}

impl ConnShared {
    #[allow(clippy::too_many_arguments)]
    fn new(
        endpoint: Arc<Mutex<Endpoint>>,
        handle: ConnectionHandle,
        conn: QuicConnection,
        sock: Arc<UdpSocket>,
        stop: Option<Shared>,
        switch: Option<Arc<SwitchState>>,
        max_datagram_frame_size: usize,
        owner: Option<Arc<ServerCtx>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            endpoint,
            handle,
            conn: Mutex::new(conn),
            sock: Mutex::new(sock),
            stop,
            wait_mutex: Mutex::new(()),
            cv: Condvar::new(),
            inbox_cv: Condvar::new(),
            inbox: Mutex::new(Vec::new()),
            connected: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            has_request: AtomicBool::new(false),
            version_mismatch: AtomicBool::new(false),
            error: Mutex::new(None),
            udp: Mutex::new(UdpState::default()),
            out_ids: Mutex::new(UdpIds::new()),
            switch,
            max_datagram_frame_size,
            user: Mutex::new(None),
            slot: OnceLock::new(),
            owner,
        })
    }

    fn close_now(&self) {
        self.with_conn(|conn| {
            conn.close(Instant::now(), VarInt::from_u32(0), Bytes::new());
        });
    }

    fn stat_slot(&self) -> Option<&Arc<UserStatSlot>> {
        self.slot.get().and_then(Option::as_ref)
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
            || self
                .stop
                .as_ref()
                .is_some_and(|s| s.load(Ordering::Relaxed))
    }

    fn socket(&self) -> Arc<UdpSocket> {
        Arc::clone(&lock(&self.sock))
    }

    fn version_mismatch(&self) -> bool {
        self.version_mismatch.load(Ordering::Acquire)
    }

    fn with_conn<R>(&self, f: impl FnOnce(&mut QuicConnection) -> R) -> R {
        let mut ep = lock(&self.endpoint);
        let mut conn = lock(&self.conn);
        let result = f(&mut conn);
        flush_locked(self, &mut ep, &mut conn);
        result
    }

    fn wait_io(&self, limit: Duration) {
        let guard = lock(&self.wait_mutex);
        let _ = self.cv.wait_timeout(guard, limit);
    }

    fn wait_connected(&self, deadline: Instant) -> Result<(), String> {
        loop {
            if self.connected.load(Ordering::Acquire) {
                if let Some(err) = lock(&self.error).clone() {
                    return Err(err);
                }
                return Ok(());
            }
            if self.is_closed() {
                return Err(lock(&self.error)
                    .clone()
                    .unwrap_or_else(|| "shadowquic connection closed".to_owned()));
            }
            if Instant::now() >= deadline {
                return Err("shadowquic handshake timed out".to_owned());
            }
            let left = deadline.saturating_duration_since(Instant::now());
            self.wait_io(left.min(Duration::from_millis(10)));
        }
    }

    fn take_inbox(&self, deadline: Instant) -> Vec<Inbox> {
        let mut guard = lock(&self.inbox);
        while guard.is_empty() {
            if self.is_closed() || Instant::now() >= deadline {
                break;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            let (next, _) = self
                .inbox_cv
                .wait_timeout(guard, left.min(Duration::from_millis(50)))
                .unwrap_or_else(PoisonError::into_inner);
            guard = next;
        }
        std::mem::take(&mut *guard)
    }

    fn push_inbox(&self, item: Inbox) {
        lock(&self.inbox).push(item);
        self.inbox_cv.notify_all();
    }

    fn send_datagram(&self, data: Vec<u8>) -> bool {
        self.with_conn(|conn| {
            if conn.is_closed() {
                return false;
            }
            conn.datagrams().send(Bytes::from(data), false).is_ok()
        })
    }
}

fn open_stream_on(shared: &Arc<ConnShared>, dir: Dir, deadline: Instant) -> Option<ShadowStream> {
    loop {
        let opened = shared.with_conn(|conn| {
            if conn.is_closed() {
                return None;
            }
            conn.streams().open(dir)
        });
        if let Some(id) = opened {
            return Some(ShadowStream::new(Arc::clone(shared), id));
        }
        if shared.is_closed() || Instant::now() >= deadline {
            return None;
        }
        shared.wait_io(Duration::from_millis(5));
    }
}

fn send_packet(sock: &UdpSocket, data: &[u8], tx: &Transmit) {
    let Some(segment) = tx
        .segment_size
        .filter(|size| *size > 0 && *size < data.len())
    else {
        send_logged(sock, data, tx.destination);
        return;
    };
    #[cfg(target_os = "linux")]
    if send_segmented(sock, data, segment, tx.destination) {
        return;
    }
    for chunk in data.chunks(segment) {
        send_logged(sock, chunk, tx.destination);
    }
}

fn send_logged(sock: &UdpSocket, data: &[u8], destination: SocketAddr) {
    let log = data.len() >= 512;
    let started = Instant::now();
    if log {
        eprintln!("[dbg-send] begin len={} dest={destination}", data.len());
    }
    if let Err(error) = sock.send_to(data, destination) {
        eprintln!("[dbg-send] error len={} error={error:?}", data.len());
    }
    if log {
        eprintln!(
            "[dbg-send] end len={} took={:?}",
            data.len(),
            started.elapsed()
        );
    }
}

#[cfg(target_os = "linux")]
fn send_segmented(sock: &UdpSocket, data: &[u8], segment: usize, destination: SocketAddr) -> bool {
    use std::os::fd::AsRawFd as _;
    #[repr(C)]
    struct Segment {
        header: libc::cmsghdr,
        size: u16,
    }
    let Ok(size) = u16::try_from(segment) else {
        return false;
    };
    let (mut storage, name_len) = proxy::sockaddr_of(destination);
    let mut part = libc::iovec {
        iov_base: data.as_ptr().cast_mut().cast(),
        iov_len: data.len(),
    };
    let mut control = Segment {
        header: libc::cmsghdr {
            cmsg_len: unsafe { libc::CMSG_LEN(2) } as usize,
            cmsg_level: libc::SOL_UDP,
            cmsg_type: libc::UDP_SEGMENT,
        },
        size,
    };
    let message = libc::msghdr {
        msg_name: (&raw mut storage).cast(),
        msg_namelen: name_len,
        msg_iov: &raw mut part,
        msg_iovlen: 1,
        msg_control: (&raw mut control).cast(),
        msg_controllen: unsafe { libc::CMSG_SPACE(2) } as usize,
        msg_flags: 0,
    };
    let sent = unsafe { libc::sendmsg(sock.as_raw_fd(), &raw const message, libc::MSG_NOSIGNAL) };
    sent == isize::try_from(data.len()).unwrap_or(isize::MAX)
}

fn normalize_transmit(out: &mut [u8], tx: &Transmit) {
    if tx.size == 0 || tx.size > out.len() {
        return;
    }
    if let Some(segment) = tx.segment_size.filter(|size| *size > 0 && *size < tx.size) {
        for chunk in out[..tx.size].chunks_mut(segment) {
            shadowquic_crypto::normalize_outgoing(chunk);
        }
    } else {
        shadowquic_crypto::normalize_outgoing(&mut out[..tx.size]);
    }
}

fn send_transmit(sock: &UdpSocket, out: &mut [u8], tx: &Transmit) {
    if tx.size == 0 || tx.size > out.len() {
        return;
    }
    normalize_transmit(out, tx);
    send_packet(sock, &out[..tx.size], tx);
}

fn flush_locked(shared: &ConnShared, ep: &mut Endpoint, conn: &mut QuicConnection) {
    let now = Instant::now();
    let mut delivered = false;
    loop {
        if let Some(event) = conn.poll_endpoint_events() {
            if let Some(event) = ep.handle_event(shared.handle, event) {
                conn.handle_event(event);
            }
            continue;
        }
        if conn.poll_timeout().is_some_and(|at| at <= now) {
            conn.handle_timeout(now);
        }
        let mut any = false;
        while let Some(event) = conn.poll() {
            any = true;
            delivered |= handle_conn_event(shared, conn, event, now);
        }
        if any {
            continue;
        }
        break;
    }
    let sock = shared.socket();
    let mut out = Vec::new();
    loop {
        out.clear();
        let Some(tx) = conn.poll_transmit(now, 1, &mut out) else {
            break;
        };
        send_transmit(&sock, &mut out, &tx);
    }
    shared.cv.notify_all();
    if delivered {
        shared.inbox_cv.notify_all();
    }
}

fn handle_conn_event(
    shared: &ConnShared,
    conn: &mut QuicConnection,
    event: Event,
    now: Instant,
) -> bool {
    match event {
        Event::Connected => {
            eprintln!("[dbg] connection event Connected");
            if conn.crypto_session().is_jls() != Some(true) {
                *lock(&shared.error) = Some("shadowquic jls authentication failed".to_owned());
                shared.closed.store(true, Ordering::Release);
                conn.close(now, VarInt::from_u32(0), Bytes::new());
                return false;
            }
            if let Some(user) = conn.crypto_session().jls_chosen_user() {
                *lock(&shared.user) = Some(user.clone());
                if let Some(owner) = &shared.owner {
                    let slot = owner.slot_for(&user);
                    let _ = shared.slot.set(Some(slot));
                }
            }
            shared.connected.store(true, Ordering::Release);
            false
        }
        Event::ConnectionLost { reason } => {
            eprintln!("[dbg] connection event ConnectionLost reason={reason:?}");
            if matches!(&reason, ConnectionError::VersionMismatch) {
                shared.version_mismatch.store(true, Ordering::Release);
            }
            *lock(&shared.error) = Some(reason.to_string());
            shared.closed.store(true, Ordering::Release);
            true
        }
        Event::Stream(StreamEvent::Opened { dir }) => {
            eprintln!("[dbg] connection event StreamOpened dir={dir:?}");
            let mut pushed = false;
            while let Some(id) = conn.streams().accept(dir) {
                shared.push_inbox(Inbox::Opened(id));
                pushed = true;
            }
            pushed
        }
        Event::DatagramReceived => {
            let mut pushed = false;
            while let Some(data) = conn.datagrams().recv() {
                if data.len() <= shared.max_datagram_frame_size {
                    shared.push_inbox(Inbox::Datagram(data.to_vec()));
                    pushed = true;
                }
            }
            pushed
        }
    }
}

struct Lane {
    shared: Arc<ConnShared>,
    stop: Shared,
    driver: Option<JoinHandle<()>>,
    dispatcher: Option<JoinHandle<()>>,
    hopper: Option<JoinHandle<()>>,
}

impl Drop for Lane {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(hopper) = self.hopper.take() {
            let _ = hopper.join();
        }
        if let Some(driver) = self.driver.take() {
            let _ = driver.join();
        }
        if let Some(dispatcher) = self.dispatcher.take() {
            let _ = dispatcher.join();
        }
    }
}

impl Lane {
    fn connect(cfg: &ShadowOut, addr: SocketAddr, sock: UdpSocket) -> Result<Arc<Self>, String> {
        let sock = Arc::new(sock);
        let mut last_error = None;
        for &version in &cfg.versions {
            match Self::connect_version(cfg, addr, &sock, version) {
                Ok(lane) => return Ok(lane),
                Err((error, mismatch)) if mismatch => last_error = Some(error),
                Err((error, _)) => return Err(error),
            }
        }
        Err(last_error.unwrap_or_else(|| "shadowquic connect: no QUIC versions".to_owned()))
    }

    #[allow(clippy::too_many_lines)]
    fn connect_version(
        cfg: &ShadowOut,
        addr: SocketAddr,
        sock: &Arc<UdpSocket>,
        version: u32,
    ) -> Result<Arc<Self>, (String, bool)> {
        let profile = BbrProfile::parse(&cfg.bbr_profile);
        let use_switch = cfg.send_bps > 0 || cfg.receive_bps > 0;
        let switch = Arc::new(SwitchState::new(
            controller_mode(&cfg.cc, false),
            cfg.brutal.as_ref().map_or(0, |params| params.bandwidth),
        ));
        let transport = transport_config(
            cfg.zero_rtt,
            &cfg.cc,
            cfg.brutal.as_ref(),
            cfg.over_stream,
            cfg.max_streams,
            cfg.max_uni_streams,
            cfg.initial_mtu,
            cfg.min_mtu,
            cfg.mtu_discovery,
            cfg.gso,
            cfg.blackhole_detection,
            cfg.blackhole_threshold,
            cfg.keep_alive,
            cfg.stream_window,
            cfg.conn_window,
            cfg.send_window,
            true,
            false,
            Some(cfg.max_datagram_frame_size),
            None,
            cfg.cwnd,
            profile,
            use_switch.then(|| SwitchSetup::Shared {
                state: Arc::clone(&switch),
                profile,
                brutal: cfg.brutal.clone(),
            }),
        );
        let mut crypto = jls_client_config(
            &cfg.username,
            &cfg.password,
            &cfg.server_name,
            &cfg.alpn,
            cfg.zero_rtt,
            &cfg.cipher_preference,
            transport,
            &cfg.versions,
            cfg.max_datagram_frame_size,
        )
        .map_err(|error| (error, false))?;
        crypto.version(version);
        let mut endpoint_config = EndpointConfig::new(reset_key());
        endpoint_config.supported_versions(cfg.versions.clone());
        let endpoint_config = Arc::new(endpoint_config);
        let mut endpoint = Endpoint::new(endpoint_config, None, false);
        let (handle, conn) = endpoint
            .connect(
                Instant::now(),
                crypto,
                addr,
                if cfg.server_name.is_empty() {
                    cfg.address.as_str()
                } else {
                    cfg.server_name.as_str()
                },
            )
            .map_err(|error| (format!("shadowquic connect: {error}"), false))?;
        let endpoint = Arc::new(Mutex::new(endpoint));
        let shared = ConnShared::new(
            endpoint,
            handle,
            conn,
            Arc::clone(sock),
            None,
            None,
            usize::try_from(cfg.max_datagram_frame_size).unwrap_or(usize::MAX),
            None,
        );
        let stop = Arc::new(AtomicBool::new(false));
        let driver = {
            let shared = Arc::clone(&shared);
            let stop = Arc::clone(&stop);
            thread::Builder::new()
                .name("ferrox-shadowquic-drive".to_owned())
                .spawn(move || drive_client(&shared, &stop))
                .map_err(|error| (format!("shadowquic driver: {error}"), false))?
        };
        let dispatcher = {
            let shared = Arc::clone(&shared);
            let dispatch_stop = Arc::clone(&stop);
            match thread::Builder::new()
                .name("ferrox-shadowquic-dispatch".to_owned())
                .spawn(move || dispatch_loop(&shared, &Dispatch::Client, &dispatch_stop))
            {
                Ok(handle) => handle,
                Err(error) => {
                    stop.store(true, Ordering::Release);
                    let _ = driver.join();
                    return Err((format!("shadowquic dispatcher: {error}"), false));
                }
            }
        };
        {
            let mut ep = lock(&shared.endpoint);
            let mut conn = lock(&shared.conn);
            flush_locked(&shared, &mut ep, &mut conn);
        }
        if let Err(error) = shared.wait_connected(Instant::now() + crate::budgets::handshake()) {
            let mismatch = shared.version_mismatch();
            stop.store(true, Ordering::Release);
            let _ = driver.join();
            let _ = dispatcher.join();
            return Err((error, mismatch));
        }
        if use_switch {
            let shared = Arc::clone(&shared);
            let send_bps = cfg.send_bps;
            let receive_bps = cfg.receive_bps;
            let _ = thread::Builder::new()
                .name("ferrox-shadowquic-brutal".to_owned())
                .spawn(move || negotiate_brutal_client(&shared, &switch, send_bps, receive_bps));
        }
        let hopper = if cfg.port_hopping {
            let shared = Arc::clone(&shared);
            let stop = Arc::clone(&stop);
            let interval = cfg.port_hopping_interval.max(Duration::from_millis(1));
            let jitter = cfg.port_hopping_jitter;
            let socket_options = cfg.socket_options.clone();
            let bind_addr = cfg.bind_addr;
            Some(
                thread::Builder::new()
                    .name("ferrox-shadowquic-hop".to_owned())
                    .spawn(move || {
                        port_hopper(
                            &shared,
                            addr,
                            interval,
                            jitter,
                            &stop,
                            socket_options.as_ref(),
                            bind_addr,
                        );
                    })
                    .map_err(|error| (format!("shadowquic hopper: {error}"), false))?,
            )
        } else {
            None
        };
        Ok(Arc::new(Self {
            shared,
            stop,
            driver: Some(driver),
            dispatcher: Some(dispatcher),
            hopper,
        }))
    }
}

fn port_hopper(
    shared: &Arc<ConnShared>,
    addr: SocketAddr,
    interval: Duration,
    jitter: Duration,
    stop: &Shared,
    socket_options: Option<&Arc<crate::sockopt::SocketOptions>>,
    bind_addr: Option<SocketAddr>,
) {
    let mut seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as u64);
    while !stop.load(Ordering::Acquire) && !shared.is_closed() {
        seed = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = seed;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        let random = z ^ (z >> 31);
        let extra = if jitter.is_zero() {
            Duration::ZERO
        } else {
            Duration::from_millis(random % (jitter.as_millis() as u64 + 1))
        };
        let wait = interval.saturating_add(extra);
        let started = Instant::now();
        while started.elapsed() < wait {
            if stop.load(Ordering::Acquire) || shared.is_closed() {
                return;
            }
            let left = wait.saturating_sub(started.elapsed());
            thread::sleep(left.min(Duration::from_millis(100)));
        }
        if stop.load(Ordering::Acquire) || shared.is_closed() {
            return;
        }
        if let Ok(sock) = quinn_udp_socket(&addr, socket_options.map(Arc::as_ref), bind_addr) {
            *lock(&shared.sock) = Arc::new(sock);
        }
    }
}

fn drive_client(shared: &Arc<ConnShared>, stop: &Shared) {
    let mut buf = vec![0u8; 65535];
    while !stop.load(Ordering::Acquire) && !shared.is_closed() {
        {
            let mut ep = lock(&shared.endpoint);
            let mut conn = lock(&shared.conn);
            flush_locked(shared, &mut ep, &mut conn);
        }
        let sock = shared.socket();
        match sock.recv_from(&mut buf) {
            Ok((n, from)) => {
                let mut data = BytesMut::from(&buf[..n]);
                shadowquic_crypto::normalize_incoming(&mut data[..]);
                let mut out = Vec::new();
                let event = {
                    let mut ep = lock(&shared.endpoint);
                    ep.handle(Instant::now(), from, None, None, data, &mut out)
                };
                if let Some(event) = event {
                    feed_event(shared, event, &mut out, None);
                }
                {
                    let mut ep = lock(&shared.endpoint);
                    let mut conn = lock(&shared.conn);
                    flush_locked(shared, &mut ep, &mut conn);
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) => {}
            Err(_) => break,
        }
    }
    shared.closed.store(true, Ordering::Release);
    shared.cv.notify_all();
    shared.inbox_cv.notify_all();
}

fn feed_event(
    shared: &Arc<ConnShared>,
    event: DatagramEvent,
    out: &mut [u8],
    server: Option<&Arc<Mutex<Endpoint>>>,
) {
    match event {
        DatagramEvent::ConnectionEvent(handle, ev) if handle == shared.handle => {
            shared.with_conn(|conn| conn.handle_event(ev));
        }
        DatagramEvent::Response(tx) => {
            send_transmit(&shared.socket(), out, &tx);
        }
        _ => {
            let _ = server;
        }
    }
}

fn dispatch_loop(shared: &Arc<ConnShared>, role: &Dispatch, stop: &Shared) {
    loop {
        if stop.load(Ordering::Acquire) || shared.is_closed() {
            break;
        }
        let items = shared.take_inbox(Instant::now() + Duration::from_millis(100));
        for item in items {
            match item {
                Inbox::Opened(id) => match role {
                    Dispatch::Client => {
                        if id.dir() == Dir::Uni {
                            spawn_unidirectional(Arc::clone(shared), id, stop);
                        } else {
                            let stream = ShadowStream::new(Arc::clone(shared), id);
                            stream.reset(VarInt::from_u32(1));
                        }
                    }
                    Dispatch::Server(ctx) => {
                        if id.dir() == Dir::Bi {
                            spawn_server_bidi(Arc::clone(shared), id, Arc::clone(ctx));
                        } else {
                            spawn_unidirectional(Arc::clone(shared), id, stop);
                        }
                    }
                },
                Inbox::Datagram(data) => deliver_datagram(shared, &data),
            }
        }
    }
    shared.closed.store(true, Ordering::Release);
    shared.cv.notify_all();
}

fn spawn_unidirectional(shared: Arc<ConnShared>, id: StreamId, stop: &Shared) {
    let stop = Arc::clone(stop);
    let _ = thread::Builder::new()
        .name("ferrox-shadowquic-uni".to_owned())
        .spawn(move || read_uni_frames(&shared, id, &stop));
}

fn read_uni_frames(shared: &Arc<ConnShared>, id: StreamId, stop: &Shared) {
    let stream = ShadowStream::new(Arc::clone(shared), id);
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut head = [0u8; 2];
    if read_exact_shadow(&stream, &mut head, deadline).is_err() {
        stream.stop(VarInt::from_u32(0));
        return;
    }
    let peer_id = u16::from_be_bytes(head);
    let mut len_buf = [0u8; 2];
    while !stop.load(Ordering::Relaxed) && !shared.is_closed() {
        if read_exact_shadow(
            &stream,
            &mut len_buf,
            Instant::now() + Duration::from_secs(120),
        )
        .is_err()
        {
            break;
        }
        let len = usize::from(u16::from_be_bytes(len_buf));
        if len > MAX_UDP_FRAME {
            break;
        }
        let mut payload = vec![0u8; len];
        if read_exact_shadow(
            &stream,
            &mut payload,
            Instant::now() + Duration::from_secs(120),
        )
        .is_err()
        {
            break;
        }
        deliver_udp_id(shared, peer_id, &payload);
    }
    stream.stop(VarInt::from_u32(0));
}

fn spawn_server_bidi(shared: Arc<ConnShared>, id: StreamId, ctx: Arc<ServerCtx>) {
    let _ = thread::Builder::new()
        .name("ferrox-shadowquic-bidi".to_owned())
        .spawn(move || handle_server_bidi(&shared, id, &ctx));
}

fn sunny_auth_hash(username: &str, password: &str) -> [u8; 64] {
    let mut out = [0u8; 64];
    let input = format!("{username}:{password}");
    let digest = digest::digest(&digest::SHA256, input.as_bytes());
    let bytes = digest.as_ref();
    let len = bytes.len().min(out.len());
    out[..len].copy_from_slice(&bytes[..len]);
    out
}

fn handle_server_bidi(shared: &Arc<ConnShared>, id: StreamId, ctx: &Arc<ServerCtx>) {
    eprintln!("[dbg] bidi enter id={id:?}");
    let stream = Arc::new(ShadowStream::new(Arc::clone(shared), id));
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut tag = [0u8; 1];
    if let Err(error) = read_exact_shadow(&stream, &mut tag, deadline) {
        eprintln!("[dbg] tag read failed: {error:?}");
        stream.reset(VarInt::from_u32(1));
        return;
    }
    eprintln!("[dbg] tag={}", tag[0]);
    match tag[0] {
        wire::REQ_CONNECT => serve_connect(shared, stream, ctx),
        wire::REQ_BIND => {
            let Some(addr) = read_socks_addr(&stream, deadline) else {
                stream.reset(VarInt::from_u32(1));
                return;
            };
            serve_bind(stream, ctx, &addr);
        }
        wire::REQ_ASSOCIATE_DATAGRAM | wire::REQ_ASSOCIATE_STREAM => {
            let Some(addr) = read_socks_addr(&stream, deadline) else {
                stream.reset(VarInt::from_u32(1));
                return;
            };
            let _ = addr;
            shared.has_request.store(true, Ordering::Release);
            serve_server_udp(shared, &stream, tag[0] == wire::REQ_ASSOCIATE_STREAM, ctx);
        }
        wire::REQ_AUTHENTICATE => {
            let mut credential = [0u8; 64];
            if read_exact_shadow(&stream, &mut credential, deadline).is_err() {
                stream.reset(VarInt::from_u32(1));
                return;
            }
            if lock(&ctx.auth)
                .iter()
                .any(|hash| crate::proxy::constant_time_eq(hash, &credential))
            {
                stream.finish();
            } else {
                shared.with_conn(|conn| {
                    conn.close(Instant::now(), VarInt::from_u32(263), Bytes::new());
                });
            }
        }
        wire::REQ_EXTENSION => handle_extension(shared, &stream, ctx, deadline),
        _ => {
            stream.reset(VarInt::from_u32(1));
        }
    }
}

#[allow(clippy::too_many_lines)]
fn serve_bind(stream: Arc<ShadowStream>, ctx: &ServerCtx, expected: &SocksAddr) {
    stream.mark_tcp();
    if !ctx.direct_live() {
        stream.reset(VarInt::from_u32(1));
        return;
    }
    let asked = destination_of(expected);
    if ctx
        .plan
        .as_ref()
        .is_some_and(|plan| plan.tier2_blocked(&asked, crate::router::Network::Tcp))
    {
        stream.reset(VarInt::from_u32(1));
        return;
    }
    let local_ip = stream
        .conn
        .socket()
        .local_addr()
        .map_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), |addr| {
            addr.ip()
        });
    let bind_ip = if local_ip.is_unspecified() {
        if expected.address == Address::V6([0; 16]) {
            IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)
        } else {
            IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)
        }
    } else {
        local_ip
    };
    let Ok(listener) = TcpListener::bind(SocketAddr::new(bind_ip, 0)) else {
        stream.reset(VarInt::from_u32(1));
        return;
    };
    let Ok(bound) = listener.local_addr() else {
        stream.reset(VarInt::from_u32(1));
        return;
    };
    let bound_addr = SocksAddr {
        address: match bound.ip() {
            IpAddr::V4(ip) => Address::V4(ip.octets()),
            IpAddr::V6(ip) => Address::V6(ip.octets()),
        },
        port: bound.port(),
    };
    let mut reply = Vec::new();
    if bound_addr.encode(&mut reply).is_err() || stream.write_all_shadow(&reply).is_err() {
        stream.reset(VarInt::from_u32(1));
        return;
    }
    let expected_ip = match &expected.address {
        Address::V4(octets) if *octets != [0; 4] => Some(IpAddr::from(*octets)),
        Address::V6(octets) if *octets != [0; 16] => Some(IpAddr::from(*octets)),
        Address::Domain(name) => String::from_utf8(name.clone())
            .ok()
            .and_then(|host| {
                (host.as_str(), expected.port)
                    .to_socket_addrs()
                    .ok()
                    .and_then(|mut addrs| addrs.next())
            })
            .map(|addr| addr.ip()),
        _ => None,
    };
    if listener.set_nonblocking(true).is_err() {
        stream.reset(VarInt::from_u32(1));
        return;
    }
    let deadline = Instant::now() + Duration::from_secs(30);
    let accepted = loop {
        match listener.accept() {
            Ok((socket, peer)) => {
                if expected.port != 0 && peer.port() != expected.port {
                    drop(socket);
                    continue;
                }
                if expected_ip.is_some_and(|ip| peer.ip() != ip) {
                    drop(socket);
                    continue;
                }
                break Some(socket);
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                if Instant::now() >= deadline || stream.conn.is_closed() {
                    break None;
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(_) => break None,
        }
    };
    let Some(socket) = accepted else {
        stream.reset(VarInt::from_u32(1));
        return;
    };
    let socket = Connection::from(socket);
    let slot = stream.conn.stat_slot().cloned();
    if let Some(slot) = &slot {
        slot.tcp_conns.fetch_add(1, Ordering::Relaxed);
    }
    let finish: Option<Box<dyn FnOnce() + Send>> = slot.map(|slot| {
        Box::new(move || {
            slot.tcp_conns.fetch_sub(1, Ordering::Relaxed);
        }) as Box<dyn FnOnce() + Send>
    });
    let half_close = if ctx.half_close.is_zero() {
        Duration::MAX
    } else {
        ctx.half_close
    };
    crate::proxy::relay_shadow_stream(
        &socket,
        ShadowStreamHandle(stream),
        finish,
        Some(half_close),
    );
}

fn serve_connect(shared: &Arc<ConnShared>, stream: Arc<ShadowStream>, ctx: &ServerCtx) {
    let Some(addr) = read_socks_addr(&stream, Instant::now() + Duration::from_secs(10)) else {
        eprintln!("[dbg] addr read failed");
        stream.reset(VarInt::from_u32(1));
        return;
    };
    eprintln!("[dbg] addr={addr:?}");
    shared.has_request.store(true, Ordering::Release);
    stream.mark_tcp();
    if !ctx.direct_live() {
        eprintln!("[dbg] not direct live");
        stream.reset(VarInt::from_u32(1));
        return;
    }
    let asked = destination_of(&addr);
    if ctx
        .plan
        .as_ref()
        .is_some_and(|plan| plan.tier2_blocked(&asked, crate::router::Network::Tcp))
    {
        eprintln!("[dbg] tier2 blocked");
        stream.reset(VarInt::from_u32(1));
        return;
    }
    let Some(target) = proxy::direct_destination(&asked)
        .filter(|address| !proxy::direct_blocked(crate::router::Network::Tcp, *address))
    else {
        eprintln!("[dbg] destination failed {asked:?}");
        stream.reset(VarInt::from_u32(1));
        return;
    };
    eprintln!("[dbg] dialing {target:?}");
    crate::tun_route::bind_dial(target.ip());
    let Some(upstream) = proxy::dial_or_report(&target) else {
        eprintln!("[dbg] dial failed {target:?}");
        stream.reset(VarInt::from_u32(1));
        return;
    };
    eprintln!("[dbg] dialed {target:?}");
    let slot = stream.conn.stat_slot().cloned();
    if let Some(slot) = &slot {
        slot.tcp_conns.fetch_add(1, Ordering::Relaxed);
    }
    let finish: Option<Box<dyn FnOnce() + Send>> = slot.map(|slot| {
        Box::new(move || {
            slot.tcp_conns.fetch_sub(1, Ordering::Relaxed);
        }) as Box<dyn FnOnce() + Send>
    });
    let half_close = if ctx.half_close.is_zero() {
        Duration::MAX
    } else {
        ctx.half_close
    };
    crate::proxy::relay_shadow_stream(
        &upstream,
        ShadowStreamHandle(stream),
        finish,
        Some(half_close),
    );
}

struct ShadowStreamHandle(Arc<ShadowStream>);

impl Read for ShadowStreamHandle {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}

impl Write for ShadowStreamHandle {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl LaneWrite for ShadowStreamHandle {
    fn push(&mut self, data: &[u8]) -> Push {
        self.0.push(data)
    }

    fn wait_room(&mut self, turn: Duration) {
        thread::sleep(turn.min(POLL));
    }
}

impl Duplicate for ShadowStreamHandle {
    fn duplicate(&self) -> Option<Self> {
        Some(Self(Arc::clone(&self.0)))
    }
}

impl HalfShut for ShadowStreamHandle {
    fn spill(&self) {
        self.0.finish();
    }
}

fn deliver_datagram(shared: &Arc<ConnShared>, data: &[u8]) {
    if data.len() < 2 {
        return;
    }
    let id = u16::from_be_bytes([data[0], data[1]]);
    deliver_udp_id(shared, id, &data[2..]);
}

fn udp_reply_frame(destination: &SocksAddr, payload: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(payload.len() + 3 + 1 + 1 + 255 + 2);
    out.extend_from_slice(&[0, 0, 0]);
    destination.encode(&mut out).ok()?;
    out.extend_from_slice(payload);
    Some(out)
}

fn queue_udp_pending(state: &mut UdpState, id: u16, payload: &[u8]) -> bool {
    if !state.pending.contains_key(&id) && state.pending.len() >= MAX_PENDING_UDP_IDS {
        return false;
    }
    if state.pending_bytes.saturating_add(payload.len()) > MAX_PENDING_UDP_BYTES {
        return false;
    }
    let queue = state.pending.entry(id).or_default();
    if queue.len() < MAX_PENDING_UDP_PER_ID {
        queue.push_back(payload.to_vec());
        state.pending_bytes += payload.len();
    }
    true
}

fn take_udp_pending(state: &mut UdpState, id: u16) -> Option<VecDeque<Vec<u8>>> {
    let pending = state.pending.remove(&id)?;
    state.pending_bytes = state
        .pending_bytes
        .saturating_sub(pending.iter().map(Vec::len).sum::<usize>());
    Some(pending)
}

enum SinkInstall {
    Duplicate,
    Full,
    Ready(Option<VecDeque<Vec<u8>>>),
}

fn install_udp_sink(state: &mut UdpState, id: u16, sink: UdpSink) -> SinkInstall {
    if state.sinks.contains_key(&id) {
        return SinkInstall::Duplicate;
    }
    if state.sinks.len() >= MAX_UDP_TARGETS {
        let _ = take_udp_pending(state, id);
        return SinkInstall::Full;
    }
    state.sinks.insert(id, sink);
    SinkInstall::Ready(take_udp_pending(state, id))
}

fn deliver_udp_sink(shared: &ConnShared, sink: UdpSink, payload: &[u8]) {
    match sink {
        UdpSink::Client {
            sink,
            destination,
            activity,
        } => {
            activity.store(now_secs(), Ordering::Relaxed);
            let Some(source) = sink.source.get().copied() else {
                return;
            };
            let Some(out) = udp_reply_frame(&destination, payload) else {
                return;
            };
            let _ = sink.reply.send_to(&out, source);
        }
        UdpSink::Server { socket, activity } => {
            activity.store(now_secs(), Ordering::Relaxed);
            if let Some(slot) = shared.stat_slot() {
                slot.udp_recv
                    .fetch_add(payload.len() as u64, Ordering::Relaxed);
            }
            let _ = socket.send(payload);
        }
    }
}

fn deliver_udp_id(shared: &ConnShared, id: u16, payload: &[u8]) {
    let sink = {
        let mut state = lock(&shared.udp);
        if let Some(sink) = state.sinks.get(&id).cloned() {
            Some(sink)
        } else {
            if !queue_udp_pending(&mut state, id, payload) {
                return;
            }
            None
        }
    };
    if let Some(sink) = sink {
        deliver_udp_sink(shared, sink, payload);
    }
}

fn discard_udp_pending(shared: &ConnShared, id: u16) {
    let _ = take_udp_pending(&mut lock(&shared.udp), id);
}

struct AssocSender {
    shared: Arc<ConnShared>,
    control: Arc<ShadowStream>,
    ids: Mutex<HashMap<Vec<u8>, u16>>,
    uni: Mutex<HashMap<u16, Arc<ShadowStream>>>,
    send_lock: Mutex<()>,
    over_stream: bool,
    closed: AtomicBool,
    last: Arc<AtomicU64>,
}

impl AssocSender {
    fn new(shared: Arc<ConnShared>, control: Arc<ShadowStream>, over_stream: bool) -> Self {
        Self {
            shared,
            control,
            ids: Mutex::new(HashMap::new()),
            uni: Mutex::new(HashMap::new()),
            send_lock: Mutex::new(()),
            over_stream,
            closed: AtomicBool::new(false),
            last: Arc::new(AtomicU64::new(now_secs())),
        }
    }

    fn id_for(&self, addr: &SocksAddr) -> Option<(u16, bool)> {
        let mut key = Vec::new();
        addr.encode(&mut key).ok()?;
        let mut ids = lock(&self.ids);
        if let Some(id) = ids.get(&key) {
            return Some((*id, false));
        }
        if ids.len() >= MAX_UDP_TARGETS {
            return None;
        }
        let id = lock(&self.shared.out_ids).allocate()?;
        ids.insert(key, id);
        Some((id, true))
    }

    fn unmap(&self, addr: &SocksAddr) {
        let mut key = Vec::new();
        if addr.encode(&mut key).is_err() {
            return;
        }
        let id = lock(&self.ids).remove(&key);
        if let Some(id) = id {
            lock(&self.shared.out_ids).release(id);
        }
    }

    fn send(&self, addr: &SocksAddr, payload: &[u8]) -> bool {
        if self.closed.load(Ordering::Acquire)
            || (self.over_stream && payload.len() > MAX_UDP_FRAME)
        {
            return false;
        }
        let _guard = lock(&self.send_lock);
        if self.closed.load(Ordering::Acquire) {
            return false;
        }
        self.last.store(now_secs(), Ordering::Relaxed);
        let Some((id, fresh)) = self.id_for(addr) else {
            return false;
        };
        if fresh {
            let mut control_frame = Vec::with_capacity(64);
            if wire::encode_udp_control(addr, id, &mut control_frame).is_err() {
                self.unmap(addr);
                return false;
            }
            if self.control.write_all_shadow(&control_frame).is_err() {
                self.unmap(addr);
                return false;
            }
        }
        if self.over_stream {
            let stream = self.uni_stream(id);
            let Some(stream) = stream else {
                return false;
            };
            let Ok(len) = u16::try_from(payload.len()) else {
                return false;
            };
            let mut frame = Vec::with_capacity(2 + payload.len());
            frame.extend_from_slice(&len.to_be_bytes());
            frame.extend_from_slice(payload);
            if stream.write_all_shadow(&frame).is_err() {
                return false;
            }
        } else {
            let mut dgram = Vec::with_capacity(payload.len() + 2);
            dgram.extend_from_slice(&id.to_be_bytes());
            dgram.extend_from_slice(payload);
            if !self.shared.send_datagram(dgram) {
                return false;
            }
        }
        if let Some(slot) = self.shared.stat_slot() {
            slot.udp_sent
                .fetch_add(payload.len() as u64, Ordering::Relaxed);
        }
        true
    }

    fn uni_stream(&self, id: u16) -> Option<Arc<ShadowStream>> {
        {
            let map = lock(&self.uni);
            if let Some(stream) = map.get(&id) {
                return Some(Arc::clone(stream));
            }
        }
        let stream = Arc::new(open_stream_on(
            &self.shared,
            Dir::Uni,
            Instant::now() + Duration::from_secs(10),
        )?);
        if stream.write_all_shadow(&id.to_be_bytes()).is_err() {
            stream.reset(VarInt::from_u32(1));
            return None;
        }
        lock(&self.uni).insert(id, Arc::clone(&stream));
        Some(stream)
    }

    fn close_streams(&self) {
        self.closed.store(true, Ordering::Release);
        let _send = lock(&self.send_lock);
        let streams: Vec<_> = {
            let mut uni = lock(&self.uni);
            uni.drain().map(|(_, stream)| stream).collect()
        };
        for stream in streams {
            stream.reset(VarInt::from_u32(0));
        }
    }

    fn release_ids(&self) {
        let ids: Vec<u16> = {
            let mut map = lock(&self.ids);
            map.drain().map(|(_, id)| id).collect()
        };
        let mut out = lock(&self.shared.out_ids);
        for id in ids {
            out.release(id);
        }
    }
}

fn destination_of(addr: &SocksAddr) -> Destination {
    match &addr.address {
        Address::V4(ip) => Destination::Address(SocketAddr::new(IpAddr::from(*ip), addr.port)),
        Address::V6(ip) => Destination::Address(SocketAddr::new(IpAddr::from(*ip), addr.port)),
        Address::Domain(host) => match std::str::from_utf8(host) {
            Ok(name) => Destination::Name(name.to_owned(), addr.port),
            Err(_) => Destination::Name(String::new(), addr.port),
        },
    }
}

fn socks_addr_of(addr: &Destination) -> SocksAddr {
    match addr {
        Destination::Address(SocketAddr::V4(v4)) => SocksAddr {
            address: Address::V4(v4.ip().octets()),
            port: v4.port(),
        },
        Destination::Address(SocketAddr::V6(v6)) => SocksAddr {
            address: Address::V6(v6.ip().octets()),
            port: v6.port(),
        },
        Destination::Name(host, port) => SocksAddr {
            address: Address::Domain(host.as_bytes().to_vec()),
            port: *port,
        },
    }
}

fn read_socks_addr(stream: &Arc<ShadowStream>, deadline: Instant) -> Option<SocksAddr> {
    let mut kind = [0u8; 1];
    if let Err(error) = read_exact_shadow(stream, &mut kind, deadline) {
        eprintln!("[dbg] kind read failed: {error:?}");
        return None;
    }
    eprintln!("[dbg] kind={}", kind[0]);
    let addr = match kind[0] {
        1 => {
            let mut ip = [0u8; 4];
            if let Err(error) = read_exact_shadow(stream, &mut ip, deadline) {
                eprintln!("[dbg] v4 read failed: {error:?}");
                return None;
            }
            eprintln!("[dbg] v4={ip:?}");
            Address::V4(ip)
        }
        4 => {
            let mut ip = [0u8; 16];
            if let Err(error) = read_exact_shadow(stream, &mut ip, deadline) {
                eprintln!("[dbg] v6 read failed: {error:?}");
                return None;
            }
            eprintln!("[dbg] v6={ip:?}");
            Address::V6(ip)
        }
        3 => {
            let mut len = [0u8; 1];
            if let Err(error) = read_exact_shadow(stream, &mut len, deadline) {
                eprintln!("[dbg] domain len read failed: {error:?}");
                return None;
            }
            eprintln!("[dbg] domain len={}", len[0]);
            let mut host = vec![0u8; usize::from(len[0])];
            if let Err(error) = read_exact_shadow(stream, &mut host, deadline) {
                eprintln!("[dbg] domain host read failed: {error:?}");
                return None;
            }
            eprintln!("[dbg] domain={host:?}");
            Address::Domain(host)
        }
        _ => {
            eprintln!("[dbg] bad kind");
            return None;
        }
    };
    let mut port = [0u8; 2];
    if let Err(error) = read_exact_shadow(stream, &mut port, deadline) {
        eprintln!("[dbg] port read failed: {error:?}");
        return None;
    }
    eprintln!("[dbg] port={}", u16::from_be_bytes(port));
    Some(SocksAddr {
        address: addr,
        port: u16::from_be_bytes(port),
    })
}

fn parse_control(buf: &[u8]) -> Result<Option<(SocksAddr, u16, usize)>, ()> {
    match wire::decode_udp_control(buf) {
        Ok(Some(decoded)) => {
            let (addr, id) = decoded.value;
            Ok(Some((addr, id, decoded.used)))
        }
        Ok(None) => Ok(None),
        Err(_) => Err(()),
    }
}

fn udp_control_overflow(pending: &[u8]) -> bool {
    pending.len() > MAX_UDP_CONTROL_FRAME
}

fn negotiate_brutal_client(
    shared: &Arc<ConnShared>,
    state: &Arc<SwitchState>,
    send_bps: u64,
    receive_bps: u64,
) {
    let deadline = Instant::now() + Duration::from_secs(10);
    let Some(stream) = open_stream_on(shared, Dir::Bi, deadline) else {
        return;
    };
    let stream = Arc::new(stream);
    let mut request = Vec::with_capacity(21);
    wire::encode_brutal_negotiation_request(receive_bps, &mut request);
    if stream.write_all_shadow(&request).is_err() {
        return;
    }
    let mut head = [0u8; 4];
    if read_exact_shadow(&stream, &mut head, deadline).is_err() {
        return;
    }
    let Some(len) = wire::brutal_negotiation_frame_len(head) else {
        return;
    };
    let mut payload = [0u8; 64];
    let Some(payload) = payload.get_mut(..len) else {
        return;
    };
    if read_exact_shadow(&stream, payload, deadline).is_err() {
        return;
    }
    let mut rx_bytes = [0u8; 8];
    rx_bytes.copy_from_slice(&payload[..8]);
    let rx = u64::from_be_bytes(rx_bytes);
    let rx_auto = head[1] & wire::BRUTAL_NEGOTIATION_RX_AUTO != 0;
    let mut actual_tx = rx;
    if actual_tx == 0 || actual_tx > send_bps {
        actual_tx = send_bps;
    }
    if !rx_auto && actual_tx > 0 {
        state
            .bandwidth
            .store(actual_tx.saturating_mul(8), Ordering::Release);
        state.mode.store(MODE_BRUTAL, Ordering::Release);
    } else {
        state.mode.store(MODE_BBR, Ordering::Release);
    }
    stream.finish();
}

fn brutal_reply(head: [u8; 4]) -> Option<usize> {
    wire::brutal_negotiation_frame_len(head)
}

fn brutal_negotiation_response(
    _up_bps: u64,
    down_bps: u64,
    ignore_client_bandwidth: bool,
    client_rx: u64,
) -> Option<[u8; 12]> {
    if down_bps > 0 && ignore_client_bandwidth && client_rx == 0 {
        return None;
    }
    if !(down_bps == 0 && ignore_client_bandwidth) && client_rx > 0 {
        return Some(wire::brutal_negotiation_response(down_bps, false));
    }
    Some(wire::brutal_negotiation_response(down_bps, true))
}

fn extension_conn_stats_response(
    lost_packets: u64,
    sent_packets: u64,
    rtt_ms: f64,
    current_mtu: u16,
) -> [u8; 31] {
    let mut out = [0u8; 31];
    out[0] = wire::EXTENSION_RESULT_OK;
    out[1..5].copy_from_slice(&26u32.to_be_bytes());
    out[5..13].copy_from_slice(&lost_packets.to_be_bytes());
    out[13..21].copy_from_slice(&sent_packets.to_be_bytes());
    out[21..29].copy_from_slice(&rtt_ms.to_bits().to_be_bytes());
    out[29..31].copy_from_slice(&current_mtu.to_be_bytes());
    out
}

#[allow(clippy::too_many_lines)]
fn read_user_string(stream: &ShadowStream, deadline: Instant) -> Result<String, ()> {
    let mut head = [0u8; 4];
    read_exact_shadow(stream, &mut head, deadline).map_err(|_| ())?;
    let len = u32::from_be_bytes(head) as usize;
    if len > 64 * 1024 {
        return Err(());
    }
    let mut data = vec![0u8; len];
    read_exact_shadow(stream, &mut data, deadline).map_err(|_| ())?;
    String::from_utf8(data).map_err(|_| ())
}

fn write_user_reply(stream: &ShadowStream, reply: &[u8]) {
    if stream.write_all_shadow(reply).is_ok() {
        stream.finish();
    } else {
        stream.reset(VarInt::from_u32(1));
    }
}

#[allow(clippy::too_many_lines)]
fn handle_user_extension(
    shared: &Arc<ConnShared>,
    stream: &Arc<ShadowStream>,
    ctx: &ServerCtx,
    deadline: Instant,
    opcode: u8,
) {
    let arguments = match opcode {
        wire::USER_ADD => match (
            read_user_string(stream, deadline),
            read_user_string(stream, deadline),
        ) {
            (Ok(username), Ok(password)) => Some((username, password)),
            _ => None,
        },
        wire::USER_REMOVE | wire::USER_STATS | wire::USER_KILL | wire::USER_CLEAR_STATS => {
            match read_user_string(stream, deadline) {
                Ok(username) => Some((username, String::new())),
                Err(()) => None,
            }
        }
        wire::USER_LIST | wire::USER_ALL_STATS | wire::USER_CLEAR_ALL_STATS => {
            Some((String::new(), String::new()))
        }
        _ => {
            let mut reply = Vec::new();
            wire::encode_user_err(wire::EXTENSION_ERR_NOT_AVAILABLE, None, &mut reply);
            write_user_reply(stream, &reply);
            return;
        }
    };
    let Some((username, password)) = arguments else {
        stream.reset(VarInt::from_u32(1));
        return;
    };
    let admin = lock(&shared.user)
        .as_deref()
        .is_some_and(|name| name.starts_with("admin"));
    let mut reply = Vec::new();
    if !admin {
        wire::encode_user_err(wire::EXTENSION_ERR_PERMISSION_DENIED, None, &mut reply);
        write_user_reply(stream, &reply);
        return;
    }
    match opcode {
        wire::USER_ADD => {
            let mut users = lock(&ctx.users).clone();
            if let Some(existing) = users.iter_mut().find(|(name, _)| name == &username) {
                existing.1 = password;
            } else {
                users.push((username, password));
            }
            match ctx.replace_users(users) {
                Ok(()) => {
                    wire::encode_user_ok_unit(&mut reply);
                    ctx.persist();
                }
                Err(error) => {
                    wire::encode_user_err(wire::EXTENSION_ERR_OTHER, Some(&error), &mut reply);
                }
            }
        }
        wire::USER_REMOVE => {
            if ctx.has_user(&username) {
                let users = lock(&ctx.users)
                    .iter()
                    .filter(|(name, _)| name != &username)
                    .cloned()
                    .collect();
                match ctx.replace_users(users) {
                    Ok(()) => {
                        ctx.remove_user_state(&username);
                        wire::encode_user_ok_unit(&mut reply);
                        ctx.persist();
                    }
                    Err(error) => {
                        wire::encode_user_err(wire::EXTENSION_ERR_OTHER, Some(&error), &mut reply);
                    }
                }
            } else {
                wire::encode_user_err(wire::EXTENSION_ERR_NOT_FOUND, None, &mut reply);
            }
        }
        wire::USER_LIST => {
            let names = ctx.user_names();
            wire::encode_user_ok_list(&names, &mut reply);
        }
        wire::USER_STATS => {
            if ctx.has_user(&username) {
                wire::encode_user_ok_stats(&ctx.user_stats(&username), &mut reply);
            } else {
                wire::encode_user_err(wire::EXTENSION_ERR_NOT_FOUND, None, &mut reply);
            }
        }
        wire::USER_KILL => {
            if ctx.has_user(&username) {
                ctx.close_user_connections(&username);
                wire::encode_user_ok_unit(&mut reply);
            } else {
                wire::encode_user_err(wire::EXTENSION_ERR_NOT_FOUND, None, &mut reply);
            }
        }
        wire::USER_ALL_STATS => {
            let stats = ctx
                .user_names()
                .into_iter()
                .map(|name| ctx.user_stats(&name))
                .collect::<Vec<_>>();
            wire::encode_user_ok_all_stats(&stats, &mut reply);
        }
        wire::USER_CLEAR_STATS => {
            if ctx.has_user(&username) {
                if let Some(slot) = ctx.slot_existing(&username) {
                    slot.reset_traffic();
                }
                wire::encode_user_ok_unit(&mut reply);
                ctx.persist();
            } else {
                wire::encode_user_err(wire::EXTENSION_ERR_NOT_FOUND, None, &mut reply);
            }
        }
        wire::USER_CLEAR_ALL_STATS => {
            let names = ctx.user_names();
            for name in &names {
                if let Some(slot) = ctx.slot_existing(name) {
                    slot.reset_traffic();
                }
            }
            wire::encode_user_ok_unit(&mut reply);
            ctx.persist();
        }
        _ => unreachable!(),
    }
    write_user_reply(stream, &reply);
}

#[allow(clippy::too_many_lines)]
fn handle_extension(
    shared: &Arc<ConnShared>,
    stream: &Arc<ShadowStream>,
    ctx: &ServerCtx,
    deadline: Instant,
) {
    let mut opcode = [0u8; 8];
    if read_exact_shadow(stream, &mut opcode, deadline).is_err() {
        stream.reset(VarInt::from_u32(1));
        return;
    }
    match u64::from_be_bytes(opcode) {
        wire::EXTENSION_BRUTAL => {
            let mut head = [0u8; 4];
            if read_exact_shadow(stream, &mut head, deadline).is_err() {
                stream.reset(VarInt::from_u32(1));
                return;
            }
            let Some(len) = brutal_reply(head) else {
                stream.reset(VarInt::from_u32(1));
                return;
            };
            let mut payload = [0u8; 64];
            let Some(payload) = payload.get_mut(..len) else {
                stream.reset(VarInt::from_u32(1));
                return;
            };
            if read_exact_shadow(stream, payload, deadline).is_err() {
                stream.reset(VarInt::from_u32(1));
                return;
            }
            let mut rx_bytes = [0u8; 8];
            rx_bytes.copy_from_slice(&payload[..8]);
            let client_rx = u64::from_be_bytes(rx_bytes);
            let Some(reply) = brutal_negotiation_response(
                ctx.up_bps,
                ctx.down_bps,
                ctx.ignore_client_bandwidth,
                client_rx,
            ) else {
                stream.reset(VarInt::from_u32(1));
                return;
            };
            if let Some(switch) = &shared.switch {
                if reply[1] & 1 == 0 {
                    let rx = if ctx.up_bps > 0 {
                        client_rx.min(ctx.up_bps)
                    } else {
                        client_rx
                    };
                    switch.mode.store(MODE_BRUTAL, Ordering::Release);
                    switch
                        .bandwidth
                        .store(rx.saturating_mul(8), Ordering::Release);
                } else {
                    switch.mode.store(MODE_BBR, Ordering::Release);
                    switch.bandwidth.store(0, Ordering::Release);
                }
            }
            let _ = stream.write_all_shadow(&reply);
            stream.finish();
        }
        wire::EXTENSION_CONN => {
            let mut subcommand = [0u8; 1];
            if read_exact_shadow(stream, &mut subcommand, deadline).is_err() {
                stream.reset(VarInt::from_u32(1));
                return;
            }
            if subcommand[0] != 0 {
                let _ = stream.write_all_shadow(&[
                    wire::EXTENSION_RESULT_ERR,
                    wire::EXTENSION_ERR_NOT_AVAILABLE,
                ]);
                stream.finish();
                return;
            }
            let (lost, sent, rtt_ms, mtu) = shared.with_conn(|conn| {
                let stats = conn.stats();
                (
                    stats.path.lost_packets,
                    stats.path.sent_packets,
                    stats.path.rtt.as_secs_f64() * 1000.0,
                    stats.path.current_mtu,
                )
            });
            let reply = extension_conn_stats_response(lost, sent, rtt_ms, mtu);
            let _ = stream.write_all_shadow(&reply);
            stream.finish();
        }
        wire::EXTENSION_USER => {
            let mut subcommand = [0u8; 1];
            if read_exact_shadow(stream, &mut subcommand, deadline).is_err() {
                stream.reset(VarInt::from_u32(1));
                return;
            }
            handle_user_extension(shared, stream, ctx, deadline, subcommand[0]);
        }
        _ => {
            let _ = stream.write_all_shadow(&[
                wire::EXTENSION_RESULT_ERR,
                wire::EXTENSION_ERR_NOT_AVAILABLE,
            ]);
            stream.finish();
        }
    }
}

#[allow(clippy::too_many_lines)]
fn serve_server_udp(
    shared: &Arc<ConnShared>,
    control: &Arc<ShadowStream>,
    over_stream: bool,
    ctx: &Arc<ServerCtx>,
) {
    if !ctx.direct_live() {
        control.reset(VarInt::from_u32(1));
        return;
    }
    let udp_slot = shared.stat_slot().cloned();
    if let Some(slot) = &udp_slot {
        slot.udp_conns.fetch_add(1, Ordering::Relaxed);
    }
    let stop = Arc::new(AtomicBool::new(false));
    let sender = Arc::new(AssocSender::new(
        Arc::clone(shared),
        Arc::clone(control),
        over_stream,
    ));
    let activity = Arc::clone(&sender.last);
    let mut registered = Vec::<u16>::new();
    let mut sockets = Vec::<Arc<UdpSocket>>::new();
    let mut threads = Vec::<JoinHandle<()>>::new();
    let mut pending = Vec::new();
    loop {
        if stop.load(Ordering::Relaxed)
            || shared.is_closed()
            || ctx.stop.as_ref().is_some_and(|s| s.load(Ordering::Relaxed))
            || now_secs().saturating_sub(sender.last.load(Ordering::Relaxed)) >= UDP_IDLE.as_secs()
        {
            break;
        }
        let mut read_buf = [0u8; 2048];
        match control.read(&mut read_buf) {
            Ok(0) => break,
            Ok(n) => {
                sender.last.store(now_secs(), Ordering::Relaxed);
                pending.extend_from_slice(&read_buf[..n]);
                loop {
                    match parse_control(&pending) {
                        Ok(Some((addr, id, used))) => {
                            pending.drain(..used);
                            let dest = destination_of(&addr);
                            if ctx.plan.as_ref().is_some_and(|plan| {
                                plan.tier2_blocked(&dest, crate::router::Network::Udp)
                            }) {
                                discard_udp_pending(shared, id);
                                continue;
                            }
                            let Some(target) = proxy::direct_destination(&dest).filter(|a| {
                                !proxy::direct_blocked(crate::router::Network::Udp, *a)
                            }) else {
                                discard_udp_pending(shared, id);
                                continue;
                            };
                            let _ = register_target(
                                shared,
                                &sender,
                                &stop,
                                id,
                                target,
                                &addr,
                                &activity,
                                &mut registered,
                                &mut sockets,
                                &mut threads,
                            );
                            if stop.load(Ordering::Relaxed) {
                                break;
                            }
                        }
                        Ok(None) => break,
                        Err(()) => {
                            stop.store(true, Ordering::Release);
                            break;
                        }
                    }
                }
                if udp_control_overflow(&pending) {
                    stop.store(true, Ordering::Release);
                    break;
                }
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
            Err(_) => break,
        }
    }
    stop.store(true, Ordering::Release);
    for sock in &sockets {
        let _ = sock.set_read_timeout(Some(Duration::from_millis(1)));
    }
    sender.close_streams();
    for thread in threads {
        let _ = thread.join();
    }
    let mut map = lock(&shared.udp);
    for id in &registered {
        map.sinks.remove(id);
        let _ = take_udp_pending(&mut map, *id);
    }
    drop(map);
    sender.release_ids();
    control.reset(VarInt::from_u32(0));
    control.stop(VarInt::from_u32(0));
    if let Some(slot) = udp_slot {
        slot.udp_conns.fetch_sub(1, Ordering::Relaxed);
    }
}

#[allow(clippy::too_many_arguments)]
fn register_target(
    shared: &Arc<ConnShared>,
    sender: &Arc<AssocSender>,
    stop: &Shared,
    id: u16,
    target: SocketAddr,
    addr: &SocksAddr,
    activity: &Arc<AtomicU64>,
    registered: &mut Vec<u16>,
    sockets: &mut Vec<Arc<UdpSocket>>,
    threads: &mut Vec<JoinHandle<()>>,
) -> bool {
    let Some(socket) = proxy::flow_udp_socket(target.is_ipv6()) else {
        return false;
    };
    if socket.connect(target).is_err() {
        return false;
    }
    let _ = socket.set_read_timeout(Some(POLL));
    let socket = Arc::new(socket);
    let sink = UdpSink::Server {
        socket: Arc::clone(&socket),
        activity: Arc::clone(activity),
    };
    let pending = {
        let mut state = lock(&shared.udp);
        match install_udp_sink(&mut state, id, sink.clone()) {
            SinkInstall::Duplicate => return false,
            SinkInstall::Full => {
                stop.store(true, Ordering::Release);
                return false;
            }
            SinkInstall::Ready(pending) => pending,
        }
    };
    let sender = Arc::clone(sender);
    let stop = Arc::clone(stop);
    let thread_shared = Arc::clone(shared);
    let reply = addr.clone();
    let tracked_socket = Arc::clone(&socket);
    let thread = match thread::Builder::new()
        .name("ferrox-shadowquic-udp".to_owned())
        .spawn(move || {
            let mut buf = vec![0u8; 65535];
            while !stop.load(Ordering::Relaxed) && !thread_shared.is_closed() {
                match socket.recv(&mut buf) {
                    Ok(n) => {
                        sender.send(&reply, &buf[..n]);
                    }
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                        ) => {}
                    Err(_) => break,
                }
            }
        }) {
        Ok(thread) => thread,
        Err(error) => {
            eprintln!("shadowquic udp target thread: {error}");
            let mut state = lock(&shared.udp);
            state.sinks.remove(&id);
            let _ = take_udp_pending(&mut state, id);
            return false;
        }
    };
    threads.push(thread);
    registered.push(id);
    sockets.push(tracked_socket);
    if let Some(pending) = pending {
        for payload in pending {
            deliver_udp_sink(shared, sink.clone(), &payload);
        }
    }
    true
}

const STREAM_GENERIC: u8 = 0;
const STREAM_TCP: u8 = 1;

struct ShadowStream {
    conn: Arc<ConnShared>,
    id: StreamId,
    kind: AtomicU8,
}

impl ShadowStream {
    fn new(conn: Arc<ConnShared>, id: StreamId) -> Self {
        Self {
            conn,
            id,
            kind: AtomicU8::new(STREAM_GENERIC),
        }
    }

    fn mark_tcp(&self) {
        self.kind.store(STREAM_TCP, Ordering::Relaxed);
    }

    fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let relayed = crate::proxy::relay_step_owns_poll();
        let deadline = Instant::now() + IO_WAIT;
        loop {
            match self.try_read(buf) {
                Ok(Some(n)) => return Ok(n),
                Ok(None) => return Ok(0),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    if relayed || Instant::now() >= deadline || self.conn.is_closed() {
                        return Err(error);
                    }
                    self.conn.wait_io(Duration::from_millis(2));
                }
                Err(error) => return Err(error),
            }
        }
    }

    fn try_read(&self, buf: &mut [u8]) -> io::Result<Option<usize>> {
        enum Outcome {
            Read(usize),
            Eof,
            Blocked,
            Reset,
        }
        let outcome = self.conn.with_conn(|conn| {
            let mut recv = conn.recv_stream(self.id);
            match recv.read(true) {
                Ok(mut chunks) => {
                    let mut filled = 0usize;
                    let mut finished = false;
                    let mut reset = false;
                    while filled < buf.len() {
                        match chunks.next(buf.len() - filled) {
                            Ok(Some(chunk)) => {
                                let take = chunk.bytes.len().min(buf.len() - filled);
                                buf[filled..filled + take].copy_from_slice(&chunk.bytes[..take]);
                                filled += take;
                            }
                            Ok(None) => {
                                finished = true;
                                break;
                            }
                            Err(ReadError::Blocked) => break,
                            Err(ReadError::Reset(_)) => {
                                reset = true;
                                break;
                            }
                        }
                    }
                    let _ = chunks.finalize();
                    if filled > 0 {
                        Outcome::Read(filled)
                    } else if reset {
                        Outcome::Reset
                    } else if finished {
                        Outcome::Eof
                    } else {
                        Outcome::Blocked
                    }
                }
                Err(ReadableError::ClosedStream) => Outcome::Eof,
                Err(ReadableError::IllegalOrderedRead) => Outcome::Reset,
            }
        });
        match outcome {
            Outcome::Read(n) => {
                if self.kind.load(Ordering::Relaxed) == STREAM_TCP
                    && let Some(slot) = self.conn.stat_slot()
                {
                    slot.tcp_recv.fetch_add(n as u64, Ordering::Relaxed);
                }
                Ok(Some(n))
            }
            Outcome::Eof => Ok(None),
            Outcome::Blocked => Err(io::Error::from(io::ErrorKind::WouldBlock)),
            Outcome::Reset => Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "shadowquic stream reset",
            )),
        }
    }

    fn try_write(&self, buf: &[u8]) -> Result<usize, WriteOutcome> {
        enum Outcome {
            Wrote(usize),
            Blocked,
            Closed,
        }
        let outcome = self.conn.with_conn(|conn| {
            let mut send = conn.send_stream(self.id);
            match send.write(buf) {
                Ok(n) if n > 0 => Outcome::Wrote(n),
                Ok(_) | Err(WriteError::Blocked) => Outcome::Blocked,
                Err(_) => Outcome::Closed,
            }
        });
        match outcome {
            Outcome::Wrote(n) => {
                if self.kind.load(Ordering::Relaxed) == STREAM_TCP
                    && let Some(slot) = self.conn.stat_slot()
                {
                    slot.tcp_sent.fetch_add(n as u64, Ordering::Relaxed);
                }
                Ok(n)
            }
            Outcome::Blocked => Err(WriteOutcome::Blocked),
            Outcome::Closed => Err(WriteOutcome::Closed),
        }
    }

    fn push(&self, data: &[u8]) -> Push {
        if data.is_empty() {
            return Push::Took(0);
        }
        match self.try_write(data) {
            Ok(n) => Push::Took(n),
            Err(WriteOutcome::Blocked) => Push::Parked,
            Err(WriteOutcome::Closed) => Push::Lost,
        }
    }

    fn write(&self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let deadline = Instant::now() + IO_WAIT;
        loop {
            match self.try_write(buf) {
                Ok(n) => return Ok(n),
                Err(WriteOutcome::Blocked) => {
                    if Instant::now() >= deadline || self.conn.is_closed() {
                        return Err(io::Error::from(io::ErrorKind::WouldBlock));
                    }
                    self.conn.wait_io(Duration::from_millis(2));
                }
                Err(WriteOutcome::Closed) => {
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "shadowquic stream closed",
                    ));
                }
            }
        }
    }

    fn write_all_shadow(&self, buf: &[u8]) -> io::Result<()> {
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut at = 0usize;
        while at < buf.len() {
            match self.try_write(&buf[at..]) {
                Ok(n) => at += n,
                Err(WriteOutcome::Blocked) => {
                    if Instant::now() >= deadline {
                        return Err(io::Error::from(io::ErrorKind::TimedOut));
                    }
                    self.conn.wait_io(Duration::from_millis(2));
                }
                Err(WriteOutcome::Closed) => {
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "shadowquic stream closed",
                    ));
                }
            }
        }
        Ok(())
    }

    fn finish(&self) {
        self.conn.with_conn(|conn| {
            let mut send = conn.send_stream(self.id);
            let _ = send.finish();
        });
    }

    fn reset(&self, code: VarInt) {
        self.conn.with_conn(|conn| {
            let mut send = conn.send_stream(self.id);
            let _ = send.reset(code);
        });
    }

    fn stop(&self, code: VarInt) {
        self.conn.with_conn(|conn| {
            let mut recv = conn.recv_stream(self.id);
            let _ = recv.stop(code);
        });
    }
}

enum WriteOutcome {
    Blocked,
    Closed,
}

impl Read for ShadowStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        ShadowStream::read(self, buf)
    }
}

impl Write for ShadowStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        ShadowStream::write(self, buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl LaneWrite for ShadowStream {
    fn push(&mut self, data: &[u8]) -> Push {
        ShadowStream::push(self, data)
    }

    fn settle(&mut self) -> Settle {
        Settle::Clear
    }

    fn wait_room(&mut self, turn: Duration) {
        thread::sleep(turn.min(POLL));
    }
}

impl Duplicate for ShadowStream {
    fn duplicate(&self) -> Option<Self> {
        Some(Self {
            conn: Arc::clone(&self.conn),
            id: self.id,
            kind: AtomicU8::new(self.kind.load(Ordering::Relaxed)),
        })
    }
}

impl HalfShut for ShadowStream {
    fn spill(&self) {
        ShadowStream::finish(self);
    }
}

fn read_exact_shadow(stream: &ShadowStream, buf: &mut [u8], deadline: Instant) -> io::Result<()> {
    let mut at = 0usize;
    while at < buf.len() {
        match stream.try_read(&mut buf[at..]) {
            Ok(Some(0)) => {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
            }
            Ok(Some(n)) => at += n,
            Ok(None) => return Err(io::Error::from(io::ErrorKind::UnexpectedEof)),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                if Instant::now() >= deadline || stream.conn.is_closed() {
                    return Err(io::Error::from(io::ErrorKind::TimedOut));
                }
                stream.conn.wait_io(Duration::from_millis(2));
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

#[allow(clippy::struct_excessive_bools)]
pub(crate) struct ShadowOut {
    address: String,
    port: u16,
    server_name: String,
    username: String,
    password: String,
    alpn: Vec<Vec<u8>>,
    zero_rtt: bool,
    over_stream: bool,
    cc: String,
    brutal: Option<BrutalParams>,
    send_bps: u64,
    receive_bps: u64,
    cwnd: u32,
    bbr_profile: String,
    half_close: Duration,
    cipher_preference: Vec<CipherPreference>,
    port_hopping: bool,
    port_hopping_interval: Duration,
    port_hopping_jitter: Duration,
    versions: Vec<u32>,
    max_datagram_frame_size: u64,
    initial_mtu: u16,
    min_mtu: u16,
    mtu_discovery: bool,
    keep_alive: Duration,
    stream_window: Option<u64>,
    conn_window: Option<u64>,
    send_window: Option<u64>,
    max_streams: u32,
    max_uni_streams: u32,
    gso: bool,
    blackhole_detection: bool,
    blackhole_threshold: usize,
    socket_options: Option<Arc<crate::sockopt::SocketOptions>>,
    bind_addr: Option<SocketAddr>,
    lane: Mutex<Option<Arc<Lane>>>,
}

impl std::fmt::Debug for ShadowOut {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShadowOut")
            .field("address", &self.address)
            .field("port", &self.port)
            .finish_non_exhaustive()
    }
}

impl ShadowOut {
    pub(crate) fn edge(&self) -> Option<SocketAddr> {
        proxy::resolve_outbound(&self.address, self.port)
    }

    pub(crate) fn dial(&self, client: &Connection, target: &Destination) {
        let addr = socks_addr_of(target);
        let Ok(stream) = self.dial_stream(&addr) else {
            return;
        };
        let half_close = if self.half_close.is_zero() {
            Duration::MAX
        } else {
            self.half_close
        };
        proxy::relay_shadow_stream(
            client,
            ShadowStreamHandle(Arc::new(stream)),
            None,
            Some(half_close),
        );
    }

    fn lane(&self) -> Result<Arc<Lane>, String> {
        let mut guard = lock(&self.lane);
        if let Some(lane) = guard.as_ref()
            && !lane.shared.is_closed()
            && !lane.stop.load(Ordering::Relaxed)
        {
            return Ok(Arc::clone(lane));
        }
        let addr = self.resolve()?;
        let sock = quinn_udp_socket(&addr, self.socket_options.as_deref(), self.bind_addr)?;
        let lane = Lane::connect(self, addr, sock)?;
        *guard = Some(Arc::clone(&lane));
        Ok(lane)
    }

    fn resolve(&self) -> Result<SocketAddr, String> {
        let options = proxy::dial_options();
        if let Some(addr) =
            proxy::resolve_outbound_with(options.as_deref(), &self.address, self.port)
        {
            return Ok(addr);
        }
        Err(format!(
            "shadowquic: cannot resolve {}:{}",
            self.address, self.port
        ))
    }

    fn dial_stream(&self, addr: &SocksAddr) -> Result<ShadowStream, String> {
        let lane = self.lane()?;
        let stream = open_stream_on(
            &lane.shared,
            Dir::Bi,
            Instant::now() + crate::budgets::handshake(),
        )
        .ok_or_else(|| "shadowquic: cannot open stream".to_owned())?;
        let mut req = Vec::with_capacity(64);
        wire::encode_request(wire::REQ_CONNECT, addr, &mut req)
            .map_err(|e| format!("shadowquic request: {e:?}"))?;
        if let Err(error) = stream.write_all_shadow(&req) {
            stream.reset(VarInt::from_u32(1));
            return Err(format!("shadowquic request: {error}"));
        }
        Ok(stream)
    }

    #[allow(clippy::too_many_lines)]
    pub(crate) fn serve_udp(
        &self,
        relay: &UdpSocket,
        associate: Option<&Connection>,
        peer: Option<IpAddr>,
        cancel: Option<&AtomicBool>,
    ) {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return;
        }
        let Ok(lane) = self.lane() else {
            return;
        };
        if let Some(associate) = associate {
            let _ = associate.set_read_timeout(Some(POLL));
        }
        let over_stream = self.over_stream;
        let req_tag = if over_stream {
            wire::REQ_ASSOCIATE_STREAM
        } else {
            wire::REQ_ASSOCIATE_DATAGRAM
        };
        let Some(control) = open_stream_on(
            &lane.shared,
            Dir::Bi,
            Instant::now() + crate::budgets::handshake(),
        ) else {
            return;
        };
        let control = Arc::new(control);
        let bind = SocksAddr {
            address: Address::V4([0, 0, 0, 0]),
            port: 0,
        };
        let mut req = Vec::new();
        if wire::encode_request(req_tag, &bind, &mut req).is_err()
            || control.write_all_shadow(&req).is_err()
        {
            return;
        }
        let Ok(reply) = relay.try_clone() else {
            return;
        };
        let sender = Arc::new(AssocSender::new(
            Arc::clone(&lane.shared),
            Arc::clone(&control),
            over_stream,
        ));
        let activity = Arc::clone(&sender.last);
        let sink = Arc::new(ClientSink {
            reply,
            source: OnceLock::new(),
        });
        let assoc_stop = Arc::new(AtomicBool::new(false));
        let map_ids = Arc::new(Mutex::new(Vec::<u16>::new()));
        let reader = {
            let shared = Arc::clone(&lane.shared);
            let control = Arc::clone(&control);
            let sink = Arc::clone(&sink);
            let activity = Arc::clone(&activity);
            let stop = Arc::clone(&assoc_stop);
            let map_ids = Arc::clone(&map_ids);
            thread::Builder::new()
                .name("ferrox-shadowquic-ctrl".to_owned())
                .spawn(move || {
                    let mut pending = Vec::new();
                    let mut read_buf = [0u8; 2048];
                    while !stop.load(Ordering::Relaxed) && !shared.is_closed() {
                        match control.read(&mut read_buf) {
                            Ok(0) => break,
                            Ok(n) => {
                                pending.extend_from_slice(&read_buf[..n]);
                                loop {
                                    match parse_control(&pending) {
                                        Ok(Some((addr, id, used))) => {
                                            pending.drain(..used);
                                            let dest = destination_of(&addr);
                                            let Some(_) =
                                                proxy::direct_destination(&dest).filter(|a| {
                                                    !proxy::direct_blocked(
                                                        crate::router::Network::Udp,
                                                        *a,
                                                    )
                                                })
                                            else {
                                                discard_udp_pending(&shared, id);
                                                continue;
                                            };
                                            let sink_addr = UdpSink::Client {
                                                sink: Arc::clone(&sink),
                                                destination: addr,
                                                activity: Arc::clone(&activity),
                                            };
                                            let pending = {
                                                let mut state = lock(&shared.udp);
                                                match install_udp_sink(
                                                    &mut state,
                                                    id,
                                                    sink_addr.clone(),
                                                ) {
                                                    SinkInstall::Duplicate => continue,
                                                    SinkInstall::Full => {
                                                        stop.store(true, Ordering::Release);
                                                        break;
                                                    }
                                                    SinkInstall::Ready(pending) => pending,
                                                }
                                            };
                                            if let Some(pending) = pending {
                                                for payload in pending {
                                                    deliver_udp_sink(
                                                        &shared,
                                                        sink_addr.clone(),
                                                        &payload,
                                                    );
                                                }
                                            }
                                            lock(&map_ids).push(id);
                                        }
                                        Ok(None) => break,
                                        Err(()) => {
                                            stop.store(true, Ordering::Release);
                                            break;
                                        }
                                    }
                                }
                                if udp_control_overflow(&pending) {
                                    stop.store(true, Ordering::Release);
                                    break;
                                }
                            }
                            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                            Err(_) => break,
                        }
                    }
                    stop.store(true, Ordering::Release);
                })
        };
        let mut buf = vec![0u8; 65535];
        let _ = relay.set_read_timeout(Some(POLL));
        while !assoc_stop.load(Ordering::Relaxed)
            && !lane.shared.is_closed()
            && cancel.is_none_or(|c| !c.load(Ordering::Relaxed))
        {
            if associate.is_some_and(proxy::peer_left) {
                break;
            }
            match relay.recv_from(&mut buf) {
                Ok((n, from)) => {
                    if !proxy::source_ip_ok(peer, from) {
                        continue;
                    }
                    if sink.source.get().is_none() {
                        let _ = sink.source.set(from);
                    }
                    if sink.source.get().is_some_and(|pinned| pinned != &from) {
                        continue;
                    }
                    let Some((dest, payload)) = proxy::parse_socks_udp_dest(&buf[..n]) else {
                        continue;
                    };
                    let addr = socks_addr_of(&dest);
                    sender.send(&addr, payload);
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) => {}
                Err(_) => break,
            }
            if now_secs().saturating_sub(activity.load(Ordering::Relaxed)) >= UDP_IDLE.as_secs() {
                break;
            }
        }
        assoc_stop.store(true, Ordering::Release);
        control.reset(VarInt::from_u32(0));
        control.stop(VarInt::from_u32(0));
        if let Ok(reader) = reader {
            let _ = reader.join();
        }
        let ids = std::mem::take(&mut *lock(&map_ids));
        let mut map = lock(&lane.shared.udp);
        for id in ids {
            map.sinks.remove(&id);
            let _ = take_udp_pending(&mut map, id);
        }
        sender.close_streams();
        sender.release_ids();
    }
}

fn quinn_udp_socket(
    addr: &SocketAddr,
    options: Option<&crate::sockopt::SocketOptions>,
    bind_addr: Option<SocketAddr>,
) -> Result<UdpSocket, String> {
    let options = options.map(|options| {
        if addr.ip().is_loopback() {
            std::borrow::Cow::Owned(options.without_interface())
        } else {
            std::borrow::Cow::Borrowed(options)
        }
    });
    let options = options.as_deref();
    let sock = match (options, bind_addr) {
        (_, Some(bind)) => crate::sockopt::bind_datagram_at_underlay(options, bind, *addr),
        (Some(options), None) => crate::sockopt::probe_datagram(Some(options), *addr),
        (None, None) => {
            let bind = if addr.is_ipv6() {
                "[::]:0"
            } else {
                "0.0.0.0:0"
            };
            UdpSocket::bind(bind)
        }
    }
    .map_err(|e| format!("shadowquic udp bind: {e}"))?;
    sock.connect(addr)
        .map_err(|e| format!("shadowquic udp connect: {e}"))?;
    let _ = sock.set_read_timeout(Some(POLL));
    Ok(sock)
}

fn number(value: Option<&Json>) -> Option<f64> {
    match value {
        Some(Json::Num(n)) => Some(*n),
        _ => None,
    }
}

fn bool_field(node: &Json, names: &[&str]) -> Option<bool> {
    names
        .iter()
        .find_map(|name| node.get(name).and_then(Json::as_bool))
}

fn string_field<'a>(node: &'a Json, names: &[&str]) -> Option<&'a str> {
    names
        .iter()
        .find_map(|name| node.get(name).and_then(Json::as_str))
}

fn socket_opt_string(value: Option<&Json>, name: &str) -> Result<Option<String>, String> {
    match value {
        None | Some(Json::Null) => Ok(None),
        Some(Json::Str(text)) => Ok(Some(text.clone())),
        Some(_) => Err(format!("shadowquic {name} is not a string")),
    }
}

fn socket_opt_u32(value: Option<&Json>, name: &str) -> Result<Option<u32>, String> {
    match value {
        None | Some(Json::Null) => Ok(None),
        Some(value) => value
            .as_u32()
            .map(Some)
            .ok_or_else(|| format!("shadowquic {name} is not a uint32")),
    }
}

fn nested_socket_opt(node: Option<&Json>) -> Result<(Option<String>, Option<u32>), String> {
    let Some(node) = node else {
        return Ok((None, None));
    };
    if matches!(node, Json::Null) {
        return Ok((None, None));
    }
    if !matches!(node, Json::Obj(_)) {
        return Err("shadowquic socket_opt is not an object".to_owned());
    }
    let bind = ["bind_interface", "bindInterface", "bind-interface"]
        .into_iter()
        .find_map(|name| node.get(name).map(|value| (name, value)));
    let mark = ["fw_mark", "fwMark", "fw-mark"]
        .into_iter()
        .find_map(|name| node.get(name).map(|value| (name, value)));
    Ok((
        socket_opt_string(
            bind.map(|(_, value)| value),
            bind.map_or("bind-interface", |(name, _)| name),
        )?,
        socket_opt_u32(
            mark.map(|(_, value)| value),
            mark.map_or("fw-mark", |(name, _)| name),
        )?,
    ))
}

const U64_EXCLUSIVE_LIMIT: f64 = 18_446_744_073_709_551_616.0;

fn u64_of(node: &Json) -> Option<u64> {
    match node {
        Json::Num(n)
            if n.is_finite() && *n >= 0.0 && n.fract() == 0.0 && *n < U64_EXCLUSIVE_LIMIT =>
        {
            Some(*n as u64)
        }
        _ => None,
    }
}

fn parse_bps(node: &Json) -> Option<u64> {
    match node {
        Json::Num(n) if n.is_finite() && *n >= 0.0 => {
            let result = n.round();
            (result < U64_EXCLUSIVE_LIMIT).then_some(result as u64)
        }
        Json::Str(text) => {
            let s = text.trim();
            if s.is_empty() {
                return None;
            }
            let (num_str, multiplier) = match s.as_bytes().last().copied() {
                Some(b'K' | b'k') => (&s[..s.len() - 1], 1024f64),
                Some(b'M' | b'm') => (&s[..s.len() - 1], 1024f64 * 1024f64),
                Some(b'G' | b'g') => (&s[..s.len() - 1], 1024f64 * 1024f64 * 1024f64),
                Some(b'0'..=b'9') => (s, 1f64),
                _ => return None,
            };
            let value: f64 = num_str.trim().parse().ok()?;
            if !value.is_finite() || value < 0.0 {
                return None;
            }
            let result = value * multiplier;
            (result < U64_EXCLUSIVE_LIMIT).then_some(result.round() as u64)
        }
        _ => None,
    }
}

fn cc_and_brutal<'a>(
    cc_node: Option<&'a Json>,
    brutal: Option<&'a Json>,
) -> (String, Option<&'a Json>) {
    if let Some(nested) = cc_node.and_then(|node| node.get("brutal")) {
        return ("brutal".to_owned(), Some(nested));
    }
    let cc = cc_node
        .and_then(Json::as_str)
        .unwrap_or("bbr")
        .to_ascii_lowercase();
    (cc, brutal)
}

fn split_host_port(value: &str) -> Option<(&str, u16)> {
    let (host, port) = if let Some(rest) = value.strip_prefix('[') {
        let (host, port) = rest.split_once("]:")?;
        (host, port)
    } else if value.matches(':').count() == 1 {
        let (host, port) = value.rsplit_once(':')?;
        (host, port)
    } else {
        return None;
    };
    if host.is_empty() {
        return None;
    }
    Some((host, port.parse::<u16>().ok()?))
}

fn parse_rate(node: &Json) -> Option<u64> {
    let text = match node {
        Json::Num(n) if n.is_finite() && *n >= 0.0 => {
            return Some((*n as u64).saturating_mul(1_000_000) / 8);
        }
        Json::Str(text) => text.trim(),
        _ => return None,
    };
    if text.is_empty() {
        return Some(0);
    }
    if text.bytes().all(|b| b.is_ascii_digit()) {
        let mbps: u64 = text.parse().ok()?;
        return Some(mbps.saturating_mul(1_000_000) / 8);
    }
    let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    let body = compact.strip_suffix("ps")?;
    let (number, bits) = match body.as_bytes().last().copied()? {
        b'b' => (&body[..body.len() - 1], true),
        b'B' => (&body[..body.len() - 1], false),
        _ => return None,
    };
    let (digits, factor) = match number.as_bytes().last().copied() {
        Some(b'K' | b'k') => (&number[..number.len() - 1], 1_000u64),
        Some(b'M' | b'm') => (&number[..number.len() - 1], 1_000_000),
        Some(b'G' | b'g') => (&number[..number.len() - 1], 1_000_000_000),
        Some(b'T' | b't') => (&number[..number.len() - 1], 1_000_000_000_000),
        _ => (number, 1),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let value: u64 = digits.parse().ok()?;
    let mut rate = value.saturating_mul(factor);
    if bits {
        rate /= 8;
    }
    Some(rate)
}

fn rate_of(node: &Json) -> u64 {
    parse_rate(node).unwrap_or(0)
}

fn brutal_of(cc: &str, node: Option<&Json>) -> Option<BrutalParams> {
    if cc != "brutal" {
        return None;
    }
    let Some(node) = node else {
        return Some(BrutalParams::default());
    };
    let num = |names: &[&str]| names.iter().find_map(|name| number(node.get(name)));
    Some(BrutalParams {
        bandwidth: node
            .get("bandwidth")
            .and_then(parse_bps)
            .unwrap_or(10_000_000),
        min_window: num(&["min_window", "min-window"]).unwrap_or(16.0 * 1024.0) as u64,
        cwnd_gain: num(&["cwnd_gain", "cwnd-gain"]).unwrap_or(1.10),
        min_ack_rate: num(&["min_ack_rate", "min-ack-rate"]).unwrap_or(0.8),
        min_sample_count: num(&["min_sample_count", "min-sample-count"]).unwrap_or(50.0) as u64,
        ack_compensate: ["ack_compensate", "ack-compensate"]
            .iter()
            .find_map(|name| node.get(name).and_then(Json::as_bool))
            .unwrap_or(false),
    })
}

#[allow(clippy::too_many_lines)]
pub(crate) fn outbound(root: &Json) -> Result<Option<ShadowOut>, String> {
    let Some(first) = root
        .get("outbounds")
        .and_then(Json::as_arr)
        .and_then(|list| list.first())
    else {
        return Ok(None);
    };
    let protocol = first.get("protocol").and_then(Json::as_str);
    if !protocol.is_some_and(|p| p.eq_ignore_ascii_case("shadowquic")) {
        return Ok(None);
    }
    let settings = first.get("settings").unwrap_or(first);
    let server = settings
        .get("servers")
        .and_then(Json::as_arr)
        .and_then(|list| list.first())
        .unwrap_or(settings);
    let field = |names: &[&str]| {
        names.iter().find_map(|name| {
            server
                .get(name)
                .or_else(|| settings.get(name))
                .or_else(|| first.get(name))
        })
    };
    let endpoint = field(&["address", "server", "addr"])
        .and_then(Json::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "shadowquic outbound has no server address".to_owned())?;
    let explicit_port = field(&["port", "server_port", "serverPort"]).and_then(Json::as_port);
    let (address, port) = if let Some((host, embedded_port)) = split_host_port(endpoint) {
        (host, explicit_port.unwrap_or(embedded_port))
    } else {
        (
            endpoint,
            explicit_port.ok_or_else(|| "shadowquic outbound has no server port".to_owned())?,
        )
    };
    let username = field(&["username", "user"])
        .and_then(Json::as_str)
        .unwrap_or("");
    let password = field(&["password", "pass"])
        .and_then(Json::as_str)
        .unwrap_or("");
    let server_name = field(&["server_name", "serverName", "server-name", "sni"])
        .and_then(Json::as_str)
        .filter(|value| !value.is_empty())
        .unwrap_or(address);
    let alpn = match field(&["alpn"]) {
        Some(Json::Arr(items)) => items
            .iter()
            .filter_map(Json::as_str)
            .map(|s| s.as_bytes().to_vec())
            .collect::<Vec<_>>(),
        Some(Json::Str(s)) => s
            .split(',')
            .filter(|part| !part.trim().is_empty())
            .map(|part| part.trim().as_bytes().to_vec())
            .collect(),
        _ => vec![b"h3".to_vec()],
    };
    let zero_rtt = bool_field(settings, &["zero_rtt", "zeroRtt", "zero-rtt"])
        .or_else(|| bool_field(server, &["zero_rtt", "zeroRtt", "zero-rtt"]))
        .or_else(|| bool_field(first, &["zero_rtt", "zeroRtt", "zero-rtt"]))
        .unwrap_or(true);
    let over_stream = bool_field(
        settings,
        &[
            "over_stream",
            "overStream",
            "over-stream",
            "udp_over_stream",
            "udpOverStream",
            "udp-over-stream",
        ],
    )
    .or_else(|| {
        bool_field(
            server,
            &[
                "over_stream",
                "overStream",
                "over-stream",
                "udp_over_stream",
                "udpOverStream",
                "udp-over-stream",
            ],
        )
    })
    .or_else(|| bool_field(first, &["udp-over-stream"]))
    .unwrap_or(false);
    let (cc, brutal_node) = cc_and_brutal(
        field(&[
            "congestion_control",
            "congestionControl",
            "congestion-control",
            "congestion-controller",
        ]),
        field(&["brutal", "brutal_params", "brutalParams", "brutal-params"]),
    );
    let send_bps = field(&["up"]).map_or(0, rate_of);
    let receive_bps = field(&["down"]).map_or(0, rate_of);
    let negotiated = send_bps.max(receive_bps);
    let mut brutal = brutal_of(&cc, brutal_node);
    if brutal_node.is_none() && negotiated > 0 {
        let mut params = brutal.unwrap_or_default();
        params.bandwidth = negotiated.saturating_mul(8);
        brutal = Some(params);
    }
    let versions = parse_quic_versions(field(&["quic_versions", "quicVersions", "quic-versions"]))?;
    let bbr_profile = bbr_profile_of(field(&["bbr_profile", "bbrProfile", "bbr-profile"]));
    let half_close = duration_field(
        field(&[
            "half_close_timeout",
            "halfCloseTimeout",
            "half-close-timeout",
        ]),
        Duration::from_millis(60_000),
    );
    let cipher_preference = parse_cipher_preference(field(&[
        "cipher_suite_preference",
        "cipherSuitePreference",
        "cipher-suite-preference",
    ]));
    let (port_hopping, port_hopping_interval, port_hopping_jitter) =
        parse_port_hopping(field(&["port_hopping", "portHopping", "port-hopping"]));
    let cwnd = field(&["cwnd"])
        .and_then(Json::as_u32)
        .filter(|v| *v > 0)
        .unwrap_or(32);
    let max_datagram_frame_size = field(&[
        "max_datagram_frame_size",
        "maxDatagramFrameSize",
        "max-datagram-frame-size",
    ])
    .and_then(Json::as_u32)
    .filter(|v| *v > 0)
    .map_or(1400, u64::from);
    let initial_mtu = field(&["initial_mtu", "initialMtu", "initial-mtu"])
        .and_then(Json::as_u32)
        .and_then(|n| u16::try_from(n).ok())
        .unwrap_or(1300);
    let min_mtu = field(&["min_mtu", "minMtu", "min-mtu"])
        .and_then(Json::as_u32)
        .and_then(|n| u16::try_from(n).ok())
        .unwrap_or(1290);
    let mtu_discovery = field(&["mtu_discovery", "mtuDiscovery", "mtu-discovery"])
        .and_then(Json::as_bool)
        .or_else(|| {
            field(&[
                "disable_mtu_discovery",
                "disableMtuDiscovery",
                "disable-mtu-discovery",
            ])
            .and_then(Json::as_bool)
            .map(|disabled| !disabled)
        })
        .unwrap_or(true);
    let keep_alive = field(&[
        "keep_alive_interval",
        "keepAliveInterval",
        "keep-alive-interval",
    ])
    .and_then(Json::as_u32)
    .filter(|v| *v > 0)
    .map_or(Duration::ZERO, |v| Duration::from_millis(u64::from(v)));
    let stream_window = field(&[
        "stream_receive_window",
        "streamReceiveWindow",
        "stream-receive-window",
        "recv_window_conn",
        "recvWindowConn",
        "recv-window-conn",
    ])
    .and_then(Json::as_i64)
    .filter(|v| *v > 0)
    .map_or(Some(MAX_STREAM_WINDOW), |v| Some(v as u64));
    let conn_window = field(&[
        "receive_window",
        "receive-window",
        "receiveWindow",
        "recv_window",
        "recvWindow",
        "recv-window",
    ])
    .and_then(Json::as_i64)
    .filter(|v| *v > 0)
    .map(|v| v as u64);
    let send_window = field(&["send_window", "send-window", "sendWindow"])
        .and_then(Json::as_i64)
        .filter(|v| *v > 0)
        .map(|v| v as u64);
    let max_streams = field(&[
        "max_concurrent_bidi_streams",
        "maxConcurrentBidiStreams",
        "max-concurrent-bidi-streams",
        "max_open_streams",
        "max-open-streams",
    ])
    .and_then(Json::as_u32)
    .filter(|v| *v > 0)
    .unwrap_or(DEFAULT_OUTBOUND_STREAMS);
    let max_uni_streams = field(&[
        "max_concurrent_uni_streams",
        "maxConcurrentUniStreams",
        "max-concurrent-uni-streams",
    ])
    .and_then(Json::as_u32)
    .filter(|v| *v > 0)
    .unwrap_or(max_streams);
    let gso = field(&["gso"])
        .and_then(Json::as_bool)
        .or_else(|| {
            field(&["disable_gso", "disableGso", "disable-gso"])
                .and_then(Json::as_bool)
                .map(|disabled| !disabled)
        })
        .unwrap_or(true);
    let blackhole_detection = field(&[
        "blackhole_detection",
        "blackholeDetection",
        "blackhole-detection",
    ])
    .and_then(Json::as_bool)
    .unwrap_or(false);
    let blackhole_threshold = field(&[
        "blackhole_threshold",
        "blackholeThreshold",
        "blackhole-threshold",
    ])
    .and_then(Json::as_i64)
    .and_then(|v| usize::try_from(v).ok())
    .unwrap_or(15);
    let nested_socket = field(&["socket_opt", "socketOpt", "socket-opt"]);
    let (nested_bind, nested_mark) = nested_socket_opt(nested_socket)?;
    let flat_bind = ["bind_interface", "bindInterface", "bind-interface"]
        .into_iter()
        .find_map(|name| field(&[name]).map(|value| (name, value)));
    let flat_mark = ["fw_mark", "fwMark", "fw-mark"]
        .into_iter()
        .find_map(|name| field(&[name]).map(|value| (name, value)));
    let bind_interface = match flat_bind {
        Some((name, value)) => socket_opt_string(Some(value), name)?,
        None => nested_bind,
    };
    let fw_mark = match flat_mark {
        Some((name, value)) => socket_opt_u32(Some(value), name)?,
        None => nested_mark,
    };
    let stream_sockopt = field(&["streamSettings", "stream_settings", "stream-settings"])
        .and_then(|settings| settings.get("sockopt"));
    let mut entries = Vec::new();
    let mut has_socket_options = false;
    if let Some(node) = stream_sockopt {
        match node {
            Json::Null => {}
            Json::Obj(pairs) => {
                entries.extend(pairs.iter().cloned());
                has_socket_options = true;
            }
            _ => {
                let _ = crate::sockopt::parse_outbound(Some(node))?;
            }
        }
    }
    if nested_socket.is_some_and(|node| !matches!(node, Json::Null)) {
        has_socket_options = true;
    }
    let mut bind_addr = None;
    if let Some(bind) = bind_interface {
        entries.retain(|(key, _)| key != "interface");
        match bind.parse::<SocketAddr>() {
            Ok(addr) => bind_addr = Some(addr),
            Err(_) => entries.push(("interface".to_owned(), Json::Str(bind))),
        }
        has_socket_options = true;
    }
    if let Some(mark) = fw_mark {
        entries.retain(|(key, _)| key != "mark");
        let bits = i32::from_ne_bytes(mark.to_ne_bytes());
        entries.push(("mark".to_owned(), Json::Num(f64::from(bits))));
        has_socket_options = true;
    }
    let socket_options = if has_socket_options {
        crate::sockopt::parse_outbound(Some(&Json::Obj(entries)))?.map(Arc::new)
    } else {
        None
    };
    if field(&["protect_path", "protectPath", "protect-path"])
        .and_then(Json::as_str)
        .is_some_and(|path| !path.is_empty())
    {
        eprintln!(
            "warning: shadowquic protect-path is not wired; the client socket is not protected"
        );
    }
    if field(&["dns"])
        .and_then(Json::as_str)
        .is_some_and(|dns| !dns.is_empty())
    {
        eprintln!(
            "warning: shadowquic dns is not wired; the installed resolver resolves destinations"
        );
    }
    if field(&["addr_resolver", "addrResolver", "addr-resolver"])
        .and_then(Json::as_str)
        .is_some_and(|resolver| !resolver.is_empty())
    {
        eprintln!(
            "warning: shadowquic addr-resolver is not wired; the installed resolver resolves the server address"
        );
    }
    Ok(Some(ShadowOut {
        address: address.to_owned(),
        port,
        server_name: server_name.to_owned(),
        username: username.to_owned(),
        password: password.to_owned(),
        alpn,
        zero_rtt,
        over_stream,
        cc,
        brutal,
        send_bps,
        receive_bps,
        cwnd,
        bbr_profile,
        half_close,
        cipher_preference,
        port_hopping,
        port_hopping_interval,
        port_hopping_jitter,
        versions,
        max_datagram_frame_size,
        initial_mtu,
        min_mtu,
        mtu_discovery,
        keep_alive,
        stream_window,
        conn_window,
        send_window,
        max_streams,
        max_uni_streams,
        gso,
        blackhole_detection,
        blackhole_threshold,
        socket_options,
        bind_addr,
        lane: Mutex::new(None),
    }))
}

#[allow(clippy::too_many_lines)]
pub(crate) fn serve_inbound(
    address: &str,
    inbound: &Json,
    label: &str,
    freedom: bool,
    stop: Option<Arc<proxy::Stop>>,
    plan: Option<Arc<proxy::RoutePlan>>,
) -> bool {
    let settings = inbound.get("settings").unwrap_or(inbound);
    let sockaddr: SocketAddr = if let Ok(addr) = address.parse() {
        addr
    } else if let Some(addr) = address.to_socket_addrs().ok().and_then(|mut it| it.next()) {
        addr
    } else {
        eprintln!("shadowquic inbound `{label}`: bad bind address `{address}`");
        return false;
    };
    let users_node = settings
        .get("users")
        .or_else(|| inbound.get("users"))
        .or_else(|| inbound.get("clients"));
    let mut users = Vec::new();
    if let Some(list) = users_node.and_then(Json::as_arr) {
        for item in list {
            let username = string_field(item, &["username", "user", "name", "id"]).unwrap_or("");
            let password = string_field(item, &["password", "pass"]).unwrap_or("");
            users.push((username.to_owned(), password.to_owned()));
        }
    }
    if users.is_empty()
        && let (Some(username), Some(password)) = (
            string_field(settings, &["username", "user"]),
            string_field(settings, &["password", "pass"]),
        )
    {
        users.push((username.to_owned(), password.to_owned()));
    }
    let jls = inbound
        .get("jls_upstream")
        .or_else(|| inbound.get("jls-upstream"))
        .or_else(|| inbound.get("jlsUpstream"))
        .or_else(|| settings.get("jls_upstream"))
        .or_else(|| settings.get("jls-upstream"))
        .or_else(|| settings.get("jlsUpstream"));
    let jls_addr = match jls {
        Some(Json::Str(value)) => Some(value.clone()),
        Some(node) => string_field(node, &["addr", "address"]).map(str::to_owned),
        None => None,
    };
    let jls_proxy = jls
        .and_then(|node| string_field(node, &["proxy", "outbound"]))
        .map(str::to_owned)
        .filter(|value| !value.trim().is_empty());
    let server_name = string_field(
        settings,
        &["server_name", "serverName", "server-name", "sni"],
    )
    .or_else(|| {
        string_field(
            inbound,
            &["server_name", "serverName", "server-name", "sni"],
        )
    })
    .or_else(|| {
        jls.and_then(|node| {
            string_field(
                node,
                &[
                    "sni",
                    "server_name",
                    "serverName",
                    "server-name",
                    "upstream_sni",
                ],
            )
        })
    })
    .map(str::to_owned);
    let alpn = match settings.get("alpn").or_else(|| inbound.get("alpn")) {
        Some(Json::Arr(items)) => items
            .iter()
            .filter_map(Json::as_str)
            .map(|s| s.as_bytes().to_vec())
            .collect::<Vec<_>>(),
        Some(Json::Str(s)) => s
            .split(',')
            .filter(|p| !p.trim().is_empty())
            .map(|p| p.trim().as_bytes().to_vec())
            .collect(),
        _ => vec![b"h3".to_vec()],
    };
    let field = |names: &[&str]| {
        names
            .iter()
            .find_map(|name| settings.get(name).or_else(|| inbound.get(name)))
    };
    let user_store = field(&["user_store", "userStore", "user-store"])
        .and_then(Json::as_str)
        .filter(|value| !value.trim().is_empty())
        .map(PathBuf::from);
    let store_flush_interval = field(&[
        "store_flush_interval",
        "storeFlushInterval",
        "store-flush-interval",
    ])
    .and_then(Json::as_i64)
    .and_then(|value| u64::try_from(value).ok())
    .unwrap_or(60);
    let mut restored = Vec::new();
    if let Some(path) = &user_store {
        match load_user_store(path) {
            Ok(Some(stored)) => {
                for entry in stored {
                    if !users.iter().any(|(user, _)| user == &entry.username) {
                        users.push((entry.username.clone(), entry.password.clone()));
                    }
                    restored.push(entry);
                }
            }
            Ok(None) => {}
            Err(error) => {
                eprintln!("shadowquic inbound `{label}`: {error}");
                return false;
            }
        }
    }
    let zero_rtt = field(&["zero_rtt", "zeroRtt", "zero-rtt"])
        .and_then(Json::as_bool)
        .unwrap_or(true);
    let initial_mtu = field(&["initial_mtu", "initialMtu", "initial-mtu"])
        .and_then(Json::as_u32)
        .and_then(|n| u16::try_from(n).ok())
        .unwrap_or(1300);
    let min_mtu = field(&["min_mtu", "minMtu", "min-mtu"])
        .and_then(Json::as_u32)
        .and_then(|n| u16::try_from(n).ok())
        .unwrap_or(1290);
    let mtu_discovery = field(&["mtu_discovery", "mtuDiscovery", "mtu-discovery"])
        .and_then(Json::as_bool)
        .or_else(|| {
            field(&[
                "disable_mtu_discovery",
                "disableMtuDiscovery",
                "disable-mtu-discovery",
            ])
            .and_then(Json::as_bool)
            .map(|disabled| !disabled)
        })
        .unwrap_or(true);
    let (cc, brutal_node) = cc_and_brutal(
        field(&[
            "congestion_control",
            "congestionControl",
            "congestion-control",
            "congestion-controller",
        ]),
        field(&["brutal", "brutal_params", "brutalParams", "brutal-params"]),
    );
    let up_bps = field(&["up"]).map_or(0, rate_of);
    let down_bps = field(&["down"]).map_or(0, rate_of);
    let negotiated = up_bps.max(down_bps);
    let mut brutal = brutal_of(&cc, brutal_node);
    if brutal_node.is_none() && negotiated > 0 {
        let mut params = brutal.unwrap_or_default();
        params.bandwidth = negotiated.saturating_mul(8);
        brutal = Some(params);
    }
    let ignore_client_bandwidth = field(&[
        "ignore_client_bandwidth",
        "ignoreClientBandwidth",
        "ignore-client-bandwidth",
    ])
    .and_then(Json::as_bool)
    .unwrap_or(false);
    let max_idle = field(&["max_idle_time", "maxIdleTime", "max-idle-time"])
        .and_then(Json::as_u32)
        .filter(|v| *v > 0)
        .map_or(Duration::from_secs(30), |v| {
            Duration::from_millis(u64::from(v))
        });
    let max_datagram_frame_size = field(&[
        "max_datagram_frame_size",
        "maxDatagramFrameSize",
        "max-datagram-frame-size",
    ])
    .and_then(Json::as_u32)
    .filter(|v| *v > 0)
    .map_or(1400, u64::from);
    let versions =
        match parse_quic_versions(field(&["quic_versions", "quicVersions", "quic-versions"])) {
            Ok(versions) => versions,
            Err(error) => {
                eprintln!("shadowquic inbound `{label}`: {error}");
                return false;
            }
        };
    let bbr_profile = bbr_profile_of(field(&["bbr_profile", "bbrProfile", "bbr-profile"]));
    let profile = BbrProfile::parse(&bbr_profile);
    let half_close = duration_field(
        field(&[
            "half_close_timeout",
            "halfCloseTimeout",
            "half-close-timeout",
        ]),
        Duration::from_millis(60_000),
    );
    let cwnd = field(&["cwnd"])
        .and_then(Json::as_u32)
        .filter(|v| *v > 0)
        .unwrap_or(32);
    let jls_rate_limit = jls.and_then(|node| {
        ["rate_limit", "rateLimit", "rate-limit"]
            .iter()
            .find_map(|name| node.get(name))
            .and_then(u64_of)
    });
    let max_streams = field(&[
        "max_concurrent_bidi_streams",
        "maxConcurrentBidiStreams",
        "max-concurrent-bidi-streams",
        "max_open_streams",
        "max-open-streams",
    ])
    .and_then(Json::as_u32)
    .filter(|v| *v > 0)
    .unwrap_or(DEFAULT_INBOUND_STREAMS);
    let max_uni_streams = field(&[
        "max_concurrent_uni_streams",
        "maxConcurrentUniStreams",
        "max-concurrent-uni-streams",
    ])
    .and_then(Json::as_u32)
    .filter(|v| *v > 0)
    .unwrap_or(max_streams);
    let gso = field(&["gso"])
        .and_then(Json::as_bool)
        .or_else(|| {
            field(&["disable_gso", "disableGso", "disable-gso"])
                .and_then(Json::as_bool)
                .map(|disabled| !disabled)
        })
        .unwrap_or(true);
    let blackhole_detection = field(&[
        "blackhole_detection",
        "blackholeDetection",
        "blackhole-detection",
    ])
    .and_then(Json::as_bool)
    .unwrap_or(false);
    let blackhole_threshold = field(&[
        "blackhole_threshold",
        "blackholeThreshold",
        "blackhole-threshold",
    ])
    .and_then(Json::as_i64)
    .and_then(|v| usize::try_from(v).ok())
    .unwrap_or(15);
    let keep_alive = field(&[
        "keep_alive_interval",
        "keepAliveInterval",
        "keep-alive-interval",
    ])
    .and_then(Json::as_u32)
    .filter(|v| *v > 0)
    .map_or(Duration::ZERO, |v| Duration::from_millis(u64::from(v)));
    let stream_window = field(&[
        "stream_receive_window",
        "streamReceiveWindow",
        "stream-receive-window",
        "recv_window_conn",
        "recvWindowConn",
        "recv-window-conn",
    ])
    .and_then(Json::as_i64)
    .filter(|v| *v > 0)
    .map_or(Some(MAX_STREAM_WINDOW), |v| Some(v as u64));
    let conn_window = field(&[
        "receive_window",
        "receive-window",
        "receiveWindow",
        "recv_window",
        "recvWindow",
        "recv-window",
    ])
    .and_then(Json::as_i64)
    .filter(|v| *v > 0)
    .map(|v| v as u64);
    let send_window = field(&["send_window", "send-window", "sendWindow"])
        .and_then(Json::as_i64)
        .filter(|v| *v > 0)
        .map_or(Some(MAX_SEND_WINDOW), |v| Some(v as u64));
    let switch = Arc::new(ServerSwitchFactory::new(
        controller_mode(&cc, false),
        brutal.as_ref().map_or(0, |params| params.bandwidth),
        cwnd,
        profile,
        brutal.clone(),
    ));
    let transport = transport_config(
        zero_rtt,
        &cc,
        brutal.as_ref(),
        false,
        max_streams,
        max_uni_streams,
        initial_mtu,
        min_mtu,
        mtu_discovery,
        gso,
        blackhole_detection,
        blackhole_threshold,
        keep_alive,
        stream_window,
        conn_window,
        send_window,
        true,
        true,
        Some(max_datagram_frame_size),
        Some(max_idle),
        cwnd,
        profile,
        Some(SwitchSetup::Server(Arc::clone(&switch))),
    );
    let tls = match jls_server_tls(&alpn, zero_rtt) {
        Ok(tls) => tls,
        Err(error) => {
            eprintln!("shadowquic inbound `{label}`: {error}");
            return false;
        }
    };
    let config = match server_config_from_tls(
        &tls,
        &users,
        server_name.as_deref(),
        jls_addr.as_deref(),
        jls_rate_limit,
        Arc::clone(&transport),
        &versions,
        max_datagram_frame_size,
    ) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("shadowquic inbound `{label}`: {error}");
            return false;
        }
    };
    let mut endpoint_config = EndpointConfig::new(reset_key());
    endpoint_config.supported_versions(versions.clone());
    let endpoint_config = Arc::new(endpoint_config);
    let endpoint = Endpoint::new(endpoint_config, Some(Arc::new(config)), false);
    let sock = match UdpSocket::bind(sockaddr) {
        Ok(sock) => sock,
        Err(error) => {
            eprintln!("shadowquic inbound `{label}`: bind {sockaddr}: {error}");
            return false;
        }
    };
    if let Err(error) = sock.set_read_timeout(Some(POLL)) {
        eprintln!("shadowquic inbound `{label}`: socket: {error}");
        return false;
    }
    let sock = Arc::new(sock);
    let endpoint = Arc::new(Mutex::new(endpoint));
    let signal = stop.as_ref().map(|s| s.shared());
    let auth = users
        .iter()
        .map(|(username, password)| sunny_auth_hash(username, password))
        .collect();
    let mut stat_slots = HashMap::<String, Arc<UserStatSlot>>::new();
    for entry in restored {
        let slot = Arc::new(UserStatSlot::default());
        slot.tcp_sent.store(entry.tcp_sent, Ordering::Relaxed);
        slot.tcp_recv.store(entry.tcp_recv, Ordering::Relaxed);
        slot.udp_sent.store(entry.udp_sent, Ordering::Relaxed);
        slot.udp_recv.store(entry.udp_recv, Ordering::Relaxed);
        stat_slots.insert(entry.username, slot);
    }
    let ctx = Arc::new(ServerCtx {
        freedom,
        plan,
        stop: signal.clone(),
        up_bps,
        down_bps,
        ignore_client_bandwidth,
        switch,
        jls_rate_limit: jls_rate_limit.unwrap_or(u64::MAX),
        jls_proxy,
        max_datagram_frame_size: usize::try_from(max_datagram_frame_size).unwrap_or(usize::MAX),
        max_datagram_frame_size_u64: max_datagram_frame_size,
        half_close,
        endpoint: Arc::clone(&endpoint),
        tls,
        transport,
        versions,
        server_name,
        jls_upstream: jls_addr.clone(),
        users: Mutex::new(users),
        auth: Mutex::new(auth),
        connections: Mutex::new(Vec::new()),
        stats: Mutex::new(stat_slots),
        user_store,
        store_flush_interval,
        store_lock: Mutex::new(()),
    });
    let label = label.to_owned();
    let thread_label = label.clone();
    let spawned = thread::Builder::new()
        .name("ferrox-shadowquic-in".to_owned())
        .spawn(move || {
            let flush_stop = Arc::new(AtomicBool::new(false));
            let mut flush_thread = None;
            if ctx.user_store.is_some() && ctx.store_flush_interval > 0 {
                let flush_ctx = Arc::clone(&ctx);
                let flush_stop = Arc::clone(&flush_stop);
                match thread::Builder::new()
                    .name("ferrox-shadowquic-store".to_owned())
                    .spawn(move || {
                        let interval = Duration::from_secs(flush_ctx.store_flush_interval);
                        while !flush_stop.load(Ordering::Acquire) {
                            let started = Instant::now();
                            while started.elapsed() < interval {
                                if flush_stop.load(Ordering::Acquire) {
                                    return;
                                }
                                let left = interval.saturating_sub(started.elapsed());
                                thread::sleep(left.min(Duration::from_millis(100)));
                            }
                            if flush_stop.load(Ordering::Acquire) {
                                return;
                            }
                            flush_ctx.persist();
                        }
                    }) {
                    Ok(thread) => flush_thread = Some(thread),
                    Err(error) => {
                        eprintln!(
                            "shadowquic inbound `{thread_label}`: cannot start store thread: {error}"
                        );
                        if let Some(stop) = stop.as_ref() {
                            stop.mark_closed();
                        }
                        return;
                    }
                }
            }
            run_server(&endpoint, &sock, &ctx, signal.as_ref(), jls_addr.as_deref());
            flush_stop.store(true, Ordering::Release);
            if let Some(thread) = flush_thread {
                let _ = thread.join();
            }
            ctx.persist();
            drop(sock);
            if let Some(stop) = stop {
                stop.mark_closed();
            }
        });
    if let Err(error) = spawned {
        eprintln!("shadowquic inbound `{label}`: cannot start server thread: {error}");
        return false;
    }
    true
}

struct Forward {
    socket: Arc<UdpSocket>,
    stop: Shared,
    proxy_stop: Option<Arc<AtomicBool>>,
    last: AtomicU64,
    up_rate: Mutex<BitRateLimiter>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl Forward {
    fn allow_up(&self, bytes: usize) -> bool {
        lock(&self.up_rate).allow(bytes)
    }

    fn send_upstream(&self, data: &[u8], segment: Option<usize>) {
        if let Some(segment) = segment.filter(|size| *size > 0 && *size < data.len()) {
            for chunk in data.chunks(segment) {
                let _ = self.socket.send(chunk);
            }
        } else {
            let _ = self.socket.send(data);
        }
    }

    fn stop(&self) {
        self.stop.store(true, Ordering::Release);
        if let Some(stop) = &self.proxy_stop {
            stop.store(true, Ordering::Relaxed);
        }
        let thread = { lock(&self.thread).take() };
        if let Some(thread) = thread {
            let _ = thread.join();
        }
    }
}

impl Drop for Forward {
    fn drop(&mut self) {
        self.stop();
    }
}

fn install_forward(
    forwards: &mut HashMap<SocketAddr, Arc<Forward>>,
    client: SocketAddr,
    forward: Arc<Forward>,
) {
    if let Some(previous) = forwards.insert(client, forward) {
        previous.stop();
    }
}

#[allow(clippy::too_many_lines)]
fn run_server(
    endpoint: &Arc<Mutex<Endpoint>>,
    sock: &Arc<UdpSocket>,
    ctx: &Arc<ServerCtx>,
    stop: Option<&Shared>,
    jls_upstream: Option<&str>,
) {
    let mut conns: HashMap<ConnectionHandle, Arc<ConnShared>> = HashMap::new();
    let mut dispatchers: HashMap<ConnectionHandle, JoinHandle<()>> = HashMap::new();
    let mut forwards: HashMap<SocketAddr, Arc<Forward>> = HashMap::new();
    let mut buf = vec![0u8; 65535];
    let mut out = Vec::new();
    let dbg_start = Instant::now();
    let mut dbg_last = Instant::now();
    while stop.is_none_or(|s| !s.load(Ordering::Relaxed)) {
        if dbg_last.elapsed() >= Duration::from_millis(500) {
            dbg_last = Instant::now();
            let states: Vec<String> = conns
                .values()
                .map(
                    |shared| match (shared.endpoint.try_lock(), shared.conn.try_lock()) {
                        (Ok(_), Ok(conn)) => conn.debug_state(),
                        (Ok(_), Err(_)) => "conn-locked".to_owned(),
                        (Err(_), _) => "endpoint-locked".to_owned(),
                    },
                )
                .collect();
            eprintln!(
                "[dbg-srv] alive elapsed={:?} conns={} states={states:?}",
                dbg_start.elapsed(),
                conns.len()
            );
        }
        let deadline = Instant::now() + POLL;
        match sock.recv_from(&mut buf) {
            Ok((n, from)) => {
                eprintln!(
                    "[dbg-srv] recv n={n} from={from} elapsed={:?}",
                    dbg_start.elapsed()
                );
                if let Some(forward) = forwards.get(&from) {
                    forward.last.store(now_secs(), Ordering::Relaxed);
                    if forward.allow_up(n) {
                        forward.send_upstream(&buf[..n], None);
                    }
                    continue;
                }
                out.clear();
                let mut data = BytesMut::from(&buf[..n]);
                shadowquic_crypto::normalize_incoming(&mut data[..]);
                let event = {
                    let mut ep = lock(endpoint);
                    ep.handle(
                        Instant::now(),
                        from,
                        Some(
                            sock.local_addr()
                                .map_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), |a| a.ip()),
                        ),
                        None,
                        data,
                        &mut out,
                    )
                };
                match event {
                    Some(DatagramEvent::ConnectionEvent(handle, ev)) => {
                        if let Some(shared) = conns.get(&handle) {
                            shared.with_conn(|conn| conn.handle_event(ev));
                        }
                    }
                    Some(DatagramEvent::NewConnection(incoming)) => {
                        eprintln!(
                            "[dbg] new connection remote={} datagram_len={} version={:#x}",
                            incoming.remote,
                            incoming.datagram.len(),
                            incoming.version
                        );
                        let _ = ctx.switch.take_last();
                        let accepted = {
                            let mut ep = lock(endpoint);
                            ep.accept(incoming, Instant::now(), &mut out, None)
                        };
                        match accepted {
                            Ok((handle, conn)) => {
                                let shared = ConnShared::new(
                                    Arc::clone(endpoint),
                                    handle,
                                    conn,
                                    Arc::clone(sock),
                                    None,
                                    ctx.switch.take_last(),
                                    ctx.max_datagram_frame_size,
                                    Some(Arc::clone(ctx)),
                                );
                                lock(&ctx.connections).push(Arc::downgrade(&shared));
                                let Some(dispatcher) =
                                    start_server_dispatch(Arc::clone(&shared), ctx, stop)
                                else {
                                    shared.closed.store(true, Ordering::Release);
                                    shared.cv.notify_all();
                                    shared.inbox_cv.notify_all();
                                    continue;
                                };
                                conns.insert(handle, Arc::clone(&shared));
                                dispatchers.insert(handle, dispatcher);
                                {
                                    let mut ep = lock(endpoint);
                                    let mut conn = lock(&shared.conn);
                                    flush_locked(&shared, &mut ep, &mut conn);
                                }
                            }
                            Err(error) => {
                                if let ConnectionError::JlsAuthFailed(inner) = &error.cause {
                                    if let Some(upstream) =
                                        inner.upstream_addr.as_deref().or(jls_upstream)
                                    {
                                        let forward = make_forward(
                                            upstream,
                                            inner.remote_addr,
                                            sock,
                                            ctx.jls_rate_limit,
                                            ctx.jls_proxy.as_deref(),
                                            ctx.plan.as_ref(),
                                        );
                                        if let Some(forward) = forward {
                                            let mut pos = 0usize;
                                            for tx in &error.response {
                                                let end =
                                                    pos.saturating_add(tx.size).min(out.len());
                                                if pos < end {
                                                    normalize_transmit(&mut out[pos..end], tx);
                                                    forward.send_upstream(
                                                        &out[pos..end],
                                                        tx.segment_size,
                                                    );
                                                }
                                                pos = end;
                                            }
                                            install_forward(
                                                &mut forwards,
                                                inner.remote_addr,
                                                forward,
                                            );
                                        }
                                    }
                                    continue;
                                }
                                let mut pos = 0usize;
                                for tx in &error.response {
                                    let end = pos.saturating_add(tx.size).min(out.len());
                                    if pos < end {
                                        send_transmit(sock, &mut out[pos..end], tx);
                                    }
                                    pos = end;
                                }
                            }
                        }
                    }
                    Some(DatagramEvent::Response(tx)) => {
                        send_transmit(sock, &mut out, &tx);
                    }
                    Some(DatagramEvent::JlsUpstreamMigrate(tx)) => {
                        if let Some(upstream) = jls_upstream
                            && !forwards.is_empty()
                            && let Some(forward) = make_forward(
                                upstream,
                                tx.destination,
                                sock,
                                ctx.jls_rate_limit,
                                ctx.jls_proxy.as_deref(),
                                ctx.plan.as_ref(),
                            )
                        {
                            let end = tx.size.min(out.len());
                            if end > 0 {
                                normalize_transmit(&mut out[..end], &tx);
                                forward.send_upstream(&out[..end], tx.segment_size);
                                install_forward(&mut forwards, tx.destination, forward);
                            }
                        }
                    }
                    None => {
                        eprintln!(
                            "[dbg-srv] event none n={n} from={from} elapsed={:?}",
                            dbg_start.elapsed()
                        );
                    }
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) => {}
            Err(_) => break,
        }
        let now = now_secs();
        forwards.retain(|_, forward| {
            if now.saturating_sub(forward.last.load(Ordering::Relaxed)) > FORWARD_IDLE.as_secs() {
                forward.stop();
                false
            } else {
                true
            }
        });
        let mut dead = Vec::new();
        for (handle, shared) in &conns {
            if shared.is_closed() {
                dead.push(*handle);
            } else {
                let mut ep = lock(endpoint);
                let mut conn = lock(&shared.conn);
                flush_locked(shared, &mut ep, &mut conn);
            }
        }
        for handle in dead {
            if let Some(shared) = conns.remove(&handle) {
                shared.cv.notify_all();
                shared.inbox_cv.notify_all();
            }
            if let Some(dispatcher) = dispatchers.remove(&handle) {
                let _ = dispatcher.join();
            }
        }
        let _ = deadline;
    }
    for forward in forwards.values() {
        forward.stop();
    }
    for shared in conns.values() {
        shared.closed.store(true, Ordering::Release);
        shared.cv.notify_all();
        shared.inbox_cv.notify_all();
    }
    for dispatcher in dispatchers.into_values() {
        let _ = dispatcher.join();
    }
}

fn start_server_dispatch(
    shared: Arc<ConnShared>,
    ctx: &Arc<ServerCtx>,
    stop: Option<&Shared>,
) -> Option<JoinHandle<()>> {
    let role = Dispatch::Server(Arc::clone(ctx));
    let stop = stop
        .cloned()
        .unwrap_or_else(|| Arc::new(AtomicBool::new(false)));
    match thread::Builder::new()
        .name("ferrox-shadowquic-dispatch".to_owned())
        .spawn(move || dispatch_loop(&shared, &role, &stop))
    {
        Ok(thread) => Some(thread),
        Err(error) => {
            eprintln!("shadowquic server dispatch thread: {error}");
            None
        }
    }
}

fn make_forward(
    upstream: &str,
    client: SocketAddr,
    local: &Arc<UdpSocket>,
    rate_limit: u64,
    proxy: Option<&str>,
    plan: Option<&Arc<proxy::RoutePlan>>,
) -> Option<Arc<Forward>> {
    let resolved = upstream.to_socket_addrs().ok()?.next()?;
    let proxy_tag = proxy
        .map(str::trim)
        .filter(|tag| !tag.is_empty() && !tag.eq_ignore_ascii_case("direct"));
    let (socket, proxy_stop) = if let Some(tag) = proxy_tag {
        let Some(plan) = plan else {
            eprintln!("shadowquic inbound: jls-upstream proxy `{tag}` has no route plan");
            return None;
        };
        let Some((socket, stop)) = proxy::dial_udp_via_plan(plan, resolved, tag) else {
            eprintln!("shadowquic inbound: jls-upstream proxy `{tag}` has no UDP lane");
            return None;
        };
        (socket, Some(stop))
    } else {
        let bind = if resolved.is_ipv6() {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        };
        let socket = UdpSocket::bind(bind).ok()?;
        socket.connect(resolved).ok()?;
        (socket, None)
    };
    let _ = socket.set_read_timeout(Some(POLL));
    let socket = Arc::new(socket);
    let stop = Arc::new(AtomicBool::new(false));
    let down_rate = Arc::new(Mutex::new(BitRateLimiter::new(rate_limit)));
    let thread_socket = Arc::clone(&socket);
    let thread_stop = Arc::clone(&stop);
    let thread_rate = Arc::clone(&down_rate);
    let local = Arc::clone(local);
    let thread = match thread::Builder::new()
        .name("ferrox-shadowquic-fwd".to_owned())
        .spawn(move || {
            let mut buf = vec![0u8; 65535];
            while !thread_stop.load(Ordering::Acquire) {
                match thread_socket.recv_from(&mut buf) {
                    Ok((n, _)) => {
                        if lock(&thread_rate).allow(n) {
                            let _ = local.send_to(&buf[..n], client);
                        }
                    }
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                        ) => {}
                    Err(_) => break,
                }
            }
        }) {
        Ok(thread) => thread,
        Err(error) => {
            eprintln!("shadowquic forward thread: {error}");
            return None;
        }
    };
    Some(Arc::new(Forward {
        socket,
        stop,
        proxy_stop,
        last: AtomicU64::new(now_secs()),
        up_rate: Mutex::new(BitRateLimiter::new(rate_limit)),
        thread: Mutex::new(Some(thread)),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jls_client_configuration_carries_user() {
        let transport = transport_config(
            true,
            "bbr",
            None,
            false,
            10,
            10,
            1300,
            1290,
            true,
            true,
            false,
            15,
            Duration::ZERO,
            None,
            None,
            None,
            true,
            false,
            Some(1400),
            None,
            32,
            BbrProfile::Standard,
            None,
        );
        assert!(
            jls_client_config(
                "user",
                "pass",
                "localhost",
                &[b"h3".to_vec()],
                true,
                &[],
                transport,
                &[QUIC_VERSION_1],
                65_527,
            )
            .is_ok()
        );
    }

    #[test]
    fn a_shadowquic_outbound_reads_the_kebab_spellings() {
        let root = crate::json::parse(
            r#"{"outbounds":[{"protocol":"shadowquic","server":"edge.test","port":443,"username":"u","password":"p","sni":"sni.test","udp-over-stream":true,"zero-rtt":false,"congestion-controller":"brutal","disable-mtu-discovery":true,"keep-alive-interval":5,"recv-window":4096,"recv-window-conn":3072,"max-open-streams":66,"up":"100 Mbps","quic-versions":["v2","v1"],"bbr-profile":"aggressive"}]}"#,
        )
        .expect("parses");
        let out = outbound(&root)
            .expect("the outbound is read")
            .expect("a shadowquic outbound");
        assert_eq!(out.server_name, "sni.test");
        assert!(out.over_stream);
        assert!(!out.zero_rtt);
        assert_eq!(out.cc, "brutal");
        assert!(!out.mtu_discovery);
        assert_eq!(out.keep_alive, Duration::from_millis(5));
        assert_eq!(out.conn_window, Some(4096));
        assert_eq!(out.stream_window, Some(3072));
        assert_eq!(out.max_streams, 66);
        assert_eq!(out.cc, "brutal");
        assert_eq!(
            out.brutal.expect("negotiated brutal").bandwidth,
            100_000_000
        );
        assert_eq!(
            out.versions,
            vec![shadowquic_crypto::QUIC_VERSION_2, QUIC_VERSION_1]
        );
        assert_eq!(out.bbr_profile, "aggressive");
    }

    #[test]
    fn a_shadowquic_outbound_reads_the_reference_spellings() {
        let root = crate::json::parse(
            r#"{"outbounds":[{"protocol":"shadowquic","settings":{"address":"edge.test","port":443,"username":"u","password":"p","server_name":"sni.test","alpn":["h3","h3-29"],"congestion_control":"brutal","brutal":{"bandwidth":5000000,"min_window":2048,"cwnd_gain":1.25,"min_ack_rate":0.9,"min_sample_count":20,"ack_compensate":true},"zero_rtt":false,"over_stream":true,"initial_mtu":1400,"min_mtu":1300,"mtu_discovery":false,"keep_alive_interval":5,"stream_receive_window":3072,"receive_window":4096,"send_window":8192,"max_concurrent_bidi_streams":77}}]}"#,
        )
        .expect("parses");
        let out = outbound(&root)
            .expect("the outbound is read")
            .expect("a shadowquic outbound");
        assert_eq!(out.address, "edge.test");
        assert_eq!(out.port, 443);
        assert_eq!(out.server_name, "sni.test");
        assert_eq!(out.username, "u");
        assert_eq!(out.password, "p");
        assert_eq!(out.alpn, vec![b"h3".to_vec(), b"h3-29".to_vec()]);
        assert!(!out.zero_rtt);
        assert!(out.over_stream);
        assert_eq!(out.cc, "brutal");
        let brutal = out.brutal.expect("brutal parameters");
        assert_eq!(brutal.bandwidth, 5_000_000);
        assert_eq!(brutal.min_window, 2048);
        assert!((brutal.cwnd_gain - 1.25).abs() < f64::EPSILON);
        assert!((brutal.min_ack_rate - 0.9).abs() < f64::EPSILON);
        assert_eq!(brutal.min_sample_count, 20);
        assert!(brutal.ack_compensate);
        assert_eq!(out.initial_mtu, 1400);
        assert_eq!(out.min_mtu, 1300);
        assert!(!out.mtu_discovery);
        assert_eq!(out.keep_alive, Duration::from_millis(5));
        assert_eq!(out.stream_window, Some(3072));
        assert_eq!(out.conn_window, Some(4096));
        assert_eq!(out.send_window, Some(8192));
        assert_eq!(out.max_streams, 77);
    }

    #[test]
    fn brutal_parameters_are_shared_and_defaulted() {
        let root = crate::json::parse(
            r#"{"brutal":{"bandwidth":1250000,"min_window":2048,"cwnd_gain":1.25,"min_ack_rate":0.9,"min_sample_count":20,"ack_compensate":true}}"#,
        )
        .expect("parses");
        let parsed = brutal_of("brutal", root.get("brutal")).expect("brutal parameters");
        assert_eq!(parsed.bandwidth, 1_250_000);
        assert_eq!(parsed.min_window, 2048);
        assert!((parsed.cwnd_gain - 1.25).abs() < f64::EPSILON);
        assert!((parsed.min_ack_rate - 0.9).abs() < f64::EPSILON);
        assert_eq!(parsed.min_sample_count, 20);
        assert!(parsed.ack_compensate);
        assert!(brutal_of("bbr", root.get("brutal")).is_none());
        let default = brutal_of("brutal", None).expect("default brutal parameters");
        assert_eq!(default.bandwidth, 10_000_000);
        assert_eq!(default.min_window, 16 * 1024);
    }

    #[test]
    fn shadowquic_outbound_reads_extension_and_transport_fields() {
        let root = crate::json::parse(
            r#"{"outbounds":[{"protocol":"shadowquic","server":"edge.test","port":443,"username":"u","password":"p","quic-versions":["1"],"cwnd":48,"bbr-profile":"conservative","max-datagram-frame-size":1200,"up":"10 Mbps","down":"20 Mbps"}]}"#,
        )
        .expect("parses");
        let out = outbound(&root)
            .expect("the outbound is read")
            .expect("a shadowquic outbound");
        assert_eq!(out.cwnd, 48);
        assert_eq!(out.max_datagram_frame_size, 1200);
        assert_eq!(out.send_bps, 1_250_000);
        assert_eq!(out.receive_bps, 2_500_000);
        let plain = crate::json::parse(
            r#"{"outbounds":[{"protocol":"shadowquic","server":"edge.test","port":443,"username":"u","password":"p"}]}"#,
        )
        .expect("parses");
        let plain = outbound(&plain)
            .expect("the outbound is read")
            .expect("a shadowquic outbound");
        assert_eq!(plain.cwnd, 32);
        assert_eq!(plain.max_datagram_frame_size, 1400);
        assert_eq!(plain.max_streams, 500);
        assert_eq!(plain.max_uni_streams, 500);
        assert!(plain.gso);
        assert!(!plain.blackhole_detection);
        assert_eq!(plain.blackhole_threshold, 15);
        assert_eq!(plain.stream_window, Some(MAX_STREAM_WINDOW));
        assert_eq!(plain.send_window, None);
    }

    #[test]
    fn shadowquic_outbound_reads_socket_options_and_loopback_skips_device_bind() {
        let root = crate::json::parse(
            r#"{"outbounds":[{"protocol":"shadowquic","server":"127.0.0.1","port":443,"username":"u","password":"p","socket_opt":{"bind-interface":"ferrox-no-device"}}]}"#,
        )
        .expect("parses");
        let out = outbound(&root)
            .expect("the outbound is read")
            .expect("a shadowquic outbound");
        assert_eq!(out.bind_addr, None);
        assert!(out.socket_options.is_some());
        let peer: SocketAddr = "127.0.0.1:9".parse().expect("peer");
        let socket = quinn_udp_socket(&peer, out.socket_options.as_deref(), out.bind_addr)
            .expect("loopback skips the device bind");
        assert!(socket.local_addr().expect("local").ip().is_loopback());
    }

    #[test]
    fn shadowquic_outbound_reads_a_fw_mark() {
        let root = crate::json::parse(
            r#"{"outbounds":[{"protocol":"shadowquic","server":"edge.test","port":443,"username":"u","password":"p","fw-mark":1234}]}"#,
        )
        .expect("parses");
        let out = outbound(&root)
            .expect("the outbound is read")
            .expect("a shadowquic outbound");
        assert_eq!(out.bind_addr, None);
        assert!(out.socket_options.is_some());
    }

    #[test]
    fn shadowquic_outbound_binds_the_configured_interface_address() {
        let root = crate::json::parse(
            r#"{"outbounds":[{"protocol":"shadowquic","server":"127.0.0.1","port":443,"username":"u","password":"p","bind-interface":"127.0.0.1:0"}]}"#,
        )
        .expect("parses");
        let out = outbound(&root)
            .expect("the outbound is read")
            .expect("a shadowquic outbound");
        assert_eq!(
            out.bind_addr,
            Some("127.0.0.1:0".parse().expect("configured bind"))
        );
        let peer: SocketAddr = "127.0.0.1:9".parse().expect("peer");
        let socket = quinn_udp_socket(&peer, out.socket_options.as_deref(), out.bind_addr)
            .expect("binds the configured address");
        assert_eq!(
            socket.local_addr().expect("local").ip(),
            std::net::IpAddr::from([127, 0, 0, 1])
        );
    }

    #[test]
    fn shadowquic_outbound_reads_naive_reference_resolver_fields() {
        let root = crate::json::parse(
            r#"{"outbounds":[{"protocol":"shadowquic","server":"edge.test","port":443,"username":"u","password":"p","dns":"udp://127.0.0.1:53","addr-resolver":"udp://127.0.0.1:53","protect-path":"/tmp/protect.sock"}]}"#,
        )
        .expect("parses");
        assert!(outbound(&root).expect("the outbound is read").is_some());
    }

    #[test]
    fn shadowquic_outbound_rejects_a_non_uint32_fw_mark() {
        let root = crate::json::parse(
            r#"{"outbounds":[{"protocol":"shadowquic","server":"edge.test","port":443,"username":"u","password":"p","fw-mark":-1}]}"#,
        )
        .expect("parses");
        assert!(outbound(&root).is_err());
    }

    #[test]
    fn shadowquic_outbound_reads_transport_extensions() {
        let root = crate::json::parse(
            r#"{"outbounds":[{"protocol":"shadowquic","server":"edge.test","port":443,"username":"u","password":"p","gso":false,"blackhole-detection":true,"blackhole-threshold":7,"max-concurrent-bidi-streams":11,"max-concurrent-uni-streams":13,"send-window":9000}]}"#,
        )
        .expect("parses");
        let out = outbound(&root)
            .expect("the outbound is read")
            .expect("a shadowquic outbound");
        assert!(!out.gso);
        assert!(out.blackhole_detection);
        assert_eq!(out.blackhole_threshold, 7);
        assert_eq!(out.max_streams, 11);
        assert_eq!(out.max_uni_streams, 13);
        assert_eq!(out.send_window, Some(9000));
    }

    #[test]
    fn segmented_transmit_sends_each_segment() {
        let receiver = UdpSocket::bind(("127.0.0.1", 0)).expect("binds receiver");
        receiver
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("sets timeout");
        let sender = UdpSocket::bind(("127.0.0.1", 0)).expect("binds sender");
        let mut payload = [0x40u8; 24];
        let tx = Transmit {
            destination: receiver.local_addr().expect("receiver address"),
            ecn: None,
            size: payload.len(),
            segment_size: Some(8),
            src_ip: None,
        };
        send_transmit(&sender, &mut payload, &tx);
        let mut got = [0u8; 64];
        for expected in [&payload[0..8], &payload[8..16], &payload[16..24]] {
            let (n, _) = receiver.recv_from(&mut got).expect("receives segment");
            assert_eq!(&got[..n], expected);
        }
    }

    #[test]
    fn sunny_auth_hash_is_sha256_padded_to_credential() {
        let hash = sunny_auth_hash("u", "p");
        assert_eq!(
            &hash[..32],
            &[
                0xfd, 0x8f, 0x31, 0x44, 0x19, 0xe0, 0xa5, 0x7e, 0x5d, 0xb9, 0x89, 0xf5, 0xe6, 0xe5,
                0x2a, 0x21, 0x16, 0x88, 0x68, 0x2b, 0xe2, 0xcb, 0x94, 0xc4, 0xc1, 0x29, 0x38, 0xd7,
                0xd8, 0x42, 0xc2, 0xe0,
            ]
        );
        assert_eq!(&hash[32..], &[0u8; 32]);
    }

    #[test]
    fn brutal_negotiation_server_response_follows_bandwidth_policy() {
        assert_eq!(
            brutal_negotiation_response(0, 0, false, 0),
            Some([1, 1, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0])
        );
        assert_eq!(
            brutal_negotiation_response(10_000_000, 5_000_000, false, 8_000_000),
            Some([1, 0, 0, 8, 0, 0, 0, 0, 0, 0x4c, 0x4b, 0x40])
        );
        assert_eq!(
            brutal_negotiation_response(10_000_000, 5_000_000, true, 0),
            None
        );
        assert_eq!(
            brutal_negotiation_response(10_000_000, 5_000_000, true, 8_000_000),
            Some([1, 0, 0, 8, 0, 0, 0, 0, 0, 0x4c, 0x4b, 0x40])
        );
        assert_eq!(
            brutal_negotiation_response(10_000_000, 0, true, 0),
            Some([1, 1, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0])
        );
    }

    #[test]
    fn extension_conn_stats_match_mihomo_bytes() {
        let reply = extension_conn_stats_response(1, 2, 3.5, 1400);
        assert_eq!(reply.len(), 31);
        assert_eq!(reply[0], 0);
        assert_eq!(&reply[1..5], &26u32.to_be_bytes());
        assert_eq!(&reply[5..13], &1u64.to_be_bytes());
        assert_eq!(&reply[13..21], &2u64.to_be_bytes());
        assert_eq!(&reply[21..29], &3.5f64.to_bits().to_be_bytes());
        assert_eq!(&reply[29..31], &1400u16.to_be_bytes());
    }

    #[test]
    fn brutal_negotiation_reply_matches_mihomo_frame() {
        assert_eq!(wire::EXTENSION_BRUTAL, 0x6d69_686f_6d6f_0001_u64);
        assert_eq!(brutal_reply([1, 0, 0, 8]), Some(8));
        assert_eq!(brutal_reply([1, 3, 0, 64]), Some(64));
        assert_eq!(brutal_reply([2, 0, 0, 8]), None);
        assert_eq!(brutal_reply([1, 0, 0, 7]), None);
        assert_eq!(brutal_reply([1, 0, 0, 65]), None);
    }

    #[test]
    fn malformed_udp_control_is_not_a_short_read() {
        let destination = SocksAddr {
            address: Address::V4([1, 2, 3, 4]),
            port: 53,
        };
        let mut frame = Vec::new();
        wire::encode_udp_control(&destination, 7, &mut frame).unwrap();
        assert!(parse_control(&frame[..frame.len() - 1]).unwrap().is_none());
        assert!(parse_control(&frame).unwrap().is_some());
        frame[0] = 2;
        assert!(parse_control(&frame).is_err());
    }

    #[test]
    fn up_and_down_negotiation_keeps_the_configured_initial_controller() {
        let root = crate::json::parse(
            r#"{"outbounds":[{"protocol":"shadowquic","server":"edge.test","port":443,"username":"u","password":"p","up":"10 Mbps","down":"20 Mbps"}]}"#,
        )
        .expect("parses");
        let out = outbound(&root)
            .expect("the outbound is read")
            .expect("a shadowquic outbound");
        assert_eq!(out.cc, "bbr");
        assert_eq!(controller_mode(&out.cc, false), MODE_BBR);
        assert_eq!(out.brutal.expect("negotiation rates").bandwidth, 20_000_000);
    }

    #[test]
    fn shadowquic_accepts_reference_connection_forms() {
        let root = crate::json::parse(
            r#"{"outbounds":[{"protocol":"shadowquic","addr":"edge.test:443","server-name":"sni.test","alpn":[],"congestion_control":{"brutal":{"bandwidth":"100m","min-window":2048}}}]}"#,
        )
        .expect("parses");
        let out = outbound(&root)
            .expect("the outbound is read")
            .expect("a shadowquic outbound");
        assert_eq!(out.address, "edge.test");
        assert_eq!(out.port, 443);
        assert_eq!(out.server_name, "sni.test");
        assert_eq!(out.username, "");
        assert_eq!(out.password, "");
        assert_eq!(out.alpn, Vec::<Vec<u8>>::new());
        assert_eq!(out.cc, "brutal");
        let brutal = out.brutal.expect("brutal parameters");
        assert_eq!(brutal.bandwidth, 100 * 1024 * 1024);
        assert_eq!(brutal.min_window, 2048);
    }

    #[test]
    fn inbound_accepts_no_users() {
        let stop = Arc::new(proxy::Stop::new());
        stop.stop();
        let inbound = crate::json::parse(r#"{"users":[]}"#).expect("parses");
        assert!(serve_inbound(
            "127.0.0.1:0",
            &inbound,
            "test",
            false,
            Some(Arc::clone(&stop)),
            None
        ));
        assert!(stop.wait_closed());
    }

    #[test]
    fn shadowquic_store_keeps_empty_usernames() {
        let path = std::env::temp_dir().join(format!(
            "ferrox-shadowquic-users-{}-{:?}.yaml",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::write(
            &path,
            "users:\n  - username: \"\"\n    password: empty\n  - username: u\n    password: p\n",
        )
        .expect("writes store");
        let loaded = load_user_store(&path)
            .expect("reads store")
            .expect("store has users");
        let _ = std::fs::remove_file(&path);
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded[0].username, "");
        assert_eq!(loaded[0].password, "empty");
        assert_eq!(loaded[1].username, "u");
    }

    #[test]
    fn new_reno_alias_selects_new_reno() {
        assert_eq!(controller_mode("new_reno", false), MODE_NEWRENO);
        assert_eq!(controller_mode("new-reno", false), MODE_NEWRENO);
    }

    #[test]
    fn switching_to_brutal_keeps_configured_parameters() {
        let params = BrutalParams {
            bandwidth: 1,
            min_window: 777_000,
            ..Default::default()
        };
        let state = Arc::new(SwitchState::new(MODE_BBR, 0));
        let factory = Arc::new(SwitchFactory {
            state: Arc::clone(&state),
            cwnd: 32,
            profile: BbrProfile::Standard,
            brutal: Some(params.clone()),
        });
        let mut controller = factory.build(Instant::now(), 1200);
        state.mode.store(MODE_BRUTAL, Ordering::Release);
        controller.on_mtu_update(1200);
        assert_eq!(controller.initial_window(), params.min_window);
    }

    #[test]
    fn shadowquic_stream_keeps_buffered_bytes_beyond_the_reader_slice() {
        let echo = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("binds echo");
        let echo_addr = echo.local_addr().expect("echo address");
        let (wrote_tx, wrote_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let (mut peer, _) = echo.accept().expect("accepts the relay");
            let mut request = Vec::new();
            peer.read_to_end(&mut request).expect("reads the request");
            peer.write_all(&request).expect("echoes the request");
            let _ = peer.shutdown(std::net::Shutdown::Write);
            let _ = wrote_tx.send(());
        });
        let port = {
            let probe = UdpSocket::bind(("127.0.0.1", 0)).expect("binds probe");
            probe.local_addr().expect("probe address").port()
        };
        let stop = Arc::new(proxy::Stop::new());
        let inbound = crate::json::parse(&format!(
            r#"{{"tag":"sq-test","protocol":"shadowquic","listen":"127.0.0.1","port":{port},"settings":{{"users":[{{"username":"u","password":"p"}}],"zero-rtt":false}}}}"#
        ))
        .expect("parses inbound");
        assert!(serve_inbound(
            &format!("127.0.0.1:{port}"),
            &inbound,
            "sq-test",
            true,
            Some(Arc::clone(&stop)),
            None,
        ));
        let root = crate::json::parse(&format!(
            r#"{{"outbounds":[{{"protocol":"shadowquic","server":"127.0.0.1","port":{port},"username":"u","password":"p","server-name":"localhost","alpn":["h3"],"zero-rtt":false}}]}}"#
        ))
        .expect("parses outbound");
        let out = outbound(&root)
            .expect("the outbound is read")
            .expect("a shadowquic outbound");
        let target = SocksAddr {
            address: Address::V4([127, 0, 0, 1]),
            port: echo_addr.port(),
        };
        let stream = out.dial_stream(&target).expect("dials");
        let payload: Vec<u8> = (0..32_768).map(|i| (i % 251) as u8).collect();
        stream.write_all_shadow(&payload).expect("writes");
        stream.finish();
        wrote_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("echo wrote");
        std::thread::sleep(Duration::from_millis(200));
        let mut first = [0u8; 1024];
        read_exact_shadow(&stream, &mut first, Instant::now() + Duration::from_secs(5))
            .expect("first read");
        let mut rest = vec![0u8; payload.len() - first.len()];
        read_exact_shadow(&stream, &mut rest, Instant::now() + Duration::from_secs(5))
            .expect("rest read");
        let mut got = first.to_vec();
        got.extend_from_slice(&rest);
        assert_eq!(got, payload);
        stop.stop();
    }

    #[test]
    fn udp_reply_frame_keeps_the_original_domain() {
        let destination = SocksAddr {
            address: Address::Domain(b"example.test".to_vec()),
            port: 5353,
        };
        let payload = b"reply";
        let frame = udp_reply_frame(&destination, payload).expect("a reply frame");
        let mut expected = vec![0, 0, 0];
        destination.encode(&mut expected).expect("encodes");
        expected.extend_from_slice(payload);
        assert_eq!(frame, expected);
    }

    #[test]
    fn udp_pending_is_bounded_per_id_and_overall() {
        let mut state = UdpState::default();
        for _ in 0..(MAX_PENDING_UDP_PER_ID + 4) {
            assert!(queue_udp_pending(&mut state, 1, b"x"));
        }
        assert_eq!(
            state.pending.get(&1).map(VecDeque::len),
            Some(MAX_PENDING_UDP_PER_ID)
        );
        assert_eq!(state.pending_bytes, MAX_PENDING_UDP_PER_ID);

        let mut state = UdpState::default();
        for id in 1..=u16::try_from(MAX_PENDING_UDP_IDS + 4).expect("fits") {
            let accepted = queue_udp_pending(&mut state, id, b"x");
            assert_eq!(accepted, usize::from(id) <= MAX_PENDING_UDP_IDS);
        }
        assert_eq!(state.pending.len(), MAX_PENDING_UDP_IDS);

        let mut state = UdpState::default();
        let half = vec![0u8; MAX_PENDING_UDP_BYTES / 2];
        assert!(queue_udp_pending(&mut state, 1, &half));
        assert!(queue_udp_pending(&mut state, 2, &half));
        assert!(!queue_udp_pending(&mut state, 3, b"x"));
        assert_eq!(state.pending_bytes, MAX_PENDING_UDP_BYTES);
        let _ = take_udp_pending(&mut state, 1).expect("pending");
        assert_eq!(state.pending_bytes, MAX_PENDING_UDP_BYTES / 2);
    }

    #[test]
    fn udp_sinks_refuse_duplicates_and_a_full_target_table() {
        let reply = UdpSocket::bind(("127.0.0.1", 0)).expect("binds reply");
        let client = Arc::new(ClientSink {
            reply,
            source: OnceLock::new(),
        });
        let sink = |destination: SocksAddr| UdpSink::Client {
            sink: Arc::clone(&client),
            destination,
            activity: Arc::new(AtomicU64::new(0)),
        };
        let first = SocksAddr {
            address: Address::V4([127, 0, 0, 1]),
            port: 53,
        };
        let second = SocksAddr {
            address: Address::V4([127, 0, 0, 1]),
            port: 54,
        };
        let mut state = UdpState::default();
        assert!(matches!(
            install_udp_sink(&mut state, 7, sink(first.clone())),
            SinkInstall::Ready(_)
        ));
        assert!(matches!(
            install_udp_sink(&mut state, 7, sink(second.clone())),
            SinkInstall::Duplicate
        ));
        match state.sinks.get(&7) {
            Some(UdpSink::Client { destination, .. }) => assert_eq!(destination, &first),
            _ => panic!("the first sink must remain"),
        }

        let mut state = UdpState::default();
        for id in 1..=MAX_UDP_TARGETS {
            let id = u16::try_from(id).expect("target id fits");
            assert!(matches!(
                install_udp_sink(&mut state, id, sink(first.clone())),
                SinkInstall::Ready(_)
            ));
        }
        let latest = 1000;
        assert!(queue_udp_pending(&mut state, latest, b"late"));
        assert!(matches!(
            install_udp_sink(&mut state, latest, sink(second)),
            SinkInstall::Full
        ));
        assert!(!state.sinks.contains_key(&latest));
        assert!(!state.pending.contains_key(&latest));
        assert_eq!(state.pending_bytes, 0);
        assert_eq!(state.sinks.len(), MAX_UDP_TARGETS);
    }

    #[test]
    fn udp_context_ids_wrap_without_zero_and_respect_the_target_cap() {
        let mut ids = UdpIds {
            next: u16::MAX,
            used: HashSet::new(),
        };
        assert_eq!(ids.allocate(), Some(u16::MAX));
        assert_eq!(ids.allocate(), Some(1));

        let mut ids = UdpIds::new();
        for _ in 0..MAX_UDP_TARGETS {
            assert!(ids.allocate().is_some());
        }
        assert_eq!(ids.allocate(), None);
        ids.release(7);
        assert!(ids.allocate().is_some());
    }

    #[test]
    fn udp_control_pending_rejects_more_than_one_maximal_frame() {
        let destination = SocksAddr {
            address: Address::Domain(vec![b'a'; 255]),
            port: u16::MAX,
        };
        let mut frame = Vec::new();
        wire::encode_udp_control(&destination, u16::MAX, &mut frame).expect("encodes");
        assert_eq!(frame.len(), MAX_UDP_CONTROL_FRAME);
        assert!(!udp_control_overflow(&frame));
        assert!(!udp_control_overflow(&frame[..frame.len() - 1]));
        frame.push(0);
        assert!(udp_control_overflow(&frame));
    }

    #[test]
    fn inbound_accepts_a_hostname_bind_address() {
        let stop = Arc::new(proxy::Stop::new());
        stop.stop();
        let inbound = crate::json::parse(r#"{"users":[]}"#).expect("parses");
        assert!(serve_inbound(
            "localhost:0",
            &inbound,
            "test",
            false,
            Some(Arc::clone(&stop)),
            None
        ));
        assert!(stop.wait_closed());
    }
}
