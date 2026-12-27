use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::BytesMut;

use super::congestion::ControllerFactory;
use super::crypto;
use super::transport_parameters::TransportParameters;

pub const INITIAL_MTU: u16 = 1200;
pub const MAX_UDP_PAYLOAD: u16 = 1452;
pub const MAX_CID_SIZE: usize = 20;
pub const DEFAULT_SUPPORTED_VERSIONS: &[u32] = &[0x0000_0001, 0x6b33_43cf];

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VarInt(pub u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VarIntBoundsExceeded;

impl fmt::Display for VarIntBoundsExceeded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("value exceeds VarInt bounds")
    }
}

impl std::error::Error for VarIntBoundsExceeded {}

impl VarInt {
    pub const MAX: Self = Self((1 << 62) - 1);

    pub const fn from_u32(value: u32) -> Self {
        Self(value as u64)
    }

    pub const fn from_u64(value: u64) -> Option<Self> {
        if value <= Self::MAX.0 {
            Some(Self(value))
        } else {
            None
        }
    }

    pub const fn into_inner(self) -> u64 {
        self.0
    }

    pub const fn size(self) -> usize {
        if self.0 < 0x40 {
            1
        } else if self.0 < 0x4000 {
            2
        } else if self.0 < 0x4000_0000 {
            4
        } else {
            8
        }
    }

    pub fn encode(self, out: &mut Vec<u8>) {
        if self.0 < 0x40 {
            out.push(self.0 as u8);
        } else if self.0 < 0x4000 {
            out.push(((self.0 >> 8) as u8) | 0x40);
            out.push(self.0 as u8);
        } else if self.0 < 0x4000_0000 {
            out.push(((self.0 >> 24) as u8) | 0x80);
            out.push((self.0 >> 16) as u8);
            out.push((self.0 >> 8) as u8);
            out.push(self.0 as u8);
        } else {
            out.push(((self.0 >> 56) as u8) | 0xc0);
            out.extend_from_slice(&self.0.to_be_bytes()[1..]);
        }
    }

    pub fn decode(bytes: &[u8], position: &mut usize) -> Option<Self> {
        let first = *bytes.get(*position)?;
        let len = 1usize << (first >> 6);
        let end = (*position).checked_add(len)?;
        let slice = bytes.get(*position..end)?;
        let mut value = u64::from(first & 0x3f);
        for byte in &slice[1..] {
            value = (value << 8) | u64::from(*byte);
        }
        *position = end;
        Some(Self(value))
    }
}

impl fmt::Display for VarInt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl From<u32> for VarInt {
    fn from(value: u32) -> Self {
        Self(u64::from(value))
    }
}

impl TryFrom<u64> for VarInt {
    type Error = VarIntBoundsExceeded;

    fn try_from(value: u64) -> Result<Self, Self::Error> {
        Self::from_u64(value).ok_or(VarIntBoundsExceeded)
    }
}

impl TryFrom<u128> for VarInt {
    type Error = VarIntBoundsExceeded;

    fn try_from(value: u128) -> Result<Self, Self::Error> {
        u64::try_from(value)
            .map_err(|_| VarIntBoundsExceeded)
            .and_then(Self::try_from)
    }
}

impl From<VarInt> for u64 {
    fn from(value: VarInt) -> Self {
        value.0
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConnectionHandle(pub usize);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StreamId(pub u64);

impl StreamId {
    pub const fn dir(self) -> Dir {
        if self.0 & 0x02 == 0 {
            Dir::Bi
        } else {
            Dir::Uni
        }
    }

    pub const fn initiator(self) -> Side {
        if self.0 & 0x01 == 0 {
            Side::Client
        } else {
            Side::Server
        }
    }

    pub const fn index(self) -> u64 {
        self.0 >> 2
    }

    pub const fn new(initiator: Side, dir: Dir, index: u64) -> Self {
        let low = match (initiator, dir) {
            (Side::Client, Dir::Bi) => 0,
            (Side::Server, Dir::Bi) => 1,
            (Side::Client, Dir::Uni) => 2,
            (Side::Server, Dir::Uni) => 3,
        };
        Self((index << 2) | low)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Dir {
    Bi,
    Uni,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Side {
    Client,
    Server,
}

impl From<Side> for rustls::Side {
    fn from(value: Side) -> Self {
        match value {
            Side::Client => Self::Client,
            Side::Server => Self::Server,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ConnectionId {
    bytes: Vec<u8>,
}

impl ConnectionId {
    pub fn new(bytes: &[u8]) -> Self {
        Self {
            bytes: bytes.to_vec(),
        }
    }

    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

impl AsRef<[u8]> for ConnectionId {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl fmt::Display for ConnectionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in &self.bytes {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TransportErrorCode(pub u64);

impl TransportErrorCode {
    pub const NO_ERROR: Self = Self(0x0);
    pub const INTERNAL_ERROR: Self = Self(0x1);
    pub const CONNECTION_REFUSED: Self = Self(0x2);
    pub const FLOW_CONTROL_ERROR: Self = Self(0x3);
    pub const STREAM_LIMIT_ERROR: Self = Self(0x4);
    pub const STREAM_STATE_ERROR: Self = Self(0x5);
    pub const FINAL_SIZE_ERROR: Self = Self(0x6);
    pub const FRAME_ENCODING_ERROR: Self = Self(0x7);
    pub const TRANSPORT_PARAMETER_ERROR: Self = Self(0x8);
    pub const CONNECTION_ID_LIMIT_ERROR: Self = Self(0x9);
    pub const PROTOCOL_VIOLATION: Self = Self(0xa);
    pub const INVALID_TOKEN: Self = Self(0xb);
    pub const APPLICATION_ERROR: Self = Self(0xc);
    pub const CRYPTO_BUFFER_EXCEEDED: Self = Self(0xd);
    pub const KEY_UPDATE_ERROR: Self = Self(0xe);
    pub const AEAD_LIMIT_REACHED: Self = Self(0xf);
    pub const NO_VIABLE_PATH: Self = Self(0x10);
    pub const VERSION_NEGOTIATION_ERROR: Self = Self(0x11);

    pub const fn crypto(alert: u8) -> Self {
        Self(0x0100 + alert as u64)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransportError {
    pub code: TransportErrorCode,
    pub frame: Option<u64>,
    pub reason: String,
}

impl TransportError {
    pub const fn new(code: TransportErrorCode, reason: String) -> Self {
        Self {
            code,
            frame: None,
            reason,
        }
    }

    pub fn crypto(reason: impl Into<String>) -> Self {
        Self::new(TransportErrorCode::INTERNAL_ERROR, reason.into())
    }

    pub const fn code(&self) -> TransportErrorCode {
        self.code
    }

    pub fn reason(&self) -> &str {
        &self.reason
    }
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "transport error {:?}: {}", self.code, self.reason)
    }
}

impl std::error::Error for TransportError {}

impl From<super::transport_parameters::Error> for TransportError {
    fn from(error: super::transport_parameters::Error) -> Self {
        Self::new(
            TransportErrorCode::TRANSPORT_PARAMETER_ERROR,
            error.to_string(),
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConnectionError {
    VersionMismatch,
    TransportError(TransportError),
    ConnectionClosed(ConnectionClose),
    ApplicationClosed(ApplicationClose),
    Reset,
    TimedOut,
    LocallyClosed,
    CidsExhausted,
    JlsAuthFailed(JlsAuthInner),
    JlsForwardError(String),
}

impl From<TransportError> for ConnectionError {
    fn from(error: TransportError) -> Self {
        Self::TransportError(error)
    }
}

impl fmt::Display for ConnectionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::VersionMismatch => f.write_str("peer doesn't implement any supported version"),
            Self::TransportError(error) => write!(f, "{error}"),
            Self::ConnectionClosed(close) => write!(f, "aborted by peer: {}", close.reason),
            Self::ApplicationClosed(close) => write!(f, "closed by peer: {}", close.reason),
            Self::Reset => f.write_str("reset by peer"),
            Self::TimedOut => f.write_str("timed out"),
            Self::LocallyClosed => f.write_str("closed"),
            Self::CidsExhausted => f.write_str("CIDs exhausted"),
            Self::JlsAuthFailed(_) => f.write_str("JLS Authentication failed"),
            Self::JlsForwardError(reason) => write!(f, "JLS Forward Error: {reason}"),
        }
    }
}

impl std::error::Error for ConnectionError {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectionClose {
    pub error_code: TransportErrorCode,
    pub frame_type: Option<u64>,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApplicationClose {
    pub error_code: VarInt,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JlsAuthInner {
    pub upstream_addr: Option<String>,
    pub remote_addr: SocketAddr,
}

#[derive(Debug)]
pub struct AcceptError {
    pub cause: ConnectionError,
    pub response: Vec<Transmit>,
}

impl fmt::Display for AcceptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.cause)
    }
}

impl std::error::Error for AcceptError {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConnectError {
    UnsupportedVersion,
    InvalidServerName(String),
    TransportError(TransportError),
}

impl fmt::Display for ConnectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedVersion => f.write_str("unsupported QUIC version"),
            Self::InvalidServerName(reason) => write!(f, "invalid server name: {reason}"),
            Self::TransportError(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for ConnectError {}

impl From<TransportError> for ConnectError {
    fn from(error: TransportError) -> Self {
        Self::TransportError(error)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WriteError {
    Blocked,
    Stopped(StoppedError),
    ClosedStream,
}

impl fmt::Display for WriteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Blocked => f.write_str("write blocked"),
            Self::Stopped(error) => write!(f, "{error}"),
            Self::ClosedStream => f.write_str("stream closed"),
        }
    }
}

impl std::error::Error for WriteError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClosedStream;

impl fmt::Display for ClosedStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("stream closed")
    }
}

impl std::error::Error for ClosedStream {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoppedError;

impl fmt::Display for StoppedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("stream stopped")
    }
}

impl std::error::Error for StoppedError {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReadError {
    Blocked,
    Reset(VarInt),
}

impl fmt::Display for ReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Blocked => f.write_str("read blocked"),
            Self::Reset(code) => write!(f, "stream reset: {code}"),
        }
    }
}

impl std::error::Error for ReadError {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReadableError {
    ClosedStream,
    IllegalOrderedRead,
}

impl fmt::Display for ReadableError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ClosedStream => f.write_str("stream closed"),
            Self::IllegalOrderedRead => f.write_str("illegal ordered read"),
        }
    }
}

impl std::error::Error for ReadableError {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SendDatagramError {
    Unsupported,
    TooLarge,
    Disabled,
    ConnectionClosed(String),
}

impl fmt::Display for SendDatagramError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsupported => f.write_str("datagrams unsupported by peer"),
            Self::TooLarge => f.write_str("datagram too large"),
            Self::Disabled => f.write_str("datagrams disabled"),
            Self::ConnectionClosed(reason) => write!(f, "connection closed: {reason}"),
        }
    }
}

impl std::error::Error for SendDatagramError {}

#[derive(Clone, Debug)]
pub struct Transmit {
    pub destination: SocketAddr,
    pub ecn: Option<u8>,
    pub size: usize,
    pub segment_size: Option<usize>,
    pub src_ip: Option<IpAddr>,
}

#[derive(Debug)]
pub struct DatagramConnectionEvent {
    pub now: Instant,
    pub remote: SocketAddr,
    pub local_ip: Option<IpAddr>,
    pub datagram: BytesMut,
}

#[derive(Debug, Default)]
pub struct ConnectionEvent(pub Option<ConnectionEventInner>);

#[derive(Debug)]
pub enum ConnectionEventInner {
    Datagram(DatagramConnectionEvent),
}

#[derive(Debug)]
pub struct EndpointEvent(pub Option<EndpointEventInner>);

#[derive(Debug)]
pub enum EndpointEventInner {
    Drained,
}

#[derive(Debug)]
pub struct Incoming {
    pub(crate) remote: SocketAddr,
    pub(crate) local_ip: Option<IpAddr>,
    pub(crate) datagram: BytesMut,
    pub(crate) version: u32,
    pub(crate) dst_cid: ConnectionId,
    pub(crate) src_cid: ConnectionId,
}

#[derive(Debug)]
pub enum DatagramEvent {
    ConnectionEvent(ConnectionHandle, ConnectionEvent),
    NewConnection(Incoming),
    Response(Transmit),
    JlsUpstreamMigrate(Transmit),
}

#[derive(Debug)]
pub enum Event {
    Connected,
    ConnectionLost { reason: ConnectionError },
    Stream(StreamEvent),
    DatagramReceived,
}

#[derive(Debug)]
pub enum StreamEvent {
    Opened { dir: Dir },
}

#[derive(Clone, Copy, Debug, Default)]
pub struct ConnectionStats {
    pub path: PathStats,
    pub udp_tx: UdpStats,
    pub udp_rx: UdpStats,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct PathStats {
    pub current_mtu: u16,
    pub rtt: Duration,
    pub min_rtt: Duration,
    pub lost_packets: u64,
    pub sent_packets: u64,
    pub congestion_events: u64,
    pub cwnd: u64,
    pub bandwidth_estimate: Option<u64>,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct UdpStats {
    pub datagrams: u64,
    pub bytes: u64,
    pub ios: u64,
}

#[derive(Clone, Copy, Debug)]
pub struct RttEstimator {
    latest: Duration,
    smoothed: Option<Duration>,
    var: Duration,
    min: Duration,
}

impl RttEstimator {
    pub fn new(initial_rtt: Duration) -> Self {
        Self {
            latest: initial_rtt,
            smoothed: None,
            var: initial_rtt / 2,
            min: initial_rtt,
        }
    }

    pub fn get(&self) -> Duration {
        self.smoothed.unwrap_or(self.latest)
    }

    pub fn conservative(&self) -> Duration {
        self.get().max(self.latest)
    }

    pub fn min(&self) -> Duration {
        self.min
    }

    pub fn pto_base(&self) -> Duration {
        let granularity = Duration::from_millis(1);
        self.get() + (self.var * 4).max(granularity)
    }

    pub fn update(&mut self, ack_delay: Duration, rtt: Duration) {
        self.latest = rtt;
        self.min = self.min.min(rtt);
        if let Some(smoothed) = self.smoothed {
            let adjusted = if self.min + ack_delay <= rtt {
                rtt - ack_delay
            } else {
                rtt
            };
            let sample = smoothed.abs_diff(adjusted);
            self.var = (self.var * 3 + sample) / 4;
            self.smoothed = Some((smoothed * 7 + adjusted) / 8);
        } else {
            self.smoothed = Some(rtt);
            self.var = rtt / 2;
            self.min = rtt;
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdleTimeout(pub(crate) VarInt);

impl From<VarInt> for IdleTimeout {
    fn from(value: VarInt) -> Self {
        Self(value)
    }
}

impl TryFrom<Duration> for IdleTimeout {
    type Error = VarIntBoundsExceeded;

    fn try_from(value: Duration) -> Result<Self, Self::Error> {
        let millis = u64::try_from(value.as_millis()).map_err(|_| VarIntBoundsExceeded)?;
        Ok(Self(VarInt::from_u64(millis).ok_or(VarIntBoundsExceeded)?))
    }
}

#[derive(Clone, Debug)]
pub struct MtuDiscoveryConfig {
    #[allow(dead_code)]
    pub(crate) interval: Duration,
    pub(crate) upper_bound: u16,
    #[allow(dead_code)]
    pub(crate) black_hole_threshold: usize,
    #[allow(dead_code)]
    pub(crate) black_hole_cooldown: Duration,
    #[allow(dead_code)]
    pub(crate) minimum_change: u16,
    #[allow(dead_code)]
    pub(crate) blackhole_reset_mtu: bool,
}

impl Default for MtuDiscoveryConfig {
    fn default() -> Self {
        Self {
            interval: Duration::from_secs(60),
            upper_bound: MAX_UDP_PAYLOAD,
            black_hole_threshold: 3,
            black_hole_cooldown: Duration::from_secs(60),
            minimum_change: 20,
            blackhole_reset_mtu: false,
        }
    }
}

impl MtuDiscoveryConfig {
    pub fn interval(&mut self, value: Duration) -> &mut Self {
        self.interval = value;
        self
    }

    pub fn upper_bound(&mut self, value: u16) -> &mut Self {
        self.upper_bound = value;
        self
    }

    pub fn black_hole_threshold(&mut self, value: usize) -> &mut Self {
        self.black_hole_threshold = value;
        self
    }

    pub fn black_hole_cooldown(&mut self, value: Duration) -> &mut Self {
        self.black_hole_cooldown = value;
        self
    }

    pub fn minimum_change(&mut self, value: u16) -> &mut Self {
        self.minimum_change = value;
        self
    }

    pub fn blackhole_reset_mtu(&mut self, value: bool) -> &mut Self {
        self.blackhole_reset_mtu = value;
        self
    }
}

pub struct TransportConfig {
    pub(crate) max_concurrent_bidi_streams: VarInt,
    pub(crate) max_concurrent_uni_streams: VarInt,
    pub(crate) max_idle_timeout: Option<VarInt>,
    pub(crate) stream_receive_window: VarInt,
    pub(crate) receive_window: VarInt,
    pub(crate) send_window: u64,
    #[allow(dead_code)]
    pub(crate) send_fairness: bool,
    pub(crate) packet_threshold: u32,
    pub(crate) time_threshold: f32,
    pub(crate) initial_rtt: Duration,
    pub(crate) initial_mtu: u16,
    pub(crate) min_mtu: u16,
    pub(crate) mtu_discovery_config: Option<MtuDiscoveryConfig>,
    pub(crate) keep_alive_interval: Option<Duration>,
    pub(crate) datagram_receive_buffer_size: Option<usize>,
    pub(crate) datagram_send_buffer_size: usize,
    pub(crate) max_datagram_frame_size: Option<u64>,
    pub(crate) congestion_controller_factory: Arc<dyn ControllerFactory>,
    pub(crate) enable_segmentation_offload: bool,
}

impl Default for TransportConfig {
    fn default() -> Self {
        const STREAM_RWND: u64 = 1_250_000;
        Self {
            max_concurrent_bidi_streams: VarInt::from_u32(100),
            max_concurrent_uni_streams: VarInt::from_u32(100),
            max_idle_timeout: Some(VarInt(30_000)),
            stream_receive_window: VarInt(STREAM_RWND),
            receive_window: VarInt::MAX,
            send_window: 8 * STREAM_RWND,
            send_fairness: true,
            packet_threshold: 3,
            time_threshold: 9.0 / 8.0,
            initial_rtt: Duration::from_millis(333),
            initial_mtu: INITIAL_MTU,
            min_mtu: INITIAL_MTU,
            mtu_discovery_config: Some(MtuDiscoveryConfig::default()),
            keep_alive_interval: None,
            datagram_receive_buffer_size: Some(1_250_000),
            datagram_send_buffer_size: 1024 * 1024,
            max_datagram_frame_size: None,
            congestion_controller_factory: Arc::new(super::congestion::CubicConfig::default()),
            enable_segmentation_offload: true,
        }
    }
}

impl fmt::Debug for TransportConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TransportConfig")
            .field("initial_mtu", &self.initial_mtu)
            .field("min_mtu", &self.min_mtu)
            .finish_non_exhaustive()
    }
}

impl TransportConfig {
    pub fn max_concurrent_bidi_streams(&mut self, value: VarInt) -> &mut Self {
        self.max_concurrent_bidi_streams = value;
        self
    }

    pub fn max_concurrent_uni_streams(&mut self, value: VarInt) -> &mut Self {
        self.max_concurrent_uni_streams = value;
        self
    }

    pub fn max_idle_timeout(&mut self, value: Option<IdleTimeout>) -> &mut Self {
        self.max_idle_timeout = value.map(|timeout| timeout.0);
        self
    }

    pub fn stream_receive_window(&mut self, value: VarInt) -> &mut Self {
        self.stream_receive_window = value;
        self
    }

    pub fn receive_window(&mut self, value: VarInt) -> &mut Self {
        self.receive_window = value;
        self
    }

    pub fn send_window(&mut self, value: u64) -> &mut Self {
        self.send_window = value;
        self
    }

    pub fn send_fairness(&mut self, value: bool) -> &mut Self {
        self.send_fairness = value;
        self
    }

    pub fn initial_mtu(&mut self, value: u16) -> &mut Self {
        self.initial_mtu = value.max(INITIAL_MTU);
        self
    }

    pub fn min_mtu(&mut self, value: u16) -> &mut Self {
        self.min_mtu = value.max(INITIAL_MTU);
        self
    }

    pub fn mtu_discovery_config(&mut self, value: Option<MtuDiscoveryConfig>) -> &mut Self {
        self.mtu_discovery_config = value;
        self
    }

    pub fn keep_alive_interval(&mut self, value: Option<Duration>) -> &mut Self {
        self.keep_alive_interval = value;
        self
    }

    pub fn datagram_receive_buffer_size(&mut self, value: Option<usize>) -> &mut Self {
        self.datagram_receive_buffer_size = value;
        self
    }

    pub fn datagram_send_buffer_size(&mut self, value: usize) -> &mut Self {
        self.datagram_send_buffer_size = value;
        self
    }

    pub fn max_datagram_frame_size(&mut self, value: Option<u64>) -> &mut Self {
        self.max_datagram_frame_size = value;
        self
    }

    pub fn congestion_controller_factory(
        &mut self,
        factory: Arc<dyn ControllerFactory>,
    ) -> &mut Self {
        self.congestion_controller_factory = factory;
        self
    }

    pub fn enable_segmentation_offload(&mut self, enabled: bool) -> &mut Self {
        self.enable_segmentation_offload = enabled;
        self
    }
}

pub struct EndpointConfig {
    pub(crate) max_udp_payload_size: VarInt,
    pub(crate) supported_versions: Vec<u32>,
}

impl fmt::Debug for EndpointConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EndpointConfig")
            .field("supported_versions", &self.supported_versions)
            .finish_non_exhaustive()
    }
}

impl EndpointConfig {
    pub fn new(_reset_key: Arc<dyn crypto::HmacKey>) -> Self {
        Self {
            max_udp_payload_size: VarInt::from_u32(u32::from(MAX_UDP_PAYLOAD)),
            supported_versions: DEFAULT_SUPPORTED_VERSIONS.to_vec(),
        }
    }

    pub fn supported_versions(&mut self, supported_versions: Vec<u32>) -> &mut Self {
        self.supported_versions = supported_versions;
        self
    }

    pub fn max_udp_payload_size(&mut self, value: VarInt) -> &mut Self {
        self.max_udp_payload_size = value;
        self
    }
}

pub struct ClientConfig {
    pub(crate) transport: Arc<TransportConfig>,
    pub(crate) crypto: Arc<dyn crypto::ClientConfig>,
    pub(crate) version: u32,
}

impl fmt::Debug for ClientConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientConfig")
            .field("version", &self.version)
            .finish_non_exhaustive()
    }
}

impl ClientConfig {
    pub fn new(crypto: Arc<dyn crypto::ClientConfig>) -> Self {
        Self {
            transport: Arc::new(TransportConfig::default()),
            crypto,
            version: 0x0000_0001,
        }
    }

    pub fn transport_config(&mut self, transport: Arc<TransportConfig>) -> &mut Self {
        self.transport = transport;
        self
    }

    pub fn version(&mut self, version: u32) -> &mut Self {
        self.version = version;
        self
    }
}

pub struct ServerConfig {
    pub(crate) transport: Arc<TransportConfig>,
    pub(crate) crypto: Arc<dyn crypto::ServerConfig>,
}

impl fmt::Debug for ServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerConfig").finish_non_exhaustive()
    }
}

impl ServerConfig {
    pub fn with_crypto(crypto: Arc<dyn crypto::ServerConfig>) -> Self {
        Self {
            transport: Arc::new(TransportConfig::default()),
            crypto,
        }
    }

    pub fn transport_config(&mut self, transport: Arc<TransportConfig>) -> &mut Self {
        self.transport = transport;
        self
    }
}

pub(crate) fn build_transport_parameters(
    transport: &TransportConfig,
    side: Side,
    local_cid: &ConnectionId,
    original_dst_cid: Option<ConnectionId>,
    stateless_reset_token: Option<[u8; 16]>,
    max_udp_payload_size: u64,
) -> TransportParameters {
    TransportParameters {
        original_dst_cid: if side == Side::Server {
            original_dst_cid
        } else {
            None
        },
        max_idle_timeout: transport.max_idle_timeout.map_or(0, VarInt::into_inner),
        stateless_reset_token: if side == Side::Server {
            stateless_reset_token
        } else {
            None
        },
        max_udp_payload_size,
        initial_max_data: transport.receive_window.into_inner(),
        initial_max_stream_data_bidi_local: transport.stream_receive_window.into_inner(),
        initial_max_stream_data_bidi_remote: transport.stream_receive_window.into_inner(),
        initial_max_stream_data_uni: transport.stream_receive_window.into_inner(),
        initial_max_streams_bidi: transport.max_concurrent_bidi_streams.into_inner(),
        initial_max_streams_uni: transport.max_concurrent_uni_streams.into_inner(),
        ack_delay_exponent: 3,
        max_ack_delay: 25,
        disable_active_migration: false,
        active_connection_id_limit: 2,
        initial_src_cid: Some(local_cid.clone()),
        retry_src_cid: None,
        max_datagram_frame_size: transport.max_datagram_frame_size,
    }
}
