//! The in-proxy broker client: a Noise XK session carried in plaintext
//! `/inproxy-broker` round trips, with CBOR records and an AES-GCM
//! obfuscation layer.

use crate::json::Json;
use crate::psiphon_meek::{self, Meek};
use crate::psiphon_ssh::{Identity, Proxy, dial_random, random};
use crate::psiphon_webrtc::TrafficShapingParameters;
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use curve25519_dalek::edwards::CompressedEdwardsY;
use curve25519_dalek::traits::IsIdentity as _;
use flate2::read::ZlibDecoder;
use hkdf::Hkdf;
use sha2::{Digest as _, Sha256};
use std::io::Read;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const RECORD_VERSION: u8 = 1;
const SESSION_PACKET: u8 = 1;
const SESSION_ROUND_TRIP: u8 = 2;
const CLIENT_OFFER_REQUEST: u8 = 7;
const CLIENT_OFFER_RESPONSE: u8 = 8;
const CLIENT_RELAYED_PACKET_REQUEST: u8 = 9;
const CLIENT_RELAYED_PACKET_RESPONSE: u8 = 10;
const BROKER_PATH: &str = "/inproxy-broker";
const PROLOGUE_VERSION: u64 = 1;
const LATEST_PROTOCOL_VERSION: u64 = 2;
// The upstream context misspells "initiator"; the derived key depends on it.
const CLIENT_SEND_CONTEXT: &[u8] = b"in-proxy-session-packet-intiator-to-responder";
const CLIENT_RECEIVE_CONTEXT: &[u8] = b"in-proxy-session-packet-responder-to-initiator";
const NOISE_PARAMS: &str = "Noise_XK_25519_ChaChaPoly_BLAKE2b";
const MAX_MESSAGE: usize = 64 * 1024;
const MAX_PADDING: usize = 256;
const MAX_TACTICS_BYTES: usize = 1024 * 1024;
const RESET_TOKEN_NAME: &[u8] = b"psiphon-inproxy-session-reset-session-token";
const RESET_TOKEN_NONCE_SIZE: usize = 32;

/// A CBOR value. Maps preserve their entries so callers can encode
/// deterministic integer-key maps.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Value {
    UInt(u64),
    Int(i64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Value>),
    Map(Vec<(Value, Value)>),
    Bool(bool),
    Null,
    Float(f64),
}

impl Value {
    pub(crate) fn get(&self, key: u64) -> Option<&Value> {
        let Self::Map(entries) = self else {
            return None;
        };
        entries
            .iter()
            .find_map(|(entry_key, value)| match entry_key {
                Value::UInt(number) if *number == key => Some(value),
                _ => None,
            })
    }

    pub(crate) fn bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Bytes(bytes) => Some(bytes),
            _ => None,
        }
    }

    pub(crate) fn text(&self) -> Option<&str> {
        match self {
            Self::Text(text) => Some(text),
            _ => None,
        }
    }

    pub(crate) fn uint(&self) -> Option<u64> {
        match self {
            Self::UInt(number) => Some(*number),
            Self::Int(number) => u64::try_from(*number).ok(),
            _ => None,
        }
    }

    pub(crate) fn bool(&self) -> Option<bool> {
        match self {
            Self::Bool(value) => Some(*value),
            _ => None,
        }
    }

    pub(crate) fn array(&self) -> Option<&[Value]> {
        match self {
            Self::Array(items) => Some(items),
            _ => None,
        }
    }

    pub(crate) fn map(&self) -> Option<&[(Value, Value)]> {
        match self {
            Self::Map(entries) => Some(entries),
            _ => None,
        }
    }
}

/// The JSON view of a CBOR tactics payload; non-text map keys are dropped.
pub(crate) fn cbor_to_json(bytes: &[u8]) -> Option<Json> {
    let (value, used) = decode(bytes)?;
    (used == bytes.len()).then(|| value_to_json(&value))
}

#[allow(clippy::cast_precision_loss, clippy::match_same_arms)] // tactics counts stay below 2^52
pub(crate) fn value_to_json(value: &Value) -> Json {
    match value {
        Value::UInt(number) => Json::Num(*number as f64),
        Value::Int(number) => Json::Num(*number as f64),
        Value::Bytes(bytes) => Json::Str(String::from_utf8_lossy(bytes).into_owned()),
        Value::Text(text) => Json::Str(text.clone()),
        Value::Array(items) => Json::Arr(items.iter().map(value_to_json).collect()),
        Value::Map(entries) => Json::Obj(
            entries
                .iter()
                .filter_map(|(key, value)| match key {
                    Value::Text(key) => Some((key.clone(), value_to_json(value))),
                    _ => None,
                })
                .collect(),
        ),
        Value::Bool(value) => Json::Bool(*value),
        Value::Null => Json::Null,
        Value::Float(number) => Json::Num(*number),
    }
}

/// The JSON view of a CBOR tactics payload. The outer map names `Tag`, `Tactics` and
/// `TacticsCompression` by text or by the reference's integer keys `1`, `2` and `3`; the inner
/// tactics are zlib-decompressed when the compression field says so.
pub(crate) fn cbor_tactics_to_json(bytes: &[u8]) -> Option<Json> {
    let (value, used) = decode(bytes)?;
    if used != bytes.len() {
        return None;
    }
    let Value::Map(entries) = value else {
        return None;
    };
    let (mut tag, mut tactics, mut compression) = (None, None, None);
    for (key, value) in &entries {
        match key {
            Value::Text(text) if text == "Tag" => tag = tag.or(Some(value)),
            Value::Text(text) if text == "Tactics" => tactics = tactics.or(Some(value)),
            Value::Text(text) if text == "TacticsCompression" => {
                compression = compression.or(Some(value));
            }
            Value::UInt(1) => tag = tag.or(Some(value)),
            Value::UInt(2) => tactics = tactics.or(Some(value)),
            Value::UInt(3) => compression = compression.or(Some(value)),
            _ => {}
        }
    }
    let tag = tag.and_then(Value::text).unwrap_or("").to_owned();
    let Some(tactics) = tactics else {
        return Some(Json::Obj(vec![("Tag".to_owned(), Json::Str(tag))]));
    };
    let tactics = match tactics {
        Value::Map(_) => value_to_json(tactics),
        Value::Bytes(bytes) => tactics_bytes(bytes, compression)?,
        Value::Text(text) => tactics_bytes(text.as_bytes(), compression)?,
        _ => return None,
    };
    Some(Json::Obj(vec![
        ("Tag".to_owned(), Json::Str(tag)),
        ("Tactics".to_owned(), tactics),
    ]))
}

/// Decode the inner tactics bytes, inflating them first when the compression field says zlib.
pub(crate) fn tactics_bytes(bytes: &[u8], compression: Option<&Value>) -> Option<Json> {
    // The uncompressed inner payload obeys the same ceiling as the decompressed one: an 8 MiB outer reply must not parse into an unbounded tactics tree.
    if bytes.len() > MAX_TACTICS_BYTES {
        return None;
    }
    let compression = compression.and_then(Value::uint).unwrap_or(0);
    match compression {
        0 => parse_tactics(bytes),
        1 => {
            let mut out = Vec::new();
            let limit = u64::try_from(MAX_TACTICS_BYTES).ok()? + 1;
            let read = ZlibDecoder::new(bytes)
                .take(limit)
                .read_to_end(&mut out)
                .ok()?;
            if read > MAX_TACTICS_BYTES {
                return None;
            }
            parse_tactics(&out)
        }
        _ => None,
    }
}

/// Parse tactics bytes as JSON, falling back to the CBOR view.
fn parse_tactics(bytes: &[u8]) -> Option<Json> {
    std::str::from_utf8(bytes)
        .ok()
        .and_then(|text| crate::json::parse(text).ok())
        .or_else(|| cbor_to_json(bytes))
}

/// A decoded record with its type stripped.
#[derive(Debug, Clone, PartialEq)]
struct Record {
    kind: u8,
    value: Value,
}

/// One broker destination: a signed server entry and the in-proxy address.
#[derive(Debug, Clone)]
pub(crate) struct Destination {
    pub(crate) address: String,
    pub(crate) network_protocol: u64,
    pub(crate) protocol: &'static str,
    pub(crate) packed_server_entry: Vec<u8>,
}

impl Destination {
    /// The tunnel protocol without the in-proxy WebRTC hop.
    pub(crate) fn base_protocol(&self) -> &'static str {
        self.protocol
            .strip_prefix("INPROXY-WEBRTC-")
            .unwrap_or(self.protocol)
    }
}

/// The in-proxy destination a signed server entry names for the requested TLS shape.
#[allow(clippy::too_many_lines)]
pub(crate) fn destination(
    entry: &Json,
    host: &str,
    tls: bool,
    protocols: &[String],
) -> Option<Destination> {
    let capabilities = entry.get("capabilities").and_then(Json::as_arr)?;
    let has = |name: &str| {
        capabilities
            .iter()
            .filter_map(Json::as_str)
            .any(|capability| capability == name)
    };
    let allowed = |protocol: &str| {
        protocols.is_empty()
            || protocols
                .iter()
                .any(|name| name.eq_ignore_ascii_case(protocol))
    };
    let candidates: Vec<(bool, Option<u16>, NetworkProtocol, &'static str)> = if tls {
        vec![
            (
                has("INPROXY-WEBRTC-TLS-OSSH"),
                entry
                    .get("inproxyTlsOSSHPort")
                    .and_then(Json::as_port)
                    .or_else(|| entry.get("inproxyMeekPort").and_then(Json::as_port)),
                NetworkProtocol::Tcp,
                "INPROXY-WEBRTC-TLS-OSSH",
            ),
            (false, None, NetworkProtocol::Tcp, ""),
            (false, None, NetworkProtocol::Tcp, ""),
            (false, None, NetworkProtocol::Tcp, ""),
        ]
    } else {
        vec![
            (
                has("INPROXY-WEBRTC-OSSH"),
                entry.get("inproxyOSSHPort").and_then(Json::as_port),
                NetworkProtocol::Tcp,
                "INPROXY-WEBRTC-OSSH",
            ),
            (
                has("INPROXY-WEBRTC-SSH"),
                entry.get("inproxySSHPort").and_then(Json::as_port),
                NetworkProtocol::Tcp,
                "INPROXY-WEBRTC-SSH",
            ),
            (
                has("INPROXY-WEBRTC-SHADOWSOCKS-OSSH"),
                entry.get("inproxyShadowsocksPort").and_then(Json::as_port),
                NetworkProtocol::Tcp,
                "INPROXY-WEBRTC-SHADOWSOCKS-OSSH",
            ),
            (
                has("INPROXY-WEBRTC-QUIC-OSSH"),
                entry.get("inproxyQUICPort").and_then(Json::as_port),
                NetworkProtocol::Udp,
                "INPROXY-WEBRTC-QUIC-OSSH",
            ),
            (
                has("INPROXY-WEBRTC-UNFRONTED-MEEK-OSSH"),
                entry.get("inproxyMeekPort").and_then(Json::as_port),
                NetworkProtocol::Tcp,
                "INPROXY-WEBRTC-UNFRONTED-MEEK-OSSH",
            ),
            (
                has("INPROXY-WEBRTC-UNFRONTED-MEEK-HTTPS-OSSH"),
                entry.get("inproxyMeekPort").and_then(Json::as_port),
                NetworkProtocol::Tcp,
                "INPROXY-WEBRTC-UNFRONTED-MEEK-HTTPS-OSSH",
            ),
            (
                has("INPROXY-WEBRTC-UNFRONTED-MEEK-SESSION-TICKET-OSSH"),
                entry.get("inproxyMeekPort").and_then(Json::as_port),
                NetworkProtocol::Tcp,
                "INPROXY-WEBRTC-UNFRONTED-MEEK-SESSION-TICKET-OSSH",
            ),
            (
                has("INPROXY-WEBRTC-FRONTED-MEEK-QUIC-OSSH")
                    && crate::psiphon::fronted_quic_supported(entry),
                Some(443),
                NetworkProtocol::Udp,
                "INPROXY-WEBRTC-FRONTED-MEEK-QUIC-OSSH",
            ),
            (
                has("INPROXY-WEBRTC-FRONTED-MEEK-OSSH"),
                Some(443),
                NetworkProtocol::Tcp,
                "INPROXY-WEBRTC-FRONTED-MEEK-OSSH",
            ),
            (
                has("INPROXY-WEBRTC-FRONTED-MEEK-HTTP-OSSH"),
                Some(80),
                NetworkProtocol::Tcp,
                "INPROXY-WEBRTC-FRONTED-MEEK-HTTP-OSSH",
            ),
        ]
    };
    let (_, port, network_protocol, protocol) =
        candidates
            .into_iter()
            .find(|(present, port, _, protocol)| {
                *present && port.is_some_and(|port| port > 0) && allowed(protocol)
            })?;
    let port = port.filter(|port| *port > 0)?;
    let address = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    Some(Destination {
        address,
        network_protocol: network_protocol as u64,
        protocol,
        packed_server_entry: pack_server_entry(entry)?,
    })
}

#[derive(Clone, Copy)]
enum NetworkProtocol {
    Tcp = 0,
    Udp = 1,
}

fn pack_server_entry(entry: &Json) -> Option<Vec<u8>> {
    let Json::Obj(pairs) = entry else {
        return None;
    };
    if !pairs.iter().any(|(name, _)| name == "signature") {
        return None;
    }
    let local_tag = pairs
        .iter()
        .find(|(name, _)| name == "isLocalDerivedTag")
        .and_then(|(_, value)| value.as_bool())
        .unwrap_or(false);
    let fields = pairs
        .iter()
        .filter(|(name, _)| match name.as_str() {
            "localSource" | "localTimestamp" | "isLocalDerivedTag" => false,
            "tag" => !local_tag,
            _ => true,
        })
        .map(|(name, value)| (Value::Text(name.clone()), json_value(value)))
        .collect();
    Some(encode(&Value::Map(vec![(
        Value::UInt(2),
        Value::Map(fields),
    )])))
}

fn json_value(value: &Json) -> Value {
    match value {
        Json::Null => Value::Null,
        Json::Bool(value) => Value::Bool(*value),
        Json::Num(number) if number.fract() == 0.0 && *number >= 0.0 => Value::UInt(*number as u64),
        Json::Num(number) if number.fract() == 0.0 => Value::Int(*number as i64),
        Json::Num(number) => Value::Float(*number),
        Json::Str(text) => Value::Text(text.clone()),
        Json::Arr(items) => Value::Array(items.iter().map(json_value).collect()),
        Json::Obj(pairs) => Value::Map(
            pairs
                .iter()
                .map(|(name, value)| (Value::Text(name.clone()), json_value(value)))
                .collect(),
        ),
    }
}

const DEFAULT_OFFER_TIMEOUT: Duration = Duration::from_secs(20);
const DEFAULT_OFFER_PERSONAL_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_RELAY_TIMEOUT: Duration = Duration::from_secs(35);

/// One broker fronting endpoint.
#[derive(Debug, Clone)]
pub(crate) struct Front {
    pub(crate) host: String,
    pub(crate) dial: String,
    pub(crate) port: u16,
    pub(crate) disable_sni: bool,
    pub(crate) provider_id: Option<String>,
}

/// A broker's front and session keys, from a tactics payload.
#[derive(Debug, Clone)]
pub(crate) struct Broker {
    pub(crate) public_key: String,
    pub(crate) root_secret: String,
}

/// The answer half of a client offer.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Offer {
    pub(crate) limited: bool,
    pub(crate) no_match: bool,
    pub(crate) must_upgrade: bool,
    pub(crate) connection_id: Vec<u8>,
    pub(crate) protocol_version: u64,
    pub(crate) answer_sdp: String,
    pub(crate) relay_packet_to_server: Vec<u8>,
}

/// Anything that carries one opaque broker round trip.
pub(crate) trait Transport: Send {
    fn round_trip(&mut self, body: &[u8]) -> Result<Vec<u8>, String>;

    fn set_timeout(&mut self, timeout: Duration);

    fn set_deadline(&mut self, _deadline: Option<Instant>) {}
}

/// A fronted plaintext broker transport that reuses one HTTP stream.
struct MeekTransport {
    http: psiphon_meek::MeekHttp,
}

impl Transport for MeekTransport {
    fn round_trip(&mut self, body: &[u8]) -> Result<Vec<u8>, String> {
        // One broker packet per reply: bound the buffer at a single record's size with framing headroom, not the one-shot 8 MiB cap.
        self.http.round_trip_bounded(body, 128 * 1024)
    }

    fn set_timeout(&mut self, timeout: Duration) {
        self.http.set_timeout(timeout);
    }

    fn set_deadline(&mut self, deadline: Option<Instant>) {
        self.http.set_deadline(deadline);
    }
}

/// One decrypted reply: the round-trip payload, or a verified instruction to drop the session.
enum ReceivedPacket {
    Plain(Vec<u8>),
    Reset,
}

/// The Noise transport keys of one established session.
struct Session {
    id: [u8; 32],
    send: Aes256Gcm,
    receive: Aes256Gcm,
    noise: snow::TransportState,
}

/// The per-offer values that must not be shared through the client.
pub(crate) struct OfferSettings {
    pub(crate) secret: [u8; 32],
    pub(crate) traffic_shaping: Option<TrafficShapingParameters>,
    pub(crate) use_media_streams: bool,
}

/// A broker client with at most one live session.
pub(crate) struct Client {
    broker: Broker,
    static_secret: [u8; 32],
    root: [u8; 32],
    transport: Box<dyn Transport>,
    session: Option<Session>,
    offer_timeout: Duration,
    offer_personal_timeout: Duration,
    offer_deadline: Option<Instant>,
    offer_budget: Duration,
    relay_timeout: Duration,
    nat_type: u64,
}

/// Whether a `receive_packet` failure proves the broker discarded this session (a mismatched session id, or a reset we could not verify over the bytes we sent): the retained session must go, or the next request seals into a dead session. Decrypt/corruption failures keep it, so the receiver nonce can resync from the next authenticated header.
fn session_discarded(error: &str) -> bool {
    error.contains("session mismatch") || error.contains("unverified session reset")
}

impl Client {
    /// Build a client from a broker spec and a transport.
    pub(crate) fn new(
        broker: Broker,
        transport: Box<dyn Transport>,
        static_secret: [u8; 32],
    ) -> Result<Self, String> {
        let root = ferrox_core::b64::decode(broker.root_secret.as_bytes())
            .ok_or_else(|| "psiphon broker: root secret is not base64".to_owned())?;
        let root: [u8; 32] = root
            .try_into()
            .map_err(|_| "psiphon broker: root secret is not 32 bytes".to_owned())?;
        Ok(Self {
            broker,
            static_secret,
            root,
            transport,
            session: None,
            offer_timeout: DEFAULT_OFFER_TIMEOUT,
            offer_personal_timeout: DEFAULT_OFFER_PERSONAL_TIMEOUT,
            offer_deadline: None,
            offer_budget: Duration::ZERO,
            relay_timeout: DEFAULT_RELAY_TIMEOUT,
            nat_type: 0,
        })
    }

    /// Record the locally discovered NAT type on the offer.
    pub(crate) fn set_nat_type(&mut self, nat_type: u64) {
        self.nat_type = nat_type;
    }

    /// Apply this dial's offer budget and absolute deadline to a shared client.
    pub(crate) fn set_offer_timeouts(
        &mut self,
        offer: Duration,
        personal: Duration,
        deadline: Instant,
    ) {
        self.offer_timeout = offer;
        self.offer_personal_timeout = personal;
        self.offer_deadline = Some(deadline);
    }

    /// Build a client from a broker spec and one paired front.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn connect(
        broker: Broker,
        front: &Front,
        timeout: Duration,
        proxy: Option<&Proxy>,
        headers: &[(String, String)],
        dns: &crate::psiphon_dns::Config,
        offer_timeout: Duration,
        offer_personal_timeout: Duration,
        relay_timeout: Duration,
    ) -> Result<Self, String> {
        let sni = if front.disable_sni {
            String::new()
        } else if front.host.is_empty() {
            front.dial.clone()
        } else {
            front.host.clone()
        };
        let meek = Meek {
            dial: front.dial.clone(),
            port: front.port,
            host: front.host.clone(),
            sni,
            sni_locked: false,
            public_key: String::new(),
            obfuscated_key: String::new(),
            disable_sni: front.disable_sni,
            alpn: Vec::new(),
            fronts: vec![(front.dial.clone(), front.port)],
            hosts: vec![front.host.clone()],
            https: true,
            quic: false,
            fronted: true,
            protocol: "INPROXY-BROKER",
            headers: headers.to_vec(),
            dns: Vec::new(),
            provider_id: None,
            verify_server_names: Vec::new(),
            verify_pins: Vec::new(),
            shape: std::sync::Arc::default(),
        };
        let http = psiphon_meek::MeekHttp::new_plain(meek, proxy.cloned(), timeout, BROKER_PATH)
            .with_dns(dns.clone());
        let transport = Box::new(MeekTransport { http });
        let mut client = Self::new(broker, transport, random::<32>())?;
        client.offer_timeout = offer_timeout;
        client.offer_personal_timeout = offer_personal_timeout;
        client.relay_timeout = relay_timeout;
        Ok(client)
    }

    /// Send one client offer and return the broker's answer.
    pub(crate) fn client_offer(
        &mut self,
        destination: &Destination,
        common_compartments: &[[u8; 32]],
        personal_compartments: &[[u8; 32]],
        sdp: &str,
        metrics: &Metrics,
        settings: &OfferSettings,
    ) -> Result<Offer, String> {
        let result = (|| {
            if common_compartments.is_empty() && personal_compartments.is_empty() {
                return Err("psiphon broker: no compartments".to_owned());
            }
            let mut metrics = metrics.clone();
            if self.nat_type != 0 {
                metrics.nat_type = self.nat_type;
            }
            let request = client_offer_request(
                destination,
                common_compartments,
                personal_compartments,
                sdp,
                &metrics,
                settings,
            );
            self.offer_budget = if personal_compartments.is_empty() {
                self.offer_timeout
            } else {
                self.offer_personal_timeout
            };
            self.transport.set_timeout(self.offer_budget);
            self.refresh_offer_timeout()?;
            let reply = self.session_request(&record(CLIENT_OFFER_REQUEST, &request)?)?;
            let response = decode_record(&reply)?;
            if response.kind != CLIENT_OFFER_RESPONSE {
                return Err(format!(
                    "psiphon broker: offer response is record {}",
                    response.kind
                ));
            }
            let offer = parse_offer(&response.value);
            validate_offer_version(&offer, settings.use_media_streams)?;
            Ok(offer)
        })();
        self.offer_deadline = None;
        self.transport.set_deadline(None);
        result
    }

    /// Apply the offer's absolute deadline to the transport (clearing any stale one a failed relay left behind).
    fn refresh_offer_timeout(&mut self) -> Result<(), String> {
        let Some(deadline) = self.offer_deadline else {
            self.transport.set_deadline(None);
            return Ok(());
        };
        if deadline.saturating_duration_since(Instant::now()).is_zero() {
            return Err("psiphon broker: offer deadline expired".to_owned());
        }
        self.transport.set_deadline(Some(deadline));
        Ok(())
    }

    /// Relay one server packet to the broker and return the broker's next packet,
    /// empty when the exchange is complete.
    pub(crate) fn relay_packet(
        &mut self,
        connection_id: &[u8],
        packet: &[u8],
    ) -> Result<Vec<u8>, String> {
        // Clear the offer field too: a stale offer deadline would otherwise be resurrected by the next refresh and refuse this leg before sealing.
        self.offer_deadline = None;
        self.transport.set_deadline(None);
        self.transport.set_timeout(self.relay_timeout);
        self.relay_packet_reply(connection_id, packet)
    }

    /// Relay one server packet, bounded by the handshake deadline.
    pub(crate) fn relay_packet_until(
        &mut self,
        connection_id: &[u8],
        packet: &[u8],
        deadline: Instant,
    ) -> Result<Vec<u8>, String> {
        let cap = Instant::now()
            .checked_add(self.relay_timeout)
            .unwrap_or_else(|| Instant::now() + Duration::from_hours(100 * 365 * 24));
        self.transport.set_timeout(self.relay_timeout);
        self.transport.set_deadline(Some(deadline.min(cap)));
        // Park the relay deadline in `offer_deadline` for the exchange: `refresh_offer_timeout` would otherwise clear it (it only knows the offer field), leaving every relay leg bounded solely by the per-exchange timeout with no absolute bound.
        let previous = self.offer_deadline.replace(deadline.min(cap));
        let reply = self.relay_packet_reply(connection_id, packet);
        self.offer_deadline = previous;
        reply
    }

    fn relay_packet_reply(
        &mut self,
        connection_id: &[u8],
        packet: &[u8],
    ) -> Result<Vec<u8>, String> {
        let request = record_pair(CLIENT_RELAYED_PACKET_REQUEST, connection_id, packet)?;
        let reply = self.session_request(&request)?;
        let response = decode_record(&reply)?;
        if response.kind != CLIENT_RELAYED_PACKET_RESPONSE {
            return Err(format!(
                "psiphon broker: relayed packet response is record {}",
                response.kind
            ));
        }
        relay_reply_packet(response.value)
    }

    /// Wrap a record in a session round trip, establishing the session with
    /// the first request as the XK handshake's payload.
    fn session_request(&mut self, request: &[u8]) -> Result<Vec<u8>, String> {
        let round_trip_id = random::<32>();
        let round_trip = record_pair(SESSION_ROUND_TRIP, &round_trip_id, request)?;
        // The session is retained across reply failures (a corrupt/replayed front packet must not force a re-handshake the reference never does); only a transport failure — where our sending nonce may have been consumed unseen — drops it, inside `session_round_trip`.
        self.session_round_trip(&round_trip, round_trip_id)
    }

    /// Complete one session round trip, reusing the established session if there is one.
    fn session_round_trip(
        &mut self,
        round_trip: &[u8],
        round_trip_id: [u8; 32],
    ) -> Result<Vec<u8>, String> {
        let plain = if self.session.is_none() {
            self.handshake(round_trip)?
        } else {
            let payload = {
                // Refresh before sealing: an expired offer deadline must fail without consuming the sending nonce the retained session still expects the peer to read next.
                self.refresh_offer_timeout()?;
                match self.send_packet(round_trip) {
                    Ok(payload) => payload,
                    Err(error) => {
                        // Sealing may have consumed the sending nonce before failing to wrap: the streams cannot be trusted to resync, so the session goes (mirroring the transport-error arm below).
                        self.session = None;
                        return Err(error);
                    }
                }
            };
            let reply = match self.transport.round_trip(&payload) {
                Ok(reply) => reply,
                Err(error) => {
                    // Our sending nonce may have been consumed unseen: the streams cannot be trusted to resync, so the session goes.
                    self.session = None;
                    return Err(error);
                }
            };
            let received = match self.receive_packet(&reply, &payload) {
                Ok(received) => received,
                Err(error) => {
                    if session_discarded(&error) {
                        self.session = None;
                    }
                    return Err(error);
                }
            };
            match received {
                ReceivedPacket::Plain(plain) => plain,
                ReceivedPacket::Reset => {
                    self.session = None;
                    self.handshake(round_trip)?
                }
            }
        };
        let response = decode_record(&plain)?;
        if response.kind != SESSION_ROUND_TRIP {
            return Err(format!(
                "psiphon broker: expected a session round trip, got {}",
                response.kind
            ));
        }
        let id = response
            .value
            .get(1)
            .and_then(Value::bytes)
            .ok_or_else(|| "psiphon broker: round trip has no ID".to_owned())?;
        if id != round_trip_id {
            return Err("psiphon broker: round trip ID mismatch".to_owned());
        }
        match take_field(response.value, 2) {
            Some(Value::Bytes(bytes)) => Ok(bytes),
            _ => Err("psiphon broker: round trip has no payload".to_owned()),
        }
    }

    fn handshake(&mut self, first_request: &[u8]) -> Result<Vec<u8>, String> {
        // One restart when the broker resets us mid-handshake (evicted between legs): the established path already repeats transparently on a verified reset, and a fresh session id makes the retry safe.
        for attempt in 0..2 {
            let broker_public = broker_curve25519(&self.broker.public_key)?;
            let session_id = random::<32>();
            let prologue = encode_prologue(&session_id);
            let params: snow::params::NoiseParams = NOISE_PARAMS
                .parse()
                .map_err(|error| format!("psiphon broker: noise parameters: {error}"))?;
            let mut noise = snow::Builder::new(params)
                .local_private_key(&self.static_secret)
                .map_err(|error| format!("psiphon broker: noise key: {error}"))?
                .remote_public_key(&broker_public)
                .map_err(|error| format!("psiphon broker: noise peer: {error}"))?
                .prologue(&prologue)
                .map_err(|error| format!("psiphon broker: noise prologue: {error}"))?
                .build_initiator()
                .map_err(|error| format!("psiphon broker: noise initiator: {error}"))?;
            let send_secret = derive(&self.root, CLIENT_SEND_CONTEXT)?;
            let receive_secret = derive(&self.root, CLIENT_RECEIVE_CONTEXT)?;
            let send = Aes256Gcm::new_from_slice(&send_secret)
                .map_err(|_| "psiphon broker: send key".to_owned())?;
            let receive = Aes256Gcm::new_from_slice(&receive_secret)
                .map_err(|_| "psiphon broker: receive key".to_owned())?;
            let mut buffer = vec![0u8; MAX_MESSAGE];
            let length = noise
                .write_message(&[], &mut buffer)
                .map_err(|error| format!("psiphon broker: noise e: {error}"))?;
            let first = wrap_session_packet(session_id, 0, &buffer[..length], &send)?;
            self.refresh_offer_timeout()?;
            let reply = self.transport.round_trip(&first)?;
            let packet = unwrap_session_packet(&reply, &receive, false)?;
            if packet.session_id != session_id || packet.nonce != 0 {
                return Err("psiphon broker: handshake session or nonce mismatch".to_owned());
            }
            if let Some(token) = &packet.reset_token {
                // A broker that evicted us after message one answers with a verified reset instead of the ee reply: classify it here (restart once) instead of feeding the token bytes to the handshake.
                if !valid_reset_session_token(&self.broker.public_key, token, &first) {
                    return Err("psiphon broker: unverified session reset".to_owned());
                }
                if attempt == 0 {
                    continue;
                }
                return Err("psiphon broker: session reset during handshake".to_owned());
            }
            let length = noise
                .read_message(&packet.payload, &mut buffer)
                .map_err(|error| format!("psiphon broker: noise ee: {error}"))?;
            if length != 0 {
                return Err("psiphon broker: unexpected handshake payload".to_owned());
            }
            // Sized like `send_packet`: the shared MAX_MESSAGE buffer cannot hold a near-maximum first request plus Noise overhead.
            let mut third_buffer = vec![0u8; first_request.len() + 1024];
            let length = noise
                .write_message(first_request, &mut third_buffer)
                .map_err(|error| format!("psiphon broker: noise s: {error}"))?;
            let third = wrap_session_packet(session_id, 0, &third_buffer[..length], &send)?;
            self.refresh_offer_timeout()?;
            let reply = self.transport.round_trip(&third)?;
            let transport = noise
                .into_transport_mode()
                .map_err(|error| format!("psiphon broker: noise transport: {error}"))?;
            self.session = Some(Session {
                id: session_id,
                send,
                receive,
                noise: transport,
            });
            let received = match self.receive_packet(&reply, &third) {
                Ok(received) => received,
                Err(error) => {
                    if session_discarded(&error) {
                        self.session = None;
                    }
                    return Err(error);
                }
            };
            match received {
                ReceivedPacket::Plain(plain) => return Ok(plain),
                ReceivedPacket::Reset if attempt == 0 => {
                    self.session = None;
                }
                ReceivedPacket::Reset => {
                    // A second verified reset is definitive: the broker discarded this session, so retaining it would send the next request into a dead session until some later reset or timeout clears it.
                    self.session = None;
                    return Err("psiphon broker: session reset during handshake".to_owned());
                }
            }
        }
        Err("psiphon broker: session reset during handshake".to_owned())
    }

    fn send_packet(&mut self, payload: &[u8]) -> Result<Vec<u8>, String> {
        let session = self
            .session
            .as_mut()
            .ok_or_else(|| "psiphon broker: no session".to_owned())?;
        let mut buffer = vec![0u8; payload.len() + 1024];
        let nonce = session.noise.sending_nonce();
        let length = session
            .noise
            .write_message(payload, &mut buffer)
            .map_err(|error| format!("psiphon broker: noise write: {error}"))?;
        wrap_session_packet(session.id, nonce, &buffer[..length], &session.send)
    }

    fn receive_packet(&mut self, reply: &[u8], sent: &[u8]) -> Result<ReceivedPacket, String> {
        let session = self
            .session
            .as_mut()
            .ok_or_else(|| "psiphon broker: no session".to_owned())?;
        let packet = unwrap_session_packet(reply, &session.receive, false)?;
        if packet.session_id != session.id {
            return Err("psiphon broker: session mismatch".to_owned());
        }
        if let Some(token) = &packet.reset_token {
            return if valid_reset_session_token(&self.broker.public_key, token, sent) {
                Ok(ReceivedPacket::Reset)
            } else {
                Err("psiphon broker: unverified session reset".to_owned())
            };
        }
        // Resync the receiver nonce from the authenticated packet header (the reference's SetNonce): a reply lost or corrupted in transit advanced the broker's sending nonce past ours, and a replayed packet (nonce behind ours) is refused instead of being opened twice.
        let expected = session.noise.receiving_nonce();
        if packet.nonce < expected {
            return Err("psiphon broker: replayed session packet".to_owned());
        }
        if packet.nonce > expected {
            session.noise.set_receiving_nonce(packet.nonce);
        }
        let mut plain = vec![0u8; packet.payload.len() + 1024];
        let length = session
            .noise
            .read_message(&packet.payload, &mut plain)
            .map_err(|error| format!("psiphon broker: noise read: {error}"))?;
        plain.truncate(length);
        Ok(ReceivedPacket::Plain(plain))
    }
}

/// Client metrics sent with every offer.
#[derive(Debug, Clone)]
pub(crate) struct Metrics {
    base_parameters: Value,
    protocol_version: u64,
    nat_type: u64,
    port_mapping_types: Vec<u64>,
}

impl Metrics {
    /// Build the metrics record for the current client.
    fn new(base_parameters: Value) -> Self {
        Self {
            base_parameters,
            protocol_version: LATEST_PROTOCOL_VERSION,
            nat_type: 0,
            port_mapping_types: Vec::new(),
        }
    }

    /// Build the metrics record from the identity the other Psiphon lanes use.
    pub(crate) fn from_identity(identity: &Identity<'_>) -> Self {
        Self::new(api_parameters(identity))
    }

    /// Record the locally discovered RFC 5780 NAT type.
    pub(crate) fn set_nat_type(&mut self, nat_type: u64) {
        self.nat_type = nat_type;
    }
}

fn api_parameters(identity: &Identity<'_>) -> Value {
    let session_id = hex_bytes(identity.session_id).unwrap_or_default();
    let mut fields = vec![
        (Value::UInt(5), Value::Bytes(session_id.clone())),
        (Value::UInt(14), Value::Bytes(session_id)),
        (
            Value::UInt(6),
            Value::Bytes(hex_bytes(identity.propagation).unwrap_or_default()),
        ),
        (
            Value::UInt(7),
            Value::Bytes(hex_bytes(identity.sponsor).unwrap_or_default()),
        ),
        (
            Value::UInt(8),
            Value::UInt(identity.version.parse().unwrap_or(0)),
        ),
        (Value::UInt(9), Value::Text(identity.platform.to_owned())),
        (Value::UInt(54), Value::Text("unknown".to_owned())),
    ];
    if !identity.client_features.is_empty() {
        fields.push((
            Value::UInt(10),
            Value::Array(
                identity
                    .client_features
                    .iter()
                    .map(|feature| Value::Text(feature.clone()))
                    .collect(),
            ),
        ));
    }
    if let Some(region) = identity.device_region {
        fields.push((Value::UInt(12), Value::Text(region.to_owned())));
    }
    if let Some(location) = identity.device_location {
        fields.push((Value::UInt(13), Value::Text(location.to_owned())));
    }
    if let Some(region) = identity.egress_region {
        fields.push((Value::UInt(43), Value::Text(region.to_owned())));
    }
    Value::Map(fields)
}

fn hex_bytes(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    for pair in text.as_bytes().as_chunks::<2>().0 {
        let high = hex_digit(pair[0])?;
        let low = hex_digit(pair[1])?;
        out.push((high << 4) | low);
    }
    Some(out)
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn client_offer_request(
    destination: &Destination,
    common_compartments: &[[u8; 32]],
    personal_compartments: &[[u8; 32]],
    sdp: &str,
    metrics: &Metrics,
    settings: &OfferSettings,
) -> Value {
    let mut metrics_fields = vec![
        (Value::UInt(1), metrics.base_parameters.clone()),
        (Value::UInt(2), Value::UInt(metrics.protocol_version)),
    ];
    if metrics.nat_type != 0 {
        metrics_fields.push((Value::UInt(3), Value::UInt(metrics.nat_type)));
    }
    if !metrics.port_mapping_types.is_empty() {
        metrics_fields.push((
            Value::UInt(4),
            Value::Array(
                metrics
                    .port_mapping_types
                    .iter()
                    .map(|kind| Value::UInt(*kind))
                    .collect(),
            ),
        ));
    }
    let metrics = Value::Map(metrics_fields);
    let common = Value::Array(
        common_compartments
            .iter()
            .map(|id| Value::Bytes(id.to_vec()))
            .collect(),
    );
    let mut fields = vec![(Value::UInt(1), metrics)];
    if !common_compartments.is_empty() {
        fields.push((Value::UInt(2), common));
    }
    if !personal_compartments.is_empty() {
        fields.push((
            Value::UInt(3),
            Value::Array(
                personal_compartments
                    .iter()
                    .map(|id| Value::Bytes(id.to_vec()))
                    .collect(),
            ),
        ));
    }
    if destination.network_protocol != 0 {
        fields.push((Value::UInt(10), Value::UInt(destination.network_protocol)));
    }
    // The reference always asks legacy proxies to randomize their DTLS handshake.
    fields.push((Value::UInt(7), Value::Bool(true)));
    if settings.use_media_streams {
        fields.push((Value::UInt(12), Value::Bool(true)));
    }
    if let Some(params) = settings.traffic_shaping.as_ref() {
        let mut shaped = Vec::new();
        for (key, value) in [
            (1, params.min_padded_messages),
            (2, params.max_padded_messages),
            (3, params.min_padding_size),
            (4, params.max_padding_size),
            (5, params.min_decoy_messages),
            (6, params.max_decoy_messages),
            (7, params.min_decoy_size),
            (8, params.max_decoy_size),
        ] {
            if value != 0 {
                shaped.push((Value::UInt(key), Value::UInt(value)));
            }
        }
        if params.decoy_message_probability != 0.0 {
            shaped.push((
                Value::UInt(9),
                Value::Float(params.decoy_message_probability),
            ));
        }
        fields.push((Value::UInt(8), Value::Map(shaped)));
    }
    fields.extend([
        (
            Value::UInt(4),
            Value::Map(vec![
                (Value::UInt(1), Value::UInt(1)),
                (Value::UInt(2), Value::Text(sdp.to_owned())),
            ]),
        ),
        (
            Value::UInt(5),
            Value::Array(vec![Value::UInt(1), Value::UInt(3), Value::UInt(4)]),
        ),
        (Value::UInt(6), Value::Bytes(settings.secret.to_vec())),
        (
            Value::UInt(9),
            Value::Bytes(destination.packed_server_entry.clone()),
        ),
        (Value::UInt(11), Value::Text(destination.address.clone())),
    ]);
    Value::Map(fields)
}

fn validate_offer_version(offer: &Offer, use_media_streams: bool) -> Result<(), String> {
    if offer.must_upgrade || offer.limited || offer.no_match {
        return Ok(());
    }
    if offer.protocol_version < 1
        || (use_media_streams && offer.protocol_version < 2)
        || offer.protocol_version > LATEST_PROTOCOL_VERSION
    {
        return Err(format!(
            "psiphon broker: unsupported protocol version {}",
            offer.protocol_version
        ));
    }
    if offer.connection_id.len() != 32 {
        return Err("psiphon broker: matched offer has no 32-byte connection ID".to_owned());
    }
    if offer.answer_sdp.is_empty() {
        return Err("psiphon broker: matched offer has no answer SDP".to_owned());
    }
    if offer.relay_packet_to_server.is_empty() {
        return Err("psiphon broker: matched offer has no relay packet".to_owned());
    }
    Ok(())
}

fn parse_offer(value: &Value) -> Offer {
    Offer {
        limited: value.get(1).and_then(Value::bool).unwrap_or(false),
        no_match: value.get(2).and_then(Value::bool).unwrap_or(false),
        connection_id: value
            .get(3)
            .and_then(Value::bytes)
            .map_or_default(<[u8]>::to_vec),
        protocol_version: value.get(4).and_then(Value::uint).unwrap_or(0),
        answer_sdp: value
            .get(5)
            .and_then(|sdp| sdp.get(2))
            .and_then(Value::text)
            .unwrap_or("")
            .to_owned(),
        relay_packet_to_server: value
            .get(6)
            .and_then(Value::bytes)
            .map_or_default(<[u8]>::to_vec),
        must_upgrade: value.get(7).and_then(Value::bool).unwrap_or(false),
    }
}

fn encode_prologue(session_id: &[u8; 32]) -> Vec<u8> {
    encode(&Value::Map(vec![
        (
            Value::UInt(1),
            Value::Text("psiphon-inproxy-session".to_owned()),
        ),
        (Value::UInt(2), Value::UInt(PROLOGUE_VERSION)),
        (Value::UInt(3), Value::Bytes(session_id.to_vec())),
    ]))
}

fn derive(root: &[u8; 32], context: &[u8]) -> Result<[u8; 32], String> {
    let mut key = [0u8; 32];
    Hkdf::<Sha256>::new(None, root)
        .expand(context, &mut key)
        .map_err(|_| "psiphon broker: HKDF".to_owned())?;
    Ok(key)
}

fn valid_reset_session_token(public_key: &str, token: &[u8], sent: &[u8]) -> bool {
    let Some(nonce) = token.get(..RESET_TOKEN_NONCE_SIZE) else {
        return false;
    };
    let Some(key) = ferrox_core::b64::decode(public_key.as_bytes()) else {
        return false;
    };
    let Ok(key) = <[u8; 32]>::try_from(key.as_slice()) else {
        return false;
    };
    let mut hasher = Sha256::new();
    hasher.update(RESET_TOKEN_NAME);
    hasher.update(nonce);
    hasher.update(sent);
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, &key)
        .verify(&hasher.finalize(), &token[RESET_TOKEN_NONCE_SIZE..])
        .is_ok()
}

fn broker_curve25519(public_key: &str) -> Result<[u8; 32], String> {
    let bytes = ferrox_core::b64::decode(public_key.as_bytes())
        .ok_or_else(|| "psiphon broker: public key is not base64".to_owned())?;
    let bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "psiphon broker: public key is not 32 bytes".to_owned())?;
    let point = CompressedEdwardsY(bytes)
        .decompress()
        .ok_or_else(|| "psiphon broker: public key is not Ed25519".to_owned())?;
    if point.is_identity() || point.is_small_order() {
        return Err("psiphon broker: public key is a small-order point".to_owned());
    }
    Ok(point.to_montgomery().to_bytes())
}

struct SessionPacket {
    session_id: [u8; 32],
    nonce: u64,
    payload: Vec<u8>,
    reset_token: Option<Vec<u8>>,
}

fn wrap_session_packet(
    session_id: [u8; 32],
    nonce: u64,
    payload: &[u8],
    key: &Aes256Gcm,
) -> Result<Vec<u8>, String> {
    if session_id
        .len()
        .checked_add(payload.len())
        .and_then(|total| total.checked_add(64))
        .is_none_or(|total| total > 0xffff)
    {
        return Err("psiphon broker: record is too long".to_owned());
    }
    // Direct encoding instead of building the Value tree (which copied the payload into a Bytes node): canonical map order for single-byte keys 1,2,3 is ascending, exactly as written here.
    let record = record_with(SESSION_PACKET, |out| {
        encode_head(5, if nonce != 0 { 3 } else { 2 }, out);
        encode_head(0, 1, out);
        encode_head(2, session_id.len() as u64, out);
        out.extend_from_slice(&session_id);
        if nonce != 0 {
            encode_head(0, 2, out);
            encode_head(0, nonce, out);
        }
        encode_head(0, 3, out);
        encode_head(2, payload.len() as u64, out);
        out.extend_from_slice(payload);
    })?;
    obfuscate(&record, key, true)
}

fn unwrap_session_packet(
    reply: &[u8],
    key: &Aes256Gcm,
    timestamped: bool,
) -> Result<SessionPacket, String> {
    let record = deobfuscate(reply, key, timestamped)?;
    let record = decode_record(&record)?;
    if record.kind != SESSION_PACKET {
        return Err("psiphon broker: expected a session packet".to_owned());
    }
    // Move each field's bytes out of the decoded map in one pass instead of borrowing then copying twice.
    let (mut id_field, mut nonce_field, mut payload_field, mut reset_field) =
        (None, None, None, None);
    if let Value::Map(entries) = record.value {
        for (key, value) in entries {
            match (key, value) {
                (Value::UInt(1), value) => id_field = Some(value),
                (Value::UInt(2), value) => nonce_field = Some(value),
                (Value::UInt(3), value) => payload_field = Some(value),
                (Value::UInt(4), value) => reset_field = Some(value),
                _ => {}
            }
        }
    }
    let session_id_bytes = match id_field {
        Some(Value::Bytes(bytes)) => bytes,
        _ => return Err("psiphon broker: session packet has no ID".to_owned()),
    };
    let session_id: [u8; 32] = session_id_bytes
        .try_into()
        .map_err(|_| "psiphon broker: session ID is not 32 bytes".to_owned())?;
    let reset_token = match reset_field {
        Some(Value::Bytes(bytes)) => Some(bytes),
        _ => None,
    };
    let payload = match payload_field {
        Some(Value::Bytes(bytes)) => bytes,
        _ if reset_token.is_some() => Vec::new(),
        _ => return Err("psiphon broker: session packet has no payload".to_owned()),
    };
    Ok(SessionPacket {
        session_id,
        nonce: match nonce_field {
            Some(Value::UInt(number)) => number,
            _ => 0,
        },
        payload,
        reset_token,
    })
}

/// Seal one broker record, padding it with the replayable shape draw.
fn obfuscate(record: &[u8], key: &Aes256Gcm, timestamped: bool) -> Result<Vec<u8>, String> {
    let nonce = random::<12>();
    let mut plain = Vec::with_capacity(record.len() + MAX_PADDING + 16);
    if timestamped {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| "psiphon broker: clock".to_owned())?
            .as_secs()
            .cast_signed();
        put_varint(&mut plain, timestamp);
    }
    let padding = usize::from(u16::from_be_bytes(dial_random::<2>())) % (MAX_PADDING + 1);
    put_uvarint(&mut plain, padding as u64);
    plain.resize(plain.len() + padding, 0);
    plain.extend_from_slice(record);
    // Seal in place: the encrypt() form allocates a second copy of every record only to copy it again into the output.
    {
        use aes_gcm::aead::AeadInOut as _;
        key.encrypt_in_place(
            &Nonce::try_from(&nonce[..]).map_err(|_| "psiphon broker: nonce".to_owned())?,
            b"",
            aes_gcm::aead::InOutBuf::from(&mut plain[..]),
        )
        .map_err(|_| "psiphon broker: encrypt".to_owned())?;
    }
    let mut out = Vec::with_capacity(nonce.len() + plain.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&plain);
    Ok(out)
}

fn deobfuscate(reply: &[u8], key: &Aes256Gcm, timestamped: bool) -> Result<Vec<u8>, String> {
    if reply.len() < 12 {
        return Err("psiphon broker: obfuscated packet is too short".to_owned());
    }
    let (nonce, sealed) = reply.split_at(12);
    let mut plain = key
        .decrypt(
            &Nonce::try_from(nonce).map_err(|_| "psiphon broker: nonce".to_owned())?,
            sealed,
        )
        .map_err(|_| "psiphon broker: decrypt".to_owned())?;
    let after_timestamp = if timestamped {
        get_varint(&plain)
            .map(|(_, rest)| rest)
            .ok_or_else(|| "psiphon broker: timestamp".to_owned())?
    } else {
        plain.as_slice()
    };
    let (padding, after_padding) =
        get_uvarint(after_timestamp).ok_or_else(|| "psiphon broker: padding".to_owned())?;
    let padding = usize::try_from(padding).map_err(|_| "psiphon broker: padding".to_owned())?;
    if padding > after_padding.len() {
        return Err("psiphon broker: padding".to_owned());
    }
    let start = plain.len() - after_padding.len() + padding;
    plain.drain(..start);
    Ok(plain)
}

fn record(kind: u8, payload: &Value) -> Result<Vec<u8>, String> {
    record_with(kind, |out| encode_into(payload, out))
}

/// The two-field integer-key map records the relay writes, built without a value tree or a second copy of either field.
fn record_pair(kind: u8, first: &[u8], second: &[u8]) -> Result<Vec<u8>, String> {
    // Refuse before building: the record cap is judged on the sum, not after allocating the output.
    if first
        .len()
        .checked_add(second.len())
        .and_then(|total| total.checked_add(64))
        .is_none_or(|total| total > 0xffff)
    {
        return Err("psiphon broker: record is too long".to_owned());
    }
    record_with(kind, |out| {
        encode_head(5, 2, out);
        encode_head(0, 1, out);
        encode_head(2, first.len() as u64, out);
        out.extend_from_slice(first);
        encode_head(0, 2, out);
        encode_head(2, second.len() as u64, out);
        out.extend_from_slice(second);
    })
}

fn record_with(kind: u8, write: impl FnOnce(&mut Vec<u8>)) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(512);
    out.push(RECORD_VERSION);
    out.push(kind);
    let length_at = out.len();
    out.resize(length_at + 10, 0);
    write(&mut out);
    let length = out.len() - length_at - 10;
    if length > 0xffff {
        return Err("psiphon broker: record is too long".to_owned());
    }
    // The length is at most three octets, so its window is the stack the record already holds.
    let mut length_bytes = [0u8; 10];
    let length_len = put_uvarint_into(&mut length_bytes, length as u64);
    out[length_at..length_at + length_len].copy_from_slice(&length_bytes[..length_len]);
    out.drain(length_at + length_len..length_at + 10);
    Ok(out)
}

fn take_field(value: Value, key: u64) -> Option<Value> {
    let Value::Map(entries) = value else {
        return None;
    };
    entries
        .into_iter()
        .find_map(|(entry_key, value)| match entry_key {
            Value::UInt(number) if number == key => Some(value),
            _ => None,
        })
}

fn relay_reply_packet(value: Value) -> Result<Vec<u8>, String> {
    if !matches!(&value, Value::Map(_)) {
        return Err("psiphon broker: relayed packet response is not a map".to_owned());
    }
    match take_field(value, 1) {
        None => Ok(Vec::new()),
        Some(Value::Bytes(bytes)) => Ok(bytes),
        Some(_) => Err("psiphon broker: relayed packet response field 1 is not bytes".to_owned()),
    }
}

fn decode_record(payload: &[u8]) -> Result<Record, String> {
    if payload.len() < 3 || payload[0] != RECORD_VERSION {
        return Err("psiphon broker: bad record preamble".to_owned());
    }
    let (length, rest) =
        get_uvarint(&payload[2..]).ok_or_else(|| "psiphon broker: bad record length".to_owned())?;
    let length =
        usize::try_from(length).map_err(|_| "psiphon broker: bad record length".to_owned())?;
    if rest.len() != length {
        return Err("psiphon broker: record length mismatch".to_owned());
    }
    let (value, consumed) = decode(rest).ok_or_else(|| "psiphon broker: bad CBOR".to_owned())?;
    if consumed != rest.len() {
        return Err("psiphon broker: trailing CBOR".to_owned());
    }
    Ok(Record {
        kind: payload[1],
        value,
    })
}

fn put_uvarint(out: &mut Vec<u8>, value: u64) {
    let mut bytes = [0u8; 10];
    let len = put_uvarint_into(&mut bytes, value);
    out.extend_from_slice(&bytes[..len]);
}

fn put_uvarint_into(out: &mut [u8], value: u64) -> usize {
    if value < 0x80 {
        out[0] = value as u8;
        return 1;
    }
    if value < 0x4000 {
        out[0] = value as u8 | 0x80;
        out[1] = (value >> 7) as u8;
        return 2;
    }
    put_uvarint_into_long(out, value)
}

fn put_uvarint_into_long(out: &mut [u8], mut value: u64) -> usize {
    let mut at = 0;
    while value >= 0x80 {
        out[at] = (value as u8) | 0x80;
        value >>= 7;
        at += 1;
    }
    out[at] = value as u8;
    at + 1
}

fn get_uvarint(bytes: &[u8]) -> Option<(u64, &[u8])> {
    // A varint ending inside eight octets is one load: the first clear high bit ends it, and three shift-masks fold the seven-bit fields; nine or ten octets fall to the byte loop.
    if let Some(chunk) = bytes.first_chunk::<8>() {
        let word = u64::from_le_bytes(*chunk);
        let stop = !word & 0x8080_8080_8080_8080;
        if stop != 0 {
            let take = (stop.trailing_zeros() / 8) as usize + 1;
            let mut value = word & 0x7f7f_7f7f_7f7f_7f7f;
            value = (value & 0x007f_007f_007f_007f) | ((value & 0x7f00_7f00_7f00_7f00) >> 1);
            value = (value & 0x0000_3fff_0000_3fff) | ((value & 0x3fff_0000_3fff_0000) >> 2);
            value = (value & 0x0000_0000_0fff_ffff) | ((value & 0x0fff_ffff_0000_0000) >> 4);
            if take < 8 {
                value &= (1u64 << (7 * take)) - 1;
            }
            return Some((value, &bytes[take..]));
        }
    }
    let mut value = 0u64;
    let mut shift = 0;
    for (index, byte) in bytes.iter().enumerate() {
        if shift >= 64 {
            return None;
        }
        let payload = byte & 0x7f;
        if shift == 63 && payload > 1 {
            return None;
        }
        value |= u64::from(payload) << shift;
        if byte & 0x80 == 0 {
            return Some((value, &bytes[index + 1..]));
        }
        shift += 7;
    }
    None
}

fn put_varint(out: &mut Vec<u8>, value: i64) {
    let zigzag = ((value << 1) ^ (value >> 63)) as u64;
    put_uvarint(out, zigzag);
}

fn get_varint(bytes: &[u8]) -> Option<(i64, &[u8])> {
    let (zigzag, rest) = get_uvarint(bytes)?;
    let value = (zigzag >> 1).cast_signed() ^ -(zigzag & 1).cast_signed();
    Some((value, rest))
}

pub(crate) fn encode(value: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    encode_into(value, &mut out);
    out
}

fn encode_into(value: &Value, out: &mut Vec<u8>) {
    match value {
        Value::UInt(number) => encode_head(0, *number, out),
        Value::Int(number) if *number >= 0 => encode_head(0, *number as u64, out),
        Value::Int(number) => encode_head(1, (-1 - *number).cast_unsigned(), out),
        Value::Bytes(bytes) => {
            encode_head(2, bytes.len() as u64, out);
            out.extend_from_slice(bytes);
        }
        Value::Text(text) => {
            encode_head(3, text.len() as u64, out);
            out.extend_from_slice(text.as_bytes());
        }
        Value::Array(items) => {
            encode_head(4, items.len() as u64, out);
            for item in items {
                encode_into(item, out);
            }
        }
        Value::Map(entries) => {
            // One scratch and one offset table replace two buffers per pair; canonical order is the key's own encoding, shorter first then byte order.
            let mut scratch = Vec::new();
            let mut ranges: Vec<(usize, usize, usize)> = Vec::with_capacity(entries.len());
            for (key, value) in entries {
                let start = scratch.len();
                encode_into(key, &mut scratch);
                let middle = scratch.len();
                encode_into(value, &mut scratch);
                ranges.push((start, middle, scratch.len()));
            }
            ranges.sort_by(|left, right| {
                scratch[left.0..left.1]
                    .len()
                    .cmp(&scratch[right.0..right.1].len())
                    .then_with(|| scratch[left.0..left.1].cmp(&scratch[right.0..right.1]))
            });
            encode_head(5, ranges.len() as u64, out);
            for (start, middle, end) in ranges {
                out.extend_from_slice(&scratch[start..middle]);
                out.extend_from_slice(&scratch[middle..end]);
            }
        }
        Value::Bool(false) => out.push(0xf4),
        Value::Bool(true) => out.push(0xf5),
        Value::Null => out.push(0xf6),
        Value::Float(number) => {
            out.push(0xfb);
            out.extend_from_slice(&number.to_bits().to_be_bytes());
        }
    }
}

fn encode_head(major: u8, value: u64, out: &mut Vec<u8>) {
    if value < 24 {
        out.push((major << 5) | value as u8);
    } else if value <= 0xff {
        out.push((major << 5) | 0x18);
        out.push(value as u8);
    } else if value <= 0xffff {
        out.push((major << 5) | 0x19);
        out.extend_from_slice(&(value as u16).to_be_bytes());
    } else if value <= 0xffff_ffff {
        out.push((major << 5) | 0x1a);
        out.extend_from_slice(&(value as u32).to_be_bytes());
    } else {
        out.push((major << 5) | 0x1b);
        out.extend_from_slice(&value.to_be_bytes());
    }
}

pub(crate) fn decode(bytes: &[u8]) -> Option<(Value, usize)> {
    // Node budget: one Value per input byte is a ~32x amplification an authenticated-but-hostile origin can spend before the result is even inspected. Legitimate tactics/broker documents hold thousands of entries, not millions.
    decode_depth(bytes, 0, &mut 262_144)
}

fn decode_depth(bytes: &[u8], depth: usize, budget: &mut usize) -> Option<(Value, usize)> {
    if depth > 32 || *budget == 0 {
        return None;
    }
    *budget -= 1;
    let (&head, rest) = bytes.split_first()?;
    let major = head >> 5;
    let additional = head & 0x1f;
    let (argument, mut used) = match additional {
        0..=23 => (u64::from(additional), 0),
        24 => (u64::from(*rest.first()?), 1),
        25 => {
            let value = u16::from_be_bytes(rest.get(..2)?.try_into().ok()?);
            (u64::from(value), 2)
        }
        26 => {
            let value = u32::from_be_bytes(rest.get(..4)?.try_into().ok()?);
            (u64::from(value), 4)
        }
        27 => (u64::from_be_bytes(rest.get(..8)?.try_into().ok()?), 8),
        _ => return None,
    };
    used += 1;
    match major {
        0 => Some((Value::UInt(argument), used)),
        1 => Some((Value::Int(-1 - i64::try_from(argument).ok()?), used)),
        2 | 3 => {
            let length = usize::try_from(argument).ok()?;
            let start = used;
            let end = start.checked_add(length)?;
            let data = bytes.get(start..end)?;
            used = end;
            if major == 2 {
                Some((Value::Bytes(data.to_vec()), used))
            } else {
                Some((Value::Text(String::from_utf8(data.to_vec()).ok()?), used))
            }
        }
        4 => {
            let length = usize::try_from(argument).ok()?;
            let remaining = bytes.len().saturating_sub(used);
            if length > remaining {
                return None;
            }
            let mut items = Vec::new();
            for _ in 0..length {
                let (item, consumed) = decode_depth(bytes.get(used..)?, depth + 1, budget)?;
                items.push(item);
                used += consumed;
            }
            Some((Value::Array(items), used))
        }
        5 => {
            let length = usize::try_from(argument).ok()?;
            let remaining = bytes.len().saturating_sub(used);
            if length > remaining / 2 {
                return None;
            }
            let mut entries = Vec::new();
            for _ in 0..length {
                let (key, key_len) = decode_depth(bytes.get(used..)?, depth + 1, budget)?;
                used += key_len;
                let (value, value_len) = decode_depth(bytes.get(used..)?, depth + 1, budget)?;
                used += value_len;
                entries.push((key, value));
            }
            Some((Value::Map(entries), used))
        }
        7 => match additional {
            20 => Some((Value::Bool(false), used)),
            21 => Some((Value::Bool(true), used)),
            22 => Some((Value::Null, used)),
            27 => {
                let bits = argument;
                Some((Value::Float(f64::from_bits(bits)), used))
            }
            _ => None,
        },
        _ => None,
    }
}

/// Decode an SSH global request body into the packet the broker must relay.
pub(crate) fn relay_request_packet(payload: &[u8]) -> Result<Vec<u8>, String> {
    let (value, consumed) =
        decode(payload).ok_or_else(|| "psiphon broker: relay request is not CBOR".to_owned())?;
    if consumed != payload.len() {
        return Err("psiphon broker: relay request has trailing CBOR".to_owned());
    }
    let Value::Map(entries) = value else {
        return Err("psiphon broker: relay request is not a map".to_owned());
    };
    for (key, value) in entries {
        if key == Value::UInt(1) {
            return match value {
                Value::Bytes(bytes) => Ok(bytes),
                _ => Err("psiphon broker: relay request field 1 is not bytes".to_owned()),
            };
        }
    }
    Ok(Vec::new())
}

/// Encode the SSH success payload that carries the broker's next packet.
pub(crate) fn relay_response(packet: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(packet.len() + 8);
    if packet.is_empty() {
        encode_head(5, 0, &mut out);
        return out;
    }
    encode_head(5, 1, &mut out);
    encode_head(0, 1, &mut out);
    encode_head(2, packet.len() as u64, &mut out);
    out.extend_from_slice(packet);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    fn sample_destination() -> Destination {
        Destination {
            address: "192.0.2.1:443".to_owned(),
            network_protocol: 0,
            protocol: "INPROXY-WEBRTC-OSSH",
            packed_server_entry: vec![0xa0],
        }
    }

    #[test]
    fn a_fronted_meek_destination_uses_the_fronted_port() {
        let entry = |capability: &str, port: u16| {
            crate::json::parse(&format!(
                r#"{{"capabilities":["{capability}"],"inproxyMeekPort":{port},"signature":"sig"}}"#
            ))
            .expect("entry")
        };
        assert_eq!(
            destination(
                &entry("INPROXY-WEBRTC-FRONTED-MEEK-OSSH", 8443),
                "fronted.example",
                false,
                &[],
            )
            .expect("fronted destination")
            .address,
            "fronted.example:443"
        );
        assert_eq!(
            destination(
                &entry("INPROXY-WEBRTC-FRONTED-MEEK-HTTP-OSSH", 8443),
                "plain.example",
                false,
                &[],
            )
            .expect("fronted http destination")
            .address,
            "plain.example:80"
        );
        assert_eq!(
            destination(
                &entry("INPROXY-WEBRTC-UNFRONTED-MEEK-OSSH", 8443),
                "unfronted.example",
                false,
                &[],
            )
            .expect("unfronted destination")
            .address,
            "unfronted.example:8443"
        );
    }

    #[test]
    fn canonical_maps_order_keys_by_encoded_length() {
        let value = Value::Map(vec![
            (Value::UInt(24), Value::UInt(1)),
            (Value::UInt(1), Value::UInt(2)),
            (Value::Text("aa".to_owned()), Value::UInt(3)),
        ]);
        assert_eq!(
            encode(&value),
            vec![0xa3, 0x01, 0x02, 0x18, 0x18, 0x01, 0x62, 0x61, 0x61, 0x03,]
        );
    }

    /// A flat array header claiming a million tiny items decodes to nothing past the node budget instead of materialising a Value per input byte.
    #[test]
    fn a_cbor_array_past_the_node_budget_is_refused() {
        let mut huge = vec![0x9a, 0x00, 0x04, 0x93, 0xe0];
        huge.resize(5 + 300_000, 0x00);
        assert_eq!(decode(&huge), None);
        let mut fits = vec![0x9a, 0x00, 0x00, 0x03, 0xe8];
        fits.resize(5 + 1_000, 0x00);
        assert!(decode(&fits).is_some(), "a thousand items still decode");
    }

    #[test]
    fn a_negative_integer_wider_than_i64_is_rejected() {
        let mut too_wide = vec![0x3b];
        too_wide.extend_from_slice(&u64::MAX.to_be_bytes());
        assert_eq!(decode(&too_wide), None);
        let mut minimum = vec![0x3b];
        minimum.extend_from_slice(&(i64::MAX as u64).to_be_bytes());
        assert_eq!(decode(&minimum), Some((Value::Int(i64::MIN), 9)));
    }

    /// The reference decode the one-load read is measured against: the byte loop the encoder was
    /// written beside, kept here so the pair answers on the same bytes.
    fn reference_uvarint(bytes: &[u8]) -> Option<(u64, usize)> {
        let mut value = 0u64;
        let mut shift = 0;
        for (index, byte) in bytes.iter().enumerate() {
            if shift >= 64 {
                return None;
            }
            value |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Some((value, index + 1));
            }
            shift += 7;
        }
        None
    }

    #[test]
    fn every_uvarint_width_decodes_like_the_byte_loop() {
        let mut values = vec![
            0u64,
            1,
            127,
            128,
            300,
            0x3fff,
            0x4000,
            0xffff_ffff,
            u64::MAX,
        ];
        for shift in 0..64 {
            values.push(1u64 << shift);
            values.push((1u64 << shift) - 1);
        }
        for value in values {
            let mut out = Vec::new();
            put_uvarint(&mut out, value);
            assert_eq!(
                get_uvarint(&out),
                reference_uvarint(&out).map(|(seen, used)| (seen, &out[used..])),
                "{value:#x} decodes to the loop's value and length"
            );
            assert_eq!(get_uvarint(&out).map(|(seen, _)| seen), Some(value));
        }
        // Nine and ten octets are past the one-load window; the loop is the same answer there.
        for value in [u64::MAX, u64::MAX / 3, 1 << 63, 1 << 56] {
            let mut out = Vec::new();
            put_uvarint(&mut out, value);
            assert!(out.len() >= 9, "{value:#x} is a wide varint");
            assert_eq!(get_uvarint(&out).map(|(seen, _)| seen), Some(value));
        }
        // A terminator past the tenth octet needs more than a u64, so both frames refuse it.
        let mut over = vec![0x80u8; 10];
        over.push(0);
        assert_eq!(get_uvarint(&over).map(|(seen, _)| seen), None);
        assert_eq!(reference_uvarint(&over).map(|(seen, _)| seen), None);
        let mut overflowing = vec![0xffu8; 9];
        overflowing.push(0x02);
        assert_eq!(
            get_uvarint(&overflowing).map(|(seen, _)| seen),
            None,
            "only one bit fits in the tenth octet"
        );
        let mut maximum = vec![0xffu8; 9];
        maximum.push(0x01);
        assert_eq!(get_uvarint(&maximum).map(|(seen, _)| seen), Some(u64::MAX));
        // Every byte value at a one-, two- and seven-octet terminator, against the loop.
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        for _ in 0..20_000 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let len = usize::try_from(state % 12).expect("a length below twelve");
            let mut bytes = Vec::with_capacity(len);
            for _ in 0..len {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                bytes.push(match state % 5 {
                    0 => 0x00,
                    1 => 0x01,
                    2 => 0x7f,
                    3 => 0x80,
                    _ => 0xff,
                });
            }
            assert_eq!(
                get_uvarint(&bytes),
                reference_uvarint(&bytes).map(|(seen, used)| (seen, &bytes[used..])),
                "{bytes:02x?}"
            );
        }
    }

    /// A map wide enough to show the per-pair form's two buffers per entry, mixing key kinds so
    /// the canonical order has length ties to break.
    fn wide_map() -> Value {
        let mut entries = Vec::new();
        for index in 0u64..64 {
            let key = match index % 4 {
                0 => Value::UInt(index),
                1 => Value::Text(format!("k{index:02}")),
                2 => Value::Bytes(vec![u8::try_from(index).expect("below 64"); 3]),
                _ => Value::UInt(u64::MAX - index),
            };
            entries.push((key, Value::UInt(index)));
        }
        Value::Map(entries)
    }

    /// The per-pair encoder the scratch replaced, kept as this run's other frame: the same map
    /// through the old shape, so both allocation counts come from one run.
    fn encode_per_pair(value: &Value) -> Vec<u8> {
        let Value::Map(entries) = value else {
            unreachable!("the frame is a map");
        };
        let mut encoded: Vec<(Vec<u8>, Vec<u8>)> = entries
            .iter()
            .map(|(key, item)| {
                let mut key_bytes = Vec::new();
                encode_into(key, &mut key_bytes);
                let mut value_bytes = Vec::new();
                encode_into(item, &mut value_bytes);
                (key_bytes, value_bytes)
            })
            .collect();
        encoded.sort_by(|left, right| {
            left.0
                .len()
                .cmp(&right.0.len())
                .then_with(|| left.0.cmp(&right.0))
        });
        let mut out = Vec::new();
        encode_head(5, encoded.len() as u64, &mut out);
        for (key, item) in encoded {
            out.extend_from_slice(&key);
            out.extend_from_slice(&item);
        }
        out
    }

    /// Canonical order is the key's own encoding, and the encoder's pair buffers are a bounded
    /// table now: a map allocates fewer buffers than it has pairs, where the per-pair form took two.
    #[test]
    fn a_map_encodes_through_one_scratch() {
        let value = wide_map();
        let entries = match &value {
            Value::Map(entries) => entries.len(),
            _ => unreachable!("the case is a map"),
        };
        assert_eq!(
            encode(&value),
            encode_per_pair(&value),
            "the canonical bytes are the per-pair ones"
        );
        let (_, counts) = ferrox_core::alloc_count::measure(|| encode(&value));
        assert!(
            counts.allocs < entries,
            "a {entries}-pair map in {} allocations",
            counts.allocs
        );
    }

    /// The frame the scratch replaced: the same map, two buffers per pair, measured beside it.
    #[test]
    fn the_per_pair_encoder_costs_two_buffers_a_pair() {
        let value = wide_map();
        let entries = match &value {
            Value::Map(entries) => entries.len(),
            _ => unreachable!("the case is a map"),
        };
        let (_, counts) = ferrox_core::alloc_count::measure(|| encode_per_pair(&value));
        assert!(
            counts.allocs >= 2 * entries,
            "the per-pair form bought {} buffers for {entries} pairs",
            counts.allocs
        );
    }

    /// The length-buffer record the stack window replaced, kept as this run's other frame.
    fn record_per_length_buffer(kind: u8, payload: &Value) -> Result<Vec<u8>, String> {
        let mut out = Vec::with_capacity(512);
        out.push(RECORD_VERSION);
        out.push(kind);
        let length_at = out.len();
        out.resize(length_at + 10, 0);
        encode_into(payload, &mut out);
        let length = out.len() - length_at - 10;
        if length > 0xffff {
            return Err("psiphon broker: record is too long".to_owned());
        }
        let mut length_buffer = Vec::new();
        let mut value = length as u64;
        while value >= 0x80 {
            length_buffer.push((value as u8) | 0x80);
            value >>= 7;
        }
        length_buffer.push(value as u8);
        out[length_at..length_at + length_buffer.len()].copy_from_slice(&length_buffer);
        out.drain(length_at + length_buffer.len()..length_at + 10);
        Ok(out)
    }

    /// A record's length lives in the stack window it already reserved, not in a heap `Vec` built
    /// for a varint of at most three octets.
    #[test]
    fn a_record_writes_its_length_without_a_buffer() {
        let body = Value::Bytes(vec![0u8; 4096]);
        let (bytes, counts) = ferrox_core::alloc_count::measure(|| {
            record(CLIENT_OFFER_REQUEST, &body).expect("a record")
        });
        assert!(bytes.len() > 4096);
        assert!(
            counts.allocs <= 2,
            "the record and its one growth, not a length buffer: {}",
            counts.allocs
        );
    }

    /// The frame the stack window replaced: the same record through a heap length buffer, measured
    /// beside the stack one, and both written to the same bytes.
    #[test]
    fn the_length_buffer_costs_an_extra_allocation() {
        let body = Value::Bytes(vec![0u8; 4096]);
        let (old_bytes, old) = ferrox_core::alloc_count::measure(|| {
            record_per_length_buffer(CLIENT_OFFER_REQUEST, &body).expect("a record")
        });
        let (new_bytes, new) = ferrox_core::alloc_count::measure(|| {
            record(CLIENT_OFFER_REQUEST, &body).expect("a record")
        });
        assert_eq!(new_bytes, old_bytes, "the record is the same bytes");
        assert!(
            old.allocs > new.allocs,
            "a heap length buffer bought {} allocations over {}",
            old.allocs,
            new.allocs
        );
    }

    #[test]
    fn a_relayed_packet_request_carries_its_connection_and_bytes() {
        let request = Value::Map(vec![
            (Value::UInt(1), Value::Bytes(vec![2; 32])),
            (Value::UInt(2), Value::Bytes(vec![3; 4])),
        ]);
        let encoded = record(CLIENT_RELAYED_PACKET_REQUEST, &request).expect("record");
        let decoded = decode_record(&encoded).expect("record");
        assert_eq!(decoded.kind, CLIENT_RELAYED_PACKET_REQUEST);
        assert_eq!(
            decoded.value.get(1).and_then(Value::bytes),
            Some(&[2u8; 32][..])
        );
        assert_eq!(
            decoded.value.get(2).and_then(Value::bytes),
            Some(&[3u8; 4][..])
        );
    }

    #[test]
    fn a_pair_record_is_the_value_record_it_replaces() {
        for (first, second) in [
            (&b""[..], &b""[..]),
            (&b"connection"[..], &b"packet"[..]),
            (&[7u8; 255][..], &[9u8; 512][..]),
        ] {
            let expected = record(
                CLIENT_RELAYED_PACKET_REQUEST,
                &Value::Map(vec![
                    (Value::UInt(1), Value::Bytes(first.to_vec())),
                    (Value::UInt(2), Value::Bytes(second.to_vec())),
                ]),
            )
            .expect("record");
            assert_eq!(
                record_pair(CLIENT_RELAYED_PACKET_REQUEST, first, second).expect("record"),
                expected
            );
        }
    }

    #[test]
    fn records_round_trip_the_type_and_body() {
        let body = Value::Map(vec![
            (Value::UInt(1), Value::Bytes(vec![1; 32])),
            (Value::UInt(2), Value::Text("value".to_owned())),
        ]);
        let bytes = record(CLIENT_OFFER_REQUEST, &body).unwrap();
        let decoded = decode_record(&bytes).unwrap();
        assert_eq!(decoded.kind, CLIENT_OFFER_REQUEST);
        assert_eq!(decoded.value, body);
    }

    #[test]
    fn a_record_whose_length_disagrees_with_its_preamble_is_rejected() {
        let bytes = record(SESSION_PACKET, &Value::Null).unwrap();
        assert!(decode_record(&bytes[..bytes.len() - 1]).is_err());
        let mut wrong = bytes.clone();
        wrong[1] = 0xff;
        assert_eq!(decode_record(&wrong).unwrap().kind, 0xff);
    }

    #[test]
    fn varints_match_go_zigzag_and_uvarint() {
        assert_eq!(
            encode(&Value::UInt(0xffff_ffff)),
            vec![0x1a, 0xff, 0xff, 0xff, 0xff]
        );
        let mut out = Vec::new();
        put_varint(&mut out, 1_700_000_000);
        assert_eq!(get_varint(&out).unwrap().0, 1_700_000_000);
        put_varint(&mut out, 0);
        assert_eq!(get_varint(&[0]).unwrap().0, 0);
        let mut out = Vec::new();
        put_uvarint(&mut out, 300);
        assert_eq!(out, vec![0xac, 0x02]);
        assert_eq!(get_uvarint(&out).unwrap().0, 300);
    }

    #[test]
    fn obfuscation_hides_the_record_and_recovers_it() {
        let root = [7u8; 32];
        let key = Aes256Gcm::new_from_slice(&derive(&root, CLIENT_SEND_CONTEXT).unwrap()).unwrap();
        let receive =
            Aes256Gcm::new_from_slice(&derive(&root, CLIENT_RECEIVE_CONTEXT).unwrap()).unwrap();
        let record = record(SESSION_PACKET, &Value::Text("payload".to_owned())).unwrap();
        let sealed = obfuscate(&record, &key, true).unwrap();
        assert_ne!(sealed, record);
        assert_eq!(deobfuscate(&sealed, &key, true).unwrap(), record);
        assert!(deobfuscate(&sealed, &receive, true).is_err());
        let mut corrupted = sealed.clone();
        if let Some(byte) = corrupted.last_mut() {
            *byte ^= 1;
        }
        assert!(deobfuscate(&corrupted, &key, true).is_err());
    }

    #[test]
    fn an_ed25519_key_converts_to_its_montgomery_form() {
        let secret = [3u8; 32];
        let edwards = curve25519_dalek::edwards::EdwardsPoint::mul_base(
            &curve25519_dalek::scalar::Scalar::from_bytes_mod_order(secret),
        );
        let montgomery = edwards.to_montgomery().to_bytes();
        assert_eq!(
            broker_curve25519(&ferrox_core::b64::encode(&edwards.compress().to_bytes())).unwrap(),
            montgomery
        );
    }

    #[test]
    fn offer_request_names_the_destination_and_compartments() {
        let metrics = Metrics::new(Value::Map(vec![(
            Value::UInt(6),
            Value::Text("PROP".to_owned()),
        )]));
        let request = client_offer_request(
            &sample_destination(),
            &[[9u8; 32]],
            &[[8u8; 32]],
            "v=0\r\n",
            &metrics,
            &OfferSettings {
                secret: [4u8; 32],
                traffic_shaping: None,
                use_media_streams: false,
            },
        );
        assert_eq!(request.get(1).unwrap().get(2).unwrap().uint(), Some(2));
        assert_eq!(
            request.get(4).unwrap().get(2).unwrap().text(),
            Some("v=0\r\n")
        );
        assert_eq!(request.get(9).unwrap().bytes(), Some(&[0xa0][..]));
        assert_eq!(request.get(11).unwrap().text(), Some("192.0.2.1:443"));
        let Value::Array(common) = request.get(2).unwrap() else {
            panic!("common compartments");
        };
        assert_eq!(common[0].bytes(), Some(&[9u8; 32][..]));
        let Value::Array(personal) = request.get(3).unwrap() else {
            panic!("personal compartments");
        };
        assert_eq!(personal[0].bytes(), Some(&[8u8; 32][..]));
    }

    #[test]
    fn an_offer_carries_the_traffic_shaping_parameters() {
        let metrics = Metrics::new(Value::Map(Vec::new()));
        let parameters = TrafficShapingParameters {
            min_padded_messages: 1,
            max_padded_messages: 2,
            min_padding_size: 3,
            max_padding_size: 4,
            min_decoy_messages: 5,
            max_decoy_messages: 6,
            min_decoy_size: 7,
            max_decoy_size: 8,
            decoy_message_probability: 0.25,
        };
        let request = client_offer_request(
            &sample_destination(),
            &[[9u8; 32]],
            &[],
            "v=0\r\n",
            &metrics,
            &OfferSettings {
                secret: [4u8; 32],
                traffic_shaping: Some(parameters),
                use_media_streams: true,
            },
        );
        assert_eq!(request.get(7).and_then(Value::bool), Some(true));
        assert_eq!(request.get(12).and_then(Value::bool), Some(true));
        let shaped = request.get(8).expect("shaping parameters");
        assert_eq!(shaped.get(1).and_then(Value::uint), Some(1));
        assert_eq!(shaped.get(2).and_then(Value::uint), Some(2));
        assert_eq!(shaped.get(3).and_then(Value::uint), Some(3));
        assert_eq!(shaped.get(4).and_then(Value::uint), Some(4));
        assert_eq!(shaped.get(5).and_then(Value::uint), Some(5));
        assert_eq!(shaped.get(6).and_then(Value::uint), Some(6));
        assert_eq!(shaped.get(7).and_then(Value::uint), Some(7));
        assert_eq!(shaped.get(8).and_then(Value::uint), Some(8));
        let Some(Value::Float(probability)) = shaped.get(9) else {
            panic!("decoy probability");
        };
        assert!((*probability - 0.25).abs() < f64::EPSILON);
    }

    fn reset_session_token(seed: &[u8; 32], sent: &[u8]) -> Vec<u8> {
        use sha2::Digest as _;
        let keypair =
            ring::signature::Ed25519KeyPair::from_seed_unchecked(seed).expect("signing seed");
        let nonce = [3u8; 32];
        let mut hasher = Sha256::new();
        hasher.update(RESET_TOKEN_NAME);
        hasher.update(nonce);
        hasher.update(sent);
        let mut token = nonce.to_vec();
        token.extend_from_slice(keypair.sign(&hasher.finalize()).as_ref());
        token
    }

    fn seeded_broker(root: [u8; 32], seed: [u8; 32]) -> (Broker, [u8; 32]) {
        use sha2::Digest as _;
        let digest = sha2::Sha512::digest(seed);
        let mut secret = [0u8; 32];
        secret.copy_from_slice(&digest[..32]);
        secret[0] &= 0xf8;
        secret[31] &= 127;
        secret[31] |= 64;
        let edwards = curve25519_dalek::edwards::EdwardsPoint::mul_base(
            &curve25519_dalek::scalar::Scalar::from_bytes_mod_order(secret),
        );
        (
            Broker {
                public_key: ferrox_core::b64::encode(&edwards.compress().to_bytes()),
                root_secret: ferrox_core::b64::encode(&root),
            },
            secret,
        )
    }

    struct MockBroker {
        secret: [u8; 32],
        receive: Aes256Gcm,
        send: Aes256Gcm,
        session_id: Option<[u8; 32]>,
        noise: Option<snow::HandshakeState>,
        transport: Option<snow::TransportState>,
        signing_seed: [u8; 32],
        reset_next: Arc<AtomicBool>,
        resets_left: Arc<AtomicUsize>,
        forge_next: Arc<AtomicBool>,
        corrupt_next: Arc<AtomicBool>,
        handshakes: Arc<AtomicUsize>,
    }

    impl MockBroker {
        fn new(root: [u8; 32], secret: [u8; 32]) -> Self {
            Self::signed(root, secret, [0; 32])
        }

        fn signed(root: [u8; 32], secret: [u8; 32], signing_seed: [u8; 32]) -> Self {
            Self {
                secret,
                receive: Aes256Gcm::new_from_slice(&derive(&root, CLIENT_SEND_CONTEXT).unwrap())
                    .unwrap(),
                send: Aes256Gcm::new_from_slice(&derive(&root, CLIENT_RECEIVE_CONTEXT).unwrap())
                    .unwrap(),
                session_id: None,
                noise: None,
                transport: None,
                signing_seed,
                reset_next: Arc::new(AtomicBool::new(false)),
                resets_left: Arc::new(AtomicUsize::new(0)),
                forge_next: Arc::new(AtomicBool::new(false)),
                corrupt_next: Arc::new(AtomicBool::new(false)),
                handshakes: Arc::new(AtomicUsize::new(0)),
            }
        }

        fn reply(
            &self,
            session_id: &[u8; 32],
            payload: &[u8],
            nonce: u64,
        ) -> Result<Vec<u8>, String> {
            let packet = Value::Map(vec![
                (Value::UInt(1), Value::Bytes(session_id.to_vec())),
                (Value::UInt(2), Value::UInt(nonce)),
                (Value::UInt(3), Value::Bytes(payload.to_vec())),
            ]);
            let record = record(SESSION_PACKET, &packet)?;
            obfuscate(&record, &self.send, false)
        }
    }

    impl Transport for MockBroker {
        fn set_timeout(&mut self, _timeout: Duration) {}

        #[allow(clippy::too_many_lines, reason = "one scripted broker exchange")]
        fn round_trip(&mut self, body: &[u8]) -> Result<Vec<u8>, String> {
            let packet = unwrap_session_packet(body, &self.receive, true)?;
            if (self.noise.is_some() || self.transport.is_some())
                && self.resets_left.load(Ordering::SeqCst) > 0
                && self.resets_left.fetch_sub(1, Ordering::SeqCst) > 0
            {
                self.session_id = None;
                self.noise = None;
                self.transport = None;
                let reset = Value::Map(vec![
                    (Value::UInt(1), Value::Bytes(packet.session_id.to_vec())),
                    (
                        Value::UInt(4),
                        Value::Bytes(reset_session_token(&self.signing_seed, body)),
                    ),
                ]);
                let record = record(SESSION_PACKET, &reset)?;
                return obfuscate(&record, &self.send, false);
            }
            let mut buffer = vec![0u8; MAX_MESSAGE];
            if self.transport.is_some()
                && (self.reset_next.load(Ordering::SeqCst)
                    || self.forge_next.load(Ordering::SeqCst))
            {
                let forge = self.forge_next.swap(false, Ordering::SeqCst);
                self.reset_next.store(false, Ordering::SeqCst);
                self.session_id = None;
                self.noise = None;
                self.transport = None;
                let signed: &[u8] = if forge {
                    b"not the packet the client sent"
                } else {
                    body
                };
                let packet = Value::Map(vec![
                    (Value::UInt(1), Value::Bytes(packet.session_id.to_vec())),
                    (
                        Value::UInt(4),
                        Value::Bytes(reset_session_token(&self.signing_seed, signed)),
                    ),
                ]);
                let record = record(SESSION_PACKET, &packet)?;
                return obfuscate(&record, &self.send, false);
            }
            if self.session_id.is_none() {
                self.handshakes.fetch_add(1, Ordering::SeqCst);
                let prologue = encode_prologue(&packet.session_id);
                let params: snow::params::NoiseParams = NOISE_PARAMS.parse().unwrap();
                let mut noise = snow::Builder::new(params)
                    .local_private_key(&self.secret)
                    .unwrap()
                    .prologue(&prologue)
                    .unwrap()
                    .build_responder()
                    .unwrap();
                let length = noise.read_message(&packet.payload, &mut buffer).unwrap();
                if length != 0 {
                    return Err("unexpected first payload".to_owned());
                }
                let length = noise.write_message(&[], &mut buffer).unwrap();
                self.session_id = Some(packet.session_id);
                self.noise = Some(noise);
                return self.reply(&packet.session_id, &buffer[..length], 0);
            }
            let length = match self.noise.take() {
                Some(mut noise) => {
                    let length = noise.read_message(&packet.payload, &mut buffer).unwrap();
                    self.transport = Some(noise.into_transport_mode().unwrap());
                    length
                }
                None => self
                    .transport
                    .as_mut()
                    .unwrap()
                    .read_message(&packet.payload, &mut buffer)
                    .unwrap(),
            };
            let request = decode_record(&buffer[..length])?;
            let round_trip_id = request
                .value
                .get(1)
                .and_then(Value::bytes)
                .ok_or_else(|| "missing round trip ID".to_owned())?;
            let response = record(
                CLIENT_OFFER_RESPONSE,
                &Value::Map(vec![
                    (Value::UInt(3), Value::Bytes(vec![4; 32])),
                    (Value::UInt(4), Value::UInt(2)),
                    (
                        Value::UInt(5),
                        Value::Map(vec![(Value::UInt(2), Value::Text("answer".to_owned()))]),
                    ),
                    (Value::UInt(6), Value::Bytes(vec![8; 8])),
                ]),
            )?;
            let round_trip = record(
                SESSION_ROUND_TRIP,
                &Value::Map(vec![
                    (Value::UInt(1), Value::Bytes(round_trip_id.to_vec())),
                    (Value::UInt(2), Value::Bytes(response)),
                ]),
            )?;
            let sending = self.transport.as_mut().unwrap().sending_nonce();
            let length = self
                .transport
                .as_mut()
                .unwrap()
                .write_message(&round_trip, &mut buffer)
                .unwrap();
            let mut reply = self.reply(&packet.session_id, &buffer[..length], sending)?;
            if self.corrupt_next.swap(false, Ordering::SeqCst)
                && let Some(last) = reply.last_mut()
            {
                *last ^= 1;
            }
            Ok(reply)
        }
    }

    #[test]
    fn a_mock_broker_answers_a_client_offer() {
        let root = [7u8; 32];
        let mut secret = [9u8; 32];
        secret[0] &= 0xf8;
        secret[31] &= 127;
        secret[31] |= 64;
        let edwards = curve25519_dalek::edwards::EdwardsPoint::mul_base(
            &curve25519_dalek::scalar::Scalar::from_bytes_mod_order(secret),
        );
        let broker = Broker {
            public_key: ferrox_core::b64::encode(&edwards.compress().to_bytes()),
            root_secret: ferrox_core::b64::encode(&root),
        };
        let mock = MockBroker::new(root, secret);
        let mut client = Client::new(broker, Box::new(mock), [5u8; 32]).unwrap();
        let offer = client
            .client_offer(
                &sample_destination(),
                &[[9u8; 32]],
                &[],
                "v=0\r\n",
                &Metrics::new(Value::Map(vec![])),
                &OfferSettings {
                    secret: [3; 32],
                    traffic_shaping: None,
                    use_media_streams: false,
                },
            )
            .unwrap();
        assert_eq!(offer.answer_sdp, "answer");
        assert_eq!(offer.connection_id, vec![4; 32]);
        assert_eq!(offer.relay_packet_to_server, vec![8; 8]);
        assert_eq!(offer.protocol_version, 2);
    }

    fn reset_client() -> (Client, Arc<AtomicBool>, Arc<AtomicBool>, Arc<AtomicUsize>) {
        let root = [7u8; 32];
        let seed = [11u8; 32];
        let (broker, secret) = seeded_broker(root, seed);
        let mock = MockBroker::signed(root, secret, seed);
        let controls = (
            Arc::clone(&mock.reset_next),
            Arc::clone(&mock.forge_next),
            Arc::clone(&mock.handshakes),
        );
        let client = Client::new(broker, Box::new(mock), [5u8; 32]).unwrap();
        (client, controls.0, controls.1, controls.2)
    }

    fn offer(client: &mut Client) -> Result<Offer, String> {
        client.client_offer(
            &sample_destination(),
            &[[9u8; 32]],
            &[],
            "v=0\r\n",
            &Metrics::new(Value::Map(vec![])),
            &OfferSettings {
                secret: [3; 32],
                traffic_shaping: None,
                use_media_streams: false,
            },
        )
    }

    /// A relay leg bounded by an absolute deadline must still carry that deadline into the transport exchange: parking it only in `set_deadline` loses it when the session path refreshes the (unset) offer deadline.
    #[test]
    #[allow(
        clippy::too_many_lines,
        reason = "one scripted exchange asserting the deadline at the transport seam"
    )]
    fn a_relay_deadline_reaches_the_transport_exchange() {
        struct RecordingTransport {
            inner: MockBroker,
            current: Option<Instant>,
            recorded: Arc<std::sync::Mutex<Vec<Option<Instant>>>>,
        }
        impl Transport for RecordingTransport {
            fn round_trip(&mut self, body: &[u8]) -> Result<Vec<u8>, String> {
                self.recorded.lock().unwrap().push(self.current);
                self.inner.round_trip(body)
            }

            fn set_timeout(&mut self, timeout: Duration) {
                self.inner.set_timeout(timeout);
            }

            fn set_deadline(&mut self, deadline: Option<Instant>) {
                self.current = deadline;
            }
        }
        let root = [7u8; 32];
        let seed = [11u8; 32];
        let (broker, secret) = seeded_broker(root, seed);
        let recorded = Arc::new(std::sync::Mutex::new(Vec::new()));
        let transport = RecordingTransport {
            inner: MockBroker::signed(root, secret, seed),
            current: None,
            recorded: Arc::clone(&recorded),
        };
        let mut client = Client::new(broker, Box::new(transport), [5u8; 32]).unwrap();
        offer(&mut client).expect("offer establishes the session");
        recorded.lock().unwrap().clear();
        let deadline = Instant::now() + Duration::from_millis(50);
        // The reply kind mismatches the relay expectation; the exchange itself is what is observed.
        let _ = client.relay_packet_until(&[4u8; 32], b"packet", deadline);
        let recorded = recorded.lock().unwrap();
        assert!(
            recorded
                .iter()
                .any(|recorded| recorded
                    .is_some_and(|bound| bound <= deadline + Duration::from_secs(2))),
            "some exchange ran under the relay deadline: {recorded:?}"
        );
    }

    /// An expired offer deadline fails the established-session round trip before sealing: the retained session's sending nonce must not be consumed by a packet that is never sent.
    #[test]
    fn an_expired_offer_deadline_does_not_consume_the_sending_nonce() {
        let (mut client, _, _, _) = reset_client();
        offer(&mut client).expect("offer establishes the session");
        let before = client
            .session
            .as_ref()
            .expect("session")
            .noise
            .sending_nonce();
        client.offer_deadline = Some(Instant::now());
        assert!(
            client.session_request(b"record").is_err(),
            "the expired deadline refuses the round trip"
        );
        assert_eq!(
            client
                .session
                .as_ref()
                .expect("session retained")
                .noise
                .sending_nonce(),
            before,
            "no nonce was consumed"
        );
    }

    /// Two verified resets during the handshake leave no session installed: the second reset is definitive server-side discard, and retaining the dead session would send the next request into it.
    #[test]
    fn a_second_reset_during_handshake_leaves_no_session() {
        let root = [7u8; 32];
        let seed = [11u8; 32];
        let (broker, secret) = seeded_broker(root, seed);
        let mock = MockBroker::signed(root, secret, seed);
        let resets = Arc::clone(&mock.resets_left);
        resets.store(2, Ordering::SeqCst);
        let mut client = Client::new(broker, Box::new(mock), [5u8; 32]).unwrap();
        assert!(offer(&mut client).is_err(), "double reset fails the offer");
        assert!(
            client.session.is_none(),
            "no dead session is retained after the second reset"
        );
    }

    #[test]
    fn a_reset_token_verifies_only_for_the_exact_packet_and_broker_key() {
        let seed = [11u8; 32];
        let (broker, _) = seeded_broker([7u8; 32], seed);
        let sent = b"the exact packet sent";
        let token = reset_session_token(&seed, sent);
        assert!(valid_reset_session_token(&broker.public_key, &token, sent));
        assert!(!valid_reset_session_token(
            &broker.public_key,
            &token,
            b"another packet"
        ));
        let mut forged = token.clone();
        forged[40] ^= 1;
        assert!(!valid_reset_session_token(
            &broker.public_key,
            &forged,
            sent
        ));
        assert!(!valid_reset_session_token(
            &broker.public_key,
            &token[..31],
            sent
        ));
        let (other, _) = seeded_broker([7u8; 32], [12u8; 32]);
        assert!(!valid_reset_session_token(&other.public_key, &token, sent));
    }

    #[test]
    fn a_verified_reset_repeats_the_pending_offer_on_a_new_session() {
        let (mut client, reset, _forge, handshakes) = reset_client();
        assert_eq!(
            offer(&mut client).expect("first offer").answer_sdp,
            "answer"
        );
        assert_eq!(handshakes.load(Ordering::SeqCst), 1);
        reset.store(true, Ordering::SeqCst);
        let repeated = offer(&mut client).expect("verified reset repeats the offer");
        assert_eq!(repeated.answer_sdp, "answer");
        assert_eq!(repeated.connection_id, vec![4; 32]);
        assert_eq!(handshakes.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn an_unverified_reset_does_not_start_a_new_session() {
        let (mut client, _reset, forge, handshakes) = reset_client();
        assert_eq!(
            offer(&mut client).expect("first offer").answer_sdp,
            "answer"
        );
        forge.store(true, Ordering::SeqCst);
        assert!(offer(&mut client).is_err());
        assert_eq!(
            handshakes.load(Ordering::SeqCst),
            1,
            "a forged reset must not trigger a retry handshake"
        );
        assert_eq!(
            offer(&mut client)
                .expect("next offer re-handshakes")
                .answer_sdp,
            "answer"
        );
        assert_eq!(
            handshakes.load(Ordering::SeqCst),
            2,
            "the discarded session is not reused"
        );
    }

    /// A corrupted reply (front-flipped byte) fails that offer but must not drop the Noise session: the next offer resyncs the receiver nonce from the packet header and completes on the same handshake.
    #[test]
    fn a_corrupted_reply_keeps_the_session_and_resyncs() {
        let root = [7u8; 32];
        let seed = [11u8; 32];
        let (broker, secret) = seeded_broker(root, seed);
        let mock = MockBroker::signed(root, secret, seed);
        let corrupt = Arc::clone(&mock.corrupt_next);
        let handshakes = Arc::clone(&mock.handshakes);
        let mut client = Client::new(broker, Box::new(mock), [5u8; 32]).unwrap();
        assert_eq!(
            offer(&mut client).expect("first offer").answer_sdp,
            "answer"
        );
        assert_eq!(handshakes.load(Ordering::SeqCst), 1);
        corrupt.store(true, Ordering::SeqCst);
        assert!(offer(&mut client).is_err(), "the corrupted reply fails");
        assert_eq!(
            offer(&mut client).expect("next offer resyncs").answer_sdp,
            "answer"
        );
        assert_eq!(
            handshakes.load(Ordering::SeqCst),
            1,
            "no second handshake after a corrupted reply"
        );
    }

    #[test]
    fn a_media_offer_needs_protocol_version_two() {
        let mut offer = Offer {
            limited: false,
            no_match: false,
            must_upgrade: false,
            connection_id: vec![4; 32],
            protocol_version: 1,
            answer_sdp: "answer".to_owned(),
            relay_packet_to_server: vec![8; 8],
        };
        assert!(validate_offer_version(&offer, false).is_ok());
        assert!(validate_offer_version(&offer, true).is_err());
        offer.limited = true;
        offer.protocol_version = 0;
        assert!(validate_offer_version(&offer, true).is_ok());
    }

    #[test]
    fn a_compression_zero_tactics_payload_is_parsed_where_it_lies() {
        let payload = br#"{"TTL":"2h"}"#;
        let (direct, direct_counts) =
            ferrox_core::alloc_count::measure(|| tactics_bytes(payload, None));
        let (copied, copied_counts) = ferrox_core::alloc_count::measure(|| {
            let copied = payload.to_vec();
            parse_tactics(&copied)
        });
        assert_eq!(direct, copied);
        assert_eq!(
            copied_counts.allocs,
            direct_counts.allocs + 1,
            "the old path copied the tactics: {direct_counts:?} vs {copied_counts:?}"
        );
        assert_eq!(copied_counts.bytes, direct_counts.bytes + payload.len());
    }

    #[test]
    fn an_oversized_compressed_tactics_payload_is_refused() {
        use std::io::Write as _;

        let compressed = {
            let mut encoder =
                flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
            let block = [b' '; 8192];
            let mut left = MAX_TACTICS_BYTES + 1;
            while left > 0 {
                let take = left.min(block.len());
                encoder.write_all(&block[..take]).expect("compresses");
                left -= take;
            }
            encoder.finish().expect("finishes")
        };
        assert!(
            tactics_bytes(&compressed, Some(&Value::UInt(1))).is_none(),
            "zlib output past the cap is refused"
        );
    }

    #[test]
    fn offer_response_reads_every_answer_flag() {
        let value = Value::Map(vec![
            (Value::UInt(1), Value::Bool(true)),
            (Value::UInt(2), Value::Bool(true)),
            (Value::UInt(3), Value::Bytes(vec![4; 32])),
            (Value::UInt(4), Value::UInt(2)),
            (
                Value::UInt(5),
                Value::Map(vec![
                    (Value::UInt(1), Value::UInt(1)),
                    (Value::UInt(2), Value::Text("answer".to_owned())),
                ]),
            ),
            (Value::UInt(6), Value::Bytes(vec![8; 8])),
            (Value::UInt(7), Value::Bool(true)),
        ]);
        let offer = parse_offer(&value);
        assert!(offer.limited && offer.no_match && offer.must_upgrade);
        assert_eq!(offer.connection_id, vec![4; 32]);
        assert_eq!(offer.answer_sdp, "answer");
        assert_eq!(offer.relay_packet_to_server, vec![8; 8]);
        assert_eq!(offer.protocol_version, 2);
    }

    #[test]
    fn the_relay_response_is_the_canonical_single_field_map() {
        for packet in [&[][..], &[1u8][..], &[7u8; 300][..]] {
            let expected = if packet.is_empty() {
                encode(&Value::Map(Vec::new()))
            } else {
                encode(&Value::Map(vec![(
                    Value::UInt(1),
                    Value::Bytes(packet.to_vec()),
                )]))
            };
            assert_eq!(relay_response(packet), expected);
        }
    }

    #[test]
    fn the_relay_request_takes_the_first_bytes_field() {
        let packet = vec![9u8; 40];
        let payload = encode(&Value::Map(vec![
            (Value::UInt(0), Value::Bytes(vec![1])),
            (Value::UInt(1), Value::Bytes(packet.clone())),
        ]));
        assert_eq!(relay_request_packet(&payload).expect("request"), packet);
        assert_eq!(
            relay_request_packet(&encode(&Value::Map(Vec::new()))).expect("empty"),
            Vec::<u8>::new()
        );
        assert!(
            relay_request_packet(&encode(&Value::Map(vec![(
                Value::UInt(1),
                Value::Text("no".to_owned())
            )])))
            .is_err()
        );
    }

    #[test]
    fn the_relay_request_needs_one_complete_map() {
        assert!(
            relay_request_packet(&encode(&Value::Array(vec![Value::UInt(1)]))).is_err(),
            "an array is not a relay request"
        );
        let mut trailing = encode(&Value::Map(vec![(
            Value::UInt(1),
            Value::Bytes(vec![7; 4]),
        )]));
        trailing.extend_from_slice(&encode(&Value::UInt(2)));
        assert!(
            relay_request_packet(&trailing).is_err(),
            "a second CBOR item is not part of the request"
        );
    }

    #[test]
    fn a_relay_reply_needs_a_map_before_its_packet_field() {
        assert!(relay_reply_packet(Value::Array(Vec::new())).is_err());
        assert_eq!(
            relay_reply_packet(Value::Map(Vec::new())).expect("empty reply"),
            Vec::<u8>::new()
        );
    }

    #[test]
    fn a_matched_offer_needs_its_connection_fields() {
        let mut offer = Offer {
            limited: false,
            no_match: false,
            must_upgrade: false,
            connection_id: vec![4; 32],
            protocol_version: 2,
            answer_sdp: "answer".to_owned(),
            relay_packet_to_server: vec![8; 8],
        };
        assert!(validate_offer_version(&offer, false).is_ok());
        offer.connection_id.truncate(31);
        assert!(validate_offer_version(&offer, false).is_err());
        offer.connection_id = vec![4; 32];
        offer.answer_sdp.clear();
        assert!(validate_offer_version(&offer, false).is_err());
        offer.answer_sdp = "answer".to_owned();
        offer.relay_packet_to_server.clear();
        assert!(validate_offer_version(&offer, false).is_err());
        offer.limited = true;
        assert!(validate_offer_version(&offer, false).is_ok());
    }
}

#[cfg(test)]
mod math_order2_cost {
    fn old_put_uvarint_into(out: &mut [u8], mut value: u64) -> usize {
        let mut at = 0;
        while value >= 0x80 {
            out[at] = (value as u8) | 0x80;
            value >>= 7;
            at += 1;
        }
        out[at] = value as u8;
        at + 1
    }

    #[inline(never)]
    fn put_fast(value: u64, rounds: usize) -> usize {
        let mut out = [0u8; 10];
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(super::put_uvarint_into(
                &mut out,
                std::hint::black_box(value),
            ));
        }
        total
    }

    #[inline(never)]
    fn put_old(value: u64, rounds: usize) -> usize {
        let mut out = [0u8; 10];
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(old_put_uvarint_into(&mut out, std::hint::black_box(value)));
        }
        total
    }

    #[test]
    fn the_broker_varint_costs_the_short_form() {
        let value = 0x7f;
        assert_eq!(put_fast(value, 4), put_old(value, 4));
        let mut fast = [0u8; 10];
        let mut old = [0u8; 10];
        let fast_len = super::put_uvarint_into(&mut fast, value);
        let old_len = old_put_uvarint_into(&mut old, value);
        assert_eq!(fast_len, old_len);
        assert_eq!(fast, old);
    }

    #[test]
    fn the_broker_varint_costs_the_two_byte_form() {
        let value = 0x3fff;
        assert_eq!(put_fast(value, 4), put_old(value, 4));
        let mut fast = [0u8; 10];
        let mut old = [0u8; 10];
        let fast_len = super::put_uvarint_into(&mut fast, value);
        let old_len = old_put_uvarint_into(&mut old, value);
        assert_eq!(fast_len, old_len);
        assert_eq!(fast, old);
    }
}
