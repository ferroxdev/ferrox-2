//! `OpenVPN` wire primitives.
//!
//! The bytes on an `OpenVPN` packet, the long-form replay window behind its
//! packet ids, the two ways a static key protects the control channel
//! (`tls-auth` and `tls-crypt`), the AEAD data channel, key-method 2, the
//! `OpenVPN` PRF, the typed options a `PUSH_REPLY` or `PUSH_UPDATE` carries, the
//! reliable send and receive buffers under the control channel and the session
//! ids and packet-id counters that channel spends. The TLS control channel and
//! the two endpoints are not here: these are the pieces a client or server lane
//! shares, kept apart so each can be checked without a socket.

mod challenge;
mod client_handshake;
mod compression;
mod control;
mod control_channel;
mod data_channel;
mod fragments;
mod keepalive;
mod key_method;
mod pushed;
mod reliable;
mod session;

pub use challenge::{ServerChallenge, ServerChallengeKind, parse_server_pushed_challenge};
pub use client_handshake::{
    ClientHandshake, ClientHandshakeConfig, ClientHandshakeError, exchange,
};
pub use compression::{
    AllowCompression, CompressionAlgorithm, CompressionDirective, CompressionError,
    CompressionSettings, DataCompression, resolve_allow_compression,
};
pub use control::{ControlDirective, classify_control_directive, normalize_control_payload};
pub use control_channel::{ControlChannel, ControlChannelError, ControlProtection};
pub use data_channel::{DATA_V2_AAD_PREFIX_LENGTH, DataChannel};
pub use fragments::{
    FragmentError, FragmentHeader, FragmentReassembler, fragment_payload,
    fragment_sequence_difference,
};
pub use keepalive::{
    DATA_CHANNEL_PING, OCC_EXIT, OCC_MAGIC, OCC_REPLY, OCC_REQUEST, occ_exit, occ_opcode,
    occ_reply, occ_request,
};
pub use key_method::{
    DEFAULT_DATA_CIPHERS, TLS_ADVERTISED_VERSION, TLS_IV_PROTO_AUTH_FAIL_TEMP,
    TLS_IV_PROTO_AUTH_PENDING_KW, TLS_IV_PROTO_CC_EXIT_NOTIFY, TLS_IV_PROTO_DATA_V2,
    TLS_IV_PROTO_NCP_P2P, TLS_IV_PROTO_REQUEST_PUSH, TLS_IV_PROTO_TLS_KEY_EXPORT, TlsProtocol,
    advertised_data_ciphers, cipher_key_bits, client_allow_compression, client_iv_proto,
    client_peer_info, server_peer_info, supports_ncp_v2, tls_options_string,
};
pub use pushed::{
    ExcludedRoute, IpPrefix, PushedKind, PushedLocalAddress, PushedOptionError, PushedOptions,
    TunnelRoute,
};
pub use reliable::{
    IncomingReliableState, OutgoingReliableState, RELIABLE_ACKNOWLEDGMENT_SET_CAPACITY,
    RELIABLE_FAST_RETRANSMISSION_ACK_THRESHOLD, RELIABLE_INITIAL_RETRANSMISSION_TIMEOUT,
    RELIABLE_MAXIMUM_ACKNOWLEDGMENTS_PER_PACKET, RELIABLE_MAXIMUM_RETRANSMISSION_TIMEOUT,
    RELIABLE_RECEIVE_BUFFER_SIZE, RELIABLE_SEND_BUFFER_SIZE,
};
pub use session::{KEY_ID_MAX_VALUE, NegotiationState, SessionError, SessionManager, next_key_id};

use aes::cipher::{Block, BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use aes::{Aes128, Aes192, Aes256};
use ctr::cipher::{KeyIvInit as _, StreamCipher as _};

/// The eight-byte session id a control packet carries.
pub const SESSION_ID_LENGTH: usize = 8;
/// The four-byte packet id a control or data packet carries.
pub const PACKET_ID_LENGTH: usize = 4;
/// The opcode byte (three bits of key id follow it) plus the session id.
pub const TLS_CONTROL_HEADER_LENGTH: usize = 1 + SESSION_ID_LENGTH;
/// The long-form packet id: a four-byte sequence and a four-byte timestamp.
pub const TLS_CONTROL_PACKET_ID_LENGTH: usize = 8;
/// The `tls-crypt` HMAC-SHA256 tag.
pub const TLS_CRYPT_TAG_LENGTH: usize = 32;
/// The tag an AEAD data packet carries.
pub const TLS_DATA_TAG_LENGTH: usize = 16;
/// The `tls-crypt-v2` client key material the wrapped key carries.
pub const TLS_CRYPT_V2_CLIENT_KEY_DATA_LENGTH: usize = 256;
/// The `tls-crypt-v2` server key the wrapped client key is bound to.
pub const TLS_CRYPT_V2_SERVER_KEY_LENGTH: usize = 128;
/// The key-method-2 discriminator.
pub const KEY_METHOD_2: u8 = 2;

/// The upstream `--replay-window` default and its ceiling.
pub const DEFAULT_REPLAY_WINDOW: u32 = 64;
/// The largest window the reference accepts.
pub const MAX_REPLAY_WINDOW: u32 = 65_536;

/// A five-bit `OpenVPN` opcode.
///
/// Unknown values are kept rather than refused: the reference parses an
/// unrecognised opcode as a plain payload and lets a later stage reject it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Opcode(pub u8);

impl Opcode {
    pub const CONTROL_HARD_RESET_CLIENT_V1: Self = Self(1);
    pub const CONTROL_HARD_RESET_SERVER_V1: Self = Self(2);
    pub const CONTROL_SOFT_RESET_V1: Self = Self(3);
    pub const CONTROL_V1: Self = Self(4);
    pub const ACK_V1: Self = Self(5);
    pub const DATA_V1: Self = Self(6);
    pub const CONTROL_HARD_RESET_CLIENT_V2: Self = Self(7);
    pub const CONTROL_HARD_RESET_SERVER_V2: Self = Self(8);
    pub const DATA_V2: Self = Self(9);
    pub const CONTROL_HARD_RESET_CLIENT_V3: Self = Self(10);
    pub const CONTROL_WKC_V1: Self = Self(11);

    /// The opcode a raw control byte names (`byte >> 3`).
    #[must_use]
    pub const fn from_byte(byte: u8) -> Self {
        Self(byte >> 3)
    }

    #[must_use]
    pub const fn is_control(self) -> bool {
        matches!(self.0, 1..=4 | 7..=8 | 10..=11)
    }

    #[must_use]
    pub const fn is_data(self) -> bool {
        matches!(self.0, 6 | 9)
    }

    #[must_use]
    pub const fn is_acknowledgment(self) -> bool {
        self.0 == Self::ACK_V1.0
    }

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self.0 {
            1 => "P_CONTROL_HARD_RESET_CLIENT_V1",
            2 => "P_CONTROL_HARD_RESET_SERVER_V1",
            3 => "P_CONTROL_SOFT_RESET_V1",
            4 => "P_CONTROL_V1",
            5 => "P_ACK_V1",
            6 => "P_DATA_V1",
            7 => "P_CONTROL_HARD_RESET_CLIENT_V2",
            8 => "P_CONTROL_HARD_RESET_SERVER_V2",
            9 => "P_DATA_V2",
            10 => "P_CONTROL_HARD_RESET_CLIENT_V3",
            11 => "P_CONTROL_WKC_V1",
            _ => "P_UNKNOWN",
        }
    }
}

/// An eight-byte `OpenVPN` session id.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SessionId(pub [u8; SESSION_ID_LENGTH]);

/// A three-byte `P_DATA_V2` peer id.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PeerId(pub [u8; 3]);

/// One `OpenVPN` packet, control or data.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Packet {
    pub opcode: Opcode,
    pub key_id: u8,
    pub peer_id: PeerId,
    pub local_session_id: SessionId,
    pub acknowledgment_ids: Vec<u32>,
    pub remote_session_id: SessionId,
    pub id: u32,
    pub payload: Vec<u8>,
}

/// Why a packet could not be parsed or written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PacketError {
    TooShort,
    TooManyAcknowledments,
}

impl Packet {
    #[must_use]
    pub fn new(opcode: Opcode, key_id: u8, payload: Vec<u8>) -> Self {
        Self {
            opcode,
            key_id,
            payload,
            ..Self::default()
        }
    }

    /// Parse a packet exactly as the reference framing does.
    pub fn parse(raw: &[u8]) -> Result<Self, PacketError> {
        let first = *raw.first().ok_or(PacketError::TooShort)?;
        let opcode = Opcode::from_byte(first);
        let key_id = first & 0x07;
        let mut body = &raw[1..];
        let mut packet = Self {
            opcode,
            key_id,
            ..Self::default()
        };
        if opcode == Opcode::DATA_V2 {
            if body.len() < 3 {
                return Err(PacketError::TooShort);
            }
            packet.peer_id.0.copy_from_slice(&body[..3]);
            body = &body[3..];
        }
        if opcode.is_control() || opcode.is_acknowledgment() {
            return Self::parse_control(packet, body);
        }
        packet.payload = body.to_vec();
        Ok(packet)
    }

    fn parse_control(mut packet: Self, body: &[u8]) -> Result<Self, PacketError> {
        if body.len() < SESSION_ID_LENGTH + 1 {
            return Err(PacketError::TooShort);
        }
        packet
            .local_session_id
            .0
            .copy_from_slice(&body[..SESSION_ID_LENGTH]);
        let acknowledgment_count = usize::from(body[SESSION_ID_LENGTH]);
        let mut position = SESSION_ID_LENGTH + 1;
        let needed = acknowledgment_count * PACKET_ID_LENGTH;
        if body.len() < position + needed {
            return Err(PacketError::TooShort);
        }
        packet.acknowledgment_ids.reserve(acknowledgment_count);
        for _ in 0..acknowledgment_count {
            packet.acknowledgment_ids.push(u32::from_be_bytes(
                body[position..position + 4].try_into().unwrap(),
            ));
            position += PACKET_ID_LENGTH;
        }
        if acknowledgment_count > 0 {
            if body.len() < position + SESSION_ID_LENGTH {
                return Err(PacketError::TooShort);
            }
            packet
                .remote_session_id
                .0
                .copy_from_slice(&body[position..position + SESSION_ID_LENGTH]);
            position += SESSION_ID_LENGTH;
        }
        if packet.opcode != Opcode::ACK_V1 {
            if body.len() < position + PACKET_ID_LENGTH {
                return Err(PacketError::TooShort);
            }
            packet.id = u32::from_be_bytes(body[position..position + 4].try_into().unwrap());
            position += PACKET_ID_LENGTH;
        }
        packet.payload = body[position..].to_vec();
        Ok(packet)
    }

    /// Write the packet in the reference framing.
    pub fn serialize(&self) -> Result<Vec<u8>, PacketError> {
        if self.opcode == Opcode::DATA_V2 {
            let mut out = Vec::with_capacity(1 + self.peer_id.0.len() + self.payload.len());
            out.push((self.opcode.0 << 3) | (self.key_id & 0x07));
            out.extend_from_slice(&self.peer_id.0);
            out.extend_from_slice(&self.payload);
            return Ok(out);
        }
        if self.opcode.is_control() || self.opcode.is_acknowledgment() {
            let count = u8::try_from(self.acknowledgment_ids.len())
                .map_err(|_| PacketError::TooManyAcknowledments)?;
            let capacity = 1
                + SESSION_ID_LENGTH
                + 1
                + self.acknowledgment_ids.len() * PACKET_ID_LENGTH
                + if self.acknowledgment_ids.is_empty() {
                    0
                } else {
                    SESSION_ID_LENGTH
                }
                + if self.opcode == Opcode::ACK_V1 {
                    0
                } else {
                    PACKET_ID_LENGTH
                }
                + self.payload.len();
            let mut out = Vec::with_capacity(capacity);
            out.push((self.opcode.0 << 3) | (self.key_id & 0x07));
            out.extend_from_slice(&self.local_session_id.0);
            out.push(count);
            for acknowledgment in &self.acknowledgment_ids {
                out.extend_from_slice(&acknowledgment.to_be_bytes());
            }
            if !self.acknowledgment_ids.is_empty() {
                out.extend_from_slice(&self.remote_session_id.0);
            }
            if self.opcode != Opcode::ACK_V1 {
                out.extend_from_slice(&self.id.to_be_bytes());
            }
            out.extend_from_slice(&self.payload);
            return Ok(out);
        }
        let mut out = Vec::with_capacity(1 + self.payload.len());
        out.push((self.opcode.0 << 3) | (self.key_id & 0x07));
        out.extend_from_slice(&self.payload);
        Ok(out)
    }
}

/// The upstream `--replay-window` state: a sliding bitmap over the newest ids,
/// with the long-form timestamp rules on top of it.
#[derive(Clone, Debug)]
pub struct ReplayWindow {
    window_size: u32,
    initialized: bool,
    highest_id: u32,
    highest_timestamp: u32,
    bitmap: Vec<u64>,
}

impl ReplayWindow {
    #[must_use]
    pub fn new(window_size: u32) -> Self {
        let words = usize::try_from(u64::from(window_size).div_ceil(64)).unwrap_or(0);
        Self {
            window_size,
            initialized: false,
            highest_id: 0,
            highest_timestamp: 0,
            bitmap: vec![0; words],
        }
    }

    /// The default window the data channel runs.
    #[must_use]
    pub fn defaults() -> Self {
        Self::new(DEFAULT_REPLAY_WINDOW)
    }

    /// Accept a short packet id.
    pub fn accept(&mut self, packet_id: u32) -> bool {
        if packet_id == 0 {
            return false;
        }
        self.accept_locked(packet_id)
    }

    /// Accept a long-form packet id, refusing a timestamp that goes backwards.
    pub fn accept_long_form(&mut self, packet_id: u32, timestamp: u32) -> bool {
        if packet_id == 0 {
            return false;
        }
        if !self.initialized {
            if self.window_size == 0 && timestamp > 0 && packet_id != 1 {
                return false;
            }
            self.initialize(packet_id, timestamp);
            return true;
        }
        if timestamp < self.highest_timestamp {
            return false;
        }
        if timestamp > self.highest_timestamp {
            if self.window_size == 0 && packet_id != 1 {
                return false;
            }
            self.initialize(packet_id, timestamp);
            return true;
        }
        self.accept_locked(packet_id)
    }

    fn accept_locked(&mut self, packet_id: u32) -> bool {
        if !self.initialized {
            self.initialize(packet_id, 0);
            return true;
        }
        if self.window_size == 0 {
            if packet_id != self.highest_id.wrapping_add(1) {
                return false;
            }
            self.highest_id = packet_id;
            return true;
        }
        if packet_id > self.highest_id {
            let shift = packet_id - self.highest_id;
            if shift >= self.window_size {
                self.bitmap.fill(0);
            } else {
                shift_bitmap(&mut self.bitmap, shift);
            }
            if let Some(word) = self.bitmap.first_mut() {
                *word |= 1;
            }
            self.highest_id = packet_id;
            return true;
        }
        let offset = self.highest_id - packet_id;
        if offset >= self.window_size {
            return false;
        }
        let word_index = usize::try_from(offset / 64).unwrap_or(0);
        let bit = offset % 64;
        let mask = 1u64 << bit;
        let Some(word) = self.bitmap.get_mut(word_index) else {
            return false;
        };
        if *word & mask != 0 {
            return false;
        }
        *word |= mask;
        true
    }

    fn initialize(&mut self, packet_id: u32, timestamp: u32) {
        self.initialized = true;
        self.highest_timestamp = timestamp;
        self.highest_id = packet_id;
        self.bitmap.fill(0);
        if let Some(word) = self.bitmap.first_mut() {
            *word = 1;
        }
    }
}

fn shift_bitmap(bitmap: &mut [u64], shift: u32) {
    let len = bitmap.len();
    if len == 1 {
        bitmap[0] = if shift < 64 { bitmap[0] << shift } else { 0 };
        return;
    }
    if shift == 0 {
        return;
    }
    let word_shift = usize::try_from(shift / 64).unwrap_or(0);
    let bit_shift = shift % 64;
    if word_shift >= len {
        bitmap.fill(0);
        return;
    }
    let kept = len - word_shift;
    if bit_shift == 0 {
        bitmap.copy_within(..kept, word_shift);
    } else if kept == 1 {
        bitmap[word_shift] = bitmap[0] << bit_shift;
    } else {
        for target in (word_shift + 1..len).rev() {
            let source = target - word_shift;
            bitmap[target] = bitmap[source].funnel_shl(bitmap[source - 1], bit_shift);
        }
        bitmap[word_shift] = bitmap[0] << bit_shift;
    }
    bitmap[..word_shift].fill(0);
}

/// One half of a 256-byte `OpenVPN` static key: a 64-byte cipher key and a
/// 64-byte HMAC key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StaticKeySlot {
    pub cipher_key: [u8; 64],
    pub hmac_key: [u8; 64],
}

/// A parsed static key, still in its two wire-order slots.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StaticKey {
    pub slots: [StaticKeySlot; 2],
}

impl StaticKey {
    #[must_use]
    pub fn from_material(material: &[u8; 256]) -> Self {
        let mut slots = [StaticKeySlot {
            cipher_key: [0; 64],
            hmac_key: [0; 64],
        }; 2];
        slots[0].cipher_key.copy_from_slice(&material[0..64]);
        slots[0].hmac_key.copy_from_slice(&material[64..128]);
        slots[1].cipher_key.copy_from_slice(&material[128..192]);
        slots[1].hmac_key.copy_from_slice(&material[192..256]);
        Self { slots }
    }

    /// Parse either the raw 256 bytes or the hex body of a
    /// `-----BEGIN OpenVPN Static key V1-----` block.
    pub fn parse(input: &[u8]) -> Result<Self, &'static str> {
        if input.len() == 256 {
            let mut material = [0u8; 256];
            material.copy_from_slice(input);
            return Ok(Self::from_material(&material));
        }
        let text = std::str::from_utf8(input).map_err(|_| "static key is neither bytes nor hex")?;
        let body = if let Some(begin) = text.find("-----BEGIN OpenVPN Static key V1-----") {
            let rest = &text[begin + "-----BEGIN OpenVPN Static key V1-----".len()..];
            let end = rest
                .find("-----END OpenVPN Static key V1-----")
                .ok_or("static key has no end marker")?;
            &rest[..end]
        } else {
            text
        };
        let mut hex = [0u8; 512];
        let mut hex_len = 0usize;
        for field in body.split_whitespace() {
            let bytes = field.as_bytes();
            if hex_len <= 512 && bytes.len() <= 512 - hex_len {
                hex[hex_len..hex_len + bytes.len()].copy_from_slice(bytes);
            }
            hex_len = hex_len.saturating_add(bytes.len());
        }
        if hex_len != 512 {
            return Err("static key must contain exactly 256 bytes");
        }
        let mut material = [0u8; 256];
        for (index, chunk) in hex.as_chunks::<2>().0.iter().enumerate() {
            let high = HEX_NIBBLES[usize::from(chunk[0])];
            let low = HEX_NIBBLES[usize::from(chunk[1])];
            if high == INVALID_HEX_NIBBLE || low == INVALID_HEX_NIBBLE {
                return Err("static key has a non-hex digit");
            }
            material[index] = (high << 4) | low;
        }
        Ok(Self::from_material(&material))
    }
}

const INVALID_HEX_NIBBLE: u8 = u8::MAX;

const fn hex_nibbles() -> [u8; 256] {
    let mut table = [INVALID_HEX_NIBBLE; 256];
    let mut digit = 0u8;
    while digit < 10 {
        table[(b'0' + digit) as usize] = digit;
        digit += 1;
    }
    let mut letter = 0u8;
    while letter < 6 {
        let nibble = letter + 10;
        table[(b'a' + letter) as usize] = nibble;
        table[(b'A' + letter) as usize] = nibble;
        letter += 1;
    }
    table
}

const HEX_NIBBLES: [u8; 256] = hex_nibbles();

/// The send and receive slot for a `key-direction` setting, plus the slot an
/// incoming packet may also use while the direction is still ambiguous.
#[must_use]
pub fn resolve_key_direction(direction: i8) -> (usize, usize, usize) {
    match direction {
        1 | 2 => (1, 0, 1),
        d if d < 0 => (0, 0, 1),
        _ => (0, 1, 0),
    }
}

/// The long-form packet id a control channel sends: a sequence that advances
/// and a timestamp held until the sequence wraps.
#[derive(Clone, Copy, Debug, Default)]
pub struct LongPacketId {
    next_id: u32,
    timestamp: u32,
}

impl LongPacketId {
    #[must_use]
    pub fn with_timestamp(timestamp: u32) -> Self {
        Self {
            next_id: 0,
            timestamp,
        }
    }

    pub fn next(&mut self, now: u32) -> [u8; TLS_CONTROL_PACKET_ID_LENGTH] {
        if self.timestamp == 0 {
            self.timestamp = now;
        }
        if self.next_id == u32::MAX {
            if now > self.timestamp {
                self.timestamp = now;
            }
            self.next_id = 0;
        }
        self.next_id = self.next_id.wrapping_add(1);
        let mut packet_id = [0u8; TLS_CONTROL_PACKET_ID_LENGTH];
        packet_id[..4].copy_from_slice(&self.next_id.to_be_bytes());
        packet_id[4..].copy_from_slice(&self.timestamp.to_be_bytes());
        packet_id
    }
}

// --- HMAC, against the standard the PRF is defined in ---------------------

fn hmac_md5_prefixed(key: &[u8], prefix: Option<&[u8]>, suffix: &[&[u8]]) -> [u8; 16] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        block[..16].copy_from_slice(&md5::compute(key).0);
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner = md5::Context::new();
    let ipad = block.map(|byte| byte ^ 0x36);
    inner.consume(ipad);
    if let Some(prefix) = prefix {
        inner.consume(prefix);
    }
    for &part in suffix {
        inner.consume(part);
    }
    let digest = inner.finalize().0;
    let mut outer = md5::Context::new();
    let opad = block.map(|byte| byte ^ 0x5c);
    outer.consume(opad);
    outer.consume(digest);
    outer.finalize().0
}

fn hmac_md5(key: &[u8], parts: &[&[u8]]) -> [u8; 16] {
    hmac_md5_prefixed(key, None, parts)
}

fn hmac_sha1_with_key(key: &ring::hmac::Key, prefix: Option<&[u8]>, suffix: &[&[u8]]) -> [u8; 20] {
    let mut context = ring::hmac::Context::with_key(key);
    if let Some(prefix) = prefix {
        context.update(prefix);
    }
    for part in suffix {
        context.update(part);
    }
    let mut out = [0u8; 20];
    out.copy_from_slice(context.sign().as_ref());
    out
}

#[cfg(test)]
fn hmac_sha1(key: &[u8], parts: &[&[u8]]) -> [u8; 20] {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, key);
    hmac_sha1_with_key(&key, None, parts)
}

fn hmac_sha256_with_key(key: &ring::hmac::Key, parts: &[&[u8]]) -> [u8; 32] {
    let mut context = ring::hmac::Context::with_key(key);
    for part in parts {
        context.update(part);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(context.sign().as_ref());
    out
}

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key);
    hmac_sha256_with_key(&key, parts)
}

/// The HMAC a `tls-auth` key uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthDigest {
    Md5,
    Sha1,
    Sha256,
    Sha512,
}

impl AuthDigest {
    /// The name the reference's `auth` setting carries; an absent name is SHA1.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "" | "SHA1" => Some(Self::Sha1),
            "MD5" => Some(Self::Md5),
            "SHA256" => Some(Self::Sha256),
            "SHA512" => Some(Self::Sha512),
            _ => None,
        }
    }

    #[must_use]
    pub const fn size(self) -> usize {
        match self {
            Self::Md5 => 16,
            Self::Sha1 => 20,
            Self::Sha256 => 32,
            Self::Sha512 => 64,
        }
    }
}

fn constant_time_equal(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right) {
        diff |= a ^ b;
    }
    diff == 0
}

#[derive(Clone, Debug)]
struct AuthKey {
    bytes: Vec<u8>,
    hmac: Option<ring::hmac::Key>,
}

impl AuthKey {
    fn new(digest: AuthDigest, key: &[u8]) -> Self {
        let algorithm = match digest {
            AuthDigest::Md5 => None,
            AuthDigest::Sha1 => Some(ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY),
            AuthDigest::Sha256 => Some(ring::hmac::HMAC_SHA256),
            AuthDigest::Sha512 => Some(ring::hmac::HMAC_SHA512),
        };
        Self {
            bytes: key.to_vec(),
            hmac: algorithm.map(|algorithm| ring::hmac::Key::new(algorithm, key)),
        }
    }

    fn mac(&self, digest: AuthDigest, parts: &[&[u8]]) -> ([u8; 64], usize) {
        let len = digest.size();
        let mut out = [0u8; 64];
        if let Some(key) = &self.hmac {
            let mut context = ring::hmac::Context::with_key(key);
            for part in parts {
                context.update(part);
            }
            out[..len].copy_from_slice(context.sign().as_ref());
        } else {
            out[..len].copy_from_slice(&hmac_md5(&self.bytes, parts));
        }
        (out, len)
    }
}

/// The `tls-auth` control-channel wrapper: an HMAC and a long-form packet id
/// between the header and the body.
#[derive(Clone, Debug)]
pub struct ControlAuth {
    send_key: AuthKey,
    receive_keys: Vec<AuthKey>,
    digest: AuthDigest,
    send: LongPacketId,
    receive: ReplayWindow,
}

impl ControlAuth {
    #[must_use]
    pub fn new(key: &StaticKey, direction: i8, digest: AuthDigest) -> Self {
        let (send_slot, receive_slot, fallback_slot) = resolve_key_direction(direction);
        let size = digest.size();
        let send_key = AuthKey::new(digest, &key.slots[send_slot].hmac_key[..size]);
        let mut receive_keys = vec![AuthKey::new(
            digest,
            &key.slots[receive_slot].hmac_key[..size],
        )];
        if fallback_slot != receive_slot {
            receive_keys.push(AuthKey::new(
                digest,
                &key.slots[fallback_slot].hmac_key[..size],
            ));
        }
        Self {
            send_key,
            receive_keys,
            digest,
            send: LongPacketId::default(),
            receive: ReplayWindow::new(DEFAULT_REPLAY_WINDOW),
        }
    }

    /// Wrap a control packet, leaving a packet too short to carry a header
    /// untouched as the reference does.
    pub fn encode(&mut self, raw: &[u8], now_seconds: u32) -> Vec<u8> {
        if raw.len() < TLS_CONTROL_HEADER_LENGTH {
            return raw.to_vec();
        }
        let header = &raw[..TLS_CONTROL_HEADER_LENGTH];
        let body = &raw[TLS_CONTROL_HEADER_LENGTH..];
        let packet_id = self.send.next(now_seconds);
        let (digest, digest_len) = self
            .send_key
            .mac(self.digest, &[packet_id.as_slice(), header, body]);
        let mut out = Vec::with_capacity(raw.len() + digest_len + packet_id.len());
        out.extend_from_slice(header);
        out.extend_from_slice(&digest[..digest_len]);
        out.extend_from_slice(&packet_id);
        out.extend_from_slice(body);
        out
    }

    /// Unwrap a control packet. The first key whose tag matches and whose
    /// long-form id the replay window accepts is the sender.
    pub fn decode(&mut self, raw: &[u8]) -> Option<Vec<u8>> {
        let digest_size = self.digest.size();
        let minimum = TLS_CONTROL_HEADER_LENGTH + digest_size + TLS_CONTROL_PACKET_ID_LENGTH;
        if raw.len() < minimum {
            return None;
        }
        let header = &raw[..TLS_CONTROL_HEADER_LENGTH];
        let received = &raw[TLS_CONTROL_HEADER_LENGTH..TLS_CONTROL_HEADER_LENGTH + digest_size];
        let id_start = TLS_CONTROL_HEADER_LENGTH + digest_size;
        let packet_id = &raw[id_start..id_start + TLS_CONTROL_PACKET_ID_LENGTH];
        let body = &raw[id_start + TLS_CONTROL_PACKET_ID_LENGTH..];
        for key in &self.receive_keys {
            let (expected, expected_len) = key.mac(self.digest, &[packet_id, header, body]);
            if !constant_time_equal(received, &expected[..expected_len]) {
                continue;
            }
            let sequence = u32::from_be_bytes(packet_id[..4].try_into().unwrap());
            let timestamp = u32::from_be_bytes(packet_id[4..].try_into().unwrap());
            if !self.receive.accept_long_form(sequence, timestamp) {
                return None;
            }
            let mut out = Vec::with_capacity(header.len() + body.len());
            out.extend_from_slice(header);
            out.extend_from_slice(body);
            return Some(out);
        }
        None
    }
}

fn ctr_aes256_in_place(key: &[u8; 32], iv: &[u8; 16], data: &mut [u8]) {
    let mut cipher = ctr::Ctr128BE::<Aes256>::new_from_slices(key, iv)
        .expect("a 32-byte key and a 16-byte iv are valid");
    cipher.apply_keystream(data);
}

fn ctr_aes256(key: &[u8; 32], iv: &[u8; 16], data: &[u8]) -> Vec<u8> {
    let mut out = data.to_vec();
    ctr_aes256_in_place(key, iv, &mut out);
    out
}

/// One direction of a `tls-crypt` key: the AES-256-CTR key and the
/// HMAC-SHA256 key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CryptKeys {
    pub encrypt: [u8; 32],
    pub auth: [u8; 32],
}

#[derive(Clone, Debug)]
struct CryptDirection {
    keys: CryptKeys,
    auth: ring::hmac::Key,
}

impl CryptDirection {
    fn new(keys: CryptKeys) -> Self {
        let auth = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &keys.auth);
        Self { keys, auth }
    }
}

/// The `tls-crypt` control-channel wrapper: the body encrypted under a tag
/// derived from its own HMAC, packet id in the clear.
#[derive(Clone, Debug)]
pub struct ControlCrypt {
    send: CryptDirection,
    receive: Vec<CryptDirection>,
    send_state: LongPacketId,
    receive_state: ReplayWindow,
}

fn crypt_keys_from_slot(slot: &StaticKeySlot) -> CryptKeys {
    let mut encrypt = [0u8; 32];
    encrypt.copy_from_slice(&slot.cipher_key[..32]);
    let mut auth = [0u8; 32];
    auth.copy_from_slice(&slot.hmac_key[..32]);
    CryptKeys { encrypt, auth }
}

impl ControlCrypt {
    #[must_use]
    pub fn new(key: &StaticKey, direction: i8) -> Self {
        let (send_slot, receive_slot, fallback_slot) = resolve_key_direction(direction);
        let send = CryptDirection::new(crypt_keys_from_slot(&key.slots[send_slot]));
        let mut receive = vec![CryptDirection::new(crypt_keys_from_slot(
            &key.slots[receive_slot],
        ))];
        if fallback_slot != receive_slot {
            receive.push(CryptDirection::new(crypt_keys_from_slot(
                &key.slots[fallback_slot],
            )));
        }
        Self {
            send,
            receive,
            send_state: LongPacketId::default(),
            receive_state: ReplayWindow::new(DEFAULT_REPLAY_WINDOW),
        }
    }

    pub fn encode(&mut self, raw: &[u8], now_seconds: u32) -> Vec<u8> {
        if raw.len() < TLS_CONTROL_HEADER_LENGTH {
            return raw.to_vec();
        }
        let header = &raw[..TLS_CONTROL_HEADER_LENGTH];
        let body = &raw[TLS_CONTROL_HEADER_LENGTH..];
        let packet_id = self.send_state.next(now_seconds);
        let tag = hmac_sha256_with_key(&self.send.auth, &[header, packet_id.as_slice(), body]);
        let mut tag_iv = [0u8; 16];
        tag_iv.copy_from_slice(&tag[..16]);
        let mut out = Vec::with_capacity(header.len() + packet_id.len() + tag.len() + body.len());
        out.extend_from_slice(header);
        out.extend_from_slice(&packet_id);
        out.extend_from_slice(&tag);
        out.extend_from_slice(body);
        ctr_aes256_in_place(
            &self.send.keys.encrypt,
            &tag_iv,
            &mut out[header.len() + packet_id.len() + tag.len()..],
        );
        out
    }

    pub fn decode(&mut self, raw: &[u8]) -> Option<Vec<u8>> {
        let minimum =
            TLS_CONTROL_HEADER_LENGTH + TLS_CONTROL_PACKET_ID_LENGTH + TLS_CRYPT_TAG_LENGTH;
        if raw.len() < minimum {
            return None;
        }
        let header = &raw[..TLS_CONTROL_HEADER_LENGTH];
        let id_start = TLS_CONTROL_HEADER_LENGTH;
        let tag_start = id_start + TLS_CONTROL_PACKET_ID_LENGTH;
        let body_start = tag_start + TLS_CRYPT_TAG_LENGTH;
        let packet_id = &raw[id_start..tag_start];
        let tag = &raw[tag_start..body_start];
        let ciphertext = &raw[body_start..];
        let mut tag_iv = [0u8; 16];
        tag_iv.copy_from_slice(&tag[..16]);
        let mut out = Vec::with_capacity(header.len() + ciphertext.len());
        out.extend_from_slice(header);
        out.extend_from_slice(ciphertext);
        for direction in &self.receive {
            ctr_aes256_in_place(&direction.keys.encrypt, &tag_iv, &mut out[header.len()..]);
            let expected =
                hmac_sha256_with_key(&direction.auth, &[header, packet_id, &out[header.len()..]]);
            if !constant_time_equal(tag, &expected) {
                ctr_aes256_in_place(&direction.keys.encrypt, &tag_iv, &mut out[header.len()..]);
                continue;
            }
            let sequence = u32::from_be_bytes(packet_id[..4].try_into().unwrap());
            let timestamp = u32::from_be_bytes(packet_id[4..].try_into().unwrap());
            if !self.receive_state.accept_long_form(sequence, timestamp) {
                return None;
            }
            return Some(out);
        }
        None
    }
}

/// The trailing two-byte length of a wrapped `tls-crypt-v2` client key in a
/// control frame, if it is present and fits the frame.
#[must_use]
pub fn tls_crypt_v2_wrapped_key_length(frame: &[u8]) -> Option<usize> {
    if frame.len() < TLS_CONTROL_HEADER_LENGTH + 2 {
        return None;
    }
    let length = usize::from(u16::from_be_bytes(
        frame[frame.len() - 2..].try_into().ok()?,
    ));
    (length >= TLS_CRYPT_TAG_LENGTH + 2 && length <= frame.len() - TLS_CONTROL_HEADER_LENGTH)
        .then_some(length)
}

/// Unwrap the client key a `P_CONTROL_HARD_RESET_CLIENT_V3` or
/// `P_CONTROL_WKC_V1` frame appends: the tag is HMAC-SHA256 over the length and
/// the plaintext, and the tag's first block is the AES-256-CTR IV.
#[must_use]
pub fn unwrap_tls_crypt_v2_client_key(
    wrapped: &[u8],
    server_key: &[u8; TLS_CRYPT_V2_SERVER_KEY_LENGTH],
) -> Option<[u8; TLS_CRYPT_V2_CLIENT_KEY_DATA_LENGTH]> {
    if wrapped.len() < TLS_CRYPT_TAG_LENGTH + 2 {
        return None;
    }
    let length_bytes = &wrapped[wrapped.len() - 2..];
    if usize::from(u16::from_be_bytes(length_bytes.try_into().ok()?)) != wrapped.len() {
        return None;
    }
    let mut encrypt = [0u8; 32];
    encrypt.copy_from_slice(&server_key[..32]);
    let mut tag_iv = [0u8; 16];
    tag_iv.copy_from_slice(&wrapped[..16]);
    let ciphertext = &wrapped[TLS_CRYPT_TAG_LENGTH..wrapped.len() - 2];
    if ciphertext.len() == TLS_CRYPT_V2_CLIENT_KEY_DATA_LENGTH {
        let mut material = [0u8; TLS_CRYPT_V2_CLIENT_KEY_DATA_LENGTH];
        material.copy_from_slice(ciphertext);
        ctr_aes256_in_place(&encrypt, &tag_iv, &mut material);
        let expected = hmac_sha256(&server_key[64..96], &[length_bytes, material.as_slice()]);
        if !constant_time_equal(&wrapped[..TLS_CRYPT_TAG_LENGTH], &expected) {
            return None;
        }
        return Some(material);
    }
    let plaintext = ctr_aes256(&encrypt, &tag_iv, ciphertext);
    let expected = hmac_sha256(&server_key[64..96], &[length_bytes, plaintext.as_slice()]);
    if !constant_time_equal(&wrapped[..TLS_CRYPT_TAG_LENGTH], &expected) {
        return None;
    }
    if plaintext.len() < TLS_CRYPT_V2_CLIENT_KEY_DATA_LENGTH {
        return None;
    }
    let mut material = [0u8; TLS_CRYPT_V2_CLIENT_KEY_DATA_LENGTH];
    material.copy_from_slice(&plaintext[..TLS_CRYPT_V2_CLIENT_KEY_DATA_LENGTH]);
    Some(material)
}

/// A data-channel cipher this tree carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DataCipher {
    Aes128Gcm,
    Aes192Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
}

impl DataCipher {
    /// The reference spelling.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "AES-128-GCM" => Some(Self::Aes128Gcm),
            "AES-192-GCM" => Some(Self::Aes192Gcm),
            "AES-256-GCM" => Some(Self::Aes256Gcm),
            "CHACHA20-POLY1305" => Some(Self::ChaCha20Poly1305),
            _ => None,
        }
    }

    /// The key bytes a data slot uses.
    #[must_use]
    pub const fn key_length(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes192Gcm => 24,
            Self::Aes256Gcm | Self::ChaCha20Poly1305 => 32,
        }
    }
}

type Aes192Gcm = aes_gcm::AesGcm<aes_gcm::aes::Aes192, aes_gcm::aead::consts::U12>;

enum DirectionCipher {
    Aes128(crate::aesgcm::Aes128Gcm),
    Aes192(Box<Aes192Gcm>),
    Aes256(crate::aesgcm::Aes256Gcm),
    ChaCha20Poly1305,
}

impl std::fmt::Debug for DirectionCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Aes128(_) => "AES-128-GCM",
            Self::Aes192(_) => "AES-192-GCM",
            Self::Aes256(_) => "AES-256-GCM",
            Self::ChaCha20Poly1305 => "CHACHA20-POLY1305",
        })
    }
}

impl DirectionCipher {
    fn new(cipher: DataCipher, key: &[u8; 32]) -> Self {
        match cipher {
            DataCipher::Aes128Gcm => {
                let mut short = [0u8; 16];
                short.copy_from_slice(&key[..16]);
                Self::Aes128(crate::aesgcm::Aes128Gcm::new(&short))
            }
            DataCipher::Aes192Gcm => {
                use aes_gcm::KeyInit as _;
                Self::Aes192(Box::new(
                    Aes192Gcm::new_from_slice(&key[..24]).expect("a 24-byte key is valid AES-192"),
                ))
            }
            DataCipher::Aes256Gcm => Self::Aes256(crate::aesgcm::Aes256Gcm::new(key)),
            DataCipher::ChaCha20Poly1305 => Self::ChaCha20Poly1305,
        }
    }

    fn seal(
        &self,
        key: &[u8; 32],
        nonce: &[u8; 12],
        aad: &[u8],
        src: &[u8],
        dst: &mut [u8],
    ) -> [u8; 16] {
        match self {
            Self::Aes128(cipher) => cipher.seal_from(nonce, aad, src, dst),
            Self::Aes192(cipher) => {
                use aes_gcm::aead::AeadInOut as _;
                cipher
                    .encrypt_inout_detached(
                        &aes_gcm::Nonce::try_from(&nonce[..]).expect("length"),
                        aad,
                        aes_gcm::aead::inout::InOutBuf::new(src, dst)
                            .expect("one ciphertext for one plaintext"),
                    )
                    .expect("the length limits are the crate's own refusal conditions")
                    .into()
            }
            Self::Aes256(cipher) => cipher.seal_from(nonce, aad, src, dst),
            Self::ChaCha20Poly1305 => {
                crate::aead::chacha20_poly1305_seal_from(key, nonce, aad, src, dst)
            }
        }
    }

    fn seal_in_place(
        &self,
        key: &[u8; 32],
        nonce: &[u8; 12],
        aad: &[u8],
        buf: &mut [u8],
    ) -> [u8; 16] {
        match self {
            Self::Aes128(cipher) => cipher.seal_in_place(nonce, aad, buf),
            Self::Aes192(cipher) => {
                use aes_gcm::aead::AeadInOut as _;
                cipher
                    .encrypt_inout_detached(
                        &aes_gcm::Nonce::try_from(&nonce[..]).expect("length"),
                        aad,
                        (&mut buf[..]).into(),
                    )
                    .expect("the length limits are the crate's own refusal conditions")
                    .into()
            }
            Self::Aes256(cipher) => cipher.seal_in_place(nonce, aad, buf),
            Self::ChaCha20Poly1305 => {
                crate::aead::chacha20_poly1305_seal_in_place(key, nonce, aad, buf)
            }
        }
    }

    fn open_in_place(
        &self,
        key: &[u8; 32],
        nonce: &[u8; 12],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; 16],
    ) -> Option<usize> {
        match self {
            Self::Aes128(cipher) => cipher.open_in_place(nonce, aad, buf, tag),
            Self::Aes192(cipher) => {
                use aes_gcm::aead::AeadInOut as _;
                cipher
                    .decrypt_inout_detached(
                        &aes_gcm::Nonce::try_from(&nonce[..]).expect("length"),
                        aad,
                        (&mut buf[..]).into(),
                        &aes_gcm::Tag::try_from(&tag[..]).expect("length"),
                    )
                    .ok()?;
                Some(buf.len())
            }
            Self::Aes256(cipher) => cipher.open_in_place(nonce, aad, buf, tag),
            Self::ChaCha20Poly1305 => {
                crate::aead::chacha20_poly1305_decrypt_in_place(key, nonce, aad, buf, tag)
            }
        }
    }
}

struct AeadDirection {
    key: [u8; 32],
    iv_suffix: [u8; 8],
    cipher: DirectionCipher,
}

impl std::fmt::Debug for AeadDirection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AeadDirection")
            .field("cipher", &self.cipher)
            .finish_non_exhaustive()
    }
}

impl AeadDirection {
    fn from_slot(slot: &StaticKeySlot, key_length: usize, cipher: DataCipher) -> Self {
        let mut key = [0u8; 32];
        key[..key_length].copy_from_slice(&slot.cipher_key[..key_length]);
        let mut iv_suffix = [0u8; 8];
        iv_suffix.copy_from_slice(&slot.hmac_key[..8]);
        Self {
            cipher: DirectionCipher::new(cipher, &key),
            key,
            iv_suffix,
        }
    }

    fn nonce(&self, packet_id: u32) -> [u8; 12] {
        let mut nonce = [0u8; 12];
        nonce[..4].copy_from_slice(&packet_id.to_be_bytes());
        nonce[4..].copy_from_slice(&self.iv_suffix);
        nonce
    }
}

/// The AEAD data channel: `packet id || tag || ciphertext`, with the packet id
/// also in the nonce and the associated data.
#[derive(Debug)]
pub struct DataCodec {
    send: AeadDirection,
    receive: AeadDirection,
    replay: ReplayWindow,
}

fn aad_with_packet_id<'a>(
    aad_prefix: &[u8],
    packet_id: u32,
    stack: &'a mut [u8; 64],
    heap: &'a mut Vec<u8>,
) -> &'a [u8] {
    if aad_prefix.len() <= 60 {
        stack[..aad_prefix.len()].copy_from_slice(aad_prefix);
        stack[aad_prefix.len()..aad_prefix.len() + 4].copy_from_slice(&packet_id.to_be_bytes());
        &stack[..aad_prefix.len() + 4]
    } else {
        heap.reserve(aad_prefix.len() + 4);
        heap.extend_from_slice(aad_prefix);
        heap.extend_from_slice(&packet_id.to_be_bytes());
        heap.as_slice()
    }
}

impl DataCodec {
    /// Build from the 256-byte key material the PRF derives; a server swaps
    /// the two slots.
    pub fn new(
        key_material: &[u8],
        server: bool,
        cipher: DataCipher,
        replay_window_size: u32,
    ) -> Result<Self, &'static str> {
        if key_material.len() < 256 {
            return Err("data key material is shorter than 256 bytes");
        }
        let mut material = [0u8; 256];
        material.copy_from_slice(&key_material[..256]);
        let key = StaticKey::from_material(&material);
        let (send_slot, receive_slot) = if server { (1, 0) } else { (0, 1) };
        let key_length = cipher.key_length();
        let window_size = if replay_window_size == 0 {
            DEFAULT_REPLAY_WINDOW
        } else {
            replay_window_size
        };
        Ok(Self {
            send: AeadDirection::from_slot(&key.slots[send_slot], key_length, cipher),
            receive: AeadDirection::from_slot(&key.slots[receive_slot], key_length, cipher),
            replay: ReplayWindow::new(window_size),
        })
    }

    /// Seal one payload, returning the on-wire bytes.
    pub fn encode(&self, packet_id: u32, aad_prefix: &[u8], payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(PACKET_ID_LENGTH + TLS_DATA_TAG_LENGTH + payload.len());
        self.encode_append(packet_id, aad_prefix, payload, &mut out);
        out
    }

    /// Append `packet id || tag || ciphertext` to `out` without staging copies.
    pub fn encode_append(
        &self,
        packet_id: u32,
        aad_prefix: &[u8],
        payload: &[u8],
        out: &mut Vec<u8>,
    ) {
        let start = out.len();
        out.extend_from_slice(&packet_id.to_be_bytes());
        out.resize(
            start + PACKET_ID_LENGTH + TLS_DATA_TAG_LENGTH + payload.len(),
            0,
        );
        let mut stack = [0u8; 64];
        let mut heap = Vec::new();
        let additional = aad_with_packet_id(aad_prefix, packet_id, &mut stack, &mut heap);
        let nonce = self.send.nonce(packet_id);
        let end = start + PACKET_ID_LENGTH + TLS_DATA_TAG_LENGTH;
        let tag = {
            let dst = &mut out[end..];
            self.send
                .cipher
                .seal(&self.send.key, &nonce, additional, payload, dst)
        };
        out[start + PACKET_ID_LENGTH..end].copy_from_slice(&tag);
    }

    /// Seal `buf` in place; the caller has already reserved the header and passes only the payload.
    pub fn seal_in_place(&self, packet_id: u32, aad_prefix: &[u8], buf: &mut [u8]) -> [u8; 16] {
        let mut stack = [0u8; 64];
        let mut heap = Vec::new();
        let additional = aad_with_packet_id(aad_prefix, packet_id, &mut stack, &mut heap);
        let nonce = self.send.nonce(packet_id);
        self.send
            .cipher
            .seal_in_place(&self.send.key, &nonce, additional, buf)
    }

    /// Open one payload in place after checking its packet id; a replayed id is refused after the tag verifies.
    pub fn open_in_place(
        &mut self,
        packet_id: u32,
        aad_prefix: &[u8],
        buf: &mut [u8],
        tag: &[u8; 16],
    ) -> Option<usize> {
        let mut stack = [0u8; 64];
        let mut heap = Vec::new();
        let additional = aad_with_packet_id(aad_prefix, packet_id, &mut stack, &mut heap);
        let nonce = self.receive.nonce(packet_id);
        let opened =
            self.receive
                .cipher
                .open_in_place(&self.receive.key, &nonce, additional, buf, tag)?;
        if !self.replay.accept(packet_id) {
            return None;
        }
        Some(opened)
    }

    /// Open one payload; a replayed packet id is refused after the tag verifies.
    pub fn decode(&mut self, aad_prefix: &[u8], payload: &[u8]) -> Option<(u32, Vec<u8>)> {
        if payload.len() < PACKET_ID_LENGTH + TLS_DATA_TAG_LENGTH {
            return None;
        }
        let packet_id = u32::from_be_bytes(payload[..4].try_into().unwrap());
        let mut tag = [0u8; TLS_DATA_TAG_LENGTH];
        tag.copy_from_slice(&payload[4..4 + TLS_DATA_TAG_LENGTH]);
        let mut plaintext = payload[4 + TLS_DATA_TAG_LENGTH..].to_vec();
        let opened = self.open_in_place(packet_id, aad_prefix, &mut plaintext, &tag)?;
        plaintext.truncate(opened);
        Some((packet_id, plaintext))
    }
}

/// The block size every CBC cipher `OpenVPN` negotiates uses.
pub const CBC_BLOCK_SIZE: usize = 16;

/// An AES-CBC data-channel cipher this tree carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CbcCipher {
    Aes128Cbc,
    Aes192Cbc,
    Aes256Cbc,
}

impl CbcCipher {
    /// The reference spelling.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "AES-128-CBC" => Some(Self::Aes128Cbc),
            "AES-192-CBC" => Some(Self::Aes192Cbc),
            "AES-256-CBC" => Some(Self::Aes256Cbc),
            _ => None,
        }
    }

    /// The key bytes a data slot uses.
    #[must_use]
    pub const fn key_length(self) -> usize {
        match self {
            Self::Aes128Cbc => 16,
            Self::Aes192Cbc => 24,
            Self::Aes256Cbc => 32,
        }
    }
}

#[derive(Clone, Debug)]
enum AesBlock {
    Aes128(Aes128),
    Aes192(Aes192),
    Aes256(Aes256),
}

impl AesBlock {
    fn new(key_length: usize, key: &[u8]) -> Self {
        match key_length {
            16 => Self::Aes128(Aes128::new_from_slice(&key[..16]).expect("a 16-byte AES-128 key")),
            24 => Self::Aes192(Aes192::new_from_slice(&key[..24]).expect("a 24-byte AES-192 key")),
            32 => Self::Aes256(Aes256::new_from_slice(&key[..32]).expect("a 32-byte AES-256 key")),
            _ => unreachable!("a data cipher key is 16, 24 or 32 bytes"),
        }
    }

    fn encrypt_block(&self, block: &mut [u8; CBC_BLOCK_SIZE]) {
        match self {
            Self::Aes128(cipher) => {
                let typed: &mut Block<Aes128> =
                    (&mut block[..]).try_into().expect("a 16-byte block");
                cipher.encrypt_block(typed);
            }
            Self::Aes192(cipher) => {
                let typed: &mut Block<Aes192> =
                    (&mut block[..]).try_into().expect("a 16-byte block");
                cipher.encrypt_block(typed);
            }
            Self::Aes256(cipher) => {
                let typed: &mut Block<Aes256> =
                    (&mut block[..]).try_into().expect("a 16-byte block");
                cipher.encrypt_block(typed);
            }
        }
    }

    fn decrypt_block(&self, block: &mut [u8; CBC_BLOCK_SIZE]) {
        match self {
            Self::Aes128(cipher) => {
                let typed: &mut Block<Aes128> =
                    (&mut block[..]).try_into().expect("a 16-byte block");
                cipher.decrypt_block(typed);
            }
            Self::Aes192(cipher) => {
                let typed: &mut Block<Aes192> =
                    (&mut block[..]).try_into().expect("a 16-byte block");
                cipher.decrypt_block(typed);
            }
            Self::Aes256(cipher) => {
                let typed: &mut Block<Aes256> =
                    (&mut block[..]).try_into().expect("a 16-byte block");
                cipher.decrypt_block(typed);
            }
        }
    }
}

fn cbc_encrypt_blocks(block: &AesBlock, iv: &[u8; CBC_BLOCK_SIZE], data: &mut [u8]) {
    let mut previous = *iv;
    for chunk in data.as_chunks_mut::<CBC_BLOCK_SIZE>().0 {
        for (byte, mask) in chunk.iter_mut().zip(previous.iter()) {
            *byte ^= mask;
        }
        block.encrypt_block(chunk);
        previous.copy_from_slice(chunk);
    }
}

fn cbc_decrypt_blocks(block: &AesBlock, iv: &[u8; CBC_BLOCK_SIZE], data: &mut [u8]) {
    let mut previous = *iv;
    for chunk in data.as_chunks_mut::<CBC_BLOCK_SIZE>().0 {
        let mut ciphertext = [0u8; CBC_BLOCK_SIZE];
        ciphertext.copy_from_slice(chunk);
        block.decrypt_block(chunk);
        for (byte, mask) in chunk.iter_mut().zip(previous.iter()) {
            *byte ^= mask;
        }
        previous = ciphertext;
    }
}

fn pkcs7_unpad(data: &[u8], block_size: usize) -> Option<&[u8]> {
    let padding = usize::from(*data.last()?);
    if padding == 0 || padding > block_size || padding > data.len() {
        return None;
    }
    let start = data.len() - padding;
    if data[start..]
        .iter()
        .any(|byte| usize::from(*byte) != padding)
    {
        return None;
    }
    Some(&data[..start])
}

fn split_verified<'a>(
    auth: Option<AuthDigest>,
    key: Option<&AuthKey>,
    payload: &'a [u8],
) -> Option<&'a [u8]> {
    let Some(auth) = auth else {
        return Some(payload);
    };
    let key = key?;
    let size = auth.size();
    if payload.len() < size {
        return None;
    }
    let (tag, rest) = payload.split_at(size);
    let (expected, expected_len) = key.mac(auth, &[rest]);
    constant_time_equal(tag, &expected[..expected_len]).then_some(rest)
}

#[derive(Clone, Debug)]
struct CbcDirection {
    cipher: AesBlock,
    hmac_key: Option<AuthKey>,
}

impl CbcDirection {
    fn from_slot(slot: &StaticKeySlot, cipher: CbcCipher, auth: Option<AuthDigest>) -> Self {
        Self {
            cipher: AesBlock::new(cipher.key_length(), &slot.cipher_key),
            hmac_key: auth.map(|digest| AuthKey::new(digest, &slot.hmac_key[..digest.size()])),
        }
    }
}

/// The CBC data channel: `hmac || iv || ciphertext`, where the plaintext is a
/// four-byte packet id and PKCS#7 padding. The caller supplies the IV so a
/// record is replayable; the endpoint draws it from its own randomness.
#[derive(Clone, Debug)]
pub struct CbcDataCodec {
    auth: Option<AuthDigest>,
    send: CbcDirection,
    receive: CbcDirection,
    replay: ReplayWindow,
}

impl CbcDataCodec {
    /// Build from the 256-byte key material the PRF derives; a server swaps
    /// the two slots. `None` auth carries no HMAC, as `auth NONE` does.
    pub fn new(
        key_material: &[u8],
        server: bool,
        cipher: CbcCipher,
        auth: Option<AuthDigest>,
        replay_window_size: u32,
    ) -> Result<Self, &'static str> {
        if key_material.len() < 256 {
            return Err("data key material is shorter than 256 bytes");
        }
        let mut material = [0u8; 256];
        material.copy_from_slice(&key_material[..256]);
        let key = StaticKey::from_material(&material);
        let (send_slot, receive_slot) = if server { (1, 0) } else { (0, 1) };
        let window_size = if replay_window_size == 0 {
            DEFAULT_REPLAY_WINDOW
        } else {
            replay_window_size
        };
        Ok(Self {
            auth,
            send: CbcDirection::from_slot(&key.slots[send_slot], cipher, auth),
            receive: CbcDirection::from_slot(&key.slots[receive_slot], cipher, auth),
            replay: ReplayWindow::new(window_size),
        })
    }

    /// Seal one payload, returning the on-wire bytes.
    #[must_use]
    pub fn encode(&self, packet_id: u32, iv: &[u8; CBC_BLOCK_SIZE], payload: &[u8]) -> Vec<u8> {
        let tag_size = self.auth.map_or(0, AuthDigest::size);
        let mut out = Vec::with_capacity(
            tag_size + CBC_BLOCK_SIZE + PACKET_ID_LENGTH + payload.len() + CBC_BLOCK_SIZE,
        );
        out.resize(tag_size, 0);
        out.extend_from_slice(iv);
        let ciphertext_start = out.len();
        out.extend_from_slice(&packet_id.to_be_bytes());
        out.extend_from_slice(payload);
        let padding = CBC_BLOCK_SIZE - (PACKET_ID_LENGTH + payload.len()) % CBC_BLOCK_SIZE;
        out.resize(out.len() + padding, padding as u8);
        cbc_encrypt_blocks(&self.send.cipher, iv, &mut out[ciphertext_start..]);
        if let (Some(auth), Some(key)) = (self.auth, self.send.hmac_key.as_ref()) {
            let (tag, tag_len) = key.mac(auth, &[&out[tag_size..]]);
            out[..tag_size].copy_from_slice(&tag[..tag_len]);
        }
        out
    }

    /// Open one payload; a replayed packet id is refused after the tag verifies.
    pub fn decode(&mut self, payload: &[u8]) -> Option<(u32, Vec<u8>)> {
        let protected = split_verified(self.auth, self.receive.hmac_key.as_ref(), payload)?;
        if protected.len() < CBC_BLOCK_SIZE * 2 || !protected.len().is_multiple_of(CBC_BLOCK_SIZE) {
            return None;
        }
        let mut iv = [0u8; CBC_BLOCK_SIZE];
        iv.copy_from_slice(&protected[..CBC_BLOCK_SIZE]);
        let mut plaintext = protected[CBC_BLOCK_SIZE..].to_vec();
        cbc_decrypt_blocks(&self.receive.cipher, &iv, &mut plaintext);
        let (plaintext_len, packet_id) = {
            let unpadded = pkcs7_unpad(&plaintext, CBC_BLOCK_SIZE)?;
            if unpadded.len() < PACKET_ID_LENGTH {
                return None;
            }
            let packet_id = u32::from_be_bytes(unpadded[..PACKET_ID_LENGTH].try_into().unwrap());
            (unpadded.len(), packet_id)
        };
        if !self.replay.accept(packet_id) {
            return None;
        }
        plaintext.truncate(plaintext_len);
        plaintext.copy_within(PACKET_ID_LENGTH.., 0);
        plaintext.truncate(plaintext_len - PACKET_ID_LENGTH);
        Some((packet_id, plaintext))
    }
}

/// An AES stream data-channel cipher this tree carries. `OpenVPN` retained
/// CFB and OFB for compatibility after CBC and AEAD replaced them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamCipher {
    Aes128Cfb,
    Aes192Cfb,
    Aes256Cfb,
    Aes128Ofb,
    Aes192Ofb,
    Aes256Ofb,
}

impl StreamCipher {
    /// The reference spelling.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "AES-128-CFB" => Some(Self::Aes128Cfb),
            "AES-192-CFB" => Some(Self::Aes192Cfb),
            "AES-256-CFB" => Some(Self::Aes256Cfb),
            "AES-128-OFB" => Some(Self::Aes128Ofb),
            "AES-192-OFB" => Some(Self::Aes192Ofb),
            "AES-256-OFB" => Some(Self::Aes256Ofb),
            _ => None,
        }
    }

    /// The key bytes a data slot uses.
    #[must_use]
    pub const fn key_length(self) -> usize {
        match self {
            Self::Aes128Cfb | Self::Aes128Ofb => 16,
            Self::Aes192Cfb | Self::Aes192Ofb => 24,
            Self::Aes256Cfb | Self::Aes256Ofb => 32,
        }
    }

    const fn mode(self) -> StreamMode {
        match self {
            Self::Aes128Cfb | Self::Aes192Cfb | Self::Aes256Cfb => StreamMode::Cfb,
            Self::Aes128Ofb | Self::Aes192Ofb | Self::Aes256Ofb => StreamMode::Ofb,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StreamMode {
    Cfb,
    Ofb,
}

fn cfb_xor(cipher: &AesBlock, encrypt: bool, iv: &mut [u8; CBC_BLOCK_SIZE], data: &mut [u8]) {
    let mut offset = 0;
    while offset < data.len() {
        let count = (data.len() - offset).min(CBC_BLOCK_SIZE);
        let mut stream = *iv;
        cipher.encrypt_block(&mut stream);
        let chunk = &mut data[offset..offset + count];
        let mut feedback = [0u8; CBC_BLOCK_SIZE];
        if !encrypt {
            feedback[..count].copy_from_slice(chunk);
        }
        for (byte, key) in chunk.iter_mut().zip(stream.iter()) {
            *byte ^= key;
        }
        if encrypt {
            feedback[..count].copy_from_slice(chunk);
        }
        cfb_feed(iv, &feedback[..count]);
        offset += count;
    }
}

fn cfb_feed(iv: &mut [u8; CBC_BLOCK_SIZE], feedback: &[u8]) {
    let count = feedback.len();
    if count == CBC_BLOCK_SIZE {
        iv.copy_from_slice(feedback);
        return;
    }
    iv.copy_within(count.., 0);
    iv[CBC_BLOCK_SIZE - count..].copy_from_slice(feedback);
}

fn ofb_xor(cipher: &AesBlock, iv: &mut [u8; CBC_BLOCK_SIZE], data: &mut [u8]) {
    let mut offset = 0;
    while offset < data.len() {
        cipher.encrypt_block(iv);
        let count = (data.len() - offset).min(CBC_BLOCK_SIZE);
        for (byte, key) in data[offset..offset + count].iter_mut().zip(iv.iter()) {
            *byte ^= key;
        }
        offset += count;
    }
}

#[derive(Clone, Debug)]
struct StreamDirection {
    cipher: AesBlock,
    mode: StreamMode,
    hmac_key: Option<AuthKey>,
}

impl StreamDirection {
    fn from_slot(slot: &StaticKeySlot, cipher: StreamCipher, auth: Option<AuthDigest>) -> Self {
        Self {
            cipher: AesBlock::new(cipher.key_length(), &slot.cipher_key),
            mode: cipher.mode(),
            hmac_key: auth.map(|digest| AuthKey::new(digest, &slot.hmac_key[..digest.size()])),
        }
    }

    fn apply(&self, encrypt: bool, iv: &mut [u8; CBC_BLOCK_SIZE], data: &mut [u8]) {
        match self.mode {
            StreamMode::Cfb => cfb_xor(&self.cipher, encrypt, iv, data),
            StreamMode::Ofb => ofb_xor(&self.cipher, iv, data),
        }
    }
}

/// The stream data channel: `hmac || iv || ciphertext`, where the IV is the
/// packet id and the caller's session timestamp and the HMAC covers the IV and
/// ciphertext. A replayed long-form id is refused.
#[derive(Clone, Debug)]
pub struct StreamDataCodec {
    auth: Option<AuthDigest>,
    send: StreamDirection,
    receive: StreamDirection,
    replay: ReplayWindow,
}

impl StreamDataCodec {
    /// Build from the 256-byte key material the PRF derives; a server swaps
    /// the two slots. `None` auth carries no HMAC, as `auth NONE` does.
    pub fn new(
        key_material: &[u8],
        server: bool,
        cipher: StreamCipher,
        auth: Option<AuthDigest>,
        replay_window_size: u32,
    ) -> Result<Self, &'static str> {
        if key_material.len() < 256 {
            return Err("data key material is shorter than 256 bytes");
        }
        let mut material = [0u8; 256];
        material.copy_from_slice(&key_material[..256]);
        let key = StaticKey::from_material(&material);
        let (send_slot, receive_slot) = if server { (1, 0) } else { (0, 1) };
        let window_size = if replay_window_size == 0 {
            DEFAULT_REPLAY_WINDOW
        } else {
            replay_window_size
        };
        Ok(Self {
            auth,
            send: StreamDirection::from_slot(&key.slots[send_slot], cipher, auth),
            receive: StreamDirection::from_slot(&key.slots[receive_slot], cipher, auth),
            replay: ReplayWindow::new(window_size),
        })
    }

    /// Seal one payload under the session timestamp, returning the wire bytes.
    #[must_use]
    pub fn encode(&self, packet_id: u32, timestamp: u32, payload: &[u8]) -> Vec<u8> {
        let mut header = [0u8; CBC_BLOCK_SIZE];
        header[..PACKET_ID_LENGTH].copy_from_slice(&packet_id.to_be_bytes());
        header[PACKET_ID_LENGTH..PACKET_ID_LENGTH * 2].copy_from_slice(&timestamp.to_be_bytes());
        let tag_size = self.auth.map_or(0, AuthDigest::size);
        let mut out = Vec::with_capacity(tag_size + CBC_BLOCK_SIZE + payload.len());
        out.resize(tag_size, 0);
        out.extend_from_slice(&header);
        let ciphertext_start = out.len();
        out.extend_from_slice(payload);
        let mut state = header;
        self.send
            .apply(true, &mut state, &mut out[ciphertext_start..]);
        if let (Some(auth), Some(key)) = (self.auth, self.send.hmac_key.as_ref()) {
            let (tag, tag_len) = key.mac(auth, &[&out[tag_size..]]);
            out[..tag_size].copy_from_slice(&tag[..tag_len]);
        }
        out
    }

    /// Open one payload; a replayed long-form id is refused after the tag
    /// verifies.
    pub fn decode(&mut self, payload: &[u8]) -> Option<(u32, Vec<u8>)> {
        let protected = split_verified(self.auth, self.receive.hmac_key.as_ref(), payload)?;
        if protected.len() <= CBC_BLOCK_SIZE {
            return None;
        }
        let mut iv = [0u8; CBC_BLOCK_SIZE];
        iv.copy_from_slice(&protected[..CBC_BLOCK_SIZE]);
        let packet_id = u32::from_be_bytes(iv[..PACKET_ID_LENGTH].try_into().unwrap());
        let timestamp = u32::from_be_bytes(
            iv[PACKET_ID_LENGTH..PACKET_ID_LENGTH * 2]
                .try_into()
                .unwrap(),
        );
        let mut plaintext = protected[CBC_BLOCK_SIZE..].to_vec();
        self.receive.apply(false, &mut iv, &mut plaintext);
        if !self.replay.accept_long_form(packet_id, timestamp) {
            return None;
        }
        Some((packet_id, plaintext))
    }
}

// --- Key method 2 ---------------------------------------------------------

/// The fresh randomness a key-method-2 exchange contributes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeySource {
    /// The client's 48-byte pre-master; empty in a server message.
    pub pre_master: Vec<u8>,
    pub random1: [u8; 32],
    pub random2: [u8; 32],
}

/// A key-method-2 message: the option string, the credentials and the
/// peer-info.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeyMethod2Message {
    pub options_string: String,
    pub username: String,
    pub password: String,
    pub peer_info: String,
    pub key_source: KeySource,
}

fn write_length_prefixed(out: &mut Vec<u8>, value: &str) -> Result<(), &'static str> {
    let bytes = value.as_bytes();
    let length = bytes.len() + 1;
    let length = u16::try_from(length).map_err(|_| "key-method string is longer than 65535")?;
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(bytes);
    out.push(0);
    Ok(())
}

struct Cursor<'a> {
    buf: &'a [u8],
    position: usize,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, position: 0 }
    }

    fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        let end = self.position.checked_add(count)?;
        let slice = self.buf.get(self.position..end)?;
        self.position = end;
        Some(slice)
    }

    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.position)
    }

    fn length_prefixed(&mut self) -> Option<String> {
        let length = u16::from_be_bytes(self.take(2)?.try_into().unwrap()) as usize;
        if length == 0 {
            return Some(String::new());
        }
        let mut bytes = self.take(length)?.to_vec();
        if bytes.last() == Some(&0) {
            bytes.pop();
        }
        String::from_utf8(bytes).ok()
    }

    fn skip_length_prefixed(&mut self) -> Option<()> {
        let length = u16::from_be_bytes(self.take(2)?.try_into().unwrap()) as usize;
        if length == 0 {
            return Some(());
        }
        let bytes = self.take(length)?;
        let bytes = bytes.strip_suffix(&[0]).unwrap_or(bytes);
        std::str::from_utf8(bytes).ok().map(|_| ())
    }
}

impl KeyMethod2Message {
    /// Write the payload a key-method-2 exchange sends. `from_server` is true
    /// when this is the server's reply, which carries no pre-master.
    pub fn encode(&self, from_server: bool) -> Result<Vec<u8>, &'static str> {
        let length_prefixed = |value: &str| 2 + value.len() + 1;
        let capacity = 4
            + 1
            + if from_server { 0 } else { 48 }
            + 64
            + length_prefixed(&self.options_string)
            + length_prefixed(&self.username)
            + length_prefixed(&self.password)
            + length_prefixed(&self.peer_info);
        let mut out = Vec::with_capacity(capacity);
        out.extend_from_slice(&0u32.to_be_bytes());
        out.push(KEY_METHOD_2);
        if !from_server {
            if self.key_source.pre_master.len() != 48 {
                return Err("client key source pre-master must be 48 bytes");
            }
            out.extend_from_slice(&self.key_source.pre_master);
        }
        if self.key_source.random1.len() != 32 || self.key_source.random2.len() != 32 {
            return Err("key source randoms must be 32 bytes");
        }
        out.extend_from_slice(&self.key_source.random1);
        out.extend_from_slice(&self.key_source.random2);
        write_length_prefixed(&mut out, &self.options_string)?;
        write_length_prefixed(&mut out, &self.username)?;
        write_length_prefixed(&mut out, &self.password)?;
        write_length_prefixed(&mut out, &self.peer_info)?;
        Ok(out)
    }

    /// Read a key-method-2 payload. A message that ends after the option
    /// string, as an openvpn3 server's does, leaves the rest empty.
    pub fn decode(payload: &[u8], from_server: bool) -> Result<Self, &'static str> {
        let mut cursor = Cursor::new(payload);
        let _reserved = cursor.take(4).ok_or("key-method payload is too short")?;
        let method = *cursor
            .take(1)
            .ok_or("key-method payload is too short")?
            .first()
            .unwrap();
        if method & 0x0f != KEY_METHOD_2 {
            return Err("unsupported key-method");
        }
        let mut message = Self::default();
        if !from_server {
            message.key_source.pre_master = cursor
                .take(48)
                .ok_or("key-method payload has no pre-master")?
                .to_vec();
        }
        message
            .key_source
            .random1
            .copy_from_slice(cursor.take(32).ok_or("key-method payload has no random1")?);
        message
            .key_source
            .random2
            .copy_from_slice(cursor.take(32).ok_or("key-method payload has no random2")?);
        message.options_string = cursor
            .length_prefixed()
            .ok_or("key-method payload has no option string")?;
        if cursor.remaining() > 0 {
            message.username = cursor
                .length_prefixed()
                .ok_or("key-method username is truncated")?;
        }
        if cursor.remaining() > 0 {
            message.password = cursor
                .length_prefixed()
                .ok_or("key-method password is truncated")?;
        }
        if cursor.remaining() > 0 {
            message.peer_info = cursor
                .length_prefixed()
                .ok_or("key-method peer-info is truncated")?;
        }
        Ok(message)
    }

    pub(crate) fn decode_server_key_source(payload: &[u8]) -> Result<KeySource, &'static str> {
        let mut cursor = Cursor::new(payload);
        let _reserved = cursor.take(4).ok_or("key-method payload is too short")?;
        let method = *cursor
            .take(1)
            .ok_or("key-method payload is too short")?
            .first()
            .unwrap();
        if method & 0x0f != KEY_METHOD_2 {
            return Err("unsupported key-method");
        }
        let mut random1 = [0u8; 32];
        random1.copy_from_slice(cursor.take(32).ok_or("key-method payload has no random1")?);
        let mut random2 = [0u8; 32];
        random2.copy_from_slice(cursor.take(32).ok_or("key-method payload has no random2")?);
        cursor
            .skip_length_prefixed()
            .ok_or("key-method payload has no option string")?;
        if cursor.remaining() > 0 {
            cursor
                .skip_length_prefixed()
                .ok_or("key-method username is truncated")?;
        }
        if cursor.remaining() > 0 {
            cursor
                .skip_length_prefixed()
                .ok_or("key-method password is truncated")?;
        }
        if cursor.remaining() > 0 {
            cursor
                .skip_length_prefixed()
                .ok_or("key-method peer-info is truncated")?;
        }
        Ok(KeySource {
            pre_master: Vec::new(),
            random1,
            random2,
        })
    }
}

fn tls1_phash_md5(secret: &[u8], seed: &[&[u8]], output_length: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(output_length);
    let mut iteration = hmac_md5_prefixed(secret, None, seed);
    while out.len() < output_length {
        let block = hmac_md5_prefixed(secret, Some(&iteration[..]), seed);
        let take = (output_length - out.len()).min(block.len());
        out.extend_from_slice(&block[..take]);
        if out.len() >= output_length {
            break;
        }
        iteration = hmac_md5_prefixed(secret, Some(&iteration[..]), &[]);
    }
    out
}

fn tls1_phash_sha1_xor(secret: &[u8], seed: &[&[u8]], out: &mut [u8]) {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, secret);
    let mut offset = 0usize;
    let mut iteration = hmac_sha1_with_key(&key, None, seed);
    while offset < out.len() {
        let block = hmac_sha1_with_key(&key, Some(&iteration[..]), seed);
        let take = (out.len() - offset).min(block.len());
        for (target, byte) in out[offset..offset + take].iter_mut().zip(&block[..take]) {
            *target ^= byte;
        }
        offset += take;
        if offset >= out.len() {
            break;
        }
        iteration = hmac_sha1_with_key(&key, Some(&iteration[..]), &[]);
    }
}

fn tls1_prf_parts(secret: &[u8], seed: &[&[u8]], output_length: usize) -> Vec<u8> {
    if output_length == 0 {
        return Vec::new();
    }
    let half = secret.len() / 2;
    let split = half + (secret.len() & 1);
    let first = &secret[..split];
    let second = &secret[half..half + split];
    let mut out = tls1_phash_md5(first, seed, output_length);
    tls1_phash_sha1_xor(second, seed, &mut out);
    out
}

/// The `OpenVPN` TLS-1 PRF: MD5 over the first half of the secret XOR SHA-1 over
/// the second.
#[must_use]
pub fn openvpn_tls1_prf(secret: &[u8], seed: &[u8], output_length: usize) -> Vec<u8> {
    tls1_prf_parts(secret, &[seed], output_length)
}

/// The labelled PRF over both session ids.
#[must_use]
pub fn openvpn_prf(
    secret: &[u8],
    label: &[u8],
    client_seed: &[u8],
    server_seed: &[u8],
    client_session_id: &[u8],
    server_session_id: &[u8],
    output_length: usize,
) -> Vec<u8> {
    tls1_prf_parts(
        secret,
        &[
            label,
            client_seed,
            server_seed,
            client_session_id,
            server_session_id,
        ],
        output_length,
    )
}

/// Derive the 256-byte data-channel key material from the key-method-2 source.
#[must_use]
pub fn derive_key_material(
    client_pre_master: &[u8],
    client_random1: &[u8],
    server_random1: &[u8],
    client_random2: &[u8],
    server_random2: &[u8],
    client_session_id: &SessionId,
    server_session_id: &SessionId,
) -> [u8; 256] {
    let master = openvpn_prf(
        client_pre_master,
        b"OpenVPN master secret",
        client_random1,
        server_random1,
        &[],
        &[],
        48,
    );
    let key_material = openvpn_prf(
        &master,
        b"OpenVPN key expansion",
        client_random2,
        server_random2,
        &client_session_id.0,
        &server_session_id.0,
        256,
    );
    let mut material = [0u8; 256];
    material.copy_from_slice(&key_material);
    material
}

/// A value from a `KEY=VALUE` peer-info line.
#[must_use]
pub fn peer_info_value<'a>(peer_info: &'a str, key: &str) -> Option<&'a str> {
    for line in peer_info.split('\n') {
        let line = line.trim_end_matches('\r');
        if let Some((name, value)) = line.split_once('=')
            && name == key
        {
            return Some(value);
        }
    }
    None
}

/// The peer's `IV_PROTO` bitmask, if it sent one.
#[must_use]
pub fn peer_info_iv_proto(peer_info: &str) -> Option<u32> {
    peer_info_value(peer_info, "IV_PROTO")?.parse().ok()
}

/// The peer's `IV_MTU`, if it sent a non-zero one.
#[must_use]
pub fn peer_info_mtu(peer_info: &str) -> Option<u32> {
    let mtu: u32 = peer_info_value(peer_info, "IV_MTU")?.parse().ok()?;
    (mtu != 0).then_some(mtu)
}

/// The comma-separated options of a `PUSH_REPLY` control payload. The command
/// is compared case-insensitively and a bare reply is an empty list; any other
/// payload is not one.
#[must_use]
pub fn push_reply_options(payload: &str) -> Option<Vec<&str>> {
    push_command_options(payload, "PUSH_REPLY")
}

/// The comma-separated options of a `PUSH_UPDATE`, with the same grammar.
#[must_use]
pub fn push_update_options(payload: &str) -> Option<Vec<&str>> {
    push_command_options(payload, "PUSH_UPDATE")
}

fn push_command_options<'a>(payload: &'a str, command: &str) -> Option<Vec<&'a str>> {
    let mut parts = payload.split(',');
    if !parts.next()?.trim().eq_ignore_ascii_case(command) {
        return None;
    }
    let mut selected = Vec::with_capacity(payload.len() / 16 + 1);
    selected.extend(parts.map(str::trim).filter(|option| !option.is_empty()));
    Some(selected)
}

/// The value of one option in a `PUSH_REPLY`, splitting it at the first space.
#[must_use]
pub fn push_reply_value<'a>(payload: &'a str, key: &str) -> Option<&'a str> {
    push_command_value(payload, "PUSH_REPLY", key)
}

/// The value of one option in a `PUSH_UPDATE`, splitting it at the first space.
#[must_use]
pub fn push_update_value<'a>(payload: &'a str, key: &str) -> Option<&'a str> {
    push_command_value(payload, "PUSH_UPDATE", key)
}

fn push_command_value<'a>(payload: &'a str, command: &str, key: &str) -> Option<&'a str> {
    let mut parts = payload.split(',');
    if !parts.next()?.trim().eq_ignore_ascii_case(command) {
        return None;
    }
    parts
        .map(str::trim)
        .filter(|option| !option.is_empty())
        .find_map(|option| {
            let (name, value) = option.split_once(' ')?;
            (name == key).then_some(value)
        })
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use super::*;

    fn material() -> [u8; 256] {
        let mut material = [0u8; 256];
        for (index, byte) in material.iter_mut().enumerate() {
            *byte = index as u8;
        }
        material
    }

    #[test]
    fn the_standard_hmac_vectors_hold() {
        let key = [0x0bu8; 20];
        // RFC 2104 / RFC 4231 case 1.
        assert_eq!(
            hmac_md5(&[0x0bu8; 16], &[b"Hi There".as_slice()]),
            [
                0x92, 0x94, 0x72, 0x7a, 0x36, 0x38, 0xbb, 0x1c, 0x13, 0xf4, 0x8e, 0xf8, 0x15, 0x8b,
                0xfc, 0x9d
            ]
        );
        assert_eq!(
            hmac_sha1(&key, &[b"Hi There".as_slice()]),
            [
                0xb6, 0x17, 0x31, 0x86, 0x55, 0x05, 0x72, 0x64, 0xe2, 0x8b, 0xc0, 0xb6, 0xfb, 0x37,
                0x8c, 0x8e, 0xf1, 0x46, 0xbe, 0x00
            ]
        );
        assert_eq!(
            hmac_sha256(&key, &[b"Hi There".as_slice()]),
            [
                0xb0, 0x34, 0x4c, 0x61, 0xd8, 0xdb, 0x38, 0x53, 0x5c, 0xa8, 0xaf, 0xce, 0xaf, 0x0b,
                0xf1, 0x2b, 0x88, 0x1d, 0xc2, 0x00, 0xc9, 0x83, 0x3d, 0xa7, 0x26, 0xe9, 0x37, 0x6c,
                0x2e, 0x32, 0xcf, 0xf7
            ]
        );
    }

    #[test]
    fn a_control_packet_round_trips_with_its_acks_and_payload() {
        let mut packet = Packet::new(Opcode::CONTROL_V1, 3, b"tls record".to_vec());
        packet.local_session_id = SessionId([1, 2, 3, 4, 5, 6, 7, 8]);
        packet.acknowledgment_ids = vec![10, 11];
        packet.remote_session_id = SessionId([9, 8, 7, 6, 5, 4, 3, 2]);
        packet.id = 12;
        let wire = packet.serialize().expect("serializes");
        assert_eq!(Packet::parse(&wire).unwrap(), packet);
    }

    #[test]
    fn a_data_v2_packet_carries_the_peer_id() {
        let mut packet = Packet::new(Opcode::DATA_V2, 1, b"payload".to_vec());
        packet.peer_id = PeerId([7, 8, 9]);
        let wire = packet.serialize().expect("serializes");
        assert_eq!(wire[0], (9 << 3) | 1);
        assert_eq!(&wire[1..4], &[7, 8, 9]);
        assert_eq!(Packet::parse(&wire).unwrap(), packet);
    }

    #[test]
    fn a_short_packet_is_refused() {
        assert_eq!(Packet::parse(&[]), Err(PacketError::TooShort));
        assert_eq!(Packet::parse(&[9 << 3]), Err(PacketError::TooShort));
        assert_eq!(Packet::parse(&[4 << 3, 0]), Err(PacketError::TooShort));
    }

    #[test]
    fn shifting_a_bitmap_matches_the_word_by_word_reference_at_every_shift() {
        fn reference(bitmap: &mut [u64], shift: u32) {
            let word_shift = usize::try_from(shift / 64).unwrap_or(0);
            let bit_shift = shift % 64;
            for target in (0..bitmap.len()).rev() {
                let source = target.checked_sub(word_shift);
                let mut result = 0u64;
                if let Some(source) = source {
                    result = bitmap[source].wrapping_shl(bit_shift);
                    if bit_shift > 0 && source > 0 {
                        result |= bitmap[source - 1].wrapping_shr(64 - bit_shift);
                    }
                }
                bitmap[target] = result;
            }
        }
        for len in 1..=40usize {
            for shift in 0..=(len as u32 * 64 + 130) {
                let base: Vec<u64> = (0..len)
                    .map(|i| (i as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0xdead_beef_cafe_babe)
                    .collect();
                let mut want = base.clone();
                let mut got = base;
                reference(&mut want, shift);
                shift_bitmap(&mut got, shift);
                assert_eq!(got, want, "len {len} shift {shift}");
            }
        }
    }

    #[test]
    fn the_replay_window_admits_reorders_within_its_size_and_refuses_replays() {
        let mut window = ReplayWindow::new(64);
        assert!(window.accept(1));
        assert!(window.accept(3));
        assert!(window.accept(2));
        assert!(!window.accept(2));
        assert!(window.accept(64));
        assert!(!window.accept(1));
        assert!(!window.accept(0));
    }

    #[test]
    fn the_long_form_window_refuses_a_timestamp_that_goes_backwards() {
        let mut window = ReplayWindow::new(64);
        assert!(window.accept_long_form(1, 100));
        assert!(window.accept_long_form(2, 100));
        assert!(!window.accept_long_form(3, 99));
        assert!(window.accept_long_form(1, 101));
        assert!(window.accept_long_form(2, 101));
    }

    #[test]
    fn a_zero_sized_window_only_takes_the_next_id() {
        let mut window = ReplayWindow::new(0);
        assert!(window.accept(1));
        assert!(!window.accept(3));
        assert!(window.accept(2));
        assert!(!window.accept(2));
    }

    #[test]
    fn a_static_key_parses_from_raw_bytes_and_from_hex() {
        let raw = material();
        let parsed = StaticKey::parse(&raw).expect("raw");
        assert_eq!(parsed.slots[0].cipher_key[..4], [0, 1, 2, 3]);
        assert_eq!(parsed.slots[1].hmac_key[63], 255);

        let mut hex = String::new();
        for byte in raw {
            write!(&mut hex, "{byte:02x}").unwrap();
        }
        let text = format!(
            "-----BEGIN OpenVPN Static key V1-----\n{hex}\n-----END OpenVPN Static key V1-----"
        );
        assert_eq!(StaticKey::parse(text.as_bytes()).expect("hex"), parsed);
        assert!(StaticKey::parse(b"too short").is_err());
    }

    fn auth_key() -> StaticKey {
        StaticKey::from_material(&material())
    }

    #[test]
    fn tls_auth_round_trips_and_refuses_a_tampered_or_replayed_packet() {
        let key = auth_key();
        let mut client = ControlAuth::new(&key, 0, AuthDigest::Sha1);
        let mut server = ControlAuth::new(&key, 1, AuthDigest::Sha1);
        let mut packet = Packet::new(Opcode::CONTROL_V1, 0, b"hello".to_vec());
        packet.local_session_id = SessionId([1; 8]);
        packet.id = 1;
        let raw = packet.serialize().unwrap();
        let wrapped = client.encode(&raw, 1_000);
        assert_eq!(server.decode(&wrapped).as_deref(), Some(raw.as_slice()));
        assert!(server.decode(&wrapped).is_none(), "a replay is refused");

        let mut tampered = wrapped.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xff;
        assert!(server.decode(&tampered).is_none());
    }

    #[test]
    fn tls_crypt_round_trips_and_refuses_a_tampered_packet() {
        let key = auth_key();
        let mut client = ControlCrypt::new(&key, 0);
        let mut server = ControlCrypt::new(&key, 1);
        let mut packet = Packet::new(Opcode::CONTROL_V1, 0, b"a tls record".to_vec());
        packet.local_session_id = SessionId([2; 8]);
        packet.id = 1;
        let raw = packet.serialize().unwrap();
        let wrapped = client.encode(&raw, 1_000);
        assert_eq!(server.decode(&wrapped).as_deref(), Some(raw.as_slice()));
        assert!(server.decode(&wrapped).is_none());

        let mut tampered = wrapped.clone();
        tampered[12] ^= 0x01;
        assert!(server.decode(&tampered).is_none());
    }

    fn key_material() -> [u8; 256] {
        let mut material = [0u8; 256];
        for (index, byte) in material.iter_mut().enumerate() {
            *byte = (index as u8).wrapping_mul(7).wrapping_add(3);
        }
        material
    }

    #[test]
    fn the_aead_data_channel_round_trips_both_directions() {
        assert_eq!(
            DataCipher::from_name("AES-192-GCM"),
            Some(DataCipher::Aes192Gcm)
        );
        assert_eq!(DataCipher::Aes192Gcm.key_length(), 24);
        for cipher in [
            DataCipher::Aes128Gcm,
            DataCipher::Aes192Gcm,
            DataCipher::Aes256Gcm,
            DataCipher::ChaCha20Poly1305,
        ] {
            let client =
                DataCodec::new(&key_material(), false, cipher, DEFAULT_REPLAY_WINDOW).unwrap();
            let mut server =
                DataCodec::new(&key_material(), true, cipher, DEFAULT_REPLAY_WINDOW).unwrap();
            let wire = client.encode(1, b"", b"a packet");
            assert_eq!(u32::from_be_bytes(wire[..4].try_into().unwrap()), 1);
            let (id, plaintext) = server.decode(b"", &wire).expect("server opens it");
            assert_eq!(id, 1);
            assert_eq!(plaintext, b"a packet");
            assert!(server.decode(b"", &wire).is_none(), "a replay is refused");
        }
    }

    #[test]
    fn a_tampered_data_packet_is_refused() {
        let mut server = DataCodec::new(
            &key_material(),
            true,
            DataCipher::Aes256Gcm,
            DEFAULT_REPLAY_WINDOW,
        )
        .unwrap();
        let client = DataCodec::new(
            &key_material(),
            false,
            DataCipher::Aes256Gcm,
            DEFAULT_REPLAY_WINDOW,
        )
        .unwrap();
        let mut wire = client.encode(7, b"aad", b"plaintext");
        let last = wire.len() - 1;
        wire[last] ^= 0xff;
        assert!(server.decode(b"aad", &wire).is_none());
    }

    #[test]
    fn key_method_2_round_trips_both_messages() {
        let client = KeyMethod2Message {
            options_string: "V4,dev-type tun".to_owned(),
            username: "user".to_owned(),
            password: "pass".to_owned(),
            peer_info: "IV_PROTO=34\nIV_MTU=1400\n".to_owned(),
            key_source: KeySource {
                pre_master: vec![5u8; 48],
                random1: [6u8; 32],
                random2: [7u8; 32],
            },
        };
        let encoded = client.encode(false).unwrap();
        let parsed = KeyMethod2Message::decode(&encoded, false).unwrap();
        assert_eq!(parsed, client);

        let mut server = client.clone();
        server.key_source.pre_master.clear();
        let encoded = server.encode(true).unwrap();
        let parsed = KeyMethod2Message::decode(&encoded, true).unwrap();
        assert_eq!(parsed, server);
    }

    #[test]
    fn a_key_method_message_may_end_after_its_option_string() {
        let mut message = KeyMethod2Message {
            options_string: "V4".to_owned(),
            key_source: KeySource {
                pre_master: vec![1u8; 48],
                random1: [2u8; 32],
                random2: [3u8; 32],
            },
            ..KeyMethod2Message::default()
        };
        let mut encoded = message.encode(false).unwrap();
        // Drop the three trailing empty strings, as an openvpn3 server does.
        encoded.truncate(encoded.len() - 6);
        let parsed = KeyMethod2Message::decode(&encoded, false).unwrap();
        assert_eq!(parsed.options_string, "V4");
        assert_eq!(parsed.username, "");
        message.options_string = "V4".to_owned();
        assert_eq!(parsed.key_source, message.key_source);
    }

    #[test]
    fn the_prf_is_deterministic_and_the_derivation_is_256_bytes() {
        let first = openvpn_tls1_prf(b"secret", b"seed", 64);
        assert_eq!(first, openvpn_tls1_prf(b"secret", b"seed", 64));
        assert_eq!(first.len(), 64);
        let material = derive_key_material(
            &[1u8; 48],
            &[2u8; 32],
            &[3u8; 32],
            &[4u8; 32],
            &[5u8; 32],
            &SessionId([6u8; 8]),
            &SessionId([7u8; 8]),
        );
        assert_eq!(material.len(), 256);
        assert_ne!(&material[..32], &material[32..64]);
    }

    #[test]
    fn peer_info_reads_its_values() {
        let peer_info = "IV_VER=2.6.14\nIV_PROTO=34\nIV_MTU=1400\n";
        assert_eq!(peer_info_iv_proto(peer_info), Some(34));
        assert_eq!(peer_info_mtu(peer_info), Some(1400));
        assert_eq!(peer_info_value(peer_info, "IV_VER"), Some("2.6.14"));
        assert_eq!(peer_info_mtu("IV_MTU=0\n"), None);
    }

    #[test]
    fn a_push_reply_splits_into_its_options() {
        let reply = "PUSH_REPLY,route 10.8.0.0 10.8.0.255,topology net30,ping 10,ping-restart 60,ifconfig 10.8.0.6 10.8.0.5,peer-id 0,cipher AES-256-GCM";
        let options = push_reply_options(reply).expect("a push reply");
        assert_eq!(options.len(), 7);
        assert_eq!(options[0], "route 10.8.0.0 10.8.0.255");
        assert_eq!(push_reply_value(reply, "cipher"), Some("AES-256-GCM"));
        assert_eq!(push_reply_value(reply, "peer-id"), Some("0"));
        assert_eq!(push_reply_value(reply, "missing"), None);
        assert_eq!(
            push_reply_value("PUSH_REPLY,persist-key,ping 10", "persist-key"),
            None
        );
        assert_eq!(push_reply_options("PUSH_REPLY"), Some(Vec::new()));
        assert_eq!(push_reply_options("AUTH_FAILED"), None);
        assert_eq!(push_reply_options("PUSH_REPLYx"), None);
        assert_eq!(
            push_reply_options("push_reply,ping 10"),
            Some(vec!["ping 10"])
        );
    }

    #[test]
    fn a_push_update_splits_into_its_options() {
        let update = "PUSH_UPDATE,ping 10,dns 10.8.0.1";
        assert_eq!(
            push_update_options(update),
            Some(vec!["ping 10", "dns 10.8.0.1"])
        );
        assert_eq!(push_update_value(update, "dns"), Some("10.8.0.1"));
        assert_eq!(push_update_options("PUSH_UPDATE"), Some(Vec::new()));
        assert_eq!(push_update_options("PUSH_REPLY,ping 10"), None);
    }

    #[test]
    fn aes_cbc_matches_the_known_vector() {
        let key = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
            0x1c, 0x1d, 0x1e, 0x1f,
        ];
        let mut block = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        let cipher = AesBlock::new(32, &key);
        cbc_encrypt_blocks(&cipher, &[0u8; CBC_BLOCK_SIZE], &mut block);
        assert_eq!(
            block,
            [
                0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf, 0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49,
                0x60, 0x89,
            ]
        );
    }

    #[test]
    fn a_cbc_record_is_hmac_iv_ciphertext_and_round_trips() {
        let key_material = material();
        let iv = [0x5au8; CBC_BLOCK_SIZE];
        let tag_size = AuthDigest::Sha256.size();
        let client = CbcDataCodec::new(
            &key_material,
            false,
            CbcCipher::Aes256Cbc,
            Some(AuthDigest::Sha256),
            64,
        )
        .unwrap();
        assert_eq!(
            CbcCipher::from_name("AES-256-CBC"),
            Some(CbcCipher::Aes256Cbc)
        );
        assert_eq!(CbcCipher::from_name("BF-CBC"), None);

        let encoded = client.encode(1, &iv, b"hello");
        assert_eq!(encoded.len(), tag_size + CBC_BLOCK_SIZE * 2);
        assert_eq!(&encoded[tag_size..tag_size + CBC_BLOCK_SIZE], &iv);

        let mut server = CbcDataCodec::new(
            &key_material,
            true,
            CbcCipher::Aes256Cbc,
            Some(AuthDigest::Sha256),
            64,
        )
        .unwrap();
        assert_eq!(server.decode(&encoded), Some((1, b"hello".to_vec())));
        assert_eq!(server.decode(&encoded), None);

        let mut forged = encoded.clone();
        forged[0] ^= 1;
        let mut other = CbcDataCodec::new(
            &key_material,
            true,
            CbcCipher::Aes256Cbc,
            Some(AuthDigest::Sha256),
            64,
        )
        .unwrap();
        assert_eq!(other.decode(&forged), None);
    }

    #[test]
    fn a_cbc_record_without_auth_is_iv_then_ciphertext() {
        let key_material = material();
        let iv = [1u8; CBC_BLOCK_SIZE];
        let sender =
            CbcDataCodec::new(&key_material, false, CbcCipher::Aes128Cbc, None, 64).unwrap();
        let mut receiver =
            CbcDataCodec::new(&key_material, true, CbcCipher::Aes128Cbc, None, 64).unwrap();
        let encoded = sender.encode(7, &iv, &[0xabu8; 12]);
        assert_eq!(encoded.len(), CBC_BLOCK_SIZE * 3);
        assert_eq!(&encoded[..CBC_BLOCK_SIZE], &iv);
        assert_eq!(receiver.decode(&encoded), Some((7, vec![0xab; 12])));
    }

    #[test]
    fn aes_cfb_matches_the_nist_vector() {
        let key = [
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
            0x4f, 0x3c,
        ];
        let mut iv = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        let mut data = [
            0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93,
            0x17, 0x2a, 0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c, 0x9e, 0xb7, 0x6f, 0xac,
            0x45, 0xaf, 0x8e, 0x51,
        ];
        let cipher = AesBlock::new(16, &key);
        cfb_xor(&cipher, true, &mut iv, &mut data);
        assert_eq!(
            data,
            [
                0x3b, 0x3f, 0xd9, 0x2e, 0xb7, 0x2d, 0xad, 0x20, 0x33, 0x34, 0x49, 0xf8, 0xe8, 0x3c,
                0xfb, 0x4a, 0xc8, 0xa6, 0x45, 0x37, 0xa0, 0xb3, 0xa9, 0x3f, 0xcd, 0xe3, 0xcd, 0xad,
                0x9f, 0x1c, 0xe5, 0x8b,
            ]
        );
        let mut iv = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        cfb_xor(&cipher, false, &mut iv, &mut data);
        assert_eq!(
            data,
            [
                0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93,
                0x17, 0x2a, 0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c, 0x9e, 0xb7, 0x6f, 0xac,
                0x45, 0xaf, 0x8e, 0x51,
            ]
        );
    }

    #[test]
    fn aes_ofb_matches_the_nist_vector() {
        let key = [
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
            0x4f, 0x3c,
        ];
        let mut iv = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        let mut data = [
            0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93,
            0x17, 0x2a, 0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c, 0x9e, 0xb7, 0x6f, 0xac,
            0x45, 0xaf, 0x8e, 0x51,
        ];
        let cipher = AesBlock::new(16, &key);
        ofb_xor(&cipher, &mut iv, &mut data);
        assert_eq!(
            data,
            [
                0x3b, 0x3f, 0xd9, 0x2e, 0xb7, 0x2d, 0xad, 0x20, 0x33, 0x34, 0x49, 0xf8, 0xe8, 0x3c,
                0xfb, 0x4a, 0x77, 0x89, 0x50, 0x8d, 0x16, 0x91, 0x8f, 0x03, 0xf5, 0x3c, 0x52, 0xda,
                0xc5, 0x4e, 0xd8, 0x25,
            ]
        );
    }

    #[test]
    fn a_stream_record_is_hmac_iv_ciphertext_and_round_trips() {
        let key_material = material();
        let tag_size = AuthDigest::Sha256.size();
        let sender = StreamDataCodec::new(
            &key_material,
            false,
            StreamCipher::Aes128Cfb,
            Some(AuthDigest::Sha256),
            64,
        )
        .unwrap();
        let mut receiver = StreamDataCodec::new(
            &key_material,
            true,
            StreamCipher::Aes128Cfb,
            Some(AuthDigest::Sha256),
            64,
        )
        .unwrap();
        assert_eq!(
            StreamCipher::from_name("AES-128-CFB"),
            Some(StreamCipher::Aes128Cfb)
        );
        assert_eq!(StreamCipher::from_name("AES-128-CBC"), None);

        let encoded = sender.encode(9, 0x1122_3344, b"hello");
        assert_eq!(encoded.len(), tag_size + CBC_BLOCK_SIZE + 5);
        assert_eq!(&encoded[tag_size..tag_size + 4], &9u32.to_be_bytes());
        assert_eq!(
            &encoded[tag_size + 4..tag_size + 8],
            &0x1122_3344u32.to_be_bytes()
        );
        assert_eq!(&encoded[tag_size + 8..tag_size + CBC_BLOCK_SIZE], &[0u8; 8]);
        assert_eq!(receiver.decode(&encoded), Some((9, b"hello".to_vec())));
        assert_eq!(receiver.decode(&encoded), None);

        let mut forged = encoded;
        forged[0] ^= 1;
        let mut other = StreamDataCodec::new(
            &key_material,
            true,
            StreamCipher::Aes128Cfb,
            Some(AuthDigest::Sha256),
            64,
        )
        .unwrap();
        assert_eq!(other.decode(&forged), None);
    }

    #[test]
    fn a_stream_record_without_auth_and_a_partial_block_round_trips() {
        let key_material = material();
        let sender =
            StreamDataCodec::new(&key_material, false, StreamCipher::Aes256Ofb, None, 64).unwrap();
        let mut receiver =
            StreamDataCodec::new(&key_material, true, StreamCipher::Aes256Ofb, None, 64).unwrap();
        let encoded = sender.encode(3, 1, &[0x5au8; 21]);
        assert_eq!(encoded.len(), CBC_BLOCK_SIZE + 21);
        assert_eq!(receiver.decode(&encoded), Some((3, vec![0x5a; 21])));
    }

    #[test]
    fn a_wrapped_tls_crypt_v2_client_key_unwraps() {
        let server_key = [0x11u8; TLS_CRYPT_V2_SERVER_KEY_LENGTH];
        let material = [0x42u8; TLS_CRYPT_V2_CLIENT_KEY_DATA_LENGTH];
        let mut plaintext = material.to_vec();
        plaintext.extend_from_slice(&7u32.to_be_bytes());
        let length = (TLS_CRYPT_TAG_LENGTH + plaintext.len() + 2) as u16;
        let length_bytes = length.to_be_bytes();
        let tag = hmac_sha256(
            &server_key[64..96],
            &[&length_bytes[..], plaintext.as_slice()],
        );
        let mut tag_iv = [0u8; 16];
        tag_iv.copy_from_slice(&tag[..16]);
        let mut encrypt = [0u8; 32];
        encrypt.copy_from_slice(&server_key[..32]);
        let ciphertext = ctr_aes256(&encrypt, &tag_iv, &plaintext);
        let mut wrapped = Vec::new();
        wrapped.extend_from_slice(&tag);
        wrapped.extend_from_slice(&ciphertext);
        wrapped.extend_from_slice(&length_bytes);
        assert_eq!(
            unwrap_tls_crypt_v2_client_key(&wrapped, &server_key),
            Some(material)
        );
        let mut frame = vec![0u8; TLS_CONTROL_HEADER_LENGTH];
        frame.extend_from_slice(&wrapped);
        assert_eq!(tls_crypt_v2_wrapped_key_length(&frame), Some(wrapped.len()));
        wrapped[0] ^= 1;
        assert_eq!(unwrap_tls_crypt_v2_client_key(&wrapped, &server_key), None);
    }
}
