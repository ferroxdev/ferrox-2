#![allow(
    dead_code,
    clippy::assigning_clones,
    clippy::borrow_deref_ref,
    clippy::cast_precision_loss,
    clippy::clone_on_ref_ptr,
    clippy::collapsible_if,
    clippy::explicit_auto_deref,
    clippy::explicit_iter_loop,
    clippy::field_reassign_with_default,
    clippy::if_not_else,
    clippy::items_after_statements,
    clippy::manual_clamp,
    clippy::manual_is_multiple_of,
    clippy::manual_let_else,
    clippy::manual_memcpy,
    clippy::manual_range_contains,
    clippy::many_single_char_names,
    clippy::match_like_matches_macro,
    clippy::match_same_arms,
    clippy::missing_const_for_fn,
    clippy::needless_collect,
    clippy::needless_continue,
    clippy::needless_pass_by_value,
    clippy::needless_range_loop,
    clippy::option_if_let_else,
    clippy::redundant_closure_for_method_calls,
    clippy::redundant_else,
    clippy::ref_option,
    clippy::return_self_not_must_use,
    clippy::semicolon_if_nothing_returned,
    clippy::similar_names,
    clippy::single_match,
    clippy::single_match_else,
    clippy::struct_excessive_bools,
    clippy::struct_field_names,
    clippy::suboptimal_flops,
    clippy::too_many_arguments,
    clippy::too_many_lines,
    clippy::trivially_copy_pass_by_ref,
    clippy::type_complexity,
    clippy::unchecked_time_subtraction,
    clippy::unnested_or_patterns,
    clippy::unnecessary_lazy_evaluations,
    clippy::unnecessary_wraps,
    clippy::unused_self
)]
use std::any::Any;
use std::collections::VecDeque;
use std::io;
use std::sync::Arc;

use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::quic::{
    Connection, DirectionalKeys, HeaderProtectionKey, KeyChange, Keys, PacketKey, PacketKeySet,
    Secrets, Suite, Tag, Version as TlsVersion,
};
use rustls::{CipherSuite, Error as TlsError};

use crate::shadowquic_jls::{
    JlsClientConfig, JlsServerConfig, authenticate_client_hello, client_connection,
    complete_handshake_message, server_connection, verify_server_hello,
};
use crate::shadowquic_quic::crypto::{self, ExportKeyingMaterialError, UnsupportedVersion};
use crate::shadowquic_quic::transport_parameters::TransportParameters;
use crate::shadowquic_quic::types::{
    ConnectError, ConnectionId, Side, TransportError, TransportErrorCode,
};

pub(crate) const QUIC_VERSION_1: u32 = 0x0000_0001;
pub(crate) const QUIC_VERSION_2: u32 = 0x6b33_43cf;

const TP_VERSION_INFORMATION: u64 = 0x11;
const TP_MAX_DATAGRAM_FRAME_SIZE: u64 = 0x20;
const RETRY_INTEGRITY_KEY_V1: [u8; 16] = [
    0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e,
];
const RETRY_INTEGRITY_NONCE_V1: [u8; 12] = [
    0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb,
];
const RETRY_INTEGRITY_KEY_DRAFT: [u8; 16] = [
    0xcc, 0xce, 0x18, 0x7e, 0xd0, 0x9a, 0x09, 0xd0, 0x57, 0x28, 0x15, 0x5a, 0x6c, 0xb9, 0x6b, 0xe1,
];
const RETRY_INTEGRITY_NONCE_DRAFT: [u8; 12] = [
    0xe5, 0x49, 0x30, 0xf9, 0x7f, 0x21, 0x36, 0xf0, 0x53, 0x0a, 0x8c, 0x1c,
];
const RETRY_INTEGRITY_KEY_V2: [u8; 16] = [
    0x8f, 0xb4, 0xb0, 0x1b, 0x56, 0xac, 0x48, 0xe2, 0x60, 0xfb, 0xcb, 0xce, 0xad, 0x7c, 0xcc, 0x92,
];
const RETRY_INTEGRITY_NONCE_V2: [u8; 12] = [
    0xd8, 0x69, 0x69, 0xbc, 0x2d, 0x7c, 0x6d, 0x99, 0x90, 0xef, 0xb0, 0x4a,
];

fn read_varint(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let first = *buf.get(*pos)?;
    let len = match first >> 6 {
        0 => 1,
        1 => 2,
        2 => 4,
        3 => 8,
        _ => unreachable!(),
    };
    let end = (*pos).checked_add(len)?;
    let slice = buf.get(*pos..end)?;
    let mut value = u64::from(first & 0x3f);
    for byte in &slice[1..] {
        value = (value << 8) | u64::from(*byte);
    }
    *pos = end;
    Some(value)
}

fn write_varint(out: &mut Vec<u8>, value: u64) {
    if value < 0x40 {
        out.push(value as u8);
    } else if value < 0x4000 {
        out.push(((value >> 8) as u8) | 0x40);
        out.push(value as u8);
    } else if value < 0x4000_0000 {
        out.push(((value >> 24) as u8) | 0x80);
        out.push((value >> 16) as u8);
        out.push((value >> 8) as u8);
        out.push(value as u8);
    } else {
        out.push(((value >> 56) as u8) | 0xc0);
        out.extend_from_slice(&value.to_be_bytes()[1..]);
    }
}

fn flip_type_bits(first: &mut u8) {
    *first = (*first & !0x30) | (((*first >> 4).wrapping_add(1) & 0x03) << 4);
}

fn unflip_type_bits(first: &mut u8) {
    *first = (*first & !0x30) | (((*first >> 4).wrapping_sub(1) & 0x03) << 4);
}

fn normalize_datagram(buf: &mut [u8], incoming: bool) {
    let mut pos = 0usize;
    while pos + 5 <= buf.len() {
        if buf[pos] & 0x80 == 0 {
            break;
        }
        let version = u32::from_be_bytes([buf[pos + 1], buf[pos + 2], buf[pos + 3], buf[pos + 4]]);
        if version == 0 {
            break;
        }
        let wire_type = (buf[pos] >> 4) & 0x03;
        let internal_type = if version == QUIC_VERSION_2 && incoming {
            (wire_type + 3) & 0x03
        } else {
            wire_type
        };
        if version == QUIC_VERSION_2 {
            if incoming {
                unflip_type_bits(&mut buf[pos]);
            } else {
                flip_type_bits(&mut buf[pos]);
            }
        }
        let Some(dcid_len) = buf.get(pos + 5).copied().map(usize::from) else {
            break;
        };
        let mut cursor = pos + 6;
        if cursor
            .checked_add(dcid_len)
            .is_none_or(|end| end > buf.len())
        {
            break;
        }
        cursor += dcid_len;
        let Some(scid_len) = buf.get(cursor).copied().map(usize::from) else {
            break;
        };
        cursor += 1;
        if cursor
            .checked_add(scid_len)
            .is_none_or(|end| end > buf.len())
        {
            break;
        }
        cursor += scid_len;
        if internal_type == 0x03 {
            break;
        }
        if internal_type == 0x00 {
            let Some(token_len) = read_varint(buf, &mut cursor) else {
                break;
            };
            let Ok(token_len) = usize::try_from(token_len) else {
                break;
            };
            if cursor
                .checked_add(token_len)
                .is_none_or(|end| end > buf.len())
            {
                break;
            }
            cursor += token_len;
        }
        let Some(payload_len) = read_varint(buf, &mut cursor) else {
            break;
        };
        let Ok(payload_len) = usize::try_from(payload_len) else {
            break;
        };
        let Some(next) = cursor.checked_add(payload_len) else {
            break;
        };
        if next > buf.len() {
            break;
        }
        pos = next;
    }
}

pub(crate) fn normalize_incoming(buf: &mut [u8]) {
    normalize_datagram(buf, true);
}

pub(crate) fn normalize_outgoing(buf: &mut [u8]) {
    normalize_datagram(buf, false);
}

fn transport_error(reason: &str) -> TransportError {
    TransportError::new(
        TransportErrorCode::TRANSPORT_PARAMETER_ERROR,
        reason.to_owned(),
    )
}

fn varint(value: u32) -> [u8; 4] {
    value.to_be_bytes()
}

fn parse_version_information(raw: &[u8]) -> Result<Option<(u32, Vec<u32>)>, TransportError> {
    let mut pos = 0usize;
    let mut found = None;
    while pos < raw.len() {
        let id = read_varint(raw, &mut pos)
            .ok_or_else(|| transport_error("malformed transport parameter id"))?;
        let len = read_varint(raw, &mut pos)
            .ok_or_else(|| transport_error("malformed transport parameter length"))?;
        let len =
            usize::try_from(len).map_err(|_| transport_error("transport parameter too long"))?;
        let end = pos
            .checked_add(len)
            .ok_or_else(|| transport_error("transport parameter overflows"))?;
        let value = raw
            .get(pos..end)
            .ok_or_else(|| transport_error("transport parameter out of bounds"))?;
        if id == TP_VERSION_INFORMATION {
            if found.is_some() {
                return Err(transport_error("duplicate version_information"));
            }
            if value.len() < 8 || !value.len().is_multiple_of(4) {
                return Err(transport_error("malformed version_information"));
            }
            let chosen = u32::from_be_bytes([value[0], value[1], value[2], value[3]]);
            if chosen == 0 {
                return Err(transport_error("zero chosen version"));
            }
            let mut available = Vec::with_capacity((value.len() - 4) / 4);
            for chunk in value[4..].as_chunks::<4>().0 {
                let version = u32::from_be_bytes(*chunk);
                if version == 0 {
                    return Err(transport_error("zero available version"));
                }
                available.push(version);
            }
            if !available.contains(&chosen) {
                return Err(transport_error(
                    "chosen version absent from available_versions",
                ));
            }
            found = Some((chosen, available));
        }
        pos = end;
    }
    Ok(found)
}

fn version_info_payload(chosen: u32, versions: &[u32]) -> Vec<u8> {
    let mut list = versions.to_vec();
    if list.is_empty() {
        list.push(chosen);
    }
    if !list.contains(&chosen) {
        list.push(chosen);
    }
    let mut payload = Vec::with_capacity(4 + list.len() * 4);
    payload.extend_from_slice(&varint(chosen));
    for version in list {
        payload.extend_from_slice(&varint(version));
    }
    payload
}

fn encode_transport_parameters(
    params: &TransportParameters,
    wire_version: u32,
    versions: &[u32],
    max_datagram_frame_size: Option<u64>,
) -> Vec<u8> {
    let mut raw = Vec::new();
    params.write(&mut raw);
    let mut out = Vec::with_capacity(raw.len() + 32);
    let mut pos = 0usize;
    while pos < raw.len() {
        let start = pos;
        let Some(id) = read_varint(&raw, &mut pos) else {
            return raw;
        };
        let Some(len) = read_varint(&raw, &mut pos) else {
            return raw;
        };
        let Ok(len) = usize::try_from(len) else {
            return raw;
        };
        let Some(end) = pos.checked_add(len) else {
            return raw;
        };
        if end > raw.len() {
            return raw;
        }
        if id == TP_VERSION_INFORMATION
            || (max_datagram_frame_size.is_some() && id == TP_MAX_DATAGRAM_FRAME_SIZE)
        {
            pos = end;
            continue;
        }
        out.extend_from_slice(&raw[start..end]);
        pos = end;
    }
    let info = version_info_payload(wire_version, versions);
    write_varint(&mut out, TP_VERSION_INFORMATION);
    write_varint(&mut out, info.len() as u64);
    out.extend_from_slice(&info);
    if let Some(max) = max_datagram_frame_size {
        let max = max.min(u64::from(u16::MAX));
        let mut value = Vec::new();
        write_varint(&mut value, max);
        write_varint(&mut out, TP_MAX_DATAGRAM_FRAME_SIZE);
        write_varint(&mut out, value.len() as u64);
        out.extend_from_slice(&value);
    }
    out
}

fn try_initial_suite(provider: &Arc<CryptoProvider>) -> Option<Suite> {
    provider
        .cipher_suites
        .iter()
        .find_map(|cs| match (cs.suite(), cs.tls13()) {
            (CipherSuite::TLS13_AES_128_GCM_SHA256, Some(suite)) => suite.quic_suite(),
            _ => None,
        })
}

fn interpret_version(version: u32) -> Option<TlsVersion> {
    match version {
        0x0000_0001 => Some(TlsVersion::V1),
        0xff00_001d..=0xff00_0020 => Some(TlsVersion::V1Draft),
        QUIC_VERSION_2 => Some(TlsVersion::V2),
        0xff00_0021..=0xff00_0022 => Some(TlsVersion::V1),
        _ => None,
    }
}

fn retry_aead(version: u32) -> ([u8; 16], [u8; 12]) {
    match version {
        QUIC_VERSION_2 => (RETRY_INTEGRITY_KEY_V2, RETRY_INTEGRITY_NONCE_V2),
        0xff00_001d..=0xff00_0020 => (RETRY_INTEGRITY_KEY_DRAFT, RETRY_INTEGRITY_NONCE_DRAFT),
        _ => (RETRY_INTEGRITY_KEY_V1, RETRY_INTEGRITY_NONCE_V1),
    }
}

fn retry_tag_for(version: u32, orig_dst_cid: ConnectionId, packet: &[u8]) -> [u8; 16] {
    let (key, nonce) = retry_aead(version);
    let mut pseudo = Vec::with_capacity(packet.len() + orig_dst_cid.len() + 1);
    pseudo.push(orig_dst_cid.len() as u8);
    pseudo.extend_from_slice(orig_dst_cid.as_bytes());
    if version == QUIC_VERSION_2 && !packet.is_empty() {
        let mut copy = packet.to_vec();
        flip_type_bits(&mut copy[0]);
        pseudo.extend_from_slice(&copy);
    } else {
        pseudo.extend_from_slice(packet);
    }
    let key = ring::aead::LessSafeKey::new(
        ring::aead::UnboundKey::new(&ring::aead::AES_128_GCM, &key).expect("retry key"),
    );
    let nonce = ring::aead::Nonce::assume_unique_for_key(nonce);
    let tag = key
        .seal_in_place_separate_tag(nonce, ring::aead::Aad::from(pseudo), &mut [])
        .expect("retry tag");
    let mut out = [0u8; 16];
    out.copy_from_slice(tag.as_ref());
    out
}

fn retry_valid(version: u32, orig_dst_cid: ConnectionId, header: &[u8], payload: &[u8]) -> bool {
    if payload.len() < 16 {
        return false;
    }
    let header_copy;
    let header = if version == QUIC_VERSION_2 && !header.is_empty() {
        let mut copy = header.to_vec();
        flip_type_bits(&mut copy[0]);
        header_copy = copy;
        &header_copy[..]
    } else {
        header
    };
    let (key, nonce) = retry_aead(version);
    let mut pseudo = Vec::with_capacity(header.len() + payload.len() + orig_dst_cid.len() + 1);
    pseudo.push(orig_dst_cid.len() as u8);
    pseudo.extend_from_slice(orig_dst_cid.as_bytes());
    pseudo.extend_from_slice(header);
    pseudo.extend_from_slice(payload);
    let tag_start = pseudo.len() - 16;
    let key = ring::aead::LessSafeKey::new(
        ring::aead::UnboundKey::new(&ring::aead::AES_128_GCM, &key).expect("retry key"),
    );
    let nonce = ring::aead::Nonce::assume_unique_for_key(nonce);
    let (aad, tag) = pseudo.split_at_mut(tag_start);
    key.open_in_place(nonce, ring::aead::Aad::from(aad), tag)
        .is_ok()
}

struct WrappedPacketKey {
    inner: Box<dyn PacketKey>,
    v2: bool,
}

impl WrappedPacketKey {
    fn new(inner: Box<dyn PacketKey>, v2: bool) -> Self {
        Self { inner, v2 }
    }

    fn wire_header<'a>(
        &self,
        header: &'a [u8],
        stack: &'a mut [u8; 256],
        owned: &'a mut Vec<u8>,
    ) -> &'a [u8] {
        if !self.v2 || header.is_empty() || header[0] & 0x80 == 0 {
            return header;
        }
        if header.len() <= stack.len() {
            stack[..header.len()].copy_from_slice(header);
            flip_type_bits(&mut stack[0]);
            &stack[..header.len()]
        } else {
            owned.extend_from_slice(header);
            flip_type_bits(&mut owned[0]);
            owned.as_slice()
        }
    }
}

impl PacketKey for WrappedPacketKey {
    fn encrypt_in_place(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &mut [u8],
    ) -> Result<Tag, TlsError> {
        let mut stack = [0u8; 256];
        let mut owned = Vec::new();
        let wire = self.wire_header(header, &mut stack, &mut owned);
        self.inner.encrypt_in_place(packet_number, wire, payload)
    }

    fn decrypt_in_place<'a>(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &'a mut [u8],
    ) -> Result<&'a [u8], TlsError> {
        let mut stack = [0u8; 256];
        let mut owned = Vec::new();
        let wire = self.wire_header(header, &mut stack, &mut owned);
        self.inner.decrypt_in_place(packet_number, wire, payload)
    }

    fn tag_len(&self) -> usize {
        self.inner.tag_len()
    }

    fn confidentiality_limit(&self) -> u64 {
        self.inner.confidentiality_limit()
    }

    fn integrity_limit(&self) -> u64 {
        self.inner.integrity_limit()
    }
}

fn wrap_directional(keys: DirectionalKeys, v2: bool) -> DirectionalKeys {
    DirectionalKeys {
        header: keys.header,
        packet: Box::new(WrappedPacketKey::new(keys.packet, v2)),
    }
}

fn wrap_keys(keys: Keys, v2: bool) -> Keys {
    Keys {
        local: wrap_directional(keys.local, v2),
        remote: wrap_directional(keys.remote, v2),
    }
}

struct PendingServer {
    config: Arc<rustls::ServerConfig>,
    jls: JlsServerConfig,
    version: TlsVersion,
    params: Vec<u8>,
    input: Vec<u8>,
}

struct ShadowSession {
    wire_version: u32,
    version: TlsVersion,
    v2: bool,
    suite: Suite,
    side: Side,
    inner: Option<Connection>,
    pending: Option<PendingServer>,
    pending_writes: VecDeque<(Vec<u8>, Option<KeyChange>)>,
    next_secrets: Option<Secrets>,
    jls_enabled: bool,
    jls_state: Option<bool>,
    jls_client: Option<JlsClientConfig>,
    jls_upstream_addr: Option<String>,
    jls_chosen_user: Option<String>,
    client_incoming: Vec<u8>,
    client_hello_verified: bool,
}

impl ShadowSession {
    fn read_inner_hs(&mut self, buf: &[u8]) -> Result<(), TransportError> {
        let result = match self.inner.as_mut() {
            Some(inner) => inner.read_hs(buf).map_err(|error| error.to_string()),
            None => return Ok(()),
        };
        if let Err(reason) = result {
            let alert = self.inner.as_ref().and_then(Connection::alert);
            return Err(if let Some(alert) = alert {
                TransportError::new(TransportErrorCode::crypto(alert.into()), reason)
            } else {
                TransportError::new(
                    TransportErrorCode::PROTOCOL_VIOLATION,
                    format!("TLS error: {reason}"),
                )
            });
        }
        Ok(())
    }

    fn queue_key_change(&mut self, change: KeyChange) -> Keys {
        match change {
            KeyChange::Handshake { keys } => wrap_keys(keys, self.v2),
            KeyChange::OneRtt { keys, next } => {
                self.next_secrets = Some(next);
                wrap_keys(keys, self.v2)
            }
        }
    }
}

impl crypto::Session for ShadowSession {
    fn initial_keys(&self, dst_cid: ConnectionId, side: Side) -> Keys {
        let keys = self
            .suite
            .keys(dst_cid.as_bytes(), side.into(), self.version);
        wrap_keys(keys, self.v2)
    }

    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        None
    }

    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        self.inner.as_ref()?.peer_certificates().map(|certs| {
            Box::new(
                certs
                    .iter()
                    .cloned()
                    .collect::<Vec<CertificateDer<'static>>>(),
            ) as Box<dyn Any>
        })
    }

    fn early_crypto(&self) -> Option<(Box<dyn HeaderProtectionKey>, Box<dyn PacketKey>)> {
        let keys = self.inner.as_ref()?.zero_rtt_keys()?;
        Some((
            keys.header,
            Box::new(WrappedPacketKey::new(keys.packet, self.v2)),
        ))
    }

    fn early_data_accepted(&self) -> Option<bool> {
        match self.inner.as_ref()? {
            Connection::Client(session) => Some(session.is_early_data_accepted()),
            Connection::Server(_) => None,
        }
    }

    fn is_handshaking(&self) -> bool {
        self.inner
            .as_ref()
            .is_none_or(|inner| inner.is_handshaking())
    }

    fn read_handshake(&mut self, buf: &[u8]) -> Result<bool, TransportError> {
        if self.inner.is_none() {
            let Some(mut pending) = self.pending.take() else {
                return Ok(false);
            };
            pending.input.extend_from_slice(buf);
            let Some((kind, total)) = complete_handshake_message(&pending.input) else {
                self.pending = Some(pending);
                return Ok(false);
            };
            if kind != 1 {
                return Err(TransportError::new(
                    TransportErrorCode::PROTOCOL_VIOLATION,
                    "unexpected server handshake message".to_owned(),
                ));
            }
            let hello = pending.input[..total].to_vec();
            let auth = authenticate_client_hello(&pending.jls, &hello);
            if pending.jls.enable {
                self.jls_state = Some(auth.is_success());
                if let Some(user) = auth.user() {
                    self.jls_chosen_user = Some(user.user_iv.clone());
                }
                if auth.is_failed() {
                    return Ok(false);
                }
            }
            let (conn, writes) = server_connection(
                Arc::clone(&pending.config),
                &pending.jls,
                &auth,
                pending.version,
                pending.params.clone(),
                &hello,
            )
            .map_err(|error| {
                TransportError::new(
                    TransportErrorCode::PROTOCOL_VIOLATION,
                    format!("TLS error: {error}"),
                )
            })?;
            self.pending_writes.extend(writes);
            self.inner = Some(Connection::Server(conn));
            let leftover = pending.input.split_off(total);
            if !leftover.is_empty() {
                self.read_inner_hs(&leftover)?;
            }
            return Ok(false);
        }

        if self.side == Side::Client {
            let jls_matches = self.jls_client.as_ref().is_some_and(|jls| jls.enable);
            if jls_matches && !self.client_hello_verified {
                self.client_incoming.extend_from_slice(buf);
                let Some((kind, total)) = complete_handshake_message(&self.client_incoming) else {
                    return Ok(false);
                };
                self.client_hello_verified = true;
                if kind != 2 {
                    return Err(TransportError::new(
                        TransportErrorCode::PROTOCOL_VIOLATION,
                        "unexpected server handshake message".to_owned(),
                    ));
                }
                let hello = self.client_incoming[..total].to_vec();
                let verified = self
                    .jls_client
                    .as_ref()
                    .is_some_and(|jls| verify_server_hello(&jls.user, &hello));
                self.jls_state = Some(verified);
                if verified {
                    self.jls_chosen_user =
                        self.jls_client.as_ref().map(|jls| jls.user.user_iv.clone());
                }
                let rest = self.client_incoming.split_off(total);
                self.client_incoming = Vec::new();
                self.read_inner_hs(&hello)?;
                if !rest.is_empty() {
                    self.read_inner_hs(&rest)?;
                }
                return Ok(false);
            }
        }
        self.read_inner_hs(buf)?;
        Ok(false)
    }

    fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
        let Some(inner) = &self.inner else {
            return Ok(None);
        };
        let Some(raw) = inner.quic_transport_parameters() else {
            return Ok(None);
        };
        let info = parse_version_information(raw)?;
        match info {
            None if self.wire_version == QUIC_VERSION_2 => {
                return Err(transport_error("missing version_information"));
            }
            None => {}
            Some((chosen, available)) => {
                if chosen != self.wire_version {
                    return Err(transport_error(
                        "version_information chosen_version mismatch",
                    ));
                }
                if !available.contains(&self.wire_version) {
                    return Err(transport_error(
                        "version_information available_versions missing chosen",
                    ));
                }
            }
        }
        match TransportParameters::read(self.side, &mut io::Cursor::new(raw)) {
            Ok(params) => Ok(Some(params)),
            Err(error) => Err(TransportError::new(
                TransportErrorCode::TRANSPORT_PARAMETER_ERROR,
                error.to_string(),
            )),
        }
    }

    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<Keys> {
        if let Some((bytes, change)) = self.pending_writes.pop_front() {
            buf.extend_from_slice(&bytes);
            return change.map(|change| self.queue_key_change(change));
        }
        let change = self.inner.as_mut()?.write_hs(buf)?;
        Some(self.queue_key_change(change))
    }

    fn next_1rtt_keys(&mut self) -> Option<PacketKeySet> {
        let keys = self.next_secrets.as_mut()?.next_packet_keys();
        Some(PacketKeySet {
            local: Box::new(WrappedPacketKey::new(keys.local, self.v2)),
            remote: Box::new(WrappedPacketKey::new(keys.remote, self.v2)),
        })
    }

    fn is_valid_retry(&self, orig_dst_cid: ConnectionId, header: &[u8], payload: &[u8]) -> bool {
        retry_valid(self.wire_version, orig_dst_cid, header, payload)
    }

    fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> Result<(), ExportKeyingMaterialError> {
        let Some(inner) = self.inner.as_ref() else {
            return Err(ExportKeyingMaterialError);
        };
        inner
            .export_keying_material(output, label, Some(context))
            .map_err(|_| ExportKeyingMaterialError)?;
        Ok(())
    }

    fn is_jls(&self) -> Option<bool> {
        self.jls_state
    }

    fn is_jls_enabled(&self) -> bool {
        self.jls_enabled
    }

    fn jls_upstream_addr(&self) -> Option<String> {
        self.jls_upstream_addr.clone()
    }

    fn jls_chosen_user(&self) -> Option<String> {
        self.jls_chosen_user.clone()
    }
}

pub(crate) struct ShadowClientCrypto {
    inner: Arc<rustls::ClientConfig>,
    jls: JlsClientConfig,
    versions: Vec<u32>,
    max_datagram_frame_size: Option<u64>,
}

pub(crate) struct ShadowServerCrypto {
    inner: Arc<rustls::ServerConfig>,
    jls: JlsServerConfig,
    initial: Suite,
    versions: Vec<u32>,
    max_datagram_frame_size: Option<u64>,
}

impl ShadowClientCrypto {
    pub(crate) fn from_config(
        inner: Arc<rustls::ClientConfig>,
        jls: JlsClientConfig,
        versions: Vec<u32>,
        max_datagram_frame_size: Option<u64>,
    ) -> Result<Arc<dyn crypto::ClientConfig>, String> {
        try_initial_suite(inner.crypto_provider())
            .ok_or_else(|| "shadowquic client crypto: no QUIC initial cipher suite".to_owned())?;
        let config: Arc<dyn crypto::ClientConfig> = Arc::new(Self {
            inner,
            jls,
            versions,
            max_datagram_frame_size,
        });
        Ok(config)
    }
}

impl crypto::ClientConfig for ShadowClientCrypto {
    fn start_session(
        self: Arc<Self>,
        version: u32,
        server_name: &str,
        params: &TransportParameters,
    ) -> Result<Box<dyn crypto::Session>, ConnectError> {
        let tls_version = interpret_version(version).ok_or(ConnectError::UnsupportedVersion)?;
        let params = encode_transport_parameters(
            params,
            version,
            &self.versions,
            self.max_datagram_frame_size,
        );
        let name = ServerName::try_from(server_name)
            .map_err(|_| ConnectError::InvalidServerName(server_name.into()))?
            .to_owned();
        let suite = try_initial_suite(self.inner.crypto_provider())
            .expect("client initial cipher suite checked at construction");
        let (inner, writes) = client_connection(&self.inner, &self.jls, tls_version, name, params)
            .map_err(|error| ConnectError::InvalidServerName(format!("tls: {error}")))?;
        Ok(Box::new(ShadowSession {
            wire_version: version,
            version: tls_version,
            v2: version == QUIC_VERSION_2,
            suite,
            side: Side::Client,
            inner: Some(Connection::Client(inner)),
            pending: None,
            pending_writes: writes.into(),
            next_secrets: None,
            jls_enabled: self.jls.enable,
            jls_state: None,
            jls_client: Some(self.jls.clone()),
            jls_upstream_addr: None,
            jls_chosen_user: None,
            client_incoming: Vec::new(),
            client_hello_verified: false,
        }))
    }
}

impl ShadowServerCrypto {
    pub(crate) fn from_config(
        inner: Arc<rustls::ServerConfig>,
        jls: JlsServerConfig,
        versions: Vec<u32>,
        max_datagram_frame_size: Option<u64>,
    ) -> Result<Arc<dyn crypto::ServerConfig>, String> {
        let initial = try_initial_suite(inner.crypto_provider())
            .ok_or_else(|| "shadowquic server crypto: no QUIC initial cipher suite".to_owned())?;
        let config: Arc<dyn crypto::ServerConfig> = Arc::new(Self {
            inner,
            jls,
            initial,
            versions,
            max_datagram_frame_size,
        });
        Ok(config)
    }
}

impl crypto::ServerConfig for ShadowServerCrypto {
    fn initial_keys(
        &self,
        version: u32,
        dst_cid: ConnectionId,
    ) -> Result<Keys, UnsupportedVersion> {
        let tls_version = interpret_version(version).ok_or(UnsupportedVersion)?;
        let keys = self
            .initial
            .keys(dst_cid.as_bytes(), Side::Server.into(), tls_version);
        Ok(wrap_keys(keys, version == QUIC_VERSION_2))
    }

    fn retry_tag(&self, version: u32, orig_dst_cid: ConnectionId, packet: &[u8]) -> [u8; 16] {
        retry_tag_for(version, orig_dst_cid, packet)
    }

    fn start_session(
        self: Arc<Self>,
        version: u32,
        params: &TransportParameters,
    ) -> Box<dyn crypto::Session> {
        let tls_version = interpret_version(version).expect("unsupported version accepted");
        let params = encode_transport_parameters(
            params,
            version,
            &self.versions,
            self.max_datagram_frame_size,
        );
        let suite = try_initial_suite(self.inner.crypto_provider())
            .expect("server initial cipher suite checked at construction");
        Box::new(ShadowSession {
            wire_version: version,
            version: tls_version,
            v2: version == QUIC_VERSION_2,
            suite,
            side: Side::Server,
            inner: None,
            pending: Some(PendingServer {
                config: self.inner.clone(),
                jls: self.jls.clone(),
                version: tls_version,
                params,
                input: Vec::new(),
            }),
            pending_writes: VecDeque::new(),
            next_secrets: None,
            jls_enabled: self.jls.enable,
            jls_state: None,
            jls_client: None,
            jls_upstream_addr: self.jls.upstream_addr.clone(),
            jls_chosen_user: None,
            client_incoming: Vec::new(),
            client_hello_verified: false,
        })
    }

    fn jls_upstream_addr(&self) -> Option<String> {
        self.jls.upstream_addr.clone()
    }

    fn jls_rate_limit(&self) -> u64 {
        self.jls.rate_limit
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v2_type_bits_round_trip() {
        let mut datagram = vec![0xc0, 0x6b, 0x33, 0x43, 0xcf, 0, 0, 0];
        normalize_outgoing(&mut datagram);
        assert_eq!(datagram[0] & 0x30, 0x10);
        normalize_incoming(&mut datagram);
        assert_eq!(datagram[0] & 0x30, 0x00);
        assert_eq!(&datagram[1..5], &QUIC_VERSION_2.to_be_bytes());
    }

    #[test]
    fn v2_retry_integrity_matches_rfc_9369() {
        let odcid = ConnectionId::new(&[0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08]);
        let packet = [
            0xff, 0x6b, 0x33, 0x43, 0xcf, 0x00, 0x08, 0xf0, 0x67, 0xa5, 0x50, 0x2a, 0x42, 0x62,
            0xb5, 0x74, 0x6f, 0x6b, 0x65, 0x6e,
        ];
        let tag = retry_tag_for(QUIC_VERSION_2, odcid.clone(), &packet);
        assert_eq!(
            tag,
            [
                0xc8, 0x64, 0x6c, 0xe8, 0xbf, 0xe3, 0x39, 0x52, 0xd9, 0x55, 0x54, 0x36, 0x65, 0xdc,
                0xc7, 0xb6,
            ]
        );
        let mut payload = packet.to_vec();
        payload.extend_from_slice(&tag);
        assert!(retry_valid(
            QUIC_VERSION_2,
            odcid,
            &packet,
            &payload[packet.len()..]
        ));
    }

    #[test]
    fn version_information_round_trip() {
        let params = TransportParameters::read(Side::Client, &mut io::Cursor::new(&[] as &[u8]))
            .expect("default parameters");
        let encoded = encode_transport_parameters(
            &params,
            QUIC_VERSION_2,
            &[QUIC_VERSION_2, QUIC_VERSION_1],
            Some(1400),
        );
        assert!(parse_version_information(&encoded).unwrap().is_some());
        let (chosen, available) = parse_version_information(&encoded).unwrap().unwrap();
        assert_eq!(chosen, QUIC_VERSION_2);
        assert_eq!(available, vec![QUIC_VERSION_2, QUIC_VERSION_1]);
    }
}
