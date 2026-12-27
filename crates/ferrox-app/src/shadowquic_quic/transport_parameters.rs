use std::collections::HashSet;
use std::fmt;
use std::io;

use crate::shadowquic_quic::types::{ConnectionId, Side, VarInt};

const TP_ORIGINAL_DST_CID: u64 = 0x0;
const TP_MAX_IDLE_TIMEOUT: u64 = 0x1;
const TP_STATELESS_RESET_TOKEN: u64 = 0x2;
const TP_MAX_UDP_PAYLOAD_SIZE: u64 = 0x3;
const TP_INITIAL_MAX_DATA: u64 = 0x4;
const TP_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL: u64 = 0x5;
const TP_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE: u64 = 0x6;
const TP_INITIAL_MAX_STREAM_DATA_UNI: u64 = 0x7;
const TP_INITIAL_MAX_STREAMS_BIDI: u64 = 0x8;
const TP_INITIAL_MAX_STREAMS_UNI: u64 = 0x9;
const TP_ACK_DELAY_EXPONENT: u64 = 0xa;
const TP_MAX_ACK_DELAY: u64 = 0xb;
const TP_DISABLE_ACTIVE_MIGRATION: u64 = 0xc;
const TP_ACTIVE_CONNECTION_ID_LIMIT: u64 = 0xe;
const TP_INITIAL_SRC_CID: u64 = 0xf;
const TP_RETRY_SRC_CID: u64 = 0x10;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransportParameters {
    pub original_dst_cid: Option<ConnectionId>,
    pub max_idle_timeout: u64,
    pub stateless_reset_token: Option<[u8; 16]>,
    pub max_udp_payload_size: u64,
    pub initial_max_data: u64,
    pub initial_max_stream_data_bidi_local: u64,
    pub initial_max_stream_data_bidi_remote: u64,
    pub initial_max_stream_data_uni: u64,
    pub initial_max_streams_bidi: u64,
    pub initial_max_streams_uni: u64,
    pub ack_delay_exponent: u64,
    pub max_ack_delay: u64,
    pub disable_active_migration: bool,
    pub active_connection_id_limit: u64,
    pub initial_src_cid: Option<ConnectionId>,
    pub retry_src_cid: Option<ConnectionId>,
    pub max_datagram_frame_size: Option<u64>,
}

impl Default for TransportParameters {
    fn default() -> Self {
        Self {
            original_dst_cid: None,
            max_idle_timeout: 0,
            stateless_reset_token: None,
            max_udp_payload_size: 65_527,
            initial_max_data: 0,
            initial_max_stream_data_bidi_local: 0,
            initial_max_stream_data_bidi_remote: 0,
            initial_max_stream_data_uni: 0,
            initial_max_streams_bidi: 0,
            initial_max_streams_uni: 0,
            ack_delay_exponent: 3,
            max_ack_delay: 25,
            disable_active_migration: false,
            active_connection_id_limit: 2,
            initial_src_cid: None,
            retry_src_cid: None,
            max_datagram_frame_size: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Duplicate,
    OutOfBounds,
    Malformed,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid => f.write_str("invalid transport parameter"),
            Self::Duplicate => f.write_str("duplicate transport parameter"),
            Self::OutOfBounds => f.write_str("transport parameter out of bounds"),
            Self::Malformed => f.write_str("malformed transport parameter"),
        }
    }
}

impl std::error::Error for Error {}

fn put_varint(out: &mut Vec<u8>, value: u64) {
    VarInt(value).encode(out);
}

fn put_param(out: &mut Vec<u8>, id: u64, value: &[u8]) {
    put_varint(out, id);
    put_varint(out, value.len() as u64);
    out.extend_from_slice(value);
}

fn take_varint(raw: &[u8], pos: &mut usize) -> Result<u64, Error> {
    VarInt::decode(raw, pos)
        .map(VarInt::into_inner)
        .ok_or(Error::Malformed)
}

impl TransportParameters {
    pub fn write(&self, out: &mut Vec<u8>) {
        if let Some(cid) = &self.original_dst_cid {
            put_param(out, TP_ORIGINAL_DST_CID, cid.as_bytes());
        }
        if self.max_idle_timeout != 0 {
            let mut value = Vec::new();
            put_varint(&mut value, self.max_idle_timeout);
            put_param(out, TP_MAX_IDLE_TIMEOUT, &value);
        }
        if let Some(token) = &self.stateless_reset_token {
            put_param(out, TP_STATELESS_RESET_TOKEN, token);
        }
        let mut value = Vec::new();
        put_varint(&mut value, self.max_udp_payload_size);
        put_param(out, TP_MAX_UDP_PAYLOAD_SIZE, &value);
        for (id, field) in [
            (TP_INITIAL_MAX_DATA, self.initial_max_data),
            (
                TP_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL,
                self.initial_max_stream_data_bidi_local,
            ),
            (
                TP_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE,
                self.initial_max_stream_data_bidi_remote,
            ),
            (
                TP_INITIAL_MAX_STREAM_DATA_UNI,
                self.initial_max_stream_data_uni,
            ),
            (TP_INITIAL_MAX_STREAMS_BIDI, self.initial_max_streams_bidi),
            (TP_INITIAL_MAX_STREAMS_UNI, self.initial_max_streams_uni),
        ] {
            if field != 0 {
                let mut value = Vec::new();
                put_varint(&mut value, field);
                put_param(out, id, &value);
            }
        }
        if self.ack_delay_exponent != 3 {
            let mut value = Vec::new();
            put_varint(&mut value, self.ack_delay_exponent);
            put_param(out, TP_ACK_DELAY_EXPONENT, &value);
        }
        if self.max_ack_delay != 25 {
            let mut value = Vec::new();
            put_varint(&mut value, self.max_ack_delay);
            put_param(out, TP_MAX_ACK_DELAY, &value);
        }
        if self.disable_active_migration {
            put_param(out, TP_DISABLE_ACTIVE_MIGRATION, &[]);
        }
        if self.active_connection_id_limit != 2 {
            let mut value = Vec::new();
            put_varint(&mut value, self.active_connection_id_limit);
            put_param(out, TP_ACTIVE_CONNECTION_ID_LIMIT, &value);
        }
        if let Some(cid) = &self.initial_src_cid {
            put_param(out, TP_INITIAL_SRC_CID, cid.as_bytes());
        }
        if let Some(cid) = &self.retry_src_cid {
            put_param(out, TP_RETRY_SRC_CID, cid.as_bytes());
        }
        if let Some(max) = self.max_datagram_frame_size {
            let mut value = Vec::new();
            put_varint(&mut value, max);
            put_param(out, 0x20, &value);
        }
    }

    pub fn read(side: Side, cursor: &mut io::Cursor<&[u8]>) -> Result<Self, Error> {
        let raw: &[u8] = *cursor.get_ref();
        let mut pos = usize::try_from(cursor.position()).map_err(|_| Error::OutOfBounds)?;
        let mut out = Self::default();
        let mut seen = HashSet::new();
        while pos < raw.len() {
            let id = take_varint(raw, &mut pos)?;
            let len =
                usize::try_from(take_varint(raw, &mut pos)?).map_err(|_| Error::OutOfBounds)?;
            let end = pos.checked_add(len).ok_or(Error::OutOfBounds)?;
            let value = raw.get(pos..end).ok_or(Error::OutOfBounds)?;
            pos = end;
            let known = matches!(
                id,
                TP_ORIGINAL_DST_CID
                    | TP_MAX_IDLE_TIMEOUT
                    | TP_STATELESS_RESET_TOKEN
                    | TP_MAX_UDP_PAYLOAD_SIZE
                    | TP_INITIAL_MAX_DATA
                    | TP_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL
                    | TP_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE
                    | TP_INITIAL_MAX_STREAM_DATA_UNI
                    | TP_INITIAL_MAX_STREAMS_BIDI
                    | TP_INITIAL_MAX_STREAMS_UNI
                    | TP_ACK_DELAY_EXPONENT
                    | TP_MAX_ACK_DELAY
                    | TP_DISABLE_ACTIVE_MIGRATION
                    | TP_ACTIVE_CONNECTION_ID_LIMIT
                    | TP_INITIAL_SRC_CID
                    | TP_RETRY_SRC_CID
                    | 0x20
            );
            if known && !seen.insert(id) {
                return Err(Error::Duplicate);
            }
            let mut value_pos = 0usize;
            match id {
                TP_ORIGINAL_DST_CID => {
                    if side != Side::Client || value.len() > 20 {
                        return Err(Error::Invalid);
                    }
                    out.original_dst_cid = Some(ConnectionId::new(value));
                    value_pos = value.len();
                }
                TP_MAX_IDLE_TIMEOUT => out.max_idle_timeout = take_varint(value, &mut value_pos)?,
                TP_STATELESS_RESET_TOKEN => {
                    if side != Side::Client || value.len() != 16 {
                        return Err(Error::Invalid);
                    }
                    let mut token = [0u8; 16];
                    token.copy_from_slice(value);
                    out.stateless_reset_token = Some(token);
                    value_pos = value.len();
                }
                TP_MAX_UDP_PAYLOAD_SIZE => {
                    let value = take_varint(value, &mut value_pos)?;
                    if value < 1200 {
                        return Err(Error::Invalid);
                    }
                    out.max_udp_payload_size = value;
                }
                TP_INITIAL_MAX_DATA => {
                    out.initial_max_data = take_varint(value, &mut value_pos)?;
                }
                TP_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL => {
                    out.initial_max_stream_data_bidi_local = take_varint(value, &mut value_pos)?;
                }
                TP_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE => {
                    out.initial_max_stream_data_bidi_remote = take_varint(value, &mut value_pos)?;
                }
                TP_INITIAL_MAX_STREAM_DATA_UNI => {
                    out.initial_max_stream_data_uni = take_varint(value, &mut value_pos)?;
                }
                TP_INITIAL_MAX_STREAMS_BIDI => {
                    let value = take_varint(value, &mut value_pos)?;
                    if value > (1 << 60) {
                        return Err(Error::Invalid);
                    }
                    out.initial_max_streams_bidi = value;
                }
                TP_INITIAL_MAX_STREAMS_UNI => {
                    let value = take_varint(value, &mut value_pos)?;
                    if value > (1 << 60) {
                        return Err(Error::Invalid);
                    }
                    out.initial_max_streams_uni = value;
                }
                TP_ACK_DELAY_EXPONENT => {
                    let value = take_varint(value, &mut value_pos)?;
                    if value > 20 {
                        return Err(Error::Invalid);
                    }
                    out.ack_delay_exponent = value;
                }
                TP_MAX_ACK_DELAY => {
                    let value = take_varint(value, &mut value_pos)?;
                    if value >= (1 << 14) {
                        return Err(Error::Invalid);
                    }
                    out.max_ack_delay = value;
                }
                TP_DISABLE_ACTIVE_MIGRATION => {
                    if !value.is_empty() {
                        return Err(Error::Invalid);
                    }
                    out.disable_active_migration = true;
                }
                TP_ACTIVE_CONNECTION_ID_LIMIT => {
                    let value = take_varint(value, &mut value_pos)?;
                    if value < 2 {
                        return Err(Error::Invalid);
                    }
                    out.active_connection_id_limit = value;
                }
                TP_INITIAL_SRC_CID => {
                    if value.len() > 20 {
                        return Err(Error::Invalid);
                    }
                    out.initial_src_cid = Some(ConnectionId::new(value));
                    value_pos = value.len();
                }
                TP_RETRY_SRC_CID => {
                    if side != Side::Client || value.len() > 20 {
                        return Err(Error::Invalid);
                    }
                    out.retry_src_cid = Some(ConnectionId::new(value));
                    value_pos = value.len();
                }
                0x20 => {
                    out.max_datagram_frame_size = Some(take_varint(value, &mut value_pos)?);
                }
                _ => {}
            }
            if known && value_pos != value.len() {
                return Err(Error::Malformed);
            }
        }
        cursor.set_position(pos as u64);
        Ok(out)
    }
}
