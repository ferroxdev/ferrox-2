use bytes::Bytes;

use super::types::{ConnectionId, StreamId, TransportError, TransportErrorCode, VarInt};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Space {
    Initial,
    Handshake,
    Data,
}

impl Space {
    pub const fn index(self) -> usize {
        match self {
            Self::Initial => 0,
            Self::Handshake => 1,
            Self::Data => 2,
        }
    }
}

#[derive(Clone, Debug)]
pub struct LongHeader {
    pub first: u8,
    pub version: u32,
    pub dcid: ConnectionId,
    pub scid: ConnectionId,
    pub packet_type: u8,
    pub pn_offset: usize,
    pub packet_end: usize,
}

pub fn parse_long_header(datagram: &[u8]) -> Option<LongHeader> {
    let first = *datagram.first()?;
    if first & 0x80 == 0 {
        return None;
    }
    if datagram.len() < 7 {
        return None;
    }
    let version = u32::from_be_bytes([datagram[1], datagram[2], datagram[3], datagram[4]]);
    let packet_type = if version == 0 { 3 } else { (first >> 4) & 0x03 };
    let dcid_len = usize::from(*datagram.get(5)?);
    if dcid_len > 20 {
        return None;
    }
    let mut cursor: usize = 6;
    let dcid_bytes = datagram.get(cursor..cursor.checked_add(dcid_len)?)?;
    let dcid = ConnectionId::new(dcid_bytes);
    cursor += dcid_len;
    let scid_len = usize::from(*datagram.get(cursor)?);
    cursor += 1;
    if scid_len > 20 {
        return None;
    }
    let scid_bytes = datagram.get(cursor..cursor.checked_add(scid_len)?)?;
    let scid = ConnectionId::new(scid_bytes);
    cursor += scid_len;
    if packet_type == 0 {
        let token_len =
            usize::try_from(VarInt::decode(datagram, &mut cursor)?.into_inner()).ok()?;
        cursor = cursor.checked_add(token_len)?;
        if cursor > datagram.len() {
            return None;
        }
    }
    if packet_type == 3 || version == 0 {
        return Some(LongHeader {
            first,
            version,
            dcid,
            scid,
            packet_type,
            pn_offset: cursor,
            packet_end: datagram.len(),
        });
    }
    let length = usize::try_from(VarInt::decode(datagram, &mut cursor)?.into_inner()).ok()?;
    let packet_end = cursor.checked_add(length)?;
    if packet_end > datagram.len() || length < 1 {
        return None;
    }
    Some(LongHeader {
        first,
        version,
        dcid,
        scid,
        packet_type,
        pn_offset: cursor,
        packet_end,
    })
}

pub fn long_packet_type(space: Space) -> u8 {
    match space {
        Space::Initial => 0,
        Space::Handshake => 2,
        Space::Data => 1,
    }
}

pub fn space_from_type(packet_type: u8) -> Option<Space> {
    match packet_type {
        0 => Some(Space::Initial),
        1 => Some(Space::Data),
        2 => Some(Space::Handshake),
        _ => None,
    }
}

pub fn crypto_frame_len(offset: u64, len: usize) -> usize {
    1 + VarInt(offset).size() + VarInt(len as u64).size() + len
}

pub fn encode_crypto_frame(out: &mut Vec<u8>, offset: u64, data: &[u8]) {
    out.push(0x06);
    VarInt(offset).encode(out);
    VarInt(data.len() as u64).encode(out);
    out.extend_from_slice(data);
}

pub fn stream_frame_len(id: StreamId, offset: u64, len: usize) -> usize {
    1 + VarInt(id.0).size()
        + if offset > 0 { VarInt(offset).size() } else { 0 }
        + VarInt(len as u64).size()
        + len
}

pub fn encode_stream_frame(out: &mut Vec<u8>, id: StreamId, offset: u64, data: &[u8], fin: bool) {
    let mut frame_type = 0x08u8;
    if offset > 0 {
        frame_type |= 0x04;
    }
    frame_type |= 0x02;
    if fin {
        frame_type |= 0x01;
    }
    out.push(frame_type);
    VarInt(id.0).encode(out);
    if offset > 0 {
        VarInt(offset).encode(out);
    }
    VarInt(data.len() as u64).encode(out);
    out.extend_from_slice(data);
}

pub fn datagram_frame_len(len: usize) -> usize {
    1 + VarInt(len as u64).size() + len
}

pub fn encode_datagram_frame(out: &mut Vec<u8>, data: &[u8]) {
    out.push(0x31);
    VarInt(data.len() as u64).encode(out);
    out.extend_from_slice(data);
}

#[derive(Clone, Debug)]
pub enum Frame {
    Ack {
        largest: u64,
        delay: u64,
        first_range: u64,
        ranges: Vec<(u64, u64)>,
        ecn: Option<(u64, u64, u64)>,
    },
    Crypto {
        offset: u64,
        data: Bytes,
    },
    Stream {
        id: StreamId,
        offset: u64,
        data: Bytes,
        fin: bool,
    },
    ResetStream {
        id: StreamId,
        error_code: u64,
        final_size: u64,
    },
    StopSending {
        id: StreamId,
        error_code: u64,
    },
    MaxData(u64),
    MaxStreamData {
        id: StreamId,
        maximum: u64,
    },
    MaxStreams {
        bidi: bool,
        maximum: u64,
    },
    NewConnectionId,
    RetireConnectionId,
    PathChallenge([u8; 8]),
    PathResponse([u8; 8]),
    ConnectionClose {
        transport: bool,
        error_code: u64,
        frame_type: Option<u64>,
        reason: String,
    },
    HandshakeDone,
    Datagram(Bytes),
    Ping,
    Padding,
    NewToken,
    DataBlocked(u64),
    StreamDataBlocked {
        id: StreamId,
        limit: u64,
    },
    StreamsBlocked {
        bidi: bool,
        limit: u64,
    },
}

impl Frame {
    pub fn is_ack_eliciting(&self) -> bool {
        !matches!(
            self,
            Self::Ack { .. } | Self::Padding | Self::ConnectionClose { .. }
        )
    }

    pub fn encoded_len(&self) -> usize {
        let v = |value: u64| VarInt(value).size();
        match self {
            Self::Padding | Self::Ping | Self::HandshakeDone => 1,
            Self::NewConnectionId | Self::RetireConnectionId | Self::NewToken => 0,
            Self::Ack {
                largest,
                delay,
                first_range,
                ranges,
                ecn,
            } => {
                1 + v(*largest)
                    + v(*delay)
                    + v(ranges.len() as u64)
                    + v(*first_range)
                    + ranges
                        .iter()
                        .map(|(gap, range)| v(*gap) + v(*range))
                        .sum::<usize>()
                    + ecn.map_or(0, |(ect0, ect1, ce)| v(ect0) + v(ect1) + v(ce))
            }
            Self::Crypto { offset, data } => 1 + v(*offset) + v(data.len() as u64) + data.len(),
            Self::Stream {
                id, offset, data, ..
            } => {
                1 + v(id.0)
                    + if *offset > 0 { v(*offset) } else { 0 }
                    + v(data.len() as u64)
                    + data.len()
            }
            Self::ResetStream {
                id,
                error_code,
                final_size,
            } => 1 + v(id.0) + v(*error_code) + v(*final_size),
            Self::StopSending { id, error_code } => 1 + v(id.0) + v(*error_code),
            Self::MaxData(max) | Self::DataBlocked(max) => 1 + v(*max),
            Self::MaxStreamData { id, maximum } => 1 + v(id.0) + v(*maximum),
            Self::MaxStreams { maximum, .. } => 1 + v(*maximum),
            Self::StreamDataBlocked { id, limit } => 1 + v(id.0) + v(*limit),
            Self::StreamsBlocked { limit, .. } => 1 + v(*limit),
            Self::PathChallenge(_) | Self::PathResponse(_) => 9,
            Self::ConnectionClose {
                transport,
                error_code,
                frame_type,
                reason,
            } => {
                1 + v(*error_code)
                    + if *transport {
                        v(frame_type.unwrap_or(0))
                    } else {
                        0
                    }
                    + v(reason.len() as u64)
                    + reason.len()
            }
            Self::Datagram(data) => datagram_frame_len(data.len()),
        }
    }

    pub fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Self::Padding => out.push(0),
            Self::Ping => out.push(0x01),
            Self::Ack {
                largest,
                delay,
                first_range,
                ranges,
                ecn,
            } => {
                out.push(if ecn.is_some() { 0x03 } else { 0x02 });
                VarInt(*largest).encode(out);
                VarInt(*delay).encode(out);
                VarInt(ranges.len() as u64).encode(out);
                VarInt(*first_range).encode(out);
                for (gap, range) in ranges {
                    VarInt(*gap).encode(out);
                    VarInt(*range).encode(out);
                }
                if let Some((ect0, ect1, ce)) = ecn {
                    VarInt(*ect0).encode(out);
                    VarInt(*ect1).encode(out);
                    VarInt(*ce).encode(out);
                }
            }
            Self::Crypto { offset, data } => encode_crypto_frame(out, *offset, data),
            Self::Stream {
                id,
                offset,
                data,
                fin,
            } => encode_stream_frame(out, *id, *offset, data, *fin),
            Self::ResetStream {
                id,
                error_code,
                final_size,
            } => {
                out.push(0x04);
                VarInt(id.0).encode(out);
                VarInt(*error_code).encode(out);
                VarInt(*final_size).encode(out);
            }
            Self::StopSending { id, error_code } => {
                out.push(0x05);
                VarInt(id.0).encode(out);
                VarInt(*error_code).encode(out);
            }
            Self::MaxData(max) => {
                out.push(0x10);
                VarInt(*max).encode(out);
            }
            Self::MaxStreamData { id, maximum } => {
                out.push(0x11);
                VarInt(id.0).encode(out);
                VarInt(*maximum).encode(out);
            }
            Self::MaxStreams { bidi, maximum } => {
                out.push(if *bidi { 0x12 } else { 0x13 });
                VarInt(*maximum).encode(out);
            }
            Self::NewConnectionId | Self::RetireConnectionId | Self::NewToken => {}
            Self::PathChallenge(data) => {
                out.push(0x1a);
                out.extend_from_slice(data);
            }
            Self::PathResponse(data) => {
                out.push(0x1b);
                out.extend_from_slice(data);
            }
            Self::ConnectionClose {
                transport,
                error_code,
                frame_type,
                reason,
            } => {
                out.push(if *transport { 0x1c } else { 0x1d });
                VarInt(*error_code).encode(out);
                if *transport {
                    VarInt(frame_type.unwrap_or(0)).encode(out);
                }
                VarInt(reason.len() as u64).encode(out);
                out.extend_from_slice(reason.as_bytes());
            }
            Self::HandshakeDone => out.push(0x1e),
            Self::Datagram(data) => encode_datagram_frame(out, data),
            Self::DataBlocked(limit) => {
                out.push(0x14);
                VarInt(*limit).encode(out);
            }
            Self::StreamDataBlocked { id, limit } => {
                out.push(0x15);
                VarInt(id.0).encode(out);
                VarInt(*limit).encode(out);
            }
            Self::StreamsBlocked { bidi, limit } => {
                out.push(if *bidi { 0x16 } else { 0x17 });
                VarInt(*limit).encode(out);
            }
        }
    }
}

fn malformed(reason: &str) -> TransportError {
    TransportError::new(TransportErrorCode::FRAME_ENCODING_ERROR, reason.to_owned())
}

fn read_varint(data: &[u8], pos: &mut usize) -> Result<u64, TransportError> {
    VarInt::decode(data, pos)
        .map(VarInt::into_inner)
        .ok_or_else(|| malformed("truncated varint"))
}

fn take<'a>(data: &'a [u8], pos: &mut usize, len: usize) -> Result<&'a [u8], TransportError> {
    let end = pos
        .checked_add(len)
        .ok_or_else(|| malformed("length overflow"))?;
    let slice = data
        .get(*pos..end)
        .ok_or_else(|| malformed("truncated frame"))?;
    *pos = end;
    Ok(slice)
}

pub fn decode_frames(payload: Bytes) -> Result<Vec<Frame>, TransportError> {
    let raw = payload.as_ref();
    let mut frames = Vec::new();
    let mut pos = 0usize;
    while pos < raw.len() {
        let frame_type = read_varint(raw, &mut pos)?;
        match frame_type {
            0x00 => {
                while raw.get(pos) == Some(&0) {
                    pos += 1;
                }
                frames.push(Frame::Padding);
            }
            0x01 => frames.push(Frame::Ping),
            0x02 | 0x03 => {
                let largest = read_varint(raw, &mut pos)?;
                let delay = read_varint(raw, &mut pos)?;
                let count = usize::try_from(read_varint(raw, &mut pos)?)
                    .map_err(|_| malformed("ack range count"))?;
                let first_range = read_varint(raw, &mut pos)?;
                if count > 1024 || first_range > largest {
                    return Err(malformed("invalid ack range"));
                }
                let mut ranges = Vec::with_capacity(count);
                for _ in 0..count {
                    let gap = read_varint(raw, &mut pos)?;
                    let range = read_varint(raw, &mut pos)?;
                    ranges.push((gap, range));
                }
                let ecn = if frame_type == 0x03 {
                    Some((
                        read_varint(raw, &mut pos)?,
                        read_varint(raw, &mut pos)?,
                        read_varint(raw, &mut pos)?,
                    ))
                } else {
                    None
                };
                frames.push(Frame::Ack {
                    largest,
                    delay,
                    first_range,
                    ranges,
                    ecn,
                });
            }
            0x04 => {
                let id = StreamId(read_varint(raw, &mut pos)?);
                let error_code = read_varint(raw, &mut pos)?;
                let final_size = read_varint(raw, &mut pos)?;
                frames.push(Frame::ResetStream {
                    id,
                    error_code,
                    final_size,
                });
            }
            0x05 => {
                let id = StreamId(read_varint(raw, &mut pos)?);
                let error_code = read_varint(raw, &mut pos)?;
                frames.push(Frame::StopSending { id, error_code });
            }
            0x06 => {
                let offset = read_varint(raw, &mut pos)?;
                let len = usize::try_from(read_varint(raw, &mut pos)?)
                    .map_err(|_| malformed("crypto length"))?;
                let start = pos;
                take(raw, &mut pos, len)?;
                let data = payload.slice(start..pos);
                frames.push(Frame::Crypto { offset, data });
            }
            0x07 => {
                let len = usize::try_from(read_varint(raw, &mut pos)?)
                    .map_err(|_| malformed("token length"))?;
                let _ = take(raw, &mut pos, len)?;
                frames.push(Frame::NewToken);
            }
            0x08..=0x0f => {
                let id = StreamId(read_varint(raw, &mut pos)?);
                let offset = if frame_type & 0x04 != 0 {
                    read_varint(raw, &mut pos)?
                } else {
                    0
                };
                let len = if frame_type & 0x02 != 0 {
                    usize::try_from(read_varint(raw, &mut pos)?)
                        .map_err(|_| malformed("stream length"))?
                } else {
                    raw.len().saturating_sub(pos)
                };
                let start = pos;
                take(raw, &mut pos, len)?;
                let data = payload.slice(start..pos);
                frames.push(Frame::Stream {
                    id,
                    offset,
                    data,
                    fin: frame_type & 0x01 != 0,
                });
            }
            0x10 => frames.push(Frame::MaxData(read_varint(raw, &mut pos)?)),
            0x11 => {
                let id = StreamId(read_varint(raw, &mut pos)?);
                let maximum = read_varint(raw, &mut pos)?;
                frames.push(Frame::MaxStreamData { id, maximum });
            }
            0x12 | 0x13 => frames.push(Frame::MaxStreams {
                bidi: frame_type == 0x12,
                maximum: read_varint(raw, &mut pos)?,
            }),
            0x14 => frames.push(Frame::DataBlocked(read_varint(raw, &mut pos)?)),
            0x15 => {
                let id = StreamId(read_varint(raw, &mut pos)?);
                let limit = read_varint(raw, &mut pos)?;
                frames.push(Frame::StreamDataBlocked { id, limit });
            }
            0x16 | 0x17 => frames.push(Frame::StreamsBlocked {
                bidi: frame_type == 0x16,
                limit: read_varint(raw, &mut pos)?,
            }),
            0x18 => {
                let _sequence = read_varint(raw, &mut pos)?;
                let _retire_prior = read_varint(raw, &mut pos)?;
                let len = usize::from(*take(raw, &mut pos, 1)?.first().unwrap_or(&0));
                if len == 0 || len > 20 {
                    return Err(malformed("connection id length"));
                }
                let _ = take(raw, &mut pos, len)?;
                let _ = take(raw, &mut pos, 16)?;
                frames.push(Frame::NewConnectionId);
            }
            0x19 => {
                let _sequence = read_varint(raw, &mut pos)?;
                frames.push(Frame::RetireConnectionId);
            }
            0x1a => {
                let bytes = take(raw, &mut pos, 8)?;
                let mut data = [0u8; 8];
                data.copy_from_slice(bytes);
                frames.push(Frame::PathChallenge(data));
            }
            0x1b => {
                let bytes = take(raw, &mut pos, 8)?;
                let mut data = [0u8; 8];
                data.copy_from_slice(bytes);
                frames.push(Frame::PathResponse(data));
            }
            0x1c | 0x1d => {
                let transport = frame_type == 0x1c;
                let error_code = read_varint(raw, &mut pos)?;
                let frame_type = if transport {
                    Some(read_varint(raw, &mut pos)?)
                } else {
                    None
                };
                let len = usize::try_from(read_varint(raw, &mut pos)?)
                    .map_err(|_| malformed("close reason length"))?;
                let reason = String::from_utf8_lossy(take(raw, &mut pos, len)?).into_owned();
                frames.push(Frame::ConnectionClose {
                    transport,
                    error_code,
                    frame_type,
                    reason,
                });
            }
            0x1e => frames.push(Frame::HandshakeDone),
            0x30 => {
                let data = payload.slice(pos..);
                pos = raw.len();
                frames.push(Frame::Datagram(data));
            }
            0x31 => {
                let len = usize::try_from(read_varint(raw, &mut pos)?)
                    .map_err(|_| malformed("datagram length"))?;
                let start = pos;
                take(raw, &mut pos, len)?;
                frames.push(Frame::Datagram(payload.slice(start..pos)));
            }
            _ => {
                return Err(TransportError::new(
                    TransportErrorCode::FRAME_ENCODING_ERROR,
                    format!("unknown frame type {frame_type:#x}"),
                ));
            }
        }
    }
    Ok(frames)
}

pub fn encode_frames(frames: &[Frame]) -> Vec<u8> {
    let mut out = Vec::new();
    for frame in frames {
        frame.encode(&mut out);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frames() -> Vec<Frame> {
        vec![
            Frame::Padding,
            Frame::Ping,
            Frame::HandshakeDone,
            Frame::NewConnectionId,
            Frame::RetireConnectionId,
            Frame::NewToken,
            Frame::Ack {
                largest: 300,
                delay: 5,
                first_range: 0,
                ranges: vec![(2, 0), (16384, 70000)],
                ecn: Some((1, 2, 3)),
            },
            Frame::Ack {
                largest: 0,
                delay: 0,
                first_range: 0,
                ranges: Vec::new(),
                ecn: None,
            },
            Frame::Crypto {
                offset: 0,
                data: Bytes::from_static(b"crypto"),
            },
            Frame::Stream {
                id: StreamId(4),
                offset: 0,
                data: Bytes::from_static(b"stream"),
                fin: false,
            },
            Frame::Stream {
                id: StreamId(400),
                offset: 16384,
                data: Bytes::from_static(b"later"),
                fin: true,
            },
            Frame::ResetStream {
                id: StreamId(8),
                error_code: 7,
                final_size: 40000,
            },
            Frame::StopSending {
                id: StreamId(12),
                error_code: 0,
            },
            Frame::MaxData(1 << 20),
            Frame::DataBlocked(1 << 30),
            Frame::MaxStreamData {
                id: StreamId(16),
                maximum: 1 << 20,
            },
            Frame::StreamDataBlocked {
                id: StreamId(20),
                limit: 300,
            },
            Frame::MaxStreams {
                bidi: true,
                maximum: 100,
            },
            Frame::StreamsBlocked {
                bidi: false,
                limit: 100,
            },
            Frame::PathChallenge([7; 8]),
            Frame::PathResponse([9; 8]),
            Frame::ConnectionClose {
                transport: true,
                error_code: 2,
                frame_type: Some(0x1c),
                reason: "closed".to_owned(),
            },
            Frame::ConnectionClose {
                transport: false,
                error_code: 0,
                frame_type: None,
                reason: String::new(),
            },
            Frame::Datagram(Bytes::from_static(b"datagram")),
        ]
    }

    #[test]
    fn frame_payloads_borrow_the_decoded_buffer() {
        for frame in [
            Frame::Crypto {
                offset: 3,
                data: Bytes::from_static(b"crypto-data"),
            },
            Frame::Stream {
                id: StreamId(4),
                offset: 3,
                data: Bytes::from_static(b"stream-data"),
                fin: true,
            },
            Frame::Datagram(Bytes::from_static(b"datagram-data")),
        ] {
            let payload_len = match &frame {
                Frame::Crypto { data, .. } | Frame::Stream { data, .. } | Frame::Datagram(data) => {
                    data.len()
                }
                _ => 0,
            };
            let mut raw = Vec::new();
            frame.encode(&mut raw);
            let start = raw.len() - payload_len;
            let bytes = Bytes::from(raw);
            let base = bytes.as_ptr() as usize;
            let mut decoded = decode_frames(bytes.clone()).expect("decoded");
            assert_eq!(decoded.len(), 1);
            let data = match decoded.pop() {
                Some(Frame::Crypto { data, .. })
                | Some(Frame::Stream { data, .. })
                | Some(Frame::Datagram(data)) => data,
                other => panic!("unexpected frame {other:?}"),
            };
            assert_eq!(data.as_ptr() as usize, base + start);
        }
        let mut raw = vec![0x30];
        raw.extend_from_slice(b"open-datagram");
        let bytes = Bytes::from(raw);
        let base = bytes.as_ptr() as usize;
        let decoded = decode_frames(bytes).expect("unnumbered datagram");
        let Some(Frame::Datagram(data)) = decoded.first() else {
            panic!("expected datagram");
        };
        assert_eq!(data.as_ptr() as usize, base + 1);
        let mut raw = vec![0x08, 0x04];
        raw.extend_from_slice(b"rest-of-stream");
        let bytes = Bytes::from(raw);
        let base = bytes.as_ptr() as usize;
        let decoded = decode_frames(bytes).expect("lengthless stream");
        let Some(Frame::Stream { data, .. }) = decoded.first() else {
            panic!("expected stream");
        };
        assert_eq!(data.as_ptr() as usize, base + 2);
    }

    #[test]
    fn encoded_len_matches_encode() {
        for frame in frames() {
            let mut encoded = Vec::new();
            frame.encode(&mut encoded);
            assert_eq!(frame.encoded_len(), encoded.len(), "{frame:?}");
        }
    }

    #[test]
    fn direct_frame_helpers_match_frame_encode() {
        let payload = Bytes::from(vec![0x5a; 300]);
        let id = StreamId(0x1234);
        for offset in [0, 63, 64, 16_383, 16_384] {
            let mut frame = Vec::new();
            Frame::Crypto {
                offset,
                data: payload.clone(),
            }
            .encode(&mut frame);
            assert_eq!(crypto_frame_len(offset, payload.len()), frame.len());
            let mut direct = Vec::new();
            encode_crypto_frame(&mut direct, offset, &payload);
            assert_eq!(direct, frame);

            for fin in [false, true] {
                frame.clear();
                Frame::Stream {
                    id,
                    offset,
                    data: payload.clone(),
                    fin,
                }
                .encode(&mut frame);
                assert_eq!(
                    stream_frame_len(id, offset, payload.len(), fin),
                    frame.len()
                );
                direct.clear();
                encode_stream_frame(&mut direct, id, offset, &payload, fin);
                assert_eq!(direct, frame);
            }
        }
        let mut frame = Vec::new();
        Frame::Datagram(payload.clone()).encode(&mut frame);
        assert_eq!(datagram_frame_len(payload.len()), frame.len());
        let mut direct = Vec::new();
        encode_datagram_frame(&mut direct, &payload);
        assert_eq!(direct, frame);
    }

    fn best_of(rounds: usize, mut f: impl FnMut() -> f64) -> f64 {
        let mut best = f64::MAX;
        for _ in 0..rounds {
            best = best.min(f());
        }
        best
    }

    #[test]
    #[ignore = "shadowquic benchmark"]
    fn shadowquic_bench_frame_encode() {
        use std::hint::black_box;
        use std::time::Instant;
        const ITERS: usize = 8_192;
        let payload = vec![0x5a; 1_200];
        let id = StreamId(4);
        let mut out = Vec::with_capacity(2_048);
        let new = best_of(7, || {
            let start = Instant::now();
            for _ in 0..ITERS {
                out.clear();
                let len = stream_frame_len(id, 0, payload.len());
                encode_stream_frame(&mut out, id, 0, &payload, false);
                assert_eq!(len, out.len());
                black_box(out.len());
            }
            start.elapsed().as_nanos() as f64 / ITERS as f64
        });
        let old = best_of(5, || {
            let start = Instant::now();
            for _ in 0..ITERS {
                out.clear();
                let frame = Frame::Stream {
                    id,
                    offset: 0,
                    data: Bytes::copy_from_slice(&payload),
                    fin: false,
                };
                frame.encode(&mut out);
                black_box(out.len());
            }
            start.elapsed().as_nanos() as f64 / ITERS as f64
        });
        println!("BENCH shadowquic-frame-encode-direct {old:.1} {new:.1}");
    }

    #[test]
    #[ignore = "shadowquic benchmark"]
    fn shadowquic_bench_frame_decode() {
        use std::hint::black_box;
        use std::time::Instant;
        const ITERS: usize = 8_192;
        let payload = vec![0x5a; 512];
        let mut raw = Vec::new();
        encode_crypto_frame(&mut raw, 0, &payload);
        encode_stream_frame(&mut raw, StreamId(4), 0, &payload, false);
        encode_datagram_frame(&mut raw, &payload);
        let new = best_of(7, || {
            let start = Instant::now();
            for _ in 0..ITERS {
                let frames = decode_frames(Bytes::from(raw.clone())).expect("decodes");
                let mut total = 0usize;
                for frame in frames {
                    if let Frame::Crypto { data, .. }
                    | Frame::Stream { data, .. }
                    | Frame::Datagram(data) = frame
                    {
                        total += data.len();
                        black_box(data.as_ptr());
                    }
                }
                black_box(total);
            }
            start.elapsed().as_nanos() as f64 / ITERS as f64
        });
        let old = best_of(5, || {
            let start = Instant::now();
            for _ in 0..ITERS {
                let frames = decode_frames(Bytes::from(raw.clone())).expect("decodes");
                let mut total = 0usize;
                for frame in frames {
                    if let Frame::Crypto { data, .. }
                    | Frame::Stream { data, .. }
                    | Frame::Datagram(data) = frame
                    {
                        let copied = Bytes::copy_from_slice(&data);
                        total += copied.len();
                        black_box(copied.as_ptr());
                    }
                }
                black_box(total);
            }
            start.elapsed().as_nanos() as f64 / ITERS as f64
        });
        println!("BENCH shadowquic-frame-decode-shared {old:.1} {new:.1}");
    }
}
