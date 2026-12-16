//! The four-byte fragment header an `OpenVPN` data channel may carry.

use std::collections::BTreeMap;

/// The fragment header before its payload.
pub const FRAGMENT_HEADER_LENGTH: usize = 4;
/// The most fragments one payload may split into.
pub const FRAGMENT_MAX_PARTS: usize = 32;
/// The receive window over eight-bit fragment sequences.
pub const FRAGMENT_RECEIVE_WINDOW: i16 = 25;
/// The largest reassembled packet the reference accepts.
pub const FRAGMENT_MAX_PACKET_LENGTH: usize = (1 << 16) - 1;
/// The reassembly memory the reference caps at.
pub const FRAGMENT_MAX_REASSEMBLED_LENGTH: usize = 4 << 20;
/// The reassembly timeout the reference applies.
pub const FRAGMENT_TIMEOUT_SECONDS: u64 = 30;

const TYPE_MASK: u32 = 0x0000_0003;
const SEQUENCE_MASK: u32 = 0x0000_00ff;
const ID_MASK: u32 = 0x0000_001f;
const SIZE_MASK: u32 = 0x0000_3fff;

/// What one fragment is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FragmentType {
    Whole,
    Partial,
    Last,
}

impl FragmentType {
    const fn bits(self) -> u32 {
        match self {
            Self::Whole => 0,
            Self::Partial => 1,
            Self::Last => 2,
        }
    }
}

/// The header fields one fragment carries, with its size in bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FragmentHeader {
    pub fragment_type: FragmentType,
    pub sequence: u8,
    pub fragment_id: u8,
    pub max_size: usize,
}

impl FragmentHeader {
    pub fn parse(raw: &[u8]) -> Result<Self, FragmentError> {
        if raw.len() < FRAGMENT_HEADER_LENGTH {
            return Err(FragmentError::TruncatedHeader);
        }
        let flags = u32::from_be_bytes(raw[..FRAGMENT_HEADER_LENGTH].try_into().unwrap());
        let fragment_type = match flags & TYPE_MASK {
            0 => FragmentType::Whole,
            1 => FragmentType::Partial,
            2 => FragmentType::Last,
            _ => return Err(FragmentError::UnknownType),
        };
        Ok(Self {
            fragment_type,
            sequence: ((flags >> 2) & SEQUENCE_MASK) as u8,
            fragment_id: ((flags >> 10) & ID_MASK) as u8,
            max_size: (((flags >> 15) & SIZE_MASK) as usize) << 2,
        })
    }

    #[must_use]
    pub fn serialize(self) -> [u8; FRAGMENT_HEADER_LENGTH] {
        let size = u32::try_from(self.max_size >> 2).unwrap_or(0) & SIZE_MASK;
        let flags = self.fragment_type.bits()
            | (u32::from(self.sequence) << 2)
            | (u32::from(self.fragment_id) << 10)
            | (size << 15);
        flags.to_be_bytes()
    }
}

/// Why a fragment is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FragmentError {
    TruncatedHeader,
    UnknownType,
    SpuriousFlags,
    PacketSizeTooSmall,
    TooManyFragments,
    PacketTooLarge,
    ReassemblyLimit,
}

/// Why the reference's wrapped eight-bit sequence distance is.
#[must_use]
pub fn fragment_sequence_difference(sequence: u8, reference: u8) -> i16 {
    let direct = i16::from(sequence) - i16::from(reference);
    if direct == 0 {
        return 0;
    }
    let mut wrapped = direct;
    if sequence > reference {
        wrapped -= 256;
    } else {
        wrapped += 256;
    }
    if direct < 0 {
        if -direct <= wrapped { direct } else { wrapped }
    } else if direct <= -wrapped {
        direct
    } else {
        wrapped
    }
}

/// Split one payload into the frames the reference writes.
pub fn fragment_payload(
    payload: &[u8],
    fragment_size: usize,
    sequence: u8,
) -> Result<Vec<Vec<u8>>, FragmentError> {
    let size = fragment_size & !3;
    if size == 0 {
        return Err(FragmentError::PacketSizeTooSmall);
    }
    if payload.len() <= size {
        let header = FragmentHeader {
            fragment_type: FragmentType::Whole,
            sequence: 0,
            fragment_id: 0,
            max_size: 0,
        };
        let mut frame = Vec::with_capacity(FRAGMENT_HEADER_LENGTH + payload.len());
        frame.extend_from_slice(&header.serialize());
        frame.extend_from_slice(payload);
        return Ok(vec![frame]);
    }
    let frame_count = payload.len().div_ceil(size);
    if frame_count > FRAGMENT_MAX_PARTS {
        return Err(FragmentError::TooManyFragments);
    }
    let mut frames = Vec::with_capacity(frame_count);
    let mut offset = 0;
    let mut fragment_id = 0u8;
    while offset < payload.len() {
        let count = size.min(payload.len() - offset);
        let last = offset + count >= payload.len();
        let header = FragmentHeader {
            fragment_type: if last {
                FragmentType::Last
            } else {
                FragmentType::Partial
            },
            sequence,
            fragment_id,
            max_size: if last { size } else { 0 },
        };
        let mut frame = Vec::with_capacity(FRAGMENT_HEADER_LENGTH + count);
        frame.extend_from_slice(&header.serialize());
        frame.extend_from_slice(&payload[offset..offset + count]);
        frames.push(frame);
        offset += count;
        fragment_id += 1;
    }
    Ok(frames)
}

#[derive(Clone, Debug)]
struct IncomingFragment {
    max_size: usize,
    last_id: Option<u8>,
    parts: BTreeMap<u8, Vec<u8>>,
    bytes: usize,
    updated: Option<u64>,
}

/// The reference's per-sequence reassembly state and its two limits.
#[derive(Clone, Debug)]
pub struct FragmentReassembler {
    incoming_sequence: u8,
    sequence_set: bool,
    buffers: Vec<(u8, IncomingFragment)>,
    incoming_bytes: usize,
    max_reassembled: usize,
    max_packet: usize,
    timeout_seconds: u64,
}

impl Default for FragmentReassembler {
    fn default() -> Self {
        Self::new()
    }
}

impl FragmentReassembler {
    #[must_use]
    pub fn new() -> Self {
        Self::with_limits(
            FRAGMENT_MAX_REASSEMBLED_LENGTH,
            FRAGMENT_MAX_PACKET_LENGTH,
            FRAGMENT_TIMEOUT_SECONDS,
        )
    }

    #[must_use]
    pub fn with_limits(max_reassembled: usize, max_packet: usize, timeout_seconds: u64) -> Self {
        Self {
            incoming_sequence: 0,
            sequence_set: false,
            buffers: Vec::new(),
            incoming_bytes: 0,
            max_reassembled,
            max_packet,
            timeout_seconds,
        }
    }

    /// Accept one frame; a complete payload is returned once every part arrived.
    pub fn push(&mut self, raw: &[u8], now: u64) -> Result<Option<Vec<u8>>, FragmentError> {
        let header = FragmentHeader::parse(raw)?;
        let payload = &raw[FRAGMENT_HEADER_LENGTH..];
        match header.fragment_type {
            FragmentType::Whole => {
                if header.sequence != 0 || header.fragment_id != 0 {
                    return Err(FragmentError::SpuriousFlags);
                }
                Ok(Some(payload.to_vec()))
            }
            FragmentType::Partial | FragmentType::Last => self.store(
                header.sequence,
                header.fragment_id,
                header.max_size,
                header.fragment_type == FragmentType::Last,
                payload,
                now,
            ),
        }
    }

    fn store(
        &mut self,
        sequence: u8,
        fragment_id: u8,
        max_size: usize,
        last: bool,
        payload: &[u8],
        now: u64,
    ) -> Result<Option<Vec<u8>>, FragmentError> {
        self.expire(now);
        if payload.len() > self.max_packet {
            return Err(FragmentError::PacketTooLarge);
        }
        self.advance(sequence);
        let expected = if max_size > 0 {
            max_size
        } else {
            payload.len()
        };
        let position = self.position(sequence);
        if self
            .buffers
            .get(position)
            .is_some_and(|(buffered, buffer)| *buffered == sequence && buffer.max_size != expected)
        {
            self.delete(sequence);
        }
        let position = self.position(sequence);
        if self
            .buffers
            .get(position)
            .is_none_or(|(buffered, _)| *buffered != sequence)
        {
            self.buffers.insert(
                position,
                (
                    sequence,
                    IncomingFragment {
                        max_size: expected,
                        last_id: None,
                        parts: BTreeMap::new(),
                        bytes: 0,
                        updated: Some(now),
                    },
                ),
            );
        }
        let previous_len = self.buffers[position]
            .1
            .parts
            .get(&fragment_id)
            .map_or(0, Vec::len);
        let bytes_after = self.buffers[position].1.bytes - previous_len + payload.len();
        if bytes_after > self.max_packet {
            self.delete(sequence);
            return Err(FragmentError::PacketTooLarge);
        }
        while self.incoming_bytes - previous_len + payload.len() > self.max_reassembled {
            let Some(oldest) = self.oldest(sequence) else {
                self.delete(sequence);
                return Err(FragmentError::ReassemblyLimit);
            };
            self.delete(oldest);
        }
        let position = self.position(sequence);
        let buffer = &mut self.buffers[position].1;
        if max_size > 0 {
            buffer.max_size = max_size;
        } else if buffer.max_size == 0 {
            buffer.max_size = payload.len();
        }
        buffer.parts.insert(fragment_id, payload.to_vec());
        buffer.bytes = bytes_after;
        buffer.updated = Some(now);
        self.incoming_bytes = self.incoming_bytes - previous_len + payload.len();
        if last {
            buffer.last_id = Some(fragment_id);
        }
        let Some(last_id) = buffer.last_id else {
            return Ok(None);
        };
        let mut total = 0;
        for current in 0..=last_id {
            match buffer.parts.get(&current) {
                Some(part) => total += part.len(),
                None => return Ok(None),
            }
        }
        let mut reassembled = Vec::with_capacity(total);
        for current in 0..=last_id {
            reassembled.extend_from_slice(&buffer.parts[&current]);
        }
        self.delete(sequence);
        Ok(Some(reassembled))
    }

    fn advance(&mut self, sequence: u8) {
        if !self.sequence_set {
            self.incoming_sequence = sequence;
            self.sequence_set = true;
            return;
        }
        let difference = fragment_sequence_difference(sequence, self.incoming_sequence);
        if difference >= FRAGMENT_RECEIVE_WINDOW || difference <= -FRAGMENT_RECEIVE_WINDOW {
            self.buffers.clear();
            self.incoming_bytes = 0;
            self.incoming_sequence = sequence;
            return;
        }
        if difference <= 0 {
            return;
        }
        self.incoming_sequence = sequence;
        let incoming_sequence = self.incoming_sequence;
        let mut removed = 0usize;
        self.buffers.retain(|(buffered, buffer)| {
            let buffered_difference = fragment_sequence_difference(*buffered, incoming_sequence);
            let keep = buffered_difference > -FRAGMENT_RECEIVE_WINDOW && buffered_difference <= 0;
            if !keep {
                removed += buffer.bytes;
            }
            keep
        });
        self.incoming_bytes = self.incoming_bytes.saturating_sub(removed);
    }

    fn expire(&mut self, now: u64) {
        let timeout_seconds = self.timeout_seconds;
        let mut removed = 0usize;
        self.buffers.retain(|(_, buffer)| {
            let keep = buffer
                .updated
                .is_some_and(|updated| now.saturating_sub(updated) < timeout_seconds);
            if !keep {
                removed += buffer.bytes;
            }
            keep
        });
        self.incoming_bytes = self.incoming_bytes.saturating_sub(removed);
    }

    fn oldest(&self, exclude: u8) -> Option<u8> {
        self.buffers
            .iter()
            .filter(|entry| entry.0 != exclude)
            .min_by_key(|entry| entry.1.updated)
            .map(|entry| entry.0)
    }

    fn position(&self, sequence: u8) -> usize {
        match self
            .buffers
            .binary_search_by_key(&sequence, |(buffered, _)| *buffered)
        {
            Ok(position) | Err(position) => position,
        }
    }

    fn delete(&mut self, sequence: u8) {
        let position = self.position(sequence);
        if self
            .buffers
            .get(position)
            .is_some_and(|(buffered, _)| *buffered == sequence)
        {
            let (_, buffer) = self.buffers.remove(position);
            self.incoming_bytes = self.incoming_bytes.saturating_sub(buffer.bytes);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_short_payload_is_one_whole_frame() {
        let frames = fragment_payload(b"abc", 32, 7).unwrap();
        assert_eq!(frames, [vec![0, 0, 0, 0, b'a', b'b', b'c']]);
        let mut reassembler = FragmentReassembler::new();
        assert_eq!(
            reassembler.push(&frames[0], 1).unwrap(),
            Some(b"abc".to_vec())
        );
    }

    #[test]
    fn a_hundred_bytes_split_at_thirty_two_reassemble_out_of_order() {
        let payload: Vec<u8> = (0..100).collect();
        let frames = fragment_payload(&payload, 32, 5).unwrap();
        assert_eq!(frames.len(), 4);
        assert_eq!(&frames[0][..4], &[0, 0, 0, 0x15]);
        assert_eq!(&frames[1][..4], &[0, 0, 0x04, 0x15]);
        assert_eq!(&frames[2][..4], &[0, 0, 0x08, 0x15]);
        assert_eq!(&frames[3][..4], &[0, 0x04, 0x0c, 0x16]);
        let mut reassembler = FragmentReassembler::new();
        assert_eq!(reassembler.push(&frames[2], 1).unwrap(), None);
        assert_eq!(reassembler.push(&frames[3], 2).unwrap(), None);
        assert_eq!(reassembler.push(&frames[0], 3).unwrap(), None);
        assert_eq!(reassembler.push(&frames[1], 4).unwrap(), Some(payload));
    }

    #[test]
    fn the_fragment_size_rounds_down_to_four_bytes() {
        let frames = fragment_payload(&[0u8; 34], 33, 0).unwrap();
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].len(), FRAGMENT_HEADER_LENGTH + 32);
        assert_eq!(frames[1].len(), FRAGMENT_HEADER_LENGTH + 2);
    }

    #[test]
    fn a_too_small_fragment_size_is_refused() {
        assert_eq!(
            fragment_payload(b"ab", 3, 0),
            Err(FragmentError::PacketSizeTooSmall)
        );
    }

    #[test]
    fn a_whole_frame_with_sequence_flags_is_refused() {
        let mut reassembler = FragmentReassembler::new();
        let mut frame = FragmentHeader {
            fragment_type: FragmentType::Whole,
            sequence: 1,
            fragment_id: 0,
            max_size: 0,
        }
        .serialize()
        .to_vec();
        frame.push(b'x');
        assert_eq!(
            reassembler.push(&frame, 1),
            Err(FragmentError::SpuriousFlags)
        );
    }

    #[test]
    fn the_receive_window_drops_a_far_sequence() {
        let mut reassembler = FragmentReassembler::new();
        let old = fragment_payload(&[0u8; 64], 32, 0).unwrap();
        assert_eq!(reassembler.push(&old[0], 1).unwrap(), None);
        let fresh = fragment_payload(&[1u8; 64], 32, 40).unwrap();
        assert_eq!(reassembler.push(&fresh[0], 2).unwrap(), None);
        assert_eq!(reassembler.push(&fresh[1], 3).unwrap(), Some(vec![1u8; 64]));
    }

    #[test]
    fn a_packet_over_the_limit_is_refused() {
        let mut reassembler = FragmentReassembler::with_limits(64, 8, 30);
        let frame = fragment_payload(&[0u8; 64], 32, 0).unwrap();
        assert_eq!(
            reassembler.push(&frame[0], 1),
            Err(FragmentError::PacketTooLarge)
        );
    }

    #[test]
    fn the_reassembly_budget_drops_the_oldest_sequence() {
        let mut reassembler = FragmentReassembler::with_limits(64, 1024, 30);
        let first = fragment_payload(&[0u8; 64], 32, 1).unwrap();
        let second = fragment_payload(&[0u8; 64], 32, 2).unwrap();
        let third = fragment_payload(&[0u8; 64], 32, 3).unwrap();
        assert_eq!(reassembler.push(&first[0], 1).unwrap(), None);
        assert_eq!(reassembler.push(&second[0], 2).unwrap(), None);
        assert_eq!(reassembler.push(&third[0], 3).unwrap(), None);
        assert_eq!(reassembler.push(&third[1], 4).unwrap(), Some(vec![0u8; 64]));
    }

    #[test]
    fn a_stale_sequence_expires() {
        let mut reassembler = FragmentReassembler::with_limits(1024, 1024, 30);
        let frames = fragment_payload(&[0u8; 64], 32, 1).unwrap();
        assert_eq!(reassembler.push(&frames[0], 1).unwrap(), None);
        let other = fragment_payload(&[1u8; 64], 32, 2).unwrap();
        assert_eq!(reassembler.push(&other[0], 32).unwrap(), None);
        assert_eq!(
            reassembler.push(&other[1], 32).unwrap(),
            Some(vec![1u8; 64])
        );
    }

    #[test]
    fn the_wrapped_sequence_distance_picks_the_short_way() {
        assert_eq!(fragment_sequence_difference(5, 5), 0);
        assert_eq!(fragment_sequence_difference(250, 0), -6);
        assert_eq!(fragment_sequence_difference(0, 250), 6);
        assert_eq!(fragment_sequence_difference(40, 0), 40);
    }
}
