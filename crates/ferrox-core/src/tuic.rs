//! TUIC v5 framing: the authentication header, CONNECT streams, and fragmented PACKET datagrams.

pub const VERSION: u8 = 5;
pub const ALPN: &[u8] = b"h3";

pub const AUTHENTICATE: u8 = 0;
pub const CONNECT: u8 = 1;
pub const PACKET: u8 = 2;
pub const DISSOCIATE: u8 = 3;
pub const HEARTBEAT: u8 = 4;

pub const TOKEN_LEN: usize = 32;
pub const AUTH_LEN: usize = 2 + 16 + TOKEN_LEN;
pub const MAX_ADDRESS: usize = 255;
pub const CONTINUATION: u8 = 0xff;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    Short,
    BadVersion(u8),
    BadCommand(u8),
    BadAddress(u8),
    EmptyName,
    NameTooLong,
    TooManyFragments,
    BadFragment,
    Trailing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Address<'a> {
    V4([u8; 4]),
    V6([u8; 16]),
    Name(&'a [u8]),
}

impl<'a> Address<'a> {
    #[must_use]
    pub fn of(host: &'a str) -> Option<Self> {
        let bytes = host.as_bytes();
        if bytes.is_empty() {
            return None;
        }
        let (mut colon, mut non_v4) = (false, false);
        for &c in bytes {
            if c == b':' {
                colon = true;
                break;
            }
            non_v4 |= !(c.is_ascii_digit() || c == b'.');
        }
        if colon {
            if let Ok(ip) = host.parse::<std::net::Ipv6Addr>() {
                return Some(Self::V6(ip.octets()));
            }
        } else if !non_v4 && let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
            return Some(Self::V4(ip.octets()));
        }
        (bytes.len() <= MAX_ADDRESS).then_some(Self::Name(bytes))
    }

    #[must_use]
    pub const fn wire_len(self) -> usize {
        match self {
            Self::V4(_) => 5,
            Self::V6(_) => 17,
            Self::Name(bytes) => 2 + bytes.len(),
        }
    }

    pub fn encode_into(self, out: &mut Vec<u8>) -> Result<(), FrameError> {
        match self {
            Self::V4(octets) => {
                out.push(1);
                out.extend_from_slice(&octets);
            }
            Self::V6(octets) => {
                out.push(2);
                out.extend_from_slice(&octets);
            }
            Self::Name(bytes) => {
                if bytes.is_empty() {
                    return Err(FrameError::EmptyName);
                }
                let len = u8::try_from(bytes.len()).map_err(|_| FrameError::NameTooLong)?;
                out.push(0);
                out.push(len);
                out.extend_from_slice(bytes);
            }
        }
        Ok(())
    }

    pub fn take(data: &'a [u8], at: &mut usize) -> Result<Self, FrameError> {
        let kind = *data.get(*at).ok_or(FrameError::Short)?;
        *at += 1;
        match kind {
            0 => {
                let len = usize::from(*data.get(*at).ok_or(FrameError::Short)?);
                *at += 1;
                let end = at.checked_add(len).ok_or(FrameError::Short)?;
                let name = data.get(*at..end).ok_or(FrameError::Short)?;
                *at = end;
                if name.is_empty() {
                    return Err(FrameError::EmptyName);
                }
                Ok(Self::Name(name))
            }
            1 => {
                let end = at.checked_add(4).ok_or(FrameError::Short)?;
                let octets: [u8; 4] = data
                    .get(*at..end)
                    .ok_or(FrameError::Short)?
                    .try_into()
                    .expect("four bytes");
                *at = end;
                Ok(Self::V4(octets))
            }
            2 => {
                let end = at.checked_add(16).ok_or(FrameError::Short)?;
                let octets: [u8; 16] = data
                    .get(*at..end)
                    .ok_or(FrameError::Short)?
                    .try_into()
                    .expect("sixteen bytes");
                *at = end;
                Ok(Self::V6(octets))
            }
            other => Err(FrameError::BadAddress(other)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Packet<'a> {
    pub association: u16,
    pub packet: u16,
    pub total: u8,
    pub index: u8,
    pub destination: Option<(Address<'a>, u16)>,
    pub payload: &'a [u8],
}

pub fn parse_packet_prefix(data: &[u8]) -> Result<(Packet<'_>, usize), FrameError> {
    if data.len() < 10 {
        return Err(FrameError::Short);
    }
    let version = data[0];
    if version != VERSION {
        return Err(FrameError::BadVersion(version));
    }
    if data[1] != PACKET {
        return Err(FrameError::BadCommand(data[1]));
    }
    let association = u16::from_be_bytes([data[2], data[3]]);
    let packet = u16::from_be_bytes([data[4], data[5]]);
    let total = data[6];
    let index = data[7];
    if total == 0 || index >= total {
        return Err(FrameError::BadFragment);
    }
    let payload_len = usize::from(u16::from_be_bytes([data[8], data[9]]));
    let mut at = 10;
    let destination = if index == 0 {
        let address = Address::take(data, &mut at)?;
        let end = at.checked_add(2).ok_or(FrameError::Short)?;
        let port = data.get(at..end).ok_or(FrameError::Short)?;
        at = end;
        Some((address, u16::from_be_bytes([port[0], port[1]])))
    } else {
        let marker = *data.get(at).ok_or(FrameError::Short)?;
        if marker != CONTINUATION {
            return Err(FrameError::BadFragment);
        }
        at += 1;
        None
    };
    let end = at.checked_add(payload_len).ok_or(FrameError::Short)?;
    let payload = data.get(at..end).ok_or(FrameError::Short)?;
    Ok((
        Packet {
            association,
            packet,
            total,
            index,
            destination,
            payload,
        },
        end,
    ))
}

pub fn parse_packet(data: &[u8]) -> Result<Packet<'_>, FrameError> {
    let (packet, end) = parse_packet_prefix(data)?;
    if end != data.len() {
        return Err(FrameError::Trailing);
    }
    Ok(packet)
}

pub fn encode_auth(uuid: &[u8; 16], token: &[u8; TOKEN_LEN], out: &mut Vec<u8>) {
    let start = out.len();
    out.reserve(AUTH_LEN);
    // SAFETY: reserve made room for the fixed two-byte command, the identifier and the token.
    unsafe {
        let dst = out.as_mut_ptr().add(start);
        dst.write(VERSION);
        dst.add(1).write(AUTHENTICATE);
        std::ptr::copy_nonoverlapping(uuid.as_ptr(), dst.add(2), 16);
        std::ptr::copy_nonoverlapping(token.as_ptr(), dst.add(18), TOKEN_LEN);
        out.set_len(start + AUTH_LEN);
    }
}

pub fn encode_connect(host: &str, port: u16, out: &mut Vec<u8>) -> Result<(), FrameError> {
    let address = Address::of(host).ok_or(FrameError::EmptyName)?;
    encode_connect_address(address, port, out)
}

pub fn encode_connect_address(
    address: Address<'_>,
    port: u16,
    out: &mut Vec<u8>,
) -> Result<(), FrameError> {
    let total = 2 + address.wire_len() + 2;
    let start = out.len();
    out.reserve(total);
    // SAFETY: reserve made room for the command, the address and the port.
    unsafe {
        let dst = out.as_mut_ptr().add(start);
        dst.write(VERSION);
        dst.add(1).write(CONNECT);
        match address {
            Address::V4(octets) => {
                dst.add(2).write(1);
                std::ptr::copy_nonoverlapping(octets.as_ptr(), dst.add(3), 4);
                dst.add(7)
                    .cast::<[u8; 2]>()
                    .write_unaligned(port.to_be_bytes());
            }
            Address::V6(octets) => {
                dst.add(2).write(2);
                std::ptr::copy_nonoverlapping(octets.as_ptr(), dst.add(3), 16);
                dst.add(19)
                    .cast::<[u8; 2]>()
                    .write_unaligned(port.to_be_bytes());
            }
            Address::Name(bytes) => {
                dst.add(2).write(0);
                dst.add(3).write(bytes.len() as u8);
                std::ptr::copy_nonoverlapping(bytes.as_ptr(), dst.add(4), bytes.len());
                dst.add(4 + bytes.len())
                    .cast::<[u8; 2]>()
                    .write_unaligned(port.to_be_bytes());
            }
        }
        out.set_len(start + total);
    }
    Ok(())
}

pub fn encode_dissociate(association: u16, out: &mut Vec<u8>) {
    let start = out.len();
    out.reserve(4);
    // SAFETY: reserve made room for the four-byte command.
    unsafe {
        let dst = out.as_mut_ptr().add(start);
        dst.write(VERSION);
        dst.add(1).write(DISSOCIATE);
        dst.add(2)
            .cast::<[u8; 2]>()
            .write_unaligned(association.to_be_bytes());
        out.set_len(start + 4);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FragmentPlan {
    pub total: u8,
    pub first: usize,
    pub continuation: usize,
}

#[must_use]
pub fn fragment_plan(max: usize, address_len: usize, payload_len: usize) -> Option<FragmentPlan> {
    let first_overhead = 10usize.checked_add(address_len)?;
    if max <= first_overhead || max <= 11 {
        return None;
    }
    let first = (max - first_overhead).min(usize::from(u16::MAX));
    let continuation = (max - 11).min(usize::from(u16::MAX));
    let total = if payload_len <= first {
        1
    } else {
        1usize.checked_add((payload_len - first).div_ceil(continuation))?
    };
    let total = u8::try_from(total).ok()?;
    Some(FragmentPlan {
        total,
        first,
        continuation,
    })
}

pub fn encode_fragment(
    association: u16,
    packet: u16,
    total: u8,
    index: u8,
    address: &[u8],
    payload: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), FrameError> {
    let payload_len = u16::try_from(payload.len()).map_err(|_| FrameError::TooManyFragments)?;
    let address_len = if index == 0 { address.len() } else { 1 };
    let len = 10 + address_len + payload.len();
    out.clear();
    out.reserve(len);
    // SAFETY: reserve made room for the ten-byte header, the address or marker and the payload.
    unsafe {
        let dst = out.as_mut_ptr();
        dst.write(VERSION);
        dst.add(1).write(PACKET);
        dst.add(2)
            .cast::<[u8; 2]>()
            .write_unaligned(association.to_be_bytes());
        dst.add(4)
            .cast::<[u8; 2]>()
            .write_unaligned(packet.to_be_bytes());
        dst.add(6).write(total);
        dst.add(7).write(index);
        dst.add(8)
            .cast::<[u8; 2]>()
            .write_unaligned(payload_len.to_be_bytes());
        if index == 0 {
            std::ptr::copy_nonoverlapping(address.as_ptr(), dst.add(10), address.len());
        } else {
            dst.add(10).write(CONTINUATION);
        }
        std::ptr::copy_nonoverlapping(payload.as_ptr(), dst.add(10 + address_len), payload.len());
        out.set_len(len);
    }
    Ok(())
}

#[must_use]
pub fn address_port(host: &str, port: u16) -> Option<Vec<u8>> {
    let address = Address::of(host)?;
    let mut out = Vec::with_capacity(address.wire_len() + 2);
    address.encode_into(&mut out).ok()?;
    out.extend_from_slice(&port.to_be_bytes());
    Some(out)
}

/// Writes one address and its port into a caller's buffer, so a packet that already holds the
/// destination needs no `Vec` behind it. The returned length is what `encode_fragment` takes.
pub fn address_port_into(address: Address<'_>, port: u16, out: &mut [u8]) -> Option<usize> {
    if let Address::Name(bytes) = address
        && (bytes.is_empty() || bytes.len() > MAX_ADDRESS)
    {
        return None;
    }
    let len = address.wire_len();
    let total = len.checked_add(2)?;
    if out.len() < total {
        return None;
    }
    match address {
        Address::V4(octets) => {
            out[0] = 1;
            out[1..5].copy_from_slice(&octets);
        }
        Address::V6(octets) => {
            out[0] = 2;
            out[1..17].copy_from_slice(&octets);
        }
        Address::Name(bytes) => {
            out[0] = 0;
            out[1] = bytes.len() as u8;
            out[2..len].copy_from_slice(bytes);
        }
    }
    out[len..total].copy_from_slice(&port.to_be_bytes());
    Some(total)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_and_port_write_into_a_borrowed_buffer() {
        for host in ["192.0.2.1", "2001:db8::1", "example.test"] {
            let address = Address::of(host).expect("an address");
            let expected = address_port(host, 443).expect("bytes");
            let mut out = [0u8; MAX_ADDRESS + 4];
            let written =
                address_port_into(address, 443, &mut out).expect("the buffer is wide enough");
            assert_eq!(&out[..written], expected.as_slice());
        }
        assert_eq!(
            address_port_into(Address::V4([192, 0, 2, 1]), 1, &mut [0u8; 4]),
            None
        );
        let mut out = [0u8; MAX_ADDRESS + 4];
        assert_eq!(address_port_into(Address::Name(&[]), 1, &mut out), None);
        let long = [b'a'; MAX_ADDRESS + 1];
        assert_eq!(address_port_into(Address::Name(&long), 1, &mut out), None);
    }

    #[test]
    fn the_three_address_families_match_the_wire() {
        let mut out = Vec::new();
        let _ = Address::V4([192, 0, 2, 1]).encode_into(&mut out);
        assert_eq!(out, [1, 192, 0, 2, 1]);

        out.clear();
        let _ = Address::V6([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
            .encode_into(&mut out);
        assert_eq!(out[0], 2);
        assert_eq!(out.len(), 17);

        out.clear();
        let _ = Address::Name(b"dns.example").encode_into(&mut out);
        assert_eq!(&out[..2], &[0, 11]);
        assert_eq!(&out[2..], b"dns.example");
    }

    #[test]
    fn every_address_round_trips_through_its_own_bytes() {
        for host in ["192.0.2.53", "2001:db8::1", "dns.example", "localhost"] {
            let address = Address::of(host).expect("an address");
            let mut out = Vec::new();
            let _ = address.encode_into(&mut out);
            let mut at = 0;
            assert_eq!(Address::take(&out, &mut at), Ok(address));
            assert_eq!(at, out.len());
        }
    }

    #[test]
    fn an_empty_or_overlong_name_is_refused_not_truncated() {
        assert_eq!(Address::of(""), None);
        assert_eq!(fragment_plan(1200, 0, 0), Some(sample_plan()));
        let long = "d".repeat(MAX_ADDRESS + 1);
        assert_eq!(Address::of(&long), None);
    }

    fn sample_plan() -> FragmentPlan {
        FragmentPlan {
            total: 1,
            first: 1190,
            continuation: 1189,
        }
    }

    #[test]
    fn a_packet_round_trips_and_rejects_a_continuation_without_its_marker() {
        let address = address_port("dns.example", 53).expect("an address");
        let plan = fragment_plan(28, address.len(), 32).expect("a plan");
        assert!(plan.total > 1);
        let mut frame = Vec::new();
        let _ = encode_fragment(7, 9, plan.total, 0, &address, &[1, 2, 3], &mut frame);
        let packet = parse_packet(&frame).expect("a packet");
        assert_eq!((packet.association, packet.packet), (7, 9));
        assert_eq!(
            packet.destination,
            Some((Address::Name(b"dns.example"), 53))
        );
        assert_eq!(packet.payload, [1, 2, 3]);

        let _ = encode_fragment(7, 9, plan.total, 1, &address, &[4], &mut frame);
        let packet = parse_packet(&frame).expect("a continuation");
        assert_eq!(packet.destination, None);
        frame[10] = 0;
        assert_eq!(parse_packet(&frame), Err(FrameError::BadFragment));
        frame.truncate(10);
        assert_eq!(parse_packet_prefix(&frame), Err(FrameError::Short));
    }

    #[test]
    fn every_truncated_packet_is_short_and_never_panics() {
        for host in ["192.0.2.53", "2001:db8::1", "dns.example"] {
            let address = address_port(host, 443).expect("an address");
            for index in [0, 1] {
                let mut frame = Vec::new();
                let _ = encode_fragment(1, 2, 2, index, &address, &[7u8; 32], &mut frame);
                for end in 0..frame.len() {
                    assert_eq!(
                        parse_packet_prefix(&frame[..end]),
                        Err(FrameError::Short),
                        "{host} index {index} truncated to {end}"
                    );
                }
            }
        }
    }

    #[test]
    fn a_prefix_stops_at_the_first_frame_boundary() {
        let address = address_port("192.0.2.1", 53).expect("an address");
        let mut first = Vec::new();
        let _ = encode_fragment(1, 2, 1, 0, &address, b"first", &mut first);
        let mut second = Vec::new();
        let _ = encode_fragment(1, 2, 1, 0, &address, b"second", &mut second);
        let first_len = first.len();
        let second_len = second.len();
        first.extend_from_slice(&second);

        let (packet, used) = parse_packet_prefix(&first).expect("a first packet");
        assert_eq!(used, first_len);
        assert_eq!(packet.payload, b"first");
        let (packet, used) = parse_packet_prefix(&first[used..]).expect("a second packet");
        assert_eq!(used, second_len);
        assert_eq!(packet.payload, b"second");
    }

    #[test]
    fn a_packet_with_trailing_bytes_is_refused() {
        let address = address_port("192.0.2.1", 53).expect("an address");
        let mut frame = Vec::new();
        let _ = encode_fragment(1, 2, 1, 0, &address, b"x", &mut frame);
        frame.push(0);
        assert_eq!(parse_packet(&frame), Err(FrameError::Trailing));
    }

    #[test]
    fn fragmentation_splits_at_the_negotiated_datagram_size() {
        let payload = [0u8; 40];
        let address = address_port("dns.example", 53).expect("an address");
        let plan = fragment_plan(28, address.len(), payload.len()).expect("a plan");
        assert!(plan.total > 1);
        let mut frame = Vec::new();
        let mut left = &payload[..];
        let mut sent = 0;
        for index in 0..plan.total {
            let take = left.len().min(if index == 0 {
                plan.first
            } else {
                plan.continuation
            });
            let _ = encode_fragment(1, 2, plan.total, index, &address, &left[..take], &mut frame);
            assert!(frame.len() <= 28);
            sent += parse_packet(&frame).expect("a fragment").payload.len();
            left = &left[take..];
        }
        assert_eq!(sent, payload.len());
    }

    #[test]
    #[allow(
        clippy::let_unit_value,
        clippy::unit_arg,
        clippy::ignored_unit_patterns
    )]
    fn an_invalid_name_is_refused_before_it_changes_the_wire() {
        let mut out = vec![0xaa, 0xbb];
        let _ = std::hint::black_box(Address::Name(&[]).encode_into(&mut out));
        assert_eq!(out, [0xaa, 0xbb], "an empty name leaves the wire untouched");

        let long = [b'a'; MAX_ADDRESS + 1];
        let mut out = vec![0xaa, 0xbb];
        let _ = std::hint::black_box(Address::Name(&long).encode_into(&mut out));
        assert_eq!(
            out,
            [0xaa, 0xbb],
            "an oversized name leaves the wire untouched"
        );
    }

    #[test]
    fn a_fragment_plan_never_names_more_than_a_u16_payload() {
        let plan = fragment_plan(70_000, 0, 70_000).expect("a plan");
        assert!(u16::try_from(plan.first).is_ok());
        assert!(u16::try_from(plan.continuation).is_ok());
    }

    #[test]
    #[allow(
        clippy::let_unit_value,
        clippy::unit_arg,
        clippy::ignored_unit_patterns
    )]
    fn an_oversized_fragment_is_refused_before_it_changes_the_wire() {
        let payload = vec![0u8; usize::from(u16::MAX) + 1];
        let mut out = vec![0xaa, 0xbb];
        let _ = std::hint::black_box(encode_fragment(1, 2, 2, 0, &[], &payload, &mut out));
        assert_eq!(
            out,
            [0xaa, 0xbb],
            "an oversized payload leaves the wire untouched"
        );
    }
    #[inline(never)]
    fn auth_header_old(
        uuid: &[u8; 16],
        token: &[u8; TOKEN_LEN],
        out: &mut Vec<u8>,
        rounds: usize,
    ) -> usize {
        let mut spent = 0usize;
        for _ in 0..rounds {
            out.clear();
            out.reserve(AUTH_LEN);
            out.extend_from_slice(&[VERSION, AUTHENTICATE]);
            out.extend_from_slice(uuid);
            out.extend_from_slice(token);
            spent = spent.wrapping_add(std::hint::black_box(out.len()));
        }
        spent
    }

    #[inline(never)]
    fn auth_header_new(
        uuid: &[u8; 16],
        token: &[u8; TOKEN_LEN],
        out: &mut Vec<u8>,
        rounds: usize,
    ) -> usize {
        let mut spent = 0usize;
        for _ in 0..rounds {
            out.clear();
            encode_auth(uuid, token, out);
            spent = spent.wrapping_add(std::hint::black_box(out.len()));
        }
        spent
    }

    #[test]
    fn an_auth_header_is_one_write() {
        let uuid = [0x5au8; 16];
        let token = [0xa5u8; TOKEN_LEN];
        let mut old = Vec::new();
        let mut new = Vec::new();
        auth_header_old(&uuid, &token, &mut old, 1);
        auth_header_new(&uuid, &token, &mut new, 1);
        assert_eq!(old, new);
        let old_spent = auth_header_old(&uuid, &token, &mut old, 4096);
        let new_spent = auth_header_new(&uuid, &token, &mut new, 4096);
        assert_eq!(old_spent, new_spent);
    }

    #[inline(never)]
    fn dissociate_header_old(association: u16, out: &mut Vec<u8>, rounds: usize) -> usize {
        let mut spent = 0usize;
        for _ in 0..rounds {
            out.clear();
            out.reserve(4);
            out.extend_from_slice(&[VERSION, DISSOCIATE]);
            out.extend_from_slice(&association.to_be_bytes());
            spent = spent.wrapping_add(std::hint::black_box(out.len()));
        }
        spent
    }

    #[inline(never)]
    fn dissociate_header_new(association: u16, out: &mut Vec<u8>, rounds: usize) -> usize {
        let mut spent = 0usize;
        for _ in 0..rounds {
            out.clear();
            encode_dissociate(association, out);
            spent = spent.wrapping_add(std::hint::black_box(out.len()));
        }
        spent
    }

    #[test]
    fn a_dissociate_header_is_one_write() {
        let mut old = Vec::new();
        let mut new = Vec::new();
        dissociate_header_old(7, &mut old, 1);
        dissociate_header_new(7, &mut new, 1);
        assert_eq!(old, new);
        let old_spent = dissociate_header_old(7, &mut old, 4096);
        let new_spent = dissociate_header_new(7, &mut new, 4096);
        assert_eq!(old_spent, new_spent);
    }
    #[inline(never)]
    fn connect_header_old(host: &str, port: u16, out: &mut Vec<u8>, rounds: usize) -> usize {
        let mut spent = 0usize;
        for _ in 0..rounds {
            out.clear();
            let address = Address::of(host).expect("an address");
            out.reserve(2 + address.wire_len() + 2);
            out.extend_from_slice(&[VERSION, CONNECT]);
            address.encode_into(out).expect("an address");
            out.extend_from_slice(&port.to_be_bytes());
            spent = spent.wrapping_add(std::hint::black_box(out.len()));
        }
        spent
    }

    #[inline(never)]
    fn connect_header_new(host: &str, port: u16, out: &mut Vec<u8>, rounds: usize) -> usize {
        let mut spent = 0usize;
        for _ in 0..rounds {
            out.clear();
            encode_connect(host, port, out).expect("an address");
            spent = spent.wrapping_add(std::hint::black_box(out.len()));
        }
        spent
    }

    #[inline(never)]
    fn fragment_old(
        ids: (u16, u16, u8),
        index: u8,
        address: &[u8],
        payload: &[u8],
        out: &mut Vec<u8>,
        rounds: usize,
    ) -> usize {
        let (association, packet, total) = ids;
        let mut spent = 0usize;
        for _ in 0..rounds {
            out.clear();
            let payload_len = u16::try_from(payload.len()).expect("payload fits");
            out.extend_from_slice(&[VERSION, PACKET]);
            out.extend_from_slice(&association.to_be_bytes());
            out.extend_from_slice(&packet.to_be_bytes());
            out.push(total);
            out.push(index);
            out.extend_from_slice(&payload_len.to_be_bytes());
            if index == 0 {
                out.extend_from_slice(address);
            } else {
                out.push(CONTINUATION);
            }
            out.extend_from_slice(payload);
            spent = spent.wrapping_add(std::hint::black_box(out.len()));
        }
        spent
    }

    #[inline(never)]
    fn fragment_new(
        ids: (u16, u16, u8),
        index: u8,
        address: &[u8],
        payload: &[u8],
        out: &mut Vec<u8>,
        rounds: usize,
    ) -> usize {
        let (association, packet, total) = ids;
        let mut spent = 0usize;
        for _ in 0..rounds {
            encode_fragment(association, packet, total, index, address, payload, out)
                .expect("payload fits");
            spent = spent.wrapping_add(std::hint::black_box(out.len()));
        }
        spent
    }

    #[test]
    fn a_fragment_header_is_one_write() {
        let address = address_port("dns.example", 53).expect("an address");
        let payload = [0x5a; 96];
        for index in [0u8, 1] {
            let mut old = Vec::new();
            let mut new = Vec::new();
            let old_spent = fragment_old((7, 9, 2), index, &address, &payload, &mut old, 1);
            let new_spent = fragment_new((7, 9, 2), index, &address, &payload, &mut new, 1);
            assert_eq!(old, new, "index {index}");
            assert_eq!(old_spent, new_spent);
            let old_spent = fragment_old((7, 9, 2), index, &address, &payload, &mut old, 4096);
            let new_spent = fragment_new((7, 9, 2), index, &address, &payload, &mut new, 4096);
            assert_eq!(old_spent, new_spent);
        }
    }

    #[test]
    fn a_connect_header_is_one_write() {
        for host in ["192.0.2.1", "2001:db8::1", "example.test"] {
            let mut old = Vec::new();
            let mut new = Vec::new();
            connect_header_old(host, 443, &mut old, 1);
            connect_header_new(host, 443, &mut new, 1);
            assert_eq!(old, new, "{host} keeps its connect bytes");
        }
        let mut old = Vec::new();
        let mut new = Vec::new();
        let old_spent = connect_header_old("192.0.2.1", 443, &mut old, 4096);
        let new_spent = connect_header_new("192.0.2.1", 443, &mut new, 4096);
        assert_eq!(old_spent, new_spent);
    }
}

#[cfg(test)]
mod math_order13_address_cost {
    use super::*;
    use std::net::IpAddr;

    fn of_old(host: &str) -> Option<Address<'_>> {
        let bytes = host.as_bytes();
        if bytes.is_empty() {
            return None;
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Some(match ip {
                IpAddr::V4(ip) => Address::V4(ip.octets()),
                IpAddr::V6(ip) => Address::V6(ip.octets()),
            });
        }
        (bytes.len() <= MAX_ADDRESS).then_some(Address::Name(bytes))
    }

    #[inline(never)]
    fn address_fast(host: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total
                .wrapping_add(Address::of(std::hint::black_box(host)).map_or(0, Address::wire_len));
        }
        total
    }

    #[inline(never)]
    fn address_old(host: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total =
                total.wrapping_add(of_old(std::hint::black_box(host)).map_or(0, Address::wire_len));
        }
        total
    }

    #[test]
    fn the_address_hint_reads_the_same_family() {
        let long = "a".repeat(MAX_ADDRESS + 1);
        for host in [
            "",
            "192.0.2.1",
            "2001:db8::1",
            "::1",
            "example.test",
            "999.1.1.1",
            "198.51.100.7:443",
            "[2001:db8::1]",
            long.as_str(),
        ] {
            assert_eq!(Address::of(host), of_old(host), "{host:?}");
        }
        assert_eq!(
            address_fast("example.test", 1024),
            address_old("example.test", 1024)
        );
    }
}
