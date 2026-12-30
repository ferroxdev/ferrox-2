//! Juicity framing: trojanc metadata, stream headers, and UDP frames.

pub const ALPN: &[u8] = b"h3";
pub const VERSION: u8 = 0;
pub const AUTHENTICATE: u8 = 0;

pub const NETWORK_TCP: u8 = 1;
pub const NETWORK_UDP: u8 = 3;

pub const TOKEN_LEN: usize = 32;
pub const AUTH_LEN: usize = 2 + 16 + TOKEN_LEN;
pub const MAX_ADDRESS: usize = 255;

pub const UNDERLAY_SALT_LEN: usize = 32;
pub const UNDERLAY_KEY_LEN: usize = 32;
pub const UNDERLAY_TAG_LEN: usize = 16;
pub const UNDERLAY_INFO: &[u8] = b"juicity-reused-info";

pub fn cert_chain_hash(raw_certs: &[Vec<u8>]) -> Option<[u8; 32]> {
    use sha2::{Digest as _, Sha256};
    let mut chain: Option<[u8; 32]> = None;
    for cert in raw_certs {
        let digest: [u8; 32] = Sha256::digest(cert).into();
        chain = Some(match chain {
            None => digest,
            Some(previous) => {
                let mut joined = [0u8; 64];
                joined[..32].copy_from_slice(&previous);
                joined[32..].copy_from_slice(&digest);
                Sha256::digest(joined).into()
            }
        });
    }
    chain
}

pub fn decode_chain_pin(text: &str) -> Option<[u8; 32]> {
    let text = text.trim();
    let normalized: Vec<u8> = text
        .bytes()
        .map(|byte| match byte {
            b'-' => b'+',
            b'_' => b'/',
            other => other,
        })
        .collect();
    for coded in [normalized.as_slice(), text.as_bytes()] {
        if let Some(decoded) = crate::b64::decode(coded)
            && let Ok(pin) = decoded.try_into()
        {
            return Some(pin);
        }
    }
    crate::hex::decode_into::<32>(text.as_bytes())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnderlayAuth<'a> {
    pub salt: [u8; UNDERLAY_SALT_LEN],
    pub psk: [u8; UNDERLAY_KEY_LEN],
    pub address: Address<'a>,
    pub port: u16,
}

fn underlay_subkey(psk: &[u8; UNDERLAY_KEY_LEN], salt: &[u8; UNDERLAY_SALT_LEN]) -> [u8; 32] {
    let mut subkey = [0u8; 32];
    hkdf::Hkdf::<sha1::Sha1>::new(Some(salt), psk)
        .expand(UNDERLAY_INFO, &mut subkey)
        .expect("a 32-byte HKDF output always fits");
    subkey
}

pub fn encode_underlay_auth_at(
    salt: &[u8; UNDERLAY_SALT_LEN],
    psk: &[u8; UNDERLAY_KEY_LEN],
    address: Address<'_>,
    port: u16,
    out: &mut Vec<u8>,
) -> Result<(), FrameError> {
    const PREFIX: usize = UNDERLAY_SALT_LEN + UNDERLAY_KEY_LEN;
    let start = out.len();
    match address.checked_wire_len() {
        Ok(address_len) => {
            out.reserve(PREFIX + address_len + 2);
            // SAFETY: reserve made room for the salt, key, address and port.
            unsafe {
                let dst = out.as_mut_ptr().add(start);
                std::ptr::copy_nonoverlapping(salt.as_ptr(), dst, UNDERLAY_SALT_LEN);
                std::ptr::copy_nonoverlapping(
                    psk.as_ptr(),
                    dst.add(UNDERLAY_SALT_LEN),
                    UNDERLAY_KEY_LEN,
                );
                write_address(dst.add(PREFIX), address);
                dst.add(PREFIX + address_len)
                    .cast::<u16>()
                    .write_unaligned(port.to_be());
                out.set_len(start + PREFIX + address_len + 2);
            }
            Ok(())
        }
        Err(err) => {
            out.reserve(PREFIX);
            // SAFETY: reserve made room for the salt and key the old path appended before the address failed.
            unsafe {
                let dst = out.as_mut_ptr().add(start);
                std::ptr::copy_nonoverlapping(salt.as_ptr(), dst, UNDERLAY_SALT_LEN);
                std::ptr::copy_nonoverlapping(
                    psk.as_ptr(),
                    dst.add(UNDERLAY_SALT_LEN),
                    UNDERLAY_KEY_LEN,
                );
                out.set_len(start + PREFIX);
            }
            Err(err)
        }
    }
}

pub fn parse_underlay_auth(data: &[u8]) -> Result<(UnderlayAuth<'_>, usize), FrameError> {
    let mut at = UNDERLAY_SALT_LEN + UNDERLAY_KEY_LEN;
    let salt = data
        .get(..UNDERLAY_SALT_LEN)
        .ok_or(FrameError::Short)?
        .try_into()
        .expect("the salt has a fixed length");
    let psk = data
        .get(UNDERLAY_SALT_LEN..at)
        .ok_or(FrameError::Short)?
        .try_into()
        .expect("the key has a fixed length");
    let (address, port) = Address::take_metadata(data, &mut at)?;
    Ok((
        UnderlayAuth {
            salt,
            psk,
            address,
            port,
        },
        at,
    ))
}

pub fn seal_underlay(
    psk: &[u8; UNDERLAY_KEY_LEN],
    salt: &[u8; UNDERLAY_SALT_LEN],
    payload: &[u8],
    out: &mut Vec<u8>,
) {
    let subkey = underlay_subkey(psk, salt);
    let start = out.len();
    let total = UNDERLAY_SALT_LEN + payload.len() + UNDERLAY_TAG_LEN;
    out.reserve(total);
    {
        let spare = out.spare_capacity_mut();
        // SAFETY: reserve made room for the salt; seal_from_uninit wrote every ciphertext byte below.
        unsafe {
            std::ptr::copy_nonoverlapping(
                salt.as_ptr(),
                spare.as_mut_ptr().cast::<u8>(),
                UNDERLAY_SALT_LEN,
            );
        }
        let (body, tail) = spare[UNDERLAY_SALT_LEN..].split_at_mut(payload.len());
        let tag = crate::aead::chacha20_poly1305_seal_from_uninit(
            &subkey, &[0u8; 12], b"", payload, body,
        );
        // SAFETY: seal_from_uninit wrote the body and reserve left room for the tag.
        unsafe {
            std::ptr::copy_nonoverlapping(
                tag.as_ptr(),
                tail.as_mut_ptr().cast::<u8>(),
                UNDERLAY_TAG_LEN,
            );
        }
    }
    // SAFETY: the salt, ciphertext and tag wrote every byte in the window.
    unsafe {
        out.set_len(start + total);
    }
}

pub fn open_underlay<'a>(psk: &[u8; UNDERLAY_KEY_LEN], packet: &'a mut [u8]) -> Option<&'a [u8]> {
    let body_end = packet.len().checked_sub(UNDERLAY_TAG_LEN)?;
    if body_end < UNDERLAY_SALT_LEN {
        return None;
    }
    let mut salt = [0u8; UNDERLAY_SALT_LEN];
    salt.copy_from_slice(&packet[..UNDERLAY_SALT_LEN]);
    let tag: [u8; 16] = packet[body_end..].try_into().ok()?;
    let subkey = underlay_subkey(psk, &salt);
    crate::aead::chacha20_poly1305_decrypt_in_place(
        &subkey,
        &[0u8; 12],
        b"",
        &mut packet[UNDERLAY_SALT_LEN..body_end],
        &tag,
    )?;
    Some(&packet[UNDERLAY_SALT_LEN..body_end])
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    Short,
    BadVersion(u8),
    BadCommand(u8),
    BadNetwork(u8),
    BadAddress(u8),
    EmptyName,
    NameTooLong,
    PayloadTooLong,
    Trailing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Address<'a> {
    V4([u8; 4]),
    V6([u8; 16]),
    Name(&'a [u8]),
}

/// Writes the address tag, length and octets at `dst`.
///
/// # Safety
/// `dst` must be valid for writes of the address's encoded length in bytes.
unsafe fn write_address(dst: *mut u8, address: Address<'_>) {
    // SAFETY: the caller guarantees room for the address.
    unsafe {
        match address {
            Address::V4(octets) => {
                dst.write(1);
                std::ptr::copy_nonoverlapping(octets.as_ptr(), dst.add(1), 4);
            }
            Address::V6(octets) => {
                dst.write(4);
                std::ptr::copy_nonoverlapping(octets.as_ptr(), dst.add(1), 16);
            }
            Address::Name(bytes) => {
                dst.write(3);
                dst.add(1).write(bytes.len() as u8);
                std::ptr::copy_nonoverlapping(bytes.as_ptr(), dst.add(2), bytes.len());
            }
        }
    }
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

    const fn checked_wire_len(self) -> Result<usize, FrameError> {
        match self {
            Self::V4(_) => Ok(5),
            Self::V6(_) => Ok(17),
            Self::Name(bytes) => {
                if bytes.is_empty() {
                    Err(FrameError::EmptyName)
                } else if bytes.len() > MAX_ADDRESS {
                    Err(FrameError::NameTooLong)
                } else {
                    Ok(2 + bytes.len())
                }
            }
        }
    }

    pub fn encode(self, out: &mut Vec<u8>) -> Result<(), FrameError> {
        let len = self.checked_wire_len()?;
        let start = out.len();
        out.reserve(len);
        // SAFETY: reserve made room for the address.
        unsafe {
            write_address(out.as_mut_ptr().add(start), self);
            out.set_len(start + len);
        }
        Ok(())
    }

    pub fn encode_metadata(self, port: u16, out: &mut Vec<u8>) -> Result<(), FrameError> {
        let len = self.checked_wire_len()?;
        let start = out.len();
        out.reserve(len + 2);
        // SAFETY: reserve made room for the address and port.
        unsafe {
            let dst = out.as_mut_ptr().add(start);
            write_address(dst, self);
            dst.add(len).cast::<u16>().write_unaligned(port.to_be());
            out.set_len(start + len + 2);
        }
        Ok(())
    }

    pub fn take(data: &'a [u8], at: &mut usize) -> Result<Self, FrameError> {
        let kind = *data.get(*at).ok_or(FrameError::Short)?;
        *at += 1;
        match kind {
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
            3 => {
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
            4 => {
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

    pub fn take_metadata(data: &'a [u8], at: &mut usize) -> Result<(Self, u16), FrameError> {
        let address = Self::take(data, at)?;
        let end = at.checked_add(2).ok_or(FrameError::Short)?;
        let port = data.get(*at..end).ok_or(FrameError::Short)?;
        *at = end;
        Ok((address, u16::from_be_bytes([port[0], port[1]])))
    }
}

pub fn encode_auth(uuid: &[u8; 16], token: &[u8; TOKEN_LEN], out: &mut Vec<u8>) {
    let start = out.len();
    out.reserve(AUTH_LEN);
    // SAFETY: reserve made room for the version, command, UUID and token.
    unsafe {
        let dst = out.as_mut_ptr().add(start);
        dst.write(VERSION);
        dst.add(1).write(AUTHENTICATE);
        std::ptr::copy_nonoverlapping(uuid.as_ptr(), dst.add(2), 16);
        std::ptr::copy_nonoverlapping(token.as_ptr(), dst.add(18), TOKEN_LEN);
        out.set_len(start + AUTH_LEN);
    }
}

pub fn encode_proxy_header(
    network: u8,
    host: &str,
    port: u16,
    out: &mut Vec<u8>,
) -> Result<(), FrameError> {
    let address = Address::of(host).ok_or(FrameError::EmptyName)?;
    encode_proxy_header_at(network, address, port, out)
}

pub fn encode_proxy_header_at(
    network: u8,
    address: Address<'_>,
    port: u16,
    out: &mut Vec<u8>,
) -> Result<(), FrameError> {
    let len = match address.checked_wire_len() {
        Ok(len) => len,
        Err(err) => {
            out.push(network);
            return Err(err);
        }
    };
    let start = out.len();
    out.reserve(len + 3);
    // SAFETY: reserve made room for the network, address and port.
    unsafe {
        let dst = out.as_mut_ptr().add(start);
        dst.write(network);
        write_address(dst.add(1), address);
        dst.add(1 + len).cast::<u16>().write_unaligned(port.to_be());
        out.set_len(start + len + 3);
    }
    Ok(())
}

pub fn parse_proxy_header(data: &[u8]) -> Result<(u8, Address<'_>, u16, usize), FrameError> {
    let network = *data.first().ok_or(FrameError::Short)?;
    if network != NETWORK_TCP && network != NETWORK_UDP {
        return Err(FrameError::BadNetwork(network));
    }
    let mut at = 1;
    let (address, port) = Address::take_metadata(data, &mut at)?;
    Ok((network, address, port, at))
}

pub fn encode_udp_frame(
    host: &str,
    port: u16,
    payload: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), FrameError> {
    let address = Address::of(host).ok_or(FrameError::EmptyName)?;
    encode_udp_frame_at(address, port, payload, out)
}

pub fn encode_udp_frame_at(
    address: Address<'_>,
    port: u16,
    payload: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), FrameError> {
    let len = u16::try_from(payload.len()).map_err(|_| FrameError::PayloadTooLong)?;
    let address_len = address.checked_wire_len()?;
    let start = out.len();
    out.reserve(address_len + 4 + payload.len());
    // SAFETY: reserve made room for the address, port, length and payload.
    unsafe {
        let dst = out.as_mut_ptr().add(start);
        write_address(dst, address);
        dst.add(address_len)
            .cast::<u16>()
            .write_unaligned(port.to_be());
        dst.add(address_len + 2)
            .cast::<u16>()
            .write_unaligned(len.to_be());
        std::ptr::copy_nonoverlapping(payload.as_ptr(), dst.add(address_len + 4), payload.len());
        out.set_len(start + address_len + 4 + payload.len());
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpFrame<'a> {
    pub address: Address<'a>,
    pub port: u16,
    pub payload: &'a [u8],
}

pub fn parse_udp_frame(data: &[u8]) -> Result<(UdpFrame<'_>, usize), FrameError> {
    let mut at = 0;
    let (address, port) = Address::take_metadata(data, &mut at)?;
    let end = at.checked_add(2).ok_or(FrameError::Short)?;
    let len = data.get(at..end).ok_or(FrameError::Short)?;
    at = end;
    let len = usize::from(u16::from_be_bytes([len[0], len[1]]));
    let end = at.checked_add(len).ok_or(FrameError::Short)?;
    let payload = data.get(at..end).ok_or(FrameError::Short)?;
    Ok((
        UdpFrame {
            address,
            port,
            payload,
        },
        end,
    ))
}

pub fn parse_udp_frame_exact(data: &[u8]) -> Result<UdpFrame<'_>, FrameError> {
    let (frame, end) = parse_udp_frame(data)?;
    if end != data.len() {
        return Err(FrameError::Trailing);
    }
    Ok(frame)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trojanc_addresses_use_the_reference_tags() {
        let mut out = Vec::new();
        Address::of("192.0.2.7")
            .unwrap()
            .encode_metadata(443, &mut out)
            .unwrap();
        assert_eq!(out, [1, 192, 0, 2, 7, 1, 187]);

        out.clear();
        Address::of("example.com")
            .unwrap()
            .encode_metadata(8443, &mut out)
            .unwrap();
        assert_eq!(out[0], 3);
        assert_eq!(out[1], 11);
        assert_eq!(&out[2..13], b"example.com");
        assert_eq!(&out[13..], &8443u16.to_be_bytes());

        out.clear();
        Address::of("2001:db8::1")
            .unwrap()
            .encode_metadata(53, &mut out)
            .unwrap();
        assert_eq!(out[0], 4);
        assert_eq!(out[17..], 53u16.to_be_bytes());
    }

    #[test]
    fn a_proxy_header_round_trips_with_its_network() {
        let mut out = Vec::new();
        encode_proxy_header(NETWORK_TCP, "example.com", 443, &mut out).unwrap();
        assert_eq!(out[0], 1);
        let (network, address, port, used) = parse_proxy_header(&out).unwrap();
        assert_eq!(network, NETWORK_TCP);
        assert_eq!(address, Address::of("example.com").unwrap());
        assert_eq!(port, 443);
        assert_eq!(used, out.len());
    }

    #[test]
    fn a_bad_network_or_address_is_refused() {
        assert_eq!(
            parse_proxy_header(&[2, 1, 192, 0, 2, 1, 0, 53]),
            Err(FrameError::BadNetwork(2))
        );
        assert_eq!(
            parse_proxy_header(&[1, 2, 0, 0]),
            Err(FrameError::BadAddress(2))
        );
        assert_eq!(parse_proxy_header(&[1, 3, 1, b'a']), Err(FrameError::Short));
        assert_eq!(
            parse_proxy_header(&[1, 3, 0, 0, 53]),
            Err(FrameError::EmptyName)
        );
    }

    #[test]
    fn a_udp_frame_round_trips_and_leaves_trailing_bytes() {
        let mut out = Vec::new();
        encode_proxy_header(NETWORK_UDP, "192.0.2.9", 53, &mut out).unwrap();
        encode_udp_frame("192.0.2.9", 53, b"query", &mut out).unwrap();
        let (header_used, frame) = {
            let (network, _, _, used) = parse_proxy_header(&out).unwrap();
            assert_eq!(network, NETWORK_UDP);
            let (frame, _) = parse_udp_frame(&out[used..]).unwrap();
            (used, frame)
        };
        assert_eq!(header_used, 8);
        assert_eq!(frame.address, Address::of("192.0.2.9").unwrap());
        assert_eq!(frame.port, 53);
        assert_eq!(frame.payload, b"query");

        let mut bad = vec![1, 192, 0, 2, 1, 0, 53, 0, 4, b'a'];
        assert_eq!(parse_udp_frame(&bad), Err(FrameError::Short));
        bad.extend_from_slice(b"bcdx");
        assert_eq!(parse_udp_frame_exact(&bad), Err(FrameError::Trailing));
    }

    #[test]
    fn a_udp_frame_payload_is_a_slice_of_the_read_buffer() {
        let mut frame = Vec::new();
        encode_udp_frame("example.com", 53, b"query", &mut frame).unwrap();
        let base = frame.as_ptr() as usize;
        let end = base + frame.len();
        let (parsed, used) = parse_udp_frame(&frame).unwrap();
        let payload = parsed.payload.as_ptr() as usize;
        assert_eq!(used, frame.len());
        assert!(payload >= base && payload + parsed.payload.len() <= end);
        assert_eq!(parsed.payload, b"query");
    }

    #[test]
    fn an_oversized_payload_is_not_framed() {
        let payload = vec![0u8; usize::from(u16::MAX) + 1];
        assert_eq!(
            encode_udp_frame("192.0.2.1", 53, &payload, &mut Vec::new()),
            Err(FrameError::PayloadTooLong)
        );
        let payload = vec![0u8; usize::from(u16::MAX)];
        assert!(encode_udp_frame("192.0.2.1", 53, &payload, &mut Vec::new()).is_ok());
    }

    #[test]
    fn a_certificate_chain_hash_folds_each_certificate_digest() {
        let chain = vec![b"leaf".to_vec(), b"intermediate".to_vec(), b"root".to_vec()];
        let expected = crate::hex::decode_into::<32>(
            b"cba6bf2363f4ec5b80f178d474559fc591683d254ae15eb75e255d457d8bb1e0",
        )
        .unwrap();
        assert_eq!(cert_chain_hash(&chain), Some(expected));
        assert_eq!(cert_chain_hash(&[]), None);
    }

    #[test]
    fn a_chain_pin_reads_url_standard_and_hex_forms() {
        let pin = decode_chain_pin("y6a_I2P07FuA8XjUdFWfxZFoPSVK4V63XiVdRX2LseA=").unwrap();
        assert_eq!(
            pin,
            decode_chain_pin("y6a/I2P07FuA8XjUdFWfxZFoPSVK4V63XiVdRX2LseA=").unwrap()
        );
        assert_eq!(
            pin,
            decode_chain_pin("cba6bf2363f4ec5b80f178d474559fc591683d254ae15eb75e255d457d8bb1e0")
                .unwrap()
        );
        assert_eq!(
            pin,
            decode_chain_pin(" \ny6a_I2P07FuA8XjUdFWfxZFoPSVK4V63XiVdRX2LseA=\t").unwrap()
        );
        assert_eq!(decode_chain_pin("AAAA"), None);
        assert_eq!(decode_chain_pin(""), None);
    }

    #[test]
    fn underlay_packets_match_the_reference_aead_vector() {
        let psk: [u8; 32] = std::array::from_fn(|index| index as u8);
        let salt: [u8; 32] = std::array::from_fn(|index| if index < 2 { 0 } else { index as u8 });
        let mut packet = Vec::new();
        seal_underlay(&psk, &salt, b"juicity", &mut packet);
        assert_eq!(
            packet,
            crate::hex::decode(
                b"000002030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f8cb627db31ef6171db3dc8da0725b09427ee4cbef147e4"
            )
            .unwrap()
        );
        assert_eq!(open_underlay(&psk, &mut packet), Some(&b"juicity"[..]));
        let mut sealed = Vec::new();
        seal_underlay(&psk, &salt, b"juicity", &mut sealed);
        let last = sealed.len() - 1;
        sealed[last] ^= 1;
        assert_eq!(open_underlay(&psk, &mut sealed), None);
    }

    #[test]
    fn an_underlay_auth_record_round_trips() {
        let salt = [3u8; UNDERLAY_SALT_LEN];
        let psk = [5u8; UNDERLAY_KEY_LEN];
        let mut out = Vec::new();
        encode_underlay_auth_at(
            &salt,
            &psk,
            Address::of("example.com").unwrap(),
            8443,
            &mut out,
        )
        .unwrap();
        assert_eq!(&out[..32], &salt);
        assert_eq!(&out[32..64], &psk);
        let (auth, used) = parse_underlay_auth(&out).unwrap();
        assert_eq!(used, out.len());
        assert_eq!(auth.salt, salt);
        assert_eq!(auth.psk, psk);
        assert_eq!(auth.address, Address::of("example.com").unwrap());
        assert_eq!(auth.port, 8443);
        assert_eq!(parse_underlay_auth(&out[..70]), Err(FrameError::Short));
    }

    #[test]
    fn auth_is_version_command_uuid_and_token() {
        let uuid = [7u8; 16];
        let token = [9u8; TOKEN_LEN];
        let mut out = Vec::new();
        encode_auth(&uuid, &token, &mut out);
        assert_eq!(out.len(), AUTH_LEN);
        assert_eq!(&out[..2], &[VERSION, AUTHENTICATE]);
        assert_eq!(&out[2..18], &uuid);
        assert_eq!(&out[18..], &token);
    }

    static MAX_NAME: [u8; MAX_ADDRESS] = [b'b'; MAX_ADDRESS];
    static LONG_NAME: [u8; MAX_ADDRESS + 1] = [b'a'; MAX_ADDRESS + 1];

    fn address_cases() -> [Address<'static>; 6] {
        [
            Address::V4([192, 0, 2, 7]),
            Address::V6([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]),
            Address::of("example.com").unwrap(),
            Address::Name(&MAX_NAME),
            Address::Name(b""),
            Address::Name(&LONG_NAME),
        ]
    }

    #[inline]
    fn address_encode_old(address: Address<'_>, out: &mut Vec<u8>) -> Result<(), FrameError> {
        match address {
            Address::V4(octets) => {
                out.push(1);
                out.extend_from_slice(&octets);
            }
            Address::V6(octets) => {
                out.push(4);
                out.extend_from_slice(&octets);
            }
            Address::Name(bytes) => {
                if bytes.is_empty() {
                    return Err(FrameError::EmptyName);
                }
                let len = u8::try_from(bytes.len()).map_err(|_| FrameError::NameTooLong)?;
                out.push(3);
                out.push(len);
                out.extend_from_slice(bytes);
            }
        }
        Ok(())
    }

    #[inline]
    fn metadata_encode_old(
        address: Address<'_>,
        port: u16,
        out: &mut Vec<u8>,
    ) -> Result<(), FrameError> {
        address_encode_old(address, out)?;
        out.extend_from_slice(&port.to_be_bytes());
        Ok(())
    }

    #[inline]
    fn auth_encode_old(uuid: &[u8; 16], token: &[u8; TOKEN_LEN], out: &mut Vec<u8>) {
        out.reserve(AUTH_LEN);
        out.push(VERSION);
        out.push(AUTHENTICATE);
        out.extend_from_slice(uuid);
        out.extend_from_slice(token);
    }

    #[inline]
    fn proxy_header_encode_old(
        network: u8,
        address: Address<'_>,
        port: u16,
        out: &mut Vec<u8>,
    ) -> Result<(), FrameError> {
        out.push(network);
        metadata_encode_old(address, port, out)
    }

    #[inline]
    fn udp_frame_encode_old(
        address: Address<'_>,
        port: u16,
        payload: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), FrameError> {
        let len = u16::try_from(payload.len()).map_err(|_| FrameError::PayloadTooLong)?;
        out.reserve(address.wire_len() + 4 + payload.len());
        metadata_encode_old(address, port, out)?;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(payload);
        Ok(())
    }

    #[inline]
    fn underlay_auth_encode_old(
        salt: &[u8; UNDERLAY_SALT_LEN],
        psk: &[u8; UNDERLAY_KEY_LEN],
        address: Address<'_>,
        port: u16,
        out: &mut Vec<u8>,
    ) -> Result<(), FrameError> {
        out.reserve(UNDERLAY_SALT_LEN + UNDERLAY_KEY_LEN + address.wire_len() + 2);
        out.extend_from_slice(salt);
        out.extend_from_slice(psk);
        metadata_encode_old(address, port, out)
    }

    #[inline]
    fn seal_underlay_encode_old(
        psk: &[u8; UNDERLAY_KEY_LEN],
        salt: &[u8; UNDERLAY_SALT_LEN],
        payload: &[u8],
        out: &mut Vec<u8>,
    ) {
        let subkey = underlay_subkey(psk, salt);
        let start = out.len();
        out.reserve(UNDERLAY_SALT_LEN + payload.len() + UNDERLAY_TAG_LEN);
        out.extend_from_slice(salt);
        out.extend_from_slice(payload);
        let body = start + UNDERLAY_SALT_LEN..start + UNDERLAY_SALT_LEN + payload.len();
        let tag =
            crate::aead::chacha20_poly1305_seal_in_place(&subkey, &[0u8; 12], b"", &mut out[body]);
        out.extend_from_slice(&tag);
    }

    #[inline(never)]
    fn address_old(address: Address<'_>, out: &mut Vec<u8>) -> Result<(), FrameError> {
        address_encode_old(address, out)
    }

    #[inline(never)]
    fn address_new(address: Address<'_>, out: &mut Vec<u8>) -> Result<(), FrameError> {
        address.encode(out)
    }

    #[inline(never)]
    fn metadata_old(address: Address<'_>, port: u16, out: &mut Vec<u8>) -> Result<(), FrameError> {
        metadata_encode_old(address, port, out)
    }

    #[inline(never)]
    fn metadata_new(address: Address<'_>, port: u16, out: &mut Vec<u8>) -> Result<(), FrameError> {
        address.encode_metadata(port, out)
    }

    #[inline(never)]
    fn auth_old(uuid: &[u8; 16], token: &[u8; TOKEN_LEN], out: &mut Vec<u8>) {
        auth_encode_old(uuid, token, out);
    }

    #[inline(never)]
    fn auth_new(uuid: &[u8; 16], token: &[u8; TOKEN_LEN], out: &mut Vec<u8>) {
        encode_auth(uuid, token, out);
    }

    #[inline(never)]
    fn proxy_header_old(
        network: u8,
        address: Address<'_>,
        port: u16,
        out: &mut Vec<u8>,
    ) -> Result<(), FrameError> {
        proxy_header_encode_old(network, address, port, out)
    }

    #[inline(never)]
    fn proxy_header_new(
        network: u8,
        address: Address<'_>,
        port: u16,
        out: &mut Vec<u8>,
    ) -> Result<(), FrameError> {
        encode_proxy_header_at(network, address, port, out)
    }

    #[inline(never)]
    fn udp_frame_old(
        address: Address<'_>,
        port: u16,
        payload: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), FrameError> {
        udp_frame_encode_old(address, port, payload, out)
    }

    #[inline(never)]
    fn udp_frame_new(
        address: Address<'_>,
        port: u16,
        payload: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), FrameError> {
        encode_udp_frame_at(address, port, payload, out)
    }

    #[inline(never)]
    fn underlay_auth_old(
        salt: &[u8; UNDERLAY_SALT_LEN],
        psk: &[u8; UNDERLAY_KEY_LEN],
        address: Address<'_>,
        port: u16,
        out: &mut Vec<u8>,
    ) -> Result<(), FrameError> {
        underlay_auth_encode_old(salt, psk, address, port, out)
    }

    #[inline(never)]
    fn underlay_auth_new(
        salt: &[u8; UNDERLAY_SALT_LEN],
        psk: &[u8; UNDERLAY_KEY_LEN],
        address: Address<'_>,
        port: u16,
        out: &mut Vec<u8>,
    ) -> Result<(), FrameError> {
        encode_underlay_auth_at(salt, psk, address, port, out)
    }

    #[inline(never)]
    fn seal_underlay_old(
        psk: &[u8; UNDERLAY_KEY_LEN],
        salt: &[u8; UNDERLAY_SALT_LEN],
        payload: &[u8],
        out: &mut Vec<u8>,
    ) {
        seal_underlay_encode_old(psk, salt, payload, out);
    }

    #[inline(never)]
    fn seal_underlay_new(
        psk: &[u8; UNDERLAY_KEY_LEN],
        salt: &[u8; UNDERLAY_SALT_LEN],
        payload: &[u8],
        out: &mut Vec<u8>,
    ) {
        seal_underlay(psk, salt, payload, out);
    }

    #[test]
    fn a_trojanc_address_writes_into_one_window() {
        for address in address_cases() {
            let mut old = Vec::new();
            let mut new = Vec::new();
            old.extend_from_slice(b"prefix");
            new.extend_from_slice(b"prefix");
            assert_eq!(
                address_old(address, &mut old),
                address_new(address, &mut new)
            );
            assert_eq!(old, new);
            for port in [0u16, 0x1234, u16::MAX] {
                let mut old = Vec::new();
                let mut new = Vec::new();
                old.extend_from_slice(b"prefix");
                new.extend_from_slice(b"prefix");
                assert_eq!(
                    metadata_old(address, port, &mut old),
                    metadata_new(address, port, &mut new)
                );
                assert_eq!(old, new);
            }
        }
        let mut old_fold = 0usize;
        let mut new_fold = 0usize;
        let mut old = Vec::new();
        let mut new = Vec::new();
        for _ in 0..4096 {
            for address in address_cases().into_iter().take(4) {
                old.clear();
                address_old(std::hint::black_box(address), &mut old).unwrap();
                old_fold = old_fold.wrapping_add(std::hint::black_box(old.len()));
                new.clear();
                address_new(std::hint::black_box(address), &mut new).unwrap();
                new_fold = new_fold.wrapping_add(std::hint::black_box(new.len()));
                old.clear();
                metadata_old(std::hint::black_box(address), 443, &mut old).unwrap();
                old_fold = old_fold.wrapping_add(std::hint::black_box(old.len()));
                new.clear();
                metadata_new(std::hint::black_box(address), 443, &mut new).unwrap();
                new_fold = new_fold.wrapping_add(std::hint::black_box(new.len()));
            }
        }
        assert_eq!(old_fold, new_fold);
    }

    #[test]
    fn a_trojanc_auth_and_proxy_header_are_one_write() {
        let uuid = [7u8; 16];
        let token = [9u8; TOKEN_LEN];
        let mut old = Vec::new();
        let mut new = Vec::new();
        old.extend_from_slice(b"prefix");
        new.extend_from_slice(b"prefix");
        auth_old(&uuid, &token, &mut old);
        auth_new(&uuid, &token, &mut new);
        assert_eq!(old, new);
        for address in address_cases() {
            for network in [NETWORK_TCP, NETWORK_UDP] {
                let mut old = Vec::new();
                let mut new = Vec::new();
                old.extend_from_slice(b"prefix");
                new.extend_from_slice(b"prefix");
                assert_eq!(
                    proxy_header_old(network, address, 0x1234, &mut old),
                    proxy_header_new(network, address, 0x1234, &mut new)
                );
                assert_eq!(old, new);
            }
        }
        let mut old_fold = 0usize;
        let mut new_fold = 0usize;
        let mut old = Vec::new();
        let mut new = Vec::new();
        for _ in 0..4096 {
            old.clear();
            auth_old(
                std::hint::black_box(&uuid),
                std::hint::black_box(&token),
                &mut old,
            );
            old_fold = old_fold.wrapping_add(std::hint::black_box(old.len()));
            new.clear();
            auth_new(
                std::hint::black_box(&uuid),
                std::hint::black_box(&token),
                &mut new,
            );
            new_fold = new_fold.wrapping_add(std::hint::black_box(new.len()));
            for address in address_cases().into_iter().take(4) {
                old.clear();
                proxy_header_old(NETWORK_TCP, std::hint::black_box(address), 443, &mut old)
                    .unwrap();
                old_fold = old_fold.wrapping_add(std::hint::black_box(old.len()));
                new.clear();
                proxy_header_new(NETWORK_TCP, std::hint::black_box(address), 443, &mut new)
                    .unwrap();
                new_fold = new_fold.wrapping_add(std::hint::black_box(new.len()));
            }
        }
        assert_eq!(old_fold, new_fold);
    }

    #[test]
    fn a_trojanc_udp_frame_writes_into_one_window() {
        let big = [0x5au8; 1200];
        for address in address_cases() {
            for payload in [b"".as_slice(), b"query".as_slice(), big.as_slice()] {
                let mut old = Vec::new();
                let mut new = Vec::new();
                old.extend_from_slice(b"prefix");
                new.extend_from_slice(b"prefix");
                assert_eq!(
                    udp_frame_old(address, 53, payload, &mut old),
                    udp_frame_new(address, 53, payload, &mut new)
                );
                assert_eq!(old, new);
            }
        }
        let oversized = vec![0u8; usize::from(u16::MAX) + 1];
        let mut old = Vec::new();
        let mut new = Vec::new();
        assert_eq!(
            udp_frame_old(address_cases()[0], 53, &oversized, &mut old),
            udp_frame_new(address_cases()[0], 53, &oversized, &mut new)
        );
        assert_eq!(old, new);
        let mut old_fold = 0usize;
        let mut new_fold = 0usize;
        let mut old = Vec::new();
        let mut new = Vec::new();
        for _ in 0..4096 {
            for address in address_cases().into_iter().take(4) {
                for payload in [b"".as_slice(), b"query".as_slice()] {
                    old.clear();
                    udp_frame_old(std::hint::black_box(address), 443, payload, &mut old).unwrap();
                    old_fold = old_fold.wrapping_add(std::hint::black_box(old.len()));
                    new.clear();
                    udp_frame_new(std::hint::black_box(address), 443, payload, &mut new).unwrap();
                    new_fold = new_fold.wrapping_add(std::hint::black_box(new.len()));
                }
            }
        }
        assert_eq!(old_fold, new_fold);
    }

    #[test]
    fn an_underlay_auth_record_writes_into_one_window() {
        let salt = [0x31u8; UNDERLAY_SALT_LEN];
        let psk = [0x47u8; UNDERLAY_KEY_LEN];
        for address in address_cases() {
            for port in [0u16, 0x1234, u16::MAX] {
                let mut old = Vec::new();
                let mut new = Vec::new();
                old.extend_from_slice(b"prefix");
                new.extend_from_slice(b"prefix");
                assert_eq!(
                    underlay_auth_old(&salt, &psk, address, port, &mut old),
                    underlay_auth_new(&salt, &psk, address, port, &mut new)
                );
                assert_eq!(old, new);
            }
        }
        let mut old_fold = 0usize;
        let mut new_fold = 0usize;
        let mut old = Vec::new();
        let mut new = Vec::new();
        for _ in 0..4096 {
            for address in address_cases().into_iter().take(4) {
                old.clear();
                underlay_auth_old(&salt, &psk, std::hint::black_box(address), 443, &mut old)
                    .unwrap();
                old_fold = old_fold.wrapping_add(std::hint::black_box(old.len()));
                new.clear();
                underlay_auth_new(&salt, &psk, std::hint::black_box(address), 443, &mut new)
                    .unwrap();
                new_fold = new_fold.wrapping_add(std::hint::black_box(new.len()));
            }
        }
        assert_eq!(old_fold, new_fold);
    }

    #[test]
    fn an_underlay_packet_seals_into_one_reserved_window() {
        let psk = [0x53u8; UNDERLAY_KEY_LEN];
        let salt = [0x29u8; UNDERLAY_SALT_LEN];
        for len in [0usize, 1, 15, 16, 17, 64, 448, 449, 1200] {
            let payload: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(73)).collect();
            let mut old = Vec::new();
            let mut new = Vec::new();
            old.extend_from_slice(b"prefix");
            new.extend_from_slice(b"prefix");
            seal_underlay_old(&psk, &salt, &payload, &mut old);
            seal_underlay_new(&psk, &salt, &payload, &mut new);
            assert_eq!(old, new, "seal length {len}");
            assert_eq!(open_underlay(&psk, &mut new[6..]), Some(payload.as_slice()));
        }
        let mut new = Vec::with_capacity(2048);
        new.extend_from_slice(b"prefix");
        let base = new.as_ptr() as usize;
        let capacity = new.capacity();
        seal_underlay_new(&psk, &salt, b"query", &mut new);
        assert_eq!(new.as_ptr() as usize, base);
        assert_eq!(new.capacity(), capacity);
        assert_eq!(new.len(), 6 + UNDERLAY_SALT_LEN + 5 + UNDERLAY_TAG_LEN);
        let small = [0x5au8; 64];
        let big = [0xa5u8; 1200];
        let mut old_fold = 0usize;
        let mut new_fold = 0usize;
        let mut old = Vec::new();
        let mut new = Vec::new();
        for _ in 0..64 {
            for payload in [b"".as_slice(), small.as_slice(), big.as_slice()] {
                old.clear();
                seal_underlay_old(&psk, &salt, std::hint::black_box(payload), &mut old);
                old_fold = old_fold.wrapping_add(std::hint::black_box(old.len()));
                new.clear();
                seal_underlay_new(&psk, &salt, std::hint::black_box(payload), &mut new);
                new_fold = new_fold.wrapping_add(std::hint::black_box(new.len()));
            }
        }
        assert_eq!(old_fold, new_fold);
    }
}
