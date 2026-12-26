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
    out.reserve(UNDERLAY_SALT_LEN + UNDERLAY_KEY_LEN + address.wire_len() + 2);
    out.extend_from_slice(salt);
    out.extend_from_slice(psk);
    address.encode_metadata(port, out)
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
    out.reserve(UNDERLAY_SALT_LEN + payload.len() + UNDERLAY_TAG_LEN);
    out.extend_from_slice(salt);
    out.extend_from_slice(payload);
    let body = start + UNDERLAY_SALT_LEN..start + UNDERLAY_SALT_LEN + payload.len();
    let tag =
        crate::aead::chacha20_poly1305_seal_in_place(&subkey, &[0u8; 12], b"", &mut out[body]);
    out.extend_from_slice(&tag);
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

    pub fn encode(self, out: &mut Vec<u8>) -> Result<(), FrameError> {
        match self {
            Self::V4(octets) => {
                out.push(1);
                out.extend_from_slice(&octets);
            }
            Self::V6(octets) => {
                out.push(4);
                out.extend_from_slice(&octets);
            }
            Self::Name(bytes) => {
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

    pub fn encode_metadata(self, port: u16, out: &mut Vec<u8>) -> Result<(), FrameError> {
        self.encode(out)?;
        out.extend_from_slice(&port.to_be_bytes());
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
    out.reserve(AUTH_LEN);
    out.push(VERSION);
    out.push(AUTHENTICATE);
    out.extend_from_slice(uuid);
    out.extend_from_slice(token);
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
    out.push(network);
    address.encode_metadata(port, out)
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
    out.reserve(address.wire_len() + 4 + payload.len());
    address.encode_metadata(port, out)?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(payload);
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
}
