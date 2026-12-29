use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

const HEADER_LEN: usize = 20;
const MAGIC: [u8; 4] = [0x21, 0x12, 0xa4, 0x42];
const BINDING_REQUEST: [u8; 2] = [0x00, 0x01];
const BINDING_RESPONSE: [u8; 2] = [0x01, 0x01];
const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
const ATTR_XOR_MAPPED_ADDRESS_ALT: u16 = 0x8020;
const ATTR_SOFTWARE: u16 = 0x8022;
const ATTR_FINGERPRINT: u16 = 0x8028;
const SOFTWARE: &[u8] = b"tailnode";
const FINGERPRINT_XOR: u32 = 0x5354_554e;

pub(crate) fn request(txid: [u8; 12]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_LEN + 4 + SOFTWARE.len() + 8);
    out.extend_from_slice(&BINDING_REQUEST);
    out.extend_from_slice(&((4 + SOFTWARE.len() + 8) as u16).to_be_bytes());
    out.extend_from_slice(&MAGIC);
    out.extend_from_slice(&txid);
    out.extend_from_slice(&ATTR_SOFTWARE.to_be_bytes());
    out.extend_from_slice(&(SOFTWARE.len() as u16).to_be_bytes());
    out.extend_from_slice(SOFTWARE);
    let fingerprint = crc32fast::hash(&out) ^ FINGERPRINT_XOR;
    out.extend_from_slice(&ATTR_FINGERPRINT.to_be_bytes());
    out.extend_from_slice(&4u16.to_be_bytes());
    out.extend_from_slice(&fingerprint.to_be_bytes());
    out
}

pub(crate) fn response(packet: &[u8]) -> Option<([u8; 12], SocketAddr)> {
    if packet.len() < HEADER_LEN
        || packet.get(..2) != Some(&BINDING_RESPONSE[..])
        || packet.get(4..8) != Some(&MAGIC[..])
    {
        return None;
    }
    let declared = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    let attrs = packet.get(HEADER_LEN..HEADER_LEN.checked_add(declared)?)?;
    let txid: [u8; 12] = packet[8..20].try_into().ok()?;
    let mut mapped = None;
    let mut fallback = None;
    let mut cursor = attrs;
    while !cursor.is_empty() {
        let (head, rest) = cursor.split_at_checked(4)?;
        let kind = u16::from_be_bytes([head[0], head[1]]);
        let len = usize::from(u16::from_be_bytes([head[2], head[3]]));
        let padded = len.checked_add(3)? & !3;
        let value = rest.get(..len)?;
        cursor = rest.get(padded..)?;
        match kind {
            ATTR_XOR_MAPPED_ADDRESS | ATTR_XOR_MAPPED_ADDRESS_ALT => {
                mapped = xor_address(value, txid);
            }
            ATTR_MAPPED_ADDRESS => fallback = plain_address(value),
            _ => {}
        }
    }
    Some((txid, mapped.or(fallback)?))
}

pub(crate) fn binding_reply(packet: &[u8], peer: SocketAddr) -> Option<Vec<u8>> {
    if packet.len() < HEADER_LEN
        || packet.get(..2) != Some(&BINDING_REQUEST[..])
        || packet.get(4..8) != Some(&MAGIC[..])
    {
        return None;
    }
    let txid: [u8; 12] = packet[8..20].try_into().ok()?;
    let attr = xor_mapped(peer, txid);
    let mut out = Vec::with_capacity(HEADER_LEN + attr.len());
    out.extend_from_slice(&BINDING_RESPONSE);
    out.extend_from_slice(&u16::try_from(attr.len()).ok()?.to_be_bytes());
    out.extend_from_slice(&MAGIC);
    out.extend_from_slice(&txid);
    out.extend_from_slice(&attr);
    Some(out)
}

fn xor_mapped(peer: SocketAddr, txid: [u8; 12]) -> Vec<u8> {
    let (family, encoded): (u8, Vec<u8>) = match peer.ip() {
        IpAddr::V4(ip) => (
            1,
            ip.octets()
                .into_iter()
                .enumerate()
                .map(|(index, byte)| byte ^ MAGIC[index])
                .collect(),
        ),
        IpAddr::V6(ip) => {
            let mut out = Vec::with_capacity(16);
            for (index, byte) in ip.octets().into_iter().enumerate() {
                let mask = if index < 4 {
                    MAGIC[index]
                } else {
                    txid[index - 4]
                };
                out.push(byte ^ mask);
            }
            (2, out)
        }
    };
    let mut value = vec![0, family];
    value.extend_from_slice(&(peer.port() ^ 0x2112).to_be_bytes());
    value.extend_from_slice(&encoded);
    let mut out = Vec::with_capacity(4 + value.len());
    out.extend_from_slice(&ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
    out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    out.extend_from_slice(&value);
    out
}

fn plain_address(value: &[u8]) -> Option<SocketAddr> {
    if value.len() < 4 {
        return None;
    }
    let port = u16::from_be_bytes([value[2], value[3]]);
    let raw = &value[4..];
    match value[1] {
        1 => {
            let octets: [u8; 4] = raw.get(..4)?.try_into().ok()?;
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(octets)), port))
        }
        2 => {
            let octets: [u8; 16] = raw.get(..16)?.try_into().ok()?;
            Some(SocketAddr::new(normalize_v6(Ipv6Addr::from(octets)), port))
        }
        _ => None,
    }
}

fn xor_address(value: &[u8], txid: [u8; 12]) -> Option<SocketAddr> {
    if value.len() < 4 {
        return None;
    }
    let port = u16::from_be_bytes([value[2], value[3]]) ^ 0x2112;
    let raw = &value[4..];
    match value[1] {
        1 => {
            let octets: [u8; 4] = raw.get(..4)?.try_into().ok()?;
            let ip = [
                octets[0] ^ MAGIC[0],
                octets[1] ^ MAGIC[1],
                octets[2] ^ MAGIC[2],
                octets[3] ^ MAGIC[3],
            ];
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip)), port))
        }
        2 => {
            let mut octets: [u8; 16] = raw.get(..16)?.try_into().ok()?;
            for (index, byte) in octets.iter_mut().enumerate() {
                let mask = if index < 4 {
                    MAGIC[index]
                } else {
                    txid[index - 4]
                };
                *byte ^= mask;
            }
            Some(SocketAddr::new(normalize_v6(Ipv6Addr::from(octets)), port))
        }
        _ => None,
    }
}

fn normalize_v6(ip: Ipv6Addr) -> IpAddr {
    ip.to_ipv4_mapped().map_or(IpAddr::V6(ip), IpAddr::V4)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn xor_mapped(address: SocketAddr, txid: [u8; 12]) -> Vec<u8> {
        let (family, encoded): (u8, Vec<u8>) = match address.ip() {
            IpAddr::V4(ip) => (
                1,
                ip.octets()
                    .into_iter()
                    .enumerate()
                    .map(|(index, byte)| byte ^ MAGIC[index])
                    .collect(),
            ),
            IpAddr::V6(ip) => {
                let mut out = Vec::with_capacity(16);
                for (index, byte) in ip.octets().into_iter().enumerate() {
                    let mask = if index < 4 {
                        MAGIC[index]
                    } else {
                        txid[index - 4]
                    };
                    out.push(byte ^ mask);
                }
                (2, out)
            }
        };
        let mut value = vec![0, family];
        value.extend_from_slice(&(address.port() ^ 0x2112).to_be_bytes());
        value.extend_from_slice(&encoded);
        let mut out = Vec::with_capacity(4 + value.len());
        out.extend_from_slice(&ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
        out.extend_from_slice(&(value.len() as u16).to_be_bytes());
        out.extend_from_slice(&value);
        out
    }

    fn response_with(txid: [u8; 12], attrs: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER_LEN + attrs.len());
        out.extend_from_slice(&BINDING_RESPONSE);
        out.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
        out.extend_from_slice(&MAGIC);
        out.extend_from_slice(&txid);
        out.extend_from_slice(attrs);
        out
    }

    #[test]
    fn request_is_a_fingerprinted_tailnode_binding() {
        let txid = [7; 12];
        let packet = request(txid);
        assert_eq!(packet.len(), 40);
        assert_eq!(&packet[..2], &BINDING_REQUEST[..]);
        assert_eq!(u16::from_be_bytes([packet[2], packet[3]]), 20);
        assert_eq!(&packet[4..8], &MAGIC[..]);
        assert_eq!(&packet[8..20], &txid[..]);
        assert_eq!(
            u16::from_be_bytes(packet[20..22].try_into().unwrap()),
            ATTR_SOFTWARE
        );
        assert_eq!(
            u16::from_be_bytes(packet[22..24].try_into().unwrap()),
            SOFTWARE.len() as u16
        );
        assert_eq!(&packet[24..32], SOFTWARE);
        assert_eq!(
            u16::from_be_bytes(packet[32..34].try_into().unwrap()),
            ATTR_FINGERPRINT
        );
        assert_eq!(u16::from_be_bytes(packet[34..36].try_into().unwrap()), 4);
        let got = u32::from_be_bytes(packet[36..40].try_into().unwrap());
        assert_eq!(got, crc32fast::hash(&packet[..32]) ^ FINGERPRINT_XOR);
    }

    #[test]
    fn parses_xor_mapped_v4_and_v6_responses() {
        let txid = [3; 12];
        for address in [
            "198.51.100.9:51820".parse().unwrap(),
            "[2001:db8::9]:41641".parse().unwrap(),
        ] {
            let packet = response_with(txid, &xor_mapped(address, txid));
            assert_eq!(response(&packet), Some((txid, address)));
        }
    }

    #[test]
    fn falls_back_to_mapped_address_and_rejects_malformed_attributes() {
        let txid = [4; 12];
        let mapped = vec![0x00, 0x01, 0x95, 0x00, 198, 51, 100, 8];
        let mut attrs = Vec::new();
        attrs.extend_from_slice(&ATTR_MAPPED_ADDRESS.to_be_bytes());
        attrs.extend_from_slice(&(mapped.len() as u16).to_be_bytes());
        attrs.extend_from_slice(&mapped);
        let packet = response_with(txid, &attrs);
        assert_eq!(
            response(&packet),
            Some((txid, "198.51.100.8:38144".parse().unwrap()))
        );
        assert!(response(&packet[..HEADER_LEN - 1]).is_none());
        let mut truncated = packet;
        truncated.truncate(HEADER_LEN + 6);
        assert!(response(&truncated).is_none());
    }
}
