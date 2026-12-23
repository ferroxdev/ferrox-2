use std::net::{Ipv6Addr, SocketAddr};
use std::time::Duration;

use x25519_dalek::{PublicKey, StaticSecret};

use crate::psiphon_box::CryptoBox;

use super::keys::KeyPair;

pub(crate) const MAGIC: [u8; 6] = *b"TS\xf0\x9f\x92\xac";
const SENDER_LEN: usize = 32;
const NONCE_LEN: usize = 24;
const VERSION: u8 = 0;
const ENVELOPE_LEN: usize = MAGIC.len() + SENDER_LEN + NONCE_LEN;

pub(crate) const PING: u8 = 0x01;
pub(crate) const PONG: u8 = 0x02;
pub(crate) const CALL_ME_MAYBE: u8 = 0x03;
pub(crate) const BIND: u8 = 0x04;
pub(crate) const CHALLENGE: u8 = 0x05;
pub(crate) const ANSWER: u8 = 0x06;
pub(crate) const CALL_ME_MAYBE_VIA: u8 = 0x07;
pub(crate) const ALLOCATE_REQUEST: u8 = 0x08;
pub(crate) const ALLOCATE_RESPONSE: u8 = 0x09;

const PING_TX_LEN: usize = 12;
const PONG_LEN: usize = PING_TX_LEN + 16 + 2;
const BIND_COMMON_LEN: usize = 4 + 4 + 32 + 32;
const ALLOCATE_REQUEST_LEN: usize = 64 + 4;
const RELAY_ENDPOINT_FIXED_LEN: usize = 32 + 64 + 8 + 4 + 8 + 8;
const ADDR_PORT_LEN: usize = 18;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Ping {
    pub(crate) txid: [u8; 12],
    pub(crate) node_key: Option<[u8; 32]>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Pong {
    pub(crate) txid: [u8; 12],
    pub(crate) source: SocketAddr,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BindCommon {
    pub(crate) vni: u32,
    pub(crate) generation: u32,
    pub(crate) remote_key: [u8; 32],
    pub(crate) challenge: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AllocateRequest {
    pub(crate) clients: [[u8; 32]; 2],
    pub(crate) generation: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct UDPRelayEndpoint {
    pub(crate) server_disco: [u8; 32],
    pub(crate) client_disco: [[u8; 32]; 2],
    pub(crate) lamport_id: u64,
    pub(crate) vni: u32,
    pub(crate) bind_lifetime: Duration,
    pub(crate) steady_state_lifetime: Duration,
    pub(crate) addr_ports: Vec<SocketAddr>,
}

pub(crate) fn encode_message(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + body.len());
    out.push(kind);
    out.push(VERSION);
    out.extend_from_slice(body);
    out
}

pub(crate) fn decode_message(plaintext: &[u8]) -> Option<(u8, &[u8])> {
    if plaintext.len() < 2 || plaintext[1] != VERSION {
        return None;
    }
    Some((plaintext[0], &plaintext[2..]))
}

pub(crate) fn valid_public(key: &[u8; 32]) -> bool {
    StaticSecret::from([0x5a; 32])
        .diffie_hellman(&PublicKey::from(*key))
        .was_contributory()
}

pub(crate) fn seal(sender: &KeyPair, target: [u8; 32], plaintext: &[u8]) -> Option<Vec<u8>> {
    if !valid_public(&target) {
        return None;
    }
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::fill(&mut nonce).ok()?;
    let cipher = CryptoBox::new(
        &PublicKey::from(target),
        &StaticSecret::from(sender.private),
    );
    let sealed = cipher.encrypt(&nonce, plaintext)?;
    let mut out = Vec::with_capacity(ENVELOPE_LEN + sealed.len());
    out.extend_from_slice(&MAGIC);
    out.extend_from_slice(&sender.public);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&sealed);
    Some(out)
}

pub(crate) fn open(local_private: [u8; 32], packet: &[u8]) -> Option<([u8; 32], Vec<u8>)> {
    if packet.len() < ENVELOPE_LEN + 16 || packet[..MAGIC.len()] != MAGIC[..] {
        return None;
    }
    let sender: [u8; 32] = packet[MAGIC.len()..MAGIC.len() + SENDER_LEN]
        .try_into()
        .ok()?;
    if !valid_public(&sender) {
        return None;
    }
    let nonce_start = MAGIC.len() + SENDER_LEN;
    let nonce: [u8; NONCE_LEN] = packet[nonce_start..nonce_start + NONCE_LEN]
        .try_into()
        .ok()?;
    let cipher = CryptoBox::new(&PublicKey::from(sender), &StaticSecret::from(local_private));
    let plaintext = cipher.decrypt(&nonce, &packet[nonce_start + NONCE_LEN..])?;
    Some((sender, plaintext))
}

pub(crate) fn encode_allocate_request(request: &AllocateRequest) -> Vec<u8> {
    let mut body = Vec::with_capacity(ALLOCATE_REQUEST_LEN);
    body.extend_from_slice(&request.clients[0]);
    body.extend_from_slice(&request.clients[1]);
    body.extend_from_slice(&request.generation.to_be_bytes());
    encode_message(ALLOCATE_REQUEST, &body)
}

pub(crate) fn parse_allocate_request(body: &[u8]) -> Option<AllocateRequest> {
    if body.len() < ALLOCATE_REQUEST_LEN {
        return None;
    }
    Some(AllocateRequest {
        clients: [body[..32].try_into().ok()?, body[32..64].try_into().ok()?],
        generation: u32::from_be_bytes(body[64..68].try_into().ok()?),
    })
}

pub(crate) fn encode_bind_message(kind: u8, common: &BindCommon) -> Vec<u8> {
    let mut body = Vec::with_capacity(BIND_COMMON_LEN);
    body.extend_from_slice(&common.vni.to_be_bytes());
    body.extend_from_slice(&common.generation.to_be_bytes());
    body.extend_from_slice(&common.remote_key);
    body.extend_from_slice(&common.challenge);
    encode_message(kind, &body)
}

pub(crate) fn parse_bind_message(body: &[u8]) -> Option<BindCommon> {
    if body.len() < BIND_COMMON_LEN {
        return None;
    }
    Some(BindCommon {
        vni: u32::from_be_bytes(body[..4].try_into().ok()?),
        generation: u32::from_be_bytes(body[4..8].try_into().ok()?),
        remote_key: body[8..40].try_into().ok()?,
        challenge: body[40..72].try_into().ok()?,
    })
}

fn append_addr_port(out: &mut Vec<u8>, address: SocketAddr) {
    let octets = match address {
        SocketAddr::V4(address) => address.ip().to_ipv6_mapped().octets(),
        SocketAddr::V6(address) => address.ip().octets(),
    };
    out.extend_from_slice(&octets);
    out.extend_from_slice(&address.port().to_be_bytes());
}

fn parse_addr_port(bytes: &[u8]) -> Option<SocketAddr> {
    if bytes.len() < ADDR_PORT_LEN {
        return None;
    }
    let octets: [u8; 16] = bytes[..16].try_into().ok()?;
    let port = u16::from_be_bytes(bytes[16..18].try_into().ok()?);
    let ip = Ipv6Addr::from(octets);
    let ip = ip
        .to_ipv4_mapped()
        .map_or(std::net::IpAddr::V6(ip), std::net::IpAddr::V4);
    Some(SocketAddr::new(ip, port))
}

fn encode_endpoint_body(endpoint: &UDPRelayEndpoint) -> Vec<u8> {
    let mut body =
        Vec::with_capacity(RELAY_ENDPOINT_FIXED_LEN + endpoint.addr_ports.len() * ADDR_PORT_LEN);
    body.extend_from_slice(&endpoint.server_disco);
    body.extend_from_slice(&endpoint.client_disco[0]);
    body.extend_from_slice(&endpoint.client_disco[1]);
    body.extend_from_slice(&endpoint.lamport_id.to_be_bytes());
    body.extend_from_slice(&endpoint.vni.to_be_bytes());
    body.extend_from_slice(&duration_nanos(endpoint.bind_lifetime).to_be_bytes());
    body.extend_from_slice(&duration_nanos(endpoint.steady_state_lifetime).to_be_bytes());
    for address in &endpoint.addr_ports {
        append_addr_port(&mut body, *address);
    }
    body
}

fn parse_endpoint_body(body: &[u8]) -> Option<UDPRelayEndpoint> {
    if body.len() < RELAY_ENDPOINT_FIXED_LEN + ADDR_PORT_LEN
        || !(body.len() - RELAY_ENDPOINT_FIXED_LEN).is_multiple_of(ADDR_PORT_LEN)
    {
        return None;
    }
    let mut cursor = body;
    let server_disco = take(&mut cursor, 32)?.try_into().ok()?;
    let client_zero = take(&mut cursor, 32)?.try_into().ok()?;
    let client_one = take(&mut cursor, 32)?.try_into().ok()?;
    let lamport_id = u64::from_be_bytes(take(&mut cursor, 8)?.try_into().ok()?);
    let vni = u32::from_be_bytes(take(&mut cursor, 4)?.try_into().ok()?);
    let bind_lifetime =
        Duration::from_nanos(u64::from_be_bytes(take(&mut cursor, 8)?.try_into().ok()?));
    let steady_state_lifetime =
        Duration::from_nanos(u64::from_be_bytes(take(&mut cursor, 8)?.try_into().ok()?));
    let mut addr_ports = Vec::with_capacity(cursor.len() / ADDR_PORT_LEN);
    while !cursor.is_empty() {
        addr_ports.push(parse_addr_port(take(&mut cursor, ADDR_PORT_LEN)?)?);
    }
    Some(UDPRelayEndpoint {
        server_disco,
        client_disco: [client_zero, client_one],
        lamport_id,
        vni,
        bind_lifetime,
        steady_state_lifetime,
        addr_ports,
    })
}

pub(crate) fn encode_allocate_response(generation: u32, endpoint: &UDPRelayEndpoint) -> Vec<u8> {
    let endpoint = encode_endpoint_body(endpoint);
    let mut body = Vec::with_capacity(4 + endpoint.len());
    body.extend_from_slice(&generation.to_be_bytes());
    body.extend_from_slice(&endpoint);
    encode_message(ALLOCATE_RESPONSE, &body)
}

fn duration_nanos(duration: Duration) -> u64 {
    u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX)
}

pub(crate) fn parse_allocate_response(body: &[u8]) -> Option<(u32, UDPRelayEndpoint)> {
    if body.len() < 4 {
        return None;
    }
    let generation = u32::from_be_bytes(body[..4].try_into().ok()?);
    Some((generation, parse_endpoint_body(&body[4..])?))
}

pub(crate) fn encode_ping(txid: [u8; 12], node_key: Option<[u8; 32]>) -> Vec<u8> {
    let mut body = Vec::with_capacity(if node_key.is_some() {
        PING_TX_LEN + 32
    } else {
        PING_TX_LEN
    });
    body.extend_from_slice(&txid);
    if let Some(node_key) = node_key {
        body.extend_from_slice(&node_key);
    }
    encode_message(PING, &body)
}

pub(crate) fn parse_ping(body: &[u8]) -> Option<Ping> {
    if body.len() < PING_TX_LEN {
        return None;
    }
    let txid = body[..PING_TX_LEN].try_into().ok()?;
    let node_key = if body.len() >= PING_TX_LEN + 32 {
        let key: [u8; 32] = body[PING_TX_LEN..PING_TX_LEN + 32].try_into().ok()?;
        (key != [0; 32]).then_some(key)
    } else {
        None
    };
    Some(Ping { txid, node_key })
}

pub(crate) fn encode_pong(txid: [u8; 12], source: SocketAddr) -> Vec<u8> {
    let mut body = Vec::with_capacity(PONG_LEN);
    body.extend_from_slice(&txid);
    append_addr_port(&mut body, source);
    encode_message(PONG, &body)
}

pub(crate) fn parse_pong(body: &[u8]) -> Option<Pong> {
    if body.len() < PONG_LEN {
        return None;
    }
    Some(Pong {
        txid: body[..PING_TX_LEN].try_into().ok()?,
        source: parse_addr_port(&body[PING_TX_LEN..PONG_LEN])?,
    })
}

pub(crate) fn encode_call_me_maybe(endpoints: &[SocketAddr]) -> Vec<u8> {
    let mut body = Vec::with_capacity(endpoints.len() * ADDR_PORT_LEN);
    for endpoint in endpoints {
        append_addr_port(&mut body, *endpoint);
    }
    encode_message(CALL_ME_MAYBE, &body)
}

pub(crate) fn parse_call_me_maybe(body: &[u8]) -> Option<Vec<SocketAddr>> {
    if !body.len().is_multiple_of(ADDR_PORT_LEN) {
        return None;
    }
    let mut endpoints = Vec::with_capacity(body.len() / ADDR_PORT_LEN);
    for chunk in body.as_chunks::<ADDR_PORT_LEN>().0 {
        endpoints.push(parse_addr_port(chunk)?);
    }
    Some(endpoints)
}

pub(crate) fn encode_call_me_maybe_via(endpoint: &UDPRelayEndpoint) -> Vec<u8> {
    encode_message(CALL_ME_MAYBE_VIA, &encode_endpoint_body(endpoint))
}

pub(crate) fn parse_call_me_maybe_via(body: &[u8]) -> Option<UDPRelayEndpoint> {
    parse_endpoint_body(body)
}

fn take<'a>(cursor: &mut &'a [u8], len: usize) -> Option<&'a [u8]> {
    let (head, tail) = cursor.split_at_checked(len)?;
    *cursor = tail;
    Some(head)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_disco_messages_open_only_for_the_target() {
        let sender = KeyPair::random().unwrap();
        let target = KeyPair::random().unwrap();
        let other = KeyPair::random().unwrap();
        let plain = encode_allocate_request(&AllocateRequest {
            clients: [sender.public, [9; 32]],
            generation: 41,
        });
        let packet = seal(&sender, target.public, &plain).unwrap();
        let (source, opened) = open(target.private, &packet).unwrap();
        assert_eq!(source, sender.public);
        assert_eq!(opened, plain);
        assert!(open(other.private, &packet).is_none());
        let mut tampered = packet;
        *tampered.last_mut().unwrap() ^= 1;
        assert!(open(target.private, &tampered).is_none());
    }

    #[test]
    fn udp_relay_endpoint_round_trips_ipv4_mapped_and_ipv6_addresses() {
        let endpoint = UDPRelayEndpoint {
            server_disco: [1; 32],
            client_disco: [[2; 32], [3; 32]],
            lamport_id: 0x0102_0304_0506_0708,
            vni: 0x00a1_b2c3,
            bind_lifetime: Duration::from_secs(30),
            steady_state_lifetime: Duration::from_secs(300),
            addr_ports: vec![
                "203.0.113.7:41641".parse().unwrap(),
                "[2001:db8::7]:51820".parse().unwrap(),
            ],
        };
        let encoded = encode_allocate_response(99, &endpoint);
        let (kind, body) = decode_message(&encoded).unwrap();
        assert_eq!(kind, ALLOCATE_RESPONSE);
        let (generation, parsed) = parse_allocate_response(body).unwrap();
        assert_eq!(generation, 99);
        assert_eq!(parsed, endpoint);
    }

    #[test]
    fn bind_common_and_allocation_request_round_trip() {
        let common = BindCommon {
            vni: 42,
            generation: 7,
            remote_key: [3; 32],
            challenge: [4; 32],
        };
        for kind in [BIND, CHALLENGE, ANSWER] {
            let message = encode_bind_message(kind, &common);
            let (parsed_kind, body) = decode_message(&message).unwrap();
            assert_eq!(parsed_kind, kind);
            assert_eq!(parse_bind_message(body).unwrap(), common);
        }
        let request = AllocateRequest {
            clients: [[8; 32], [9; 32]],
            generation: 12,
        };
        let message = encode_allocate_request(&request);
        let (kind, body) = decode_message(&message).unwrap();
        assert_eq!(kind, ALLOCATE_REQUEST);
        assert_eq!(parse_allocate_request(body).unwrap(), request);
    }

    #[test]
    fn call_me_maybe_and_via_round_trip() {
        let endpoints: Vec<SocketAddr> = vec![
            "203.0.113.7:41641".parse().unwrap(),
            "[2001:db8::7]:51820".parse().unwrap(),
        ];
        let encoded = encode_call_me_maybe(&endpoints);
        let (kind, body) = decode_message(&encoded).unwrap();
        assert_eq!(kind, CALL_ME_MAYBE);
        assert_eq!(parse_call_me_maybe(body).unwrap(), endpoints);
        let encoded = encode_call_me_maybe(&[]);
        let (kind, body) = decode_message(&encoded).unwrap();
        assert_eq!(kind, CALL_ME_MAYBE);
        assert_eq!(parse_call_me_maybe(body).unwrap(), Vec::<SocketAddr>::new());
        assert!(parse_call_me_maybe(&[0; 17]).is_none());

        let endpoint = UDPRelayEndpoint {
            server_disco: [1; 32],
            client_disco: [[2; 32], [3; 32]],
            lamport_id: 9,
            vni: 7,
            bind_lifetime: Duration::from_secs(30),
            steady_state_lifetime: Duration::from_secs(300),
            addr_ports: endpoints,
        };
        let encoded = encode_call_me_maybe_via(&endpoint);
        let (kind, body) = decode_message(&encoded).unwrap();
        assert_eq!(kind, CALL_ME_MAYBE_VIA);
        assert_eq!(parse_call_me_maybe_via(body).unwrap(), endpoint);
    }

    #[test]
    fn ping_and_pong_round_trip() {
        let txid = [7; 12];
        let ping = encode_ping(txid, Some([5; 32]));
        let (kind, body) = decode_message(&ping).unwrap();
        assert_eq!(kind, PING);
        assert_eq!(
            parse_ping(body).unwrap(),
            Ping {
                txid,
                node_key: Some([5; 32])
            }
        );
        let encoded = encode_ping(txid, None);
        let (_, body) = decode_message(&encoded).unwrap();
        assert_eq!(
            parse_ping(body).unwrap(),
            Ping {
                txid,
                node_key: None
            }
        );

        for source in [
            "203.0.113.7:41641".parse().unwrap(),
            "[2001:db8::7]:51820".parse().unwrap(),
        ] {
            let encoded = encode_pong(txid, source);
            let (kind, body) = decode_message(&encoded).unwrap();
            assert_eq!(kind, PONG);
            assert_eq!(parse_pong(body).unwrap(), Pong { txid, source });
        }
        assert!(parse_ping(&[0; 11]).is_none());
        assert!(parse_pong(&[0; PONG_LEN - 1]).is_none());
    }
}
