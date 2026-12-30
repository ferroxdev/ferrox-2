use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use crate::ikev2::cert::equal_identifications;
use crate::ikev2::crypto::{
    ChildKeys, DhExchange, EspSa, IkeKeys, IkeSkCipher, KemKey, derive_child_keys, derive_ike_keys,
    prf, respond_kem,
};
use crate::ikev2::policy::{Policy, Selection, Suite, verify_selection};
use crate::ikev2::wire::{
    AUTH_SHARED_KEY, CP_DNS_DOMAIN, CP_IPV4_ADDRESS, CP_IPV4_DNS, CP_IPV4_NETMASK, CP_IPV4_SUBNET,
    CP_IPV6_ADDRESS, CP_IPV6_DNS, CP_IPV6_SUBNET, CP_REPLY, CertificatePayload,
    ConfigurationPayload, DH_NONE, EAPPacket, EXCHANGE_SA_INIT, FLAG_INITIATOR, Header,
    IKE_ENCRYPTED_HEADER_LEN, IKE_HEADER_LEN, Identification, IpPrefix, NOTIFY_COOKIE,
    NOTIFY_FRAGMENTATION_SUPPORTED, NOTIFY_INITIAL_CONTACT, NOTIFY_INTERMEDIATE_SUPPORTED,
    NOTIFY_INVALID_KE, NOTIFY_MOBIKE_SUPPORTED, NOTIFY_NAT_DESTINATION_IP, NOTIFY_NAT_SOURCE_IP,
    NOTIFY_SIGNATURE_HASH_ALGORITHMS, PAYLOAD_AUTH, PAYLOAD_CERT, PAYLOAD_CERTREQ, PAYLOAD_CP,
    PAYLOAD_EAP, PAYLOAD_IDI, PAYLOAD_IDR, PAYLOAD_KE, PAYLOAD_NONCE, PAYLOAD_NONE, PAYLOAD_NOTIFY,
    PAYLOAD_SA, PAYLOAD_SK, PAYLOAD_SKF, PAYLOAD_TSI, PAYLOAD_TSR, PROTO_IKE, Proposal,
    TRANSFORM_KE1, TRANSFORM_KE7, TrafficSelector, certificate_payload,
    certificate_request_payload, encode_payloads, marshal_proposals, marshal_traffic_selectors,
    notify, parse_certificate, parse_eap, parse_ke, parse_notify, parse_payloads, parse_proposals,
    parse_signature_hashes, parse_traffic_selectors, signature_hash_notification,
};

pub(crate) fn lifetime_window(now: Instant, hard: Duration) -> (Instant, Instant) {
    let soft = hard / 2;
    let jitter_limit = (soft / 10).as_nanos().min(u128::from(u64::MAX)) as u64;
    let mut random = [0u8; 8];
    let jitter = if jitter_limit != 0 && getrandom::fill(&mut random).is_ok() {
        Duration::from_nanos(u64::from_le_bytes(random) % (jitter_limit + 1))
    } else {
        Duration::ZERO
    };
    let soft_at = now
        .checked_add(soft.saturating_sub(jitter))
        .unwrap_or(now + Duration::from_hours(8760));
    let hard_at = now
        .checked_add(hard)
        .unwrap_or(now + Duration::from_hours(8760));
    (soft_at, hard_at)
}

pub(crate) struct InnerFlow {
    pub(crate) source: IpAddr,
    pub(crate) destination: IpAddr,
    pub(crate) protocol: u8,
    pub(crate) source_port: u16,
    pub(crate) destination_port: u16,
}

pub(crate) fn inner_flow(packet: &[u8]) -> Option<InnerFlow> {
    let (source, destination, protocol, offset) = match packet.first().map(|byte| byte >> 4) {
        Some(4) if packet.len() >= 20 => {
            let header = usize::from(packet[0] & 0x0f) * 4;
            if header < 20 || packet.len() < header {
                return None;
            }
            (
                IpAddr::V4(Ipv4Addr::new(
                    packet[12], packet[13], packet[14], packet[15],
                )),
                IpAddr::V4(Ipv4Addr::new(
                    packet[16], packet[17], packet[18], packet[19],
                )),
                packet[9],
                header,
            )
        }
        Some(6) if packet.len() >= 40 => (
            IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&packet[8..24]).ok()?)),
            IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&packet[24..40]).ok()?)),
            packet[6],
            40,
        ),
        _ => return None,
    };
    let (source_port, destination_port) =
        if matches!(protocol, 6 | 17) && packet.len() >= offset + 4 {
            (
                u16::from_be_bytes([packet[offset], packet[offset + 1]]),
                u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]),
            )
        } else {
            (0, 0)
        };
    Some(InnerFlow {
        source,
        destination,
        protocol,
        source_port,
        destination_port,
    })
}

pub(crate) fn outbound_inner_flow(packet: &[u8]) -> Option<InnerFlow> {
    let total_length = match packet.first().map(|byte| byte >> 4) {
        Some(4) if packet.len() >= 4 => usize::from(u16::from_be_bytes([packet[2], packet[3]])),
        Some(6) if packet.len() >= 6 => {
            40 + usize::from(u16::from_be_bytes([packet[4], packet[5]]))
        }
        _ => return None,
    };
    if total_length != packet.len() {
        return None;
    }
    inner_flow(packet)
}

pub(crate) fn flow_allowed(
    source_selectors: &[TrafficSelector],
    destination_selectors: &[TrafficSelector],
    flow: &InnerFlow,
) -> bool {
    source_selectors.iter().any(|selector| {
        selector.is_unrestricted()
            && selector.matches_flow(flow.source, flow.protocol, flow.source_port)
    }) && destination_selectors.iter().any(|selector| {
        selector.is_unrestricted()
            && selector.matches_flow(flow.destination, flow.protocol, flow.destination_port)
    })
}

#[derive(Clone, Debug)]
pub(crate) struct Protected {
    pub(crate) payloads: Vec<(u8, Vec<u8>)>,
}

#[derive(Clone, Debug)]
#[allow(clippy::struct_excessive_bools)]
pub(crate) struct InitPayloads {
    pub(crate) sa: Option<Vec<Proposal>>,
    pub(crate) ke: Option<(u16, Vec<u8>)>,
    pub(crate) nonce: Option<Vec<u8>>,
    pub(crate) cookie: Option<Vec<u8>>,
    pub(crate) invalid_ke: Option<u16>,
    pub(crate) error: Option<u16>,
    pub(crate) nat_source: bool,
    pub(crate) nat_destination: bool,
    pub(crate) fragmentation: bool,
    pub(crate) intermediate: bool,
    pub(crate) signature_hashes: Option<Vec<u16>>,
}

#[derive(Clone, Debug, Default)]
#[allow(clippy::struct_excessive_bools)]
pub(crate) struct AuthPayloads {
    pub(crate) initiator_id: Option<Identification>,
    pub(crate) responder_id: Option<Identification>,
    pub(crate) authentication: Option<(u8, Vec<u8>)>,
    pub(crate) eap: Option<EAPPacket>,
    pub(crate) certificates: Vec<CertificatePayload>,
    pub(crate) configuration: Option<ConfigurationPayload>,
    pub(crate) sa: Option<Vec<Proposal>>,
    pub(crate) tsi: Option<Vec<TrafficSelector>>,
    pub(crate) tsr: Option<Vec<TrafficSelector>>,
    pub(crate) error: Option<u16>,
    pub(crate) transport_mode: bool,
    pub(crate) initial_contact: bool,
    pub(crate) mobike: bool,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct TunnelConfiguration {
    pub(crate) addresses: Vec<IpPrefix>,
    pub(crate) dns: Vec<IpAddr>,
    pub(crate) routes: Vec<IpPrefix>,
    pub(crate) split_dns: Vec<String>,
    pub(crate) remote_address: Option<IpAddr>,
}

const ENCRYPTED_FRAGMENT_HEADER_LEN: usize = IKE_HEADER_LEN + 8;
const FRAGMENT_COUNT_LIMIT: usize = 255;
const FRAGMENT_MESSAGE_SIZE_LIMIT: usize = 64 * 1024;
const CERTIFICATE_CHAIN_LIMIT: usize = 8;

pub(crate) fn fragment_size(peer: IpAddr, datagram: bool) -> usize {
    if !datagram {
        return 0;
    }
    let ip_header = if peer.is_ipv4() { 20 } else { 40 };
    1280 - ip_header - 8 - 4
}

#[derive(Default)]
pub(crate) struct Reassembly {
    message_id: u32,
    exchange: u8,
    flags: u8,
    total: usize,
    first_payload: u8,
    fragments: Vec<Option<Vec<u8>>>,
    received: usize,
    size: usize,
    active: bool,
}

impl Reassembly {
    fn reset(&mut self) {
        *self = Self::default();
    }

    fn add(
        &mut self,
        header: Header,
        fragment_number: u16,
        total_fragments: u16,
        first_payload: u8,
        payload: Vec<u8>,
    ) -> Result<Option<(u8, Vec<u8>)>, String> {
        let total = usize::from(total_fragments);
        if self.active
            && (header.message_id != self.message_id
                || header.exchange != self.exchange
                || header.flags != self.flags
                || total > self.total)
        {
            self.reset();
        }
        if !self.active {
            if total > FRAGMENT_COUNT_LIMIT {
                return Err("invalid IKE fragment count".to_owned());
            }
            self.active = true;
            self.message_id = header.message_id;
            self.exchange = header.exchange;
            self.flags = header.flags;
            self.total = total;
            self.fragments = vec![None; total];
        } else if total < self.total {
            return Ok(None);
        }
        let index = usize::from(fragment_number) - 1;
        if self.fragments[index].is_some() {
            return Ok(None);
        }
        self.size += payload.len();
        if self.size > FRAGMENT_MESSAGE_SIZE_LIMIT {
            self.reset();
            return Err("reassembled IKE message exceeds size limit".to_owned());
        }
        if fragment_number == 1 {
            self.first_payload = first_payload;
        }
        self.fragments[index] = Some(payload);
        self.received += 1;
        if self.received < self.total {
            return Ok(None);
        }
        let first = self.first_payload;
        let mut payload = Vec::with_capacity(self.size);
        for fragment in self.fragments.drain(..) {
            payload.extend_from_slice(&fragment.unwrap_or_default());
        }
        self.reset();
        Ok(Some((first, payload)))
    }
}

pub(crate) fn protect(
    header: Header,
    payloads: &[(u8, Vec<u8>)],
    cipher: &mut IkeSkCipher,
) -> Result<Vec<u8>, String> {
    protect_many(header, payloads, cipher, 0)?
        .into_iter()
        .next()
        .ok_or_else(|| "IKE message produced no packet".to_owned())
}

pub(crate) fn protect_many(
    mut header: Header,
    payloads: &[(u8, Vec<u8>)],
    cipher: &mut IkeSkCipher,
    fragment_size: usize,
) -> Result<Vec<Vec<u8>>, String> {
    let (first, body) = encode_payloads(payloads);
    let total = cipher.envelope_len(IKE_ENCRYPTED_HEADER_LEN, body.len());
    if fragment_size == 0 || total <= fragment_size {
        let encoded_length = u16::try_from(total - IKE_HEADER_LEN).map_err(|_| {
            format!(
                "IKE encrypted payload exceeds maximum length: {}",
                total - IKE_HEADER_LEN
            )
        })?;
        header.next_payload = PAYLOAD_SK;
        let encoded = header.encode(total);
        let mut prefix = [0u8; IKE_ENCRYPTED_HEADER_LEN];
        prefix[..IKE_HEADER_LEN].copy_from_slice(&encoded);
        prefix[IKE_HEADER_LEN] = first;
        prefix[IKE_HEADER_LEN + 1] = 0;
        prefix[IKE_HEADER_LEN + 2..].copy_from_slice(&encoded_length.to_be_bytes());
        return Ok(vec![cipher.seal(&prefix, &body)?]);
    }
    let chunk_len = cipher.fragment_chunk_len(fragment_size);
    if chunk_len == 0 {
        return Err("IKE fragmentation size is too small".to_owned());
    }
    let total_fragments = body.len().div_ceil(chunk_len);
    if total_fragments > FRAGMENT_COUNT_LIMIT {
        return Err(format!(
            "IKE message needs too many fragments: {total_fragments}"
        ));
    }
    header.next_payload = PAYLOAD_SKF;
    let mut packets = Vec::with_capacity(total_fragments);
    for (index, chunk) in body.chunks(chunk_len).enumerate() {
        let packet_len = cipher.envelope_len(ENCRYPTED_FRAGMENT_HEADER_LEN, chunk.len());
        let encoded_length = u16::try_from(packet_len - IKE_HEADER_LEN)
            .map_err(|_| "IKE fragment exceeds maximum length".to_owned())?;
        let encoded = header.encode(packet_len);
        let mut prefix = [0u8; ENCRYPTED_FRAGMENT_HEADER_LEN];
        prefix[..IKE_HEADER_LEN].copy_from_slice(&encoded);
        prefix[IKE_HEADER_LEN] = if index == 0 { first } else { PAYLOAD_NONE };
        prefix[IKE_HEADER_LEN + 1] = 0;
        prefix[IKE_HEADER_LEN + 2..IKE_HEADER_LEN + 4]
            .copy_from_slice(&encoded_length.to_be_bytes());
        prefix[IKE_HEADER_LEN + 4..IKE_HEADER_LEN + 6]
            .copy_from_slice(&u16::try_from(index + 1).unwrap().to_be_bytes());
        prefix[IKE_HEADER_LEN + 6..ENCRYPTED_FRAGMENT_HEADER_LEN]
            .copy_from_slice(&u16::try_from(total_fragments).unwrap().to_be_bytes());
        packets.push(cipher.seal(&prefix, chunk)?);
    }
    Ok(packets)
}

#[cfg(test)]
pub(crate) fn unprotect(packet: &[u8], cipher: &IkeSkCipher) -> Result<Protected, String> {
    open_message(packet, cipher, false, &mut Reassembly::default())?
        .ok_or_else(|| "incomplete IKE message".to_owned())
}

pub(crate) fn open_message(
    packet: &[u8],
    cipher: &IkeSkCipher,
    fragmentation: bool,
    reassembly: &mut Reassembly,
) -> Result<Option<Protected>, String> {
    let header = Header::parse(packet)?;
    if packet.len() < IKE_ENCRYPTED_HEADER_LEN {
        return Err("truncated IKE encrypted payload".to_owned());
    }
    if !matches!(header.next_payload, PAYLOAD_SK | PAYLOAD_SKF) {
        return Err(format!(
            "IKE message is not protected: {}",
            header.next_payload
        ));
    }
    let declared = u16::from_be_bytes([packet[IKE_HEADER_LEN + 2], packet[IKE_HEADER_LEN + 3]]);
    if usize::from(declared) != packet.len() - IKE_HEADER_LEN {
        return Err("invalid IKE encrypted payload length".to_owned());
    }
    if header.next_payload == PAYLOAD_SK {
        let first = packet[IKE_HEADER_LEN];
        let plaintext = cipher.open(packet, IKE_ENCRYPTED_HEADER_LEN)?;
        let payloads = parse_payloads(first, &plaintext)?;
        return Ok(Some(Protected { payloads }));
    }
    if !fragmentation {
        return Err("received IKE fragment without negotiated fragmentation".to_owned());
    }
    if packet.len() < ENCRYPTED_FRAGMENT_HEADER_LEN {
        return Err("truncated IKE fragment".to_owned());
    }
    let first = packet[IKE_HEADER_LEN];
    let fragment_number =
        u16::from_be_bytes([packet[IKE_HEADER_LEN + 4], packet[IKE_HEADER_LEN + 5]]);
    let total_fragments =
        u16::from_be_bytes([packet[IKE_HEADER_LEN + 6], packet[IKE_HEADER_LEN + 7]]);
    if fragment_number == 0
        || fragment_number > total_fragments
        || usize::from(total_fragments) > FRAGMENT_COUNT_LIMIT
        || (fragment_number == 1) != (first != PAYLOAD_NONE)
    {
        return Err("invalid IKE fragment numbering".to_owned());
    }
    let plaintext = cipher.open(packet, ENCRYPTED_FRAGMENT_HEADER_LEN)?;
    let Some((first_payload, body)) =
        reassembly.add(header, fragment_number, total_fragments, first, plaintext)?
    else {
        return Ok(None);
    };
    let payloads = parse_payloads(first_payload, &body)?;
    Ok(Some(Protected { payloads }))
}

pub(crate) fn plain_message(header: Header, payloads: &[(u8, Vec<u8>)]) -> Vec<u8> {
    let (first, body) = encode_payloads(payloads);
    let mut header = header;
    header.next_payload = first;
    let total = IKE_HEADER_LEN + body.len();
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&header.encode(total));
    out.extend_from_slice(&body);
    out
}

#[derive(Default)]
pub(crate) struct IntermediateTranscript {
    initiator_digest: Vec<u8>,
    responder_digest: Vec<u8>,
    used: bool,
}

impl IntermediateTranscript {
    pub(crate) fn accumulate(
        &mut self,
        keys: &IkeKeys,
        request_header: Header,
        request_payloads: &[(u8, Vec<u8>)],
        response_header: Header,
        response_payloads: &[(u8, Vec<u8>)],
    ) -> Result<(), String> {
        let request_chunk = intermediate_chunk(&request_header, request_payloads)?;
        let response_chunk = intermediate_chunk(&response_header, response_payloads)?;
        let mut request_input =
            Vec::with_capacity(self.initiator_digest.len() + request_chunk.len());
        request_input.extend_from_slice(&self.initiator_digest);
        request_input.extend_from_slice(&request_chunk);
        self.initiator_digest = prf(keys.suite.prf, &keys.sk_pi, &request_input)?;
        let mut response_input =
            Vec::with_capacity(self.responder_digest.len() + response_chunk.len());
        response_input.extend_from_slice(&self.responder_digest);
        response_input.extend_from_slice(&response_chunk);
        self.responder_digest = prf(keys.suite.prf, &keys.sk_pr, &response_input)?;
        self.used = true;
        Ok(())
    }

    pub(crate) fn signed_octets_suffix(&self, authentication_message_id: u32) -> Vec<u8> {
        if !self.used {
            return Vec::new();
        }
        let mut suffix =
            Vec::with_capacity(self.initiator_digest.len() + self.responder_digest.len() + 4);
        suffix.extend_from_slice(&self.initiator_digest);
        suffix.extend_from_slice(&self.responder_digest);
        suffix.extend_from_slice(&authentication_message_id.to_be_bytes());
        suffix
    }
}

fn intermediate_chunk(header: &Header, payloads: &[(u8, Vec<u8>)]) -> Result<Vec<u8>, String> {
    let (first, body) = encode_payloads(payloads);
    let chunk_len = IKE_ENCRYPTED_HEADER_LEN + body.len();
    let mut chunk = Vec::with_capacity(chunk_len);
    let mut header = *header;
    header.next_payload = PAYLOAD_SK;
    chunk.extend_from_slice(&header.encode(chunk_len));
    chunk.push(first);
    chunk.push(0);
    let encrypted_length = u16::try_from(4 + body.len())
        .map_err(|_| "IKE intermediate payload exceeds maximum length".to_owned())?;
    chunk.extend_from_slice(&encrypted_length.to_be_bytes());
    chunk.extend_from_slice(&body);
    Ok(chunk)
}

#[derive(Clone, Debug, Default)]
pub(crate) struct IntermediatePayloads {
    pub(crate) ke: Option<(u16, Vec<u8>)>,
    pub(crate) error: Option<u16>,
}

pub(crate) fn extract_intermediate(
    payloads: &[(u8, Vec<u8>)],
) -> Result<IntermediatePayloads, String> {
    let mut out = IntermediatePayloads::default();
    for (kind, body) in payloads {
        match *kind {
            PAYLOAD_KE => {
                if out.ke.is_some() {
                    return Err("multiple KE payloads in IKE_INTERMEDIATE".to_owned());
                }
                let (group, public) = parse_ke(body)?;
                out.ke = Some((group, public.to_vec()));
            }
            PAYLOAD_NOTIFY => {
                let notification = parse_notify(body)?;
                if notification.kind < 16384 && out.error.is_none() {
                    out.error = Some(notification.kind);
                }
            }
            _ => {}
        }
    }
    Ok(out)
}

pub(crate) fn intermediate_request(method: u16, user: KemKey) -> (Vec<(u8, Vec<u8>)>, KemKey) {
    let public = user.public_data();
    let mut ke = Vec::with_capacity(4 + public.len());
    ke.extend_from_slice(&method.to_be_bytes());
    ke.extend_from_slice(&[0, 0]);
    ke.extend_from_slice(&public);
    (vec![(PAYLOAD_KE, ke)], user)
}

#[allow(clippy::type_complexity)]
pub(crate) fn intermediate_response(
    method: u16,
    peer_public: &[u8],
) -> Result<(Vec<(u8, Vec<u8>)>, Vec<u8>), String> {
    let (response, shared) = respond_kem(method, peer_public)?;
    let mut ke = Vec::with_capacity(4 + response.len());
    ke.extend_from_slice(&method.to_be_bytes());
    ke.extend_from_slice(&[0, 0]);
    ke.extend_from_slice(&response);
    Ok((vec![(PAYLOAD_KE, ke)], shared))
}

pub(crate) fn build_sa_init_request(
    policy: &Policy,
    initiator_spi: u64,
    nonce: &[u8],
    dh: &DhExchange,
    cookie: Option<&[u8]>,
    nat_detection: &[Vec<u8>],
    signature_hashes: bool,
) -> Vec<u8> {
    let mut payloads = Vec::new();
    if let Some(cookie) = cookie {
        payloads.push((PAYLOAD_NOTIFY, notify(NOTIFY_COOKIE, cookie)));
    }
    payloads.push((PAYLOAD_SA, marshal_proposals(&policy.ike_offer(0))));
    let mut ke = Vec::with_capacity(4 + dh.public_data().len());
    ke.extend_from_slice(&dh.group().to_be_bytes());
    ke.extend_from_slice(&[0, 0]);
    ke.extend_from_slice(dh.public_data());
    payloads.push((PAYLOAD_KE, ke));
    payloads.push((PAYLOAD_NONCE, nonce.to_vec()));
    payloads.extend(
        nat_detection
            .iter()
            .cloned()
            .map(|body| (PAYLOAD_NOTIFY, body)),
    );
    payloads.push((PAYLOAD_NOTIFY, notify(NOTIFY_FRAGMENTATION_SUPPORTED, &[])));
    if signature_hashes {
        payloads.push((PAYLOAD_NOTIFY, signature_hash_notification()));
    }
    if policy.ike.iter().any(|proposal| {
        proposal.transforms.iter().any(|transform| {
            (TRANSFORM_KE1..=TRANSFORM_KE7).contains(&transform.kind) && transform.id != DH_NONE
        })
    }) {
        payloads.push((PAYLOAD_NOTIFY, notify(NOTIFY_INTERMEDIATE_SUPPORTED, &[])));
    }
    plain_message(
        Header {
            initiator_spi,
            responder_spi: 0,
            next_payload: PAYLOAD_NONE,
            exchange: EXCHANGE_SA_INIT,
            flags: FLAG_INITIATOR,
            message_id: 0,
        },
        &payloads,
    )
}

pub(crate) fn extract_init(payloads: &[(u8, Vec<u8>)]) -> Result<InitPayloads, String> {
    let mut out = InitPayloads {
        sa: None,
        ke: None,
        nonce: None,
        cookie: None,
        invalid_ke: None,
        error: None,
        nat_source: false,
        nat_destination: false,
        fragmentation: false,
        intermediate: false,
        signature_hashes: None,
    };
    for (index, (kind, body)) in payloads.iter().enumerate() {
        match *kind {
            PAYLOAD_SA => {
                if out.sa.is_some() {
                    return Err("multiple SA payloads in IKE_SA_INIT".to_owned());
                }
                out.sa = Some(parse_proposals(body)?);
            }
            PAYLOAD_KE => {
                if out.ke.is_some() {
                    return Err("multiple KE payloads in IKE_SA_INIT".to_owned());
                }
                let (group, public) = parse_ke(body)?;
                out.ke = Some((group, public.to_vec()));
            }
            PAYLOAD_NONCE => {
                if out.nonce.is_some() {
                    return Err("multiple nonce payloads in IKE_SA_INIT".to_owned());
                }
                out.nonce = Some(body.clone());
            }
            PAYLOAD_NOTIFY => {
                let notification = parse_notify(body)?;
                match notification.kind {
                    NOTIFY_COOKIE if index == 0 => out.cookie = Some(notification.data),
                    NOTIFY_INVALID_KE if notification.data.len() == 2 => {
                        out.invalid_ke = Some(u16::from_be_bytes([
                            notification.data[0],
                            notification.data[1],
                        ]));
                    }
                    NOTIFY_NAT_SOURCE_IP => out.nat_source = true,
                    NOTIFY_NAT_DESTINATION_IP => out.nat_destination = true,
                    NOTIFY_FRAGMENTATION_SUPPORTED => out.fragmentation = true,
                    NOTIFY_INTERMEDIATE_SUPPORTED => out.intermediate = true,
                    NOTIFY_SIGNATURE_HASH_ALGORITHMS => {
                        out.signature_hashes = Some(parse_signature_hashes(&notification)?);
                    }
                    kind if kind < 16384 && out.error.is_none() => out.error = Some(kind),
                    _ => {}
                }
            }
            _ => {}
        }
    }
    Ok(out)
}

pub(crate) fn nat_hash_for(
    initiator_spi: u64,
    responder_spi: u64,
    endpoint: SocketAddr,
) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(18 + 2);
    bytes.extend_from_slice(&initiator_spi.to_be_bytes());
    bytes.extend_from_slice(&responder_spi.to_be_bytes());
    match endpoint.ip() {
        IpAddr::V4(address) => bytes.extend_from_slice(&address.octets()),
        IpAddr::V6(address) => match address.to_ipv4_mapped() {
            Some(mapped) => bytes.extend_from_slice(&mapped.octets()),
            None => bytes.extend_from_slice(&address.octets()),
        },
    }
    bytes.extend_from_slice(&endpoint.port().to_be_bytes());
    crate::ikev2::crypto::nat_hash_bytes(&bytes)
}

pub(crate) fn nat_notifications(
    initiator_spi: u64,
    responder_spi: u64,
    local: SocketAddr,
    peer: SocketAddr,
    random_source: bool,
) -> Result<Vec<Vec<u8>>, String> {
    let source = if random_source {
        let mut hash = [0u8; 20];
        getrandom::fill(&mut hash).map_err(|_| "cannot generate NAT detection hash".to_owned())?;
        hash.to_vec()
    } else {
        let address = if local.ip().is_unspecified() && peer.is_ipv6() {
            SocketAddr::from((Ipv6Addr::UNSPECIFIED, local.port()))
        } else if local.ip().is_unspecified() && peer.is_ipv4() {
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, local.port()))
        } else {
            local
        };
        nat_hash_for(initiator_spi, responder_spi, address)
    };
    let destination = nat_hash_for(
        initiator_spi,
        responder_spi,
        if peer.ip().is_unspecified() {
            match peer {
                SocketAddr::V4(address) => {
                    SocketAddr::from((Ipv4Addr::UNSPECIFIED, address.port()))
                }
                SocketAddr::V6(address) => {
                    SocketAddr::from((Ipv6Addr::UNSPECIFIED, address.port()))
                }
            }
        } else {
            peer
        },
    );
    Ok(vec![
        notify(NOTIFY_NAT_SOURCE_IP, &source),
        notify(NOTIFY_NAT_DESTINATION_IP, &destination),
    ])
}

pub(crate) fn nat_matches(
    initiator_spi: u64,
    responder_spi: u64,
    payloads: &[(u8, Vec<u8>)],
    local: SocketAddr,
    peer: SocketAddr,
) -> Result<(bool, bool), String> {
    let expected_local = nat_hash_for(initiator_spi, responder_spi, local);
    let expected_peer = nat_hash_for(initiator_spi, responder_spi, peer);
    let mut source_matched = false;
    let mut destination_matched = false;
    for (kind, body) in payloads {
        if *kind != PAYLOAD_NOTIFY {
            continue;
        }
        let notification = parse_notify(body)?;
        match notification.kind {
            NOTIFY_NAT_SOURCE_IP => source_matched = notification.data == expected_peer,
            NOTIFY_NAT_DESTINATION_IP => destination_matched = notification.data == expected_local,
            _ => {}
        }
    }
    Ok((destination_matched, source_matched))
}

pub(crate) fn psk_authentication(
    prf_id: u16,
    psk: &[u8],
    signed_octets: &[u8],
) -> Result<Vec<u8>, String> {
    let key_pad = prf(prf_id, psk, b"Key Pad for IKEv2")?;
    prf(prf_id, &key_pad, signed_octets)
}

pub(crate) fn initiator_signed_octets(
    prf_id: u16,
    sk_pi: &[u8],
    init_request: &[u8],
    responder_nonce: &[u8],
    local_identity: &Identification,
    suffix: &[u8],
) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    out.extend_from_slice(init_request);
    out.extend_from_slice(responder_nonce);
    out.extend_from_slice(&prf(prf_id, sk_pi, &local_identity.marshal())?);
    out.extend_from_slice(suffix);
    Ok(out)
}

pub(crate) fn responder_signed_octets(
    prf_id: u16,
    sk_pr: &[u8],
    init_response: &[u8],
    initiator_nonce: &[u8],
    responder_identity: &Identification,
    suffix: &[u8],
) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    out.extend_from_slice(init_response);
    out.extend_from_slice(initiator_nonce);
    out.extend_from_slice(&prf(prf_id, sk_pr, &responder_identity.marshal())?);
    out.extend_from_slice(suffix);
    Ok(out)
}

pub(crate) fn auth_body(method: u8, data: Vec<u8>) -> Vec<u8> {
    let mut out = vec![method, 0, 0, 0];
    out.extend(data);
    out
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn authentication_payloads(
    policy: &Policy,
    child_spi: u32,
    local_identity: &Identification,
    remote_identity: Option<&Identification>,
    certificates: &[Vec<u8>],
    certificate_request_hashes: Option<&[u8]>,
    authentication: Option<Vec<u8>>,
    initiator: bool,
) -> Vec<(u8, Vec<u8>)> {
    let mut payloads = Vec::new();
    if initiator {
        payloads.push((PAYLOAD_IDI, local_identity.marshal()));
        for certificate in certificates {
            payloads.push((PAYLOAD_CERT, certificate_payload(certificate)));
        }
        if let Some(hashes) = certificate_request_hashes {
            payloads.push((PAYLOAD_CERTREQ, certificate_request_payload(hashes)));
        }
        if let Some(remote) = remote_identity {
            payloads.push((PAYLOAD_IDR, remote.marshal()));
        }
        if let Some(authentication) = authentication {
            payloads.push((PAYLOAD_AUTH, authentication));
        }
    } else {
        payloads.push((PAYLOAD_IDR, local_identity.marshal()));
        if let Some(authentication) = authentication {
            payloads.push((PAYLOAD_AUTH, authentication));
        }
    }
    if initiator {
        payloads.push((PAYLOAD_NOTIFY, notify(NOTIFY_INITIAL_CONTACT, &[])));
        payloads.push((PAYLOAD_NOTIFY, notify(NOTIFY_MOBIKE_SUPPORTED, &[])));
        payloads.push((PAYLOAD_CP, ConfigurationPayload::request().marshal()));
        payloads.push((
            PAYLOAD_SA,
            marshal_proposals(&policy.initial_esp_offer(child_spi)),
        ));
        let selectors = wildcard_selectors();
        payloads.push((
            PAYLOAD_TSI,
            marshal_traffic_selectors(PAYLOAD_TSI, &selectors),
        ));
        payloads.push((
            PAYLOAD_TSR,
            marshal_traffic_selectors(PAYLOAD_TSR, &selectors),
        ));
    }
    payloads
}

pub(crate) fn extract_auth(payloads: &[(u8, Vec<u8>)]) -> Result<AuthPayloads, String> {
    let mut out = AuthPayloads::default();
    for (kind, body) in payloads {
        match *kind {
            PAYLOAD_IDI => {
                if out.initiator_id.is_some() {
                    return Err("multiple initiator identification payloads".to_owned());
                }
                out.initiator_id = Some(Identification::parse(PAYLOAD_IDI, body)?);
            }
            PAYLOAD_IDR => {
                if out.responder_id.is_some() {
                    return Err("multiple responder identification payloads".to_owned());
                }
                out.responder_id = Some(Identification::parse(PAYLOAD_IDR, body)?);
            }
            PAYLOAD_AUTH => {
                if body.len() < 5 {
                    return Err("invalid authentication payload".to_owned());
                }
                if out.authentication.is_some() {
                    return Err("multiple authentication payloads".to_owned());
                }
                out.authentication = Some((body[0], body[4..].to_vec()));
            }
            PAYLOAD_CERT => {
                if out.certificates.len() >= CERTIFICATE_CHAIN_LIMIT {
                    return Err("IKE_AUTH certificate chain exceeds limit".to_owned());
                }
                out.certificates.push(parse_certificate(body)?);
            }
            PAYLOAD_EAP => {
                if out.eap.is_some() {
                    return Err("multiple EAP payloads in IKE_AUTH".to_owned());
                }
                out.eap = Some(parse_eap(body)?);
            }
            PAYLOAD_CP => {
                if out.configuration.is_some() {
                    return Err("multiple configuration payloads".to_owned());
                }
                out.configuration = Some(ConfigurationPayload::parse(body)?);
            }
            PAYLOAD_SA => {
                if out.sa.is_some() {
                    return Err("multiple SA payloads in IKE_AUTH".to_owned());
                }
                out.sa = Some(parse_proposals(body)?);
            }
            PAYLOAD_TSI => {
                if out.tsi.is_some() {
                    return Err("multiple initiator traffic selector payloads".to_owned());
                }
                out.tsi = Some(parse_traffic_selectors(PAYLOAD_TSI, body)?);
            }
            PAYLOAD_TSR => {
                if out.tsr.is_some() {
                    return Err("multiple responder traffic selector payloads".to_owned());
                }
                out.tsr = Some(parse_traffic_selectors(PAYLOAD_TSR, body)?);
            }
            PAYLOAD_NOTIFY => {
                let notification = parse_notify(body)?;
                match notification.kind {
                    NOTIFY_INITIAL_CONTACT => out.initial_contact = true,
                    NOTIFY_MOBIKE_SUPPORTED => out.mobike = true,
                    16391 => out.transport_mode = true,
                    kind if kind < 16384 && out.error.is_none() => out.error = Some(kind),
                    _ => {}
                }
            }
            _ => {}
        }
    }
    Ok(out)
}

pub(crate) fn wildcard_selectors() -> Vec<TrafficSelector> {
    vec![
        TrafficSelector::prefix(IpPrefix {
            address: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            bits: 0,
        }),
        TrafficSelector::prefix(IpPrefix {
            address: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            bits: 0,
        }),
    ]
}

pub(crate) fn validate_selector_selection(
    offered: &[TrafficSelector],
    selected: &[TrafficSelector],
) -> Result<(), String> {
    for selector in selected {
        if !offered.iter().any(|candidate| candidate.contains(selector)) {
            return Err("selected traffic selector was not offered".to_owned());
        }
    }
    Ok(())
}

pub(crate) fn has_unrestricted_selectors(selectors: &[TrafficSelector]) -> bool {
    selectors.iter().any(TrafficSelector::is_unrestricted)
}

pub(crate) fn host_selector(address: IpAddr) -> TrafficSelector {
    TrafficSelector::prefix(IpPrefix {
        address,
        bits: if address.is_ipv4() { 32 } else { 128 },
    })
}

pub(crate) fn narrow_selectors(
    offered: &[TrafficSelector],
    targets: &[TrafficSelector],
) -> Result<Vec<TrafficSelector>, String> {
    let mut selected = Vec::new();
    for offered_selector in offered {
        for target in targets {
            if let Some(intersection) = offered_selector.intersect(target)
                && !selected.contains(&intersection)
            {
                selected.push(intersection);
            }
        }
    }
    if selected.is_empty() {
        return Err("traffic selectors do not intersect policy".to_owned());
    }
    if selected.len() > usize::from(u8::MAX) {
        return Err("too many narrowed traffic selectors".to_owned());
    }
    Ok(selected)
}

#[allow(clippy::too_many_lines)]
pub(crate) fn parse_configuration_reply(
    payload: &ConfigurationPayload,
    responder_selectors: &[TrafficSelector],
) -> Result<TunnelConfiguration, String> {
    if payload.kind != CP_REPLY {
        return Err("configuration payload is not a reply".to_owned());
    }
    let mut ipv4_addresses = Vec::new();
    let mut ipv4_prefix_bits = 32u8;
    let mut ipv4_netmask = false;
    let mut configuration = TunnelConfiguration::default();
    let mut routes = Vec::new();
    for (kind, value) in &payload.attributes {
        match *kind {
            CP_IPV4_ADDRESS if value.len() == 4 => {
                let address = Ipv4Addr::new(value[0], value[1], value[2], value[3]);
                if !address.is_unspecified() && !ipv4_addresses.contains(&address) {
                    ipv4_addresses.push(address);
                }
            }
            CP_IPV4_NETMASK if !ipv4_netmask && value.len() == 4 => {
                let mask = u32::from_be_bytes([value[0], value[1], value[2], value[3]]);
                let bits = mask.leading_ones() as u8;
                let expected = if bits == 0 {
                    0
                } else {
                    u32::MAX << (32 - bits)
                };
                if mask == expected && bits > 0 {
                    ipv4_netmask = true;
                    ipv4_prefix_bits = bits;
                }
            }
            CP_IPV6_ADDRESS if value.len() == 17 => {
                let mut bytes = [0u8; 16];
                bytes.copy_from_slice(&value[..16]);
                let address = Ipv6Addr::from(bytes);
                if !address.is_unspecified() && address.to_ipv4_mapped().is_none() {
                    let bits = if value[16] == 0 || value[16] > 128 {
                        128
                    } else {
                        value[16]
                    };
                    configuration.addresses.push(IpPrefix {
                        address: IpAddr::V6(address),
                        bits,
                    });
                }
            }
            CP_IPV4_DNS if value.len() == 4 => {
                configuration.dns.push(IpAddr::V4(Ipv4Addr::new(
                    value[0], value[1], value[2], value[3],
                )));
            }
            CP_IPV6_DNS if value.len() == 16 => {
                let mut bytes = [0u8; 16];
                bytes.copy_from_slice(value);
                let address = Ipv6Addr::from(bytes);
                let address = address
                    .to_ipv4_mapped()
                    .map_or(IpAddr::V6(address), IpAddr::V4);
                configuration.dns.push(address);
            }
            CP_IPV4_SUBNET if value.len() == 8 => {
                let address = Ipv4Addr::new(value[0], value[1], value[2], value[3]);
                let mask = u32::from_be_bytes([value[4], value[5], value[6], value[7]]);
                let bits = mask.leading_ones() as u8;
                if mask
                    == if bits == 0 {
                        0
                    } else {
                        u32::MAX << (32 - bits)
                    }
                {
                    routes.push(
                        IpPrefix {
                            address: IpAddr::V4(address),
                            bits,
                        }
                        .masked(),
                    );
                }
            }
            CP_IPV6_SUBNET if value.len() == 17 && value[16] <= 128 => {
                let mut bytes = [0u8; 16];
                bytes.copy_from_slice(&value[..16]);
                let address = Ipv6Addr::from(bytes);
                if address.to_ipv4_mapped().is_none() {
                    routes.push(
                        IpPrefix {
                            address: IpAddr::V6(address),
                            bits: value[16],
                        }
                        .masked(),
                    );
                }
            }
            CP_DNS_DOMAIN => {
                let raw = String::from_utf8_lossy(value);
                let domain = raw.strip_suffix('.').unwrap_or(&raw).to_ascii_lowercase();
                if !domain.is_empty()
                    && domain.len() <= 253
                    && domain.split('.').all(|label| {
                        !label.is_empty()
                            && label.len() <= 63
                            && label.bytes().all(|byte| {
                                byte.is_ascii_lowercase()
                                    || byte.is_ascii_digit()
                                    || byte == b'-'
                                    || byte == b'_'
                            })
                    })
                    && !configuration.split_dns.contains(&domain)
                {
                    configuration.split_dns.push(domain);
                }
            }
            _ => {}
        }
    }
    for address in ipv4_addresses {
        configuration.addresses.push(IpPrefix {
            address: IpAddr::V4(address),
            bits: ipv4_prefix_bits,
        });
    }
    let mut unique_addresses = Vec::new();
    for address in configuration.addresses.drain(..) {
        if !unique_addresses.contains(&address) {
            unique_addresses.push(address);
        }
    }
    configuration.addresses = unique_addresses;
    if configuration.addresses.is_empty() {
        return Err("configuration reply did not assign an address".to_owned());
    }
    let has_v4 = configuration.addresses.iter().any(|a| a.address.is_ipv4());
    let has_v6 = configuration.addresses.iter().any(|a| a.address.is_ipv6());
    let in_family =
        |address: IpAddr| (address.is_ipv4() && has_v4) || (address.is_ipv6() && has_v6);
    let mut unique_routes = Vec::new();
    for route in routes {
        if !unique_routes.contains(&route) {
            unique_routes.push(route);
        }
    }
    let mut routes: Vec<IpPrefix> = unique_routes
        .into_iter()
        .filter(|route| {
            let selector = TrafficSelector::prefix(*route);
            in_family(route.address)
                && responder_selectors
                    .iter()
                    .any(|candidate| candidate.contains(&selector))
        })
        .collect();
    if routes.is_empty() {
        for selector in responder_selectors {
            for prefix in selector.prefixes() {
                if in_family(prefix.address) && !routes.contains(&prefix) {
                    routes.push(prefix);
                }
            }
        }
    }
    configuration.routes = routes;
    let mut unique_dns = Vec::new();
    for address in configuration.dns.drain(..) {
        if !address.is_unspecified()
            && in_family(address)
            && responder_selectors
                .iter()
                .any(|selector| selector.is_unrestricted() && selector.contains_address(address))
            && !unique_dns.contains(&address)
        {
            unique_dns.push(address);
        }
    }
    configuration.dns = unique_dns;
    if configuration.dns.is_empty() {
        configuration.split_dns.clear();
    }
    Ok(configuration)
}

pub(crate) fn build_configuration_reply(
    requested: &ConfigurationPayload,
    addresses: &[IpPrefix],
    routes: &[IpPrefix],
    dns: &[IpAddr],
    split_dns: &[String],
) -> ConfigurationPayload {
    let mut requested_v4_dns = false;
    let mut requested_v6_dns = false;
    let mut requested_domain = false;
    let mut requested_netmask = false;
    for (kind, _) in &requested.attributes {
        match *kind {
            CP_IPV4_DNS => requested_v4_dns = true,
            CP_IPV6_DNS => requested_v6_dns = true,
            CP_DNS_DOMAIN => requested_domain = true,
            CP_IPV4_NETMASK => requested_netmask = true,
            _ => {}
        }
    }
    let has_v4 = addresses.iter().any(|a| a.address.is_ipv4());
    let has_v6 = addresses.iter().any(|a| a.address.is_ipv6());
    let mut attributes = Vec::new();
    let mut netmask_added = false;
    for prefix in addresses {
        match prefix.address {
            IpAddr::V4(address) => {
                attributes.push((CP_IPV4_ADDRESS, address.octets().to_vec()));
                if requested_netmask && !netmask_added {
                    netmask_added = true;
                    let mask = if prefix.bits == 0 {
                        0
                    } else {
                        u32::MAX << (32 - prefix.bits.min(32))
                    };
                    attributes.push((CP_IPV4_NETMASK, mask.to_be_bytes().to_vec()));
                }
            }
            IpAddr::V6(address) => {
                let mut value = address.octets().to_vec();
                value.push(prefix.bits.min(128));
                attributes.push((CP_IPV6_ADDRESS, value));
            }
        }
    }
    let mut assigned_dns = false;
    for address in dns {
        match address {
            IpAddr::V4(address) if requested_v4_dns && has_v4 => {
                attributes.push((CP_IPV4_DNS, address.octets().to_vec()));
                assigned_dns = true;
            }
            IpAddr::V6(address) if requested_v6_dns && has_v6 => {
                attributes.push((CP_IPV6_DNS, address.octets().to_vec()));
                assigned_dns = true;
            }
            _ => {}
        }
    }
    if requested_domain && assigned_dns {
        for domain in split_dns {
            attributes.push((CP_DNS_DOMAIN, domain.as_bytes().to_vec()));
        }
    }
    for route in routes {
        match route.address {
            IpAddr::V4(address) if has_v4 => {
                let mut value = address.octets().to_vec();
                let mask = if route.bits == 0 {
                    0
                } else {
                    u32::MAX << (32 - route.bits.min(32))
                };
                value.extend_from_slice(&mask.to_be_bytes());
                attributes.push((CP_IPV4_SUBNET, value));
            }
            IpAddr::V6(address) if has_v6 => {
                let mut value = address.octets().to_vec();
                value.push(route.bits.min(128));
                attributes.push((CP_IPV6_SUBNET, value));
            }
            _ => {}
        }
    }
    ConfigurationPayload {
        kind: CP_REPLY,
        attributes,
    }
}

pub(crate) fn derive_transport_keys(
    suite: &Suite,
    initiator_nonce: &[u8],
    responder_nonce: &[u8],
    shared_secret: &[u8],
    initiator_spi: u64,
    responder_spi: u64,
) -> Result<IkeKeys, String> {
    match suite {
        Suite::Ike(ike) => derive_ike_keys(
            ike,
            initiator_nonce,
            responder_nonce,
            shared_secret,
            initiator_spi,
            responder_spi,
        ),
        Suite::Child(_) => Err("selected suite is not an IKE suite".to_owned()),
    }
}

pub(crate) fn make_esp(
    child_keys: &ChildKeys,
    local_is_initiator: bool,
    inbound_spi: u32,
    outbound_spi: u32,
) -> Result<EspSa, String> {
    EspSa::new(child_keys, local_is_initiator, inbound_spi, outbound_spi)
}

pub(crate) fn derive_child(
    ike: &IkeKeys,
    suite: &Suite,
    initiator_nonce: &[u8],
    responder_nonce: &[u8],
) -> Result<ChildKeys, String> {
    let Suite::Child(child) = suite else {
        return Err("selected suite is not an ESP suite".to_owned());
    };
    let mut seed = Vec::with_capacity(initiator_nonce.len() + responder_nonce.len());
    seed.extend_from_slice(initiator_nonce);
    seed.extend_from_slice(responder_nonce);
    derive_child_keys(ike, child, &seed)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_client_auth(
    prf_id: u16,
    sk_pr: &[u8],
    psk: &[u8],
    init_response: &[u8],
    initiator_nonce: &[u8],
    auth: &AuthPayloads,
    expected_remote: Option<&Identification>,
    suffix: &[u8],
) -> Result<Identification, String> {
    let responder_id = auth
        .responder_id
        .clone()
        .ok_or("IKE_AUTH response is missing the responder identity")?;
    if let Some(expected) = expected_remote
        && !equal_identifications(expected, &responder_id)
    {
        return Err("unexpected responder identity".to_owned());
    }
    verify_responder_shared_key(
        prf_id,
        sk_pr,
        psk,
        init_response,
        initiator_nonce,
        &responder_id,
        suffix,
        auth,
    )?;
    Ok(responder_id)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_responder_shared_key(
    prf_id: u16,
    sk_pr: &[u8],
    key: &[u8],
    init_response: &[u8],
    initiator_nonce: &[u8],
    responder_identity: &Identification,
    suffix: &[u8],
    auth: &AuthPayloads,
) -> Result<(), String> {
    let (method, data) = auth
        .authentication
        .as_ref()
        .ok_or("IKE_AUTH response is missing responder authentication")?;
    if *method != AUTH_SHARED_KEY {
        return Err(format!("peer used authentication method {method}"));
    }
    let signed = responder_signed_octets(
        prf_id,
        sk_pr,
        init_response,
        initiator_nonce,
        responder_identity,
        suffix,
    )?;
    let expected = psk_authentication(prf_id, key, &signed)?;
    if !crate::proxy::constant_time_eq(data, &expected) {
        return Err("invalid responder shared key authentication".to_owned());
    }
    Ok(())
}

pub(crate) fn verify_server_auth(
    prf_id: u16,
    sk_pi: &[u8],
    psk: &[u8],
    init_request: &[u8],
    responder_nonce: &[u8],
    auth: &AuthPayloads,
    suffix: &[u8],
) -> Result<Identification, String> {
    let initiator_id = auth
        .initiator_id
        .clone()
        .ok_or("IKE_AUTH request is missing the initiator identity")?;
    verify_initiator_shared_key(
        prf_id,
        sk_pi,
        psk,
        init_request,
        responder_nonce,
        &initiator_id,
        suffix,
        auth,
    )?;
    Ok(initiator_id)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_initiator_shared_key(
    prf_id: u16,
    sk_pi: &[u8],
    key: &[u8],
    init_request: &[u8],
    responder_nonce: &[u8],
    initiator_identity: &Identification,
    suffix: &[u8],
    auth: &AuthPayloads,
) -> Result<(), String> {
    let (method, data) = auth
        .authentication
        .as_ref()
        .ok_or("IKE_AUTH request is missing authentication")?;
    if *method != AUTH_SHARED_KEY {
        return Err(format!("initiator used authentication method {method}"));
    }
    let signed = initiator_signed_octets(
        prf_id,
        sk_pi,
        init_request,
        responder_nonce,
        initiator_identity,
        suffix,
    )?;
    let expected = psk_authentication(prf_id, key, &signed)?;
    if !crate::proxy::constant_time_eq(data, &expected) {
        return Err("invalid initiator shared key authentication".to_owned());
    }
    Ok(())
}

pub(crate) fn verify_ike_selection(
    offered: &[Proposal],
    response: &InitPayloads,
) -> Result<Selection, String> {
    let proposals = response
        .sa
        .as_ref()
        .ok_or("IKE_SA_INIT response is missing SA")?;
    verify_selection(offered, proposals, PROTO_IKE)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ikev2::crypto::derive_ike_keys;
    use crate::ikev2::policy::IkeSuite;
    use crate::ikev2::wire::{
        DH_CURVE25519, ENC_AES_GCM_16, FLAG_RESPONSE, INTEGRITY_NONE, PRF_HMAC_SHA256,
    };

    fn cipher_pair() -> (IkeSkCipher, IkeSkCipher) {
        let suite = IkeSuite {
            encryption: ENC_AES_GCM_16,
            encryption_key_len: 32,
            integrity: INTEGRITY_NONE,
            prf: PRF_HMAC_SHA256,
            dh: DH_CURVE25519,
            additional: Vec::new(),
        };
        let keys = derive_ike_keys(&suite, &[1; 32], &[2; 32], &[3; 32], 7, 11).unwrap();
        (
            IkeSkCipher::new(&keys, true).unwrap(),
            IkeSkCipher::new(&keys, false).unwrap(),
        )
    }

    #[test]
    fn selector_narrowing_intersects_prefixes_and_ports() {
        let offered = [
            TrafficSelector::prefix(IpPrefix {
                address: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)),
                bits: 8,
            }),
            TrafficSelector::prefix(IpPrefix {
                address: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                bits: 0,
            }),
        ];
        let mut policy = TrafficSelector::prefix(IpPrefix {
            address: IpAddr::V4(Ipv4Addr::new(10, 1, 0, 0)),
            bits: 16,
        });
        policy.protocol = 6;
        policy.start_port = 443;
        policy.end_port = 443;
        let narrowed = narrow_selectors(&offered, &[policy.clone()]).expect("narrowed");
        assert_eq!(narrowed, vec![policy.clone()]);
        assert!(validate_selector_selection(&offered, &narrowed).is_ok());
        assert!(validate_selector_selection(&narrowed, &offered[..1]).is_err());
        assert!(policy.matches_flow(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)), 6, 443));
        assert!(!policy.matches_flow(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)), 6, 80));
        assert!(!policy.matches_flow(IpAddr::V4(Ipv4Addr::new(10, 2, 0, 1)), 6, 443));
    }

    #[test]
    fn lifetime_window_soft_is_jittered_half_of_hard() {
        let now = Instant::now();
        let hard = Duration::from_hours(2);
        let (soft_at, hard_at) = lifetime_window(now, hard);
        assert_eq!(hard_at, now + hard);
        let soft = soft_at.duration_since(now);
        let half = hard / 2;
        assert!(soft <= half);
        let floor = half.checked_sub(half / 10).unwrap();
        assert!(soft >= floor);
    }

    #[test]
    fn fragmented_ike_message_reassembles_out_of_order() {
        let (mut initiator, responder) = cipher_pair();
        let header = Header {
            initiator_spi: 7,
            responder_spi: 11,
            next_payload: 0,
            exchange: 35,
            flags: 8,
            message_id: 3,
        };
        let payloads = vec![(PAYLOAD_NONCE, vec![9u8; 200])];
        let packets = protect_many(header, &payloads, &mut initiator, 200).unwrap();
        assert!(packets.len() > 1);
        let mut reassembly = Reassembly::default();
        let mut opened = None;
        for packet in packets.iter().skip(1).chain(std::iter::once(&packets[0])) {
            let result = open_message(packet, &responder, true, &mut reassembly).unwrap();
            if result.is_some() {
                opened = result;
            }
        }
        assert_eq!(opened.unwrap().payloads, payloads);
    }

    #[test]
    fn fragments_require_negotiated_support() {
        let (mut initiator, responder) = cipher_pair();
        let header = Header {
            initiator_spi: 7,
            responder_spi: 11,
            next_payload: 0,
            exchange: 35,
            flags: 8,
            message_id: 3,
        };
        let payloads = vec![(PAYLOAD_NONCE, vec![9u8; 200])];
        let packets = protect_many(header, &payloads, &mut initiator, 200).unwrap();
        assert!(open_message(&packets[0], &responder, false, &mut Reassembly::default()).is_err());
    }

    #[test]
    fn intermediate_transcript_adds_signed_suffix() {
        let suite = IkeSuite {
            encryption: ENC_AES_GCM_16,
            encryption_key_len: 32,
            integrity: INTEGRITY_NONE,
            prf: PRF_HMAC_SHA256,
            dh: DH_CURVE25519,
            additional: Vec::new(),
        };
        let keys = derive_ike_keys(&suite, &[1; 32], &[2; 32], &[3; 32], 7, 11).unwrap();
        let request_header = Header {
            initiator_spi: 7,
            responder_spi: 11,
            next_payload: 0,
            exchange: 43,
            flags: FLAG_INITIATOR,
            message_id: 1,
        };
        let response_header = Header {
            initiator_spi: 7,
            responder_spi: 11,
            next_payload: 0,
            exchange: 43,
            flags: FLAG_RESPONSE,
            message_id: 1,
        };
        let request = vec![(PAYLOAD_NONCE, vec![4u8; 12])];
        let response = vec![(PAYLOAD_NONCE, vec![5u8; 8])];
        let mut transcript = IntermediateTranscript::default();
        assert_eq!(transcript.signed_octets_suffix(2), [] as [u8; 0]);
        transcript
            .accumulate(&keys, request_header, &request, response_header, &response)
            .unwrap();
        let suffix = transcript.signed_octets_suffix(2);
        assert_eq!(suffix.len(), 2 * 32 + 4);
        assert_eq!(&suffix[suffix.len() - 4..], &2u32.to_be_bytes());
    }
}
