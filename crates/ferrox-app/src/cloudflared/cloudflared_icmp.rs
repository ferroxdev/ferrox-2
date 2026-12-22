#![allow(clippy::similar_names)]

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use socket2::{Domain, Protocol, SockAddr, Socket, Type};

use super::DatagramVersion;

const FLOW_TIMEOUT: Duration = Duration::from_secs(30);
const DIRECT_READ_TIMEOUT: Duration = Duration::from_secs(3);
const DIRECT_POLL: Duration = Duration::from_millis(100);
const TRACE_IDENTITY_LENGTH: usize = 16 + 8 + 1;
const DEFAULT_PACKET_TTL: u8 = 255;
const IPV4_TTL_EXCEEDED_QUOTE_LENGTH: usize = 548;
const IPV6_TTL_EXCEEDED_QUOTE_LENGTH: usize = 1232;
const MAX_PAYLOAD_LENGTH: usize = 1280;
const MAX_DIRECT_IN_FLIGHT: usize = 64;
const DATAGRAM_V2_TYPE_IP: u8 = 1;
const DATAGRAM_V2_TYPE_IP_WITH_TRACE: u8 = 2;
const DATAGRAM_V3_TYPE_ICMP: u8 = 2;

pub(super) type DatagramSender = Arc<dyn Fn(&[u8]) -> bool + Send + Sync>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FlowKey {
    ip_version: u8,
    source: IpAddr,
    destination: IpAddr,
}

struct FlowState {
    last_active: Instant,
    traces: HashMap<(u16, u16), Instant>,
}

struct BridgeInner {
    version: DatagramVersion,
    sender: DatagramSender,
    flows: Mutex<HashMap<FlowKey, FlowState>>,
    direct_in_flight: AtomicUsize,
}

pub(super) struct IcmpBridge {
    inner: Arc<BridgeInner>,
    direct: IcmpDirect,
}

struct IcmpDirect {
    inner: Arc<BridgeInner>,
}

#[derive(Debug)]
struct PacketInfo {
    ip_version: u8,
    source: IpAddr,
    destination: IpAddr,
    icmp_type: u8,
    icmp_code: u8,
    identifier: u16,
    sequence: u16,
    ipv4_header_len: usize,
    ipv4_ttl: u8,
    ipv6_hop_limit: u8,
    raw: Vec<u8>,
}

impl IcmpBridge {
    pub(super) fn new(version: DatagramVersion, sender: DatagramSender) -> Self {
        let inner = Arc::new(BridgeInner {
            version,
            sender,
            flows: Mutex::new(HashMap::new()),
            direct_in_flight: AtomicUsize::new(0),
        });
        let direct = IcmpDirect {
            inner: Arc::clone(&inner),
        };
        Self { inner, direct }
    }

    pub(super) fn handle_v2(&self, datagram_type: u8, payload: &[u8]) -> Result<(), String> {
        let (packet, traced) = match datagram_type {
            DATAGRAM_V2_TYPE_IP => (payload, false),
            DATAGRAM_V2_TYPE_IP_WITH_TRACE => {
                if payload.len() < TRACE_IDENTITY_LENGTH {
                    return Err("icmp trace payload is too short".to_owned());
                }
                (&payload[..payload.len() - TRACE_IDENTITY_LENGTH], true)
            }
            other => return Err(format!("unsupported v2 icmp datagram type: {other}")),
        };
        self.inner.handle_packet(&self.direct, packet, traced)
    }

    pub(super) fn handle_v3(&self, payload: &[u8]) -> Result<(), String> {
        self.inner.handle_packet(&self.direct, payload, false)
    }
}

impl BridgeInner {
    fn handle_packet(
        &self,
        direct: &IcmpDirect,
        packet: &[u8],
        traced: bool,
    ) -> Result<(), String> {
        let mut info = parse_packet(packet)?;
        if !info.is_echo_request() {
            return Ok(());
        }
        if info.ttl_expired() {
            let exceeded = info.build_ttl_exceeded()?;
            return self.send_packet(&exceeded);
        }
        info.decrement_ttl()?;
        let key = info.flow_key();
        let now = Instant::now();
        let mut flows = self
            .flows
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        cleanup_flows(&mut flows, now);
        let flow = flows.entry(key).or_insert_with(|| FlowState {
            last_active: now,
            traces: HashMap::new(),
        });
        flow.last_active = now;
        if traced {
            flow.traces.insert((info.identifier, info.sequence), now);
        }
        drop(flows);
        direct
            .send_with(&info)
            .map_err(|error| format!("route icmp flow: {error}"))
    }

    fn send_packet(&self, packet: &[u8]) -> Result<(), String> {
        let frame = match self.version {
            DatagramVersion::V2 => {
                let mut frame = Vec::with_capacity(packet.len() + 1);
                frame.extend_from_slice(packet);
                frame.push(DATAGRAM_V2_TYPE_IP);
                frame
            }
            DatagramVersion::V3 => {
                if packet.is_empty() {
                    return Err("icmp payload is missing".to_owned());
                }
                if packet.len() > MAX_PAYLOAD_LENGTH {
                    return Err("icmp payload is too large".to_owned());
                }
                let mut frame = Vec::with_capacity(packet.len() + 1);
                frame.push(DATAGRAM_V3_TYPE_ICMP);
                frame.extend_from_slice(packet);
                frame
            }
        };
        if !(self.sender)(&frame) {
            return Err("send icmp datagram".to_owned());
        }
        Ok(())
    }

    fn handle_return(&self, packet: &[u8]) {
        let Ok(info) = parse_packet(packet) else {
            return;
        };
        if !info.is_echo_reply() {
            return;
        }
        let key = FlowKey {
            ip_version: info.ip_version,
            source: info.destination,
            destination: info.source,
        };
        let now = Instant::now();
        let mut flows = self
            .flows
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        cleanup_flows(&mut flows, now);
        let Some(flow) = flows.get_mut(&key) else {
            return;
        };
        flow.traces.remove(&(info.identifier, info.sequence));
        drop(flows);
        let _ = self.send_packet(&info.raw);
    }
}

impl BridgeInner {
    fn acquire_direct(&self) -> bool {
        let mut current = self.direct_in_flight.load(Ordering::Acquire);
        loop {
            if current >= MAX_DIRECT_IN_FLIGHT {
                return false;
            }
            match self.direct_in_flight.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(next) => current = next,
            }
        }
    }

    fn release_direct(&self) {
        self.direct_in_flight.fetch_sub(1, Ordering::AcqRel);
    }
}

impl IcmpDirect {
    fn send_with(&self, info: &PacketInfo) -> io::Result<()> {
        if !self.inner.acquire_direct() {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "too many active ICMP probes",
            ));
        }
        let message = info.icmp_message();
        let socket = match info.ip_version {
            4 => send_dgram_or_raw(Domain::IPV4, Protocol::ICMPV4, info.destination, message),
            _ => send_dgram_or_raw(Domain::IPV6, Protocol::ICMPV6, info.destination, message),
        };
        let socket = match socket {
            Ok(socket) => socket,
            Err(error) => {
                self.inner.release_direct();
                return Err(error);
            }
        };
        let inner = Arc::clone(&self.inner);
        let source = info.source;
        let destination = info.destination;
        let identifier = info.identifier;
        let sequence = info.sequence;
        let ip_version = info.ip_version;
        let spawned = std::thread::Builder::new()
            .name("ferrox-cloudflared-icmp".to_owned())
            .spawn(move || {
                read_direct_reply(
                    &inner,
                    &socket,
                    ip_version,
                    source,
                    destination,
                    identifier,
                    sequence,
                );
                inner.release_direct();
            });
        if spawned.is_err() {
            self.inner.release_direct();
            return Err(io::Error::other("start ICMP reader"));
        }
        Ok(())
    }
}

fn cleanup_flows(flows: &mut HashMap<FlowKey, FlowState>, now: Instant) {
    flows.retain(|_, flow| now.saturating_duration_since(flow.last_active) <= FLOW_TIMEOUT);
    for flow in flows.values_mut() {
        flow.traces
            .retain(|_, created| now.saturating_duration_since(*created) <= FLOW_TIMEOUT);
    }
}

impl PacketInfo {
    fn flow_key(&self) -> FlowKey {
        FlowKey {
            ip_version: self.ip_version,
            source: self.source,
            destination: self.destination,
        }
    }

    fn is_echo_request(&self) -> bool {
        match self.ip_version {
            4 => self.icmp_type == 8 && self.icmp_code == 0,
            6 => self.icmp_type == 128 && self.icmp_code == 0,
            _ => false,
        }
    }

    fn is_echo_reply(&self) -> bool {
        match self.ip_version {
            4 => self.icmp_type == 0 && self.icmp_code == 0,
            6 => self.icmp_type == 129 && self.icmp_code == 0,
            _ => false,
        }
    }

    fn ttl(&self) -> u8 {
        if self.ip_version == 4 {
            self.ipv4_ttl
        } else {
            self.ipv6_hop_limit
        }
    }

    fn ttl_expired(&self) -> bool {
        self.ttl() <= 1
    }

    fn decrement_ttl(&mut self) -> Result<(), String> {
        match self.ip_version {
            4 => {
                if self.ipv4_ttl == 0
                    || self.ipv4_header_len < 20
                    || self.raw.len() < self.ipv4_header_len
                {
                    return Err("invalid IPv4 packet TTL state".to_owned());
                }
                self.ipv4_ttl -= 1;
                self.raw[8] = self.ipv4_ttl;
                self.raw[10..12].fill(0);
                let sum = checksum(&self.raw[..self.ipv4_header_len]);
                self.raw[10..12].copy_from_slice(&sum.to_be_bytes());
            }
            6 => {
                if self.ipv6_hop_limit == 0 || self.raw.len() < 40 {
                    return Err("invalid IPv6 packet hop limit state".to_owned());
                }
                self.ipv6_hop_limit -= 1;
                self.raw[7] = self.ipv6_hop_limit;
            }
            _ => return Err("unsupported IP version".to_owned()),
        }
        Ok(())
    }

    fn icmp_message(&self) -> &[u8] {
        match self.ip_version {
            4 => {
                let total = usize::from(u16::from_be_bytes([self.raw[2], self.raw[3]]));
                &self.raw[self.ipv4_header_len..total]
            }
            _ => {
                let payload = usize::from(u16::from_be_bytes([self.raw[4], self.raw[5]]));
                &self.raw[40..40 + payload]
            }
        }
    }

    fn build_ttl_exceeded(&self) -> Result<Vec<u8>, String> {
        match self.ip_version {
            4 => self.build_ipv4_ttl_exceeded(),
            6 => self.build_ipv6_ttl_exceeded(),
            _ => Err("unsupported IP version".to_owned()),
        }
    }

    fn build_ipv4_ttl_exceeded(&self) -> Result<Vec<u8>, String> {
        let (IpAddr::V4(source), IpAddr::V4(destination)) = (self.source, self.destination) else {
            return Err("TTL exceeded packet requires IPv4 addresses".to_owned());
        };
        let quoted = self.raw.len().min(IPV4_TTL_EXCEEDED_QUOTE_LENGTH);
        let mut packet = vec![0u8; 20 + 8 + quoted];
        packet[0] = 0x45;
        let total = packet.len() as u16;
        packet[2..4].copy_from_slice(&total.to_be_bytes());
        packet[8] = DEFAULT_PACKET_TTL;
        packet[9] = 1;
        packet[12..16].copy_from_slice(&destination.octets());
        packet[16..20].copy_from_slice(&source.octets());
        packet[20] = 11;
        packet[21] = 0;
        packet[28..].copy_from_slice(&self.raw[..quoted]);
        let icmp_sum = checksum(&packet[20..]);
        packet[22..24].copy_from_slice(&icmp_sum.to_be_bytes());
        let header_sum = checksum(&packet[..20]);
        packet[10..12].copy_from_slice(&header_sum.to_be_bytes());
        Ok(packet)
    }

    fn build_ipv6_ttl_exceeded(&self) -> Result<Vec<u8>, String> {
        let (IpAddr::V6(source), IpAddr::V6(destination)) = (self.source, self.destination) else {
            return Err("TTL exceeded packet requires IPv6 addresses".to_owned());
        };
        let quoted = self.raw.len().min(IPV6_TTL_EXCEEDED_QUOTE_LENGTH);
        let mut packet = vec![0u8; 40 + 8 + quoted];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&((8 + quoted) as u16).to_be_bytes());
        packet[6] = 58;
        packet[7] = DEFAULT_PACKET_TTL;
        packet[8..24].copy_from_slice(&destination.octets());
        packet[24..40].copy_from_slice(&source.octets());
        packet[40] = 3;
        packet[41] = 0;
        packet[48..].copy_from_slice(&self.raw[..quoted]);
        let icmp_sum = icmpv6_checksum(destination, source, &packet[40..]);
        packet[42..44].copy_from_slice(&icmp_sum.to_be_bytes());
        Ok(packet)
    }
}

fn parse_packet(packet: &[u8]) -> Result<PacketInfo, String> {
    let Some(first) = packet.first() else {
        return Err("empty IP packet".to_owned());
    };
    match first >> 4 {
        4 => parse_ipv4(packet),
        6 => parse_ipv6(packet),
        version => Err(format!("unsupported IP version: {version}")),
    }
}

fn parse_ipv4(packet: &[u8]) -> Result<PacketInfo, String> {
    if packet.len() < 20 {
        return Err("IPv4 packet too short".to_owned());
    }
    let header_len = usize::from(packet[0] & 0x0f) * 4;
    if header_len < 20 || header_len > packet.len() {
        return Err("invalid IPv4 header length".to_owned());
    }
    let total = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if total < header_len || total > packet.len() {
        return Err("invalid IPv4 header length".to_owned());
    }
    if total - header_len < 8 {
        return Err("invalid IPv4 header length".to_owned());
    }
    if packet[9] != 1 {
        return Err("IPv4 packet is not ICMP".to_owned());
    }
    let icmp = &packet[header_len..total];
    Ok(PacketInfo {
        ip_version: 4,
        source: IpAddr::V4(Ipv4Addr::new(
            packet[12], packet[13], packet[14], packet[15],
        )),
        destination: IpAddr::V4(Ipv4Addr::new(
            packet[16], packet[17], packet[18], packet[19],
        )),
        icmp_type: icmp[0],
        icmp_code: icmp[1],
        identifier: u16::from_be_bytes([icmp[4], icmp[5]]),
        sequence: u16::from_be_bytes([icmp[6], icmp[7]]),
        ipv4_header_len: header_len,
        ipv4_ttl: packet[8],
        ipv6_hop_limit: 0,
        raw: packet.to_vec(),
    })
}

fn parse_ipv6(packet: &[u8]) -> Result<PacketInfo, String> {
    if packet.len() < 48 {
        return Err("IPv6 packet too short".to_owned());
    }
    let payload = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
    if payload < 8 || 40 + payload > packet.len() {
        return Err("invalid IPv6 payload length".to_owned());
    }
    if packet[6] != 58 {
        return Err("IPv6 packet is not ICMP".to_owned());
    }
    let mut source = [0u8; 16];
    source.copy_from_slice(&packet[8..24]);
    let mut destination = [0u8; 16];
    destination.copy_from_slice(&packet[24..40]);
    let icmp = &packet[40..40 + payload];
    Ok(PacketInfo {
        ip_version: 6,
        source: IpAddr::V6(Ipv6Addr::from(source)),
        destination: IpAddr::V6(Ipv6Addr::from(destination)),
        icmp_type: icmp[0],
        icmp_code: icmp[1],
        identifier: u16::from_be_bytes([icmp[4], icmp[5]]),
        sequence: u16::from_be_bytes([icmp[6], icmp[7]]),
        ipv4_header_len: 0,
        ipv4_ttl: 0,
        ipv6_hop_limit: packet[7],
        raw: packet.to_vec(),
    })
}

fn checksum_words(mut sum: u32, bytes: &[u8]) -> u32 {
    let (chunks, remainder) = bytes.as_chunks::<2>();
    for pair in chunks {
        sum += u32::from(u16::from_be_bytes(*pair));
    }
    if let [last] = remainder {
        sum += u32::from(*last) << 8;
    }
    sum
}

fn finish_checksum(mut sum: u32) -> u16 {
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn checksum(bytes: &[u8]) -> u16 {
    finish_checksum(checksum_words(0, bytes))
}

fn icmpv6_checksum(source: Ipv6Addr, destination: Ipv6Addr, message: &[u8]) -> u16 {
    let mut sum = checksum_words(0, &source.octets());
    sum = checksum_words(sum, &destination.octets());
    let len = message.len() as u32;
    sum += (len >> 16) + (len & 0xffff);
    sum += u32::from(58u8);
    if message.len() >= 2 {
        sum = checksum_words(sum, &message[..2]);
    } else {
        sum = checksum_words(sum, message);
    }
    if let Some(tail) = message.get(4..) {
        sum = checksum_words(sum, tail);
    }
    finish_checksum(sum)
}

fn send_dgram_or_raw(
    domain: Domain,
    protocol: Protocol,
    destination: IpAddr,
    message: &[u8],
) -> io::Result<UdpSocket> {
    send_dgram(domain, protocol, destination, message)
        .or_else(|_| send_raw(domain, protocol, destination, message))
}

fn send_dgram(
    domain: Domain,
    protocol: Protocol,
    destination: IpAddr,
    message: &[u8],
) -> io::Result<UdpSocket> {
    let socket = Socket::new(domain, Type::DGRAM, Some(protocol))?;
    let bind = if destination.is_ipv4() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    };
    socket.bind(&SockAddr::from(bind))?;
    let stream = UdpSocket::from(socket);
    stream.set_read_timeout(Some(DIRECT_POLL))?;
    stream.set_write_timeout(Some(DIRECT_READ_TIMEOUT))?;
    stream.send_to(message, SocketAddr::new(destination, 0))?;
    Ok(stream)
}

fn send_raw(
    domain: Domain,
    protocol: Protocol,
    destination: IpAddr,
    message: &[u8],
) -> io::Result<UdpSocket> {
    let socket = Socket::new(domain, Type::RAW, Some(protocol))?;
    let bind = if destination.is_ipv4() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    };
    socket.bind(&SockAddr::from(bind))?;
    let stream = UdpSocket::from(socket);
    stream.set_read_timeout(Some(DIRECT_POLL))?;
    stream.set_write_timeout(Some(DIRECT_READ_TIMEOUT))?;
    stream.send_to(message, SocketAddr::new(destination, 0))?;
    Ok(stream)
}

fn read_direct_reply(
    inner: &BridgeInner,
    socket: &UdpSocket,
    ip_version: u8,
    source: IpAddr,
    destination: IpAddr,
    identifier: u16,
    sequence: u16,
) {
    let deadline = Instant::now() + DIRECT_READ_TIMEOUT;
    let mut buffer = [0u8; 2048];
    while Instant::now() < deadline {
        let read = match socket.recv_from(&mut buffer) {
            Ok((read, _)) => read,
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock
                    || error.kind() == io::ErrorKind::TimedOut
                    || error.kind() == io::ErrorKind::Interrupted =>
            {
                continue;
            }
            Err(_) => return,
        };
        let Some(reply) = build_direct_reply(
            ip_version,
            &buffer[..read],
            source,
            destination,
            identifier,
            sequence,
        ) else {
            continue;
        };
        inner.handle_return(&reply);
        return;
    }
}

fn build_direct_reply(
    ip_version: u8,
    received: &[u8],
    source: IpAddr,
    destination: IpAddr,
    identifier: u16,
    sequence: u16,
) -> Option<Vec<u8>> {
    match ip_version {
        4 => build_ipv4_direct_reply(received, source, destination, identifier, sequence),
        6 => build_ipv6_direct_reply(received, source, destination, identifier, sequence),
        _ => None,
    }
}

fn build_ipv4_direct_reply(
    received: &[u8],
    source: IpAddr,
    destination: IpAddr,
    identifier: u16,
    sequence: u16,
) -> Option<Vec<u8>> {
    let (IpAddr::V4(source), IpAddr::V4(destination)) = (source, destination) else {
        return None;
    };
    let (icmp_received, ttl) = if received.len() >= 20 && received[0] >> 4 == 4 {
        let header_len = usize::from(received[0] & 0x0f) * 4;
        if header_len < 20 || header_len > received.len() {
            return None;
        }
        let total = usize::from(u16::from_be_bytes([received[2], received[3]]));
        if total < header_len || total > received.len() {
            return None;
        }
        (&received[header_len..total], received[8])
    } else {
        (received, 64)
    };
    if icmp_received.len() < 8 || icmp_received[0] != 0 || icmp_received[1] != 0 {
        return None;
    }
    let mut icmp = icmp_received.to_vec();
    icmp[2..4].fill(0);
    icmp[4..6].copy_from_slice(&identifier.to_be_bytes());
    if u16::from_be_bytes([icmp[6], icmp[7]]) != sequence {
        return None;
    }
    let icmp_sum = checksum(&icmp);
    icmp[2..4].copy_from_slice(&icmp_sum.to_be_bytes());
    let mut packet = vec![0u8; 20 + icmp.len()];
    packet[0] = 0x45;
    let total = packet.len() as u16;
    packet[2..4].copy_from_slice(&total.to_be_bytes());
    packet[8] = if ttl == 0 { 64 } else { ttl };
    packet[9] = 1;
    packet[12..16].copy_from_slice(&destination.octets());
    packet[16..20].copy_from_slice(&source.octets());
    packet[20..].copy_from_slice(&icmp);
    let header_sum = checksum(&packet[..20]);
    packet[10..12].copy_from_slice(&header_sum.to_be_bytes());
    Some(packet)
}

fn build_ipv6_direct_reply(
    received: &[u8],
    source: IpAddr,
    destination: IpAddr,
    identifier: u16,
    sequence: u16,
) -> Option<Vec<u8>> {
    let (IpAddr::V6(source), IpAddr::V6(destination)) = (source, destination) else {
        return None;
    };
    let (icmp_received, hop_limit) =
        if received.len() >= 48 && received[0] >> 4 == 6 && received[6] == 58 {
            let payload = usize::from(u16::from_be_bytes([received[4], received[5]]));
            if payload < 8 || 40 + payload > received.len() {
                return None;
            }
            (&received[40..40 + payload], received[7])
        } else {
            (received, 64)
        };
    if icmp_received.len() < 8 || icmp_received[0] != 129 || icmp_received[1] != 0 {
        return None;
    }
    let mut icmp = icmp_received.to_vec();
    icmp[2..4].fill(0);
    icmp[4..6].copy_from_slice(&identifier.to_be_bytes());
    if u16::from_be_bytes([icmp[6], icmp[7]]) != sequence {
        return None;
    }
    let icmp_sum = icmpv6_checksum(destination, source, &icmp);
    icmp[2..4].copy_from_slice(&icmp_sum.to_be_bytes());
    let mut packet = vec![0u8; 40 + icmp.len()];
    packet[0] = 0x60;
    packet[4..6].copy_from_slice(&(icmp.len() as u16).to_be_bytes());
    packet[6] = 58;
    packet[7] = if hop_limit == 0 { 64 } else { hop_limit };
    packet[8..24].copy_from_slice(&destination.octets());
    packet[24..40].copy_from_slice(&source.octets());
    packet[40..].copy_from_slice(&icmp);
    Some(packet)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn icmpv6_checksum_copy(source: Ipv6Addr, destination: Ipv6Addr, message: &[u8]) -> u16 {
        let mut bytes = Vec::with_capacity(40 + message.len());
        bytes.extend_from_slice(&source.octets());
        bytes.extend_from_slice(&destination.octets());
        bytes.extend_from_slice(&(message.len() as u32).to_be_bytes());
        bytes.extend_from_slice(&[0, 0, 0, 58]);
        bytes.extend_from_slice(message);
        bytes[40 + 2..40 + 4].fill(0);
        checksum(&bytes)
    }

    #[inline(never)]
    fn icmpv6_checksum_old_probe(
        source: Ipv6Addr,
        destination: Ipv6Addr,
        message: &[u8],
        rounds: usize,
    ) -> u32 {
        let mut total = 0u32;
        for _ in 0..rounds {
            total = total.wrapping_add(u32::from(icmpv6_checksum_copy(
                source,
                destination,
                message,
            )));
        }
        total
    }

    #[inline(never)]
    fn icmpv6_checksum_new_probe(
        source: Ipv6Addr,
        destination: Ipv6Addr,
        message: &[u8],
        rounds: usize,
    ) -> u32 {
        let mut total = 0u32;
        for _ in 0..rounds {
            total = total.wrapping_add(u32::from(icmpv6_checksum(source, destination, message)));
        }
        total
    }

    #[test]
    fn icmpv6_checksum_matches_the_pseudo_header_copy_without_allocating() {
        let source = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        let destination = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2);
        for len in [8usize, 9, 16, 17, 64, 257, 1280] {
            let mut message: Vec<u8> = (0..len).map(|at| (at * 37 + 13) as u8).collect();
            message[2] = 0xaa;
            message[3] = 0x55;
            let expected = icmpv6_checksum_copy(source, destination, &message);
            let (actual, counts) = ferrox_core::alloc_count::measure(|| {
                icmpv6_checksum(source, destination, &message)
            });
            assert_eq!(actual, expected, "len {len}");
            assert_eq!(counts.allocs, 0, "len {len} allocated: {counts:?}");
        }
    }

    #[test]
    fn the_icmpv6_checksum_probe_costs_no_copy() {
        let source = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        let destination = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2);
        let message: Vec<u8> = (0..257).map(|at| (at * 19 + 3) as u8).collect();
        assert_eq!(
            icmpv6_checksum_old_probe(source, destination, &message, 64),
            icmpv6_checksum_new_probe(source, destination, &message, 64)
        );
    }
}
