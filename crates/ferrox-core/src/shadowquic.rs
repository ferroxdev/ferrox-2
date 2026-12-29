//! `ShadowQUIC` request, address, and UDP association framing.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

pub const REQ_CONNECT: u8 = 0x01;
pub const REQ_BIND: u8 = 0x02;
pub const REQ_ASSOCIATE_DATAGRAM: u8 = 0x03;
pub const REQ_ASSOCIATE_STREAM: u8 = 0x04;
pub const REQ_AUTHENTICATE: u8 = 0x05;
pub const REQ_EXTENSION: u8 = 0xff;

pub const EXTENSION_CONN: u64 = 0x01;
pub const EXTENSION_USER: u64 = 0x02;
pub const EXTENSION_BRUTAL: u64 = 0x6d69_686f_6d6f_0001;

pub const EXTENSION_RESULT_OK: u8 = 0x00;
pub const EXTENSION_RESULT_ERR: u8 = 0x01;
pub const EXTENSION_ERR_NOT_AVAILABLE: u8 = 0x00;
pub const EXTENSION_ERR_PERMISSION_DENIED: u8 = 0x01;
pub const EXTENSION_ERR_NOT_FOUND: u8 = 0x02;
pub const EXTENSION_ERR_OTHER: u8 = 0xff;

pub const USER_ADD: u8 = 0x00;
pub const USER_REMOVE: u8 = 0x01;
pub const USER_LIST: u8 = 0x02;
pub const USER_STATS: u8 = 0x03;
pub const USER_KILL: u8 = 0x04;
pub const USER_ALL_STATS: u8 = 0x05;
pub const USER_CLEAR_STATS: u8 = 0x06;
pub const USER_CLEAR_ALL_STATS: u8 = 0x07;

pub const BRUTAL_NEGOTIATION_VERSION: u8 = 1;
pub const BRUTAL_NEGOTIATION_RX_AUTO: u8 = 1 << 0;
pub const BRUTAL_NEGOTIATION_MIN_PAYLOAD: usize = 8;
pub const BRUTAL_NEGOTIATION_MAX_PAYLOAD: usize = 64;

pub const MAX_DOMAIN: usize = 255;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    Short,
    BadAddressType(u8),
    DomainTooLong,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Address {
    V4([u8; 4]),
    V6([u8; 16]),
    Domain(Vec<u8>),
}

impl Address {
    #[must_use]
    pub fn of(host: &str) -> Option<Self> {
        if let Ok(ip) = host.parse::<Ipv4Addr>() {
            return Some(Self::V4(ip.octets()));
        }
        if let Ok(ip) = host.parse::<Ipv6Addr>() {
            return Some(Self::V6(ip.octets()));
        }
        (!host.is_empty() && host.len() <= MAX_DOMAIN)
            .then(|| Self::Domain(host.as_bytes().to_vec()))
    }

    #[must_use]
    pub fn host(&self) -> Option<String> {
        match self {
            Self::V4(octets) => Some(Ipv4Addr::from(*octets).to_string()),
            Self::V6(octets) => Some(Ipv6Addr::from(*octets).to_string()),
            Self::Domain(name) => String::from_utf8(name.clone()).ok(),
        }
    }

    #[must_use]
    pub fn encoded_len(&self) -> usize {
        match self {
            Self::V4(_) => 1 + 4,
            Self::V6(_) => 1 + 16,
            Self::Domain(name) => 1 + 1 + name.len(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SocksAddr {
    pub address: Address,
    pub port: u16,
}

impl SocksAddr {
    #[must_use]
    pub fn encoded_len(&self) -> usize {
        self.address.encoded_len() + 2
    }

    fn checked_encoded_len(&self) -> Result<usize, FrameError> {
        match &self.address {
            Address::V4(_) => Ok(7),
            Address::V6(_) => Ok(19),
            Address::Domain(name) => {
                if name.len() > MAX_DOMAIN {
                    return Err(FrameError::DomainTooLong);
                }
                Ok(name.len() + 4)
            }
        }
    }

    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), FrameError> {
        let len = self.checked_encoded_len()?;
        let start = out.len();
        out.reserve(len);
        // SAFETY: reserve made room for the tag, length, name and port.
        unsafe {
            write_address(out.as_mut_ptr().add(start), &self.address, self.port);
            out.set_len(start + len);
        }
        Ok(())
    }
}

/// Writes the address tag, address and big-endian port at `dst`.
///
/// # Safety
/// `dst` must be valid for writes of the address's encoded length in bytes.
unsafe fn write_address(dst: *mut u8, address: &Address, port: u16) {
    // SAFETY: the caller guarantees room for the tag, address and port.
    unsafe {
        match address {
            Address::V4(octets) => {
                dst.write(1);
                std::ptr::copy_nonoverlapping(octets.as_ptr(), dst.add(1), 4);
                dst.add(5).cast::<u16>().write_unaligned(port.to_be());
            }
            Address::V6(octets) => {
                dst.write(4);
                std::ptr::copy_nonoverlapping(octets.as_ptr(), dst.add(1), 16);
                dst.add(17).cast::<u16>().write_unaligned(port.to_be());
            }
            Address::Domain(name) => {
                dst.write(3);
                dst.add(1).write(name.len() as u8);
                std::ptr::copy_nonoverlapping(name.as_ptr(), dst.add(2), name.len());
                dst.add(2 + name.len())
                    .cast::<u16>()
                    .write_unaligned(port.to_be());
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decoded<T> {
    pub value: T,
    pub used: usize,
}

pub fn decode_address(buf: &[u8]) -> Result<Option<Decoded<(Address, u16)>>, FrameError> {
    let Some(&kind) = buf.first() else {
        return Ok(None);
    };
    match kind {
        1 => {
            if buf.len() < 7 {
                return Ok(None);
            }
            let mut octets = [0u8; 4];
            octets.copy_from_slice(&buf[1..5]);
            let port = u16::from_be_bytes([buf[5], buf[6]]);
            Ok(Some(Decoded {
                value: (Address::V4(octets), port),
                used: 7,
            }))
        }
        4 => {
            if buf.len() < 19 {
                return Ok(None);
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[1..17]);
            let port = u16::from_be_bytes([buf[17], buf[18]]);
            Ok(Some(Decoded {
                value: (Address::V6(octets), port),
                used: 19,
            }))
        }
        3 => {
            if buf.len() < 2 {
                return Ok(None);
            }
            let len = usize::from(buf[1]);
            let total = 2 + len + 2;
            if buf.len() < total {
                return Ok(None);
            }
            let name = buf[2..2 + len].to_vec();
            let port = u16::from_be_bytes([buf[2 + len], buf[3 + len]]);
            Ok(Some(Decoded {
                value: (Address::Domain(name), port),
                used: total,
            }))
        }
        other => Err(FrameError::BadAddressType(other)),
    }
}

pub fn encode_request(
    tag: u8,
    destination: &SocksAddr,
    out: &mut Vec<u8>,
) -> Result<(), FrameError> {
    if !matches!(
        tag,
        REQ_CONNECT | REQ_BIND | REQ_ASSOCIATE_DATAGRAM | REQ_ASSOCIATE_STREAM
    ) {
        return Err(FrameError::BadAddressType(tag));
    }
    let len = match destination.checked_encoded_len() {
        Ok(len) => len,
        Err(err) => {
            out.push(tag);
            return Err(err);
        }
    };
    let start = out.len();
    out.reserve(len + 1);
    // SAFETY: reserve made room for the request tag and the whole address.
    unsafe {
        let dst = out.as_mut_ptr().add(start);
        dst.write(tag);
        write_address(dst.add(1), &destination.address, destination.port);
        out.set_len(start + len + 1);
    }
    Ok(())
}

pub fn encode_udp_control(
    destination: &SocksAddr,
    id: u16,
    out: &mut Vec<u8>,
) -> Result<(), FrameError> {
    let len = destination.checked_encoded_len()?;
    let start = out.len();
    out.reserve(len + 2);
    // SAFETY: reserve made room for the address and the association id.
    unsafe {
        let dst = out.as_mut_ptr().add(start);
        write_address(dst, &destination.address, destination.port);
        dst.add(len).cast::<u16>().write_unaligned(id.to_be());
        out.set_len(start + len + 2);
    }
    Ok(())
}

pub fn decode_udp_control(buf: &[u8]) -> Result<Option<Decoded<(SocksAddr, u16)>>, FrameError> {
    let Some(decoded) = decode_address(buf)? else {
        return Ok(None);
    };
    let used = decoded.used;
    if buf.len() < used + 2 {
        return Ok(None);
    }
    let (address, port) = decoded.value;
    let id = u16::from_be_bytes([buf[used], buf[used + 1]]);
    Ok(Some(Decoded {
        value: (SocksAddr { address, port }, id),
        used: used + 2,
    }))
}

#[must_use]
pub fn brutal_negotiation_response(rx: u64, rx_auto: bool) -> [u8; 12] {
    let mut out = [0u8; 12];
    out[0] = BRUTAL_NEGOTIATION_VERSION;
    out[1] = if rx_auto {
        BRUTAL_NEGOTIATION_RX_AUTO
    } else {
        0
    };
    out[2] = 0;
    out[3] = BRUTAL_NEGOTIATION_MIN_PAYLOAD as u8;
    out[4..12].copy_from_slice(&rx.to_be_bytes());
    out
}

pub fn encode_brutal_negotiation_request(rx: u64, out: &mut Vec<u8>) {
    out.push(REQ_EXTENSION);
    out.extend_from_slice(&EXTENSION_BRUTAL.to_be_bytes());
    out.extend_from_slice(&[
        BRUTAL_NEGOTIATION_VERSION,
        0,
        0,
        BRUTAL_NEGOTIATION_MIN_PAYLOAD as u8,
    ]);
    out.extend_from_slice(&rx.to_be_bytes());
}

#[must_use]
pub fn brutal_negotiation_frame_len(head: [u8; 4]) -> Option<usize> {
    let len = usize::from(u16::from_be_bytes([head[2], head[3]]));
    (head[0] == BRUTAL_NEGOTIATION_VERSION
        && (BRUTAL_NEGOTIATION_MIN_PAYLOAD..=BRUTAL_NEGOTIATION_MAX_PAYLOAD).contains(&len))
    .then_some(len)
}

pub fn encode_brutal_negotiation_response(rx: u64, rx_auto: bool, out: &mut Vec<u8>) {
    out.extend_from_slice(&brutal_negotiation_response(rx, rx_auto));
}

#[must_use]
pub fn decode_brutal_negotiation_response(buf: &[u8]) -> Option<(u64, bool)> {
    let head = [
        buf.first().copied()?,
        buf.get(1).copied()?,
        buf.get(2).copied()?,
        buf.get(3).copied()?,
    ];
    let len = brutal_negotiation_frame_len(head)?;
    if buf.len() < 4 + len {
        return None;
    }
    let mut rx = [0u8; 8];
    rx.copy_from_slice(buf.get(4..12)?);
    Some((
        u64::from_be_bytes(rx),
        head[1] & BRUTAL_NEGOTIATION_RX_AUTO != 0,
    ))
}

#[must_use]
pub fn stream_header(id: u16, len: u16) -> [u8; 4] {
    let id = id.to_be_bytes();
    let len = len.to_be_bytes();
    [id[0], id[1], len[0], len[1]]
}

#[must_use]
pub fn datagram_header(id: u16) -> [u8; 2] {
    id.to_be_bytes()
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UserStats {
    pub tcp_sent: u64,
    pub tcp_recv: u64,
    pub udp_sent: u64,
    pub udp_recv: u64,
    pub tcp_conns: u64,
    pub udp_conns: u64,
    pub conn_num: u32,
    pub username: String,
}

impl UserStats {
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&(56u32 + self.username.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.tcp_sent.to_be_bytes());
        out.extend_from_slice(&self.tcp_recv.to_be_bytes());
        out.extend_from_slice(&self.udp_sent.to_be_bytes());
        out.extend_from_slice(&self.udp_recv.to_be_bytes());
        out.extend_from_slice(&self.tcp_conns.to_be_bytes());
        out.extend_from_slice(&self.udp_conns.to_be_bytes());
        out.extend_from_slice(&self.conn_num.to_be_bytes());
        encode_string(&self.username, out);
    }
}

pub fn encode_string(text: &str, out: &mut Vec<u8>) {
    out.extend_from_slice(&(text.len() as u32).to_be_bytes());
    out.extend_from_slice(text.as_bytes());
}

pub fn encode_user_ok_unit(out: &mut Vec<u8>) {
    out.push(EXTENSION_RESULT_OK);
}

pub fn encode_user_ok_list(names: &[String], out: &mut Vec<u8>) {
    out.push(EXTENSION_RESULT_OK);
    out.extend_from_slice(&(names.len() as u32).to_be_bytes());
    for name in names {
        encode_string(name, out);
    }
}

pub fn encode_user_ok_stats(stats: &UserStats, out: &mut Vec<u8>) {
    out.push(EXTENSION_RESULT_OK);
    stats.encode(out);
}

pub fn encode_user_ok_all_stats(stats: &[UserStats], out: &mut Vec<u8>) {
    out.push(EXTENSION_RESULT_OK);
    out.extend_from_slice(&(stats.len() as u32).to_be_bytes());
    for item in stats {
        item.encode(out);
    }
}

pub fn encode_user_err(kind: u8, message: Option<&str>, out: &mut Vec<u8>) {
    out.push(EXTENSION_RESULT_ERR);
    out.push(kind);
    if let Some(message) = message {
        encode_string(message, out);
    }
}

const BRUTAL_SLOTS: usize = 5;

#[derive(Clone, Debug)]
pub struct BrutalConfigCore {
    pub default_bandwidth_bps: u64,
    pub initial_rtt: Duration,
    pub min_window: u64,
    pub cwnd_gain: f64,
    pub min_ack_rate: f64,
    pub min_sample_count: u64,
    pub enable_ack_rate_compensation: bool,
}

impl BrutalConfigCore {
    pub fn new(
        default_bandwidth_bps: u64,
        min_window: u64,
        cwnd_gain: f64,
        min_ack_rate: f64,
        min_sample_count: u64,
        enable_ack_rate_compensation: bool,
    ) -> Self {
        Self {
            default_bandwidth_bps,
            initial_rtt: Duration::from_millis(100),
            min_window,
            cwnd_gain,
            min_ack_rate,
            min_sample_count,
            enable_ack_rate_compensation,
        }
    }
}

#[derive(Clone, Copy, Default, Debug)]
struct BrutalSlot {
    timestamp_sec: u64,
    ack_count: u64,
    loss_count: u64,
}

#[derive(Clone, Debug)]
pub struct BrutalCore {
    config: BrutalConfigCore,
    base_time: Instant,
    mtu: u64,
    bytes_in_flight: u64,
    smoothed_rtt: Option<Duration>,
    ack_rate: f64,
    slots: [BrutalSlot; BRUTAL_SLOTS],
    acked_packets: u64,
    lost_packets: u64,
    cwnd: u64,
}

#[allow(clippy::cast_precision_loss)]
impl BrutalCore {
    pub fn new(config: BrutalConfigCore, now: Instant, current_mtu: u16) -> Self {
        let mtu = u64::from(current_mtu);
        let mut controller = Self {
            config,
            base_time: now,
            mtu,
            bytes_in_flight: 0,
            smoothed_rtt: None,
            ack_rate: 1.0,
            slots: [BrutalSlot::default(); BRUTAL_SLOTS],
            acked_packets: 0,
            lost_packets: 0,
            cwnd: 0,
        };
        controller.cwnd = controller.computed_window();
        controller
    }

    fn computed_window(&self) -> u64 {
        let bps = self.config.default_bandwidth_bps as f64;
        let rtt = self
            .smoothed_rtt
            .unwrap_or(self.config.initial_rtt)
            .as_secs_f64();
        let ack_rate = if self.config.enable_ack_rate_compensation {
            self.ack_rate.max(self.config.min_ack_rate)
        } else {
            1.0
        };
        let cwnd = (bps * rtt * self.config.cwnd_gain / ack_rate / 8.0) as u64;
        cwnd.max(self.config.min_window).max(self.mtu)
    }

    pub fn initial_window(&self) -> u64 {
        self.computed_window()
    }

    pub fn window_cached(&self) -> u64 {
        self.cwnd
    }

    fn packets(&self, bytes: u64) -> u64 {
        if bytes == 0 {
            0
        } else {
            bytes.div_ceil(self.mtu.max(1))
        }
    }

    pub fn on_sent(&mut self, bytes: u64) {
        self.bytes_in_flight = self.bytes_in_flight.saturating_add(bytes);
    }

    pub fn on_ack_bytes(&mut self, bytes: u64, rtt: Duration) {
        self.bytes_in_flight = self.bytes_in_flight.saturating_sub(bytes);
        self.acked_packets = self.acked_packets.saturating_add(self.packets(bytes));
        self.smoothed_rtt = Some(match self.smoothed_rtt {
            None => rtt,
            Some(srtt) => Duration::from_nanos(
                ((srtt.as_nanos() as f64) * 0.875 + (rtt.as_nanos() as f64) * 0.125) as u64,
            ),
        });
    }

    pub fn on_loss_bytes(&mut self, bytes: u64) {
        self.bytes_in_flight = self.bytes_in_flight.saturating_sub(bytes);
        self.lost_packets = self.lost_packets.saturating_add(self.packets(bytes));
    }

    pub fn on_end_acks(&mut self, now: Instant) {
        let ts = now.saturating_duration_since(self.base_time).as_secs();
        let slot = &mut self.slots[(ts % BRUTAL_SLOTS as u64) as usize];
        if slot.timestamp_sec == ts {
            slot.ack_count += self.acked_packets;
            slot.loss_count += self.lost_packets;
        } else {
            *slot = BrutalSlot {
                timestamp_sec: ts,
                ack_count: self.acked_packets,
                loss_count: self.lost_packets,
            };
        }
        let min_ts = ts.saturating_sub(BRUTAL_SLOTS as u64);
        let (mut acked, mut lost) = (0u64, 0u64);
        for slot in &self.slots {
            if slot.timestamp_sec >= min_ts {
                acked += slot.ack_count;
                lost += slot.loss_count;
            }
        }
        let total = acked + lost;
        self.ack_rate = if total < self.config.min_sample_count {
            1.0
        } else {
            acked as f64 / total as f64
        };
        self.cwnd = self.computed_window();
        self.acked_packets = 0;
        self.lost_packets = 0;
    }

    pub fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = u64::from(new_mtu);
        self.cwnd = self.computed_window();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_domain() -> SocksAddr {
        SocksAddr {
            address: Address::Domain(b"example.com".to_vec()),
            port: 443,
        }
    }

    #[test]
    fn connect_request_matches_wire() {
        let mut out = Vec::new();
        encode_request(REQ_CONNECT, &sample_domain(), &mut out).unwrap();
        assert_eq!(
            out,
            [
                1, 3, 11, b'e', b'x', b'a', b'm', b'p', b'l', b'e', b'.', b'c', b'o', b'm', 1, 187,
            ],
        );
        out.clear();
        encode_request(
            REQ_CONNECT,
            &SocksAddr {
                address: Address::V4([192, 0, 2, 7]),
                port: 80,
            },
            &mut out,
        )
        .unwrap();
        assert_eq!(out, [1, 1, 192, 0, 2, 7, 0, 80]);
        out.clear();
        let mut v6 = [0u8; 16];
        v6[0] = 0x20;
        v6[1] = 0x01;
        v6[15] = 1;
        encode_request(
            REQ_CONNECT,
            &SocksAddr {
                address: Address::V6(v6),
                port: 8443,
            },
            &mut out,
        )
        .unwrap();
        assert_eq!(
            out,
            [
                1, 4, 0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0x20, 0xfb,
            ],
        );
    }

    #[test]
    fn addresses_round_trip() {
        let cases = [
            SocksAddr {
                address: Address::V4([192, 0, 2, 7]),
                port: 80,
            },
            SocksAddr {
                address: Address::V6([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]),
                port: 8443,
            },
            sample_domain(),
        ];
        for case in cases {
            let mut out = Vec::new();
            case.encode(&mut out).unwrap();
            let decoded = decode_address(&out).unwrap().unwrap();
            assert_eq!(decoded.used, out.len());
            assert_eq!(decoded.value, (case.address, case.port));
            let split = out.len() - 1;
            assert!(decode_address(&out[..split]).unwrap().is_none());
        }
    }

    #[test]
    fn bind_and_associate_tags_encode() {
        let destination = sample_domain();
        for (tag, expected) in [
            (REQ_BIND, 2),
            (REQ_ASSOCIATE_DATAGRAM, 3),
            (REQ_ASSOCIATE_STREAM, 4),
        ] {
            let mut out = Vec::new();
            encode_request(tag, &destination, &mut out).unwrap();
            assert_eq!(out[0], expected);
        }
        let mut out = Vec::new();
        assert!(encode_request(REQ_AUTHENTICATE, &destination, &mut out).is_err());
    }

    #[test]
    fn udp_control_and_headers_round_trip() {
        let mut out = Vec::new();
        encode_udp_control(&sample_domain(), 0x1234, &mut out).unwrap();
        assert_eq!(
            out,
            [
                3, 11, b'e', b'x', b'a', b'm', b'p', b'l', b'e', b'.', b'c', b'o', b'm', 1, 187,
                0x12, 0x34,
            ],
        );
        let decoded = decode_udp_control(&out).unwrap().unwrap();
        assert_eq!(decoded.used, out.len());
        assert_eq!(decoded.value.0, sample_domain());
        assert_eq!(decoded.value.1, 0x1234);
        assert!(decode_udp_control(&out[..out.len() - 1]).unwrap().is_none());
        out.clear();
        encode_udp_control(
            &SocksAddr {
                address: Address::V4([192, 0, 2, 7]),
                port: 80,
            },
            0x1234,
            &mut out,
        )
        .unwrap();
        assert_eq!(out, [1, 192, 0, 2, 7, 0, 80, 0x12, 0x34]);
        assert_eq!(stream_header(0x1234, 0xabcd), [0x12, 0x34, 0xab, 0xcd]);
        assert_eq!(datagram_header(0x1234), [0x12, 0x34]);
    }

    #[test]
    fn rejects_unknown_address_family() {
        assert_eq!(
            decode_address(&[2, 1, 2, 3, 4]),
            Err(FrameError::BadAddressType(2))
        );
    }

    #[test]
    fn udp_control_frame_lands_in_the_callers_buffer() {
        let destination = sample_domain();
        let mut out = Vec::with_capacity(64);
        let base = out.as_ptr();
        let ((), counts) = crate::alloc_count::measure(|| {
            encode_udp_control(&destination, 0x1234, &mut out).unwrap();
        });
        assert_eq!(counts.allocs, 0);
        assert_eq!(out.as_ptr(), base);
        assert_eq!(out.capacity(), 64);
        assert_eq!(
            out,
            [
                3, 11, b'e', b'x', b'a', b'm', b'p', b'l', b'e', b'.', b'c', b'o', b'm', 1, 187,
                0x12, 0x34,
            ]
        );
    }
    fn address_cases() -> [SocksAddr; 3] {
        [
            SocksAddr {
                address: Address::V4([192, 0, 2, 7]),
                port: 80,
            },
            SocksAddr {
                address: Address::V6([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]),
                port: 8443,
            },
            sample_domain(),
        ]
    }

    #[inline]
    fn address_encode_old(destination: &SocksAddr, out: &mut Vec<u8>) -> Result<(), FrameError> {
        match &destination.address {
            Address::V4(octets) => {
                out.push(1);
                out.extend_from_slice(octets);
            }
            Address::V6(octets) => {
                out.push(4);
                out.extend_from_slice(octets);
            }
            Address::Domain(name) => {
                if name.len() > MAX_DOMAIN {
                    return Err(FrameError::DomainTooLong);
                }
                out.push(3);
                out.push(name.len() as u8);
                out.extend_from_slice(name);
            }
        }
        out.extend_from_slice(&destination.port.to_be_bytes());
        Ok(())
    }

    #[inline(never)]
    fn address_old(destination: &SocksAddr, out: &mut Vec<u8>) -> Result<(), FrameError> {
        address_encode_old(destination, out)
    }

    #[inline(never)]
    fn address_new(destination: &SocksAddr, out: &mut Vec<u8>) -> Result<(), FrameError> {
        destination.encode(out)
    }

    #[inline(never)]
    fn request_old(tag: u8, destination: &SocksAddr, out: &mut Vec<u8>) -> Result<(), FrameError> {
        if !matches!(
            tag,
            REQ_CONNECT | REQ_BIND | REQ_ASSOCIATE_DATAGRAM | REQ_ASSOCIATE_STREAM
        ) {
            return Err(FrameError::BadAddressType(tag));
        }
        out.push(tag);
        address_encode_old(destination, out)
    }

    #[inline(never)]
    fn request_new(tag: u8, destination: &SocksAddr, out: &mut Vec<u8>) -> Result<(), FrameError> {
        encode_request(tag, destination, out)
    }

    #[inline(never)]
    fn udp_control_old(
        destination: &SocksAddr,
        id: u16,
        out: &mut Vec<u8>,
    ) -> Result<(), FrameError> {
        address_encode_old(destination, out)?;
        out.extend_from_slice(&id.to_be_bytes());
        Ok(())
    }

    #[inline(never)]
    fn udp_control_new(
        destination: &SocksAddr,
        id: u16,
        out: &mut Vec<u8>,
    ) -> Result<(), FrameError> {
        encode_udp_control(destination, id, out)
    }

    #[test]
    fn an_address_encodes_into_one_reserved_window() {
        for destination in address_cases() {
            let mut old = Vec::new();
            let mut new = Vec::new();
            old.extend_from_slice(b"prefix");
            new.extend_from_slice(b"prefix");
            address_old(&destination, &mut old).unwrap();
            address_new(&destination, &mut new).unwrap();
            assert_eq!(old, new);
            let mut old_fold = 0usize;
            let mut new_fold = 0usize;
            for _ in 0..4096 {
                old.clear();
                address_old(std::hint::black_box(&destination), &mut old).unwrap();
                old_fold = old_fold.wrapping_add(std::hint::black_box(old.len()));
                new.clear();
                address_new(std::hint::black_box(&destination), &mut new).unwrap();
                new_fold = new_fold.wrapping_add(std::hint::black_box(new.len()));
            }
            assert_eq!(old_fold, new_fold);
        }
        let long = SocksAddr {
            address: Address::Domain(vec![b'a'; MAX_DOMAIN + 1]),
            port: 1,
        };
        let mut old = Vec::new();
        let mut new = Vec::new();
        assert_eq!(address_old(&long, &mut old), address_new(&long, &mut new));
        assert_eq!(old, new);
    }

    #[test]
    fn a_request_prefix_and_address_are_one_write() {
        let destinations = [
            address_cases()[0].clone(),
            address_cases()[1].clone(),
            address_cases()[2].clone(),
            SocksAddr {
                address: Address::Domain(vec![b'a'; MAX_DOMAIN]),
                port: 0x1234,
            },
        ];
        for tag in [
            REQ_CONNECT,
            REQ_BIND,
            REQ_ASSOCIATE_DATAGRAM,
            REQ_ASSOCIATE_STREAM,
        ] {
            for destination in &destinations {
                let mut old = Vec::new();
                let mut new = Vec::new();
                old.extend_from_slice(b"prefix");
                new.extend_from_slice(b"prefix");
                request_old(tag, destination, &mut old).unwrap();
                request_new(tag, destination, &mut new).unwrap();
                assert_eq!(old, new);
                let mut old_fold = 0usize;
                let mut new_fold = 0usize;
                for _ in 0..4096 {
                    old.clear();
                    request_old(tag, std::hint::black_box(destination), &mut old).unwrap();
                    old_fold = old_fold.wrapping_add(std::hint::black_box(old.len()));
                    new.clear();
                    request_new(tag, std::hint::black_box(destination), &mut new).unwrap();
                    new_fold = new_fold.wrapping_add(std::hint::black_box(new.len()));
                }
                assert_eq!(old_fold, new_fold);
            }
        }
        let long = SocksAddr {
            address: Address::Domain(vec![b'a'; MAX_DOMAIN + 1]),
            port: 1,
        };
        let mut old = Vec::new();
        let mut new = Vec::new();
        assert_eq!(
            request_old(REQ_CONNECT, &long, &mut old),
            request_new(REQ_CONNECT, &long, &mut new)
        );
        assert_eq!(old, new);
        let mut old = Vec::new();
        let mut new = Vec::new();
        assert_eq!(
            request_old(REQ_AUTHENTICATE, &sample_domain(), &mut old),
            request_new(REQ_AUTHENTICATE, &sample_domain(), &mut new)
        );
        assert_eq!(old, new);
    }

    #[test]
    fn a_control_frame_is_one_write() {
        let destinations = [
            address_cases()[0].clone(),
            address_cases()[1].clone(),
            address_cases()[2].clone(),
            SocksAddr {
                address: Address::Domain(vec![b'a'; MAX_DOMAIN]),
                port: 0x1234,
            },
        ];
        for destination in &destinations {
            for id in [0u16, 0x1234, u16::MAX] {
                let mut old = Vec::new();
                let mut new = Vec::new();
                old.extend_from_slice(b"prefix");
                new.extend_from_slice(b"prefix");
                udp_control_old(destination, id, &mut old).unwrap();
                udp_control_new(destination, id, &mut new).unwrap();
                assert_eq!(old, new);
                let mut old_fold = 0usize;
                let mut new_fold = 0usize;
                for _ in 0..4096 {
                    old.clear();
                    udp_control_old(std::hint::black_box(destination), id, &mut old).unwrap();
                    old_fold = old_fold.wrapping_add(std::hint::black_box(old.len()));
                    new.clear();
                    udp_control_new(std::hint::black_box(destination), id, &mut new).unwrap();
                    new_fold = new_fold.wrapping_add(std::hint::black_box(new.len()));
                }
                assert_eq!(old_fold, new_fold);
            }
        }
        let long = SocksAddr {
            address: Address::Domain(vec![b'a'; MAX_DOMAIN + 1]),
            port: 1,
        };
        let mut old = Vec::new();
        let mut new = Vec::new();
        assert_eq!(
            udp_control_old(&long, 1, &mut old),
            udp_control_new(&long, 1, &mut new)
        );
        assert_eq!(old, new);
    }

    #[test]
    fn brutal_negotiation_frames_match_mihomo_bytes() {
        let mut request = Vec::new();
        encode_brutal_negotiation_request(0x0102_0304_0506_0708, &mut request);
        assert_eq!(
            request,
            [
                0xff, 0x6d, 0x69, 0x68, 0x6f, 0x6d, 0x6f, 0x00, 0x01, 1, 0, 0, 8, 0x01, 0x02, 0x03,
                0x04, 0x05, 0x06, 0x07, 0x08,
            ]
        );
        assert_eq!(
            brutal_negotiation_response(0x0102_0304_0506_0708, true),
            [1, 1, 0, 8, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,]
        );
        assert_eq!(
            brutal_negotiation_response(0, false),
            [1, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(
            decode_brutal_negotiation_response(&brutal_negotiation_response(9_876_543_210, false)),
            Some((9_876_543_210, false))
        );
        assert_eq!(brutal_negotiation_frame_len([1, 0, 0, 8]), Some(8));
        assert_eq!(brutal_negotiation_frame_len([1, 0, 0, 64]), Some(64));
        assert_eq!(brutal_negotiation_frame_len([2, 0, 0, 8]), None);
        assert_eq!(brutal_negotiation_frame_len([1, 0, 0, 7]), None);
        assert_eq!(brutal_negotiation_frame_len([1, 0, 0, 65]), None);
    }
}
