//! The `xicmp` finalmask: a UDP datagram socket whose packets ride `ICMPv4` and
//! `ICMPv6` echo requests and replies.
//!
//! The reference opens one raw ICMP socket per family on each side, prefixes
//! every request with a random eight-byte client id, and answers a request with
//! an echo reply carrying the response payload under the request's own
//! identifier and sequence. The kernel's own echo reply repeats the request
//! payload, client id included, so the client drops a reply that starts with its
//! own id and keeps the server's. This module keeps that shape: the client
//! encodes, filters and decodes on its own sockets, and the server keys replies
//! by a synthetic address built from the client id, the same `fd00::/8` address
//! the reference hands its session table.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

/// The largest datagram a mask carries, matching the reference's `UDPSize`.
pub const DATAGRAM_MAX: usize = 4096;

/// The read wait one socket arms, so a reader can notice a stop.
const READ_WAIT: Duration = Duration::from_millis(50);

const ICMP_ECHO_REPLY: u8 = 0;
const ICMP_ECHO_REQUEST: u8 = 8;
const ICMPV6_ECHO_REQUEST: u8 = 128;
const ICMPV6_ECHO_REPLY: u8 = 129;

/// What a `xicmp` stage asks for: the client's unprivileged `DGRAM` sockets,
/// the destination addresses a client rotates its requests over, and the
/// sources a server accepts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IcmpConfig {
    pub dgram: bool,
    pub ips: Vec<IpAddr>,
}

fn checksum(bytes: &[u8]) -> u16 {
    let mut sum = 0u128;
    let (chunks, remainder) = bytes.as_chunks::<8>();
    let mut quads = chunks.chunks_exact(4);
    for quad in &mut quads {
        sum += u128::from(u64::from_be_bytes(quad[0]))
            + u128::from(u64::from_be_bytes(quad[1]))
            + u128::from(u64::from_be_bytes(quad[2]))
            + u128::from(u64::from_be_bytes(quad[3]));
    }
    for chunk in quads.remainder() {
        sum += u128::from(u64::from_be_bytes(*chunk));
    }
    let sum = (sum & 0xffff_ffff_ffff_ffff) + (sum >> 64);
    let mut sum = ((sum & 0xffff_ffff) + (sum >> 32)) as u64;
    let (pairs, last) = remainder.as_chunks::<2>();
    for pair in pairs {
        sum = sum.wrapping_add(u64::from(u16::from_be_bytes(*pair)));
    }
    if let [byte] = last {
        sum = sum.wrapping_add(u64::from(*byte) << 8);
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Fill the eight ICMP header bytes of `wire`, checksum included for IPv4.
fn frame(kind: u8, id: u16, seq: u16, v4: bool, wire: &mut [u8]) {
    let header = (u64::from(kind) << 56) | (u64::from(id) << 16) | u64::from(seq);
    wire[..8].copy_from_slice(&header.to_be_bytes());
    if v4 {
        let sum = checksum(wire);
        wire[2..4].copy_from_slice(&sum.to_be_bytes());
    }
}

/// The eight ICMP header bytes, checksum included for IPv4, over `body`.
fn message(kind: u8, id: u16, seq: u16, body: &[u8], v4: bool) -> Vec<u8> {
    let len = 8 + body.len();
    let mut out = Vec::with_capacity(len);
    // SAFETY: capacity is `len`, the header is zeroed and the body copied before `len` is exposed.
    unsafe {
        let dst: *mut u8 = out.as_mut_ptr();
        std::ptr::write_bytes(dst, 0, 8);
        std::ptr::copy_nonoverlapping(body.as_ptr(), dst.add(8), body.len());
        out.set_len(len);
    }
    frame(kind, id, seq, v4, &mut out);
    out
}

/// One echo request: the sixteen-byte client prefix and `data`, checksum included for IPv4.
fn request(tag: &[u8; 8], id: u16, seq: u16, data: &[u8], v4: bool) -> Vec<u8> {
    let len = 16 + data.len();
    let mut wire = Vec::with_capacity(len);
    // SAFETY: capacity is `len`, the prefix is zeroed and the bytes written before `len` is exposed.
    unsafe {
        let dst: *mut u8 = wire.as_mut_ptr();
        std::ptr::write_bytes(dst, 0, 16);
        std::ptr::copy_nonoverlapping(data.as_ptr(), dst.add(16), data.len());
        wire.set_len(len);
    }
    wire[8..16].copy_from_slice(tag);
    let kind = if v4 {
        ICMP_ECHO_REQUEST
    } else {
        ICMPV6_ECHO_REQUEST
    };
    frame(kind, id, seq, v4, &mut wire);
    wire
}

/// One parsed echo message: its type, identifier, sequence and trailing data.
fn parse(msg: &[u8], v4: bool) -> Option<(u8, u16, u16, &[u8])> {
    if msg.len() < 8 || (v4 && checksum(msg) != 0) {
        return None;
    }
    let kind = msg[0];
    let id = u16::from_be_bytes([msg[4], msg[5]]);
    let seq = u16::from_be_bytes([msg[6], msg[7]]);
    Some((kind, id, seq, &msg[8..]))
}

/// Strip the IPv4 header a raw `ip4:icmp` socket prepends; DGRAM and IPv6
/// sockets deliver the ICMP message alone.
fn without_ip_header(buf: &[u8], raw_v4: bool) -> &[u8] {
    if !raw_v4 {
        return buf;
    }
    buf.split_first()
        .and_then(|(first, _)| buf.get(usize::from(first & 0x0f) * 4..))
        .unwrap_or(&[])
}

fn synthetic(client_id: &[u8]) -> SocketAddr {
    let mut octets = [0u8; 16];
    octets[0] = 0xfd;
    if let Some(id) = client_id.get(..8) {
        octets[8..].copy_from_slice(id);
    }
    SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), 0)
}

/// A free-running xorshift so a multi-address client spreads its sends without
/// paying a syscall per datagram.
struct Roll(u64);

impl Roll {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
}

struct Received {
    data: Vec<u8>,
    client_id: [u8; 8],
    id: u16,
    seq: u16,
    from: SocketAddr,
}

struct Record {
    id: u16,
    seq: u16,
    from: SocketAddr,
    last: Instant,
}

/// How long an idle client id stays addressable before its record is pruned.
const RECORD_TTL: Duration = Duration::from_secs(60);

/// The client half: one raw or DGRAM socket per family, a reader each, and the
/// identifier, sequence and client id every request shares.
pub struct Client {
    v4: Option<Arc<UdpSocket>>,
    v6: Option<Arc<UdpSocket>>,
    ips: Vec<IpAddr>,
    dest: IpAddr,
    tag: [u8; 8],
    id: u16,
    seq: AtomicU16,
    roll: Mutex<Roll>,
    rx: Mutex<Receiver<Vec<u8>>>,
    stop: Arc<AtomicBool>,
    readers: Mutex<Vec<thread::JoinHandle<()>>>,
}

impl Client {
    /// Open the client sockets and start their readers. A family whose socket
    /// cannot be opened is left out when the other one can serve.
    pub fn open(config: &IcmpConfig, dest: IpAddr) -> io::Result<Self> {
        let mut entropy = [0u8; 8];
        getrandom::fill(&mut entropy).map_err(|_| io::Error::other("no entropy for xicmp"))?;
        let tag = entropy;
        let id = u16::from_be_bytes([entropy[0], entropy[1]]);
        let v4 = open_socket(true, config.dgram).ok().map(Arc::new);
        let v6 = open_socket(false, config.dgram).ok().map(Arc::new);
        if v4.is_none() && v6.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "xicmp opens neither an IPv4 nor an IPv6 socket",
            ));
        }
        let ips: Vec<IpAddr> = config
            .ips
            .iter()
            .copied()
            .filter(|ip| {
                if ip.is_ipv4() {
                    v4.is_some()
                } else {
                    v6.is_some()
                }
            })
            .collect();
        if config.ips.is_empty() {
            if dest.is_ipv4() && v4.is_none() || dest.is_ipv6() && v6.is_none() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "xicmp destination family has no socket",
                ));
            }
        } else if ips.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "xicmp has no socket for any configured address",
            ));
        }
        let (tx, rx) = mpsc::channel();
        let stop = Arc::new(AtomicBool::new(false));
        let mut readers = Vec::new();
        if let Some(sock) = v4.as_ref() {
            readers.push(spawn_client_reader(
                Arc::clone(sock),
                true,
                !config.dgram,
                config.dgram,
                tag,
                id,
                tx.clone(),
                Arc::clone(&stop),
            ));
        }
        if let Some(sock) = v6.as_ref() {
            readers.push(spawn_client_reader(
                Arc::clone(sock),
                false,
                false,
                config.dgram,
                tag,
                id,
                tx,
                Arc::clone(&stop),
            ));
        }
        Ok(Self {
            v4,
            v6,
            ips,
            dest,
            tag,
            id,
            seq: AtomicU16::new(1),
            roll: Mutex::new(Roll(u64::from_be_bytes(entropy) | 1)),
            rx: Mutex::new(rx),
            stop,
            readers: Mutex::new(readers),
        })
    }

    fn pick(&self) -> IpAddr {
        if self.ips.is_empty() {
            return self.dest;
        }
        let Ok(mut roll) = self.roll.lock() else {
            return self.ips[0];
        };
        let index = (roll.next() >> 32) as usize % self.ips.len();
        self.ips[index]
    }

    fn socket(&self, ip: IpAddr) -> Option<&Arc<UdpSocket>> {
        if ip.is_ipv4() {
            self.v4.as_ref()
        } else {
            self.v6.as_ref()
        }
    }

    /// Send one datagram: an echo request carrying the client id and payload.
    pub fn send(&self, data: &[u8]) -> io::Result<()> {
        let ip = self.pick();
        if data.len() + 16 > DATAGRAM_MAX {
            return Ok(());
        }
        let Some(sock) = self.socket(ip) else {
            return Ok(());
        };
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        let wire = request(&self.tag, self.id, seq, data, ip.is_ipv4());
        sock.send_to(&wire, SocketAddr::new(ip, 0)).map(|_| ())
    }

    /// Read one reply payload, or a timeout the caller treats as idle.
    pub fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        let Ok(rx) = self.rx.lock() else {
            return Err(io::Error::other("xicmp reader lock poisoned"));
        };
        match rx.recv_timeout(READ_WAIT) {
            Ok(data) => {
                let n = data.len().min(buf.len());
                buf[..n].copy_from_slice(&data[..n]);
                Ok(n)
            }
            Err(RecvTimeoutError::Timeout) => Err(io::Error::from(io::ErrorKind::WouldBlock)),
            Err(RecvTimeoutError::Disconnected) => Err(io::Error::from(io::ErrorKind::BrokenPipe)),
        }
    }

    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        if self.v4.is_some() {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        }
    }
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client").finish_non_exhaustive()
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Ok(mut readers) = self.readers.lock() {
            for reader in readers.drain(..) {
                let _ = reader.join();
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_client_reader(
    sock: Arc<UdpSocket>,
    v4: bool,
    raw_v4: bool,
    dgram: bool,
    tag: [u8; 8],
    id: u16,
    tx: Sender<Vec<u8>>,
    stop: Arc<AtomicBool>,
) -> thread::JoinHandle<()> {
    thread::Builder::new()
        .name("xicmp-client".to_owned())
        .spawn(move || {
            let mut buf = vec![0u8; DATAGRAM_MAX];
            let want = if v4 {
                ICMP_ECHO_REPLY
            } else {
                ICMPV6_ECHO_REPLY
            };
            loop {
                if stop.load(Ordering::Relaxed) {
                    return;
                }
                let Ok(n) = sock.recv(&mut buf) else {
                    if stop.load(Ordering::Relaxed) {
                        return;
                    }
                    continue;
                };
                if n == 0 {
                    continue;
                }
                let msg = without_ip_header(&buf[..n], raw_v4);
                let Some((kind, got_id, _, data)) = parse(msg, v4) else {
                    continue;
                };
                if kind != want || (!dgram && got_id != id) {
                    continue;
                }
                if data.len() > 8 && data[..8] == tag {
                    continue;
                }
                if tx.send(data.to_vec()).is_err() {
                    return;
                }
            }
        })
        .expect("xicmp client reader")
}

/// The server half: raw sockets per family, the client-id to address map, and
/// one reply path keyed by the synthetic address the listener hands back.
pub struct Server {
    v4: Option<Arc<UdpSocket>>,
    v6: Option<Arc<UdpSocket>>,
    ips: Vec<IpAddr>,
    records: Mutex<HashMap<SocketAddr, Record>>,
    inserts: AtomicU32,
    rx: Mutex<Receiver<Received>>,
    stop: Arc<AtomicBool>,
    readers: Mutex<Vec<thread::JoinHandle<()>>>,
}

impl Server {
    /// Open the raw sockets and start their readers. At least one family must
    /// open; the reference requires both.
    pub fn open(config: &IcmpConfig) -> io::Result<Self> {
        let v4 = open_socket(true, false).ok().map(Arc::new);
        let v6 = open_socket(false, false).ok().map(Arc::new);
        if v4.is_none() && v6.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "xicmp opens neither an IPv4 nor an IPv6 socket",
            ));
        }
        let ips = config.ips.clone();
        let (tx, rx) = mpsc::channel();
        let stop = Arc::new(AtomicBool::new(false));
        let mut readers = Vec::new();
        if let Some(sock) = v4.as_ref() {
            readers.push(spawn_server_reader(
                Arc::clone(sock),
                true,
                Arc::clone(&stop),
                tx.clone(),
            ));
        }
        if let Some(sock) = v6.as_ref() {
            readers.push(spawn_server_reader(
                Arc::clone(sock),
                false,
                Arc::clone(&stop),
                tx,
            ));
        }
        Ok(Self {
            v4,
            v6,
            ips,
            records: Mutex::new(HashMap::new()),
            inserts: AtomicU32::new(0),
            rx: Mutex::new(rx),
            stop,
            readers: Mutex::new(readers),
        })
    }

    fn allowed(&self, from: SocketAddr) -> bool {
        self.ips.is_empty() || self.ips.contains(&from.ip())
    }

    fn remember(&self, received: &Received) -> Option<SocketAddr> {
        let addr = synthetic(&received.client_id);
        let now = Instant::now();
        let mut records = self.records.lock().ok()?;
        if self
            .inserts
            .fetch_add(1, Ordering::Relaxed)
            .is_multiple_of(64)
        {
            records.retain(|_, record| now.duration_since(record.last) < RECORD_TTL);
        }
        records.insert(
            addr,
            Record {
                id: received.id,
                seq: received.seq,
                from: received.from,
                last: now,
            },
        );
        Some(addr)
    }

    /// Read one payload from an allowed client, recording its id and address for
    /// the reply.
    pub fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let Ok(rx) = self.rx.lock() else {
            return Err(io::Error::other("xicmp reader lock poisoned"));
        };
        let deadline = Instant::now() + READ_WAIT;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::Error::from(io::ErrorKind::WouldBlock));
            }
            match rx.recv_timeout(remaining) {
                Ok(received) => {
                    if !self.allowed(received.from) {
                        continue;
                    }
                    let Some(addr) = self.remember(&received) else {
                        return Err(io::Error::other("xicmp record lock poisoned"));
                    };
                    let n = received.data.len().min(buf.len());
                    buf[..n].copy_from_slice(&received.data[..n]);
                    return Ok((n, addr));
                }
                Err(RecvTimeoutError::Timeout) => {
                    return Err(io::Error::from(io::ErrorKind::WouldBlock));
                }
                Err(RecvTimeoutError::Disconnected) => {
                    return Err(io::Error::from(io::ErrorKind::BrokenPipe));
                }
            }
        }
    }

    /// Address a payload to a synthetic client address, or drop it when nobody
    /// has sent under that id.
    pub fn send_to(&self, data: &[u8], addr: SocketAddr) -> io::Result<usize> {
        if data.len() + 8 > DATAGRAM_MAX {
            return Ok(0);
        }
        let Some((wire, from)) = self.reply(addr, data) else {
            return Ok(0);
        };
        let sock = if from.is_ipv4() {
            self.v4.as_ref()
        } else {
            self.v6.as_ref()
        };
        let Some(sock) = sock else {
            return Ok(0);
        };
        sock.send_to(&wire, from).map(|_| data.len())
    }

    fn reply(&self, addr: SocketAddr, data: &[u8]) -> Option<(Vec<u8>, SocketAddr)> {
        let mut records = self.records.lock().ok()?;
        let record = records.get_mut(&addr)?;
        record.last = Instant::now();
        let v4 = record.from.is_ipv4();
        let kind = if v4 {
            ICMP_ECHO_REPLY
        } else {
            ICMPV6_ECHO_REPLY
        };
        Some((message(kind, record.id, record.seq, data, v4), record.from))
    }

    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        if self.v4.is_some() {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        }
    }
}

impl std::fmt::Debug for Server {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Server").finish_non_exhaustive()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Ok(mut readers) = self.readers.lock() {
            for reader in readers.drain(..) {
                let _ = reader.join();
            }
        }
    }
}

fn spawn_server_reader(
    sock: Arc<UdpSocket>,
    v4: bool,
    stop: Arc<AtomicBool>,
    tx: Sender<Received>,
) -> thread::JoinHandle<()> {
    thread::Builder::new()
        .name("xicmp-server".to_owned())
        .spawn(move || {
            let mut buf = vec![0u8; DATAGRAM_MAX];
            let want = if v4 {
                ICMP_ECHO_REQUEST
            } else {
                ICMPV6_ECHO_REQUEST
            };
            loop {
                if stop.load(Ordering::Relaxed) {
                    return;
                }
                let Ok((n, from)) = sock.recv_from(&mut buf) else {
                    if stop.load(Ordering::Relaxed) {
                        return;
                    }
                    continue;
                };
                if n == 0 {
                    continue;
                }
                let msg = without_ip_header(&buf[..n], v4);
                let Some((kind, id, seq, data)) = parse(msg, v4) else {
                    continue;
                };
                if kind != want || data.len() <= 8 {
                    continue;
                }
                let mut client_id = [0u8; 8];
                client_id.copy_from_slice(&data[..8]);
                if tx
                    .send(Received {
                        data: data[8..].to_vec(),
                        client_id,
                        id,
                        seq,
                        from,
                    })
                    .is_err()
                {
                    return;
                }
            }
        })
        .expect("xicmp server reader")
}

#[cfg(unix)]
fn open_socket(v4: bool, dgram: bool) -> io::Result<UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};

    let (domain, proto, bind) = if v4 {
        (
            Domain::IPV4,
            Protocol::ICMPV4,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        )
    } else {
        (
            Domain::IPV6,
            Protocol::ICMPV6,
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        )
    };
    let ty = if dgram { Type::DGRAM } else { Type::RAW };
    let socket = Socket::new(domain, ty, Some(proto))?;
    socket.bind(&bind.into())?;
    socket.set_read_timeout(Some(READ_WAIT))?;
    socket.set_write_timeout(Some(READ_WAIT))?;
    Ok(UdpSocket::from(socket))
}

#[cfg(not(unix))]
fn open_socket(_v4: bool, _dgram: bool) -> io::Result<UdpSocket> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "xicmp needs raw ICMP sockets, which this platform does not expose",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_echo_request_matches_the_reference_layout() {
        let wire = message(ICMP_ECHO_REQUEST, 0xffff, 1, b"abcd", true);
        assert_eq!(wire[0], 8);
        assert_eq!(wire[1], 0);
        assert_eq!(&wire[4..6], &[0xff, 0xff]);
        assert_eq!(&wire[6..8], &[0, 1]);
        assert_eq!(&wire[8..], b"abcd");
        assert_eq!(checksum(&wire), 0, "the checksum covers the whole message");
    }

    #[test]
    fn the_six_echo_request_leaves_the_checksum_to_the_kernel() {
        let wire = message(ICMPV6_ECHO_REQUEST, 7, 9, b"x", false);
        assert_eq!(wire[0], 128);
        assert_eq!(&wire[2..4], &[0, 0]);
    }

    #[test]
    fn a_parsed_message_returns_its_data() {
        let wire = message(ICMP_ECHO_REPLY, 3, 4, b"payload", true);
        let (kind, id, seq, data) = parse(&wire, true).expect("parses");
        assert_eq!((kind, id, seq), (0, 3, 4));
        assert_eq!(data, b"payload");
    }

    #[test]
    fn a_corrupt_ipv4_checksum_is_dropped() {
        let mut wire = message(ICMP_ECHO_REPLY, 3, 4, b"payload", true);
        wire[8] ^= 0xff;
        assert!(parse(&wire, true).is_none());
    }

    #[test]
    fn the_ip_header_is_stripped_only_for_raw_ipv4() {
        let mut packet = vec![0x45u8; 20];
        packet.extend_from_slice(b"icmp");
        assert_eq!(without_ip_header(&packet, true), b"icmp");
        assert_eq!(without_ip_header(&packet, false), &packet[..]);
        assert_eq!(without_ip_header(&[0x45, 0], true), b"");
    }

    #[test]
    fn the_synthetic_address_is_the_clients_fd00_slot() {
        let addr = synthetic(&[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(addr.ip().to_string(), "fd00::102:304:506:708");
        assert_eq!(addr.port(), 0);
    }
}

#[cfg(test)]
mod math_order3_cost {
    fn old_checksum(bytes: &[u8]) -> u16 {
        let mut sum = 0u32;
        let (chunks, remainder) = bytes.as_chunks::<2>();
        for chunk in chunks {
            sum = sum.wrapping_add(u32::from(u16::from_be_bytes(*chunk)));
        }
        if let [last] = remainder {
            sum = sum.wrapping_add(u32::from(*last) << 8);
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    #[inline(never)]
    fn checksum_fast(bytes: &[u8], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(usize::from(super::checksum(std::hint::black_box(bytes))));
        }
        total
    }

    #[inline(never)]
    fn checksum_old(bytes: &[u8], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(usize::from(old_checksum(std::hint::black_box(bytes))));
        }
        total
    }

    #[test]
    fn the_echo_checksum_costs_the_word_width() {
        for len in 0..=512 {
            let bytes: Vec<u8> = (0..len).map(|at| (at * 31) as u8).collect();
            assert_eq!(super::checksum(&bytes), old_checksum(&bytes));
        }
        for len in [1500usize, 4096] {
            let packet: Vec<u8> = (0..len).map(|at| (at * 31) as u8).collect();
            assert_eq!(super::checksum(&packet), old_checksum(&packet));
        }
        for len in [8usize, 1024, 1500, 4096] {
            let packet = vec![0xffu8; len];
            assert_eq!(super::checksum(&packet), old_checksum(&packet));
        }
        let packet: Vec<u8> = (0..1500).map(|at| (at * 31) as u8).collect();
        assert_eq!(checksum_fast(&packet, 4), checksum_old(&packet, 4));
    }
}

#[cfg(test)]
mod math_order4_cost {
    fn old_checksum(bytes: &[u8]) -> u16 {
        let mut sum = 0u128;
        let (chunks, remainder) = bytes.as_chunks::<8>();
        for chunk in chunks {
            sum += u128::from(u64::from_be_bytes(*chunk));
        }
        let sum = (sum & 0xffff_ffff_ffff_ffff) + (sum >> 64);
        let mut sum = ((sum & 0xffff_ffff) + (sum >> 32)) as u64;
        let (pairs, last) = remainder.as_chunks::<2>();
        for pair in pairs {
            sum = sum.wrapping_add(u64::from(u16::from_be_bytes(*pair)));
        }
        if let [byte] = last {
            sum = sum.wrapping_add(u64::from(*byte) << 8);
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    fn old_frame(kind: u8, id: u16, seq: u16, v4: bool, wire: &mut [u8]) {
        wire[0] = kind;
        wire[4..6].copy_from_slice(&id.to_be_bytes());
        wire[6..8].copy_from_slice(&seq.to_be_bytes());
        if v4 {
            let sum = old_checksum(wire);
            wire[2..4].copy_from_slice(&sum.to_be_bytes());
        }
    }

    fn old_message(kind: u8, id: u16, seq: u16, body: &[u8], v4: bool) -> Vec<u8> {
        let mut out = vec![0u8; 8 + body.len()];
        out[8..].copy_from_slice(body);
        old_frame(kind, id, seq, v4, &mut out);
        out
    }

    fn old_request(tag: &[u8; 8], id: u16, seq: u16, data: &[u8], v4: bool) -> Vec<u8> {
        let kind = if v4 {
            super::ICMP_ECHO_REQUEST
        } else {
            super::ICMPV6_ECHO_REQUEST
        };
        let mut wire = vec![0u8; 16 + data.len()];
        wire[8..16].copy_from_slice(tag);
        wire[16..].copy_from_slice(data);
        old_frame(kind, id, seq, v4, &mut wire);
        wire
    }

    #[inline(never)]
    fn checksum_fast(bytes: &[u8], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(usize::from(super::checksum(std::hint::black_box(bytes))));
        }
        total
    }

    #[inline(never)]
    fn checksum_old(bytes: &[u8], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(usize::from(old_checksum(std::hint::black_box(bytes))));
        }
        total
    }

    #[inline(never)]
    fn message_fast(body: &[u8], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let out = super::message(8, 7, 9, std::hint::black_box(body), true);
            total = total
                .wrapping_add(out.len())
                .wrapping_add(usize::from(out.last().copied().unwrap_or(0)));
        }
        total
    }

    #[inline(never)]
    fn message_old(body: &[u8], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let out = old_message(8, 7, 9, std::hint::black_box(body), true);
            total = total
                .wrapping_add(out.len())
                .wrapping_add(usize::from(out.last().copied().unwrap_or(0)));
        }
        total
    }

    #[inline(never)]
    fn request_fast(tag: &[u8; 8], data: &[u8], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let wire = super::request(
                std::hint::black_box(tag),
                7,
                9,
                std::hint::black_box(data),
                true,
            );
            total = total
                .wrapping_add(wire.len())
                .wrapping_add(usize::from(wire[8]));
        }
        total
    }

    #[inline(never)]
    fn request_old(tag: &[u8; 8], data: &[u8], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let wire = old_request(
                std::hint::black_box(tag),
                7,
                9,
                std::hint::black_box(data),
                true,
            );
            total = total
                .wrapping_add(wire.len())
                .wrapping_add(usize::from(wire[8]));
        }
        total
    }

    #[inline(never)]
    fn frame_fast(rounds: usize) -> usize {
        let mut wire = vec![0u8; 1500];
        let mut total = 0usize;
        for _ in 0..rounds {
            super::frame(8, 7, 9, false, std::hint::black_box(&mut wire));
            total = total.wrapping_add(usize::from(wire[6]));
        }
        total
    }

    #[inline(never)]
    fn frame_old(rounds: usize) -> usize {
        let mut wire = vec![0u8; 1500];
        let mut total = 0usize;
        for _ in 0..rounds {
            old_frame(8, 7, 9, false, std::hint::black_box(&mut wire));
            total = total.wrapping_add(usize::from(wire[6]));
        }
        total
    }

    #[test]
    fn the_quad_checksum_matches_the_word_one() {
        for len in 0..=512 {
            let bytes: Vec<u8> = (0..len).map(|at| (at * 31) as u8).collect();
            assert_eq!(super::checksum(&bytes), old_checksum(&bytes));
        }
        for len in [1024usize, 1500, 4096] {
            let bytes: Vec<u8> = (0..len).map(|at| (at * 31) as u8).collect();
            assert_eq!(super::checksum(&bytes), old_checksum(&bytes));
            let bytes = vec![0xffu8; len];
            assert_eq!(super::checksum(&bytes), old_checksum(&bytes));
        }
        let packet: Vec<u8> = (0..1500).map(|at| (at * 31) as u8).collect();
        assert_eq!(checksum_fast(&packet, 4), checksum_old(&packet, 4));
    }

    #[test]
    fn the_zero_free_message_matches_the_filled_one() {
        for len in 0..=64 {
            let body: Vec<u8> = (0..len).map(|at| (at * 37) as u8).collect();
            assert_eq!(
                super::message(8, 7, 9, &body, true),
                old_message(8, 7, 9, &body, true)
            );
        }
        let body: Vec<u8> = (0..1400).map(|at| (at * 37) as u8).collect();
        assert_eq!(
            super::message(8, 7, 9, &body, true),
            old_message(8, 7, 9, &body, true)
        );
        assert_eq!(message_fast(&body, 4), message_old(&body, 4));
    }

    #[test]
    fn the_zero_free_request_matches_the_filled_one() {
        let tag = [0x5au8; 8];
        for len in 0..=64 {
            let data: Vec<u8> = (0..len).map(|at| (at * 41) as u8).collect();
            assert_eq!(
                super::request(&tag, 7, 9, &data, true),
                old_request(&tag, 7, 9, &data, true)
            );
        }
        let data: Vec<u8> = (0..1400).map(|at| (at * 41) as u8).collect();
        assert_eq!(
            super::request(&tag, 7, 9, &data, true),
            old_request(&tag, 7, 9, &data, true)
        );
        assert_eq!(request_fast(&tag, &data, 4), request_old(&tag, &data, 4));
    }

    #[test]
    fn the_single_store_header_matches_the_field_writes() {
        let mut fast = vec![0u8; 1500];
        let mut old = vec![0u8; 1500];
        super::frame(8, 0x1234, 0x5678, false, &mut fast);
        old_frame(8, 0x1234, 0x5678, false, &mut old);
        assert_eq!(fast, old);
        super::frame(8, 0x1234, 0x5678, true, &mut fast);
        old_frame(8, 0x1234, 0x5678, true, &mut old);
        assert_eq!(fast, old);
        assert_eq!(frame_fast(4), frame_old(4));
    }
}
