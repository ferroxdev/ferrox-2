//! The `OpenVPN` client lane: TLS control channel, key-method 2 and the data channel over the userspace stack.

use std::collections::{HashMap, VecDeque};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, SyncSender};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ferrox_core::openvpn::{
    AuthDigest, ClientHandshakeConfig, ClientHandshakeError, CompressionSettings, ControlChannel,
    ControlProtection, DATA_CHANNEL_PING, DEFAULT_DATA_CIPHERS, DataChannel, DataCipher, DataCodec,
    DataCompression, FragmentReassembler, IpPrefix, OCC_EXIT, OCC_REQUEST, Opcode, PeerId,
    PushedOptions, ServerHandshakeConfig, ServerPushConfig, SessionId, StaticKey, TlsProtocol,
    accept_server_handshake, advertised_data_ciphers, client_peer_info, exchange, occ_opcode,
    occ_reply, tls_options_string,
};
use ferrox_core::openvpn::{
    RELIABLE_INITIAL_RETRANSMISSION_TIMEOUT, RELIABLE_MAXIMUM_ACKNOWLEDGMENTS_PER_PACKET,
    RELIABLE_MAXIMUM_RETRANSMISSION_TIMEOUT,
};
use ferrox_core::tls::{
    TlsConfig, TlsError, TlsProvider, TlsServerConfig, parse_pem_certificates, parse_pem_entry,
};

use crate::conn::{Connection, Target, dial_tcp};
use crate::json::Json;
use crate::masque_h2::Wake;
use crate::proxy::{Destination, Outbound, resolve_endpoint};
use crate::wg_stack::{self, Buf, ClientFlow, FlowAcked, Packet, ToTunnel, UdpRoutes};
use crate::wireguard::DeviceConfig;

const HANDSHAKE_WINDOW: Duration = Duration::from_secs(60);
const DIAL_TIMEOUT: Duration = Duration::from_secs(10);
const TCP_FRAME_OVERHEAD: usize = 2;
const TCP_READ_CHUNK: usize = 65_536;
const TCP_WRITE_FRAMES: usize = 64;
const TUNNEL_BATCH: usize = 256;
const UDP_BATCH: usize = 128;
const OPENVPN_SEND_BUFFER: usize = 1536 * 1024;
const OPENVPN_RECV_BUFFER: usize = 2048 * 1024;
const UDP_BUFFER: usize = 65_535;
const UDP_CREDIT: usize = 344 * 1024;
const UDP_CREDIT_REFERENCE_INITIAL: usize = 64 * 1024;
const UDP_CREDIT_REFERENCE_MAX: usize = UDP_CREDIT;
const UDP_CREDIT_REFERENCE_SAMPLE: usize = 2 * 1024 * 1024;
const UDP_CREDIT_MAX: usize = 1024 * 1024;
const UDP_CREDIT_MIN: usize = 16 * 1024;
const UDP_CREDIT_STALL: Duration = Duration::from_secs(1);
const UDP_ACK_BATCH_RATE: u128 = 12_000;
const UDP_ACK_BATCH_SAMPLE: Duration = Duration::from_millis(50);
const UDP_ACK_BATCH_WINDOW: Duration = Duration::from_micros(500);
const UDP_ACK_BATCH_IDLE: Duration = Duration::from_micros(100);
const UDP_ACK_BATCH_RAW_MAX: usize = 256;
const CONTROL_PAYLOAD: usize = 1024;
const DEFAULT_PORT: u16 = 1194;
const DEFAULT_DNS: [IpAddr; 2] = [
    IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
    IpAddr::V4(Ipv4Addr::new(1, 0, 0, 1)),
];
const SERVER_TUNNEL_ADDRESS: Ipv4Addr = Ipv4Addr::new(10, 8, 0, 1);
const SERVER_CLIENT_ADDRESS: Ipv4Addr = Ipv4Addr::new(10, 8, 0, 2);
const SERVER_NETMASK: Ipv4Addr = Ipv4Addr::new(255, 255, 255, 0);

type UdpPeers = Arc<Mutex<HashMap<SocketAddr, (u64, Sender<Vec<u8>>, Option<Arc<Wake>>)>>>;
type OutboundPacket = (Vec<u8>, usize, u16, u32);

fn receive_server(
    inbound: &mpsc::Receiver<Vec<u8>>,
    timeout: Duration,
    wake: Option<&Wake>,
) -> io::Result<Option<Vec<u8>>> {
    #[cfg(any(unix, windows))]
    if let Some(wake) = wake {
        match inbound.try_recv() {
            Ok(packet) => return Ok(Some(packet)),
            Err(mpsc::TryRecvError::Empty) => {}
            Err(mpsc::TryRecvError::Disconnected) => {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
            }
        }
        let deadline = Instant::now() + timeout;
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Ok(None);
        }
        if wake.wait_socket(wake.key(), left)? == crate::masque_h2::Readiness::Timeout {
            return Ok(None);
        }
        wake.take();
        return match inbound.try_recv() {
            Ok(packet) => Ok(Some(packet)),
            Err(mpsc::TryRecvError::Empty) => Ok(None),
            Err(mpsc::TryRecvError::Disconnected) => {
                Err(io::Error::from(io::ErrorKind::UnexpectedEof))
            }
        };
    }
    if timeout.is_zero() {
        return match inbound.try_recv() {
            Ok(packet) => Ok(Some(packet)),
            Err(mpsc::TryRecvError::Empty) => Ok(None),
            Err(mpsc::TryRecvError::Disconnected) => {
                Err(io::Error::from(io::ErrorKind::UnexpectedEof))
            }
        };
    }
    match inbound.recv_timeout(timeout) {
        Ok(packet) => Ok(Some(packet)),
        Err(mpsc::RecvTimeoutError::Timeout) => Ok(None),
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            Err(io::Error::from(io::ErrorKind::UnexpectedEof))
        }
    }
}

#[derive(Clone, Debug)]
struct Remote {
    host: String,
    port: u16,
    network: String,
}

#[derive(Clone, Debug)]
struct OpenVpnClientConfig {
    remotes: Vec<Remote>,
    remote_random: bool,
    tls: Arc<TlsConfig>,
    protection_kind: ProtectionKind,
    control_key: Option<StaticKey>,
    control_direction: i8,
    control_digest: Option<AuthDigest>,
    username: String,
    password: String,
    data_ciphers: Vec<String>,
    data_fallback: String,
    compression: CompressionSettings,
    allow_compression: ferrox_core::openvpn::AllowCompression,
    auth: String,
    mtu: u32,
    fragment: u32,
    replay_window: u32,
    ping_interval: Option<Duration>,
    ping_restart: Option<Duration>,
    addresses: Vec<IpAddr>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProtectionKind {
    None,
    Auth,
    Crypt,
}

#[derive(Clone, Copy, Debug)]
struct ControlWrap {
    kind: ProtectionKind,
    key: Option<StaticKey>,
    direction: i8,
    digest: Option<AuthDigest>,
}

impl ControlWrap {
    const NONE: Self = Self {
        kind: ProtectionKind::None,
        key: None,
        direction: -1,
        digest: None,
    };
}

#[derive(Debug)]
struct RawQueues {
    outbound: VecDeque<(Vec<u8>, usize, u16, u32)>,
    inbound: VecDeque<Vec<u8>>,
}

#[derive(Clone, Copy, Debug)]
struct FlowCredit {
    available: usize,
    window: usize,
    ssthresh: usize,
    last_progress: Instant,
}

fn unsent_bytes(high: u32, sequence: u32, weight: usize) -> usize {
    let covered = high.wrapping_sub(sequence);
    if covered > u32::MAX / 2 {
        return weight;
    }
    weight.saturating_sub(covered as usize)
}

fn check_frame(packet: &[u8]) -> io::Result<()> {
    u16::try_from(packet.len())
        .map(|_| ())
        .map_err(|_| io::Error::other("openvpn TCP frame is longer than 65535 bytes"))
}

fn tcp_data(packet: &[u8]) -> Option<(u16, u32, usize)> {
    let (header, protocol, total) = match packet.first().map(|first| first >> 4) {
        Some(4) if packet.len() >= 20 => {
            let header = usize::from(packet[0] & 0x0f) * 4;
            let total = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
            (header, packet[9], total)
        }
        Some(6) if packet.len() >= 40 => {
            let total = 40 + usize::from(u16::from_be_bytes([packet[4], packet[5]]));
            (40, packet[6], total)
        }
        _ => return None,
    };
    if header < 20 || total > packet.len() || total < header || protocol != 6 {
        return None;
    }
    let segment = &packet[header..total];
    let port = segment
        .get(..2)
        .map(|bytes| u16::from_be_bytes([bytes[0], bytes[1]]))?;
    let sequence = segment
        .get(4..8)
        .map(|bytes| u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))?;
    let offset = segment.get(12).map(|byte| usize::from(byte >> 4) * 4)?;
    Some((port, sequence, segment.len().saturating_sub(offset.max(20))))
}

fn tunnel_flow(packet: &[u8], headroom: usize, identity: bool) -> (usize, u16, u32) {
    if !identity {
        return (0, 0, 0);
    }
    packet
        .get(headroom..)
        .and_then(tcp_data)
        .map_or((0, 0, 0), |(port, sequence, weight)| {
            (weight, port, sequence)
        })
}

fn flush_tcp(
    stream: &mut Connection,
    outbox: &mut VecDeque<Vec<u8>>,
    out_sent: &mut usize,
) -> io::Result<()> {
    if outbox.is_empty() {
        return Ok(());
    }
    stream.set_nonblocking(true)?;
    let result = flush_tcp_now(stream, outbox, out_sent);
    let restored = stream.set_nonblocking(false);
    result.and(restored)
}

fn flush_tcp_now(
    stream: &mut Connection,
    outbox: &mut VecDeque<Vec<u8>>,
    out_sent: &mut usize,
) -> io::Result<()> {
    while !outbox.is_empty() {
        let frames = outbox.len().min(TCP_WRITE_FRAMES);
        let mut headers = [[0u8; TCP_FRAME_OVERHEAD]; TCP_WRITE_FRAMES];
        for (at, packet) in outbox.iter().take(frames).enumerate() {
            check_frame(packet)?;
            headers[at] = u16::try_from(packet.len())
                .map_err(|_| io::Error::other("openvpn TCP frame is longer than 65535 bytes"))?
                .to_be_bytes();
        }
        let mut parts = Vec::with_capacity(frames * 2);
        for (at, packet) in outbox.iter().take(frames).enumerate() {
            let sent = if at == 0 { *out_sent } else { 0 };
            if sent < TCP_FRAME_OVERHEAD {
                parts.push(io::IoSlice::new(&headers[at][sent..]));
                parts.push(io::IoSlice::new(packet));
            } else {
                parts.push(io::IoSlice::new(&[]));
                parts.push(io::IoSlice::new(&packet[sent - TCP_FRAME_OVERHEAD..]));
            }
        }
        let result = stream.write_vectored(&parts);
        drop(parts);
        match result {
            Ok(0) => return Err(io::Error::from(io::ErrorKind::WriteZero)),
            Ok(count) => {
                let mut left = count;
                for _ in 0..frames {
                    let Some(packet) = outbox.front() else {
                        break;
                    };
                    let length = packet.len() + TCP_FRAME_OVERHEAD;
                    let sent = *out_sent;
                    let remaining = length - sent;
                    if left >= remaining {
                        left -= remaining;
                        outbox.pop_front();
                        *out_sent = 0;
                    } else {
                        *out_sent = sent + left;
                        break;
                    }
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(()),
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

#[derive(Debug)]
enum Wire {
    Udp {
        socket: UdpSocket,
        ipv6: bool,
        input: UdpInput,
        timeout: Option<Duration>,
    },
    UdpServer {
        socket: UdpSocket,
        remote: SocketAddr,
        inbound: Receiver<Vec<u8>>,
    },
    Tcp {
        stream: Connection,
        incoming: Vec<u8>,
        at: usize,
        init: usize,
        timeout: Option<Duration>,
        outbox: VecDeque<Vec<u8>>,
        out_sent: usize,
    },
}

impl Wire {
    fn connect(remote: &Remote) -> Result<(Self, SocketAddr), String> {
        let address = resolve_endpoint(&remote.host, remote.port)
            .ok_or_else(|| format!("openvpn: cannot resolve `{}:{}`", remote.host, remote.port))?;
        let network = if remote.network.is_empty() {
            "udp"
        } else {
            remote.network.as_str()
        };
        match network {
            "udp" | "udp4" | "udp6" => {
                let bind: SocketAddr = if address.is_ipv4() {
                    SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
                } else {
                    SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
                };
                if network == "udp4" && !address.is_ipv4() {
                    return Err(format!("openvpn: `{network}` cannot reach {address}"));
                }
                if network == "udp6" && !address.is_ipv6() {
                    return Err(format!("openvpn: `{network}` cannot reach {address}"));
                }
                let socket = UdpSocket::bind(bind)
                    .map_err(|error| format!("openvpn: cannot bind UDP socket: {error}"))?;
                crate::wg::widen(&socket);
                socket.connect(address).map_err(|error| {
                    format!("openvpn: cannot connect UDP socket to {address}: {error}")
                })?;
                Ok((
                    Self::Udp {
                        socket,
                        ipv6: address.is_ipv6(),
                        input: UdpInput::new(),
                        timeout: None,
                    },
                    address,
                ))
            }
            "tcp" | "tcp4" | "tcp6" => {
                if network == "tcp4" && !address.is_ipv4() {
                    return Err(format!("openvpn: `{network}` cannot reach {address}"));
                }
                if network == "tcp6" && !address.is_ipv6() {
                    return Err(format!("openvpn: `{network}` cannot reach {address}"));
                }
                let stream = dial_tcp(&address, DIAL_TIMEOUT).map_err(|error| {
                    format!("openvpn: cannot connect TCP to {address}: {error}")
                })?;
                stream
                    .set_write_timeout(Some(Duration::from_secs(10)))
                    .map_err(|error| format!("openvpn: cannot arm write timeout: {error}"))?;
                Ok((
                    Self::Tcp {
                        stream,
                        incoming: Vec::new(),
                        at: 0,
                        init: 0,
                        timeout: None,
                        outbox: VecDeque::new(),
                        out_sent: 0,
                    },
                    address,
                ))
            }
            other => Err(format!("openvpn: unsupported network `{other}`")),
        }
    }

    fn send(&mut self, packet: &[u8]) -> io::Result<()> {
        match self {
            Self::Udp { socket, .. } => {
                socket.send(packet)?;
                Ok(())
            }
            Self::UdpServer { socket, remote, .. } => {
                socket.send_to(packet, *remote)?;
                Ok(())
            }
            Self::Tcp {
                stream,
                outbox,
                out_sent,
                ..
            } => {
                check_frame(packet)?;
                outbox.push_back(packet.to_vec());
                flush_tcp(stream, outbox, out_sent)
            }
        }
    }

    fn send_batch(&mut self, packets: &mut Vec<Vec<u8>>) -> io::Result<()> {
        if packets.is_empty() {
            return Ok(());
        }
        match self {
            Self::Udp { socket, ipv6, .. } => {
                for chunk in packets.chunks(crate::wg::SEND_BATCH) {
                    crate::wg::send_batch(socket, *ipv6, None, chunk, true)?;
                }
                Ok(())
            }
            Self::UdpServer { socket, remote, .. } => {
                for chunk in packets.chunks(crate::wg::SEND_BATCH) {
                    crate::wg::send_batch(socket, remote.is_ipv6(), Some(*remote), chunk, true)?;
                }
                Ok(())
            }
            Self::Tcp {
                stream,
                outbox,
                out_sent,
                ..
            } => {
                for packet in packets.iter() {
                    check_frame(packet)?;
                }
                outbox.extend(packets.drain(..));
                flush_tcp(stream, outbox, out_sent)
            }
        }
    }

    fn flush_pending(&mut self) -> io::Result<()> {
        match self {
            Self::Tcp {
                stream,
                outbox,
                out_sent,
                ..
            } => flush_tcp(stream, outbox, out_sent),
            Self::Udp { .. } | Self::UdpServer { .. } => Ok(()),
        }
    }

    fn has_pending(&self) -> bool {
        matches!(self, Self::Tcp { outbox, .. } if !outbox.is_empty())
    }

    fn receive(&mut self, timeout: Duration, wake: Option<&Wake>) -> io::Result<Option<Vec<u8>>> {
        match self {
            Self::Udp {
                socket,
                input,
                timeout: armed,
                ..
            } => input.receive(socket, timeout, armed, wake),
            Self::UdpServer { inbound, .. } => receive_server(inbound, timeout, wake),
            Self::Tcp {
                stream,
                incoming,
                at,
                init,
                timeout: armed,
                ..
            } => {
                if wake.is_none() && !timeout.is_zero() && *armed != Some(timeout) {
                    stream.set_read_timeout(Some(timeout))?;
                    *armed = Some(timeout);
                }
                loop {
                    if let Some(packet) = extract_tcp_frame(incoming, at) {
                        return Ok(Some(packet));
                    }
                    if *at > 0 {
                        let consumed = *at;
                        incoming.drain(..consumed);
                        *at = 0;
                        *init -= consumed;
                    }
                    if timeout.is_zero() {
                        stream.set_nonblocking(true)?;
                    } else if let Some(wake) = wake
                        && !readable(stream, wake, timeout)?
                    {
                        return Ok(None);
                    }
                    let base = incoming.len();
                    let target = base + TCP_READ_CHUNK;
                    // SAFETY: `init` tracks every initialised byte below `target`, so the read fills only initialised room and truncation restores the data length.
                    unsafe { ferrox_core::read::init_room(incoming, init, target) };
                    let got = stream.read(&mut incoming[base..target]);
                    if timeout.is_zero() {
                        let _ = stream.set_nonblocking(false);
                    }
                    match got {
                        Ok(0) => {
                            incoming.truncate(base);
                            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
                        }
                        Ok(size) => incoming.truncate(base + size),
                        Err(error) if TlsError::is_timeout(&error) => {
                            incoming.truncate(base);
                            return Ok(None);
                        }
                        Err(error) => {
                            incoming.truncate(base);
                            return Err(error);
                        }
                    }
                }
            }
        }
    }

    fn try_receive(&mut self) -> Option<Vec<u8>> {
        match self {
            Self::Tcp { incoming, at, .. } => extract_tcp_frame(incoming, at),
            Self::Udp { .. } | Self::UdpServer { .. } => None,
        }
    }
}

struct UdpInput {
    pending: VecDeque<Vec<u8>>,
    #[cfg(target_os = "linux")]
    receiver: UdpReceiver,
    #[cfg(not(target_os = "linux"))]
    buffer: Box<[u8]>,
}

impl std::fmt::Debug for UdpInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UdpInput")
            .field("pending", &self.pending.len())
            .finish_non_exhaustive()
    }
}

impl UdpInput {
    fn new() -> Self {
        Self {
            pending: VecDeque::new(),
            #[cfg(target_os = "linux")]
            receiver: UdpReceiver::new(),
            #[cfg(not(target_os = "linux"))]
            buffer: vec![0u8; UDP_BUFFER].into_boxed_slice(),
        }
    }

    fn receive(
        &mut self,
        socket: &UdpSocket,
        timeout: Duration,
        armed: &mut Option<Duration>,
        wake: Option<&Wake>,
    ) -> io::Result<Option<Vec<u8>>> {
        if let Some(packet) = self.pending.pop_front() {
            return Ok(Some(packet));
        }
        #[cfg(target_os = "linux")]
        {
            let flags = if timeout.is_zero() {
                libc::MSG_DONTWAIT | libc::MSG_WAITFORONE
            } else if let Some(wake) = wake {
                if !readable(socket, wake, timeout)? {
                    return Ok(None);
                }
                libc::MSG_DONTWAIT | libc::MSG_WAITFORONE
            } else {
                if *armed != Some(timeout) {
                    socket.set_read_timeout(Some(timeout))?;
                    *armed = Some(timeout);
                }
                libc::MSG_WAITFORONE
            };
            let got = match self.receiver.recv(socket, flags, true) {
                Ok(got) => got,
                Err(error) if TlsError::is_timeout(&error) => return Ok(None),
                Err(error) => return Err(error),
            };
            for at in 0..got {
                if let Some((packet, _)) = self.receiver.packet(at) {
                    self.pending.push_back(packet);
                }
            }
            Ok(self.pending.pop_front())
        }
        #[cfg(not(target_os = "linux"))]
        {
            if timeout.is_zero() {
                socket.set_nonblocking(true)?;
                let got = socket.recv(&mut self.buffer[..]);
                let _ = socket.set_nonblocking(false);
                return match got {
                    Ok(size) => Ok(Some(self.buffer[..size].to_vec())),
                    Err(error) if TlsError::is_timeout(&error) => Ok(None),
                    Err(error) => Err(error),
                };
            }
            if let Some(wake) = wake {
                if !readable(socket, wake, timeout)? {
                    return Ok(None);
                }
                return match socket.recv(&mut self.buffer[..]) {
                    Ok(size) => Ok(Some(self.buffer[..size].to_vec())),
                    Err(error) if TlsError::is_timeout(&error) => Ok(None),
                    Err(error) => Err(error),
                };
            }
            if *armed != Some(timeout) {
                socket.set_read_timeout(Some(timeout))?;
                *armed = Some(timeout);
            }
            match socket.recv(&mut self.buffer[..]) {
                Ok(size) => Ok(Some(self.buffer[..size].to_vec())),
                Err(error) if TlsError::is_timeout(&error) => Ok(None),
                Err(error) => Err(error),
            }
        }
    }
}

#[cfg(target_os = "linux")]
struct UdpReceiver {
    slots: Vec<Vec<u8>>,
    iovecs: Vec<libc::iovec>,
    headers: Vec<libc::mmsghdr>,
    names: Vec<libc::sockaddr_storage>,
    connected: Option<bool>,
}

// SAFETY: the raw pointers only address buffers owned by this receiver.
#[cfg(target_os = "linux")]
unsafe impl Send for UdpReceiver {}

#[cfg(target_os = "linux")]
impl UdpReceiver {
    fn new() -> Self {
        Self {
            slots: (0..UDP_BATCH).map(|_| vec![0u8; UDP_BUFFER]).collect(),
            iovecs: Vec::with_capacity(UDP_BATCH),
            headers: Vec::with_capacity(UDP_BATCH),
            names: (0..UDP_BATCH)
                .map(|_| unsafe { std::mem::zeroed() })
                .collect(),
            connected: None,
        }
    }

    /// Point every cached header at its own slot and name once, so a call builds no message structures.
    fn prepare(&mut self, connected: bool) {
        let room = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        self.iovecs.clear();
        self.headers.clear();
        for slot in &mut self.slots {
            self.iovecs.push(libc::iovec {
                iov_base: slot.as_mut_ptr().cast(),
                iov_len: slot.len(),
            });
        }
        let iovecs = self.iovecs.as_mut_ptr();
        let names = self.names.as_mut_ptr();
        for at in 0..UDP_BATCH {
            // SAFETY: `iovecs`, `names` and `slots` all have `UDP_BATCH` elements and keep their backing allocations for the receiver's life.
            let (name, namelen) = if connected {
                (std::ptr::null_mut(), 0)
            } else {
                (unsafe { names.add(at).cast() }, room)
            };
            // SAFETY: header `at` names `iovecs[at]`, whose address is stable while the vector keeps its capacity.
            let iov = unsafe { iovecs.add(at) };
            self.headers.push(libc::mmsghdr {
                msg_hdr: libc::msghdr {
                    msg_name: name,
                    msg_namelen: namelen,
                    msg_iov: iov.cast(),
                    msg_iovlen: 1,
                    msg_control: std::ptr::null_mut(),
                    msg_controllen: 0,
                    msg_flags: 0,
                },
                msg_len: 0,
            });
        }
        self.connected = Some(connected);
    }

    fn recv(
        &mut self,
        socket: &UdpSocket,
        flags: libc::c_int,
        connected: bool,
    ) -> io::Result<usize> {
        use std::os::fd::AsRawFd as _;

        if self.connected != Some(connected) {
            self.prepare(connected);
        }
        if !connected {
            let room = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            for header in &mut self.headers {
                header.msg_hdr.msg_namelen = room;
            }
        }
        let got = loop {
            // SAFETY: every header names a slot, an iovec and a name in `self`, all of which outlive the call, and the kernel writes each slot only as far as the datagram it read.
            let got = unsafe {
                libc::recvmmsg(
                    socket.as_raw_fd(),
                    self.headers.as_mut_ptr(),
                    UDP_BATCH as libc::c_uint,
                    flags,
                    std::ptr::null_mut(),
                )
            };
            if got >= 0 {
                break got;
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        };
        usize::try_from(got).map_err(|_| io::Error::other("recvmmsg count"))
    }

    fn packet(&self, at: usize) -> Option<(Vec<u8>, Option<SocketAddr>)> {
        let header = self.headers.get(at)?;
        let slot = self.slots.get(at)?;
        let len = usize::try_from(header.msg_len)
            .unwrap_or_default()
            .min(slot.len());
        let remote = if header.msg_hdr.msg_namelen == 0 {
            None
        } else {
            crate::proxy::socket_addr_of(&self.names[at], header.msg_hdr.msg_namelen)
        };
        Some((slot[..len].to_vec(), remote))
    }
}

#[cfg(unix)]
fn readable<T: std::os::fd::AsRawFd>(io: &T, wake: &Wake, timeout: Duration) -> io::Result<bool> {
    let ready = wake.wait_socket(crate::proxy::wait_key(io), timeout)?;
    Ok(ready == crate::masque_h2::Readiness::Socket)
}

#[cfg(windows)]
fn readable<T: std::os::windows::io::AsRawSocket>(
    io: &T,
    wake: &Wake,
    timeout: Duration,
) -> io::Result<bool> {
    let ready = wake.wait_socket(crate::proxy::wait_key(io), timeout)?;
    Ok(ready == crate::masque_h2::Readiness::Socket)
}

#[cfg(not(any(unix, windows)))]
fn readable<T>(_io: &T, _wake: &Wake, _timeout: Duration) -> io::Result<bool> {
    Ok(false)
}

fn extract_tcp_frame(incoming: &mut [u8], at: &mut usize) -> Option<Vec<u8>> {
    let start = *at;
    if incoming.len() - start < TCP_FRAME_OVERHEAD {
        return None;
    }
    let length = usize::from(u16::from_be_bytes([incoming[start], incoming[start + 1]]));
    let end = start + TCP_FRAME_OVERHEAD + length;
    if incoming.len() < end {
        return None;
    }
    let packet = incoming[start + TCP_FRAME_OVERHEAD..end].to_vec();
    *at = end;
    Some(packet)
}

fn now_seconds() -> u32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        .try_into()
        .unwrap_or(u32::MAX)
}

struct ControlStream {
    wire: Wire,
    channel: ControlChannel,
    remote: SocketAddr,
    shared: Arc<Mutex<RawQueues>>,
    wake: Option<Arc<Wake>>,
    plain: VecDeque<u8>,
    out_tls: Vec<u8>,
    started: Instant,
    deadline: Instant,
    next_retransmit: Instant,
    retransmit_interval: Duration,
    handshaking: Arc<AtomicBool>,
    protection_overhead: usize,
    outbound_batch: Vec<Vec<u8>>,
    outbound_control: VecDeque<OutboundPacket>,
    outbound_deferred: HashMap<u16, VecDeque<OutboundPacket>>,
    outbound_ports: Vec<u16>,
    inbound_batch: Vec<Vec<u8>>,
    last_payload_out: Option<Instant>,
    last_large_inbound: Option<Instant>,
    inbound_count: u32,
    inbound_since: Instant,
    inbound_rapid: bool,
    closed: bool,
    acked: Option<FlowAcked>,
    acked_snapshot: Vec<(u16, u64)>,
    acked_seen: HashMap<u16, u64>,
    flow_credits: HashMap<u16, FlowCredit>,
    flow_seq: HashMap<u16, u32>,
    udp_credit_cap: usize,
    reference_cap: usize,
    reference_acked: usize,
    credit_hint: Arc<AtomicUsize>,
    control_idle: Option<Arc<AtomicBool>>,
    debug_last: Instant,
    debug_payload_packets: u64,
    debug_payload_bytes: u64,
    debug_control_packets: u64,
    debug_batches: u64,
    debug_recv: u64,
    debug_recv_none: u64,
    debug_recv_us: u64,
    debug_blocked: u64,
    debug_pumps: u64,
}

impl std::fmt::Debug for ControlStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ControlStream")
            .field("remote", &self.remote)
            .field("plain", &self.plain.len())
            .field("out_tls", &self.out_tls.len())
            .finish_non_exhaustive()
    }
}

impl ControlStream {
    #[allow(clippy::too_many_arguments)]
    fn new(
        wire: Wire,
        remote: SocketAddr,
        local: SessionId,
        protection: ControlProtection,
        protection_overhead: usize,
        shared: Arc<Mutex<RawQueues>>,
        handshaking: Arc<AtomicBool>,
        wake: Option<Arc<Wake>>,
        credit_hint: Arc<AtomicUsize>,
    ) -> Self {
        let started = Instant::now();
        Self {
            wire,
            channel: ControlChannel::new(local, protection),
            remote,
            shared,
            wake,
            plain: VecDeque::new(),
            out_tls: Vec::new(),
            started,
            deadline: started + HANDSHAKE_WINDOW,
            next_retransmit: started + RELIABLE_INITIAL_RETRANSMISSION_TIMEOUT,
            retransmit_interval: RELIABLE_INITIAL_RETRANSMISSION_TIMEOUT,
            handshaking,
            protection_overhead,
            outbound_batch: Vec::new(),
            outbound_control: VecDeque::new(),
            outbound_deferred: HashMap::new(),
            outbound_ports: Vec::new(),
            inbound_batch: Vec::new(),
            last_payload_out: None,
            last_large_inbound: None,
            inbound_count: 0,
            inbound_since: started,
            inbound_rapid: false,
            closed: false,
            acked: None,
            acked_snapshot: Vec::new(),
            acked_seen: HashMap::new(),
            flow_credits: HashMap::new(),
            flow_seq: HashMap::new(),
            udp_credit_cap: UDP_CREDIT,
            reference_cap: UDP_CREDIT_REFERENCE_INITIAL,
            reference_acked: 0,
            credit_hint,
            control_idle: None,
            debug_last: started,
            debug_payload_packets: 0,
            debug_payload_bytes: 0,
            debug_control_packets: 0,
            debug_batches: 0,
            debug_recv: 0,
            debug_recv_none: 0,
            debug_recv_us: 0,
            debug_blocked: 0,
            debug_pumps: 0,
        }
    }

    fn watch_control_idle(&mut self, flag: Arc<AtomicBool>) {
        self.control_idle = Some(flag);
        self.publish_control_idle();
    }

    fn publish_control_idle(&self) {
        if let Some(flag) = &self.control_idle {
            flag.store(
                self.out_tls.is_empty() && !self.channel.has_unacknowledged_control(),
                Ordering::Relaxed,
            );
        }
    }

    fn credit_cap(&self) -> usize {
        let ferrox = self
            .acked
            .as_ref()
            .is_some_and(|acked| acked.ferrox_credit.load(Ordering::Relaxed));
        if ferrox {
            self.udp_credit_cap
        } else {
            self.reference_cap
        }
    }

    fn initial_window(&self) -> usize {
        let flows = self
            .flow_credits
            .len()
            .max(self.outbound_ports.len())
            .max(1);
        (self.credit_cap() / flows).max(UDP_CREDIT_MIN)
    }

    #[allow(clippy::too_many_lines)]
    fn refresh_credit(&mut self) {
        let hint = self
            .credit_hint
            .load(Ordering::Relaxed)
            .clamp(UDP_CREDIT, UDP_CREDIT_MAX);
        if hint != self.udp_credit_cap {
            self.udp_credit_cap = hint;
            self.flow_credits.clear();
            self.acked_seen.clear();
        }
        let now = Instant::now();
        if now.duration_since(self.debug_last) >= Duration::from_millis(200) {
            let role = match &self.wire {
                Wire::Udp { .. } => "client",
                Wire::UdpServer { .. } => "server",
                Wire::Tcp { .. } => "tcp",
            };
            let (total, send_cap, queued, can_send, out, retx, polls) = self.acked.as_ref().map_or(
                (0, 0, 0, 0, 0, 0, 0),
                |acked| {
                    let total: u64 = acked
                        .totals
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .values()
                        .copied()
                        .filter(|value| *value != wg_stack::FLOW_CLOSED)
                        .sum();
                    (
                        total,
                        acked.credit_cap.load(Ordering::Relaxed),
                        acked.inner_queued.load(Ordering::Relaxed),
                        acked.inner_can_send.load(Ordering::Relaxed),
                        acked.inner_out.load(Ordering::Relaxed),
                        acked.inner_retx.load(Ordering::Relaxed),
                        acked.inner_polls.load(Ordering::Relaxed),
                    )
                },
            );
            let (min_avail, max_window) = self.flow_credits.values().fold(
                (usize::MAX, 0usize),
                |(min_a, max_w), credit| (min_a.min(credit.available), max_w.max(credit.window)),
            );
            let deferred: usize = self.outbound_deferred.values().map(VecDeque::len).sum();
            let cap = self.credit_cap();
            eprintln!(
                "openvpn-debug role={} t={:?} wire_cap={} flow_cap_send={} flows={} win={} avail={} deferred={} control={} q={} sendable={} out={} acked={} pkt={} bytes={} ctl={} batches={} recv={} none={} recvms={} blocked={} pumps={} retx={} polls={}",
                role,
                self.started.elapsed(),
                cap,
                send_cap,
                self.flow_credits.len(),
                max_window,
                if min_avail == usize::MAX { 0 } else { min_avail },
                deferred,
                self.outbound_control.len(),
                queued,
                can_send,
                out,
                total,
                self.debug_payload_packets,
                self.debug_payload_bytes,
                self.debug_control_packets,
                self.debug_batches,
                self.debug_recv,
                self.debug_recv_none,
                self.debug_recv_us / 1000,
                self.debug_blocked,
                self.debug_pumps,
                retx,
                polls,
            );
            self.debug_last = now;
            self.debug_payload_packets = 0;
            self.debug_payload_bytes = 0;
            self.debug_control_packets = 0;
            self.debug_batches = 0;
            self.debug_recv = 0;
            self.debug_recv_none = 0;
            self.debug_recv_us = 0;
            self.debug_blocked = 0;
            self.debug_pumps = 0;
        }
        let Some(acked) = self.acked.clone() else {
            return;
        };
        let ferrox = acked.ferrox_credit.load(Ordering::Relaxed);
        let mut snapshot = std::mem::take(&mut self.acked_snapshot);
        snapshot.clear();
        {
            let totals = acked
                .totals
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            snapshot.extend(totals.iter().map(|(port, total)| (*port, *total)));
        }
        let acknowledged = snapshot.iter().fold(0usize, |sum, (port, total)| {
            if *total == wg_stack::FLOW_CLOSED {
                return sum;
            }
            let seen = self.acked_seen.get(port).copied().unwrap_or(0);
            sum.saturating_add(usize::try_from(total.saturating_sub(seen)).unwrap_or(usize::MAX))
        });
        if !ferrox && acknowledged > 0 {
            self.reference_acked = self.reference_acked.saturating_add(acknowledged);
            if self.reference_acked >= UDP_CREDIT_REFERENCE_SAMPLE
                && self.reference_cap < UDP_CREDIT_REFERENCE_MAX
            {
                self.reference_cap = (self.reference_cap * 2).min(UDP_CREDIT_REFERENCE_MAX);
                self.reference_acked = 0;
            }
        }
        let cap = self.credit_cap();
        if matches!(&self.wire, Wire::Udp { .. } | Wire::UdpServer { .. }) {
            acked.credit_cap.store(cap, Ordering::Relaxed);
        }
        let per_flow = (cap / self.flow_credits.len().max(1)).max(UDP_CREDIT_MIN);
        for credit in self.flow_credits.values_mut() {
            credit.ssthresh = per_flow;
            credit.window = credit.window.min(per_flow);
            credit.available = credit.available.min(per_flow);
        }
        for (port, total) in snapshot.drain(..) {
            if total == wg_stack::FLOW_CLOSED {
                self.acked_seen.remove(&port);
                self.flow_credits.remove(&port);
                self.flow_seq.remove(&port);
                continue;
            }
            let seen = self.acked_seen.entry(port).or_insert(0);
            let delta = usize::try_from(total.saturating_sub(*seen)).unwrap_or(usize::MAX);
            *seen = total;
            if delta == 0 {
                continue;
            }
            let credit = self.flow_credits.entry(port).or_insert(FlowCredit {
                available: per_flow,
                window: per_flow,
                ssthresh: per_flow,
                last_progress: now,
            });
            credit.last_progress = now;
            let before = credit.window;
            let window = if before < credit.ssthresh {
                before.saturating_add(delta).min(per_flow)
            } else {
                let step = delta.saturating_mul(1460) / before.max(1);
                before.saturating_add(step).min(per_flow)
            };
            let growth = window.saturating_sub(before);
            credit.window = window;
            credit.available = credit
                .available
                .saturating_add(delta)
                .saturating_add(growth)
                .min(window);
        }
        self.acked_snapshot = snapshot;
        for credit in self.flow_credits.values_mut() {
            if now.duration_since(credit.last_progress) >= UDP_CREDIT_STALL {
                credit.available = per_flow;
                credit.window = per_flow;
                credit.ssthresh = per_flow;
                credit.last_progress = now;
            }
        }
    }

    fn flow_charge(&self, port: u16, sequence: u32, weight: usize) -> usize {
        let Some(high) = self.flow_seq.get(&port) else {
            return weight;
        };
        unsent_bytes(*high, sequence, weight)
    }

    fn outbound_ready(&mut self) -> bool {
        let initial = self.initial_window();
        if self.acked.is_none() {
            return !self
                .shared
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .outbound
                .is_empty();
        }
        if !self.outbound_control.is_empty() {
            return true;
        }
        for port in &self.outbound_ports {
            let Some(queue) = self.outbound_deferred.get(port) else {
                continue;
            };
            let Some(front) = queue.front() else {
                continue;
            };
            if self
                .flow_credits
                .get(&front.2)
                .map_or(initial, |credit| credit.available)
                >= self.flow_charge(front.2, front.3, front.1)
            {
                return true;
            }
            if queue
                .iter()
                .skip(1)
                .any(|item| self.flow_charge(item.2, item.3, item.1) == 0)
            {
                return true;
            }
        }
        false
    }

    fn datagram_overhead(&self) -> usize {
        if self.remote.is_ipv4() { 28 } else { 48 }
    }

    fn frame_overhead(&self, acknowledgment_count: usize) -> usize {
        let ack_count = acknowledgment_count.min(RELIABLE_MAXIMUM_ACKNOWLEDGMENTS_PER_PACKET);
        let ack_array = if ack_count == 0 {
            1
        } else {
            1 + 4 * ack_count + 8
        };
        1 + 8 + ack_array + 4 + self.protection_overhead + self.datagram_overhead()
    }

    fn maybe_retransmit(&mut self) -> io::Result<()> {
        let now = Instant::now();
        if now < self.next_retransmit {
            return Ok(());
        }
        let elapsed = self.started.elapsed();
        let packets = self.channel.packets_ready_to_send(elapsed, now_seconds());
        for packet in packets {
            self.wire.send(&packet)?;
        }
        self.next_retransmit = Instant::now() + self.retransmit_interval;
        self.retransmit_interval =
            (self.retransmit_interval * 2).min(RELIABLE_MAXIMUM_RETRANSMISSION_TIMEOUT);
        Ok(())
    }

    fn flush_outgoing(&mut self) -> io::Result<()> {
        loop {
            if self.out_tls.is_empty() {
                self.publish_control_idle();
                return Ok(());
            }
            let overhead = self.frame_overhead(self.channel.pending_acknowledgment_count());
            let payload_size = CONTROL_PAYLOAD.saturating_sub(overhead);
            if payload_size == 0 {
                self.publish_control_idle();
                return Ok(());
            }
            let size = self.out_tls.len().min(payload_size);
            let chunk = self.out_tls[..size].to_vec();
            match self
                .channel
                .send_control(Opcode::CONTROL_V1, &chunk, now_seconds())
            {
                Ok(Some(packet)) => {
                    self.out_tls.drain(..size);
                    self.wire.send(&packet)?;
                }
                Ok(None) => {
                    self.publish_control_idle();
                    return Ok(());
                }
                Err(error) => {
                    return Err(io::Error::other(format!(
                        "openvpn control channel: {error:?}"
                    )));
                }
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    fn flush_raw(&mut self) -> io::Result<()> {
        self.wire.flush_pending()?;
        let udp = matches!(&self.wire, Wire::Udp { .. } | Wire::UdpServer { .. });
        let limit = if udp { UDP_BATCH } else { usize::MAX };
        let cap = self.credit_cap();
        if udp && self.acked.is_some() {
            {
                let mut shared = self
                    .shared
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                while let Some(item) = shared.outbound.pop_front() {
                    if item.1 == 0 {
                        self.outbound_control.push_back(item);
                    } else {
                        let port = item.2;
                        let sequence = item.3;
                        if let Some(queue) = self.outbound_deferred.get_mut(&port) {
                            queue.retain(|(_, _, _, old)| *old != sequence);
                            queue.push_back(item);
                        } else {
                            self.outbound_deferred.insert(port, VecDeque::from([item]));
                            self.outbound_ports.push(port);
                        }
                    }
                }
            }
            let flows = self
                .flow_credits
                .len()
                .max(self.outbound_ports.len())
                .max(1);
            let initial = (cap / flows).max(UDP_CREDIT_MIN);
            let mut taken = 0usize;
            let mut payload = false;
            let control_limit = if udp { (limit / 3).max(1) } else { limit };
            while taken < control_limit {
                let Some((packet, _, _, _)) = self.outbound_control.pop_front() else {
                    break;
                };
                self.outbound_batch.push(packet);
                self.debug_control_packets += 1;
                taken += 1;
            }
            let mut blocked = false;
            let mut active = Vec::with_capacity(self.outbound_ports.len());
            let mut ports = std::mem::take(&mut self.outbound_ports);
            for port in ports.drain(..) {
                let mut queue = self.outbound_deferred.remove(&port).unwrap_or_default();
                while taken < limit {
                    let Some(item) = queue.pop_front() else {
                        break;
                    };
                    let (packet, weight, packet_port, sequence) = item;
                    let charge = self.flow_charge(packet_port, sequence, weight);
                    let credit = self.flow_credits.entry(packet_port).or_insert(FlowCredit {
                        available: initial,
                        window: initial,
                        ssthresh: initial,
                        last_progress: Instant::now(),
                    });
                    if charge <= credit.available {
                        credit.available -= charge;
                        if charge > 0 {
                            self.flow_seq
                                .insert(packet_port, sequence.wrapping_add(weight as u32));
                        }
                        self.outbound_batch.push(packet);
                        self.debug_payload_packets += 1;
                        self.debug_payload_bytes += weight as u64;
                        taken += 1;
                        payload = true;
                    } else {
                        let mut kept = VecDeque::from([(packet, weight, packet_port, sequence)]);
                        blocked = true;
                        while taken < limit {
                            let Some(item) = queue.pop_front() else {
                                break;
                            };
                            let (packet, weight, packet_port, sequence) = item;
                            if self.flow_charge(packet_port, sequence, weight) == 0 {
                                self.outbound_batch.push(packet);
                                self.debug_payload_packets += 1;
                                self.debug_payload_bytes += weight as u64;
                                taken += 1;
                                payload = true;
                            } else {
                                kept.push_back((packet, weight, packet_port, sequence));
                            }
                        }
                        kept.extend(queue);
                        queue = kept;
                        break;
                    }
                }
                if !queue.is_empty() {
                    self.outbound_deferred.insert(port, queue);
                    active.push(port);
                }
            }
            self.outbound_ports = active;
            while taken < limit {
                let Some((packet, _, _, _)) = self.outbound_control.pop_front() else {
                    break;
                };
                self.outbound_batch.push(packet);
                self.debug_control_packets += 1;
                taken += 1;
            }
            if payload {
                self.last_payload_out = Some(Instant::now());
            }
            if blocked {
                self.debug_blocked += 1;
            }
            if let Some(acked) = &self.acked {
                acked.credit_wait.store(blocked, Ordering::Relaxed);
            }
        } else {
            let mut shared = self
                .shared
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut taken = 0usize;
            while taken < limit {
                let Some((packet, weight, _, _)) = shared.outbound.pop_front() else {
                    break;
                };
                self.outbound_batch.push(packet);
                if weight == 0 {
                    self.debug_control_packets += 1;
                } else {
                    self.debug_payload_packets += 1;
                    self.debug_payload_bytes += weight as u64;
                }
                taken += 1;
            }
        }
        if self.outbound_batch.is_empty() {
            return Ok(());
        }
        self.debug_batches += 1;
        let result = self.wire.send_batch(&mut self.outbound_batch);
        self.outbound_batch.clear();
        self.wire.flush_pending()?;
        result
    }

    fn note_inbound(&mut self) {
        self.inbound_count = self.inbound_count.saturating_add(1);
        let elapsed = self.inbound_since.elapsed();
        if elapsed >= UDP_ACK_BATCH_SAMPLE {
            let rate = u128::from(self.inbound_count) * 1_000_000 / elapsed.as_micros().max(1);
            self.inbound_rapid = rate >= UDP_ACK_BATCH_RATE;
            self.inbound_count = 0;
            self.inbound_since = Instant::now();
        }
    }

    fn process_packet_with(&mut self, raw: Vec<u8>, acknowledge: bool) -> io::Result<()> {
        let Some(first) = raw.first().copied() else {
            return Ok(());
        };
        self.debug_recv += 1;
        let opcode = Opcode::from_byte(first);
        if matches!(opcode, Opcode::DATA_V1 | Opcode::DATA_V2) {
            if raw.len() > UDP_ACK_BATCH_RAW_MAX {
                self.last_large_inbound = Some(Instant::now());
            }
            self.inbound_batch.push(raw);
            self.note_inbound();
            return Ok(());
        }
        let now = now_seconds();
        if let Some(packet) = self.channel.decode(&raw, now)
            && self.channel.receive_control(packet)
        {
            while let Some(payload) = self.channel.next_payload() {
                self.plain.extend(payload);
            }
        }
        if acknowledge
            && self.channel.has_pending_acknowledgment()
            && let Ok(Some(ack)) = self.channel.send_ack(now)
        {
            self.wire.send(&ack)?;
        }
        self.publish_control_idle();
        Ok(())
    }

    fn pump(&mut self, timeout: Duration) -> io::Result<()> {
        self.pump_with(timeout, true)
    }

    fn pump_with(&mut self, timeout: Duration, acknowledge: bool) -> io::Result<()> {
        if self.closed {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        self.refresh_credit();
        self.maybe_retransmit()?;
        self.flush_outgoing()?;
        self.flush_raw()?;
        let timeout = if self.outbound_ready() {
            Duration::ZERO
        } else if self.wire.has_pending() {
            timeout.min(Duration::from_micros(500))
        } else {
            timeout
        };
        self.debug_pumps += 1;
        let receive_started = Instant::now();
        let received_packet = self.wire.receive(timeout, self.wake.as_deref())?;
        self.debug_recv_us += u64::try_from(receive_started.elapsed().as_micros()).unwrap_or(u64::MAX);
        if let Some(raw) = received_packet {
            self.process_packet_with(raw, acknowledge)?;
            while let Some(raw) = self.wire.try_receive() {
                self.process_packet_with(raw, acknowledge)?;
            }
            if !self.inbound_batch.is_empty()
                && self.inbound_batch.len() == 1
                && self.inbound_batch[0].len() <= UDP_ACK_BATCH_RAW_MAX
                && self.inbound_rapid
                && self
                    .last_large_inbound
                    .is_none_or(|at| at.elapsed() >= UDP_ACK_BATCH_SAMPLE)
                && acknowledge
                && matches!(&self.wire, Wire::Udp { .. })
            {
                if let Some(wake) = &self.wake {
                    wake.take();
                }
                let deadline = Instant::now() + UDP_ACK_BATCH_WINDOW;
                for _ in 1..TUNNEL_BATCH {
                    let now = Instant::now();
                    if now >= deadline {
                        break;
                    }
                    let wait = (deadline - now).min(UDP_ACK_BATCH_IDLE);
                    let Some(raw) = self.wire.receive(wait, self.wake.as_deref())? else {
                        break;
                    };
                    let large = raw.len() > UDP_ACK_BATCH_RAW_MAX;
                    self.process_packet_with(raw, acknowledge)?;
                    if large {
                        break;
                    }
                }
            }
            for _ in 1..TUNNEL_BATCH {
                let Some(raw) = self.wire.receive(Duration::ZERO, self.wake.as_deref())? else {
                    break;
                };
                self.process_packet_with(raw, acknowledge)?;
            }
            if !self.inbound_batch.is_empty() {
                let mut shared = self
                    .shared
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                shared.inbound.extend(self.inbound_batch.drain(..));
            }
            self.flush_outgoing()?;
        } else {
            self.debug_recv_none += 1;
        }
        Ok(())
    }

    fn await_hard_reset_server(&mut self) -> io::Result<()> {
        loop {
            if self.channel.session().remote_session_id().is_some() {
                let reset =
                    self.channel
                        .send_hard_reset_server(now_seconds())
                        .map_err(|error| {
                            io::Error::other(format!("openvpn server hard reset: {error:?}"))
                        })?;
                self.wire.send(&reset)?;
                return Ok(());
            }
            if Instant::now() >= self.deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "openvpn server hard reset timed out",
                ));
            }
            self.pump_with(Duration::from_millis(20), false)?;
        }
    }

    fn await_hard_reset(&mut self) -> io::Result<()> {
        let reset = self
            .channel
            .send_hard_reset_client(now_seconds())
            .map_err(|error| io::Error::other(format!("openvpn hard reset: {error:?}")))?;
        self.wire.send(&reset)?;
        loop {
            if self.channel.session().remote_session_id().is_some() {
                return Ok(());
            }
            if Instant::now() >= self.deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "openvpn hard reset timed out",
                ));
            }
            self.pump(Duration::from_millis(20))?;
        }
    }
}

impl Read for ControlStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.plain.is_empty() {
            self.pump(Duration::from_millis(1))?;
        }
        if self.plain.is_empty() {
            if self.handshaking.load(Ordering::Relaxed) {
                while self.plain.is_empty() {
                    if Instant::now() >= self.deadline {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "openvpn TLS handshake timed out",
                        ));
                    }
                    self.pump(Duration::from_millis(20))?;
                }
            } else {
                return Err(io::Error::from(io::ErrorKind::WouldBlock));
            }
        }
        let count = buf.len().min(self.plain.len());
        for slot in &mut buf[..count] {
            *slot = self.plain.pop_front().unwrap_or(0);
        }
        Ok(count)
    }
}

impl Write for ControlStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.out_tls.extend_from_slice(buf);
        self.flush_outgoing()?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.maybe_retransmit()?;
        self.flush_outgoing()?;
        self.flush_raw()?;
        Ok(())
    }
}

impl ferrox_core::tls::RecordAlignment for ControlStream {}

type Ready = Arc<(Mutex<Option<Result<Arc<Tunnel>, String>>>, Condvar)>;

struct Tunnel {
    config: Arc<DeviceConfig>,
    tun: ToTunnel,
    routes: UdpRoutes,
    stop: Arc<AtomicBool>,
    dns_servers: Vec<IpAddr>,
    packets: SyncSender<Packet>,
    wake: Option<Arc<Wake>>,
}

impl std::fmt::Debug for Tunnel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tunnel")
            .field("mtu", &self.config.mtu)
            .field("dns_servers", &self.dns_servers)
            .finish_non_exhaustive()
    }
}

/// The `OpenVPN` client endpoint, ready once the handshake and pushed configuration land.
pub(crate) struct OpenVpnOut {
    flows: Sender<ClientFlow>,
    ready: Ready,
    stop: Arc<AtomicBool>,
    wake: Option<Arc<Wake>>,
}

impl std::fmt::Debug for OpenVpnOut {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenVpnOut").finish_non_exhaustive()
    }
}

/// The field a config lacks, without starting the client thread a valid config owns.
pub(crate) fn refusal(settings: Option<&Json>) -> Option<String> {
    let Some(settings) = settings else {
        return Some("openvpn outbound has no settings".to_owned());
    };
    OpenVpnClientConfig::parse(settings)
        .err()
        .map(|reason| format!("openvpn outbound: {reason}"))
}

impl OpenVpnOut {
    pub(crate) fn new(settings: &Json) -> Result<Self, String> {
        let config = OpenVpnClientConfig::parse(settings)?;
        let (flows, flow_rx) = mpsc::channel();
        let (to_tunnel, from_tunnel) = mpsc::sync_channel::<Vec<u8>>(4096);
        let (packets_tx, packets_rx) = mpsc::sync_channel::<Packet>(4096);
        let routes: UdpRoutes = Arc::default();
        let stop = Arc::new(AtomicBool::new(false));
        let ready = Arc::new((Mutex::new(None), Condvar::new()));
        let thread_ready = Arc::clone(&ready);
        let thread_stop = Arc::clone(&stop);
        let thread_routes = Arc::clone(&routes);
        let wake = Wake::new();
        let stack_wake = Wake::new();
        let thread_tunnel: ToTunnel = match wake.as_ref() {
            Some(wake) => ToTunnel::woken(to_tunnel, Arc::clone(wake)),
            None => to_tunnel.into(),
        };
        let thread_wake = wake.clone();
        let thread_stack_wake = stack_wake.clone();
        std::thread::Builder::new()
            .name("ferrox-openvpn".to_owned())
            .spawn(move || {
                let outcome = run_client(
                    &config,
                    &from_tunnel,
                    packets_rx,
                    packets_tx,
                    flow_rx,
                    thread_tunnel,
                    thread_routes,
                    &thread_stop,
                    &thread_ready,
                    thread_wake,
                    thread_stack_wake,
                );
                if let Err(error) = &outcome {
                    eprintln!("openvpn: {error}");
                    let (lock, condvar) = &*thread_ready;
                    let mut slot = lock
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if slot.is_none() {
                        *slot = Some(Err(error.clone()));
                        condvar.notify_all();
                    }
                }
            })
            .map_err(|error| format!("openvpn: cannot start the client thread: {error}"))?;
        Ok(Self {
            flows,
            ready,
            stop,
            wake: stack_wake,
        })
    }

    fn wait_ready(&self, timeout: Duration, cancel: Option<&AtomicBool>) -> Option<Arc<Tunnel>> {
        let (lock, condvar) = &*self.ready;
        let deadline = Instant::now() + timeout;
        let mut slot = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        loop {
            if let Some(state) = slot.as_ref() {
                return state.as_ref().ok().cloned();
            }
            if cancel.is_some_and(|cancel| cancel.load(Ordering::Relaxed)) {
                return None;
            }
            let now = Instant::now();
            if now >= deadline {
                return None;
            }
            let wait = (deadline - now).min(Duration::from_millis(50));
            let (next, _) = condvar
                .wait_timeout(slot, wait)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            slot = next;
        }
    }

    fn destinations(tunnel: &Tunnel, asked: &Destination) -> Vec<SocketAddr> {
        match asked {
            Destination::Address(address) => vec![*address],
            Destination::Name(host, port) => wg_stack::resolve_over_tunnel_within(
                &tunnel.config,
                &tunnel.tun,
                &tunnel.routes,
                &tunnel.dns_servers,
                host,
                *port,
                Duration::from_secs(5),
            )
            .into_iter()
            .collect(),
        }
    }

    pub(crate) fn serve_tcp(&self, client: Connection, asked: &Destination, prefix: &[u8]) {
        let Some(tunnel) = self.wait_ready(HANDSHAKE_WINDOW + Duration::from_secs(5), None) else {
            eprintln!("openvpn: the tunnel is not ready");
            return;
        };
        let destinations = Self::destinations(&tunnel, asked);
        if destinations.is_empty() {
            eprintln!("openvpn: cannot resolve {}", asked.authority());
            return;
        }
        if self
            .flows
            .send(ClientFlow {
                client,
                destinations,
                prefix: prefix.to_vec(),
                lease: None,
                ready: None,
                cancelled: Some(Arc::clone(&tunnel.stop)),
            })
            .is_err()
        {
            eprintln!("openvpn: the userspace stack is gone");
        } else if let Some(wake) = &self.wake {
            wake.post();
        }
    }

    pub(crate) fn serve_udp(
        &self,
        relay: &UdpSocket,
        associate: Option<&Connection>,
        peer: Option<IpAddr>,
        cancel: Option<&AtomicBool>,
    ) {
        if cancel.is_some_and(|cancel| cancel.load(Ordering::Relaxed)) {
            return;
        }
        let Some(tunnel) = self.wait_ready(HANDSHAKE_WINDOW + Duration::from_secs(5), cancel)
        else {
            eprintln!("openvpn: the tunnel is not ready");
            return;
        };
        let stop = Arc::clone(&tunnel.stop);
        let cancel = cancel.unwrap_or_else(|| stop.as_ref());
        let config = Arc::clone(&tunnel.config);
        let tun = tunnel.tun.clone();
        let routes = Arc::clone(&tunnel.routes);
        let servers = tunnel.dns_servers.clone();
        let _ = wg_stack::client_udp(
            relay,
            &config,
            &tun,
            &routes,
            associate,
            peer,
            &|host, port| {
                wg_stack::resolve_over_tunnel_within(
                    &config,
                    &tun,
                    &routes,
                    &servers,
                    host,
                    port,
                    Duration::from_secs(5),
                )
                .into_iter()
                .collect()
            },
            0,
            Some(cancel),
        );
    }
}

impl Drop for OpenVpnOut {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn run_client(
    config: &OpenVpnClientConfig,
    from_tunnel: &Receiver<Vec<u8>>,
    packets: Receiver<Packet>,
    packets_tx: SyncSender<Packet>,
    flows: Receiver<ClientFlow>,
    to_tunnel: ToTunnel,
    routes: UdpRoutes,
    stop: &Arc<AtomicBool>,
    ready: &Ready,
    wake: Option<Arc<Wake>>,
    stack_wake: Option<Arc<Wake>>,
) -> Result<(), String> {
    let remote = choose_remote(config)?;
    let tcp = matches!(remote.network.as_str(), "tcp" | "tcp4" | "tcp6");
    let (wire, remote_address) = Wire::connect(remote)?;
    let local = random_session_id()?;
    let protection = control_protection(
        config.protection_kind,
        config.control_key.as_ref(),
        config.control_direction,
        config.control_digest,
        "openvpn",
    )?;
    let protection_overhead = protection_overhead(config.protection_kind, config.control_digest);
    let shared = Arc::new(Mutex::new(RawQueues {
        outbound: VecDeque::new(),
        inbound: VecDeque::new(),
    }));
    let handshaking = Arc::new(AtomicBool::new(true));
    let acked: FlowAcked = Arc::new(wg_stack::FlowAckedCounters {
        totals: Mutex::new(HashMap::new()),
        wake: wake.clone(),
        ferrox_credit: AtomicBool::new(false),
        credit_wait: AtomicBool::new(false),
        credit_cap: AtomicUsize::new(0),
        inner_queued: AtomicUsize::new(0),
        inner_can_send: AtomicUsize::new(0),
        inner_out: AtomicUsize::new(0),
        inner_retx: AtomicUsize::new(0),
        inner_polls: AtomicUsize::new(0),
    });
    let credit_hint = Arc::new(AtomicUsize::new(UDP_CREDIT));
    let mut stream = ControlStream::new(
        wire,
        remote_address,
        local,
        protection,
        protection_overhead,
        Arc::clone(&shared),
        Arc::clone(&handshaking),
        wake,
        Arc::clone(&credit_hint),
    );
    stream.acked = Some(Arc::clone(&acked));
    stream
        .await_hard_reset()
        .map_err(|error| format!("openvpn: hard reset: {error}"))?;
    let mut session = ferrox_core::tls::connect(&config.tls, stream)
        .map_err(|error| format!("openvpn: TLS setup: {error}"))?;
    session.handshake().map_err(|error| match error {
        TlsError::BadCertificate(reason) => format!("openvpn: TLS certificate refused: {reason}"),
        other => format!("openvpn: TLS handshake: {other}"),
    })?;
    let remote_session = session
        .get_ref()
        .channel
        .session()
        .remote_session_id()
        .ok_or("openvpn: server sent no session id")?;
    let advertised = advertised_data_ciphers(&config.data_ciphers);
    let request_push = true;
    let protocol = TlsProtocol::from_network(&remote.network, true);
    let options = tls_options_string(
        protocol,
        true,
        config.protection_kind == ProtectionKind::Auth,
        config.compression,
        Some(&config.data_fallback),
        Some(&config.auth),
        config.mtu,
    );
    let peer_info = client_peer_info(
        request_push,
        &advertised,
        config.mtu,
        config.allow_compression,
    );
    let resolved_remote = remote_address.ip();
    let handshake = exchange(
        &mut session,
        &ClientHandshakeConfig {
            client_session_id: &local,
            server_session_id: &remote_session,
            options_string: &options,
            username: &config.username,
            password: &config.password,
            peer_info: &peer_info,
            request_push,
            pushed_remote_host: Some(resolved_remote),
        },
    )
    .map_err(|error| match error {
        ClientHandshakeError::Io(io) => format!("openvpn: key-method-2: {io}"),
        other => format!("openvpn: {other}"),
    })?;
    handshaking.store(false, Ordering::Relaxed);
    let pushed = handshake
        .pushed
        .ok_or("openvpn: server sent no PUSH_REPLY")?;
    if let Some(directive) = pushed.errors.first() {
        return Err(format!("openvpn: pushed option refused: {directive:?}"));
    }
    if !tcp
        && let Some((_, value)) = pushed
            .setenv
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case("FERROX_UDP_CREDIT"))
        && let Ok(value) = value.parse::<usize>()
    {
        credit_hint.store(value.clamp(UDP_CREDIT, UDP_CREDIT_MAX), Ordering::Relaxed);
        acked.ferrox_credit.store(true, Ordering::Relaxed);
    }
    let cipher_name = select_cipher(config, &pushed)?;
    let cipher = DataCipher::from_name(&cipher_name).ok_or_else(|| {
        format!("openvpn: chosen data cipher `{cipher_name}` is not carried (AEAD only)")
    })?;
    let data_codec = DataCodec::new(&handshake.key_material, false, cipher, config.replay_window)
        .map_err(|error| format!("openvpn: data codec: {error}"))?;
    let peer_id = pushed.peer_id.map(|id| {
        PeerId([
            ((id >> 16) & 0xff) as u8,
            ((id >> 8) & 0xff) as u8,
            (id & 0xff) as u8,
        ])
    });
    let data = DataChannel::new(data_codec, 0, peer_id);
    let compression = DataCompression::new(config.compression);
    let ping_interval = pushed.ping_interval.or(config.ping_interval);
    let ping_restart = pushed.ping_restart.or(config.ping_restart);
    let mut fragments = (config.fragment > 0).then(FragmentReassembler::new);
    let device = build_device(config, &pushed)?;
    let dns_servers = if device.dns.is_empty() {
        DEFAULT_DNS.to_vec()
    } else {
        device.dns.clone()
    };
    let device = Arc::new(device);
    let stack_config = Arc::clone(&device);
    let stack_to_tunnel = to_tunnel.clone();
    let stack_routes = Arc::clone(&routes);
    let headroom = data.header_length();
    let thread_stack_wake = stack_wake.clone();
    std::thread::Builder::new()
        .name("ferrox-openvpn-stack".to_owned())
        .spawn(move || {
            wg_stack::client_with_buffers(
                (*stack_config).clone(),
                stack_to_tunnel,
                packets,
                flows,
                headroom,
                stack_config.mtu,
                stack_routes,
                None,
                thread_stack_wake,
                None,
                OPENVPN_SEND_BUFFER,
                OPENVPN_RECV_BUFFER,
                !tcp,
                true,
                Some(Duration::from_micros(100)),
                Some(acked),
            );
        })
        .map_err(|error| format!("openvpn: cannot start the stack thread: {error}"))?;
    let tunnel = Arc::new(Tunnel {
        config: device,
        tun: to_tunnel,
        routes,
        stop: Arc::clone(stop),
        dns_servers,
        packets: packets_tx,
        wake: stack_wake,
    });
    {
        let (lock, condvar) = &**ready;
        let mut slot = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *slot = Some(Ok(Arc::clone(&tunnel)));
        condvar.notify_all();
    }
    run_tunnel(
        &mut session,
        &shared,
        data,
        compression,
        ping_interval,
        ping_restart,
        &mut fragments,
        from_tunnel,
        &tunnel.packets,
        tunnel.wake.as_deref(),
        stop,
    )
    .map_err(|error| format!("openvpn: tunnel: {error}"))?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run_tunnel<S: Read + Write>(
    session: &mut S,
    shared: &Arc<Mutex<RawQueues>>,
    mut data: DataChannel,
    compression: DataCompression,
    ping_interval: Option<Duration>,
    ping_restart: Option<Duration>,
    fragments: &mut Option<FragmentReassembler>,
    from_tunnel: &Receiver<Vec<u8>>,
    packets: &SyncSender<Packet>,
    wake: Option<&Wake>,
    stop: &AtomicBool,
) -> io::Result<()> {
    let mut plaintext = [0u8; 512];
    let mut last_ping = Instant::now();
    let mut last_received = Instant::now();
    let mut outbound = Vec::new();
    let mut inbound = Vec::new();
    let mut pending = VecDeque::new();
    loop {
        if stop.load(Ordering::Relaxed) {
            return Ok(());
        }
        if ping_restart.is_some_and(|restart| last_received.elapsed() >= restart) {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "openvpn ping-restart expired",
            ));
        }
        drain_packets(&mut pending, packets, wake);
        let identity_compression = compression.is_identity();
        outbound.clear();
        let headroom = data.header_length();
        let mut received = false;
        for _ in 0..TUNNEL_BATCH {
            match from_tunnel.try_recv() {
                Ok(packet) => {
                    received = true;
                    let (weight, flow, sequence) =
                        tunnel_flow(&packet, headroom, identity_compression);
                    let encoded = if identity_compression {
                        data.encode_owned(packet)
                    } else {
                        let framed = compression.encode(&packet);
                        data.encode(&framed)
                    };
                    if let Some(encoded) = encoded {
                        outbound.push((encoded, weight, flow, sequence));
                    }
                }
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => return Ok(()),
            }
        }
        if received && let Some(wake) = wake {
            wake.post();
        }
        if ping_interval.is_some_and(|interval| last_ping.elapsed() >= interval) {
            if let Some(encoded) = data.encode(&DATA_CHANNEL_PING) {
                outbound.push((encoded, 0, 0, 0));
            }
            last_ping = Instant::now();
        }
        if !outbound.is_empty() {
            let mut queues = shared
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            queues.outbound.extend(outbound.drain(..));
        }
        match session.read(&mut plaintext) {
            Ok(size) if size > 0 => {
                last_received = Instant::now();
            }
            Ok(_) => {}
            Err(error) if TlsError::is_timeout(&error) => {}
            Err(error) => return Err(error),
        }
        inbound.clear();
        {
            let mut queues = shared
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            inbound.extend(queues.inbound.drain(..));
        }
        for raw in inbound.drain(..) {
            last_received = Instant::now();
            process_inbound(
                raw,
                &mut data,
                compression,
                fragments,
                &mut pending,
                shared,
                stop,
            );
            if pending.len() >= PENDING_PACKETS / 16 {
                drain_packets(&mut pending, packets, wake);
            }
            if stop.load(Ordering::Relaxed) {
                return Ok(());
            }
        }
        drain_packets(&mut pending, packets, wake);
    }
}

const PENDING_PACKETS: usize = 4096;

fn drain_packets(
    pending: &mut VecDeque<Packet>,
    packets: &SyncSender<Packet>,
    wake: Option<&Wake>,
) {
    let mut sent = false;
    while let Some(packet) = pending.pop_front() {
        match packets.try_send(packet) {
            Ok(()) => sent = true,
            Err(mpsc::TrySendError::Full(packet)) => {
                pending.push_front(packet);
                break;
            }
            Err(mpsc::TrySendError::Disconnected(_)) => {}
        }
    }
    if sent && let Some(wake) = wake {
        wake.post();
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn process_inbound(
    raw: Vec<u8>,
    data: &mut DataChannel,
    compression: DataCompression,
    fragments: &mut Option<FragmentReassembler>,
    pending: &mut VecDeque<Packet>,
    shared: &Arc<Mutex<RawQueues>>,
    stop: &AtomicBool,
) {
    let size = raw.len();
    let Some((_, mut buffer, offset)) = data.decode_owned(raw) else {
        eprintln!("openvpn-debug decode refused {size} bytes");
        return;
    };
    let identity_compression = compression.is_identity();
    if !identity_compression {
        let decoded = match compression.decode(&buffer[offset..]) {
            Ok(payload) => payload,
            Err(error) => {
                eprintln!("openvpn: compression refused an inbound packet: {error:?}");
                return;
            }
        };
        buffer = decoded;
    }
    let offset = if identity_compression { offset } else { 0 };
    if let Some(reassembler) = fragments.as_mut() {
        match reassembler.push(&buffer[offset..], now_seconds().into()) {
            Ok(Some(reassembled)) => {
                buffer = reassembled;
                let offset = 0usize;
                return finish_inbound(buffer, offset, data, pending, shared, stop);
            }
            Ok(None) => return,
            Err(error) => {
                eprintln!("openvpn: fragment refused: {error:?}");
                return;
            }
        }
    }
    finish_inbound(buffer, offset, data, pending, shared, stop);
}

fn finish_inbound(
    buffer: Vec<u8>,
    offset: usize,
    data: &mut DataChannel,
    pending: &mut VecDeque<Packet>,
    shared: &Arc<Mutex<RawQueues>>,
    stop: &AtomicBool,
) {
    let payload = &buffer[offset..];
    if payload == DATA_CHANNEL_PING {
        return;
    }
    if let Some(opcode) = occ_opcode(payload) {
        match opcode {
            OCC_REQUEST => {
                if let Some(encoded) = data.encode(&occ_reply(b"V4,dev-type tun")) {
                    let mut queues = shared
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    queues.outbound.push_back((encoded, 0, 0, 0));
                }
            }
            OCC_EXIT => stop.store(true, Ordering::Relaxed),
            _ => {}
        }
        return;
    }
    if pending.len() < PENDING_PACKETS {
        pending.push_back(Packet {
            peer: [0u8; 32],
            bytes: Buf::Vec(buffer),
            at: offset,
        });
    } else {
        eprintln!("openvpn-debug pending full");
    }
}

#[derive(Clone, Debug)]
struct OpenVpnServerConfig {
    address: SocketAddr,
    network: String,
    tls: Arc<TlsServerConfig>,
    protection_kind: ProtectionKind,
    control_key: Option<StaticKey>,
    control_direction: i8,
    control_digest: Option<AuthDigest>,
    data_ciphers: Vec<String>,
    fallback_cipher: String,
    auth: String,
    mtu: u32,
    peer_id: Option<u32>,
    replay_window: u32,
    compression: CompressionSettings,
    push: ServerPushConfig,
    users: Vec<(String, String)>,
    ghost: bool,
}

impl OpenVpnServerConfig {
    #[allow(clippy::too_many_lines)]
    fn parse(settings: &Json) -> Result<Self, String> {
        let pki = field_str(settings, "pki", "pki")
            .filter(|path| !path.is_empty())
            .ok_or("openvpn_server: pki names no directory")?;
        let listen = field_str(settings, "listen", "listen")
            .filter(|value| !value.is_empty())
            .unwrap_or("0.0.0.0");
        let ip = listen
            .parse::<IpAddr>()
            .map_err(|_| format!("openvpn_server: listen `{listen}` is not an IP"))?;
        let network = field_str(settings, "network", "network").unwrap_or("tcp");
        if !matches!(network, "tcp" | "tcp4" | "tcp6" | "udp" | "udp4" | "udp6") {
            return Err(format!(
                "openvpn_server: unsupported network `{network}` (expected tcp, tcp4, tcp6, udp, udp4 or udp6)"
            ));
        }
        if ((network == "tcp4" || network == "udp4") && !ip.is_ipv4())
            || ((network == "tcp6" || network == "udp6") && !ip.is_ipv6())
        {
            return Err(format!("openvpn_server: `{network}` cannot listen on {ip}"));
        }
        let port = field_u32(settings, "port", "port").unwrap_or(u32::from(DEFAULT_PORT));
        let port =
            u16::try_from(port).map_err(|_| "openvpn_server: port is out of range".to_owned())?;
        let sink = field_str(settings, "sink", "sink")
            .filter(|value| !value.is_empty())
            .unwrap_or("10.8.0.1")
            .parse::<Ipv4Addr>()
            .map_err(|_| "openvpn_server: sink is not an IPv4 address".to_owned())?;
        let directory = std::path::Path::new(pki);
        let read_pem = |name: &str| {
            let path = directory.join(name);
            std::fs::read(&path)
                .map_err(|error| format!("openvpn_server: {}: {error}", path.display()))
        };
        let cert_pem = read_pem("server.pem")?;
        let key_pem = read_pem("server.key")?;
        let ca_pem = read_pem("ca.pem")?;
        let cert = parse_pem_entry(&cert_pem, &key_pem)
            .map_err(|error| format!("openvpn_server: server certificate: {error}"))?;
        let client_ca = parse_pem_certificates(&ca_pem);
        if client_ca.is_empty() {
            return Err(
                "openvpn_server: client CA: tls CA file holds no CERTIFICATE block".to_owned(),
            );
        }
        let tls_options = settings.get("tls");
        if tls_options.is_some_and(|tls| !tls.is_object_like()) {
            return Err("openvpn_server: `tls` is not an object".to_owned());
        }
        let mut min_version = Some(0x0303);
        let mut max_version = None;
        let mut cipher_suites = Vec::new();
        let mut curves = Vec::new();
        if let Some(tls) = tls_options {
            if let Some(value) =
                field_str(tls, "version_min", "versionMin").filter(|value| !value.is_empty())
            {
                min_version = Some(tls_version_number(value)?);
            }
            if let Some(value) =
                field_str(tls, "version_max", "versionMax").filter(|value| !value.is_empty())
            {
                max_version = Some(tls_version_number(value)?);
            }
            if let (Some(min), Some(max)) = (min_version, max_version)
                && min > max
            {
                return Err(
                    "openvpn_server: `tls.version_min` is greater than `tls.version_max`"
                        .to_owned(),
                );
            }
            for name in tls_group_names(tls)? {
                let Some(id) = crate::config::curve_id(&name) else {
                    eprintln!("openvpn_server: unsupported TLS group `{name}`");
                    continue;
                };
                if !ferrox_core::tls::curve_supported(id, false) {
                    eprintln!("openvpn_server: TLS group `{name}` is not wired");
                    continue;
                }
                if !curves.contains(&id) {
                    curves.push(id);
                }
            }
            if let Some(list) = tls_cipher_names(tls) {
                cipher_suites = ferrox_core::tls::cipher_suites::parse(&list);
            }
        }
        let tls = Arc::new(TlsServerConfig {
            certs: vec![cert],
            client_ca: Some(client_ca.into()),
            alpn: Vec::new(),
            min_version,
            max_version,
            cipher_suites,
            curves,
            send_tickets: true,
            reject_unknown_sni: false,
            server_config_cache: Arc::default(),
            issuer: None,
            ech_server_keys: None,
            master_key_log: None,
            kernel_tx: false,
            kernel_rx: false,
        });
        let mut data_ciphers = string_list(
            settings
                .get("data_ciphers")
                .or_else(|| settings.get("dataCiphers")),
        );
        if data_ciphers.is_empty() {
            data_ciphers = DEFAULT_DATA_CIPHERS
                .iter()
                .map(|cipher| (*cipher).to_owned())
                .collect();
        }
        let fallback_cipher = field_str(settings, "fallback_cipher", "fallbackCipher")
            .filter(|value| !value.is_empty())
            .unwrap_or("AES-256-GCM")
            .to_owned();
        let auth = field_str(settings, "auth", "auth")
            .filter(|value| !value.is_empty())
            .unwrap_or("SHA256")
            .to_owned();
        let wrap = match tls_options {
            Some(tls) => parse_control_wrap(tls, &auth, true, "openvpn_server")?,
            None => ControlWrap::NONE,
        };
        let mtu = field_u32(settings, "mtu", "mtu").unwrap_or(1500);
        let peer_id = match field_u32(settings, "peer_id", "peerId") {
            Some(id) if id <= 0xFF_FFFF => Some(id),
            Some(_) => return Err("openvpn_server: peer_id is out of range".to_owned()),
            None => None,
        };
        let replay_window = field_u32(settings, "replay_window", "replayWindow").unwrap_or(0);
        let compression = CompressionSettings::resolve(
            field_str(settings, "compression", "compression").unwrap_or(""),
            field_str(settings, "compression_lzo", "compressionLzo").unwrap_or(""),
        )
        .map_err(|error| format!("openvpn_server: compression: {error:?}"))?;
        let push_options = settings.get("push").filter(|push| push.is_object_like());
        let push_field = |snake: &str, camel: &str| {
            push_options
                .and_then(|push| field_str(push, snake, camel))
                .or_else(|| field_str(settings, snake, camel))
        };
        let push_list = |snake: &str, camel: &str| {
            string_list(
                push_options
                    .and_then(|push| push.get(snake).or_else(|| push.get(camel)))
                    .or_else(|| settings.get(snake).or_else(|| settings.get(camel))),
            )
        };
        let routes6 = push_list("routes6", "routes6")
            .into_iter()
            .filter_map(|route| {
                let (destination, prefix) = route.split_once('/')?;
                Some((destination.to_owned(), prefix.to_owned()))
            })
            .collect();
        let push = ServerPushConfig {
            topology: Some(
                push_field("topology", "topology")
                    .filter(|value| !value.is_empty())
                    .map_or_else(|| "subnet".to_owned(), str::to_owned),
            ),
            ifconfig: Some(format!("{SERVER_CLIENT_ADDRESS} {SERVER_NETMASK}")),
            route_gateway: Some(SERVER_TUNNEL_ADDRESS.to_string()),
            routes: vec![(sink.to_string(), "255.255.255.255".to_owned())],
            ping: Some(10),
            ping_restart: Some(60),
            setenv: if network.starts_with("udp") {
                vec![("FERROX_UDP_CREDIT".to_owned(), UDP_CREDIT_MAX.to_string())]
            } else {
                Vec::new()
            },
            dns: push_list("dns", "dns"),
            dns6: push_list("dns6", "dns6"),
            ifconfig6: push_field("ifconfig_ipv6", "ifconfigIpv6")
                .filter(|value| !value.is_empty())
                .map(str::to_owned),
            route_gateway6: push_field("route_gateway_ipv6", "routeGatewayIpv6")
                .filter(|value| !value.is_empty())
                .map(str::to_owned),
            routes6,
            redirect_gateway: push_field("redirect_gateway", "redirectGateway")
                .filter(|value| !value.is_empty())
                .map(str::to_owned),
            dhcp_options: push_list("dhcp_options", "dhcpOptions"),
            block_outside_dns: push_options
                .and_then(|push| {
                    push.get("block_outside_dns")
                        .or_else(|| push.get("blockOutsideDns"))
                })
                .and_then(Json::as_bool)
                .or_else(|| {
                    settings
                        .get("block_outside_dns")
                        .or_else(|| settings.get("blockOutsideDns"))
                        .and_then(Json::as_bool)
                })
                .unwrap_or(false),
        };
        let users = parse_users(settings)?;
        let ghost = settings
            .get("ghost")
            .and_then(Json::as_bool)
            .unwrap_or(false);
        Ok(Self {
            address: SocketAddr::new(ip, port),
            network: network.to_owned(),
            tls,
            protection_kind: wrap.kind,
            control_key: wrap.key,
            control_direction: wrap.direction,
            control_digest: wrap.digest,
            data_ciphers,
            fallback_cipher,
            auth,
            mtu,
            peer_id,
            replay_window,
            compression,
            push,
            users,
            ghost,
        })
    }
}

pub(crate) fn serve_server(settings: &Json, out: Outbound, test: bool) -> Result<(), String> {
    let config = Arc::new(OpenVpnServerConfig::parse(settings)?);
    if test {
        return Ok(());
    }
    if config.network.starts_with("udp") {
        return serve_server_udp(config, out);
    }
    let address = config.address;
    let listener = crate::conn::Listener::bind(&Target::Ip(address))
        .map_err(|error| format!("openvpn_server: cannot listen on {address}: {error}"))?;
    std::thread::Builder::new()
        .name("ferrox-openvpn-server".to_owned())
        .spawn(move || {
            for accepted in listener.incoming() {
                let Ok(stream) = accepted else {
                    continue;
                };
                let config = Arc::clone(&config);
                let out = out.clone();
                let _ = std::thread::Builder::new()
                    .name("ferrox-openvpn-server-conn".to_owned())
                    .spawn(move || {
                        if let Err(error) = run_server_connection(&config, out, stream)
                            && !config.ghost
                        {
                            eprintln!("openvpn_server: {error}");
                        }
                    });
            }
        })
        .map_err(|error| format!("openvpn_server: cannot start the accept thread: {error}"))?;
    Ok(())
}

fn serve_server_udp(config: Arc<OpenVpnServerConfig>, out: Outbound) -> Result<(), String> {
    let address = config.address;
    let socket = UdpSocket::bind(address)
        .map_err(|error| format!("openvpn_server: cannot bind UDP on {address}: {error}"))?;
    crate::wg::widen(&socket);
    let socket = Arc::new(socket);
    let peers: UdpPeers = Arc::new(Mutex::new(HashMap::new()));
    std::thread::Builder::new()
        .name("ferrox-openvpn-server-udp".to_owned())
        .spawn(move || {
            let mut next_peer = 0u64;
            #[cfg(target_os = "linux")]
            {
                let mut receiver = UdpReceiver::new();
                loop {
                    match receiver.recv(&socket, libc::MSG_WAITFORONE, false) {
                        Ok(got) => {
                            for at in 0..got {
                                if let Some((packet, Some(remote))) = receiver.packet(at) {
                                    dispatch_server_udp(
                                        &socket,
                                        &peers,
                                        &mut next_peer,
                                        &config,
                                        &out,
                                        packet,
                                        remote,
                                    );
                                }
                            }
                        }
                        Err(error) if !config.ghost => {
                            eprintln!("openvpn_server: UDP receive: {error}");
                        }
                        Err(_) => {}
                    }
                }
            }
            #[cfg(not(target_os = "linux"))]
            {
                let mut buffer = vec![0u8; UDP_BUFFER];
                loop {
                    match socket.recv_from(&mut buffer) {
                        Ok((size, remote)) => dispatch_server_udp(
                            &socket,
                            &peers,
                            &mut next_peer,
                            &config,
                            &out,
                            buffer[..size].to_vec(),
                            remote,
                        ),
                        Err(error) if !config.ghost => {
                            eprintln!("openvpn_server: UDP receive: {error}");
                        }
                        Err(_) => {}
                    }
                }
            }
        })
        .map_err(|error| format!("openvpn_server: cannot start the UDP receive thread: {error}"))?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn dispatch_server_udp(
    socket: &UdpSocket,
    peers: &UdpPeers,
    next_peer: &mut u64,
    config: &Arc<OpenVpnServerConfig>,
    out: &Outbound,
    packet: Vec<u8>,
    remote: SocketAddr,
) {
    let mut map = peers
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let packet = match map.get(&remote) {
        Some((_, sender, wake)) => match sender.send(packet) {
            Ok(()) => {
                if let Some(wake) = wake {
                    wake.post();
                }
                return;
            }
            Err(mpsc::SendError(packet)) => packet,
        },
        None => packet,
    };
    let (sender, inbound) = mpsc::channel();
    let _ = sender.send(packet);
    let wake = Wake::new();
    *next_peer = (*next_peer).wrapping_add(1);
    let peer = *next_peer;
    map.insert(remote, (peer, sender.clone(), wake.clone()));
    drop(map);
    let Ok(worker_socket) = socket.try_clone() else {
        let mut map = peers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if map.get(&remote).is_some_and(|(id, _, _)| *id == peer) {
            map.remove(&remote);
        }
        return;
    };
    let config = Arc::clone(config);
    let out = out.clone();
    let worker_peers = Arc::clone(peers);
    let spawned = std::thread::Builder::new()
        .name("ferrox-openvpn-server-conn".to_owned())
        .spawn(move || {
            let wire = Wire::UdpServer {
                socket: worker_socket,
                remote,
                inbound,
            };
            if let Err(error) = run_server_wire(&config, out, wire, remote, wake.as_ref())
                && !config.ghost
            {
                eprintln!("openvpn_server: {error}");
            }
            let mut map = worker_peers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if map.get(&remote).is_some_and(|(id, _, _)| *id == peer) {
                map.remove(&remote);
            }
        });
    if spawned.is_err() {
        let mut map = peers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if map.get(&remote).is_some_and(|(id, _, _)| *id == peer) {
            map.remove(&remote);
        }
    }
}

fn run_server_connection(
    config: &OpenVpnServerConfig,
    out: Outbound,
    stream: Connection,
) -> Result<(), String> {
    let remote = stream
        .peer_addr()
        .unwrap_or_else(|_| SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
    let _ = stream.set_nodelay(true);
    stream
        .set_write_timeout(Some(DIAL_TIMEOUT))
        .map_err(|error| format!("openvpn_server: write timeout: {error}"))?;
    let wire = Wire::Tcp {
        stream,
        incoming: Vec::new(),
        at: 0,
        init: 0,
        timeout: None,
        outbox: VecDeque::new(),
        out_sent: 0,
    };
    run_server_wire(config, out, wire, remote, None)
}

#[allow(clippy::too_many_lines)]
fn run_server_wire(
    config: &OpenVpnServerConfig,
    out: Outbound,
    wire: Wire,
    remote: SocketAddr,
    wake: Option<&Arc<Wake>>,
) -> Result<(), String> {
    let local = random_session_id()?;
    let shared = Arc::new(Mutex::new(RawQueues {
        outbound: VecDeque::new(),
        inbound: VecDeque::new(),
    }));
    let handshaking = Arc::new(AtomicBool::new(true));
    let control_idle = Arc::new(AtomicBool::new(true));
    let protection = control_protection(
        config.protection_kind,
        config.control_key.as_ref(),
        config.control_direction,
        config.control_digest,
        "openvpn_server",
    )?;
    let protection_overhead = protection_overhead(config.protection_kind, config.control_digest);
    let mut control = ControlStream::new(
        wire,
        remote,
        local,
        protection,
        protection_overhead,
        Arc::clone(&shared),
        Arc::clone(&handshaking),
        wake.cloned(),
        Arc::new(AtomicUsize::new(UDP_CREDIT)),
    );
    control.watch_control_idle(Arc::clone(&control_idle));
    control
        .await_hard_reset_server()
        .map_err(|error| format!("openvpn_server: hard reset: {error}"))?;
    let client_session = control
        .channel
        .session()
        .remote_session_id()
        .ok_or("openvpn_server: the client sent no session id")?;
    let mut session = ferrox_core::tls::accept(&config.tls, control)
        .map_err(|error| format!("openvpn_server: TLS accept: {error}"))?;
    session
        .handshake()
        .map_err(|error| format!("openvpn_server: TLS handshake: {error}"))?;
    let ciphers: Vec<&str> = config.data_ciphers.iter().map(String::as_str).collect();
    let handshake = accept_server_handshake(
        &mut session,
        &ServerHandshakeConfig {
            client_session_id: &client_session,
            server_session_id: &local,
            protocol: TlsProtocol::from_network(
                match (config.network.starts_with("tcp"), config.address.is_ipv6()) {
                    (true, true) => "tcp6",
                    (true, false) => "tcp",
                    (false, true) => "udp6",
                    (false, false) => "udp",
                },
                false,
            ),
            tls_auth: config.protection_kind == ProtectionKind::Auth,
            compression: config.compression,
            data_ciphers: &ciphers,
            fallback_cipher: &config.fallback_cipher,
            auth: &config.auth,
            mtu: config.mtu,
            peer_id: config.peer_id,
            push: &config.push,
            users: &config.users,
        },
    )
    .map_err(|error| format!("openvpn_server: key method: {error}"))?;
    handshaking.store(false, Ordering::Relaxed);
    if handshake.push_pending {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut sink = [0u8; 256];
        while !control_idle.load(Ordering::Relaxed) {
            if Instant::now() >= deadline {
                return Err("openvpn_server: key method was not acknowledged".into());
            }
            match session.read(&mut sink) {
                Ok(0) => return Err("openvpn_server: client closed during key method 2".into()),
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) if error.kind() == io::ErrorKind::TimedOut => {}
                Err(error) => {
                    return Err(format!(
                        "openvpn_server: waiting for key method acknowledgement: {error}"
                    ));
                }
            }
        }
        let mut message = handshake.push_reply.into_bytes();
        message.push(0);
        session
            .write_all(&message)
            .and_then(|()| session.flush())
            .map_err(|error| format!("openvpn_server: push reply: {error}"))?;
    }
    let cipher = DataCipher::from_name(&handshake.selected_cipher).ok_or_else(|| {
        format!(
            "openvpn_server: unsupported data cipher `{}`",
            handshake.selected_cipher
        )
    })?;
    let codec = DataCodec::new(&handshake.key_material, true, cipher, config.replay_window)
        .map_err(|error| format!("openvpn_server: data codec: {error}"))?;
    let peer_id = handshake.peer_id.map(|id| {
        PeerId([
            ((id >> 16) & 0xff) as u8,
            ((id >> 8) & 0xff) as u8,
            (id & 0xff) as u8,
        ])
    });
    let data = DataChannel::new(codec, 0, peer_id);
    let compression = DataCompression::new(config.compression);
    let ping_interval = config
        .push
        .ping
        .map(|seconds| Duration::from_secs(u64::from(seconds)));
    let ping_restart = config
        .push
        .ping_restart
        .map(|seconds| Duration::from_secs(u64::from(seconds)));
    let mut fragments = None;
    let headroom = data.header_length();
    let tcp = config.network.starts_with("tcp");
    let mtu = usize::try_from(config.mtu).unwrap_or(1500);
    let datagram_overhead = if remote.is_ipv4() { 28 } else { 48 };
    let mss_mtu = if tcp {
        mtu
    } else {
        mtu.min(1492_usize.saturating_sub(datagram_overhead + headroom))
    };
    let (to_tunnel, from_tunnel) = mpsc::sync_channel::<Vec<u8>>(4096);
    let (packets, packet_rx) = mpsc::sync_channel::<Packet>(4096);
    let stop = Arc::new(AtomicBool::new(false));
    let stack_stop = Arc::clone(&stop);
    let stack_out = out;
    let device = DeviceConfig {
        secret: [0u8; 32],
        addresses: vec![IpAddr::V4(SERVER_TUNNEL_ADDRESS)],
        peers: Vec::new(),
        mtu: mss_mtu,
        reserved: [0; 3],
        is_client: Some(false),
        no_kernel_tun: true,
        large_segments: false,
        dns: Vec::new(),
    };
    let to_tunnel: ToTunnel = match wake {
        Some(wake) => ToTunnel::woken(to_tunnel, Arc::clone(wake)),
        None => to_tunnel.into(),
    };
    let stack_wake = wake.and_then(|_| Wake::new());
    let stack_turn_wake = stack_wake.clone();
    std::thread::Builder::new()
        .name("ferrox-openvpn-server-stack".to_owned())
        .spawn(move || {
            wg_stack::server(
                device,
                to_tunnel,
                packet_rx,
                stack_out,
                headroom,
                mtu,
                None,
                Some(stack_stop),
                false,
                None,
                !tcp,
                !tcp,
                false,
                None,
                stack_turn_wake,
            );
        })
        .map_err(|error| format!("openvpn_server: cannot start the stack thread: {error}"))?;
    let outcome = run_tunnel(
        &mut session,
        &shared,
        data,
        compression,
        ping_interval,
        ping_restart,
        &mut fragments,
        &from_tunnel,
        &packets,
        stack_wake.as_deref(),
        &stop,
    );
    stop.store(true, Ordering::Relaxed);
    outcome.map_err(|error| format!("openvpn_server: tunnel: {error}"))
}

impl OpenVpnClientConfig {
    #[allow(clippy::too_many_lines)]
    fn parse(settings: &Json) -> Result<Self, String> {
        let mode = field_str(settings, "mode", "mode").unwrap_or("tls");
        if mode != "tls" && mode != "static_key" {
            return Err(format!(
                "openvpn: unsupported mode: {mode} (expected \"tls\" or \"static_key\")"
            ));
        }
        if settings.get("server").and_then(Json::as_str).is_some()
            && settings
                .get("servers")
                .and_then(Json::as_arr)
                .is_some_and(|list| !list.is_empty())
        {
            return Err("openvpn: `server` is conflict with `servers`".to_owned());
        }
        let top_network = field_str(settings, "network", "network").unwrap_or("udp");
        let mut remotes = Vec::new();
        if let Some(server) = field_str(settings, "server", "server").filter(|v| !v.is_empty()) {
            let port = field_u32(settings, "server_port", "serverPort").unwrap_or(0);
            remotes.push(Remote {
                host: server.to_owned(),
                port: if port == 0 {
                    DEFAULT_PORT
                } else {
                    u16::try_from(port)
                        .map_err(|_| "openvpn: server_port is out of range".to_owned())?
                },
                network: top_network.to_owned(),
            });
        }
        if let Some(servers) = settings.get("servers").and_then(Json::as_arr) {
            for entry in servers {
                let host = field_str(entry, "server", "server")
                    .filter(|v| !v.is_empty())
                    .ok_or("openvpn: a servers entry has no server")?;
                let port = field_u32(entry, "server_port", "serverPort")
                    .or_else(|| field_u32(settings, "server_port", "serverPort"))
                    .unwrap_or(0);
                let network = field_str(entry, "network", "network").unwrap_or(top_network);
                remotes.push(Remote {
                    host: host.to_owned(),
                    port: if port == 0 {
                        DEFAULT_PORT
                    } else {
                        u16::try_from(port)
                            .map_err(|_| "openvpn: server_port is out of range".to_owned())?
                    },
                    network: network.to_owned(),
                });
            }
        }
        if remotes.is_empty() {
            return Err("openvpn: missing `server` or `servers`".to_owned());
        }
        if mode == "static_key" {
            return Err(
                "openvpn: mode `static_key` is not carried; only TLS mode is served".to_owned(),
            );
        }
        if field_str(settings, "static_key", "staticKey").is_some()
            || field_str(settings, "static_key_path", "staticKeyPath").is_some()
        {
            return Err(
                "openvpn: `static_key` and `static_key_path` are only supported in `static_key` mode"
                    .to_owned(),
            );
        }
        if field_str(settings, "key_direction", "keyDirection").is_some() {
            return Err(
                "openvpn: `key_direction` is only supported in `static_key` mode; use `tls.control_wrap.direction` for `tls_auth`"
                    .to_owned(),
            );
        }
        if field_str(settings, "cipher", "cipher").is_some() {
            return Err(
                "openvpn: `cipher` is only supported in `static_key` mode; use `data_ciphers` or `data_ciphers_fallback` in TLS mode"
                    .to_owned(),
            );
        }
        let tls_options = settings
            .get("tls")
            .ok_or("openvpn: missing `tls` options")?;
        if !tls_options.is_object_like() {
            return Err("openvpn: `tls` is not an object".to_owned());
        }
        let server_name = field_str(tls_options, "server_name", "serverName")
            .filter(|name| !name.is_empty())
            .map_or_else(|| remotes[0].host.clone(), std::borrow::ToOwned::to_owned);
        let auth = field_str(settings, "auth", "auth")
            .filter(|value| !value.is_empty())
            .unwrap_or("SHA1")
            .to_owned();
        let wrap = parse_control_wrap(tls_options, &auth, false, "openvpn")?;
        let tls = build_tls(tls_options, &server_name)?;
        let compression_text = field_str(settings, "compression", "compression").unwrap_or("");
        let compression_lzo =
            field_str(settings, "compression_lzo", "compressionLzo").unwrap_or("");
        let compression = CompressionSettings::resolve(compression_text, compression_lzo)
            .map_err(|error| format!("openvpn: compression: {error:?}"))?;
        let allow_compression = ferrox_core::openvpn::resolve_allow_compression(
            field_str(settings, "allow_compression", "allowCompression").unwrap_or(""),
            compression,
        )
        .map_err(|error| format!("openvpn: allow_compression: {error:?}"))?;
        let data_ciphers = string_list(
            settings
                .get("data_ciphers")
                .or_else(|| settings.get("dataCiphers")),
        );
        let data_fallback = field_str(settings, "data_ciphers_fallback", "dataCiphersFallback")
            .filter(|value| !value.is_empty())
            .unwrap_or("AES-256-GCM")
            .to_owned();
        let mtu = field_u32(settings, "mtu", "mtu").unwrap_or(1500);
        let fragment = field_u32(settings, "fragment", "fragment").unwrap_or(0);
        if fragment > 0
            && remotes
                .iter()
                .any(|remote| remote.network.starts_with("tcp"))
        {
            return Err("openvpn: fragment is not supported over TCP".to_owned());
        }
        let replay_window = field_u32(settings, "replay_window", "replayWindow").unwrap_or(0);
        let ping_interval = field_u32(settings, "ping_interval", "pingInterval")
            .filter(|value| *value > 0)
            .map(|value| Duration::from_secs(u64::from(value)));
        let ping_restart = field_u32(settings, "ping_restart", "pingRestart")
            .filter(|value| *value > 0)
            .map(|value| Duration::from_secs(u64::from(value)));
        let mut addresses = Vec::new();
        if let Some(value) = settings.get("address") {
            for text in string_list(Some(value)) {
                let prefix: IpPrefix = text
                    .split('/')
                    .next()
                    .and_then(|address| address.parse::<IpAddr>().ok())
                    .map(|address| IpPrefix {
                        address,
                        prefix_len: if address.is_ipv4() { 32 } else { 128 },
                    })
                    .ok_or_else(|| format!("openvpn: invalid address `{text}`"))?;
                addresses.push(prefix.address);
            }
        }
        let remote_random = settings
            .get("remote_random")
            .or_else(|| settings.get("remoteRandom"))
            .and_then(Json::as_bool)
            .unwrap_or(false);
        Ok(Self {
            remotes,
            remote_random,
            tls,
            protection_kind: wrap.kind,
            control_key: wrap.key,
            control_direction: wrap.direction,
            control_digest: wrap.digest,
            username: field_str(settings, "username", "username")
                .unwrap_or("")
                .to_owned(),
            password: field_str(settings, "password", "password")
                .unwrap_or("")
                .to_owned(),
            data_ciphers,
            data_fallback,
            compression,
            allow_compression,
            auth,
            mtu,
            fragment,
            replay_window,
            ping_interval,
            ping_restart,
            addresses,
        })
    }
}

fn control_protection(
    kind: ProtectionKind,
    key: Option<&StaticKey>,
    direction: i8,
    digest: Option<AuthDigest>,
    label: &str,
) -> Result<ControlProtection, String> {
    match kind {
        ProtectionKind::None => Ok(ControlProtection::None),
        ProtectionKind::Auth => {
            let key = key.ok_or_else(|| format!("{label}: tls-auth key is missing"))?;
            Ok(ControlProtection::from_static(
                key, direction, digest, false,
            ))
        }
        ProtectionKind::Crypt => {
            let key = key.ok_or_else(|| format!("{label}: tls-crypt key is missing"))?;
            Ok(ControlProtection::from_static(key, direction, None, true))
        }
    }
}

fn protection_overhead(kind: ProtectionKind, digest: Option<AuthDigest>) -> usize {
    match kind {
        ProtectionKind::None => 0,
        ProtectionKind::Auth => digest.map_or(AuthDigest::Sha1.size(), AuthDigest::size) + 8,
        // The reference budgets the 32-byte tag, the 8-byte id and one AES block.
        ProtectionKind::Crypt => 56,
    }
}

fn parse_control_wrap(
    tls: &Json,
    auth: &str,
    server: bool,
    label: &str,
) -> Result<ControlWrap, String> {
    let Some(wrap) = tls.get("control_wrap").or_else(|| tls.get("controlWrap")) else {
        return Ok(ControlWrap::NONE);
    };
    let kind = field_str(wrap, "type", "type").unwrap_or("");
    if kind.is_empty()
        && string_list(wrap.get("key")).is_empty()
        && field_str(wrap, "key_path", "keyPath")
            .unwrap_or("")
            .is_empty()
    {
        return Ok(ControlWrap::NONE);
    }
    let key_bytes = load_control_key(wrap, label)?;
    let key = StaticKey::parse(&key_bytes)
        .map_err(|error| format!("{label}: control_wrap key: {error}"))?;
    let direction_text = field_str(wrap, "direction", "direction").unwrap_or("");
    match kind {
        "" => Err(format!("{label}: missing control wrap type")),
        "tls_auth" => {
            let direction = match direction_text {
                "" => -1,
                "server" => 0,
                "client" => 1,
                other => {
                    return Err(format!(
                        "{label}: unsupported key direction: {other} (expected \"server\" or \"client\")"
                    ));
                }
            };
            let digest = AuthDigest::from_name(&auth.to_ascii_uppercase())
                .ok_or_else(|| format!("{label}: unsupported tls-auth auth `{auth}`"))?;
            Ok(ControlWrap {
                kind: ProtectionKind::Auth,
                key: Some(key),
                direction,
                digest: Some(digest),
            })
        }
        "tls_crypt" => {
            if !direction_text.is_empty() {
                return Err(format!(
                    "{label}: `tls.control_wrap.direction` is only supported by `tls_auth`"
                ));
            }
            Ok(ControlWrap {
                kind: ProtectionKind::Crypt,
                key: Some(key),
                direction: i8::from(!server),
                digest: None,
            })
        }
        "tls_crypt_v2" => {
            if !direction_text.is_empty() {
                return Err(format!(
                    "{label}: `tls.control_wrap.direction` is only supported by `tls_auth`"
                ));
            }
            Err(format!("{label}: `tls_crypt_v2` is not carried"))
        }
        other => Err(format!("{label}: unknown control wrap type: {other}")),
    }
}

fn load_control_key(wrap: &Json, label: &str) -> Result<Vec<u8>, String> {
    let inline = string_list(wrap.get("key"));
    if !inline.is_empty() {
        if inline.len() == 1 && inline[0].len() == 256 {
            return Ok(inline[0].as_bytes().to_vec());
        }
        return Ok(inline.join("\n").into_bytes());
    }
    let path = field_str(wrap, "key_path", "keyPath")
        .filter(|path| !path.is_empty())
        .ok_or_else(|| format!("{label}: control_wrap needs `key` or `key_path`"))?;
    std::fs::read(path)
        .map_err(|error| format!("{label}: cannot read control_wrap key `{path}`: {error}"))
}

#[allow(clippy::too_many_lines)]
fn build_tls(tls: &Json, server_name: &str) -> Result<Arc<TlsConfig>, String> {
    for (field, camel) in [
        ("remote_certificate_ku", "remoteCertificateKu"),
        ("remote_certificate_eku", "remoteCertificateEku"),
        ("certificate_profile", "certificateProfile"),
        ("ns_certificate_type", "nsCertificateType"),
        ("crl_path", "crlPath"),
    ] {
        if field_str(tls, field, camel).is_some_and(|value| !value.is_empty()) {
            return Err(format!("openvpn: `tls.{field}` is not carried"));
        }
    }
    let remote_tls = field_str(tls, "remote_certificate_tls", "remoteCertificateTls").unwrap_or("");
    if !matches!(remote_tls, "" | "server" | "client" | "none") {
        return Err(format!(
            "openvpn: invalid `tls.remote_certificate_tls`: {remote_tls}"
        ));
    }
    if !remote_tls.is_empty() && remote_tls != "server" {
        return Err(format!(
            "openvpn: `tls.remote_certificate_tls` value `{remote_tls}` is not carried"
        ));
    }
    if let Some(kind) =
        field_str(tls, "server_name_type", "serverNameType").filter(|value| !value.is_empty())
        && kind != "name"
    {
        return Err(format!(
            "openvpn: `tls.server_name_type` value `{kind}` is not carried"
        ));
    }
    let mut settings = vec![
        ("serverName", Json::Str(server_name.to_owned())),
        ("disableSystemRoot", Json::Bool(true)),
        ("fingerprint", Json::Str("unsafe".to_owned())),
    ];
    let groups = tls_group_names(tls)?;
    if !groups.is_empty() {
        settings.push(("curvePreferences", Json::Str(groups.join(","))));
    }
    if let Some(cipher_list) = tls_cipher_names(tls) {
        settings.push(("cipherSuites", Json::Str(cipher_list)));
    }
    let version_min = field_str(tls, "version_min", "versionMin")
        .filter(|value| !value.is_empty())
        .unwrap_or("1.2");
    let version_max = field_str(tls, "version_max", "versionMax")
        .filter(|value| !value.is_empty())
        .unwrap_or("1.3");
    let min = tls_version_number(version_min)?;
    let max = tls_version_number(version_max)?;
    if min > max {
        return Err("openvpn: `tls.version_min` is greater than `tls.version_max`".to_owned());
    }
    settings.push(("minVersion", Json::Str(version_min.to_owned())));
    settings.push(("maxVersion", Json::Str(version_max.to_owned())));
    let mut certificates = Vec::new();
    let ca_inline = string_list(tls.get("certificate"));
    let ca_path =
        field_str(tls, "certificate_path", "certificatePath").filter(|path| !path.is_empty());
    for pem in &ca_inline {
        certificates.push(Json::Obj(vec![(
            "certificate".to_owned(),
            Json::Str(pem.clone()),
        )]));
    }
    if let Some(path) = ca_path {
        certificates.push(Json::Obj(vec![(
            "certificateFile".to_owned(),
            Json::Str(path.to_owned()),
        )]));
    }
    let pins = string_list(
        tls.get("peer_fingerprint")
            .or_else(|| tls.get("peerFingerprint")),
    );
    if !pins.is_empty() {
        if !certificates.is_empty() {
            return Err(
                "openvpn: combining `tls.certificate` with `tls.peer_fingerprint` is not carried"
                    .to_owned(),
            );
        }
        for pin in &pins {
            let valid = pin.len() == 64
                && pin
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
            if !valid {
                return Err(format!(
                    "openvpn: `tls.peer_fingerprint` must be canonical lowercase hex: {pin}"
                ));
            }
        }
        settings.push(("pinnedPeerCertSha256", Json::Str(pins.join(","))));
    }
    if certificates.is_empty() && pins.is_empty() {
        return Err(
            "openvpn: tls mode: either certificate-authority or peer-fingerprint must be configured"
                .to_owned(),
        );
    }
    let client_cert = string_list(
        tls.get("client_certificate")
            .or_else(|| tls.get("clientCertificate")),
    );
    let client_cert_path = field_str(tls, "client_certificate_path", "clientCertificatePath")
        .filter(|path| !path.is_empty());
    let client_key = string_list(tls.get("client_key").or_else(|| tls.get("clientKey")));
    let client_key_path =
        field_str(tls, "client_key_path", "clientKeyPath").filter(|path| !path.is_empty());
    if !client_cert.is_empty()
        || client_cert_path.is_some()
        || !client_key.is_empty()
        || client_key_path.is_some()
    {
        let mut entry = vec![("usage".to_owned(), Json::Str("encipherment".to_owned()))];
        if !client_cert.is_empty() {
            entry.push(("certificate".to_owned(), Json::Str(client_cert.join("\n"))));
        } else if let Some(path) = client_cert_path {
            entry.push(("certificateFile".to_owned(), Json::Str(path.to_owned())));
        }
        if !client_key.is_empty() {
            entry.push(("key".to_owned(), Json::Str(client_key.join("\n"))));
        } else if let Some(path) = client_key_path {
            entry.push(("keyFile".to_owned(), Json::Str(path.to_owned())));
        }
        certificates.push(Json::Obj(entry));
    }
    if !certificates.is_empty() {
        settings.push(("certificates", Json::Arr(certificates)));
    }
    let synthetic = Json::Obj(vec![(
        "streamSettings".to_owned(),
        Json::Obj(vec![
            ("security".to_owned(), Json::Str("tls".to_owned())),
            (
                "tlsSettings".to_owned(),
                Json::Obj(
                    settings
                        .into_iter()
                        .map(|(key, value)| (key.to_owned(), value))
                        .collect(),
                ),
            ),
        ]),
    )]);
    let mut config = crate::config::outbound_tls(&synthetic, server_name)?;
    let inner = Arc::make_mut(&mut config);
    inner.min_version = Some(min);
    inner.max_version = Some(max);
    Ok(config)
}

fn tls_group_names(tls: &Json) -> Result<Vec<String>, String> {
    let mut groups = Vec::new();
    match tls.get("groups") {
        None => {}
        Some(Json::Str(text)) => {
            groups.extend(
                text.split([':', ','])
                    .map(str::trim)
                    .filter(|name| !name.is_empty())
                    .map(str::to_owned),
            );
        }
        Some(Json::Arr(items)) => {
            for item in items {
                let Some(text) = item.as_str() else {
                    return Err("openvpn: `tls.groups` is not a list of strings".to_owned());
                };
                let name = text.trim();
                if !name.is_empty() {
                    groups.push(name.to_owned());
                }
            }
        }
        Some(_) => return Err("openvpn: `tls.groups` is not a list of strings".to_owned()),
    }
    Ok(groups)
}

fn openssl_cipher_name(name: &str) -> Option<&'static str> {
    let name = name.trim();
    Some(match name.to_ascii_uppercase().as_str() {
        "TLS_CHACHA20_POLY1305_SHA256" | "TLS-CHACHA20-POLY1305-SHA256" => {
            "TLS_CHACHA20_POLY1305_SHA256"
        }
        "TLS_AES_128_GCM_SHA256" | "TLS-AES-128-GCM-SHA256" => "TLS_AES_128_GCM_SHA256",
        "TLS_AES_256_GCM_SHA384" | "TLS-AES-256-GCM-SHA384" => "TLS_AES_256_GCM_SHA384",
        "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256" | "ECDHE-ECDSA-AES128-GCM-SHA256" => {
            "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"
        }
        "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384" | "ECDHE-ECDSA-AES256-GCM-SHA384" => {
            "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"
        }
        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" | "ECDHE-RSA-AES128-GCM-SHA256" => {
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
        }
        "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384" | "ECDHE-RSA-AES256-GCM-SHA384" => {
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"
        }
        "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256" | "ECDHE-ECDSA-CHACHA20-POLY1305" => {
            "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"
        }
        "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256" | "ECDHE-RSA-CHACHA20-POLY1305" => {
            "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"
        }
        _ => return None,
    })
}

fn tls_cipher_names(tls: &Json) -> Option<String> {
    let mut names = Vec::new();
    for field in [
        ("cipher", "cipher"),
        ("cipher_suites", "cipherSuites"),
        ("ciphersuites", "ciphersuites"),
    ] {
        let Some(text) = field_str(tls, field.0, field.1).filter(|value| !value.is_empty()) else {
            continue;
        };
        for token in text.split(':') {
            let name = match openssl_cipher_name(token) {
                Some(name) => name.to_owned(),
                None => token.trim().to_owned(),
            };
            if !name.is_empty() {
                names.push(name);
            }
        }
    }
    (!names.is_empty()).then(|| names.join(":"))
}

fn tls_version_number(version: &str) -> Result<u16, String> {
    match version {
        "1.0" => Ok(0x0301),
        "1.1" => Ok(0x0302),
        "1.2" => Ok(0x0303),
        "1.3" => Ok(0x0304),
        other => Err(format!("openvpn: unsupported TLS version `{other}`")),
    }
}

fn choose_remote(config: &OpenVpnClientConfig) -> Result<&Remote, String> {
    if config.remotes.is_empty() {
        return Err("openvpn: no remote configured".to_owned());
    }
    if !config.remote_random || config.remotes.len() == 1 {
        return Ok(&config.remotes[0]);
    }
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes).map_err(|error| format!("openvpn: entropy: {error}"))?;
    let index = (usize::from(bytes[0]) | (usize::from(bytes[1]) << 8)) % config.remotes.len();
    Ok(&config.remotes[index])
}

fn random_session_id() -> Result<SessionId, String> {
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes).map_err(|error| format!("openvpn: entropy: {error}"))?;
    Ok(SessionId(bytes))
}

fn select_cipher(config: &OpenVpnClientConfig, pushed: &PushedOptions) -> Result<String, String> {
    let fallback = config.data_fallback.as_str();
    let selected = pushed
        .selected_cipher
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or(fallback);
    if selected.eq_ignore_ascii_case(fallback) {
        return Ok(fallback.to_owned());
    }
    let advertised = if config.data_ciphers.is_empty() {
        advertised_data_ciphers(&[])
    } else {
        advertised_data_ciphers(&config.data_ciphers)
    };
    if advertised
        .iter()
        .any(|cipher| cipher.eq_ignore_ascii_case(selected))
    {
        return Ok(selected.to_owned());
    }
    Err(format!(
        "openvpn: negotiated cipher not allowed - {selected}"
    ))
}

fn build_device(
    config: &OpenVpnClientConfig,
    pushed: &PushedOptions,
) -> Result<DeviceConfig, String> {
    let mut addresses: Vec<IpAddr> = pushed
        .local_addresses
        .iter()
        .map(|entry| entry.prefix.address)
        .collect();
    if addresses.is_empty() {
        addresses.clone_from(&config.addresses);
    }
    if addresses.is_empty() {
        return Err("openvpn: the server pushed no local address".to_owned());
    }
    addresses.sort_unstable_by_key(std::net::IpAddr::is_ipv6);
    addresses.dedup();
    let mtu = if pushed.tun_mtu > 0 {
        pushed.tun_mtu
    } else if config.mtu > 0 {
        config.mtu
    } else {
        1500
    };
    let mut dns = Vec::new();
    for line in &pushed.dns_lines {
        for token in line.split(|byte: char| byte.is_ascii_whitespace() || byte == ',') {
            if let Ok(address) = token.parse::<IpAddr>()
                && !dns.contains(&address)
            {
                dns.push(address);
            }
        }
    }
    Ok(DeviceConfig {
        secret: [0u8; 32],
        addresses,
        peers: Vec::new(),
        mtu: usize::try_from(mtu).unwrap_or(1500),
        reserved: [0; 3],
        is_client: Some(true),
        no_kernel_tun: true,
        large_segments: false,
        dns,
    })
}

fn parse_users(settings: &Json) -> Result<Vec<(String, String)>, String> {
    let Some(node) = settings.get("users").or_else(|| settings.get("auth_users")) else {
        return Ok(Vec::new());
    };
    let rows = node
        .as_arr()
        .ok_or_else(|| "openvpn_server: `users` must be a list".to_owned())?;
    let mut users = Vec::with_capacity(rows.len());
    for row in rows {
        let username = field_str(row, "username", "username")
            .filter(|value| !value.is_empty())
            .ok_or_else(|| "openvpn_server: every user needs `username`".to_owned())?;
        let password = field_str(row, "password", "password")
            .filter(|value| !value.is_empty())
            .ok_or_else(|| "openvpn_server: every user needs `password`".to_owned())?;
        users.push((username.to_owned(), password.to_owned()));
    }
    Ok(users)
}

fn field_str<'a>(object: &'a Json, snake: &str, camel: &str) -> Option<&'a str> {
    object
        .get(snake)
        .or_else(|| object.get(camel))
        .and_then(Json::as_str)
}

fn field_u32(object: &Json, snake: &str, camel: &str) -> Option<u32> {
    object
        .get(snake)
        .or_else(|| object.get(camel))
        .and_then(Json::as_u32)
}

fn string_list(value: Option<&Json>) -> Vec<String> {
    match value {
        Some(Json::Str(text)) if !text.is_empty() => vec![text.clone()],
        Some(Json::Arr(items)) => items
            .iter()
            .filter_map(Json::as_str)
            .filter(|text| !text.is_empty())
            .map(str::to_owned)
            .collect(),
        _ => Vec::new(),
    }
}

trait JsonObjectLike {
    fn is_object_like(&self) -> bool;
}

impl JsonObjectLike for Json {
    fn is_object_like(&self) -> bool {
        matches!(self, Json::Obj(_))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tls_certificate() -> String {
        rcgen::generate_simple_self_signed(vec!["vpn.test".to_owned()])
            .expect("mints")
            .cert
            .pem()
            .replace("\r\n", "\n")
            .replace('\n', "\\n")
    }

    fn tls_settings(extra: &str) -> Json {
        let text = format!(
            r#"{{"server":"vpn.test","server_port":1194,"tls":{{"certificate":"{}"{extra}}}}}"#,
            tls_certificate()
        );
        crate::json::parse(&text).expect("parses")
    }

    #[test]
    fn a_tls_client_parses_the_reference_defaults() {
        let config = OpenVpnClientConfig::parse(&tls_settings("")).expect("parses");
        assert_eq!(config.remotes.len(), 1);
        assert_eq!(config.remotes[0].host, "vpn.test");
        assert_eq!(config.remotes[0].port, 1194);
        assert_eq!(config.remotes[0].network, "udp");
        assert_eq!(config.data_fallback, "AES-256-GCM");
        assert_eq!(config.auth, "SHA1");
        assert_eq!(config.mtu, 1500);
        assert_eq!(config.protection_kind, ProtectionKind::None);
    }

    #[test]
    fn tls_client_offers_ed25519_with_the_stock_hello() {
        let config = OpenVpnClientConfig::parse(&tls_settings("")).expect("parses");
        assert_eq!(
            config.tls.fingerprint,
            Some(ferrox_core::tls::Fingerprint::stock())
        );
    }

    #[test]
    fn tls_groups_reach_the_configured_curves() {
        let config = OpenVpnClientConfig::parse(&tls_settings(
            r#","groups":"X25519MLKEM768:SecP256r1MLKEM768:MLKEM1024:MLKEM768""#,
        ))
        .expect("parses");
        assert_eq!(
            config.tls.curves.as_ref(),
            &[0x11ec, 0x11eb, 0x0202, 0x0201]
        );
    }

    #[test]
    fn the_config_refuses_an_unbuildable_tls_client() {
        let cases = [
            (
                r#"{"tls":{"certificate":"x"}}"#.to_owned(),
                "openvpn: missing `server` or `servers`",
            ),
            (
                format!(
                    r#"{{"server":"vpn.test","tls":{{"certificate":"{}"}},"cipher":"AES-128-CBC"}}"#,
                    tls_certificate()
                ),
                "openvpn: `cipher` is only supported in `static_key` mode; use `data_ciphers` or `data_ciphers_fallback` in TLS mode",
            ),
            (
                format!(
                    r#"{{"server":"vpn.test","network":"tcp","fragment":1200,"tls":{{"certificate":"{}"}}}}"#,
                    tls_certificate()
                ),
                "openvpn: fragment is not supported over TCP",
            ),
            (
                r#"{"server":"vpn.test","mode":"static_key"}"#.to_owned(),
                "openvpn: mode `static_key` is not carried; only TLS mode is served",
            ),
        ];
        for (text, expected) in cases {
            let parsed = crate::json::parse(&text).expect("parses");
            assert_eq!(
                OpenVpnClientConfig::parse(&parsed).expect_err("refused"),
                expected
            );
        }
    }

    #[test]
    fn tls_control_wrap_takes_its_auth_and_each_roles_direction() {
        let key = "a".repeat(256);
        let client_text = format!(
            r#"{{"server":"vpn.test","server_port":1194,"auth":"SHA512","tls":{{"certificate":"{}","control_wrap":{{"type":"tls_auth","key":"{key}","direction":"client"}}}}}}"#,
            tls_certificate()
        );
        let parsed = crate::json::parse(&client_text).expect("parses");
        let client = OpenVpnClientConfig::parse(&parsed).expect("parses");
        assert_eq!(client.protection_kind, ProtectionKind::Auth);
        assert_eq!(client.control_direction, 1);
        assert_eq!(client.control_digest, Some(AuthDigest::Sha512));

        let crypt = OpenVpnClientConfig::parse(&tls_settings(&format!(
            r#","control_wrap":{{"type":"tls_crypt","key":"{key}"}}"#
        )))
        .expect("parses");
        assert_eq!(crypt.protection_kind, ProtectionKind::Crypt);
        assert_eq!(crypt.control_direction, 1);
        assert_eq!(crypt.control_digest, None);
    }

    #[test]
    fn tls_server_parses_control_wrap_from_its_tls_options() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "ferrox-openvpn-server-{}-{stamp}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("creates");
        let minted =
            rcgen::generate_simple_self_signed(vec!["server.test".to_owned()]).expect("mints");
        let cert = minted.cert.pem();
        std::fs::write(dir.join("server.pem"), &cert).expect("writes");
        std::fs::write(dir.join("server.key"), minted.signing_key.serialize_pem()).expect("writes");
        std::fs::write(dir.join("ca.pem"), &cert).expect("writes");
        let key = "a".repeat(256);

        let auth_text = format!(
            r#"{{"pki":{dir:?},"port":1194,"auth":"SHA512","tls":{{"control_wrap":{{"type":"tls_auth","key":"{key}","direction":"server"}}}}}}"#
        );
        let parsed = crate::json::parse(&auth_text).expect("parses");
        let auth = OpenVpnServerConfig::parse(&parsed).expect("parses");
        assert_eq!(auth.protection_kind, ProtectionKind::Auth);
        assert_eq!(auth.control_direction, 0);
        assert_eq!(auth.control_digest, Some(AuthDigest::Sha512));

        let crypt_text = format!(
            r#"{{"pki":{dir:?},"port":1194,"tls":{{"control_wrap":{{"type":"tls_crypt","key":"{key}"}}}}}}"#
        );
        let parsed = crate::json::parse(&crypt_text).expect("parses");
        let crypt = OpenVpnServerConfig::parse(&parsed).expect("parses");
        assert_eq!(crypt.protection_kind, ProtectionKind::Crypt);
        assert_eq!(crypt.control_direction, 0);
        assert_eq!(crypt.control_digest, None);

        let bad_text = format!(
            r#"{{"pki":{dir:?},"auth":"BLAKE2","tls":{{"control_wrap":{{"type":"tls_auth","key":"{key}"}}}}}}"#
        );
        let parsed = crate::json::parse(&bad_text).expect("parses");
        assert_eq!(
            OpenVpnServerConfig::parse(&parsed).expect_err("refuses"),
            "openvpn_server: unsupported tls-auth auth `BLAKE2`"
        );
        std::fs::remove_dir_all(&dir).expect("cleans");
    }

    #[test]
    fn a_shaped_idle_read_is_a_poll_timeout() {
        assert!(TlsError::is_timeout(&io::Error::other(TlsError::Timeout)));
    }

    #[test]
    fn a_flow_window_charges_only_bytes_beyond_what_was_sent() {
        assert_eq!(unsent_bytes(1500, 1500, 1400), 1400);
        assert_eq!(unsent_bytes(1500, 2900, 1400), 1400);
        assert_eq!(unsent_bytes(1500, 100, 1400), 0);
        assert_eq!(unsent_bytes(1500, 1000, 1400), 900);
        assert_eq!(unsent_bytes(100, u32::MAX - 10, 1400), 1289);
        assert_eq!(unsent_bytes(u32::MAX - 10, 100, 1400), 1400);
    }

    #[test]
    fn a_tcp_frame_keeps_each_packet_and_waits_for_the_rest() {
        let mut incoming = vec![0, 3, b'a', b'b'];
        let mut at = 0;
        assert_eq!(extract_tcp_frame(&mut incoming, &mut at), None);
        incoming.push(b'c');
        assert_eq!(
            extract_tcp_frame(&mut incoming, &mut at),
            Some(b"abc".to_vec())
        );
        assert_eq!(at, incoming.len());
        incoming.drain(..at);
        at = 0;
        incoming.extend_from_slice(&[0, 1, b'd', 0, 1, b'e']);
        assert_eq!(
            extract_tcp_frame(&mut incoming, &mut at),
            Some(b"d".to_vec())
        );
        assert_eq!(
            extract_tcp_frame(&mut incoming, &mut at),
            Some(b"e".to_vec())
        );
        assert_eq!(at, incoming.len());
    }

    #[test]
    fn the_device_takes_the_pushed_address_mtu_and_dns() {
        let config = OpenVpnClientConfig::parse(&tls_settings("")).expect("parses");
        let pushed = PushedOptions {
            local_addresses: vec![
                ferrox_core::openvpn::PushedLocalAddress {
                    prefix: IpPrefix {
                        address: IpAddr::V4(Ipv4Addr::new(10, 8, 0, 2)),
                        prefix_len: 24,
                    },
                    peer: None,
                    raw: String::new(),
                },
                ferrox_core::openvpn::PushedLocalAddress {
                    prefix: IpPrefix {
                        address: IpAddr::V6(Ipv6Addr::LOCALHOST),
                        prefix_len: 64,
                    },
                    peer: None,
                    raw: String::new(),
                },
            ],
            tun_mtu: 1400,
            dns_lines: vec!["server 0 address 10.8.0.1".to_owned()],
            ..PushedOptions::default()
        };
        let device = build_device(&config, &pushed).expect("builds");
        assert_eq!(device.mtu, 1400);
        assert_eq!(
            device.addresses,
            [
                IpAddr::V4(Ipv4Addr::new(10, 8, 0, 2)),
                IpAddr::V6(Ipv6Addr::LOCALHOST)
            ]
        );
        assert_eq!(device.dns, [IpAddr::V4(Ipv4Addr::new(10, 8, 0, 1))]);
        assert!(device.no_kernel_tun);
        assert!(device.peers.is_empty());
    }

    #[test]
    fn a_pushed_cipher_must_be_advertised_or_the_fallback() {
        let config = OpenVpnClientConfig::parse(&tls_settings("")).expect("parses");
        let mut pushed = PushedOptions {
            selected_cipher: Some("aes-128-gcm".to_owned()),
            ..PushedOptions::default()
        };
        assert_eq!(
            select_cipher(&config, &pushed).expect("advertised"),
            "aes-128-gcm"
        );
        pushed.selected_cipher = Some("AES-256-CBC".to_owned());
        assert_eq!(
            select_cipher(&config, &pushed).expect_err("refused"),
            "openvpn: negotiated cipher not allowed - AES-256-CBC"
        );
    }
}
