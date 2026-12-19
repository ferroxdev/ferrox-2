//! The `OpenVPN` client lane: TLS control channel, key-method 2 and the data channel over the userspace stack.

use std::collections::{HashMap, VecDeque};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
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
use crate::wg_stack::{self, Buf, ClientFlow, Packet, ToTunnel, UdpRoutes};
use crate::wireguard::DeviceConfig;

const HANDSHAKE_WINDOW: Duration = Duration::from_secs(60);
const DIAL_TIMEOUT: Duration = Duration::from_secs(10);
const TCP_FRAME_OVERHEAD: usize = 2;
const TUNNEL_BATCH: usize = 256;
const UDP_BATCH: usize = 64;
const OPENVPN_SEND_BUFFER: usize = 1024 * 1024;
const UDP_BUFFER: usize = 65_535;
const CONTROL_PAYLOAD: usize = 1024;
const DEFAULT_PORT: u16 = 1194;
const DEFAULT_DNS: [IpAddr; 2] = [
    IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
    IpAddr::V4(Ipv4Addr::new(1, 0, 0, 1)),
];
const SERVER_TUNNEL_ADDRESS: Ipv4Addr = Ipv4Addr::new(10, 8, 0, 1);
const SERVER_CLIENT_ADDRESS: Ipv4Addr = Ipv4Addr::new(10, 8, 0, 2);
const SERVER_NETMASK: Ipv4Addr = Ipv4Addr::new(255, 255, 255, 0);

type UdpPeers = Arc<Mutex<HashMap<SocketAddr, (u64, Sender<Vec<u8>>)>>>;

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
    outbound: VecDeque<Vec<u8>>,
    inbound: VecDeque<Vec<u8>>,
}

#[derive(Debug)]
enum Wire {
    Udp {
        socket: UdpSocket,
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
        cursor: usize,
        chunk: Box<[u8]>,
        timeout: Option<Duration>,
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
                        cursor: 0,
                        chunk: vec![0u8; 65_536].into_boxed_slice(),
                        timeout: None,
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
            Self::Tcp { stream, .. } => {
                let length = u16::try_from(packet.len()).map_err(|_| {
                    io::Error::other("openvpn TCP frame is longer than 65535 bytes")
                })?;
                let header = length.to_be_bytes();
                let mut written = 0usize;
                while written < header.len() + packet.len() {
                    let parts = if written < header.len() {
                        [
                            io::IoSlice::new(&header[written..]),
                            io::IoSlice::new(packet),
                        ]
                    } else {
                        [
                            io::IoSlice::new(&[]),
                            io::IoSlice::new(&packet[written - header.len()..]),
                        ]
                    };
                    let count = stream.write_vectored(&parts)?;
                    if count == 0 {
                        return Err(io::Error::from(io::ErrorKind::WriteZero));
                    }
                    written += count;
                }
                stream.flush()
            }
        }
    }

    fn send_many(&mut self, packets: &[Vec<u8>]) -> io::Result<()> {
        match self {
            Self::Udp { socket, .. } => send_udp_batch(socket, None, packets),
            Self::UdpServer { socket, remote, .. } => {
                send_udp_batch(socket, Some(*remote), packets)
            }
            Self::Tcp { stream, .. } => {
                let capacity = packets
                    .iter()
                    .map(|packet| TCP_FRAME_OVERHEAD + packet.len())
                    .sum();
                let mut batch = Vec::with_capacity(capacity);
                for packet in packets {
                    let length = u16::try_from(packet.len()).map_err(|_| {
                        io::Error::other("openvpn TCP frame is longer than 65535 bytes")
                    })?;
                    batch.extend_from_slice(&length.to_be_bytes());
                    batch.extend_from_slice(packet);
                }
                stream.write_all(&batch)?;
                stream.flush()
            }
        }
    }

    fn receive(&mut self, timeout: Duration, wake: Option<&Wake>) -> io::Result<Option<Vec<u8>>> {
        match self {
            Self::Udp {
                socket,
                input,
                timeout: armed,
            } => input.receive(socket, timeout, armed, wake),
            Self::UdpServer { inbound, .. } => {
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
            Self::Tcp {
                stream,
                incoming,
                cursor,
                chunk,
                timeout: armed,
            } => {
                if wake.is_none() && *armed != Some(timeout) {
                    stream.set_read_timeout(Some(timeout))?;
                    *armed = Some(timeout);
                }
                loop {
                    if let Some(packet) = extract_tcp_frame(incoming, cursor) {
                        return Ok(Some(packet));
                    }
                    if let Some(wake) = wake
                        && !readable(stream, wake, timeout)?
                    {
                        return Ok(None);
                    }
                    match stream.read(chunk) {
                        Ok(0) => return Err(io::Error::from(io::ErrorKind::UnexpectedEof)),
                        Ok(size) => {
                            if *cursor > 0 {
                                incoming.drain(..*cursor);
                                *cursor = 0;
                            }
                            incoming.extend_from_slice(&chunk[..size]);
                        }
                        Err(error) if TlsError::is_timeout(&error) => return Ok(None),
                        Err(error) => return Err(error),
                    }
                }
            }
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
            let flags = if let Some(wake) = wake {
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
            let mut packets = Vec::with_capacity(got);
            for at in 0..got {
                if let Some((packet, _)) = self.receiver.packet(at) {
                    packets.push(packet);
                }
            }
            self.pending.extend(packets);
            Ok(self.pending.pop_front())
        }
        #[cfg(not(target_os = "linux"))]
        {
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
}

// SAFETY: the raw pointers only address buffers owned by this receiver.
#[cfg(target_os = "linux")]
unsafe impl Send for UdpReceiver {}

#[cfg(target_os = "linux")]
impl UdpReceiver {
    fn new() -> Self {
        Self {
            slots: (0..UDP_BATCH).map(|_| vec![0u8; UDP_BUFFER]).collect(),
            iovecs: (0..UDP_BATCH)
                .map(|_| libc::iovec {
                    iov_base: std::ptr::null_mut(),
                    iov_len: 0,
                })
                .collect(),
            headers: (0..UDP_BATCH)
                .map(|_| libc::mmsghdr {
                    msg_hdr: libc::msghdr {
                        msg_name: std::ptr::null_mut(),
                        msg_namelen: 0,
                        msg_iov: std::ptr::null_mut(),
                        msg_iovlen: 0,
                        msg_control: std::ptr::null_mut(),
                        msg_controllen: 0,
                        msg_flags: 0,
                    },
                    msg_len: 0,
                })
                .collect(),
            names: (0..UDP_BATCH)
                .map(|_| unsafe { std::mem::zeroed() })
                .collect(),
        }
    }

    fn recv(
        &mut self,
        socket: &UdpSocket,
        flags: libc::c_int,
        connected: bool,
    ) -> io::Result<usize> {
        use std::os::fd::AsRawFd as _;

        let room = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        for at in 0..UDP_BATCH {
            let slot = &mut self.slots[at];
            self.iovecs[at] = libc::iovec {
                iov_base: slot.as_mut_ptr().cast(),
                iov_len: slot.len(),
            };
            let (name, namelen) = if connected {
                (std::ptr::null_mut(), 0)
            } else {
                ((&raw mut self.names[at]).cast(), room)
            };
            self.headers[at] = libc::mmsghdr {
                msg_hdr: libc::msghdr {
                    msg_name: name,
                    msg_namelen: namelen,
                    msg_iov: (&raw mut self.iovecs[at]).cast(),
                    msg_iovlen: 1,
                    msg_control: std::ptr::null_mut(),
                    msg_controllen: 0,
                    msg_flags: 0,
                },
                msg_len: 0,
            };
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

#[cfg(target_os = "linux")]
fn send_udp_batch(
    socket: &UdpSocket,
    remote: Option<SocketAddr>,
    packets: &[Vec<u8>],
) -> io::Result<()> {
    use std::os::fd::AsRawFd as _;

    let (storage, name_len): (libc::sockaddr_storage, libc::socklen_t) = match remote {
        Some(remote) => crate::proxy::sockaddr_of(remote),
        None => (unsafe { std::mem::zeroed() }, 0),
    };
    let mut iovecs: [libc::iovec; UDP_BATCH] = std::array::from_fn(|_| libc::iovec {
        iov_base: std::ptr::null_mut(),
        iov_len: 0,
    });
    let mut headers: [libc::mmsghdr; UDP_BATCH] =
        std::array::from_fn(|_| unsafe { std::mem::zeroed() });
    for chunk in packets.chunks(UDP_BATCH) {
        for (at, packet) in chunk.iter().enumerate() {
            iovecs[at] = libc::iovec {
                iov_base: packet.as_ptr().cast_mut().cast(),
                iov_len: packet.len(),
            };
            headers[at] = libc::mmsghdr {
                msg_hdr: libc::msghdr {
                    msg_name: if remote.is_some() {
                        (&raw const storage).cast_mut().cast()
                    } else {
                        std::ptr::null_mut()
                    },
                    msg_namelen: name_len,
                    msg_iov: (&raw mut iovecs[at]).cast(),
                    msg_iovlen: 1,
                    msg_control: std::ptr::null_mut(),
                    msg_controllen: 0,
                    msg_flags: 0,
                },
                msg_len: 0,
            };
        }
        let mut done = 0;
        while done < chunk.len() {
            // SAFETY: every header names its own iovec and packet, and `storage` outlives the call.
            let sent = unsafe {
                libc::sendmmsg(
                    socket.as_raw_fd(),
                    headers[done..].as_mut_ptr(),
                    (chunk.len() - done) as libc::c_uint,
                    libc::MSG_NOSIGNAL,
                )
            };
            if sent < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error);
            }
            if sent == 0 {
                return Err(io::Error::from(io::ErrorKind::WriteZero));
            }
            done += usize::try_from(sent).unwrap_or(0);
        }
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn send_udp_batch(
    socket: &UdpSocket,
    remote: Option<SocketAddr>,
    packets: &[Vec<u8>],
) -> io::Result<()> {
    for packet in packets {
        match remote {
            Some(remote) => {
                socket.send_to(packet, remote)?;
            }
            None => {
                socket.send(packet)?;
            }
        }
    }
    Ok(())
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

fn extract_tcp_frame(incoming: &mut Vec<u8>, cursor: &mut usize) -> Option<Vec<u8>> {
    let rest = &incoming[*cursor..];
    if rest.len() < TCP_FRAME_OVERHEAD {
        return None;
    }
    let length = usize::from(u16::from_be_bytes([rest[0], rest[1]]));
    let end = *cursor + TCP_FRAME_OVERHEAD + length;
    if incoming.len() < end {
        return None;
    }
    let packet = incoming[*cursor + TCP_FRAME_OVERHEAD..end].to_vec();
    *cursor = end;
    if *cursor == incoming.len() {
        incoming.clear();
        *cursor = 0;
    }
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
    closed: bool,
    flushed_raw: bool,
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
            closed: false,
            flushed_raw: false,
        }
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
                return Ok(());
            }
            let overhead = self.frame_overhead(self.channel.pending_acknowledgment_count());
            let payload_size = CONTROL_PAYLOAD.saturating_sub(overhead);
            if payload_size == 0 {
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
                Ok(None) => return Ok(()),
                Err(error) => {
                    return Err(io::Error::other(format!(
                        "openvpn control channel: {error:?}"
                    )));
                }
            }
        }
    }

    fn flush_raw(&mut self) -> io::Result<()> {
        let limit = if matches!(&self.wire, Wire::Udp { .. } | Wire::UdpServer { .. }) {
            UDP_BATCH
        } else {
            usize::MAX
        };
        let outbound: Vec<Vec<u8>> = {
            let mut shared = self
                .shared
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let take = shared.outbound.len().min(limit);
            shared.outbound.drain(..take).collect()
        };
        if !outbound.is_empty() {
            self.wire.send_many(&outbound)?;
            self.flushed_raw = true;
        }
        Ok(())
    }

    fn process_packet_with(&mut self, raw: Vec<u8>, acknowledge: bool) -> io::Result<()> {
        let Some(first) = raw.first().copied() else {
            return Ok(());
        };
        let opcode = Opcode::from_byte(first);
        if matches!(opcode, Opcode::DATA_V1 | Opcode::DATA_V2) {
            let mut shared = self
                .shared
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            shared.inbound.push_back(raw);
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
        Ok(())
    }

    fn pump(&mut self, timeout: Duration) -> io::Result<()> {
        self.pump_with(timeout, true)
    }

    fn pump_with(&mut self, timeout: Duration, acknowledge: bool) -> io::Result<()> {
        if self.closed {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        self.maybe_retransmit()?;
        self.flush_outgoing()?;
        self.flush_raw()?;
        let flushed_raw = std::mem::take(&mut self.flushed_raw);
        let timeout = if flushed_raw && self.wake.is_some() {
            Duration::ZERO
        } else {
            timeout
        };
        if let Some(raw) = self.wire.receive(timeout, self.wake.as_deref())? {
            self.process_packet_with(raw, acknowledge)?;
            if self.wake.is_some() {
                for _ in 1..TUNNEL_BATCH {
                    let Some(raw) = self.wire.receive(Duration::ZERO, self.wake.as_deref())? else {
                        break;
                    };
                    self.process_packet_with(raw, acknowledge)?;
                }
            }
            self.flush_outgoing()?;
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
            self.pump(Duration::from_millis(5))?;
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
        let (to_tunnel, from_tunnel) = mpsc::sync_channel::<Vec<u8>>(256);
        let (packets_tx, packets_rx) = mpsc::sync_channel::<Packet>(256);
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
    let mut stream = ControlStream::new(
        wire,
        remote_address,
        local,
        protection,
        protection_overhead,
        Arc::clone(&shared),
        Arc::clone(&handshaking),
        wake,
    );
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
            wg_stack::client_with_send_buffer(
                (*stack_config).clone(),
                stack_to_tunnel,
                packets,
                flows,
                headroom,
                stack_routes,
                None,
                thread_stack_wake,
                OPENVPN_SEND_BUFFER,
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
        let identity_compression = compression.is_identity();
        let mut took = false;
        for _ in 0..TUNNEL_BATCH {
            match from_tunnel.try_recv() {
                Ok(packet) => {
                    took = true;
                    let encoded = if identity_compression {
                        data.encode_owned(packet)
                    } else {
                        let framed = compression.encode(&packet);
                        data.encode(&framed)
                    };
                    if let Some(encoded) = encoded {
                        let mut queues = shared
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        queues.outbound.push_back(encoded);
                    }
                }
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => return Ok(()),
            }
        }
        if took && let Some(wake) = wake {
            wake.post();
        }
        if ping_interval.is_some_and(|interval| last_ping.elapsed() >= interval) {
            if let Some(encoded) = data.encode(&DATA_CHANNEL_PING) {
                let mut queues = shared
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                queues.outbound.push_back(encoded);
            }
            last_ping = Instant::now();
        }
        match session.read(&mut plaintext) {
            Ok(size) if size > 0 => {
                last_received = Instant::now();
            }
            Ok(_) => {}
            Err(error) if TlsError::is_timeout(&error) => {}
            Err(error) => return Err(error),
        }
        let inbound: Vec<Vec<u8>> = {
            let mut queues = shared
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            queues.inbound.drain(..).collect()
        };
        for raw in inbound {
            last_received = Instant::now();
            process_inbound(
                raw,
                &mut data,
                compression,
                fragments,
                packets,
                wake,
                shared,
                stop,
            );
            if stop.load(Ordering::Relaxed) {
                return Ok(());
            }
        }
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn process_inbound(
    raw: Vec<u8>,
    data: &mut DataChannel,
    compression: DataCompression,
    fragments: &mut Option<FragmentReassembler>,
    packets: &SyncSender<Packet>,
    wake: Option<&Wake>,
    shared: &Arc<Mutex<RawQueues>>,
    stop: &AtomicBool,
) {
    let Some((_, mut buffer, offset)) = data.decode_owned(raw) else {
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
                return finish_inbound(buffer, offset, data, packets, wake, shared, stop);
            }
            Ok(None) => return,
            Err(error) => {
                eprintln!("openvpn: fragment refused: {error:?}");
                return;
            }
        }
    }
    finish_inbound(buffer, offset, data, packets, wake, shared, stop);
}

fn finish_inbound(
    buffer: Vec<u8>,
    offset: usize,
    data: &mut DataChannel,
    packets: &SyncSender<Packet>,
    wake: Option<&Wake>,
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
                    queues.outbound.push_back(encoded);
                }
            }
            OCC_EXIT => stop.store(true, Ordering::Relaxed),
            _ => {}
        }
        return;
    }
    if packets
        .send(Packet {
            peer: [0u8; 32],
            bytes: Buf::Vec(buffer),
            at: offset,
        })
        .is_ok()
        && let Some(wake) = wake
    {
        wake.post();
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
        let client_ca = parse_pem_certificates(&ca_pem)
            .map_err(|error| format!("openvpn_server: client CA: {error}"))?;
        let tls = Arc::new(TlsServerConfig {
            certs: vec![cert],
            client_ca: Some(client_ca.into()),
            alpn: Vec::new(),
            min_version: Some(0x0303),
            max_version: None,
            cipher_suites: Vec::new(),
            curves: Vec::new(),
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
        let tls_options = settings.get("tls");
        if tls_options.is_some_and(|tls| !tls.is_object_like()) {
            return Err("openvpn_server: `tls` is not an object".to_owned());
        }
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
        let push = ServerPushConfig {
            topology: Some("subnet".to_owned()),
            ifconfig: Some(format!("{SERVER_CLIENT_ADDRESS} {SERVER_NETMASK}")),
            route_gateway: Some(SERVER_TUNNEL_ADDRESS.to_string()),
            routes: vec![(sink.to_string(), "255.255.255.255".to_owned())],
            ping: Some(10),
            ping_restart: Some(60),
        };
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
                        if let Err(error) = run_server_connection(&config, out, stream) {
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
                        Err(error) => eprintln!("openvpn_server: UDP receive: {error}"),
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
                        Err(error) => eprintln!("openvpn_server: UDP receive: {error}"),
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
        Some((_, sender)) => match sender.send(packet) {
            Ok(()) => return,
            Err(mpsc::SendError(packet)) => packet,
        },
        None => packet,
    };
    let (sender, inbound) = mpsc::channel();
    let _ = sender.send(packet);
    *next_peer = (*next_peer).wrapping_add(1);
    let peer = *next_peer;
    map.insert(remote, (peer, sender.clone()));
    drop(map);
    let Ok(worker_socket) = socket.try_clone() else {
        let mut map = peers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if map.get(&remote).is_some_and(|(id, _)| *id == peer) {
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
            if let Err(error) = run_server_wire(&config, out, wire, remote) {
                eprintln!("openvpn_server: {error}");
            }
            let mut map = worker_peers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if map.get(&remote).is_some_and(|(id, _)| *id == peer) {
                map.remove(&remote);
            }
        });
    if spawned.is_err() {
        let mut map = peers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if map.get(&remote).is_some_and(|(id, _)| *id == peer) {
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
        cursor: 0,
        chunk: vec![0u8; 65_536].into_boxed_slice(),
        timeout: None,
    };
    run_server_wire(config, out, wire, remote)
}

#[allow(clippy::too_many_lines)]
fn run_server_wire(
    config: &OpenVpnServerConfig,
    out: Outbound,
    wire: Wire,
    remote: SocketAddr,
) -> Result<(), String> {
    let local = random_session_id()?;
    let shared = Arc::new(Mutex::new(RawQueues {
        outbound: VecDeque::new(),
        inbound: VecDeque::new(),
    }));
    let handshaking = Arc::new(AtomicBool::new(true));
    let wake = Wake::new();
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
        wake,
    );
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
        },
    )
    .map_err(|error| format!("openvpn_server: key method: {error}"))?;
    handshaking.store(false, Ordering::Relaxed);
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
    let mtu = usize::try_from(config.mtu).unwrap_or(1500);
    let (to_tunnel, from_tunnel) = mpsc::sync_channel::<Vec<u8>>(256);
    let (packets, packet_rx) = mpsc::sync_channel::<Packet>(256);
    let stop = Arc::new(AtomicBool::new(false));
    let stack_stop = Arc::clone(&stop);
    let stack_out = out;
    let device = DeviceConfig {
        secret: [0u8; 32],
        addresses: vec![IpAddr::V4(SERVER_TUNNEL_ADDRESS)],
        peers: Vec::new(),
        mtu,
        reserved: [0; 3],
        is_client: Some(false),
        no_kernel_tun: true,
        large_segments: false,
        dns: Vec::new(),
    };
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
        None,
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
        ("cipher", "cipher"),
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
    if !groups.is_empty() {
        settings.push(("curvePreferences", Json::Str(groups.join(","))));
    }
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
    let inner = Arc::make_mut(&mut config);
    inner.min_version = Some(min);
    inner.max_version = Some(max);
    Ok(config)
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
    fn a_tcp_frame_keeps_each_packet_and_waits_for_the_rest() {
        let mut incoming = vec![0, 3, b'a', b'b'];
        let mut cursor = 0;
        assert_eq!(extract_tcp_frame(&mut incoming, &mut cursor), None);
        incoming.push(b'c');
        assert_eq!(
            extract_tcp_frame(&mut incoming, &mut cursor),
            Some(b"abc".to_vec())
        );
        assert_eq!(incoming.len(), 0);
        incoming.extend_from_slice(&[0, 1, b'd', 0, 1, b'e']);
        assert_eq!(
            extract_tcp_frame(&mut incoming, &mut cursor),
            Some(b"d".to_vec())
        );
        assert_eq!(
            extract_tcp_frame(&mut incoming, &mut cursor),
            Some(b"e".to_vec())
        );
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
