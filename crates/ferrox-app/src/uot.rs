//! UDP-over-TCP framing shared by `NaiveProxy` and `AnyTLS`.

use crate::conn::Connection;
use crate::proxy::{self, Destination};
use std::collections::{HashMap, VecDeque};
use std::io::{IoSlice, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{SyncSender, TrySendError};

pub(crate) const MAX_UOT_LANES: usize = 256;
/// Lane opens run off the receive loop, so each destination queues a bounded burst while dialed.
pub(crate) const MAX_UOT_PENDING: usize = 32;
pub(crate) const MAX_UOT_PENDING_PACKETS: usize = 64;
pub(crate) const MAX_UOT_PENDING_BYTES: usize = 256 * 1024;

pub(crate) const UOT_V2: &str = "sp.v2.udp-over-tcp.arpa";
pub(crate) const UOT_V1: &str = "sp.udp-over-tcp.arpa";

/// The version a CONNECT authority names, if it is one of the reference's magic names.
pub(crate) fn uot_magic(target: &Destination) -> Option<u8> {
    let Destination::Name(host, _) = target else {
        return None;
    };
    if host.eq_ignore_ascii_case(UOT_V2) {
        Some(2)
    } else if host.eq_ignore_ascii_case(UOT_V1) {
        Some(1)
    } else {
        None
    }
}

/// The reference's `UoT` address: its own family bytes, not the SOCKS ones this tree uses elsewhere.
pub(crate) fn push_uot_addr(out: &mut Vec<u8>, target: &Destination) -> bool {
    match target {
        Destination::Address(address) => match address.ip() {
            IpAddr::V4(ip) => {
                out.push(0);
                out.extend_from_slice(&ip.octets());
            }
            IpAddr::V6(ip) => {
                out.push(1);
                out.extend_from_slice(&ip.octets());
            }
        },
        Destination::Name(host, _) => {
            if host.len() > u8::MAX as usize {
                return false;
            }
            out.push(2);
            out.push(host.len() as u8);
            out.extend_from_slice(host.as_bytes());
        }
    }
    out.extend_from_slice(&target.port().to_be_bytes());
    true
}

#[cfg(test)]
pub(crate) fn read_uot_addr(reader: &mut dyn Read) -> std::io::Result<Destination> {
    let mut family = [0u8; 1];
    read_exact(reader, &mut family)?;
    let address = match family[0] {
        0 => {
            let mut octets = [0u8; 4];
            read_exact(reader, &mut octets)?;
            Destination::Address(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(octets)), 0))
        }
        1 => {
            let mut octets = [0u8; 16];
            read_exact(reader, &mut octets)?;
            Destination::Address(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), 0))
        }
        2 => {
            let mut len = [0u8; 1];
            read_exact(reader, &mut len)?;
            let mut host = vec![0u8; usize::from(len[0])];
            read_exact(reader, &mut host)?;
            let host = String::from_utf8(host)
                .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidData))?;
            Destination::Name(host, 0)
        }
        _ => return Err(std::io::Error::from(std::io::ErrorKind::InvalidData)),
    };
    let mut port = [0u8; 2];
    read_exact(reader, &mut port)?;
    let port = u16::from_be_bytes(port);
    Ok(match address {
        Destination::Address(address) => Destination::Address(SocketAddr::new(address.ip(), port)),
        Destination::Name(host, _) => Destination::Name(host, port),
    })
}

pub(crate) fn write_uot_request(
    writer: &mut dyn Write,
    connect: bool,
    target: &Destination,
) -> std::io::Result<()> {
    let mut head = Vec::with_capacity(1 + target.addr_len() + 2);
    head.push(u8::from(connect));
    if !target.push_addr(&mut head, 4, 3) {
        return Err(std::io::Error::from(std::io::ErrorKind::InvalidInput));
    }
    head.extend_from_slice(&target.port().to_be_bytes());
    write_all(writer, &head)?;
    writer.flush()
}

pub(crate) fn read_uot_request(reader: &mut dyn Read) -> std::io::Result<(bool, Destination)> {
    let mut connect = [0u8; 1];
    read_exact(reader, &mut connect)?;
    let mut atyp = [0u8; 1];
    read_exact(reader, &mut atyp)?;
    let target = proxy::read_socks_named(reader, atyp[0])
        .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::InvalidData))?;
    Ok((connect[0] != 0, target))
}

pub(crate) fn write_uot_packet(
    writer: &mut dyn Write,
    connect: bool,
    target: &Destination,
    payload: &[u8],
) -> std::io::Result<()> {
    let len = u16::try_from(payload.len())
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
    let stack = len.to_be_bytes();
    let mut owned = if connect {
        Vec::new()
    } else {
        Vec::with_capacity(target.addr_len() + 4)
    };
    let head: &[u8] = if connect {
        &stack
    } else {
        if !push_uot_addr(&mut owned, target) {
            return Err(std::io::Error::from(std::io::ErrorKind::InvalidInput));
        }
        owned.extend_from_slice(&len.to_be_bytes());
        &owned
    };
    write_uot_slices(writer, head, payload)?;
    writer.flush()
}

fn write_uot_slices(
    writer: &mut dyn Write,
    mut head: &[u8],
    mut payload: &[u8],
) -> std::io::Result<()> {
    while !head.is_empty() || !payload.is_empty() {
        let total = head.len() + payload.len();
        let wrote = writer.write_vectored(&[IoSlice::new(head), IoSlice::new(payload)])?;
        if wrote == 0 {
            return Err(std::io::Error::from(std::io::ErrorKind::WriteZero));
        }
        if wrote >= total {
            return Ok(());
        }
        if wrote < head.len() {
            head = &head[wrote..];
        } else {
            payload = &payload[wrote - head.len()..];
            head = &[];
        }
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn read_uot_packet(
    reader: &mut dyn Read,
    connect: bool,
    fixed: Option<&Destination>,
) -> std::io::Result<(Destination, Vec<u8>)> {
    let target = if connect {
        fixed
            .cloned()
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::InvalidData))?
    } else {
        read_uot_addr(reader)?
    };
    let mut len = [0u8; 2];
    read_exact(reader, &mut len)?;
    let mut payload = vec![0u8; usize::from(u16::from_be_bytes(len))];
    read_exact(reader, &mut payload)?;
    Ok((target, payload))
}

/// Parse one `UoT` datagram from a growing buffer: `None` means the buffer ends inside a field,
/// `Some` carries the frame and the bytes it used so the reader can drain exactly those.
fn parse_uot_addr_buf(buf: &[u8]) -> std::io::Result<Option<(Destination, usize)>> {
    let Some(&family) = buf.first() else {
        return Ok(None);
    };
    let (address, mut used) = match family {
        0 => {
            if buf.len() < 5 {
                return Ok(None);
            }
            (
                Destination::Address(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::from([buf[1], buf[2], buf[3], buf[4]])),
                    0,
                )),
                5,
            )
        }
        1 => {
            if buf.len() < 17 {
                return Ok(None);
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[1..17]);
            (
                Destination::Address(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), 0)),
                17,
            )
        }
        2 => {
            let Some(&len) = buf.get(1) else {
                return Ok(None);
            };
            let len = usize::from(len);
            if buf.len() < 2 + len {
                return Ok(None);
            }
            let host = std::str::from_utf8(&buf[2..2 + len])
                .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidData))?;
            if !proxy::wire_name_ok(host) {
                return Err(std::io::Error::from(std::io::ErrorKind::InvalidData));
            }
            (Destination::Name(host.to_owned(), 0), 2 + len)
        }
        _ => return Err(std::io::Error::from(std::io::ErrorKind::InvalidData)),
    };
    if buf.len() < used + 2 {
        return Ok(None);
    }
    let port = u16::from_be_bytes([buf[used], buf[used + 1]]);
    used += 2;
    Ok(Some((
        match address {
            Destination::Address(address) => {
                Destination::Address(SocketAddr::new(address.ip(), port))
            }
            Destination::Name(host, _) => Destination::Name(host, port),
        },
        used,
    )))
}

struct ParsedUot {
    target: Destination,
    start: usize,
    end: usize,
    used: usize,
}

fn parse_uot_packet(
    buf: &[u8],
    connect: bool,
    fixed: Option<&Destination>,
) -> std::io::Result<Option<ParsedUot>> {
    let (target, used) = if connect {
        let target = fixed
            .cloned()
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::InvalidData))?;
        (target, 0)
    } else {
        match parse_uot_addr_buf(buf)? {
            Some((target, used)) => (target, used),
            None => return Ok(None),
        }
    };
    if buf.len() < used + 2 {
        return Ok(None);
    }
    let len = usize::from(u16::from_be_bytes([buf[used], buf[used + 1]]));
    let end = used + 2 + len;
    if buf.len() < end {
        return Ok(None);
    }
    Ok(Some(ParsedUot {
        target,
        start: used + 2,
        end,
        used: end,
    }))
}

/// A `UoT` reader that keeps the bytes it has already taken: a non-blocking stream may return
/// `WouldBlock` between two fields, and the next call must resume at the same byte.
#[derive(Default)]
pub(crate) struct UotPacketReader {
    pub(crate) buf: Vec<u8>,
    pub(crate) init: usize,
}

impl UotPacketReader {
    fn poll<R: Read + ?Sized>(
        &mut self,
        stream: &mut R,
        connect: bool,
        fixed: Option<&Destination>,
    ) -> std::io::Result<Option<ParsedUot>> {
        loop {
            if let Some(packet) = parse_uot_packet(&self.buf, connect, fixed)? {
                return Ok(Some(packet));
            }
            if self.buf.len() > 70_000 {
                return Err(std::io::Error::from(std::io::ErrorKind::InvalidData));
            }
            let base = self.buf.len();
            // SAFETY: the watermark describes this buffer; truncating below `base + 4096` on every outcome leaves every byte below it initialised.
            unsafe {
                ferrox_core::read::init_room(&mut self.buf, &mut self.init, base + 4096);
            }
            match stream.read(&mut self.buf[base..]) {
                Ok(0) if base == 0 => {
                    self.buf.truncate(base);
                    return Ok(None);
                }
                Ok(0) => {
                    self.buf.truncate(base);
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "truncated UoT datagram",
                    ));
                }
                Ok(n) => self.buf.truncate(base + n),
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {
                    self.buf.truncate(base);
                }
                Err(error) => {
                    self.buf.truncate(base);
                    return Err(error);
                }
            }
        }
    }

    fn consume(&mut self, used: usize) {
        self.buf.drain(..used);
        self.init = self.init.saturating_sub(used);
    }

    #[cfg(test)]
    pub(crate) fn next<R: Read + ?Sized>(
        &mut self,
        stream: &mut R,
        connect: bool,
        fixed: Option<&Destination>,
    ) -> std::io::Result<Option<(Destination, Vec<u8>)>> {
        let Some(packet) = self.poll(stream, connect, fixed)? else {
            return Ok(None);
        };
        let payload = self.buf[packet.start..packet.end].to_vec();
        self.consume(packet.used);
        Ok(Some((packet.target, payload)))
    }

    pub(crate) fn next_with<R: Read + ?Sized>(
        &mut self,
        stream: &mut R,
        connect: bool,
        fixed: Option<&Destination>,
        mut take: impl FnMut(&Destination, &[u8]),
    ) -> std::io::Result<Option<Destination>> {
        let Some(packet) = self.poll(stream, connect, fixed)? else {
            return Ok(None);
        };
        take(&packet.target, &self.buf[packet.start..packet.end]);
        self.consume(packet.used);
        Ok(Some(packet.target))
    }

    #[cfg(test)]
    pub(crate) fn next_frame_into<R: Read + ?Sized>(
        &mut self,
        stream: &mut R,
        connect: bool,
        fixed: Option<&Destination>,
        frame: &mut Vec<u8>,
    ) -> std::io::Result<Option<Destination>> {
        let Some(packet) = self.poll(stream, connect, fixed)? else {
            return Ok(None);
        };
        frame.clear();
        frame.extend_from_slice(&[0, 0, 0]);
        packet.target.push_addr(frame, 4, 3);
        frame.extend_from_slice(&packet.target.port().to_be_bytes());
        frame.extend_from_slice(&self.buf[packet.start..packet.end]);
        self.consume(packet.used);
        Ok(Some(packet.target))
    }
}

/// A `UoT` datagram as the SOCKS5 UDP frame a client on this side expects, address kept as the name it was.
#[cfg(test)]
pub(crate) fn uot_socks_frame(target: &Destination, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(5 + target.addr_len() + payload.len());
    frame.extend_from_slice(&[0, 0, 0]);
    target.push_addr(&mut frame, 4, 3);
    frame.extend_from_slice(&target.port().to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

pub(crate) fn uot_bind(want_v6: bool) -> Option<UdpSocket> {
    let socket = crate::proxy::flow_udp_socket(want_v6)?;
    socket.set_nonblocking(true).ok()?;
    Some(socket)
}

#[cfg(unix)]
fn wait_uot_readable(sockets: &[Option<&UdpSocket>], timeout: std::time::Duration) -> bool {
    use std::os::fd::AsRawFd as _;
    let millis = i32::try_from(timeout.as_millis()).unwrap_or(i32::MAX);
    let mut rows = [libc::pollfd {
        fd: -1,
        events: 0,
        revents: 0,
    }; 2];
    let mut count = 0;
    for (row, socket) in rows.iter_mut().zip(sockets.iter().flatten()) {
        *row = libc::pollfd {
            fd: socket.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        count += 1;
    }
    loop {
        // SAFETY: `count` rows of `rows` are initialised, and the call writes only `revents`.
        let ready = unsafe { libc::poll(rows.as_mut_ptr(), count, millis) };
        if ready >= 0 {
            return ready > 0;
        }
        if std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
            return false;
        }
    }
}

#[cfg(windows)]
fn wait_uot_readable(sockets: &[Option<&UdpSocket>], timeout: std::time::Duration) -> bool {
    use std::os::windows::io::AsRawSocket as _;
    use windows_sys::Win32::Networking::WinSock::{POLLIN, POLLRDNORM, SOCKET, WSAPOLLFD, WSAPoll};
    let millis = i32::try_from(timeout.as_millis()).unwrap_or(i32::MAX);
    let mut rows = [WSAPOLLFD {
        fd: 0,
        events: 0,
        revents: 0,
    }; 2];
    let mut count = 0;
    for (row, socket) in rows.iter_mut().zip(sockets.iter().flatten()) {
        *row = WSAPOLLFD {
            fd: socket.as_raw_socket() as SOCKET,
            events: POLLIN | POLLRDNORM,
            revents: 0,
        };
        count += 1;
    }
    // SAFETY: `count` handles of `rows` are initialised, and the call writes only `revents`.
    unsafe { WSAPoll(rows.as_mut_ptr(), count, millis) > 0 }
}

#[cfg(not(any(unix, windows)))]
fn wait_uot_readable(_sockets: &[Option<&UdpSocket>], timeout: std::time::Duration) -> bool {
    std::thread::sleep(timeout);
    false
}

fn send_uot_udp_retry(
    socket: &UdpSocket,
    payload: &[u8],
    target: SocketAddr,
    connected: bool,
) -> bool {
    let sent = if connected {
        socket.send(payload)
    } else {
        socket.send_to(payload, target)
    };
    match sent {
        Ok(_) => false,
        Err(error) => matches!(
            error.kind(),
            std::io::ErrorKind::WouldBlock
                | std::io::ErrorKind::Interrupted
                | std::io::ErrorKind::PermissionDenied
        ),
    }
}

fn send_uot_udp(socket: &UdpSocket, payload: &[u8], target: SocketAddr, connected: bool) {
    for _ in 0..8 {
        if !send_uot_udp_retry(socket, payload, target, connected) {
            return;
        }
        std::thread::sleep(crate::budgets::RELAY_POLL);
    }
}

fn send_uot_udp_lane(socket: &UdpSocket, payload: &[u8], target: SocketAddr, connected: bool) {
    for attempt in 0..8 {
        if !send_uot_udp_retry(socket, payload, target, connected) {
            return;
        }
        if attempt < 7 {
            std::thread::yield_now();
        }
    }
}

fn read_exact(reader: &mut dyn Read, mut buf: &mut [u8]) -> std::io::Result<()> {
    while !buf.is_empty() {
        match reader.read(buf) {
            Ok(0) => return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof)),
            Ok(n) => buf = &mut buf[n..],
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn write_all(writer: &mut dyn Write, mut buf: &[u8]) -> std::io::Result<()> {
    while !buf.is_empty() {
        match writer.write(buf) {
            Ok(0) => return Err(std::io::Error::from(std::io::ErrorKind::WriteZero)),
            Ok(n) => buf = &buf[n..],
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// A stream both `UoT` roles can frame datagrams onto.
pub(crate) trait UotStream: Read + Write + Clone + Send + 'static {
    fn abort(&self);
    fn finish(&self);

    /// Whether a single-lane association frames and opens its lanes on the receive loop instead
    /// of waking isolated per-lane threads.
    fn inline_lane() -> bool
    where
        Self: Sized,
    {
        false
    }
}

struct UotServerSockets {
    connect: bool,
    fixed: Option<Destination>,
    udp4: Option<UdpSocket>,
    udp6: Option<UdpSocket>,
    send4: Option<UdpSocket>,
    send6: Option<UdpSocket>,
    connected: Option<SocketAddr>,
}

fn uot_server_setup<S: UotStream>(
    stream: &S,
    version: u8,
    plan: Option<&proxy::RoutePlan>,
) -> Option<UotServerSockets> {
    let (connect, fixed) = if version == 2 {
        let mut request = stream.clone();
        let Ok(request) = read_uot_request(&mut request) else {
            return None;
        };
        request
    } else {
        (false, Destination::Name(String::new(), 0))
    };
    let fixed = (version == 2).then_some(fixed);
    if connect
        && fixed.as_ref().is_some_and(|target| {
            plan.is_some_and(|plan| plan.tier2_blocked(target, crate::router::Network::Udp))
        })
    {
        return None;
    }
    let connected = if connect {
        fixed.as_ref().and_then(|target| {
            proxy::direct_destination(target)
                .filter(|address| !proxy::direct_blocked(crate::router::Network::Udp, *address))
        })
    } else {
        None
    };
    if connect && connected.is_none() {
        return None;
    }
    let udp4 = uot_bind(false);
    let udp6 = uot_bind(true);
    if udp4.is_none() && udp6.is_none() {
        return None;
    }
    if let Some(peer) = connected {
        let socket = if peer.is_ipv4() {
            udp4.as_ref()
        } else {
            udp6.as_ref()
        };
        if socket.is_none_or(|socket| socket.connect(peer).is_err()) {
            return None;
        }
    }
    let (send4, send6) = match connected {
        Some(peer) if peer.is_ipv4() => (Some(udp4.as_ref()?.try_clone().ok()?), None),
        Some(_) => (None, Some(udp6.as_ref()?.try_clone().ok()?)),
        None => {
            let send4 = match udp4.as_ref() {
                Some(socket) => Some(socket.try_clone().ok()?),
                None => None,
            };
            let send6 = match udp6.as_ref() {
                Some(socket) => Some(socket.try_clone().ok()?),
                None => None,
            };
            (send4, send6)
        }
    };
    Some(UotServerSockets {
        connect,
        fixed,
        udp4,
        udp6,
        send4,
        send6,
        connected,
    })
}

/// One `UoT` stream from a client: read its datagrams, carry each to a fresh UDP socket, and frame
/// every reply back on the same stream. A name is resolved here, as the reference's `UoT` router does.
#[allow(clippy::too_many_lines)]
pub(crate) fn serve_server<S: UotStream>(
    stream: &S,
    version: u8,
    plan: Option<Arc<proxy::RoutePlan>>,
) {
    let Some(UotServerSockets {
        connect,
        fixed,
        udp4,
        udp6,
        send4,
        send6,
        connected,
    }) = uot_server_setup(stream, version, plan.as_deref())
    else {
        stream.abort();
        return;
    };
    let done = Arc::new(AtomicBool::new(false));
    let failed = Arc::new(AtomicBool::new(false));
    let reader_done = Arc::clone(&done);
    let reader_failed = Arc::clone(&failed);
    let mut reader = stream.clone();
    let mut replies = stream.clone();
    let send_connected = connected.is_some();
    let fixed_peer = connected;
    let spawned = std::thread::Builder::new()
        .name("ferrox-uot-server".to_owned())
        .spawn(move || {
            let mut packets = UotPacketReader::default();
            loop {
                if reader_done.load(Ordering::SeqCst) {
                    break;
                }
                let read =
                    packets.next_with(&mut reader, connect, fixed.as_ref(), |target, payload| {
                        if plan.as_ref().is_some_and(|plan| {
                            plan.tier2_blocked(target, crate::router::Network::Udp)
                        }) {
                            return;
                        }
                        let Some(target) = fixed_peer
                            .or_else(|| match target {
                                Destination::Address(address) => Some(*address),
                                Destination::Name(host, port) => {
                                    proxy::resolve_outbound(host, *port)
                                }
                            })
                            .filter(|address| {
                                !proxy::direct_blocked(crate::router::Network::Udp, *address)
                            })
                        else {
                            return;
                        };
                        let socket = if target.is_ipv4() {
                            send4.as_ref()
                        } else {
                            send6.as_ref()
                        };
                        if let Some(socket) = socket {
                            send_uot_udp(socket, payload, target, send_connected);
                        }
                    });
                match read {
                    Ok(Some(_)) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(crate::budgets::RELAY_POLL);
                    }
                    Ok(None) => break,
                    Err(_) => {
                        reader_failed.store(true, Ordering::SeqCst);
                        break;
                    }
                }
            }
            reader_done.store(true, Ordering::SeqCst);
        });
    if spawned.is_err() {
        stream.abort();
        return;
    }
    let connected_socket = connected.and_then(|peer| {
        if peer.is_ipv4() {
            udp4.as_ref()
        } else {
            udp6.as_ref()
        }
    });
    let mut buf = proxy::udp_buffer();
    let mut reset = false;
    while !done.load(Ordering::SeqCst) {
        let sockets: [Option<&UdpSocket>; 2] = if connected_socket.is_some() {
            [connected_socket, None]
        } else {
            [udp4.as_ref(), udp6.as_ref()]
        };
        if !wait_uot_readable(&sockets, crate::budgets::RELAY_IDLE) {
            continue;
        }
        for socket in sockets.into_iter().flatten() {
            match socket.recv_from(&mut buf) {
                Ok((n, source)) => {
                    if write_uot_packet(
                        &mut replies,
                        connect,
                        &Destination::Address(source),
                        &buf[..n],
                    )
                    .is_err()
                    {
                        reset = true;
                        done.store(true, Ordering::SeqCst);
                        break;
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(_) => {}
            }
        }
    }
    done.store(true, Ordering::SeqCst);
    if reset || failed.load(Ordering::SeqCst) {
        stream.abort();
    } else {
        stream.finish();
    }
}

/// The pooled form of `serve_server`: the reader and reply legs run as two lanes on the caller's
/// pool, and the finish hook runs once after both have ended or on any early refusal.
#[allow(clippy::too_many_lines)]
pub(crate) fn serve_server_lanes<S>(
    stream: &S,
    version: u8,
    plan: Option<Arc<proxy::RoutePlan>>,
    submit: fn(proxy::lane_pool::Step, proxy::lane_pool::Complete),
    finish: Option<Box<dyn FnOnce() + Send>>,
) where
    S: UotStream + proxy::Duplicate,
{
    let Some(UotServerSockets {
        connect,
        fixed,
        udp4,
        udp6,
        send4,
        send6,
        connected,
    }) = uot_server_setup(stream, version, plan.as_deref())
    else {
        stream.abort();
        if let Some(finish) = finish {
            finish();
        }
        return;
    };
    stream.arm_read();
    let failed = Arc::new(AtomicBool::new(false));
    let reset = Arc::new(AtomicBool::new(false));
    let stream_finish = stream.clone();
    let cleanup_failed = Arc::clone(&failed);
    let cleanup_reset = Arc::clone(&reset);
    let cleanup: Box<dyn FnOnce() + Send> = Box::new(move || {
        if cleanup_failed.load(Ordering::SeqCst) || cleanup_reset.load(Ordering::SeqCst) {
            stream_finish.abort();
        } else {
            stream_finish.finish();
        }
        if let Some(finish) = finish {
            finish();
        }
    });
    let flow = proxy::RelayFinish::new(false, Arc::new(|| {}), Some(cleanup));
    let reader_flow = Arc::clone(&flow);
    let reader_failed = Arc::clone(&failed);
    let mut reader = stream.clone();
    let send_connected = connected.is_some();
    let fixed_peer = connected;
    let mut packets = UotPacketReader::default();
    let reader_step: proxy::lane_pool::Step = Box::new(move || {
        if reader_flow.ended() {
            return proxy::lane_pool::Next::Done;
        }
        let mut moved = false;
        loop {
            if reader_flow.ended() {
                return proxy::lane_pool::Next::Done;
            }
            let read =
                packets.next_with(&mut reader, connect, fixed.as_ref(), |target, payload| {
                    if plan
                        .as_ref()
                        .is_some_and(|plan| plan.tier2_blocked(target, crate::router::Network::Udp))
                    {
                        return;
                    }
                    let Some(target) = fixed_peer
                        .or_else(|| match target {
                            Destination::Address(address) => Some(*address),
                            Destination::Name(host, port) => proxy::resolve_outbound(host, *port),
                        })
                        .filter(|address| {
                            !proxy::direct_blocked(crate::router::Network::Udp, *address)
                        })
                    else {
                        return;
                    };
                    let socket = if target.is_ipv4() {
                        send4.as_ref()
                    } else {
                        send6.as_ref()
                    };
                    if let Some(socket) = socket {
                        send_uot_udp_lane(socket, payload, target, send_connected);
                    }
                });
            match read {
                Ok(Some(_)) => moved = true,
                Ok(None) => return proxy::lane_pool::Next::Done,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    if moved {
                        return proxy::lane_pool::Next::More;
                    }
                    proxy::note_wait_finish(&reader_flow);
                    return proxy::lane_pool::Next::Idle;
                }
                Err(_) => {
                    reader_failed.store(true, Ordering::SeqCst);
                    return proxy::lane_pool::Next::Done;
                }
            }
        }
    });
    let reply_flow = Arc::clone(&flow);
    let reply_reset = Arc::clone(&reset);
    let mut replies = stream.clone();
    let mut buf = proxy::udp_buffer();
    let reply_step: proxy::lane_pool::Step = Box::new(move || {
        if reply_flow.ended() {
            return proxy::lane_pool::Next::Done;
        }
        let connected_socket = connected.and_then(|peer| {
            if peer.is_ipv4() {
                udp4.as_ref()
            } else {
                udp6.as_ref()
            }
        });
        let sockets: [Option<&UdpSocket>; 2] = if connected_socket.is_some() {
            [connected_socket, None]
        } else {
            [udp4.as_ref(), udp6.as_ref()]
        };
        let mut moved = false;
        for socket in sockets.into_iter().flatten() {
            match socket.recv_from(&mut buf) {
                Ok((n, source)) => {
                    moved = true;
                    if write_uot_packet(
                        &mut replies,
                        connect,
                        &Destination::Address(source),
                        &buf[..n],
                    )
                    .is_err()
                    {
                        reply_reset.store(true, Ordering::SeqCst);
                        return proxy::lane_pool::Next::Done;
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(_) => {}
            }
        }
        if moved {
            return proxy::lane_pool::Next::More;
        }
        let families = sockets.iter().flatten().count();
        let Some(socket) = sockets.into_iter().flatten().next() else {
            return proxy::lane_pool::Next::Done;
        };
        // An unconnected flow may receive on either family; its descriptor wakes one, the poll grain checks the other.
        let idle = if families > 1 {
            crate::budgets::RELAY_POLL
        } else {
            crate::budgets::RELAY_IDLE
        };
        proxy::note_wait_finish(&reply_flow);
        proxy::note_wait_fd(proxy::wait_key(socket));
        proxy::note_wait_idle(idle);
        proxy::lane_pool::Next::Idle
    });
    let reader_done = proxy::stream_lane_done(&flow);
    let reply_done = proxy::stream_lane_done(&flow);
    submit(reader_step, Box::new(reader_done));
    submit(reply_step, Box::new(reply_done));
}

struct UotCancel<S: UotStream> {
    stream: S,
    done: Arc<AtomicBool>,
    armed: bool,
}

impl<S: UotStream> UotCancel<S> {
    fn new(stream: &S, done: &Arc<AtomicBool>) -> Self {
        Self {
            stream: stream.clone(),
            done: Arc::clone(done),
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl<S: UotStream> Drop for UotCancel<S> {
    fn drop(&mut self) {
        if self.armed {
            self.done.store(true, Ordering::Relaxed);
            self.stream.abort();
        }
    }
}

type UotOpen<S> = Result<(Destination, S, Arc<AtomicBool>, UotCancel<S>), Destination>;

fn send_open<S: UotStream>(
    tx: &std::sync::mpsc::Sender<UotOpen<S>>,
    wake: Option<&crate::masque_h2::Wake>,
    value: UotOpen<S>,
) {
    if let Err(error) = tx.send(value)
        && let Ok((_, stream, done, _cancel)) = error.0
    {
        done.store(true, Ordering::Relaxed);
        stream.abort();
    }
    if let Some(wake) = wake {
        wake.post();
    }
}

struct PendingUot {
    packets: VecDeque<UotPacket>,
    queue: Arc<UotQueue>,
}

#[derive(Default)]
pub(crate) struct UotQueue {
    bytes: AtomicUsize,
}

impl UotQueue {
    pub(crate) fn reserve(&self, bytes: usize) -> bool {
        let mut current = self.bytes.load(Ordering::Relaxed);
        loop {
            let Some(next) = current.checked_add(bytes) else {
                return false;
            };
            if next > MAX_UOT_PENDING_BYTES {
                return false;
            }
            match self.bytes.compare_exchange_weak(
                current,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(seen) => current = seen,
            }
        }
    }

    pub(crate) fn release(&self, bytes: usize) {
        self.bytes.fetch_sub(bytes, Ordering::Relaxed);
    }
}

pub(crate) struct UotPacket {
    pub(crate) payload: Vec<u8>,
    pub(crate) queue: Arc<UotQueue>,
}

impl Drop for UotPacket {
    fn drop(&mut self) {
        self.queue.release(self.payload.len());
    }
}

struct UotLane<S: UotStream> {
    writer: Option<(SyncSender<UotPacket>, Arc<UotQueue>)>,
    done: Arc<AtomicBool>,
    stream: S,
    target: Destination,
    used: u64,
}

/// Frames one datagram straight from the receive buffer on a single-lane association, so the
/// payload is neither copied into a queued packet nor handed to a writer thread.
fn write_lane_inline<S: UotStream>(lane: &mut UotLane<S>, connect: bool, payload: &[u8]) -> bool {
    if write_uot_packet(&mut lane.stream, connect, &lane.target, payload).is_err() {
        lane.done.store(true, Ordering::Relaxed);
        lane.stream.abort();
        return false;
    }
    true
}

/// Writes one lane's packets off the receive loop: a blocked HTTP/2 send parks this lane's writer,
/// never the socket that serves every other lane.
fn uot_writer<S: UotStream>(
    mut stream: S,
    connect: bool,
    target: &Destination,
    initial: VecDeque<UotPacket>,
    rx: &std::sync::mpsc::Receiver<UotPacket>,
    done: &AtomicBool,
) {
    for packet in initial {
        if done.load(Ordering::Relaxed) {
            return;
        }
        if write_uot_packet(&mut stream, connect, target, &packet.payload).is_err() {
            done.store(true, Ordering::Relaxed);
            stream.abort();
            return;
        }
    }
    loop {
        if done.load(Ordering::Relaxed) {
            break;
        }
        let Ok(packet) = rx.recv() else {
            break;
        };
        if write_uot_packet(&mut stream, connect, target, &packet.payload).is_err() {
            done.store(true, Ordering::Relaxed);
            stream.abort();
            break;
        }
    }
}

fn spawn_writer<S: UotStream>(
    stream: &S,
    target: &Destination,
    connect: bool,
    initial: VecDeque<UotPacket>,
    done: &Arc<AtomicBool>,
) -> std::io::Result<SyncSender<UotPacket>> {
    let (tx, rx) = std::sync::mpsc::sync_channel(MAX_UOT_PENDING_PACKETS);
    let writer_stream = stream.clone();
    let writer_done = Arc::clone(done);
    let writer_target = target.clone();
    std::thread::Builder::new()
        .name("ferrox-uot-write".to_owned())
        .spawn(move || {
            uot_writer(
                writer_stream,
                connect,
                &writer_target,
                initial,
                &rx,
                &writer_done,
            );
        })?;
    Ok(tx)
}

fn isolate_lane<S: UotStream>(lane: &mut UotLane<S>, connect: bool) -> bool {
    if lane.writer.is_some() {
        return true;
    }
    let Ok(tx) = spawn_writer(
        &lane.stream,
        &lane.target,
        connect,
        VecDeque::new(),
        &lane.done,
    ) else {
        return false;
    };
    lane.writer = Some((tx, Arc::new(UotQueue::default())));
    true
}

fn isolate_all<S: UotStream>(lanes: &mut HashMap<Destination, UotLane<S>>, connect: bool) {
    let failed: Vec<Destination> = lanes
        .iter_mut()
        .filter_map(|(key, lane)| {
            if isolate_lane(lane, connect) {
                return None;
            }
            lane.done.store(true, Ordering::Relaxed);
            lane.stream.abort();
            Some(key.clone())
        })
        .collect();
    for key in failed {
        lanes.remove(&key);
    }
}

fn evict_oldest<S: UotStream>(lanes: &mut HashMap<Destination, UotLane<S>>) {
    if lanes.len() < MAX_UOT_LANES {
        return;
    }
    let oldest = lanes
        .iter()
        .min_by_key(|(_, lane)| lane.used)
        .map(|(key, _)| key.clone());
    if let Some(oldest) = oldest
        && let Some(lane) = lanes.remove(&oldest)
    {
        lane.done.store(true, Ordering::Relaxed);
        lane.stream.abort();
    }
}

#[allow(clippy::needless_pass_by_value)]
fn open_uot_stream<S, F>(
    open: &F,
    connect: bool,
    target: &Destination,
    reply_relay: UdpSocket,
    source: SocketAddr,
    closing: &AtomicBool,
) -> Option<(S, Arc<AtomicBool>)>
where
    S: UotStream,
    F: Fn(&Destination) -> Option<S>,
{
    if closing.load(Ordering::Relaxed) {
        return None;
    }
    let magic = Destination::Name(if connect { UOT_V2 } else { UOT_V1 }.to_owned(), 0);
    let stream = open(&magic)?;
    if closing.load(Ordering::Relaxed) {
        stream.abort();
        return None;
    }
    let mut writer = stream.clone();
    if connect && write_uot_request(&mut writer, true, target).is_err() {
        stream.abort();
        return None;
    }
    let done = Arc::new(AtomicBool::new(false));
    let reader_done = Arc::clone(&done);
    let reader_target = target.clone();
    let reader_stream = writer;
    let reader = std::thread::Builder::new()
        .name("ferrox-uot-out".to_owned())
        .spawn(move || {
            uot_out_reader(
                reader_stream,
                reply_relay,
                source,
                reader_target,
                connect,
                reader_done,
            );
        });
    if reader.is_err() {
        done.store(true, Ordering::Relaxed);
        stream.abort();
        return None;
    }
    Some((stream, done))
}

#[allow(clippy::needless_pass_by_value)]
fn uot_out_reader<S: UotStream>(
    mut stream: S,
    relay: UdpSocket,
    client: SocketAddr,
    target: Destination,
    connect: bool,
    done: Arc<AtomicBool>,
) {
    let mut packets = UotPacketReader::default();
    let mut head = Vec::with_capacity(32);
    while !done.load(Ordering::Relaxed) {
        let mut stalled = false;
        let step = packets.next_with(&mut stream, connect, Some(&target), |dest, payload| {
            head.clear();
            head.extend_from_slice(&[0, 0, 0]);
            dest.push_addr(&mut head, 4, 3);
            head.extend_from_slice(&dest.port().to_be_bytes());
            if let Err(error) = proxy::send_to_two(&relay, &head, payload, client)
                && !crate::tun_stack::refused(&error)
            {
                stalled = true;
            }
        });
        match step {
            Ok(Some(_)) if !stalled => {}
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(crate::budgets::RELAY_POLL);
            }
            Ok(Some(_) | None) | Err(_) => break,
        }
    }
    done.store(true, Ordering::Relaxed);
}

#[derive(Clone, Copy)]
enum RelayWait {
    Ready,
    Retry,
    Closed,
}

#[cfg(any(unix, windows))]
fn wait_relay(relay: &UdpSocket, wake: Option<&crate::masque_h2::Wake>) -> RelayWait {
    let Some(wake) = wake else {
        return RelayWait::Ready;
    };
    match wake.wait_socket(proxy::wait_key(relay), crate::budgets::RELAY_IDLE) {
        Ok(crate::masque_h2::Readiness::Socket) => RelayWait::Ready,
        Ok(crate::masque_h2::Readiness::Wake | crate::masque_h2::Readiness::Timeout) => {
            RelayWait::Retry
        }
        Err(error) if error.kind() == std::io::ErrorKind::Interrupted => RelayWait::Retry,
        Err(_) => RelayWait::Closed,
    }
}

#[cfg(not(any(unix, windows)))]
fn wait_relay(_relay: &UdpSocket, _wake: Option<&crate::masque_h2::Wake>) -> RelayWait {
    RelayWait::Ready
}

/// The outbound's datagram lane: one `UoT` stream per destination, framed as SOCKS5 UDP on the
/// relay side so a `dialerProxy` hop sees the same shape as every other outbound.
#[allow(clippy::too_many_lines)]
pub(crate) fn serve_client<S, F>(
    version: u8,
    relay: &UdpSocket,
    associate: Option<&Connection>,
    peer: Option<IpAddr>,
    stop: Option<&AtomicBool>,
    open: F,
) where
    S: UotStream,
    F: Fn(&Destination) -> Option<S> + Clone + Send + 'static,
{
    let connect = version == 2;
    // A 10 ms quiet poll keeps stop and opener pickup bounded without an idle association waking every millisecond.
    let _ = relay.set_read_timeout(Some(crate::budgets::RELAY_IDLE));
    let associate = match associate {
        Some(associate) => {
            if associate
                .set_read_timeout(Some(crate::budgets::RELAY_IDLE))
                .is_err()
            {
                return;
            }
            Some(associate)
        }
        None => None,
    };
    let dial = proxy::FlowDial::capture();
    let mut lanes: HashMap<Destination, UotLane<S>> = HashMap::new();
    let mut pending: HashMap<Destination, PendingUot> = HashMap::new();
    let (open_tx, open_rx) = std::sync::mpsc::channel::<UotOpen<S>>();
    let mut wake: Option<Arc<crate::masque_h2::Wake>> = None;
    let closing = Arc::new(AtomicBool::new(false));
    let mut source_pin: Option<SocketAddr> = None;
    let mut buf = proxy::udp_buffer();
    let mut use_tick = 0u64;
    while stop.is_none_or(|stop| !stop.load(Ordering::Relaxed)) {
        use_tick = use_tick.wrapping_add(1);
        lanes.retain(|_, lane| {
            if lane.done.load(Ordering::Relaxed) {
                lane.stream.abort();
                false
            } else {
                true
            }
        });
        while let Ok(opened) = open_rx.try_recv() {
            match opened {
                Ok((key, stream, done, mut cancel)) => {
                    let Some(pending_lane) = pending.remove(&key) else {
                        drop(cancel);
                        continue;
                    };
                    if closing.load(Ordering::Relaxed) || done.load(Ordering::Relaxed) {
                        drop(cancel);
                        continue;
                    }
                    let PendingUot { packets, queue } = pending_lane;
                    let mut lane = UotLane {
                        writer: None,
                        done,
                        stream,
                        target: key.clone(),
                        used: use_tick,
                    };
                    let ready = if lanes.is_empty() && S::inline_lane() {
                        packets
                            .iter()
                            .all(|packet| write_lane_inline(&mut lane, connect, &packet.payload))
                    } else if let Ok(tx) =
                        spawn_writer(&lane.stream, &lane.target, connect, packets, &lane.done)
                    {
                        lane.writer = Some((tx, queue));
                        true
                    } else {
                        lane.done.store(true, Ordering::Relaxed);
                        lane.stream.abort();
                        false
                    };
                    if !ready {
                        drop(cancel);
                        continue;
                    }
                    evict_oldest(&mut lanes);
                    lanes.insert(key, lane);
                    if lanes.len() > 1 {
                        isolate_all(&mut lanes, connect);
                    }
                    cancel.disarm();
                }
                Err(key) => {
                    pending.remove(&key);
                }
            }
        }
        if associate.is_some_and(|control| control.idle_pending() && proxy::peer_left(control)) {
            break;
        }
        if !pending.is_empty() {
            match wait_relay(relay, wake.as_deref()) {
                RelayWait::Ready => {}
                RelayWait::Retry => continue,
                RelayWait::Closed => break,
            }
        }
        let (n, source) = match relay.recv_from(&mut buf) {
            Ok(packet) => packet,
            Err(error) if proxy::is_timeout(&error) => continue,
            Err(_) => break,
        };
        if let Some(pinned) = source_pin {
            if source != pinned {
                continue;
            }
        } else if !proxy::source_ip_ok(peer, source) {
            continue;
        }
        let Some((target, payload)) = proxy::parse_socks_udp_dest(&buf[..n]) else {
            continue;
        };
        if source_pin.is_none() {
            source_pin = Some(source);
        }
        if lanes
            .get(&target)
            .is_some_and(|lane| lane.done.load(Ordering::Relaxed))
            && let Some(lane) = lanes.remove(&target)
        {
            lane.done.store(true, Ordering::Relaxed);
            lane.stream.abort();
        }
        if !lanes.contains_key(&target) {
            if let Some(pending_lane) = pending.get_mut(&target) {
                if pending_lane.packets.len() < MAX_UOT_PENDING_PACKETS
                    && pending_lane.queue.reserve(payload.len())
                {
                    pending_lane.packets.push_back(UotPacket {
                        payload: payload.to_vec(),
                        queue: Arc::clone(&pending_lane.queue),
                    });
                }
                continue;
            }
            if pending.len() >= MAX_UOT_PENDING {
                continue;
            }
            let Ok(reply_relay) = relay.try_clone() else {
                continue;
            };
            if lanes.is_empty() && pending.is_empty() && S::inline_lane() {
                let opened = dial.run(|| {
                    open_uot_stream(&open, connect, &target, reply_relay, source, &closing)
                });
                let Some((stream, done)) = opened else {
                    continue;
                };
                if closing.load(Ordering::Relaxed) {
                    done.store(true, Ordering::Relaxed);
                    stream.abort();
                    continue;
                }
                let mut lane = UotLane {
                    writer: None,
                    done,
                    stream,
                    target,
                    used: use_tick,
                };
                if !write_lane_inline(&mut lane, connect, payload) {
                    continue;
                }
                lanes.insert(lane.target.clone(), lane);
                continue;
            }
            let queue = Arc::new(UotQueue::default());
            if !queue.reserve(payload.len()) {
                continue;
            }
            let mut packets = VecDeque::new();
            packets.push_back(UotPacket {
                payload: payload.to_vec(),
                queue: Arc::clone(&queue),
            });
            if wake.is_none() {
                wake = crate::masque_h2::Wake::new();
            }
            let open_wake = wake.clone();
            let tx = open_tx.clone();
            let close = Arc::clone(&closing);
            let open = open.clone();
            let dial = dial.clone();
            let open_key = target.clone();
            let open_target = target.clone();
            let spawned = std::thread::Builder::new()
                .name("ferrox-uot-open".to_owned())
                .spawn(move || {
                    let opened = dial.run(|| {
                        open_uot_stream(&open, connect, &open_target, reply_relay, source, &close)
                    });
                    match opened {
                        Some((stream, done)) => {
                            let cancel = UotCancel::new(&stream, &done);
                            send_open(
                                &tx,
                                open_wake.as_deref(),
                                Ok((open_key, stream, done, cancel)),
                            );
                        }
                        None => send_open(&tx, open_wake.as_deref(), Err(open_key)),
                    }
                });
            if spawned.is_ok() {
                pending.insert(target, PendingUot { packets, queue });
            }
            continue;
        }
        let mut failed = false;
        if let Some(lane) = lanes.get_mut(&target) {
            lane.used = use_tick;
            if lane.done.load(Ordering::Relaxed) {
                failed = true;
            } else if let Some((tx, queue)) = &lane.writer {
                if queue.reserve(payload.len()) {
                    let packet = UotPacket {
                        payload: payload.to_vec(),
                        queue: Arc::clone(queue),
                    };
                    if matches!(tx.try_send(packet), Err(TrySendError::Disconnected(_))) {
                        failed = true;
                    }
                }
            } else if !write_lane_inline(lane, connect, payload) {
                failed = true;
            }
        } else {
            failed = true;
        }
        if failed && let Some(lane) = lanes.remove(&target) {
            lane.done.store(true, Ordering::Relaxed);
            lane.stream.abort();
        }
    }
    closing.store(true, Ordering::Relaxed);
    for (_, lane) in lanes.drain() {
        lane.done.store(true, Ordering::Relaxed);
        lane.stream.abort();
    }
    drop(open_tx);
    while let Ok(opened) = open_rx.try_recv() {
        if let Ok((_, stream, done, _cancel)) = opened {
            done.store(true, Ordering::Relaxed);
            stream.abort();
        }
    }
    // A result that lands after the last poll must still be aborted, not dropped into `finish`.
    let _ = std::thread::Builder::new()
        .name("ferrox-uot-drain".to_owned())
        .spawn(move || {
            while let Ok(opened) = open_rx.recv() {
                if let Ok((_, stream, done, _cancel)) = opened {
                    done.store(true, Ordering::Relaxed);
                    stream.abort();
                }
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{IoSlice, Read, Write};
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Default)]
    struct Recording {
        slices: Arc<Mutex<Vec<(usize, usize)>>>,
        wire: Arc<Mutex<Vec<u8>>>,
    }

    impl Read for Recording {
        fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::from(std::io::ErrorKind::WouldBlock))
        }
    }

    impl Write for Recording {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.write_vectored(&[IoSlice::new(buf)])
        }

        fn write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> std::io::Result<usize> {
            let mut slices = self.slices.lock().expect("slices");
            let mut wire = self.wire.lock().expect("wire");
            let mut total = 0;
            for buf in bufs.iter().filter(|buf| !buf.is_empty()) {
                let bytes: &[u8] = buf;
                slices.push((bytes.as_ptr() as usize, bytes.len()));
                wire.extend_from_slice(bytes);
                total += bytes.len();
            }
            Ok(total)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl UotStream for Recording {
        fn abort(&self) {}
        fn finish(&self) {}
        fn inline_lane() -> bool {
            true
        }
    }

    #[test]
    fn a_uot_inline_lane_frames_the_receive_slice_without_copying_it() {
        let recording = Recording::default();
        let mut lane = UotLane {
            writer: None,
            done: Arc::new(AtomicBool::new(false)),
            stream: recording.clone(),
            target: Destination::Address("192.0.2.1:53".parse().expect("address")),
            used: 1,
        };
        let payload = vec![0xAB; 1200];
        let base = payload.as_ptr() as usize;
        let capacity = payload.capacity();
        assert!(write_lane_inline(&mut lane, true, &payload));
        let slices = recording.slices.lock().expect("slices").clone();
        assert_eq!(slices.len(), 2, "one head slice and the payload slice");
        assert_eq!(slices[0].1, 2, "the connect frame head is two length bytes");
        assert_eq!(
            slices[1],
            (base, payload.len()),
            "the payload slice points into the caller's receive buffer"
        );
        assert_eq!(payload.as_ptr() as usize, base, "the buffer did not move");
        assert_eq!(payload.capacity(), capacity, "and did not grow");
        let wire = recording.wire.lock().expect("wire").clone();
        assert_eq!(
            &wire[..2],
            &u16::try_from(payload.len()).expect("len").to_be_bytes()
        );
        assert_eq!(
            &wire[2..],
            &payload[..],
            "the UoT v2 wire bytes are unchanged"
        );
    }

    #[test]
    fn a_uot_inline_lane_keeps_v1_framing_bytes() {
        let recording = Recording::default();
        let target = Destination::Address("192.0.2.1:53".parse().expect("address"));
        let mut lane = UotLane {
            writer: None,
            done: Arc::new(AtomicBool::new(false)),
            stream: recording.clone(),
            target: target.clone(),
            used: 1,
        };
        let payload = b"hi";
        assert!(write_lane_inline(&mut lane, false, payload));
        let mut expected = Vec::new();
        write_uot_packet(&mut expected, false, &target, payload).expect("reference frame");
        let wire = recording.wire.lock().expect("wire").clone();
        assert_eq!(wire, expected, "the v1 wire bytes are unchanged");
        let slices = recording.slices.lock().expect("slices").clone();
        let caller = payload.as_ptr() as usize;
        assert!(
            slices
                .iter()
                .any(|&(ptr, len)| ptr == caller && len == payload.len()),
            "the v1 payload slice also points at the caller's bytes"
        );
    }

    struct Feed {
        data: Vec<u8>,
        at: usize,
    }

    impl Read for Feed {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let left = self.data.len() - self.at;
            if left == 0 {
                return Err(std::io::Error::from(std::io::ErrorKind::WouldBlock));
            }
            let take = left.min(buf.len());
            buf[..take].copy_from_slice(&self.data[self.at..self.at + take]);
            self.at += take;
            Ok(take)
        }
    }

    #[test]
    fn a_uot_reply_payload_is_sent_from_the_readers_window() {
        let target = Destination::Address("192.0.2.1:53".parse().expect("address"));
        let payload = vec![0x5Au8; 1200];
        let len = u16::try_from(payload.len()).expect("len").to_be_bytes();
        let mut wire = Vec::new();
        for _ in 0..2 {
            wire.extend_from_slice(&len);
            wire.extend_from_slice(&payload);
        }
        let mut feed = Feed { data: wire, at: 0 };
        let mut packets = UotPacketReader::default();
        let mut first = false;
        packets
            .next_with(&mut feed, true, Some(&target), |_, seen| {
                first = seen == payload.as_slice();
            })
            .expect("the first frame parses");
        assert!(first, "the first frame carries the payload");
        assert_eq!(
            packets.buf.len(),
            payload.len() + 2,
            "the second frame stays in the window"
        );
        let base = packets.buf.as_ptr() as usize;
        let end = base + packets.buf.len();
        let capacity = packets.buf.capacity();
        let mut stalled = Recording::default();
        let mut second = false;
        let mut inside = false;
        packets
            .next_with(&mut stalled, true, Some(&target), |_, seen| {
                let ptr = seen.as_ptr() as usize;
                inside = ptr >= base && ptr + seen.len() <= end;
                second = seen == payload.as_slice();
            })
            .expect("the buffered frame parses without another read");
        assert!(second, "the second frame carries the payload");
        assert!(
            inside,
            "the payload slice handed to the send points inside the reader's window"
        );
        assert_eq!(
            packets.buf.as_ptr() as usize,
            base,
            "the window did not move"
        );
        assert_eq!(packets.buf.capacity(), capacity, "and did not grow");
    }
}
