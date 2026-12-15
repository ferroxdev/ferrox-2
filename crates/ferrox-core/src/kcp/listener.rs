use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::thread;
use std::time::Duration;

use super::config::Config;
use super::hop::{Hop, HopSpec};
use super::icmp::{Client as IcmpClient, Server as IcmpServer};
use super::xdns::{Resolver, XdnsClient, XdnsServer};

/// The room a read is received into: the largest coalesced run the send side
/// can make. A `UDP_GRO` run is a whole number of datagrams, capped at two and
/// at the UDP payload limit.
const DATAGRAM_MAX: usize = 65_536;

/// A socket operation may not park the shared scheduler indefinitely.
const SOCKET_TIMEOUT: Duration = Duration::from_millis(50);

/// A plain lane sends equal runs with `UDP_SEGMENT`; asking the kernel to
/// coalesce them on the way back makes the peer read the run in one call. KCP
/// frames are self-delimiting, so a coalesced buffer parses as the segments it
/// carries. Best effort: a kernel without the option keeps one read per datagram.
#[cfg(target_os = "linux")]
fn arm_gro(sock: &UdpSocket) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    let on: libc::c_int = 1;
    // SAFETY: `on` is a live `c_int` of the length the kernel reads.
    let set = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::SOL_UDP,
            libc::UDP_GRO,
            std::ptr::addr_of!(on).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if set == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(not(target_os = "linux"))]
fn arm_gro(_sock: &UdpSocket) -> io::Result<()> {
    Ok(())
}

fn plain_lane(config: &Config) -> bool {
    config.mask.is_empty() && config.noise.is_none()
}

fn arm_timeouts(sock: &UdpSocket, gro: bool) -> io::Result<()> {
    if gro {
        let _ = arm_gro(sock);
    }
    sock.set_read_timeout(Some(SOCKET_TIMEOUT))?;
    sock.set_write_timeout(Some(SOCKET_TIMEOUT))
}

use super::connection::{ConnMetadata, Connection, write_with_retry};
use super::mask::Encoder;
use super::segment::{Command, Segment, read_segment};

type Writer = Box<dyn FnMut(&[&[u8]]) -> io::Result<()> + Send>;

static NEXT_CONVERSATION: AtomicU16 = AtomicU16::new(1);

fn next_conversation() -> u16 {
    NEXT_CONVERSATION.fetch_add(1, Ordering::Relaxed) % 65535 + 1
}

fn parse_segments(buf: &[u8], out: &mut Vec<Segment>, take: &super::segment::TakePayload<'_>) {
    out.clear();
    let mut rest = buf;
    while let Some((seg, tail)) = read_segment(rest, take) {
        out.push(seg);
        rest = tail;
    }
}

/// A `UDP_GRO` read can carry segments from more than one conversation when a
/// client shares one socket. Route each conversation to its own session instead
/// of feeding the whole buffer to the one the first segment named.
fn deliver_client(
    sessions: &Mutex<HashMap<u16, Weak<Connection>>>,
    first: &Arc<Connection>,
    conv: u16,
    segs: &mut Vec<Segment>,
) -> usize {
    if segs.iter().all(|seg| seg.conversation() == conv) {
        return if first.input(segs) { 1 } else { 0 };
    }
    let mut groups: HashMap<u16, Vec<Segment>> = HashMap::new();
    for seg in segs.drain(..) {
        groups.entry(seg.conversation()).or_default().push(seg);
    }
    let mut accepted = 0;
    for (group_conv, mut group) in groups {
        let session = if group_conv == conv {
            Some(Arc::clone(first))
        } else {
            sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&group_conv)
                .and_then(Weak::upgrade)
        };
        if session.is_some_and(|session| session.input(&mut group)) {
            accepted += 1;
        }
    }
    accepted
}

fn deliver_server(
    inner: &ListenerInner,
    src: SocketAddr,
    first: &Arc<Connection>,
    conv: u16,
    segs: &mut Vec<Segment>,
) -> bool {
    if segs.iter().all(|seg| seg.conversation() == conv) {
        return first.input(segs);
    }
    let mut groups: HashMap<u16, Vec<Segment>> = HashMap::new();
    for seg in segs.drain(..) {
        groups.entry(seg.conversation()).or_default().push(seg);
    }
    let mut accepted = false;
    for (group_conv, mut group) in groups {
        let session = if group_conv == conv {
            Some(Arc::clone(first))
        } else {
            inner
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&(src, group_conv))
                .cloned()
        };
        if let Some(session) = session {
            let group_accepted = session.input(&mut group);
            if group_conv == conv {
                accepted = group_accepted;
            }
        }
    }
    accepted
}

/// The conversation a datagram belongs to, from its first four bytes, so the accept loop has a session to lend payload buffers from before parsing.
fn peek_conversation(buf: &[u8]) -> Option<(u16, bool)> {
    if buf.len() < 4 {
        return None;
    }
    let conv = u16::from_be_bytes(buf[0..2].try_into().ok()?);
    Some((conv, buf[2] == Command::Terminate.to_byte()))
}

/// The room a read is received into; the feed thread reuses it, so the zero pass is paid once.
fn datagram_room() -> Vec<u8> {
    vec![0u8; DATAGRAM_MAX]
}

/// Hand one flush's datagrams to the socket: Linux takes the whole batch in one `sendmmsg`, every other platform keeps one send per datagram. Each datagram stays its own wire packet, so the bytes the peer reads do not move.
#[cfg(target_os = "linux")]
fn send_many(sock: &UdpSocket, remote: Option<SocketAddr>, datagrams: &[&[u8]]) -> io::Result<()> {
    // A lone datagram is a control message or ack: `sendmmsg`'s array setup costs more than the one `sendto` it replaces.
    if let [data] = datagrams {
        return write_with_retry(|| match remote {
            Some(addr) => sock.send_to(data, addr).map(|_| ()),
            None => sock.send(data).map(|_| ()),
        });
    }
    send_many_linux(sock, remote, datagrams)
}

#[cfg(not(target_os = "linux"))]
fn send_many(sock: &UdpSocket, remote: Option<SocketAddr>, datagrams: &[&[u8]]) -> io::Result<()> {
    for data in datagrams {
        write_with_retry(|| match remote {
            Some(addr) => sock.send_to(data, addr).map(|_| ()),
            None => sock.send(data).map(|_| ()),
        })?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
static GSO_SUPPORTED: AtomicBool = AtomicBool::new(cfg!(target_arch = "x86_64"));

/// How many segments one `UDP_SEGMENT` run may carry. Kept below the send
/// batch because a full window as one skb outran the peer on the KCP cell.
#[cfg(target_os = "linux")]
const GSO_BATCH: usize = 2;

#[cfg(all(test, target_os = "linux"))]
static GSO_WRITES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// The longest run `UDP_SEGMENT` can coalesce: equal segments followed by at
/// most one shorter tail. The kernel cuts the run back into the same datagrams
/// `sendmmsg` would have written, so no byte on the wire moves.
#[cfg(target_os = "linux")]
fn gso_run(datagrams: &[&[u8]], max_payload: usize) -> Option<(usize, u16, usize)> {
    let gso = datagrams.first()?.len();
    if gso == 0 || gso > u16::MAX as usize || gso > max_payload {
        return None;
    }
    let mut total = gso;
    let mut end = 1;
    while end < datagrams.len() && end < GSO_BATCH {
        let len = datagrams[end].len();
        if len > gso || total.saturating_add(len) > max_payload {
            break;
        }
        total += len;
        end += 1;
        if len < gso {
            break;
        }
    }
    (end > 1).then_some((end, gso as u16, total))
}

/// One `sendmsg` with a `UDP_SEGMENT` control message: each datagram is its own
/// iovec, the kernel splits and checksums every segment, and the run costs one
/// header instead of `sendmmsg`'s one per message.
#[cfg(target_os = "linux")]
fn send_segments(
    sock: &UdpSocket,
    target: Option<&socket2::SockAddr>,
    iovecs: &mut [libc::iovec],
    gso: u16,
) -> io::Result<usize> {
    use std::os::fd::AsRawFd;

    const UDP_SEGMENT: libc::c_int = 103;
    #[repr(align(8))]
    struct Control([u8; 32]);
    let space = unsafe { libc::CMSG_SPACE(2) } as usize;
    let mut control = Control([0u8; 32]);
    if space > control.0.len() {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    // SAFETY: `control` is aligned and large enough for one two-byte control message, which the calls below fill before the header names it.
    unsafe {
        let header = control.0.as_mut_ptr().cast::<libc::cmsghdr>();
        (*header).cmsg_level = libc::IPPROTO_UDP;
        (*header).cmsg_type = UDP_SEGMENT;
        (*header).cmsg_len = libc::CMSG_LEN(2) as _;
        std::ptr::copy_nonoverlapping(gso.to_ne_bytes().as_ptr(), libc::CMSG_DATA(header), 2);
    }
    let (name, name_len) = match target {
        Some(target) => (target.as_ptr().cast_mut().cast(), target.len()),
        None => (std::ptr::null_mut(), 0),
    };
    let message = libc::msghdr {
        msg_name: name,
        msg_namelen: name_len,
        msg_iov: iovecs.as_mut_ptr(),
        msg_iovlen: iovecs.len(),
        msg_control: control.0.as_mut_ptr().cast(),
        msg_controllen: space as _,
        msg_flags: 0,
    };
    // SAFETY: the name, iovecs and control all outlive the call, and the kernel only reads them.
    let sent = unsafe { libc::sendmsg(sock.as_raw_fd(), &raw const message, 0) };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }
    #[cfg(test)]
    GSO_WRITES.fetch_add(1, Ordering::Relaxed);
    Ok(sent as usize)
}

#[cfg(target_os = "linux")]
fn send_many_linux(
    sock: &UdpSocket,
    remote: Option<SocketAddr>,
    datagrams: &[&[u8]],
) -> io::Result<()> {
    use std::os::fd::AsRawFd;

    let target = remote.map(socket2::SockAddr::from);
    let max_payload = if remote.is_some_and(|addr| addr.is_ipv6()) {
        65_527
    } else {
        65_507
    };
    let mut done = 0usize;
    let mut attempts = 0u32;
    while done < datagrams.len() {
        let rest = &datagrams[done..];
        let rest = &rest[..rest.len().min(super::window::SEND_BATCH)];
        if GSO_SUPPORTED.load(Ordering::Relaxed)
            && let Some((run, gso, total)) = gso_run(rest, max_payload)
        {
            let mut iovs: [libc::iovec; super::window::SEND_BATCH] = unsafe { std::mem::zeroed() };
            for (at, data) in rest[..run].iter().enumerate() {
                iovs[at] = libc::iovec {
                    iov_base: data.as_ptr().cast_mut().cast(),
                    iov_len: data.len(),
                };
            }
            match send_segments(sock, target.as_ref(), &mut iovs[..run], gso) {
                Ok(sent) if sent >= total => {
                    done += run;
                    attempts = 0;
                    continue;
                }
                Ok(sent) if sent >= usize::from(gso) => {
                    done += (sent / usize::from(gso)).min(run);
                    attempts = 0;
                    continue;
                }
                Ok(_) => {}
                Err(error) => {
                    if matches!(
                        error.raw_os_error(),
                        Some(libc::EINVAL | libc::EIO | libc::ENOPROTOOPT | libc::EOPNOTSUPP)
                    ) {
                        GSO_SUPPORTED.store(false, Ordering::Relaxed);
                    }
                }
            }
        }
        let rest = &datagrams[done..];
        let rest = &rest[..rest.len().min(super::window::SEND_BATCH)];
        let count = rest.len();
        let mut msgs: [libc::mmsghdr; super::window::SEND_BATCH] = unsafe { std::mem::zeroed() };
        let mut iovs: [libc::iovec; super::window::SEND_BATCH] = unsafe { std::mem::zeroed() };
        for at in 0..count {
            iovs[at] = libc::iovec {
                iov_base: rest[at].as_ptr().cast_mut().cast(),
                iov_len: rest[at].len(),
            };
            let msg = &mut msgs[at].msg_hdr;
            msg.msg_iov = std::ptr::addr_of_mut!(iovs[at]);
            msg.msg_iovlen = 1;
            if let Some(target) = &target {
                msg.msg_name = target.as_ptr().cast_mut().cast();
                msg.msg_namelen = target.len();
            }
        }
        // SAFETY: every `msghdr` points at a live iovec and a live datagram for the length the kernel reads, and the destination storage outlives the call.
        let sent = unsafe {
            libc::sendmmsg(
                sock.as_raw_fd(),
                msgs.as_mut_ptr(),
                count as libc::c_uint,
                0,
            )
        };
        if sent < 0 {
            let error = io::Error::last_os_error();
            if super::connection::transient(&error) && attempts < super::connection::WRITE_ATTEMPTS
            {
                attempts += 1;
                continue;
            }
            return Err(error);
        }
        if sent == 0 {
            return Err(io::Error::other("sendmmsg sent no datagrams"));
        }
        attempts = 0;
        done += sent as usize;
    }
    Ok(())
}

/// The socket a client dial sends and reads through: one fixed flow, a
/// `udphop` schedule that moves the source and/or destination, or the `xicmp`
/// ICMP carrier.
enum ClientSock {
    Plain(UdpSocket),
    Hop(Arc<Hop>),
    Icmp(Arc<IcmpClient>),
    Xdns(Arc<XdnsClient>),
}

impl ClientSock {
    fn send_one(&self, data: &[u8]) -> io::Result<()> {
        match self {
            Self::Plain(sock) => sock.send(data).map(|_| ()),
            Self::Hop(hop) => hop.send(data).map(|_| ()),
            Self::Icmp(icmp) => icmp.send(data),
            Self::Xdns(xdns) => xdns.send(data),
        }
    }

    fn send_many(&self, datagrams: &[&[u8]]) -> io::Result<()> {
        match self {
            Self::Plain(sock) => send_many(sock, None, datagrams),
            Self::Hop(_) | Self::Icmp(_) | Self::Xdns(_) => {
                for data in datagrams {
                    write_with_retry(|| self.send_one(data))?;
                }
                Ok(())
            }
        }
    }
}

/// Every conversation to one remote shares one UDP socket and one feed thread; the server keys
/// sessions by `(source, conversation)`, so the source port is the outbound's, not the flow's.
struct ClientSocket {
    sock: ClientSock,
    local: SocketAddr,
    remote: SocketAddr,
    config: Config,
    sessions: Mutex<HashMap<u16, Weak<Connection>>>,
    live: AtomicU16,
    cached: bool,
}

impl ClientSocket {
    fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        match &self.sock {
            ClientSock::Plain(sock) => sock.recv(buf),
            ClientSock::Hop(hop) => hop.recv(buf, Duration::from_millis(50)).map(|(n, _)| n),
            ClientSock::Icmp(icmp) => icmp.recv(buf),
            ClientSock::Xdns(xdns) => xdns.recv(buf),
        }
    }
}

fn hop_active(spec: &HopSpec) -> bool {
    spec.local || spec.remote || spec.remote_once
}

static CLIENTS: Mutex<Vec<Arc<ClientSocket>>> = Mutex::new(Vec::new());

fn peer_rejected(config: &Config, remote: SocketAddr) -> bool {
    config
        .filters
        .iter()
        .any(|filter| filter.rejects(Some(remote.ip())))
}

fn client_for(remote: SocketAddr, config: &Config) -> io::Result<Arc<ClientSocket>> {
    if config.xdns.is_some() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "kcp dial with xdns needs dial_xdns",
        ));
    }
    if peer_rejected(config, remote) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "kcp dial peer rejected by source filter",
        ));
    }
    let mut clients = CLIENTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(client) = clients
        .iter()
        .find(|client| client.remote == remote && &client.config == config)
    {
        client.live.fetch_add(1, Ordering::SeqCst);
        return Ok(Arc::clone(client));
    }
    let bind = if remote.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let sock = if let Some(icmp) = config.icmp.as_ref() {
        ClientSock::Icmp(Arc::new(IcmpClient::open(icmp, remote.ip())?))
    } else {
        match config.hop.as_ref() {
            Some(spec) if hop_active(spec) => {
                ClientSock::Hop(Arc::new(Hop::open(spec.clone(), remote, bind)?))
            }
            _ => {
                let sock = UdpSocket::bind(bind)?;
                sock.connect(remote)?;
                arm_timeouts(&sock, plain_lane(config))?;
                ClientSock::Plain(sock)
            }
        }
    };
    let local = match &sock {
        ClientSock::Plain(sock) => sock.local_addr()?,
        ClientSock::Hop(hop) => hop.local_addr()?,
        ClientSock::Icmp(icmp) => icmp.local_addr(),
        ClientSock::Xdns(_) => SocketAddr::from(([0, 0, 0, 0], 0)),
    };
    let client = Arc::new(ClientSocket {
        sock,
        local,
        remote,
        config: config.clone(),
        sessions: Mutex::new(HashMap::new()),
        live: AtomicU16::new(1),
        cached: true,
    });
    let weak = Arc::downgrade(&client);
    thread::Builder::new()
        .name("kcp-feed".to_owned())
        .spawn(move || feed_client(&weak))
        .map_err(|e| io::Error::other(format!("kcp feed thread: {e}")))?;
    clients.push(Arc::clone(&client));
    Ok(client)
}

fn release_client(
    client: &Arc<ClientSocket>,
    conv: u16,
    session: &Mutex<Option<Weak<Connection>>>,
) {
    let closing = session
        .lock()
        .ok()
        .and_then(|cell| cell.as_ref().and_then(Weak::upgrade));
    let mut sessions = client
        .sessions
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let remove = match sessions.get(&conv) {
        None => false,
        Some(held) => match (held.upgrade(), &closing) {
            (None, _) => true,
            (Some(current), Some(closing)) => Arc::ptr_eq(&current, closing),
            (Some(_), None) => false,
        },
    };
    if remove {
        sessions.remove(&conv);
    }
    drop(sessions);
    if !client.cached {
        return;
    }
    let mut clients = CLIENTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if client.live.fetch_sub(1, Ordering::SeqCst) == 1 {
        clients.retain(|held| !Arc::ptr_eq(held, client));
    }
}

fn feed_client(weak: &Weak<ClientSocket>) {
    let mut buf = datagram_room();
    let mut segs: Vec<Segment> = Vec::new();
    loop {
        let Some(client) = weak.upgrade() else {
            break;
        };
        match client.recv(&mut buf) {
            Ok(n) => {
                let Some(framed) = client.config.mask.decode_in_place(&mut buf[..n]) else {
                    continue; // fails the mask's own check: the reference drops the packet
                };
                let Some((conv, _)) = peek_conversation(framed) else {
                    continue;
                };
                let session = client
                    .sessions
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .get(&conv)
                    .and_then(Weak::upgrade);
                let Some(session) = session else {
                    continue;
                };
                parse_segments(framed, &mut segs, &|| session.take_payload());
                if !segs.is_empty() {
                    let _ = deliver_client(&client.sessions, &session, conv, &mut segs);
                }
            }
            Err(ref e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) => {}
            Err(_) => break,
        }
    }
}

fn start(
    client: &Arc<ClientSocket>,
    addr: SocketAddr,
    config: Config,
    conv: u16,
    stop: Option<Arc<AtomicBool>>,
) -> io::Result<Arc<Connection>> {
    let mut conv = conv;
    for _ in 0..65535 {
        let in_use = client
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains_key(&conv);
        if !in_use {
            break;
        }
        conv = next_conversation();
    }
    let sock_w = match &client.sock {
        ClientSock::Plain(sock) => match sock.try_clone() {
            Ok(sock) => ClientSock::Plain(sock),
            Err(e) => {
                let unstarted = Mutex::new(None);
                release_client(client, conv, &unstarted);
                return Err(e);
            }
        },
        ClientSock::Hop(hop) => ClientSock::Hop(Arc::clone(hop)),
        ClientSock::Icmp(icmp) => ClientSock::Icmp(Arc::clone(icmp)),
        ClientSock::Xdns(xdns) => ClientSock::Xdns(Arc::clone(xdns)),
    };
    // A masked dial wraps the socket writer in the encoder; an unmasked dial keeps the previous closure untouched.
    let noise = config.noise.as_ref().map(|noise| noise.fork());
    let writer: Writer = if config.mask.is_empty() && noise.is_none() {
        Box::new(move |datagrams: &[&[u8]]| sock_w.send_many(datagrams))
    } else if let Some(noise) = noise {
        let remote = addr.to_string();
        Box::new(move |datagrams: &[&[u8]]| {
            for data in datagrams {
                let mut error = None;
                let written = noise.write(data, &remote, &mut |wire| {
                    error = write_with_retry(|| sock_w.send_one(wire)).err();
                });
                if written.is_none() {
                    return Err(io::Error::other("no entropy for the mask"));
                }
                if let Some(error) = error {
                    return Err(error);
                }
            }
            Ok(())
        })
    } else {
        let mut enc = Encoder::new(&config.mask);
        Box::new(move |datagrams: &[&[u8]]| {
            for data in datagrams {
                let Some(wire) = enc.encode(data) else {
                    return Err(io::Error::other("no entropy for the mask"));
                };
                write_with_retry(|| sock_w.send_one(wire))?;
            }
            Ok(())
        })
    };
    let closer_client = Arc::clone(client);
    let closer_session = Arc::new(Mutex::new(None));
    let closer_cell = Arc::clone(&closer_session);
    let closer = Box::new(move || {
        release_client(&closer_client, conv, &closer_cell);
        if let Some(stop) = stop.as_ref() {
            stop.store(true, Ordering::Relaxed);
        }
    });
    let connection = Connection::new_unstarted(
        ConnMetadata {
            local: client.local,
            remote: addr,
            conversation: conv,
        },
        writer,
        closer,
        config,
    );
    if let Ok(mut cell) = closer_session.lock() {
        *cell = Some(Arc::downgrade(&connection));
    }
    client
        .sessions
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(conv, Arc::downgrade(&connection));
    connection.start();
    Ok(connection)
}

pub fn dial(addr: SocketAddr, config: Config, conv: u16) -> io::Result<Arc<Connection>> {
    config
        .validate_for(addr.is_ipv6())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let client = client_for(addr, &config)?;
    start(&client, addr, config, conv, None)
}

/// A dial over a socket this tree already opened, so a carrier can ride a named outbound
/// instead of binding its own. The socket must already be connected to the carrier, and it is
/// put on a 50 ms read timeout so the feed thread can notice a session that has gone.
pub fn dial_with(
    sock: UdpSocket,
    addr: SocketAddr,
    config: Config,
    conv: u16,
    stop: Arc<AtomicBool>,
) -> io::Result<Arc<Connection>> {
    dial_with_hook(sock, addr, config, conv, stop, None)
}

/// `dial_with` with a bind hook for hop rotations, so the carrier's egress options survive every move.
pub fn dial_with_hook(
    sock: UdpSocket,
    addr: SocketAddr,
    config: Config,
    conv: u16,
    stop: Arc<AtomicBool>,
    bind_hook: Option<super::hop::BindHook>,
) -> io::Result<Arc<Connection>> {
    if let Err(error) = config.validate_for(addr.is_ipv6()) {
        stop.store(true, Ordering::Relaxed);
        return Err(io::Error::new(io::ErrorKind::InvalidInput, error));
    }
    if peer_rejected(&config, addr) {
        stop.store(true, Ordering::Relaxed);
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "kcp dial peer rejected by source filter",
        ));
    }
    if config.icmp.is_some() || config.xdns.is_some() {
        stop.store(true, Ordering::Relaxed);
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "kcp dial over a caller socket cannot ride xicmp or xdns",
        ));
    }
    let local = sock.local_addr().inspect_err(|_| {
        stop.store(true, Ordering::Relaxed);
    })?;
    let sock = match config.hop.as_ref() {
        Some(spec) if hop_active(spec) => {
            match Hop::adopt_with(spec.clone(), sock, addr, bind_hook) {
                Ok(hop) => ClientSock::Hop(Arc::new(hop)),
                Err(error) => {
                    stop.store(true, Ordering::Relaxed);
                    return Err(error);
                }
            }
        }
        _ => {
            arm_timeouts(&sock, plain_lane(&config)).inspect_err(|_| {
                stop.store(true, Ordering::Relaxed);
            })?;
            ClientSock::Plain(sock)
        }
    };
    let client = Arc::new(ClientSocket {
        sock,
        local,
        remote: addr,
        config: config.clone(),
        sessions: Mutex::new(HashMap::new()),
        live: AtomicU16::new(1),
        cached: false,
    });
    let weak = Arc::downgrade(&client);
    thread::Builder::new()
        .name("kcp-feed".to_owned())
        .spawn(move || feed_client(&weak))
        .map_err(|e| {
            stop.store(true, Ordering::Relaxed);
            io::Error::other(format!("kcp feed thread: {e}"))
        })?;
    let fail_stop = Arc::clone(&stop);
    start(&client, addr, config, conv, Some(stop)).inspect_err(|_| {
        fail_stop.store(true, Ordering::Relaxed);
    })
}

/// A dial whose KCP datagrams ride as DNS queries and answers instead of UDP.
/// The `resolvers` are the app's transports; the config's `xdns` names the
/// domains the queries are dressed in.
///
/// # Errors
///
/// The config lacks an `xdns` payload, combines it with another carrier, or the
/// client cannot start.
pub fn dial_xdns(
    addr: SocketAddr,
    config: Config,
    conv: u16,
    resolvers: Vec<Box<dyn Resolver>>,
    stop: Arc<AtomicBool>,
) -> io::Result<Arc<Connection>> {
    if let Err(error) = config.validate_for(addr.is_ipv6()) {
        stop.store(true, Ordering::Relaxed);
        return Err(io::Error::new(io::ErrorKind::InvalidInput, error));
    }
    let Some(xdns_config) = config.xdns.clone() else {
        stop.store(true, Ordering::Relaxed);
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "kcp dial with xdns needs an xdns block",
        ));
    };
    if config.icmp.is_some() {
        stop.store(true, Ordering::Relaxed);
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "kcp dial cannot ride both xicmp and xdns",
        ));
    }
    let client = match XdnsClient::new(&xdns_config, resolvers) {
        Ok(client) => client,
        Err(error) => {
            stop.store(true, Ordering::Relaxed);
            return Err(io::Error::new(io::ErrorKind::InvalidInput, error));
        }
    };
    let client = Arc::new(ClientSocket {
        sock: ClientSock::Xdns(client),
        local: SocketAddr::from(([0, 0, 0, 0], 0)),
        remote: addr,
        config: config.clone(),
        sessions: Mutex::new(HashMap::new()),
        live: AtomicU16::new(1),
        cached: false,
    });
    let weak = Arc::downgrade(&client);
    thread::Builder::new()
        .name("kcp-feed".to_owned())
        .spawn(move || feed_client(&weak))
        .map_err(|e| {
            stop.store(true, Ordering::Relaxed);
            io::Error::other(format!("kcp feed thread: {e}"))
        })?;
    let fail_stop = Arc::clone(&stop);
    start(&client, addr, config, conv, Some(stop)).inspect_err(|_| {
        fail_stop.store(true, Ordering::Relaxed);
    })
}

#[must_use]
pub fn fresh_conversation() -> u16 {
    next_conversation()
}

/// The socket a listener feeds from: a bound UDP socket, or the `xicmp` server
/// whose synthetic `fd00::` addresses the session table keys on.
#[derive(Clone)]
enum ServerSock {
    Udp(Arc<UdpSocket>),
    Icmp(Arc<IcmpServer>),
    Xdns(Arc<XdnsServer>),
}

impl ServerSock {
    fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        match self {
            Self::Udp(sock) => sock.recv_from(buf),
            Self::Icmp(icmp) => icmp.recv_from(buf),
            Self::Xdns(xdns) => xdns.recv_from(buf),
        }
    }

    fn send_to(&self, data: &[u8], addr: SocketAddr) -> io::Result<usize> {
        match self {
            Self::Udp(sock) => sock.send_to(data, addr),
            Self::Icmp(icmp) => icmp.send_to(data, addr),
            Self::Xdns(xdns) => xdns.send_to(data, addr),
        }
    }

    fn send_many(&self, addr: SocketAddr, datagrams: &[&[u8]]) -> io::Result<()> {
        match self {
            Self::Udp(sock) => send_many(sock, Some(addr), datagrams),
            Self::Icmp(_) | Self::Xdns(_) => {
                for data in datagrams {
                    write_with_retry(|| self.send_to(data, addr).map(|_| ()))?;
                }
                Ok(())
            }
        }
    }
}

pub struct Listener {
    inner: Arc<ListenerInner>,
}

struct ListenerInner {
    sessions: Mutex<HashMap<(SocketAddr, u16), Arc<Connection>>>,
    ready: Mutex<VecDeque<Arc<Connection>>>,
    ready_cv: Condvar,
    config: Config,
    closed: AtomicBool,
    close_done: Mutex<bool>,
    close_cv: Condvar,
    feed_done: Mutex<bool>,
    feed_cv: Condvar,
    addr: SocketAddr,
    #[cfg(test)]
    sock: ServerSock,
}

impl std::fmt::Debug for Listener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Listener").finish_non_exhaustive()
    }
}

struct FeedDoneGuard(std::sync::Weak<ListenerInner>);

impl Drop for FeedDoneGuard {
    fn drop(&mut self) {
        if let Some(inner) = self.0.upgrade() {
            *inner
                .feed_done
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = true;
            inner.feed_cv.notify_all();
        }
    }
}

impl Listener {
    pub fn bind(addr: SocketAddr, config: Config) -> io::Result<Self> {
        Self::with_socket(UdpSocket::bind(addr)?, config)
    }

    /// A listener over a socket the caller bound and armed, so an inbound's `sockopt` lands before the port is claimed.
    pub fn with_socket(sock: UdpSocket, config: Config) -> io::Result<Self> {
        if config.xdns.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "kcp listener with xdns needs with_xdns",
            ));
        }
        let local = sock.local_addr()?;
        config
            .validate_for(local.is_ipv6())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        sock.set_nonblocking(false)?;
        arm_timeouts(&sock, plain_lane(&config))?;
        Ok(Self::spawn(ServerSock::Udp(Arc::new(sock)), local, config))
    }

    /// A listener over a `xicmp` server; accepted sessions key on the synthetic
    /// address a client id maps to, so a reply finds the record it recorded.
    pub fn with_icmp(icmp: Arc<IcmpServer>, config: Config) -> io::Result<Self> {
        if config.xdns.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "kcp listener cannot ride both xicmp and xdns",
            ));
        }
        let local = icmp.local_addr();
        Ok(Self::spawn(ServerSock::Icmp(icmp), local, config))
    }

    /// A listener whose KCP datagrams arrive as DNS queries on `sock`; accepted
    /// sessions key on the synthetic `fd00::` address a client id maps to.
    ///
    /// # Errors
    ///
    /// The config lacks an `xdns` payload, or the server cannot start.
    pub fn with_xdns(sock: UdpSocket, config: Config) -> io::Result<Self> {
        let local = sock.local_addr()?;
        config
            .validate_for(local.is_ipv6())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let Some(xdns) = config.xdns.clone() else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "kcp listener with xdns needs an xdns block",
            ));
        };
        if config.icmp.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "kcp listener cannot ride both xicmp and xdns",
            ));
        }
        let server = XdnsServer::open(sock, &xdns)?;
        Ok(Self::spawn(ServerSock::Xdns(server), local, config))
    }

    #[allow(clippy::too_many_lines)]
    fn spawn(sock: ServerSock, local: SocketAddr, config: Config) -> Self {
        let inner = Arc::new(ListenerInner {
            sessions: Mutex::new(HashMap::new()),
            ready: Mutex::new(VecDeque::new()),
            ready_cv: Condvar::new(),
            config,
            closed: AtomicBool::new(false),
            close_done: Mutex::new(false),
            close_cv: Condvar::new(),
            feed_done: Mutex::new(false),
            feed_cv: Condvar::new(),
            addr: local,
            #[cfg(test)]
            sock: sock.clone(),
        });
        let sock_r = sock;
        let weak = Arc::downgrade(&inner);
        thread::spawn(move || {
            let _feed_guard = FeedDoneGuard(weak.clone());
            let mut buf = datagram_room();
            let mut segs: Vec<Segment> = Vec::new();
            loop {
                {
                    let Some(inner) = weak.upgrade() else { break };
                    if inner.closed.load(Ordering::SeqCst) {
                        break;
                    }
                }
                match sock_r.recv_from(&mut buf) {
                    Ok((n, src)) => {
                        let Some(inner) = weak.upgrade() else { break };
                        if inner.closed.load(Ordering::SeqCst) {
                            break;
                        }
                        if inner
                            .config
                            .filters
                            .iter()
                            .any(|filter| filter.rejects(Some(src.ip())))
                        {
                            continue;
                        }
                        // The mask strips in place before the conversation is read: a datagram failing the hash or the tag never reaches the session table.
                        let Some(framed) = inner.config.mask.decode_in_place(&mut buf[..n]) else {
                            continue;
                        };
                        let Some((conv, terminates)) = peek_conversation(framed) else {
                            continue;
                        };
                        let key = (src, conv);
                        let existing = inner
                            .sessions
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .get(&key)
                            .cloned();
                        if let Some(session) = existing {
                            parse_segments(framed, &mut segs, &|| session.take_payload());
                            if segs.is_empty() {
                                continue;
                            }
                            deliver_server(&inner, src, &session, conv, &mut segs);
                            continue;
                        }
                        if terminates {
                            continue;
                        }
                        let sock_w = sock_r.clone();
                        let noise = inner.config.noise.clone();
                        let writer: Writer = if inner.config.mask.is_empty() && noise.is_none() {
                            Box::new(move |datagrams: &[&[u8]]| sock_w.send_many(src, datagrams))
                        } else if let Some(noise) = noise {
                            let remote = src.to_string();
                            Box::new(move |datagrams: &[&[u8]]| {
                                for data in datagrams {
                                    let mut error = None;
                                    let written = noise.write(data, &remote, &mut |wire| {
                                        error = write_with_retry(|| {
                                            sock_w.send_to(wire, src).map(|_| ())
                                        })
                                        .err();
                                    });
                                    if written.is_none() {
                                        return Err(io::Error::other("no entropy for the mask"));
                                    }
                                    if let Some(error) = error {
                                        return Err(error);
                                    }
                                }
                                Ok(())
                            })
                        } else {
                            let mut enc = Encoder::new(&inner.config.mask);
                            Box::new(move |datagrams: &[&[u8]]| {
                                for data in datagrams {
                                    let Some(wire) = enc.encode(data) else {
                                        return Err(io::Error::other("no entropy for the mask"));
                                    };
                                    write_with_retry(|| sock_w.send_to(wire, src).map(|_| ()))?;
                                }
                                Ok(())
                            })
                        };
                        let sessions_slot = Arc::downgrade(&inner);
                        let closer: Box<dyn FnOnce() + Send> = Box::new(move || {
                            if let Some(inner) = sessions_slot.upgrade() {
                                inner
                                    .ready
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                                    .retain(|conn| {
                                        conn.remote_addr() != key.0 || conn.conversation() != key.1
                                    });
                                inner
                                    .sessions
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                                    .remove(&key);
                            }
                        });
                        {
                            let sessions = inner
                                .sessions
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            if inner.closed.load(Ordering::SeqCst)
                                || sessions.len() >= inner.config.max_sessions
                            {
                                continue;
                            }
                        }
                        let local = inner.addr;
                        let session = Connection::new(
                            ConnMetadata {
                                local,
                                remote: src,
                                conversation: conv,
                            },
                            writer,
                            closer,
                            inner.config.clone(),
                        );
                        {
                            let mut sessions = inner
                                .sessions
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            if inner.closed.load(Ordering::SeqCst)
                                || sessions.len() >= inner.config.max_sessions
                            {
                                drop(sessions);
                                session.terminate();
                                continue;
                            }
                            sessions.insert(key, Arc::clone(&session));
                        }
                        parse_segments(framed, &mut segs, &|| session.take_payload());
                        if segs.is_empty() {
                            inner
                                .sessions
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .remove(&key);
                            continue;
                        }
                        if !deliver_server(&inner, src, &session, conv, &mut segs) {
                            inner
                                .sessions
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .remove(&key);
                            continue;
                        }
                        if session.state() == super::connection::State::Terminated {
                            continue;
                        }
                        let mut ready = inner
                            .ready
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        if inner.closed.load(Ordering::SeqCst) {
                            drop(ready);
                            inner
                                .sessions
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .remove(&key);
                            session.terminate();
                            continue;
                        }
                        ready.push_back(session);
                        drop(ready);
                        inner.ready_cv.notify_all();
                    }
                    Err(ref e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                        ) => {}
                    Err(_) => break,
                }
            }
            drop(sock_r);
            if let Some(inner) = weak.upgrade() {
                *inner
                    .feed_done
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = true;
                inner.feed_cv.notify_all();
            }
        });
        Self { inner }
    }

    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.inner.addr
    }

    pub fn accept(&self) -> io::Result<Arc<Connection>> {
        let mut ready = self
            .inner
            .ready
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        loop {
            if self.inner.closed.load(Ordering::SeqCst) {
                ready.clear();
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "listener closed"));
            }
            if let Some(conn) = ready.pop_front() {
                return Ok(conn);
            }
            ready = self
                .inner
                .ready_cv
                .wait(ready)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }

    pub fn close(&self) {
        self.inner.closed.store(true, Ordering::SeqCst);
        let sessions = std::mem::take(
            &mut *self
                .inner
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        for (_, conn) in sessions {
            conn.terminate();
        }
        self.inner
            .ready
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
        self.inner.ready_cv.notify_all();
        if let Ok(mut done) = self.inner.close_done.lock() {
            *done = true;
            self.inner.close_cv.notify_all();
        }
    }

    /// Wait for both session termination and the feed thread's socket release, so a closed listener has relinquished its port.
    pub fn wait_closed(&self) {
        let mut closed = self
            .inner
            .close_done
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while !*closed {
            closed = self
                .inner
                .close_cv
                .wait(closed)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        drop(closed);
        let mut done = self
            .inner
            .feed_done
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while !*done {
            done = self
                .inner
                .feed_cv
                .wait(done)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;
    use std::time::Instant;

    use super::*;
    use crate::finalmask::Range;
    use crate::kcp::connection::ConnMetadata;
    use crate::kcp::mask::{HeaderKind, Mask, Spec};
    use crate::kcp::noise::{Item, Items, NoiseStage};

    #[cfg(target_os = "linux")]
    /// A GSO run is equal segments plus at most one shorter tail; the tail
    /// ends the run so the next packet starts one of its own.
    #[test]
    fn a_gso_run_is_equal_segments_and_one_short_tail() {
        let full = [0x5au8; 1400];
        let short = [0xa5u8; 100];
        assert_eq!(
            gso_run(&[&full, &full, &full], 65_507),
            Some((2, 1400, 2_800))
        );
        assert_eq!(
            gso_run(&[&full, &full, &short], 65_507),
            Some((2, 1400, 2_800))
        );
        assert_eq!(
            gso_run(&[&full, &short, &full], 65_507),
            Some((2, 1400, 1_500))
        );
        assert_eq!(gso_run(&[&short], 65_507), None);
        assert_eq!(gso_run(&[&full, &full], 2_000), None);
        assert_eq!(gso_run(&[&short, &short], 99), None);
        let refs = vec![&full[..]; 17];
        assert_eq!(gso_run(&refs, 65_507), Some((2, 1400, 2_800)));
    }

    #[test]
    fn only_a_plain_lane_is_armed_for_gro() {
        assert!(plain_lane(&Config::default()));
        assert!(!plain_lane(&masked_config(&[Spec::Original])));
        let noise = Arc::new(NoiseStage::new(
            Arc::new(Items::new(Vec::new())),
            Range::ordered(0, 0),
            Mask::default(),
            None,
        ));
        assert!(!plain_lane(&Config {
            noise: Some(noise),
            ..Config::default()
        }));
    }

    /// A `UDP_GRO` read that crosses conversations is split before delivery, so
    /// the second session does not lose the segments the first one's lookup
    /// would have swallowed.
    #[test]
    fn a_coalesced_read_is_delivered_to_each_conversation() {
        use crate::kcp::segment::{DataSegment, SegmentOption};

        let local = ([127, 0, 0, 1], 1).into();
        let make = |conversation| {
            Connection::new_unstarted(
                ConnMetadata {
                    local,
                    remote: local,
                    conversation,
                },
                Box::new(|_| Ok(())),
                Box::new(|| {}),
                Config::default(),
            )
        };
        let one = make(1);
        let two = make(2);
        let sessions = Mutex::new(HashMap::from([
            (1, Arc::downgrade(&one)),
            (2, Arc::downgrade(&two)),
        ]));
        let mut wire = Vec::new();
        for conversation in [1, 2] {
            DataSegment {
                conv: conversation,
                option: SegmentOption::NONE,
                timestamp: 0,
                number: 1,
                sending_next: 1,
                payload: vec![conversation as u8; 4],
                timeout: 0,
                transmit: 0,
            }
            .serialize(&mut wire);
        }
        let mut segs = Vec::new();
        parse_segments(&wire, &mut segs, &|| Vec::new());
        assert_eq!(segs.len(), 2);
        assert_eq!(
            deliver_client(&sessions, &one, 1, &mut segs),
            2,
            "both conversations accepted their segment"
        );
    }

    #[cfg(all(target_os = "linux", not(miri)))]
    /// A coalesced run still arrives as one datagram per slice, in order, with
    /// the short tail kept short: `UDP_SEGMENT` only moves the split into the
    /// kernel.
    #[test]
    fn a_coalesced_run_arrives_as_the_same_datagrams() {
        use std::net::UdpSocket;
        use std::time::Duration;

        let receiver = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0))).expect("bind");
        receiver
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        let sender = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0))).expect("bind");
        let remote = receiver.local_addr().expect("address");
        let full_a = [0x11u8; 1400];
        let full_b = [0x22u8; 1400];
        let short = [0x33u8; 100];
        let packets: [&[u8]; 3] = [&full_a, &full_b, &short];
        let before = GSO_WRITES.load(Ordering::Relaxed);
        let gso = GSO_SUPPORTED.load(Ordering::Relaxed);
        send_many(&sender, Some(remote), &packets).expect("sends a coalesced run");
        for expected in packets {
            let mut buf = [0u8; 1500];
            let (len, _) = receiver.recv_from(&mut buf).expect("receives");
            assert_eq!(&buf[..len], expected);
        }
        if gso && GSO_SUPPORTED.load(Ordering::Relaxed) {
            assert!(
                GSO_WRITES.load(Ordering::Relaxed) > before,
                "the equal run took the UDP_SEGMENT path"
            );
        }
    }

    #[cfg(all(target_os = "linux", not(miri)))]
    /// A `UDP_GRO` receiver reads a GSO run once and still parses every KCP
    /// segment the run carries, so the send-side saving survives the read.
    #[test]
    fn a_gro_run_is_one_read_and_many_segments() {
        use std::net::UdpSocket;
        use std::time::Duration;

        use crate::kcp::segment::{DataSegment, SegmentOption};

        let receiver = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0))).expect("bind");
        if arm_gro(&receiver).is_err() || !GSO_SUPPORTED.load(Ordering::Relaxed) {
            return;
        }
        receiver
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        let sender = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0))).expect("bind");
        let remote = receiver.local_addr().expect("address");
        let payload = vec![0x5au8; 1_382];
        let mut wire = Vec::new();
        for number in 1..=2u32 {
            DataSegment {
                conv: 7,
                option: SegmentOption::NONE,
                timestamp: 0,
                number,
                sending_next: number,
                payload: payload.clone(),
                timeout: 0,
                transmit: 0,
            }
            .serialize(&mut wire);
        }
        assert_eq!(wire.len(), 2_800, "two full data segments");
        let packets: [&[u8]; 2] = [&wire[..1_400], &wire[1_400..2_800]];
        let before = GSO_WRITES.load(Ordering::Relaxed);
        send_many(&sender, Some(remote), &packets).expect("sends a coalesced run");
        if GSO_WRITES.load(Ordering::Relaxed) == before {
            return;
        }
        let mut buf = vec![0u8; DATAGRAM_MAX];
        let (len, _) = receiver.recv_from(&mut buf).expect("receives");
        assert_eq!(len, 2_800, "UDP_GRO hands the run back as one read");
        let mut segs = Vec::new();
        parse_segments(&buf[..len], &mut segs, &|| Vec::new());
        assert_eq!(segs.len(), 2, "every segment in the coalesced read parses");
        assert!(segs.iter().all(|seg| seg.byte_size() == 1_400));
    }

    #[cfg(all(target_os = "linux", not(miri)))]
    /// One `sendmmsg` carries the batch without merging it: the receiver still sees one datagram per slice, in order.
    #[test]
    fn a_batched_send_keeps_each_datagram_its_own_packet() {
        use std::net::UdpSocket;
        use std::time::Duration;

        let receiver = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0))).expect("bind");
        receiver
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        let sender = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0))).expect("bind");
        let remote = receiver.local_addr().expect("address");
        let packets: [&[u8]; 3] = [b"one", b"two", b"three"];
        send_many(&sender, Some(remote), &packets).expect("sends a batch");
        let mut got = Vec::new();
        for _ in 0..packets.len() {
            let mut buf = [0u8; 16];
            let (len, _) = receiver.recv_from(&mut buf).expect("receives");
            got.push(buf[..len].to_vec());
        }
        assert_eq!(
            got,
            vec![b"one".to_vec(), b"two".to_vec(), b"three".to_vec()]
        );
    }

    struct ReleaseOnDrop(Arc<AtomicBool>);
    impl Drop for ReleaseOnDrop {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    #[cfg_attr(miri, ignore = "binds a loopback UDP socket")]
    /// The room a datagram is received into is zeroed once per feed thread, not per receive.
    #[test]
    fn the_datagram_room_is_zeroed_once() {
        let (room, counts) = crate::alloc_count::measure(datagram_room);
        assert_eq!(
            (counts.zeroed, counts.zeroed_bytes),
            (1, DATAGRAM_MAX),
            "the room is zeroed once"
        );
        assert_eq!(counts.allocs, 1, "the room is one buffer");
        assert_eq!(room.len(), DATAGRAM_MAX, "and it is the whole datagram");
    }

    fn rejecting_loopback() -> Config {
        use crate::finalmask::{IpSets, SourceFilter};
        let loopback = "127.0.0.1".parse().expect("address");
        Config {
            filters: vec![SourceFilter::new(
                IpSets::new(vec![(vec![(loopback, loopback)], false)]),
                IpSets::default(),
            )],
            ..Config::default()
        }
    }

    #[test]
    fn a_filtered_peer_is_refused_before_a_dial() {
        let config = rejecting_loopback();
        let remote = SocketAddr::from(([127, 0, 0, 1], 9));
        let error = dial(remote, config.clone(), fresh_conversation()).expect_err("refused");
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);

        let sock = UdpSocket::bind("127.0.0.1:0").expect("bind");
        sock.connect(remote).expect("connect");
        let stop = Arc::new(AtomicBool::new(false));
        let error = dial_with(
            sock,
            remote,
            config,
            fresh_conversation(),
            Arc::clone(&stop),
        )
        .expect_err("refused");
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(stop.load(Ordering::Relaxed), "the carrier is stopped");
    }

    #[test]
    fn a_listener_refuses_an_mtu_that_cannot_carry_one_ack() {
        let error = Listener::bind(
            ([127, 0, 0, 1], 0).into(),
            Config {
                mtu: 20,
                ..Config::default()
            },
        )
        .expect_err("the listener must refuse the MTU");
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn a_listener_refuses_an_mtu_past_the_datagram_limit() {
        let error = Listener::bind(
            ([127, 0, 0, 1], 0).into(),
            Config {
                mtu: 65_536,
                ..Config::default()
            },
        )
        .expect_err("the listener must refuse the MTU");
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }

    #[cfg_attr(miri, ignore = "binds loopback UDP sockets and waits")]
    #[test]
    fn the_listener_caps_sessions_before_accept() {
        let config = Config {
            max_sessions: 4,
            ..Config::default()
        };
        let listener = Listener::bind(([127, 0, 0, 1], 0).into(), config.clone()).expect("bind");
        let addr = listener.local_addr();
        let mut dials = Vec::new();
        for _ in 0..8 {
            let conn = dial(addr, config.clone(), fresh_conversation()).expect("dial");
            conn.write(b"x").expect("write");
            dials.push(conn);
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        while (listener
            .inner
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
            < 4
            || listener
                .inner
                .ready
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .len()
                < 4)
            && Instant::now() < deadline
        {
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(
            listener
                .inner
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .len(),
            4,
            "the listener admits no session past its cap"
        );
        assert_eq!(
            listener
                .inner
                .ready
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .len(),
            4,
            "no handler is queued for a session past the cap"
        );
        listener.close();
        for conn in dials {
            conn.terminate();
        }
    }

    #[cfg_attr(miri, ignore = "binds a loopback UDP socket and waits")]
    #[test]
    fn an_unknown_first_command_queues_no_session() {
        let listener = Listener::bind(([127, 0, 0, 1], 0).into(), Config::default()).expect("bind");
        let sender = UdpSocket::bind("127.0.0.1:0").expect("binds the sender");
        let mut command = crate::kcp::segment::CmdOnlySegment::new();
        command.conv = 1;
        command.cmd = 250;
        let mut wire = Vec::new();
        command.serialize(&mut wire);
        sender
            .send_to(&wire, listener.local_addr())
            .expect("sends an unknown command");
        let deadline = Instant::now() + std::time::Duration::from_millis(500);
        while listener
            .inner
            .ready
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_empty()
            && Instant::now() < deadline
        {
            thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(
            listener
                .inner
                .ready
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .is_empty(),
            "an unknown command queued a session"
        );
        assert!(
            listener
                .inner
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .is_empty(),
            "and kept its session"
        );
        listener.close();
    }

    #[cfg_attr(miri, ignore = "binds a loopback UDP socket")]
    #[test]
    fn accept_after_close_is_an_error() {
        let listener = Listener::bind(([127, 0, 0, 1], 0).into(), Config::default()).expect("bind");
        listener.close();
        let error = listener
            .accept()
            .expect_err("a closed listener accepts nothing");
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    }

    #[cfg_attr(miri, ignore = "binds a loopback UDP socket")]
    #[test]
    fn close_returns_while_a_session_is_registered() {
        let listener = Listener::bind(([127, 0, 0, 1], 0).into(), Config::default()).expect("bind");
        let local = listener.local_addr();
        let key = (local, 1);
        let slot = Arc::downgrade(&listener.inner);
        let closer: Box<dyn FnOnce() + Send> = Box::new(move || {
            if let Some(inner) = slot.upgrade() {
                inner
                    .sessions
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(&key);
            }
        });
        let released = Arc::new(AtomicBool::new(false));
        let guard = ReleaseOnDrop(Arc::clone(&released));
        let session = Connection::new(
            ConnMetadata {
                local,
                remote: local,
                conversation: 1,
            },
            Box::new(move |_| {
                let _ = &guard;
                Ok(())
            }),
            closer,
            Config::default(),
        );
        listener
            .inner
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(key, Arc::clone(&session));

        let (done, seen) = mpsc::channel();
        thread::spawn(move || {
            listener.close();
            let _ = done.send(());
        });
        assert!(
            seen.recv_timeout(Duration::from_secs(5)).is_ok(),
            "close did not return: it held the session lock across terminate"
        );
        assert!(
            released.load(Ordering::SeqCst),
            "terminate must release the writer's socket clone"
        );
    }

    fn masked_config(specs: &[Spec]) -> Config {
        Config {
            mask: Mask::from_spec(specs).expect("mask builds"),
            ..Config::default()
        }
    }

    /// One write/read echo over a masked session, in-process on one thread:
    /// the listener's own receive thread establishes the session before
    /// `accept`, so the sequence needs no handshake helper.
    fn echo_round_trip(specs: &[Spec]) {
        let config = masked_config(specs);
        let listener = Listener::bind(([127, 0, 0, 1], 0).into(), config.clone()).expect("bind");
        let conn = dial(listener.local_addr(), config, fresh_conversation()).expect("dial");
        let payload = b"the quick brown kcp";
        conn.write(payload).expect("write");
        let session = listener.accept().expect("masked session accepted");
        let mut buf = [0u8; 256];
        session.set_read_deadline(Instant::now() + Duration::from_secs(5));
        let n = session.read(&mut buf).expect("server read");
        session.write(&buf[..n]).expect("server echo");
        conn.set_read_deadline(Instant::now() + Duration::from_secs(5));
        let m = conn.read(&mut buf).expect("client echo");
        assert_eq!(&buf[..m], payload);
        listener.close();
    }

    /// A dial over the caller's socket carries the session, and closing it sets the stop flag
    /// the socket's owner reads: the pair a tagged carrier depends on. The scheduler holds a
    /// strong handle for one pass, so the flag arrives within that pass, not on the caller's thread.
    #[cfg_attr(miri, ignore = "binds loopback UDP sockets")]
    #[test]
    fn a_dial_with_rides_the_callers_socket_and_stops_on_close() {
        let config = Config::default();
        let listener =
            Arc::new(Listener::bind(([127, 0, 0, 1], 0).into(), config.clone()).expect("bind"));
        let sock = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0))).expect("bind");
        sock.connect(listener.local_addr()).expect("connect");
        let stop = Arc::new(AtomicBool::new(false));
        let conn = dial_with(
            sock,
            listener.local_addr(),
            config,
            fresh_conversation(),
            Arc::clone(&stop),
        )
        .expect("dial");
        let payload = b"the quick brown kcp";
        conn.write(payload).expect("write");
        let (accepted, session) = mpsc::channel();
        let _acceptor = {
            let listener = Arc::clone(&listener);
            thread::spawn(move || {
                if let Ok(session) = listener.accept() {
                    let _ = accepted.send(session);
                }
            })
        };
        let session = session
            .recv_timeout(Duration::from_secs(5))
            .expect("session accepted");
        let mut buf = [0u8; 256];
        session.set_read_deadline(Instant::now() + Duration::from_secs(5));
        let n = session.read(&mut buf).expect("server read");
        assert_eq!(&buf[..n], payload);
        assert!(
            !stop.load(Ordering::Relaxed),
            "a live dial leaves the socket to its caller"
        );
        drop(conn);
        let wait = Instant::now();
        while !stop.load(Ordering::Relaxed) && wait.elapsed() < Duration::from_secs(1) {
            thread::sleep(Duration::from_millis(1));
        }
        assert!(
            stop.load(Ordering::Relaxed),
            "the closer stops the socket's owner"
        );
        listener.close();
    }

    #[cfg_attr(miri, ignore = "binds loopback UDP sockets")]
    #[test]
    fn every_mask_family_echoes_over_loopback() {
        let families: [&[Spec]; 10] = [
            &[Spec::Original],
            &[Spec::Header(HeaderKind::Srtp)],
            &[Spec::Header(HeaderKind::Wechat)],
            &[Spec::Header(HeaderKind::Dtls)],
            &[Spec::Header(HeaderKind::Utp)],
            &[Spec::Header(HeaderKind::WireGuard)],
            &[Spec::Salamander {
                password: "salamander-pass".to_owned(),
            }],
            &[Spec::HeaderDns {
                domain: "www.baidu.com".to_owned(),
            }],
            &[
                Spec::Header(HeaderKind::Srtp),
                Spec::Aes {
                    password: "chain-pass".to_owned(),
                },
            ],
            &[
                Spec::Original,
                Spec::Header(HeaderKind::Dtls),
                Spec::Aes {
                    password: "p".to_owned(),
                },
            ],
        ];
        for specs in families {
            echo_round_trip(specs);
        }
    }

    #[cfg_attr(miri, ignore = "binds loopback UDP sockets")]
    #[test]
    fn a_raw_dial_never_establishes_a_masked_session() {
        // The framer's bytes under no mask fail the `original` hash check at the socket, so the session table stays empty.
        let config = masked_config(&[Spec::Original]);
        let listener = Listener::bind(([127, 0, 0, 1], 0).into(), config).expect("bind");
        let raw = dial(
            listener.local_addr(),
            Config::default(),
            fresh_conversation(),
        )
        .expect("dial");
        raw.write(b"unmasked").expect("write");
        let (tx, rx) = mpsc::channel();
        let probe = Listener {
            inner: Arc::clone(&listener.inner),
        };
        thread::spawn(move || {
            let _ = tx.send(probe.accept().is_ok());
        });
        assert!(
            rx.recv_timeout(Duration::from_millis(700)).is_err(),
            "a raw dial must not reach a masked listener's accept queue"
        );
        listener.close();
    }

    #[cfg_attr(miri, ignore = "binds loopback UDP sockets")]
    #[test]
    fn the_wrong_password_echoes_nothing() {
        let server = masked_config(&[Spec::Aes {
            password: "right".to_owned(),
        }]);
        let listener = Listener::bind(([127, 0, 0, 1], 0).into(), server).expect("bind");
        let client = masked_config(&[Spec::Aes {
            password: "wrong".to_owned(),
        }]);
        let conn = dial(listener.local_addr(), client, fresh_conversation()).expect("dial");
        conn.write(b"secret").expect("write");
        let (tx, rx) = mpsc::channel();
        let probe = Listener {
            inner: Arc::clone(&listener.inner),
        };
        thread::spawn(move || {
            let _ = tx.send(probe.accept().is_ok());
        });
        assert!(
            rx.recv_timeout(Duration::from_millis(700)).is_err(),
            "a tag that fails the key must be dropped unread"
        );
        listener.close();
    }

    #[cfg_attr(miri, ignore = "binds loopback UDP sockets, sleeps and joins threads")]
    #[test]
    fn a_noise_stage_sends_its_packets_before_the_first_datagram() {
        // The relay records the first two client datagrams: the noise burst opens to its packet, the one after it is the session's own segment.
        let mask = Mask::from_spec(&[Spec::Salamander {
            password: "noise-relay".to_owned(),
        }])
        .expect("mask builds");
        let noise = Arc::new(NoiseStage::new(
            Arc::new(Items::new(vec![Item {
                segments: Vec::new(),
                packet: b"hello noise".to_vec(),
                rand: Range::ordered(0, 0),
                rand_range: Range::ordered(0, 255),
                delay: Range::ordered(0, 0),
            }])),
            Range::ordered(0, 0),
            mask.clone(),
            None,
        ));
        let listener = Listener::bind(
            ([127, 0, 0, 1], 0).into(),
            Config {
                mask: mask.clone(),
                ..Config::default()
            },
        )
        .expect("bind");
        let server_addr = listener.local_addr();
        let relay = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0))).expect("relay bind");
        let recorded: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
        let rec = Arc::clone(&recorded);
        let relay_sock = relay.try_clone().expect("clone");
        let stop = Arc::new(AtomicBool::new(false));
        let relay_stop = Arc::clone(&stop);
        thread::spawn(move || {
            relay_sock
                .set_read_timeout(Some(Duration::from_millis(50)))
                .expect("timeout");
            let mut buf = datagram_room();
            let mut client: Option<SocketAddr> = None;
            while !relay_stop.load(Ordering::Relaxed) {
                let Ok((n, src)) = relay_sock.recv_from(&mut buf) else {
                    continue;
                };
                if src == server_addr {
                    if let Some(to) = client {
                        relay_sock.send_to(&buf[..n], to).ok();
                    }
                    continue;
                }
                client = Some(src);
                rec.lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(buf[..n].to_vec());
                relay_sock.send_to(&buf[..n], server_addr).ok();
            }
        });
        let conv = fresh_conversation();
        let client = dial(
            relay.local_addr().expect("relay addr"),
            Config {
                mask: mask.clone(),
                noise: Some(noise),
                ..Config::default()
            },
            conv,
        )
        .expect("dial via relay");
        client.write(b"payload").expect("write");
        let session = listener.accept().expect("session after the noise");
        let mut buf = [0u8; 256];
        session.set_read_deadline(Instant::now() + Duration::from_secs(5));
        let n = session.read(&mut buf).expect("server read");
        assert_eq!(&buf[..n], b"payload");
        let wait = Instant::now();
        while recorded
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
            < 2
            && wait.elapsed() < Duration::from_secs(1)
        {
            thread::sleep(Duration::from_millis(1));
        }
        let seen = recorded
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        assert!(seen.len() >= 2, "the relay saw the burst and the segment");
        let mut first = seen[0].clone();
        assert_eq!(
            mask.decode_in_place(&mut first).expect("noise opens"),
            b"hello noise"
        );
        let mut second = seen[1].clone();
        let segs = mask.decode_in_place(&mut second).expect("segment opens");
        assert_eq!(
            u16::from_be_bytes([segs[0], segs[1]]),
            conv,
            "the datagram after the burst is the session's own segment"
        );
        stop.store(true, Ordering::Relaxed);
        listener.close();
    }

    #[cfg_attr(miri, ignore = "binds loopback UDP sockets, sleeps and joins threads")]
    #[test]
    fn the_wire_under_a_masked_session_carries_the_mask() {
        // A plain UDP relay records the first datagram of a masked session: it must open under the chain, reveal the conversation id, and the session must still echo through it.
        let mask = Mask::from_spec(&[
            Spec::Header(HeaderKind::Srtp),
            Spec::Aes {
                password: "relay".to_owned(),
            },
        ])
        .expect("chain builds");
        let config = Config {
            mask: mask.clone(),
            ..Config::default()
        };
        let listener = Listener::bind(([127, 0, 0, 1], 0).into(), config.clone()).expect("bind");
        let server_addr = listener.local_addr();
        let relay = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0))).expect("relay bind");
        let recorded: Arc<Mutex<Option<Vec<u8>>>> = Arc::new(Mutex::new(None));
        let rec = Arc::clone(&recorded);
        let relay_sock = relay.try_clone().expect("clone");
        let stop = Arc::new(AtomicBool::new(false));
        let relay_stop = Arc::clone(&stop);
        thread::spawn(move || {
            relay_sock
                .set_read_timeout(Some(Duration::from_millis(50)))
                .expect("timeout");
            let mut buf = datagram_room();
            let mut client: Option<SocketAddr> = None;
            while !relay_stop.load(Ordering::Relaxed) {
                let Ok((n, src)) = relay_sock.recv_from(&mut buf) else {
                    continue;
                };
                if src == server_addr {
                    if let Some(to) = client {
                        relay_sock.send_to(&buf[..n], to).ok();
                    }
                    continue;
                }
                client = Some(src);
                let mut slot = rec
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if slot.is_none() {
                    *slot = Some(buf[..n].to_vec());
                }
                drop(slot);
                relay_sock.send_to(&buf[..n], server_addr).ok();
            }
        });
        let conv = fresh_conversation();
        let client =
            dial(relay.local_addr().expect("relay addr"), config, conv).expect("dial via relay");
        let payload = b"relay witness";
        client.write(payload).expect("write");
        let session = listener.accept().expect("session through the relay");
        let mut buf = [0u8; 256];
        session.set_read_deadline(Instant::now() + Duration::from_secs(5));
        let n = session.read(&mut buf).expect("server read");
        session.write(&buf[..n]).expect("server echo");
        client.set_read_deadline(Instant::now() + Duration::from_secs(5));
        let m = client.read(&mut buf).expect("echo back through the relay");
        assert_eq!(&buf[..m], payload);
        // The recorded datagram: srtp counter outermost, opening to a segment carrying this session's conversation id.
        let wire = recorded
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
            .expect("relay saw a datagram");
        assert_eq!(&wire[..4], &[0, 0, 0, 1], "srtp outside on the wire");
        let mut copy = wire.clone();
        let segs = mask
            .decode_in_place(&mut copy)
            .expect("chain opens the wire");
        assert_eq!(
            u16::from_be_bytes([segs[0], segs[1]]),
            conv,
            "the decoded frame is the session's own segment"
        );
        // 4 (srtp) + 12 (nonce) + 16 (tag) of fixed overhead over the segment.
        assert_eq!(wire.len(), segs.len() + 32, "the mask's whole overhead");
        stop.store(true, Ordering::Relaxed);
        listener.close();
    }

    #[cfg_attr(miri, ignore = "binds a loopback UDP socket")]
    #[test]
    fn the_listener_arms_a_send_timeout_on_its_socket() {
        let sock = UdpSocket::bind("127.0.0.1:0").expect("bind");
        let listener = Listener::with_socket(sock, Config::default()).expect("listener");
        let ServerSock::Udp(sock) = &listener.inner.sock else {
            panic!("with_socket wraps a UDP socket");
        };
        assert!(
            sock.write_timeout().expect("timeout").is_some(),
            "the feed must not block the shared scheduler on a send"
        );
        listener.close();
    }
}
