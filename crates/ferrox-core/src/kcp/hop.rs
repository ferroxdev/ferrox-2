//! The `udphop` finalmask: a client datagram socket whose source and/or
//! destination moves on a schedule, so a filter sees a new flow instead of one
//! long-lived five-tuple.
//!
//! The reference wraps the dialer's `PacketConn` and keeps one reader per
//! socket it has opened; a reply from a socket left behind is still read until
//! the next move. This module keeps the same shape: a current socket and
//! destination, the sockets earlier stays left (read until their linger
//! expires), and one channel every reader feeds. The schedule is the core's
//! pure [`crate::hysteria::stay_ms`], fed one entropy draw, so the stay is
//! provable without a clock.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::hysteria::stay_ms;

/// How long a socket a move left behind keeps reading replies, as the
/// hysteria hopper's own linger does.
const HOP_LINGER: Duration = Duration::from_millis(10_000);

/// The read wait one socket arms, so a reader can notice a stop.
const READ_WAIT: Duration = Duration::from_millis(50);

/// The room one datagram is received into.
const DATAGRAM_MAX: usize = 65_536;

/// The most buffers one hop keeps for its readers.
const POOL_MAX: usize = 8;
const INGRESS_DEPTH: usize = 256;

/// One prefix a `remoteIPs` entry names. A single address is a full-width
/// prefix, so one type covers both spellings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpPrefix {
    addr: IpAddr,
    bits: u8,
}

impl IpPrefix {
    /// Parse the reference's two spellings: `a.b.c.d` and `a.b.c.d/n`.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let (addr, bits) = if let Some((addr, bits)) = text.split_once('/') {
            (addr.parse::<IpAddr>().ok()?, bits.parse::<u8>().ok()?)
        } else {
            let addr = text.parse::<IpAddr>().ok()?;
            (addr, if addr.is_ipv4() { 32 } else { 128 })
        };
        let width = if addr.is_ipv4() { 32 } else { 128 };
        (bits <= width).then_some(Self { addr, bits })
    }

    /// An address inside the prefix, chosen by `roll`. The host bits are
    /// random; the prefix bits are the configured ones, as `randPrefix` does.
    #[must_use]
    pub fn pick(self, roll: u64) -> IpAddr {
        match self.addr {
            IpAddr::V4(addr) => IpAddr::V4(pick_v4(addr, self.bits, roll)),
            IpAddr::V6(addr) => IpAddr::V6(pick_v6(addr, self.bits, roll)),
        }
    }

    /// Whether `ip` is inside the prefix, so a reply from any hopped address is
    /// still recognised as the server's.
    #[must_use]
    pub fn contains(self, ip: IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(addr), IpAddr::V4(ip)) => {
                let mask = if self.bits == 0 {
                    0
                } else {
                    u32::MAX << (32 - self.bits)
                };
                u32::from(addr) & mask == u32::from(ip) & mask
            }
            (IpAddr::V6(addr), IpAddr::V6(ip)) => {
                let mask = if self.bits == 0 {
                    0
                } else {
                    u128::MAX << (128 - self.bits)
                };
                u128::from(addr) & mask == u128::from(ip) & mask
            }
            _ => false,
        }
    }
}

fn pick_v4(addr: Ipv4Addr, bits: u8, roll: u64) -> Ipv4Addr {
    let base = u32::from(addr);
    if bits == 0 {
        return Ipv4Addr::from(roll as u32);
    }
    let host = 32 - bits;
    if host == 0 {
        return addr;
    }
    let mask = u32::MAX << host;
    let random = (roll as u32) & !mask;
    Ipv4Addr::from((base & mask) | random)
}

fn pick_v6(addr: Ipv6Addr, bits: u8, roll: u64) -> Ipv6Addr {
    let base = u128::from(addr);
    if bits == 0 {
        return Ipv6Addr::from((u128::from(roll) << 64) | u128::from(roll));
    }
    let host = 128 - bits;
    if host == 0 {
        return addr;
    }
    let mask = u128::MAX << host;
    let random = (u128::from(roll) << 64 | u128::from(roll)) & !mask;
    Ipv6Addr::from((base & mask) | random)
}

/// What a `udphop` entry asks for, after the app has parsed and validated it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HopSpec {
    /// Bind a fresh local socket on every move.
    pub local: bool,
    /// Move the destination among `remote_ips` and `remote_ports`.
    pub remote: bool,
    /// Pick the first destination from the lists once, without moving later.
    pub remote_once: bool,
    /// The stay, inclusive, in milliseconds.
    pub interval: (u64, u64),
    pub remote_ips: Vec<IpPrefix>,
    pub remote_ports: Vec<u16>,
}

impl HopSpec {
    /// Whether the spec ever moves anything. A spec with no mode is accepted
    /// by the reference and does nothing, so the dial stays unhopped.
    #[must_use]
    pub fn moves(&self) -> bool {
        self.local || self.remote
    }
}

struct Packet {
    data: Vec<u8>,
    from: SocketAddr,
}

struct State {
    current: Arc<UdpSocket>,
    current_stop: Arc<AtomicBool>,
    remote: SocketAddr,
    until: Instant,
    linger: Vec<(Arc<UdpSocket>, Arc<AtomicBool>, Instant)>,
}

/// Re-apply an outbound's egress options (mark, interface, underlay) to each fresh socket a move binds, before it connects. An `Err` refuses the move and keeps the current socket: rotation never falls back to a plain bind.
pub type BindHook = Arc<dyn Fn(&UdpSocket, SocketAddr) -> io::Result<()> + Send + Sync>;

struct Inner {
    spec: HopSpec,
    bind: String,
    bind_hook: Mutex<Option<BindHook>>,
    /// The first socket, kept as the poisoned-lock fallback current: a clone, never a fresh bind that could panic under FD exhaustion.
    last_resort: Arc<UdpSocket>,
    /// Whether the first socket arrived connected, as a `dialerProxy` lane's
    /// does: sends then use `send`, and a move reconnects rather than naming a
    /// destination per datagram.
    connected: AtomicBool,
    stop: AtomicBool,
    state: Mutex<State>,
    tx: SyncSender<Packet>,
    pool: Mutex<Vec<Vec<u8>>>,
}

fn entropy() -> u64 {
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes).map_or(0, |()| u64::from_le_bytes(bytes))
}

fn take_buffer(inner: &Inner) -> Vec<u8> {
    if let Ok(mut pool) = inner.pool.lock()
        && let Some(mut data) = pool.pop()
    {
        data.resize(DATAGRAM_MAX, 0);
        return data;
    }
    vec![0u8; DATAGRAM_MAX]
}

fn return_buffer(inner: &Inner, mut data: Vec<u8>) {
    if data.capacity() != DATAGRAM_MAX {
        return;
    }
    data.clear();
    if let Ok(mut pool) = inner.pool.lock()
        && pool.len() < POOL_MAX
    {
        pool.push(data);
    }
}

fn source_allowed(spec: &HopSpec, from: SocketAddr) -> bool {
    spec.remote_ips.is_empty()
        || spec
            .remote_ips
            .iter()
            .any(|prefix| prefix.contains(from.ip()))
}

fn reader(sock: &Arc<UdpSocket>, inner: &Arc<Inner>, stop: &Arc<AtomicBool>) {
    let mut buf = take_buffer(inner);
    loop {
        if stop.load(Ordering::Relaxed) || inner.stop.load(Ordering::Relaxed) {
            return_buffer(inner, buf);
            return;
        }
        match sock.recv_from(&mut buf) {
            Ok((n, from)) => {
                if !source_allowed(&inner.spec, from) {
                    return_buffer(inner, buf);
                    buf = take_buffer(inner);
                    continue;
                }
                buf.truncate(n);
                match inner.tx.try_send(Packet { data: buf, from }) {
                    Ok(()) => {}
                    Err(mpsc::TrySendError::Full(packet)) => {
                        return_buffer(inner, packet.data);
                    }
                    Err(mpsc::TrySendError::Disconnected(_)) => return,
                }
                buf = take_buffer(inner);
            }
            Err(ref error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) => {}
            Err(_) => {
                return_buffer(inner, buf);
                return;
            }
        }
    }
}

impl Inner {
    fn spawn_reader(self: &Arc<Self>, sock: Arc<UdpSocket>, stop: Arc<AtomicBool>) {
        let inner = Arc::clone(self);
        let _ = thread::Builder::new()
            .name("kcp-hop".to_owned())
            .spawn(move || reader(&sock, &inner, &stop));
    }

    fn current(self: &Arc<Self>) -> Arc<UdpSocket> {
        let Ok(mut state) = self.state.lock() else {
            return Arc::clone(&self.last_resort);
        };
        let now = Instant::now();
        if now >= state.until {
            self.hop(&mut state, now);
        }
        state.linger.retain(|(_, stop, until)| {
            let keep = *until > now;
            if !keep {
                stop.store(true, Ordering::Relaxed);
            }
            keep
        });
        Arc::clone(&state.current)
    }

    fn apply_bind_hook(&self, sock: &UdpSocket, remote: SocketAddr) -> io::Result<()> {
        let hook = self.bind_hook.lock().ok().and_then(|hook| hook.clone());
        match hook {
            Some(hook) => hook(sock, remote),
            None => Ok(()),
        }
    }

    fn hop(self: &Arc<Self>, state: &mut State, now: Instant) {
        if !self.spec.moves() {
            state.until = now + Duration::from_millis(stay_ms(self.spec.interval, entropy()));
            return;
        }
        let mut remote = state.remote;
        if self.spec.remote {
            if !self.spec.remote_ips.is_empty() {
                let index = entropy() as usize % self.spec.remote_ips.len();
                remote.set_ip(self.spec.remote_ips[index].pick(entropy()));
            }
            if !self.spec.remote_ports.is_empty() {
                let index = entropy() as usize % self.spec.remote_ports.len();
                remote.set_port(self.spec.remote_ports[index]);
            }
        }
        let rebind = self.spec.local
            || state
                .current
                .local_addr()
                .is_ok_and(|local| local.is_ipv6() != remote.is_ipv6());
        if rebind {
            // A connected lane rotates only through a bind hook that can recreate its egress (e.g. re-dial the shim): without one, a plain rebind would silently go direct. Refuse the move and keep the current socket.
            let hook_present = self.bind_hook.lock().map_or(false, |hook| hook.is_some());
            let bound = if self.connected.load(Ordering::Relaxed) && !hook_present {
                Err(io::Error::from(io::ErrorKind::PermissionDenied))
            } else {
                bind_socket(&bind_for(&self.bind, remote.ip())).and_then(|sock| {
                    self.apply_bind_hook(&sock, remote)?;
                    Ok(sock)
                })
            };
            if let Ok(sock) = bound {
                if self.connected.load(Ordering::Relaxed) {
                    let _ = sock.connect(remote);
                }
                let stop = Arc::new(AtomicBool::new(false));
                let left = std::mem::replace(&mut state.current, Arc::new(sock));
                let left_stop = std::mem::replace(&mut state.current_stop, stop);
                state.linger.retain(|(_, stop, until)| {
                    let keep = *until > now;
                    if !keep {
                        stop.store(true, Ordering::Relaxed);
                    }
                    keep
                });
                state
                    .linger
                    .push((left, Arc::clone(&left_stop), now + HOP_LINGER));
                self.spawn_reader(Arc::clone(&state.current), Arc::clone(&state.current_stop));
            } else {
                state.until = now + Duration::from_millis(stay_ms(self.spec.interval, entropy()));
                return;
            }
        }
        if self.connected.load(Ordering::Relaxed) && !rebind {
            let _ = state.current.connect(remote);
        }
        state.remote = remote;
        state.until = now + Duration::from_millis(stay_ms(self.spec.interval, entropy()));
    }
}

fn bind_socket(bind: &str) -> io::Result<UdpSocket> {
    let sock = UdpSocket::bind(bind)?;
    sock.set_read_timeout(Some(READ_WAIT))?;
    sock.set_write_timeout(Some(READ_WAIT))?;
    Ok(sock)
}

fn bind_for(bind: &str, ip: IpAddr) -> String {
    match bind.parse::<SocketAddr>() {
        Ok(local) if local.is_ipv6() == ip.is_ipv6() => bind.to_owned(),
        _ if ip.is_ipv6() => "[::]:0".to_owned(),
        _ => "0.0.0.0:0".to_owned(),
    }
}

/// A client datagram socket whose destination and/or source moves.
pub struct Hop {
    inner: Arc<Inner>,
    rx: Mutex<Receiver<Packet>>,
}

impl std::fmt::Debug for Hop {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hop").finish_non_exhaustive()
    }
}

impl Hop {
    /// Open the first socket and arm the first stay. `remote` is the dial's
    /// nominal destination; a `remote`/`remoteOnce` spec may replace it before
    /// the first datagram. `bind` is the local address every fresh socket
    /// binds, so a source an outbound named survives the move.
    pub fn open(spec: HopSpec, remote: SocketAddr, bind: &str) -> io::Result<Self> {
        let sock = bind_socket(bind)?;
        Self::adopt(spec, sock, remote)
    }

    /// Open a hop over a socket the caller already bound, so an outbound's
    /// `sockopt` and source stay on the first flow. A later move binds a fresh
    /// socket at the same local address.
    pub fn adopt(spec: HopSpec, sock: UdpSocket, remote: SocketAddr) -> io::Result<Self> {
        Self::adopt_with(spec, sock, remote, None)
    }

    /// `adopt` with a bind hook applied to every fresh socket a move binds (and to the family-mismatch rebind here), so the outbound's egress options survive rotation.
    pub fn adopt_with(
        spec: HopSpec,
        sock: UdpSocket,
        remote: SocketAddr,
        bind_hook: Option<BindHook>,
    ) -> io::Result<Self> {
        sock.set_read_timeout(Some(READ_WAIT))?;
        sock.set_write_timeout(Some(READ_WAIT))?;
        let bind = sock.local_addr().map_or_else(
            |_| "0.0.0.0:0".to_owned(),
            |local| SocketAddr::new(local.ip(), 0).to_string(),
        );
        let connected = sock.peer_addr().is_ok();
        let mut remote = remote;
        if spec.remote || spec.remote_once {
            if !spec.remote_ips.is_empty() {
                let index = entropy() as usize % spec.remote_ips.len();
                remote.set_ip(spec.remote_ips[index].pick(entropy()));
            }
            if !spec.remote_ports.is_empty() {
                let index = entropy() as usize % spec.remote_ports.len();
                remote.set_port(spec.remote_ports[index]);
            }
        }
        let mut sock = sock;
        // A connected socket (a dialer-proxy shim) sends without naming a destination, so its family need not match the remote's: rebinding it would plain-bind past the shim. Only unconnected sockets rebind on family mismatch.
        if !connected
            && sock
                .local_addr()
                .is_ok_and(|local| local.is_ipv6() != remote.is_ipv6())
        {
            sock = bind_socket(&bind_for(&bind, remote.ip()))?;
            if let Some(hook) = &bind_hook {
                hook(&sock, remote)?;
            }
        }
        let initial_peer = sock.peer_addr().ok();
        let sock = Arc::new(sock);
        // A socket arrived connected to a shim peer (dialer-proxy) keeps that peer unless it already is the remote: repointing it at the KCP server would bypass the shim whatever the family.
        if connected && initial_peer.as_ref().is_none_or(|peer| *peer == remote) {
            let _ = sock.connect(remote);
        }
        let (tx, rx) = mpsc::sync_channel(INGRESS_DEPTH);
        let until = Instant::now() + Duration::from_millis(stay_ms(spec.interval, entropy()));
        let current_stop = Arc::new(AtomicBool::new(false));
        let inner = Arc::new(Inner {
            spec,
            bind: bind.clone(),
            bind_hook: Mutex::new(bind_hook),
            last_resort: Arc::clone(&sock),
            connected: AtomicBool::new(connected),
            stop: AtomicBool::new(false),
            state: Mutex::new(State {
                current: Arc::clone(&sock),
                current_stop: Arc::clone(&current_stop),
                remote,
                until,
                linger: Vec::new(),
            }),
            tx,
            pool: Mutex::new(Vec::new()),
        });
        inner.spawn_reader(sock, current_stop);
        Ok(Self {
            inner,
            rx: Mutex::new(rx),
        })
    }

    /// The local address of the socket the next send uses.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.current().local_addr()
    }

    /// The destination the next send names.
    pub fn remote_addr(&self) -> SocketAddr {
        self.inner.state.lock().map_or_else(
            |_| SocketAddr::from(([0, 0, 0, 0], 0)),
            |state| state.remote,
        )
    }

    /// Send one datagram on the current socket and destination.
    pub fn send(&self, data: &[u8]) -> io::Result<usize> {
        let sock = self.inner.current();
        if self.inner.connected.load(Ordering::Relaxed) {
            return sock.send(data);
        }
        let remote = self.remote_addr();
        sock.send_to(data, remote)
    }

    /// Read one datagram, or a timeout when none arrived. The bytes are copied
    /// into `buf`; the reader's own buffer returns to a small pool.
    pub fn recv(&self, buf: &mut [u8], timeout: Duration) -> io::Result<(usize, SocketAddr)> {
        self.inner.current();
        let packet = match self.rx.lock() {
            Ok(rx) => match rx.recv_timeout(timeout) {
                Ok(packet) => packet,
                Err(RecvTimeoutError::Timeout) => {
                    return Err(io::Error::from(io::ErrorKind::WouldBlock));
                }
                Err(RecvTimeoutError::Disconnected) => {
                    return Err(io::Error::from(io::ErrorKind::BrokenPipe));
                }
            },
            Err(_) => return Err(io::Error::from(io::ErrorKind::BrokenPipe)),
        };
        let n = packet.data.len().min(buf.len());
        buf[..n].copy_from_slice(&packet.data[..n]);
        return_buffer(&self.inner, packet.data);
        Ok((n, packet.from))
    }

    /// Stop every reader. Idempotent.
    pub fn close(&self) {
        self.inner.stop.store(true, Ordering::Relaxed);
        if let Ok(state) = self.inner.state.lock() {
            state.current_stop.store(true, Ordering::Relaxed);
            for (_, stop, _) in &state.linger {
                stop.store(true, Ordering::Relaxed);
            }
        }
    }
}

impl Drop for Hop {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reply_from_outside_the_hopped_prefixes_is_not_allowed() {
        let spec = HopSpec {
            local: false,
            remote: true,
            remote_once: false,
            interval: (0, 0),
            remote_ips: vec![IpPrefix::parse("192.0.2.0/24").expect("prefix")],
            remote_ports: Vec::new(),
        };
        assert!(!source_allowed(
            &spec,
            "127.0.0.1:51820".parse().expect("source")
        ));
        assert!(source_allowed(
            &spec,
            "192.0.2.9:51820".parse().expect("source")
        ));
        let open_spec = HopSpec {
            remote_ips: Vec::new(),
            ..spec
        };
        assert!(source_allowed(
            &open_spec,
            "127.0.0.1:51820".parse().expect("source")
        ));
    }

    #[test]
    fn a_zero_prefix_picks_without_shifting_by_the_full_width() {
        let v4 = IpPrefix::parse("0.0.0.0/0").expect("a /0 parses");
        assert_eq!(v4.pick(0x1234), IpAddr::V4(Ipv4Addr::from(0x1234u32)));
        let v6 = IpPrefix::parse("::/0").expect("a /0 parses");
        assert_eq!(v6.pick(1), IpAddr::V6(Ipv6Addr::from((1u128 << 64) | 1)));
    }

    #[test]
    fn a_prefix_keeps_its_network_bits_and_randomises_the_host_bits() {
        let prefix = IpPrefix::parse("10.20.30.0/24").expect("prefix");
        for roll in [0, 1, 0x0102_0304_0506_0708, u64::MAX] {
            let IpAddr::V4(addr) = prefix.pick(roll) else {
                panic!("v4");
            };
            assert_eq!(&addr.octets()[..3], &[10, 20, 30]);
        }
        let single = IpPrefix::parse("192.0.2.7").expect("single");
        assert_eq!(single.pick(42), IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)));
        let v6 = IpPrefix::parse("2001:db8::/32").expect("v6");
        let IpAddr::V6(addr) = v6.pick(9) else {
            panic!("v6");
        };
        assert_eq!(&addr.octets()[..4], &[0x20, 0x01, 0x0d, 0xb8]);
    }

    #[test]
    fn a_bad_prefix_is_refused() {
        assert!(IpPrefix::parse("10.0.0.0/33").is_none());
        assert!(IpPrefix::parse("not-an-ip").is_none());
        assert!(IpPrefix::parse("2001:db8::/129").is_none());
    }

    #[test]
    fn a_hop_binds_the_family_the_destination_names() {
        assert_eq!(
            bind_for("127.0.0.1:0", IpAddr::V6(Ipv6Addr::LOCALHOST)),
            "[::]:0"
        );
        assert_eq!(
            bind_for("[::1]:0", IpAddr::V4(Ipv4Addr::LOCALHOST)),
            "0.0.0.0:0"
        );
        assert_eq!(
            bind_for("127.0.0.1:0", IpAddr::V4(Ipv4Addr::LOCALHOST)),
            "127.0.0.1:0"
        );
    }

    #[test]
    fn a_spec_without_a_mode_never_moves() {
        let spec = HopSpec {
            local: false,
            remote: false,
            remote_once: false,
            interval: (5, 5),
            remote_ips: Vec::new(),
            remote_ports: Vec::new(),
        };
        assert!(!spec.moves());
    }

    #[test]
    fn a_local_hop_moves_the_source_port_and_keeps_delivering() {
        let server = UdpSocket::bind("127.0.0.1:0").expect("server");
        server
            .set_read_timeout(Some(Duration::from_millis(500)))
            .expect("timeout");
        let remote = server.local_addr().expect("addr");
        let hop = Hop::open(
            HopSpec {
                local: true,
                remote: false,
                remote_once: false,
                interval: (20, 20),
                remote_ips: Vec::new(),
                remote_ports: Vec::new(),
            },
            remote,
            "127.0.0.1:0",
        )
        .expect("hop");
        let first = hop.local_addr().expect("local");
        hop.send(b"one").expect("send one");
        let mut buf = [0u8; 16];
        let (n, from) = server.recv_from(&mut buf).expect("first");
        assert_eq!(&buf[..n], b"one");
        assert_eq!(from.port(), first.port());
        thread::sleep(Duration::from_millis(40));
        hop.send(b"two").expect("send two");
        let (n, from) = server.recv_from(&mut buf).expect("second");
        assert_eq!(&buf[..n], b"two");
        assert_ne!(from.port(), first.port(), "the source port moved");
    }

    /// The bind hook shapes every rotated socket, and its failure keeps the current socket instead of falling back to a plain bind.
    #[test]
    fn a_bind_hook_shapes_rotated_sockets_and_its_failure_keeps_the_old_one() {
        let server = UdpSocket::bind("127.0.0.1:0").expect("server");
        server
            .set_read_timeout(Some(Duration::from_millis(500)))
            .expect("timeout");
        let remote = server.local_addr().expect("addr");
        let spec = HopSpec {
            local: true,
            remote: false,
            remote_once: false,
            interval: (20, 20),
            remote_ips: Vec::new(),
            remote_ports: Vec::new(),
        };
        let seen: Arc<Mutex<Vec<SocketAddr>>> = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&seen);
        let hook: BindHook = Arc::new(move |sock, _dest| {
            recorded.lock().expect("seen").push(sock.local_addr()?);
            Ok(())
        });
        let hop = Hop::adopt_with(
            spec.clone(),
            UdpSocket::bind("127.0.0.1:0").expect("binds"),
            remote,
            Some(hook),
        )
        .expect("hop");
        let first = hop.local_addr().expect("local");
        hop.send(b"one").expect("send one");
        let mut buf = [0u8; 16];
        let (n, from) = server.recv_from(&mut buf).expect("first");
        assert_eq!(&buf[..n], b"one");
        assert_eq!(from.port(), first.port());
        thread::sleep(Duration::from_millis(40));
        hop.send(b"two").expect("send two");
        let (n, from) = server.recv_from(&mut buf).expect("second");
        assert_eq!(&buf[..n], b"two");
        assert_ne!(from.port(), first.port(), "the source port moved");
        assert!(
            seen.lock()
                .expect("seen")
                .iter()
                .any(|addr| addr.port() == from.port()),
            "the hook shaped the rotated socket"
        );

        let fail_hook: BindHook =
            Arc::new(|_sock, _dest| Err(io::Error::from(io::ErrorKind::PermissionDenied)));
        let stuck = Hop::adopt_with(
            spec,
            UdpSocket::bind("127.0.0.1:0").expect("binds"),
            remote,
            Some(fail_hook),
        )
        .expect("hop");
        let stuck_first = stuck.local_addr().expect("local");
        thread::sleep(Duration::from_millis(40));
        stuck.send(b"three").expect("send three");
        let (n, from) = server.recv_from(&mut buf).expect("third");
        assert_eq!(&buf[..n], b"three");
        assert_eq!(
            from.port(),
            stuck_first.port(),
            "a refused rotation keeps the current socket"
        );
    }

    /// A socket arrived connected to a shim keeps that peer at adopt: payloads reach the shim, never the KCP remote directly.
    #[test]
    fn a_connected_shim_socket_keeps_its_peer_at_adopt() {
        let shim = UdpSocket::bind("127.0.0.1:0").expect("shim");
        shim.set_read_timeout(Some(Duration::from_millis(500)))
            .expect("timeout");
        let shim_addr = shim.local_addr().expect("shim addr");
        let server = UdpSocket::bind("127.0.0.1:0").expect("server");
        server
            .set_read_timeout(Some(Duration::from_millis(200)))
            .expect("timeout");
        let remote = server.local_addr().expect("remote");
        let sock = UdpSocket::bind("127.0.0.1:0").expect("binds");
        sock.connect(shim_addr).expect("connected to shim");
        let hop = Hop::adopt(
            HopSpec {
                local: false,
                remote: false,
                remote_once: false,
                interval: (60_000, 60_000),
                remote_ips: Vec::new(),
                remote_ports: Vec::new(),
            },
            sock,
            remote,
        )
        .expect("hop");
        hop.send(b"via-shim").expect("send");
        let mut buf = [0u8; 16];
        let (n, _from) = shim.recv_from(&mut buf).expect("shim receives");
        assert_eq!(&buf[..n], b"via-shim");
        assert!(
            server.recv_from(&mut buf).is_err(),
            "the payload never reaches the remote directly"
        );
    }

    #[test]
    fn a_remote_hop_moves_the_destination() {
        let first = UdpSocket::bind("127.0.0.1:0").expect("first");
        let second = UdpSocket::bind("127.0.0.1:0").expect("second");
        for sock in [&first, &second] {
            sock.set_read_timeout(Some(Duration::from_millis(500)))
                .expect("timeout");
        }
        let a = first.local_addr().expect("a");
        let b = second.local_addr().expect("b");
        let hop = Hop::open(
            HopSpec {
                local: false,
                remote: true,
                remote_once: false,
                interval: (20, 20),
                remote_ips: Vec::new(),
                remote_ports: vec![a.port(), b.port()],
            },
            a,
            "127.0.0.1:0",
        )
        .expect("hop");
        let mut buf = [0u8; 16];
        let mut seen_a = false;
        let mut seen_b = false;
        for round in 0..20 {
            hop.send(b"x").expect("send");
            if first.recv_from(&mut buf).is_ok() {
                seen_a = true;
            }
            if second.recv_from(&mut buf).is_ok() {
                seen_b = true;
            }
            if seen_a && seen_b {
                break;
            }
            thread::sleep(Duration::from_millis(25));
            assert!(round < 19, "the destination never moved");
        }
        assert!(seen_a && seen_b, "both destinations were used");
    }
}
