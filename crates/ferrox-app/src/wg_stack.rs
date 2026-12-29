//! The userspace IP stack a `WireGuard` tunnel carries: `smoltcp` owns the TCP
//! state machine, its windows and retransmits, while this file owns only the
//! bridge between a tunnel's inner packets and the local streams.
//!
//! A client connects a local flow to the destination it asked for; a server
//! listens on every destination address and port at once (`any_ip`, and a
//! wildcard listener raised per SYN), so a packet addressed to 192.0.2.1:7 is
//! accepted even though no interface owns that address. Datagrams do not need
//! the state machine: the tunnel carries them as UDP, and the tree's own
//! datagram lane dials them, so this file builds and parses their packets
//! directly and leaves their routing to the caller.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, UdpSocket};
#[cfg(unix)]
use std::os::fd::AsRawFd as _;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant as StdInstant};

use ferrox_core::foxy::connectip::{
    IPV4_HEADER, IPV6_HEADER, PROTOCOL_UDP, UdpDatagram, icmp_echo_reply, ipv4_checksum,
    tcp_checksum, udp_datagram, udp_from_packet,
};
#[cfg(test)]
use ferrox_core::wireguard::transport::HEADER_SIZE as WG_HEADER_SIZE;
use ferrox_core::wireguard::transport::TAG_SIZE as WG_TAG_SIZE;
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{
    CongestionControl, RecvError, SendError, Socket as TcpSocket, SocketBuffer, State,
};
use smoltcp::time::Instant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, IpListenEndpoint};

use crate::conn::Connection;
use crate::proxy::{Destination, Outbound, serve_device_flow, serve_udp_lane};
use crate::wireguard::{DeviceConfig, PeerConfig};

/// The receive side of one flow: a peer may have this much in flight before a
/// window update, which is the reference's order of magnitude.
const TCP_RECV_BUFFER: usize = 1024 * 1024;
/// A client dial's receive ring is the download window; the wire is fragmented
/// to the tunnel MTU regardless, so half the listener's still carries a fast
/// link and halves the resident pages of every flow it dials.
const DIAL_RECV_BUFFER: usize = 512 * 1024;
/// The send side of one flow: a stream moves this queue per round trip, and a
/// tunnel's round trip is milliseconds, so the queue bounds a fast link.
const TCP_SEND_BUFFER: usize = 1024 * 1024;
/// A tunnelled server flow bounds its queue so one round trip of data fits the
/// tunnel's client window.
const SERVER_TCP_SEND_BUFFER: usize = 128 * 1024;
/// An `IKEv2` TCP server flow holds one client receive window of data.
const SERVER_IKEV2_TCP_SEND_BUFFER: usize = 512 * 1024;
/// Tailroom kept past a packet for tunnel trailers.
const TRAILER_ROOM: usize = 64;
/// One turn drains at most this many local reads into a flow, so a download
/// does not wait a whole tick for each buffer when the peer is far ahead.
const UP_BURST: usize = 64;

/// Bytes pulled off a full receive ring into the spill when the local stream stalls.
const DOWN_SPILL: usize = 64 * 1024;
/// The most answers a client races for one target.
const RACES: usize = 8;
/// A pinned lane re-races its answers after this long without a reply.
const LANE_RACE_AGAIN: Duration = Duration::from_secs(2);
/// The most names one lane gives their own tunnel source port.
const LANE_PORTS: usize = 256;
static NEXT_LANE_PORT: AtomicU16 = AtomicU16::new(0);
/// How long a name waits for its answer inside the tunnel before the caller
/// falls back to the host resolver.
const DNS_TIMEOUT: Duration = Duration::from_secs(2);
/// The tunnel source ports a DNS query may take, above every lane port.
const DNS_PORT_BASE: u16 = 60000;
const DNS_PORT_SPAN: u16 = 5535;
static NEXT_DNS_PORT: AtomicU16 = AtomicU16::new(0);
/// One racing candidate's two socket buffers.
const RACE_BYTES: usize = DIAL_RECV_BUFFER + TCP_SEND_BUFFER;
/// The most memory every flow's extra candidates may reserve together.
const RACE_BUDGET: usize = 256 * 1024 * 1024;
/// The most listeners one inbound may hold across every destination port. Each
/// listener owns both TCP buffers, so a spoofed SYN stream must not grow the
/// set past a fixed share of memory.
const LISTENERS: usize = 64;
/// The most listeners one destination port may hold, so concurrent SYNs to one
/// service do not wait for a retransmit while the total stays bounded.
const LISTENERS_PER_PORT: usize = 8;
/// How long a listener may wait for a handshake before it is reclaimed, so a
/// spoofed SYN cannot hold a slot for the life of the inbound.
const LISTENER_TTL: Duration = Duration::from_secs(60);
/// The stack's poll interval when no packet arrived: a target's answer can be
/// ready with no tunnel packet to wake the stack, so the wait bounds a request's
/// round trip and stays short.
const TICK: Duration = Duration::from_millis(1);
/// A TUN carries no tunnel reader to wake the stack, so an idle wait is also
/// the bound on a target's answer; keep it below a request's round trip. A wait
/// under the millisecond a Windows timer resolves is no wait: the stack spins a
/// core instead of yielding it.
#[cfg(not(unix))]
const TUN_TICK: Duration = Duration::from_millis(1);
/// Datagram lanes are idle most of their life; a ten millisecond wake is a
/// poll of their own, not a bound on a request.
const LANE_TICK: Duration = Duration::from_millis(10);
/// The most inner packets the tunnel reader may queue before the stack drains
/// them; past it the oldest is dropped, as a full device would drop.
const RX_PACKETS: usize = 4096;
/// The most datagrams one stack turn consumes before it polls: a turn that
/// drained a long ACK backlog would answer with a burst the peer's socket
/// cannot hold, and a TCP retransmit costs more than the poll saves.
const RX_BURST: usize = 256;
/// The most datagrams one stack turn emits: a peer's default UDP socket holds
/// about 212 KiB, so a 128-datagram chunk per flow stays under it and does not
/// lose tail segments, whose retransmit costs a whole RTO.
const TX_BURST: usize = 128;
/// Aggregate egress budget of the server stack so one turn cannot overrun the peer's socket.
const SERVER_EGRESS_BURST: usize = 112 * 1024;
/// Sustained aggregate egress rate of the paced server stack.
const SERVER_EGRESS_RATE: u64 = 544 * 1024 * 1024;
/// Tokens held back per transmit token so a packet cannot overdraw the bucket.
const SERVER_EGRESS_PACKET: usize = 2048;
/// The most server datagram lanes one inbound may hold.
const UDP_FLOWS: usize = 4096;
/// The largest inner packet the server's TCP may build, so a read becomes one
/// segment the peer reassembles instead of dozens it must acknowledge.
const INNER_MTU: usize = 65_535;
/// The largest inner packet one tunnel datagram carries.
pub(crate) const TUNNEL_FRAGMENT: usize = 1_344;
/// The most bytes one stack holds while it reassembles inner fragments.
const REASSEMBLY_BYTES: usize = 8 * 1024 * 1024;
/// The most incomplete sets one stack holds, so a flood of first fragments is
/// bounded by count as well as bytes.
const REASSEMBLY_SETS: usize = 1_024;
/// The most incomplete sets one peer may hold, so its flood cannot evict
/// another peer's work.
const REASSEMBLY_PEER_SETS: usize = 64;
/// The most bytes one peer may reserve, so two peers cannot fill the shared
/// budget and refuse every other peer.
const REASSEMBLY_PEER_BYTES: usize = REASSEMBLY_BYTES / 16;
/// The most ranges one set may track; adjacent fragments merge, so a normal
/// split stays far below this.
const REASSEMBLY_RANGES: usize = 256;
/// How long an incomplete fragment set waits for the rest.
const REASSEMBLY_TIMEOUT: Duration = Duration::from_secs(30);
static NEXT_FRAGMENT_ID: AtomicU32 = AtomicU32::new(1);

/// A received buffer as its carrier handed it over: a `WireGuard` reader's pooled `Vec` (returned to
/// the batch by a move) or a QUIC `Bytes` slice of the tunnel datagram. Carrying the carrier's own
/// owner keeps both from copying on the way to `smoltcp`.
#[derive(Clone, Debug)]
pub(crate) enum Buf {
    Vec(Vec<u8>),
    Bytes(bytes::Bytes),
}

impl AsRef<[u8]> for Buf {
    fn as_ref(&self) -> &[u8] {
        self
    }
}

impl PartialEq for Buf {
    fn eq(&self, other: &Self) -> bool {
        self.as_ref() == other.as_ref()
    }
}

impl Eq for Buf {}

impl PartialEq<Vec<u8>> for Buf {
    fn eq(&self, other: &Vec<u8>) -> bool {
        self.as_ref() == other.as_slice()
    }
}

impl PartialEq<bytes::Bytes> for Buf {
    fn eq(&self, other: &bytes::Bytes) -> bool {
        self.as_ref() == other.as_ref()
    }
}

impl PartialEq<[u8]> for Buf {
    fn eq(&self, other: &[u8]) -> bool {
        self.as_ref() == other
    }
}

impl Buf {
    /// The buffer as a `Vec`, moving a pooled slot and copying a shared slice.
    pub(crate) fn into_vec(self) -> Vec<u8> {
        match self {
            Buf::Vec(buffer) => buffer,
            Buf::Bytes(bytes) => Vec::from(bytes),
        }
    }
}

impl Default for Buf {
    fn default() -> Self {
        Buf::Vec(Vec::new())
    }
}

impl std::ops::Deref for Buf {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        match self {
            Buf::Vec(buffer) => buffer,
            Buf::Bytes(bytes) => bytes,
        }
    }
}

impl From<Vec<u8>> for Buf {
    fn from(buffer: Vec<u8>) -> Self {
        Buf::Vec(buffer)
    }
}

impl From<bytes::Bytes> for Buf {
    fn from(bytes: bytes::Bytes) -> Self {
        Buf::Bytes(bytes)
    }
}

/// One decrypted inner packet and the peer that authenticated it.
pub(crate) struct Packet {
    pub(crate) peer: [u8; 32],
    pub(crate) bytes: Buf,
    /// The inner IP packet starts at this offset in `bytes`; the prefix before it is retained.
    pub(crate) at: usize,
}

/// One local stream the client asks the stack to connect.
pub(crate) struct ClientFlow {
    pub(crate) client: Connection,
    pub(crate) destinations: Vec<SocketAddr>,
    pub(crate) prefix: Vec<u8>,
    pub(crate) lease: Option<FlowLease>,
    pub(crate) ready: Option<std::sync::mpsc::SyncSender<bool>>,
    pub(crate) cancelled: Option<Arc<AtomicBool>>,
}

/// Counts a live flow against the lane that carried it, and gives the count back when the
/// stack retires the flow.
pub(crate) struct FlowLease {
    active: Arc<AtomicUsize>,
    retiring: Option<(Arc<AtomicBool>, Arc<AtomicBool>)>,
}

impl FlowLease {
    /// A lease on a lane the pool may retire: the last flow out closes it, so a
    /// removed lane never keeps its stack, threads or connection alive.
    pub(crate) fn retiring(
        active: Arc<AtomicUsize>,
        retire: Arc<AtomicBool>,
        alive: Arc<AtomicBool>,
    ) -> Self {
        Self {
            active,
            retiring: Some((retire, alive)),
        }
    }
}

impl Drop for FlowLease {
    fn drop(&mut self) {
        if self.active.fetch_sub(1, Ordering::SeqCst) == 1
            && let Some((retire, alive)) = &self.retiring
            && retire.load(Ordering::SeqCst)
        {
            alive.store(false, Ordering::Release);
        }
    }
}

/// The route table of live client datagram lanes, keyed by the loopback relay
/// port each lane bound: an inner reply names that port, so the reader hands it
/// to the lane that asked.
pub(crate) type UdpRoutes = Arc<Mutex<HashMap<u16, Arc<Sender<LanePacket>>>>>;

/// An inner packet bound for a client lane: the buffer the tunnel read it into, the offset its IP
/// packet starts at, and the pool that owns the buffer, so the lane reads the packet where it lies
/// and hands the buffer back instead of a copy outliving a dropped original.
pub(crate) struct LanePacket {
    pub bytes: Buf,
    pub at: usize,
    pub recycle: Option<Sender<Vec<u8>>>,
}

impl LanePacket {
    pub(crate) fn packet(&self) -> &[u8] {
        &self.bytes[self.at..]
    }

    /// The packet's buffer, without returning it to the pool: the caller keeps it.
    pub(crate) fn into_bytes(mut self) -> Buf {
        self.recycle = None;
        std::mem::take(&mut self.bytes)
    }
}

impl Drop for LanePacket {
    fn drop(&mut self) {
        if let Some(recycle) = self.recycle.take() {
            let _ = recycle.send(std::mem::take(&mut self.bytes).into_vec());
        }
    }
}

struct EgressPacer {
    tokens: usize,
    capacity: usize,
    rate: u64,
    last: StdInstant,
    carry: u128,
    blocked: bool,
    active: Arc<AtomicBool>,
}

impl EgressPacer {
    fn new(capacity: usize, rate: u64, active: Arc<AtomicBool>) -> Self {
        Self {
            tokens: capacity,
            capacity,
            rate,
            last: StdInstant::now(),
            carry: 0,
            blocked: false,
            active,
        }
    }

    fn is_active(&self) -> bool {
        self.active.load(Ordering::Relaxed)
    }

    fn refill(&mut self, now: StdInstant) {
        let elapsed = now.saturating_duration_since(self.last);
        if elapsed.is_zero() {
            return;
        }
        self.last = now;
        let scaled = elapsed.as_nanos().saturating_mul(u128::from(self.rate)) + self.carry;
        let whole = usize::try_from(scaled / 1_000_000_000).unwrap_or(usize::MAX);
        let space = self.capacity.saturating_sub(self.tokens);
        if whole >= space {
            self.tokens = self.capacity;
            self.carry = 0;
        } else {
            self.tokens += whole;
            self.carry = scaled % 1_000_000_000;
        }
    }

    fn wait(&mut self) -> Option<Duration> {
        if !self.is_active() || !self.blocked {
            return None;
        }
        self.refill(StdInstant::now());
        if self.tokens >= self.capacity {
            return None;
        }
        let deficit = u128::try_from(self.capacity - self.tokens).ok()?;
        let nanos = (deficit * 1_000_000_000).div_ceil(u128::from(self.rate));
        Some(Duration::from_nanos(
            u64::try_from(nanos).unwrap_or(u64::MAX).max(1),
        ))
    }
}

/// An in-memory IP device: the reader pushes inner packets into `rx`, and every
/// packet `smoltcp` emits is left in `tx` for the tunnel writer.
struct QueueDevice {
    rx: VecDeque<(Buf, usize)>,
    tx: VecDeque<Vec<u8>>,
    mtu: usize,
    headroom: usize,
    tailroom: usize,
    recycle: Option<Sender<Vec<u8>>>,
    tun_recycle: Option<SyncSender<Vec<u8>>>,
    pacing: Option<EgressPacer>,
}

impl QueueDevice {
    /// A device whose transmit tokens leave `headroom` bytes for the tunnel's record header.
    fn new(mtu: usize, headroom: usize) -> Self {
        Self {
            rx: VecDeque::new(),
            tx: VecDeque::new(),
            mtu,
            headroom,
            tailroom: WG_TAG_SIZE,
            recycle: None,
            tun_recycle: None,
            pacing: None,
        }
    }

    fn pacing_wait(&mut self) -> Option<Duration> {
        if !self.tx.is_empty() {
            return None;
        }
        self.pacing.as_mut()?.wait()
    }

    /// Queue an inner packet, recycling the oldest slot when the queue is full.
    fn push(&mut self, packet: Buf, at: usize) {
        if self.rx.len() >= RX_PACKETS
            && let Some((buffer, at)) = self.rx.pop_front()
        {
            self.recycle(buffer, at);
        }
        self.rx.push_back((packet, at));
    }

    /// Return a receive slot to the batch, leaving copied payloads alone.
    fn recycle(&self, buffer: Buf, at: usize) {
        if at != self.headroom {
            return;
        }
        if let Some(recycle) = &self.tun_recycle {
            let _ = recycle.try_send(buffer.into_vec());
        } else if let Some(recycle) = &self.recycle {
            let _ = recycle.send(buffer.into_vec());
        }
    }

    /// A path MTU an ICMP Packet Too Big names narrows every later segment; a packet that names no usable MTU leaves it alone.
    fn absorb(&mut self, packet: &[u8]) -> bool {
        let Some(mtu) = icmp_mtu(packet) else {
            return false;
        };
        if mtu >= self.mtu {
            return false;
        }
        self.mtu = mtu;
        true
    }
}

/// The receive token that reads past a transport header and returns the slot.
struct QueueRx {
    buffer: Buf,
    at: usize,
    recycle: Option<Sender<Vec<u8>>>,
    tun_recycle: Option<SyncSender<Vec<u8>>>,
}

impl RxToken for QueueRx {
    /// Read the packet after its transport header.
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.buffer[self.at..])
    }
}

/// Return the consumed slot after smoltcp has read its bytes.
impl Drop for QueueRx {
    /// Return the slot to the batch once smoltcp has consumed it.
    fn drop(&mut self) {
        let buffer = std::mem::take(&mut self.buffer);
        if let Some(recycle) = self.tun_recycle.take() {
            let _ = recycle.try_send(buffer.into_vec());
        } else if let Some(recycle) = self.recycle.take() {
            let _ = recycle.send(buffer.into_vec());
        }
    }
}

/// The transmit token that prepends tunnel headroom and a tag to one segment.
struct QueueTx<'a> {
    tx: &'a mut VecDeque<Vec<u8>>,
    headroom: usize,
    tailroom: usize,
    pacing: Option<&'a mut EgressPacer>,
}

/// Build an outgoing segment in one buffer with its tunnel headroom reserved.
impl TxToken for QueueTx<'_> {
    /// Reserve headroom, build the segment, and queue it for the tunnel.
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buffer = Vec::with_capacity(self.headroom + len + self.tailroom);
        buffer.resize(self.headroom + len, 0);
        let answer = f(&mut buffer[self.headroom..]);
        self.tx.push_back(buffer);
        if let Some(pacing) = self.pacing {
            pacing.tokens = pacing.tokens.saturating_sub(len);
        }
        answer
    }
}

impl Device for QueueDevice {
    type RxToken<'a>
        = QueueRx
    where
        Self: 'a;
    type TxToken<'a>
        = QueueTx<'a>
    where
        Self: 'a;

    /// Pop one queued packet and offer its slot to smoltcp.
    fn receive(&mut self, _timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let (buffer, at) = self.rx.pop_front()?;
        Some((
            QueueRx {
                buffer,
                at,
                recycle: if at == self.headroom {
                    self.recycle.clone()
                } else {
                    None
                },
                tun_recycle: if at == self.headroom {
                    self.tun_recycle.clone()
                } else {
                    None
                },
            },
            QueueTx {
                tx: &mut self.tx,
                headroom: self.headroom,
                tailroom: self.tailroom,
                pacing: None,
            },
        ))
    }

    /// Offer a token that appends one segment to the transmit queue.
    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        if let Some(pacing) = self.pacing.as_mut()
            && pacing.is_active()
        {
            pacing.refill(StdInstant::now());
            if pacing.tokens < SERVER_EGRESS_PACKET {
                pacing.blocked = true;
                return None;
            }
            return Some(QueueTx {
                tx: &mut self.tx,
                headroom: self.headroom,
                tailroom: self.tailroom,
                pacing: Some(pacing),
            });
        }
        Some(QueueTx {
            tx: &mut self.tx,
            headroom: self.headroom,
            tailroom: self.tailroom,
            pacing: None,
        })
    }

    /// Report the current path MTU and an IP medium to smoltcp.
    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

/// Which local streams have bytes to read: one `poll` over every flow, so an
/// idle flow costs no read syscall per stack turn.
#[cfg(unix)]
struct Readiness {
    fds: Vec<libc::pollfd>,
    ready: Vec<bool>,
}

#[cfg(unix)]
impl Readiness {
    fn new() -> Self {
        Self {
            fds: Vec::new(),
            ready: Vec::new(),
        }
    }

    fn sync(&mut self, flows: &[Flow]) -> &[bool] {
        self.sync_locals(flows.iter().map(|flow| &flow.local))
    }

    fn sync_locals<'a>(&mut self, locals: impl Iterator<Item = &'a Connection>) -> &[bool] {
        self.fds.clear();
        for local in locals {
            self.fds.push(libc::pollfd {
                fd: local.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            });
        }
        let answered =
            unsafe { libc::poll(self.fds.as_mut_ptr(), self.fds.len() as libc::nfds_t, 0) };
        self.ready.clear();
        for entry in &self.fds {
            self.ready.push(
                answered < 0
                    || (answered > 0
                        && entry.revents
                            & (libc::POLLIN | libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)
                            != 0),
            );
        }
        &self.ready
    }
}

#[cfg(not(unix))]
struct Readiness {
    ready: Vec<bool>,
}

#[cfg(not(unix))]
impl Readiness {
    fn new() -> Self {
        Self { ready: Vec::new() }
    }

    fn sync(&mut self, flows: &[Flow]) -> &[bool] {
        self.ready.clear();
        self.ready.resize(flows.len(), true);
        &self.ready
    }
}

/// One TCP flow and the local stream on the other side of it. `pending_up`
/// holds bytes the TCP window has not accepted; `pending_down` holds the tail a
/// full local stream refused, pulled off the ring so the window stays open.
#[allow(clippy::struct_excessive_bools)]
struct Flow {
    handle: SocketHandle,
    local: Connection,
    local_port: u16,
    races: Vec<(SocketHandle, u16)>,
    pending_up: Vec<u8>,
    pending_up_at: usize,
    pending_down: Vec<u8>,
    pending_down_at: usize,
    up_eof: bool,
    sent_fin: bool,
    down_eof: bool,
    down_shutdown: bool,
    established: bool,
    done: bool,
    pending: bool,
    lease: Option<FlowLease>,
    cancelled: Option<Arc<AtomicBool>>,
    /// Token of the dial handoff this flow awaits: smoltcp reuses freed handles, so a stale dial result for a recycled handle must not install into this flow.
    generation: u64,
}

impl Flow {
    fn new(handle: SocketHandle, local: Connection, local_port: u16) -> Self {
        Self {
            handle,
            local,
            local_port,
            races: Vec::new(),
            pending_up: Vec::new(),
            pending_up_at: 0,
            pending_down: Vec::new(),
            pending_down_at: 0,
            up_eof: false,
            sent_fin: false,
            down_eof: false,
            down_shutdown: false,
            established: false,
            done: false,
            pending: false,
            lease: None,
            cancelled: None,
            generation: 0,
        }
    }

    fn up_pending(&self) -> bool {
        self.pending_up_at < self.pending_up.len()
    }

    fn down_pending(&self) -> bool {
        self.pending_down_at < self.pending_down.len()
    }

    fn adopt(
        &mut self,
        sockets: &mut SocketSet<'_>,
        ports: &mut HashSet<u16>,
        retiring: &mut Vec<(SocketHandle, u16, bool)>,
        race_bytes: &mut usize,
    ) {
        if self.races.is_empty() {
            if !self.established && sockets.get::<TcpSocket>(self.handle).state() == State::Closed {
                self.done = true;
            }
            return;
        }
        loop {
            let primary = sockets.get::<TcpSocket>(self.handle).state();
            if matches!(primary, State::Established | State::CloseWait) {
                for (handle, port) in self.races.drain(..) {
                    sockets.get_mut::<TcpSocket>(handle).abort();
                    retiring.push((handle, port, true));
                }
                return;
            }
            let winner = self.races.iter().position(|(handle, _)| {
                matches!(
                    sockets.get::<TcpSocket>(*handle).state(),
                    State::Established | State::CloseWait
                )
            });
            if let Some(winner) = winner {
                let (handle, port) = self.races.remove(winner);
                sockets.get_mut::<TcpSocket>(self.handle).abort();
                retiring.push((self.handle, self.local_port, false));
                for (handle, port) in self.races.drain(..) {
                    sockets.get_mut::<TcpSocket>(handle).abort();
                    retiring.push((handle, port, true));
                }
                self.handle = handle;
                self.local_port = port;
                *race_bytes -= RACE_BYTES;
                return;
            }
            if primary != State::Closed {
                break;
            }
            let next = self
                .races
                .iter()
                .position(|(handle, _)| sockets.get::<TcpSocket>(*handle).state() != State::Closed);
            let Some(next) = next else {
                for (handle, port) in self.races.drain(..) {
                    sockets.remove(handle);
                    ports.remove(&port);
                    *race_bytes -= RACE_BYTES;
                }
                self.done = true;
                return;
            };
            sockets.remove(self.handle);
            ports.remove(&self.local_port);
            let (handle, port) = self.races.remove(next);
            self.handle = handle;
            self.local_port = port;
            *race_bytes -= RACE_BYTES;
        }
        let closed: Vec<usize> = self
            .races
            .iter()
            .enumerate()
            .filter_map(|(index, (handle, _))| {
                (sockets.get::<TcpSocket>(*handle).state() == State::Closed).then_some(index)
            })
            .collect();
        for index in closed.into_iter().rev() {
            let (handle, port) = self.races.swap_remove(index);
            sockets.remove(handle);
            ports.remove(&port);
            *race_bytes -= RACE_BYTES;
        }
    }
}

/// What a stack loop sends the tunnel writer. The bound is the caller's: a
/// carrier whose writer can fall behind uses `sync_channel`, so a fast inner
/// producer stalls instead of growing the queue without limit.
#[derive(Clone, Debug)]
pub(crate) enum ToTunnel {
    Unbounded(Sender<Vec<u8>>),
    Bounded(SyncSender<Vec<u8>>),
    Woken(SyncSender<Vec<u8>>, Arc<crate::masque_h2::Wake>),
}

impl ToTunnel {
    pub(crate) fn woken(sender: SyncSender<Vec<u8>>, wake: Arc<crate::masque_h2::Wake>) -> Self {
        Self::Woken(sender, wake)
    }

    pub(crate) fn send(&self, packet: Vec<u8>) -> Result<(), mpsc::SendError<Vec<u8>>> {
        match self {
            Self::Unbounded(sender) => sender.send(packet),
            Self::Bounded(sender) => sender.send(packet),
            Self::Woken(sender, wake) => sender.send(packet).inspect(|()| wake.post()),
        }
    }

    /// Offer a packet without waiting; the caller keeps it on `Full` so backpressure costs no segment.
    fn try_send(&self, packet: Vec<u8>) -> Result<(), mpsc::TrySendError<Vec<u8>>> {
        match self {
            Self::Unbounded(sender) => sender
                .send(packet)
                .map_err(|error| mpsc::TrySendError::Disconnected(error.0)),
            Self::Bounded(sender) => sender.try_send(packet),
            Self::Woken(sender, wake) => sender.try_send(packet).inspect(|()| wake.post()),
        }
    }

    /// Send within a caller's deadline: an unbounded lane ignores it, a bounded lane retries `try_send` in slices until the deadline — a full queue must never stretch a DNS exchange past the deadline it already computed.
    fn send_timeout(
        &self,
        packet: Vec<u8>,
        deadline: StdInstant,
    ) -> Result<(), mpsc::SendError<Vec<u8>>> {
        match self {
            Self::Unbounded(sender) => sender.send(packet),
            Self::Bounded(sender) | Self::Woken(sender, _) => {
                let mut packet = packet;
                loop {
                    match sender.try_send(packet) {
                        Ok(()) => {
                            if let Self::Woken(_, wake) = self {
                                wake.post();
                            }
                            return Ok(());
                        }
                        Err(mpsc::TrySendError::Full(returned)) => {
                            packet = returned;
                            if StdInstant::now() >= deadline {
                                return Err(mpsc::SendError(packet));
                            }
                            std::thread::sleep(std::time::Duration::from_millis(1));
                        }
                        Err(mpsc::TrySendError::Disconnected(returned)) => {
                            return Err(mpsc::SendError(returned));
                        }
                    }
                }
            }
        }
    }

    /// A bounded lane's reply reader must leave when its owner stops, even while the queue is full.
    fn send_or_stop(
        &self,
        mut packet: Vec<u8>,
        stop: &AtomicBool,
    ) -> Result<(), mpsc::SendError<Vec<u8>>> {
        match self {
            Self::Unbounded(sender) => sender.send(packet),
            Self::Bounded(sender) | Self::Woken(sender, _) => loop {
                match sender.try_send(packet) {
                    Ok(()) => {
                        if let Self::Woken(_, wake) = self {
                            wake.post();
                        }
                        return Ok(());
                    }
                    Err(mpsc::TrySendError::Full(again)) => {
                        if stop.load(Ordering::Relaxed) {
                            return Err(mpsc::SendError(again));
                        }
                        packet = again;
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    Err(mpsc::TrySendError::Disconnected(again)) => {
                        return Err(mpsc::SendError(again));
                    }
                }
            },
        }
    }
}

impl From<Sender<Vec<u8>>> for ToTunnel {
    fn from(sender: Sender<Vec<u8>>) -> Self {
        Self::Unbounded(sender)
    }
}

impl From<SyncSender<Vec<u8>>> for ToTunnel {
    fn from(sender: SyncSender<Vec<u8>>) -> Self {
        Self::Bounded(sender)
    }
}

/// A local socket that carries a nested tunnel's datagrams through this one.
#[derive(Debug)]
pub(crate) struct UdpForwarder {
    pub(crate) local: SocketAddr,
    stop: Arc<AtomicBool>,
}

impl UdpForwarder {
    pub(crate) fn new(local: SocketAddr, stop: Arc<AtomicBool>) -> Self {
        Self { local, stop }
    }
}

impl Drop for UdpForwarder {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
enum FragmentKey {
    V4 {
        peer: [u8; 32],
        source: [u8; 4],
        destination: [u8; 4],
        protocol: u8,
        id: u16,
    },
    V6 {
        peer: [u8; 32],
        source: [u8; 16],
        destination: [u8; 16],
        protocol: u8,
        id: u32,
    },
}

type FragmentParts = (FragmentKey, usize, usize, usize, usize, bool, Option<usize>);

impl FragmentKey {
    fn peer(&self) -> [u8; 32] {
        match *self {
            Self::V4 { peer, .. } | Self::V6 { peer, .. } => peer,
        }
    }
}

struct FragmentSet {
    at: usize,
    header: Vec<u8>,
    next_header: u8,
    payload: Vec<u8>,
    ranges: Vec<(usize, usize)>,
    last: Option<usize>,
    started: StdInstant,
}

impl FragmentSet {
    fn assemble(&self, total: usize) -> Vec<u8> {
        let header_len = self.header.len();
        let mut packet = Vec::with_capacity(self.at + header_len + total);
        packet.resize(self.at, 0);
        packet.extend_from_slice(&self.header);
        packet.extend_from_slice(&self.payload[..total]);
        if packet[self.at] >> 4 == 4 {
            let length = (header_len + total) as u16;
            packet[self.at + 2..self.at + 4].copy_from_slice(&length.to_be_bytes());
            packet[self.at + 4..self.at + 6].copy_from_slice(&0u16.to_be_bytes());
            packet[self.at + 6..self.at + 8].copy_from_slice(&0u16.to_be_bytes());
            packet[self.at + 10..self.at + 12].copy_from_slice(&0u16.to_be_bytes());
            let checksum = ipv4_checksum(&packet[self.at..self.at + header_len]);
            packet[self.at + 10..self.at + 12].copy_from_slice(&checksum.to_be_bytes());
        } else {
            packet[self.at + 4..self.at + 6].copy_from_slice(&(total as u16).to_be_bytes());
            packet[self.at + 6] = self.next_header;
        }
        packet
    }
}

/// The set and byte counts one peer holds in `Reassembly::parts`.
#[derive(Default)]
struct PeerUsage {
    sets: usize,
    bytes: usize,
}

/// One inner packet, the fragments it may be split into, and the sets waiting
/// for the rest. A set is bounded in time and memory, and a completed one is
/// handed back as the packet the sender wrote.
#[derive(Default)]
struct Reassembly {
    parts: HashMap<FragmentKey, FragmentSet>,
    peers: HashMap<[u8; 32], PeerUsage>,
    bytes: usize,
    next_expiry: Option<StdInstant>,
    #[cfg(test)]
    scans: usize,
    #[cfg(test)]
    clocks: usize,
}

enum Reassembled {
    Pass,
    Held,
    Complete(Vec<u8>),
}

impl Reassembly {
    fn accept(&mut self, peer: [u8; 32], packet: &[u8], at: usize) -> Reassembled {
        let Some((key, header_len, offset, payload_at, end, _more, total)) = fragment(peer, packet)
        else {
            return Reassembled::Pass;
        };
        // One clock read carries a fragment through both the expiry check and the set it may admit.
        let now = StdInstant::now();
        #[cfg(test)]
        {
            self.clocks += 1;
        }
        self.expire(now);
        // The bound must use the stored offset-0 header when a set exists: fragments disagreeing on IHL would otherwise let the final fragment's smaller header admit a total the assembled packet stamps wrapped.
        let effective_header = self
            .parts
            .get(&key)
            .map_or(header_len, |part| part.header.len().max(header_len));
        if end > INNER_MTU || (packet[0] >> 4 == 4 && effective_header + end > 65_535) {
            return Reassembled::Held;
        }
        if offset == end {
            return Reassembled::Held;
        }
        let len = if let Some(part) = self.parts.get(&key) {
            part.payload.len()
        } else {
            if !self.make_room(end, key) {
                return Reassembled::Held;
            }
            self.insert_set(key, at, now);
            0
        };
        if end > len {
            let grow = end - len;
            if !self.make_growth_room(grow, &key) {
                self.remove(&key);
                return Reassembled::Held;
            }
            self.bytes += grow;
            self.peers
                .get_mut(&key.peer())
                .expect("the set has a peer row")
                .bytes += grow;
            self.parts
                .get_mut(&key)
                .expect("the set was just admitted")
                .payload
                .resize(end, 0);
        }
        let part = self.parts.get_mut(&key).expect("the set was just admitted");
        part.at = at;
        if offset == 0 && part.header.is_empty() {
            part.header.extend_from_slice(&packet[..header_len]);
            part.next_header = if packet[0] >> 4 == 6 { packet[40] } else { 0 };
        }
        let pos = part.ranges.partition_point(|&(start, _)| start < offset);
        if (pos > 0 && part.ranges[pos - 1].1 > offset)
            || (pos < part.ranges.len() && part.ranges[pos].0 < end)
        {
            self.remove(&key);
            return Reassembled::Held;
        }
        if part
            .last
            .is_some_and(|last| end > last || total.is_some_and(|next| next != last))
            || total
                .is_some_and(|last| part.ranges.last().is_some_and(|&(_, finish)| finish > last))
        {
            self.remove(&key);
            return Reassembled::Held;
        }
        part.payload[offset..end].copy_from_slice(&packet[payload_at..payload_at + (end - offset)]);
        part.ranges.insert(pos, (offset, end));
        let mut merged = pos;
        if merged > 0 && part.ranges[merged - 1].1 == offset {
            part.ranges[merged - 1].1 = end;
            part.ranges.remove(merged);
            merged -= 1;
        }
        if merged + 1 < part.ranges.len() && part.ranges[merged].1 == part.ranges[merged + 1].0 {
            part.ranges[merged].1 = part.ranges[merged + 1].1;
            part.ranges.remove(merged + 1);
        }
        if part.ranges.len() > REASSEMBLY_RANGES {
            self.remove(&key);
            return Reassembled::Held;
        }
        if let Some(total) = total {
            part.last = Some(total);
        }
        let Some(total) = part.last else {
            return Reassembled::Held;
        };
        let covered = part
            .ranges
            .first()
            .filter(|range| range.0 == 0)
            .map_or(0, |range| range.1);
        if covered < total || part.header.is_empty() {
            return Reassembled::Held;
        }
        let part = self.remove(&key).expect("a complete set");
        Reassembled::Complete(part.assemble(total))
    }

    fn make_room(&mut self, need: usize, key: FragmentKey) -> bool {
        let peer = key.peer();
        loop {
            let (sets, bytes) = self.peer_usage(peer);
            if sets < REASSEMBLY_PEER_SETS && bytes + need <= REASSEMBLY_PEER_BYTES {
                break;
            }
            let Some(oldest) = self.oldest(peer) else {
                return false;
            };
            self.drop(&oldest);
        }
        while self.bytes + need > REASSEMBLY_BYTES || self.parts.len() >= REASSEMBLY_SETS {
            let Some(victim) = self.fair_victim(None) else {
                return false;
            };
            self.drop(&victim);
        }
        true
    }

    fn make_growth_room(&mut self, grow: usize, key: &FragmentKey) -> bool {
        let peer = key.peer();
        loop {
            let (_, bytes) = self.peer_usage(peer);
            if bytes + grow <= REASSEMBLY_PEER_BYTES {
                break;
            }
            let Some(oldest) = self.oldest_except(peer, Some(key)) else {
                return false;
            };
            self.drop(&oldest);
        }
        while self.bytes + grow > REASSEMBLY_BYTES {
            let Some(victim) = self.fair_victim(Some(key)) else {
                return false;
            };
            self.drop(&victim);
        }
        true
    }

    /// The set and byte counts this peer holds.
    fn peer_usage(&self, peer: [u8; 32]) -> (usize, usize) {
        self.peers
            .get(&peer)
            .map_or((0, 0), |usage| (usage.sets, usage.bytes))
    }

    /// The peer with the most work and its oldest set, excluding the set being grown.
    fn fair_victim(&self, keep: Option<&FragmentKey>) -> Option<FragmentKey> {
        let mut best: Option<([u8; 32], (usize, usize))> = None;
        for (&peer, usage) in &self.peers {
            let mut sets = usage.sets;
            let mut bytes = usage.bytes;
            if let Some(keep) = keep
                && keep.peer() == peer
            {
                sets = sets.saturating_sub(1);
                bytes -= self.parts.get(keep).map_or(0, |part| part.payload.len());
            }
            if sets == 0 {
                continue;
            }
            let candidate = (sets, bytes);
            if best.is_none_or(|(_, best)| candidate >= best) {
                best = Some((peer, candidate));
            }
        }
        let (peer, (sets, _)) = best?;
        if sets <= 1 {
            return None;
        }
        self.oldest_except(peer, keep)
    }

    /// The oldest set for a peer.
    fn oldest(&self, peer: [u8; 32]) -> Option<FragmentKey> {
        self.oldest_except(peer, None)
    }

    /// The oldest set for a peer, excluding one key.
    fn oldest_except(&self, peer: [u8; 32], keep: Option<&FragmentKey>) -> Option<FragmentKey> {
        self.parts
            .iter()
            .filter(|(key, _)| key.peer() == peer && !keep.is_some_and(|keep| *key == keep))
            .min_by_key(|(_, part)| part.started)
            .map(|(key, _)| *key)
    }

    /// Remove a set and its peer counts.
    fn drop(&mut self, key: &FragmentKey) {
        self.remove(key);
    }

    /// Remove a set and decrement its peer's counts.
    fn remove(&mut self, key: &FragmentKey) -> Option<FragmentSet> {
        let part = self.parts.remove(key)?;
        self.bytes -= part.payload.len();
        let peer = key.peer();
        let empty = if let Some(usage) = self.peers.get_mut(&peer) {
            usage.sets -= 1;
            usage.bytes -= part.payload.len();
            usage.sets == 0
        } else {
            false
        };
        if empty {
            self.peers.remove(&peer);
        }
        if self.parts.is_empty() {
            self.next_expiry = None;
        }
        Some(part)
    }

    /// Drop sets past the timeout, reading the clock only when one is due.
    fn expire_due(&mut self) {
        if self.next_expiry.is_some() {
            #[cfg(test)]
            {
                self.clocks += 1;
            }
            self.expire(StdInstant::now());
        }
    }

    /// Drop sets past the timeout and rebuild the peer table if any went.
    fn expire(&mut self, now: StdInstant) {
        if self.next_expiry.is_none_or(|next| now < next) {
            return;
        }
        #[cfg(test)]
        {
            self.scans += 1;
        }
        let before = self.parts.len();
        self.parts
            .retain(|_, part| now.duration_since(part.started) <= REASSEMBLY_TIMEOUT);
        if self.parts.len() == before {
            self.next_expiry = self
                .parts
                .values()
                .map(|part| part.started + REASSEMBLY_TIMEOUT)
                .min();
        } else {
            self.rebuild_usage();
        }
    }

    /// Admit one set and move the next timeout walk to its expiry if earlier.
    fn insert_set(&mut self, key: FragmentKey, at: usize, started: StdInstant) {
        self.parts.insert(
            key,
            FragmentSet {
                at,
                header: Vec::new(),
                next_header: 0,
                payload: Vec::new(),
                ranges: Vec::new(),
                last: None,
                started,
            },
        );
        self.peers.entry(key.peer()).or_default().sets += 1;
        let expiry = started + REASSEMBLY_TIMEOUT;
        self.next_expiry = Some(self.next_expiry.map_or(expiry, |next| next.min(expiry)));
    }

    /// Recompute the peer table and byte total from the sets that remain.
    fn rebuild_usage(&mut self) {
        self.peers.clear();
        self.bytes = 0;
        for (key, part) in &self.parts {
            self.bytes += part.payload.len();
            let usage = self.peers.entry(key.peer()).or_default();
            usage.sets += 1;
            usage.bytes += part.payload.len();
        }
        self.next_expiry = self
            .parts
            .values()
            .map(|part| part.started + REASSEMBLY_TIMEOUT)
            .min();
    }
}

/// The key, header length, fragment offset, payload start, declared payload end,
/// more-fragments flag and original payload length of an IPv4 or IPv6 fragment.
fn fragment(peer: [u8; 32], packet: &[u8]) -> Option<FragmentParts> {
    match packet.first()? >> 4 {
        4 => {
            if packet.len() < IPV4_HEADER {
                return None;
            }
            let header = usize::from(packet[0] & 0x0f) * 4;
            let total = usize::from(u16::from_be_bytes([*packet.get(2)?, *packet.get(3)?]));
            if header < IPV4_HEADER || total < header || total > packet.len() {
                return None;
            }
            let fields = u16::from_be_bytes([*packet.get(6)?, *packet.get(7)?]);
            let offset = usize::from(fields & 0x1fff) * 8;
            let more = fields & 0x2000 != 0;
            if offset == 0 && !more {
                return None;
            }
            let source = <[u8; 4]>::try_from(packet.get(12..16)?).ok()?;
            let destination = <[u8; 4]>::try_from(packet.get(16..20)?).ok()?;
            let key = FragmentKey::V4 {
                peer,
                source,
                destination,
                protocol: *packet.get(9)?,
                id: u16::from_be_bytes([*packet.get(4)?, *packet.get(5)?]),
            };
            let end = offset + total - header;
            Some((
                key,
                header,
                offset,
                header,
                end,
                more,
                (!more).then_some(end),
            ))
        }
        6 => {
            if packet.len() < IPV6_HEADER + 8 || packet.get(6) != Some(&44) {
                return None;
            }
            let end =
                IPV6_HEADER + usize::from(u16::from_be_bytes([*packet.get(4)?, *packet.get(5)?]));
            if end > packet.len() || end < IPV6_HEADER + 8 {
                return None;
            }
            let fields = u16::from_be_bytes([*packet.get(42)?, *packet.get(43)?]);
            let offset = usize::from(fields >> 3) * 8;
            let more = fields & 1 != 0;
            let payload_at = IPV6_HEADER + 8;
            let source = <[u8; 16]>::try_from(packet.get(8..24)?).ok()?;
            let destination = <[u8; 16]>::try_from(packet.get(24..40)?).ok()?;
            let key = FragmentKey::V6 {
                peer,
                source,
                destination,
                protocol: *packet.get(40)?,
                id: u32::from_be_bytes([
                    *packet.get(44)?,
                    *packet.get(45)?,
                    *packet.get(46)?,
                    *packet.get(47)?,
                ]),
            };
            let total = offset + end - payload_at;
            Some((
                key,
                IPV6_HEADER,
                offset,
                payload_at,
                total,
                more,
                (!more).then_some(total),
            ))
        }
        _ => None,
    }
}

/// The transport header offset and protocol of an IPv6 packet, walking Hop-by-Hop/Routing/Destination-Options(/unfragmented Fragment) headers. A genuinely fragmented packet reports protocol 44 at the fragment header (its transport is not visible until reassembly, and the stack's fragment path owns it).
fn ipv6_transport(packet: &[u8]) -> Option<(usize, u8)> {
    if packet.first()? >> 4 != 6 {
        return None;
    }
    let mut next = *packet.get(6)?;
    let mut at = IPV6_HEADER;
    loop {
        match next {
            0 | 43 | 60 => {
                let ext_len = (usize::from(*packet.get(at + 1)?) + 1) * 8;
                next = *packet.get(at)?;
                at += ext_len;
            }
            44 => {
                let frag = u16::from_be_bytes([*packet.get(at + 2)?, *packet.get(at + 3)?]);
                if frag & 0xfff9 != 0 {
                    return Some((at, 44));
                }
                next = *packet.get(at)?;
                at += 8;
            }
            other => return Some((at, other)),
        }
    }
}

/// The IP header length, TCP header length and packet length of a TCP segment.
fn tcp_view(packet: &[u8]) -> Option<(usize, usize, usize)> {
    let (ip_header, total) = match packet.first()? >> 4 {
        4 => {
            let header = usize::from(packet[0] & 0x0f) * 4;
            let total = usize::from(u16::from_be_bytes([*packet.get(2)?, *packet.get(3)?]));
            if header < IPV4_HEADER || total < header + 20 || total > packet.len() {
                return None;
            }
            (header, total)
        }
        6 => {
            let (header, proto) = ipv6_transport(packet)?;
            if proto != PROTOCOL_TCP {
                return None;
            }
            let total =
                IPV6_HEADER + usize::from(u16::from_be_bytes([*packet.get(4)?, *packet.get(5)?]));
            if total < header + 20 || total > packet.len() {
                return None;
            }
            (header, total)
        }
        _ => return None,
    };
    let tcp_header = usize::from(*packet.get(ip_header + 12)? >> 4) * 4;
    if tcp_header < 20 || ip_header + tcp_header > total {
        return None;
    }
    Some((ip_header, tcp_header, total))
}

/// The offset of the MSS value within a TCP segment, when it carries one.
fn tcp_mss_option(segment: &[u8]) -> Option<usize> {
    let header = usize::from(*segment.get(12)? >> 4) * 4;
    if header < 20 || header > segment.len() {
        return None;
    }
    let mut at = 20;
    while at < header {
        match segment[at] {
            0 => break,
            1 => at += 1,
            kind => {
                let length = usize::from(*segment.get(at + 1)?);
                if length < 2 || at + length > header {
                    break;
                }
                if kind == 2 && length == 4 {
                    return Some(at + 2);
                }
                at += length;
            }
        }
    }
    None
}

/// Set a TCP segment's advertised MSS and its checksum, when it carries one.
fn set_tcp_mss(packet: &mut [u8], at: usize, mss: u16) -> bool {
    let Some((ip_header, _, total)) = tcp_view(&packet[at..]) else {
        return false;
    };
    let tcp_at = at + ip_header;
    let Some(option) = tcp_mss_option(&packet[tcp_at..at + total]) else {
        return false;
    };
    let (source, destination, length) = match packet[at] >> 4 {
        4 => {
            let mut source = [0u8; 16];
            let mut destination = [0u8; 16];
            source[..4].copy_from_slice(&packet[at + 12..at + 16]);
            destination[..4].copy_from_slice(&packet[at + 16..at + 20]);
            (source, destination, 4)
        }
        6 => {
            let mut source = [0u8; 16];
            let mut destination = [0u8; 16];
            source.copy_from_slice(&packet[at + 8..at + 24]);
            destination.copy_from_slice(&packet[at + 24..at + 40]);
            (source, destination, 16)
        }
        _ => return false,
    };
    let segment = &mut packet[tcp_at..at + total];
    segment[option..option + 2].copy_from_slice(&mss.to_be_bytes());
    segment[16..18].copy_from_slice(&0u16.to_be_bytes());
    let checksum = tcp_checksum(&source[..length], &destination[..length], segment);
    segment[16..18].copy_from_slice(&checksum.to_be_bytes());
    true
}

/// Cap a client's advertised MSS to what the tunnel's own MTU can carry, so the
/// server never writes a segment it must fragment.
fn lower_syn_mss(packet: &mut [u8], at: usize, mtu: usize) {
    let Some((ip_header, _, total)) = tcp_view(&packet[at..]) else {
        return;
    };
    if packet[at + ip_header + 13] & 0x02 == 0 {
        return;
    }
    let Ok(mss) = u16::try_from(mtu.saturating_sub(ip_header + 20).max(536)) else {
        return;
    };
    let Some(offset) = tcp_mss_option(&packet[at + ip_header..at + total]) else {
        return;
    };
    let advertised = u16::from_be_bytes([
        packet[at + ip_header + offset],
        packet[at + ip_header + offset + 1],
    ]);
    if advertised > mss {
        let _ = set_tcp_mss(packet, at, mss);
    }
}

/// Whether the segment is a TCP SYN, the only packet `lower_syn_mss` rewrites.
fn is_syn(packet: &[u8]) -> bool {
    let Some((ip_header, _, _)) = tcp_view(packet) else {
        return false;
    };
    packet
        .get(ip_header + 13)
        .is_some_and(|flags| flags & 0x02 != 0)
}

fn lower_syn_ack_mss(packet: &mut [u8], at: usize, mtu: usize) {
    let Some((ip_header, _, _)) = tcp_view(&packet[at..]) else {
        return;
    };
    let flags = packet[at + ip_header + 13];
    if flags & 0x12 == 0x12 {
        let mss = mtu.saturating_sub(ip_header + 20).max(536);
        if let Ok(mss) = u16::try_from(mss) {
            let _ = set_tcp_mss(packet, at, mss);
        }
    }
}

/// Send one inner packet, split to the tunnel's datagram size when it is wider.
fn send_packet(to_tunnel: &ToTunnel, packet: Vec<u8>, headroom: usize, limit: usize) -> bool {
    if packet.len().saturating_sub(headroom) <= limit {
        return to_tunnel.send(packet).is_ok();
    }
    match fragment_packet_owned(packet, headroom, limit) {
        Ok(fragments) => fragments
            .into_iter()
            .all(|fragment| to_tunnel.send(fragment).is_ok()),
        Err(packet) => to_tunnel.send(packet).is_ok(),
    }
}

/// The outcome of offering one server packet to the tunnel writer.
enum Flush {
    Sent,
    Blocked(Vec<u8>),
    /// A fragmented run whose later fragments the full queue refused: the unsent tail, in order, for the stack to stash and finish before any newer packet.
    Partial(Vec<Vec<u8>>),
    Closed,
}

fn try_send_packet(to_tunnel: &ToTunnel, packet: Vec<u8>, headroom: usize, limit: usize) -> Flush {
    if packet.len().saturating_sub(headroom) <= limit {
        return match to_tunnel.try_send(packet) {
            Ok(()) => Flush::Sent,
            Err(mpsc::TrySendError::Full(packet)) => Flush::Blocked(packet),
            Err(mpsc::TrySendError::Disconnected(_)) => Flush::Closed,
        };
    }
    match fragment_packet_owned(packet, headroom, limit) {
        Ok(fragments) => {
            let mut fragments = fragments.into_iter();
            let mut unsent = Vec::new();
            for fragment in fragments.by_ref() {
                match to_tunnel.try_send(fragment) {
                    Ok(()) => {}
                    Err(mpsc::TrySendError::Full(fragment)) => {
                        unsent.push(fragment);
                        unsent.extend(fragments);
                        break;
                    }
                    Err(mpsc::TrySendError::Disconnected(_)) => return Flush::Closed,
                }
            }
            if unsent.is_empty() {
                Flush::Sent
            } else {
                Flush::Partial(unsent)
            }
        }
        Err(packet) => match to_tunnel.try_send(packet) {
            Ok(()) => Flush::Sent,
            Err(mpsc::TrySendError::Full(packet)) => Flush::Blocked(packet),
            Err(mpsc::TrySendError::Disconnected(_)) => Flush::Closed,
        },
    }
}

#[cfg(test)]
fn fragment_packet(packet: &[u8], headroom: usize, limit: usize) -> Option<Vec<Vec<u8>>> {
    fragment_packet_owned(packet.to_vec(), headroom, limit).ok()
}

/// Split an owned inner packet, keeping its first fragment in the caller's allocation.
fn fragment_packet_owned(
    packet: Vec<u8>,
    headroom: usize,
    limit: usize,
) -> Result<Vec<Vec<u8>>, Vec<u8>> {
    let Some(first) = packet.get(headroom).copied() else {
        return Err(packet);
    };
    match first >> 4 {
        4 => fragment_ipv4(packet, headroom, limit, first),
        6 => fragment_ipv6(packet, headroom, limit),
        _ => Err(packet),
    }
}

fn fragment_ipv4(
    mut packet: Vec<u8>,
    headroom: usize,
    limit: usize,
    first: u8,
) -> Result<Vec<Vec<u8>>, Vec<u8>> {
    let header = usize::from(first & 0x0f) * 4;
    let Some(total) = packet
        .get(headroom + 2..headroom + 4)
        .and_then(|bytes| bytes.try_into().ok())
        .map(u16::from_be_bytes)
    else {
        return Err(packet);
    };
    let total = usize::from(total);
    if header < IPV4_HEADER || total < header || headroom + total > packet.len() {
        return Err(packet);
    }
    let payload_len = total - header;
    if payload_len == 0 {
        return Err(packet);
    }
    let piece = (limit.saturating_sub(header) & !7).max(8);
    let id = NEXT_FRAGMENT_ID.fetch_add(1, Ordering::Relaxed) as u16;
    let count = payload_len.div_ceil(piece);
    let mut fragments = Vec::with_capacity(count);
    for index in 1..count {
        let at = index * piece;
        let length = piece.min(payload_len - at);
        let more = at + length < payload_len;
        let mut fragment = Vec::with_capacity(headroom + header + length + TRAILER_ROOM);
        fragment.resize(headroom, 0);
        fragment.extend_from_slice(&packet[headroom..headroom + header]);
        fragment
            .extend_from_slice(&packet[headroom + header + at..headroom + header + at + length]);
        let total = (header + length) as u16;
        fragment[headroom + 2..headroom + 4].copy_from_slice(&total.to_be_bytes());
        fragment[headroom + 4..headroom + 6].copy_from_slice(&id.to_be_bytes());
        let offset = (at / 8) as u16;
        let flags = (if more { 0x2000 } else { 0 }) | offset;
        fragment[headroom + 6..headroom + 8].copy_from_slice(&flags.to_be_bytes());
        fragment[headroom + 10..headroom + 12].copy_from_slice(&0u16.to_be_bytes());
        let checksum = ipv4_checksum(&fragment[headroom..headroom + header]);
        fragment[headroom + 10..headroom + 12].copy_from_slice(&checksum.to_be_bytes());
        fragments.push(fragment);
    }
    let length = piece.min(payload_len);
    let more = length < payload_len;
    packet[..headroom].fill(0);
    packet.truncate(headroom + header + length);
    let total = (header + length) as u16;
    packet[headroom + 2..headroom + 4].copy_from_slice(&total.to_be_bytes());
    packet[headroom + 4..headroom + 6].copy_from_slice(&id.to_be_bytes());
    let flags: u16 = if more { 0x2000 } else { 0 };
    packet[headroom + 6..headroom + 8].copy_from_slice(&flags.to_be_bytes());
    packet[headroom + 10..headroom + 12].copy_from_slice(&0u16.to_be_bytes());
    let checksum = ipv4_checksum(&packet[headroom..headroom + header]);
    packet[headroom + 10..headroom + 12].copy_from_slice(&checksum.to_be_bytes());
    fragments.insert(0, packet);
    Ok(fragments)
}

fn fragment_ipv6(
    mut packet: Vec<u8>,
    headroom: usize,
    limit: usize,
) -> Result<Vec<Vec<u8>>, Vec<u8>> {
    let Some(length) = packet
        .get(headroom + 4..headroom + 6)
        .and_then(|bytes| bytes.try_into().ok())
        .map(u16::from_be_bytes)
    else {
        return Err(packet);
    };
    let total = IPV6_HEADER + usize::from(length);
    if total < IPV6_HEADER || total > packet.len() - headroom {
        return Err(packet);
    }
    let payload_len = total - IPV6_HEADER;
    if payload_len == 0 {
        return Err(packet);
    }
    let piece = (limit.saturating_sub(IPV6_HEADER + 8) & !7).max(8);
    let id = NEXT_FRAGMENT_ID.fetch_add(1, Ordering::Relaxed);
    let next = packet[headroom + 6];
    let mut fragments = Vec::with_capacity(payload_len.div_ceil(piece));
    let mut at = piece.min(payload_len);
    while at < payload_len {
        let body = piece.min(payload_len - at);
        let more = at + body < payload_len;
        let mut fragment = Vec::with_capacity(headroom + IPV6_HEADER + 8 + body + TRAILER_ROOM);
        fragment.resize(headroom, 0);
        fragment.extend_from_slice(&packet[headroom..headroom + IPV6_HEADER]);
        let length = (8 + body) as u16;
        fragment[headroom + 4..headroom + 6].copy_from_slice(&length.to_be_bytes());
        fragment[headroom + 6] = 44;
        let fields = ((at / 8) as u16) << 3 | u16::from(more);
        fragment.extend_from_slice(&[next, 0, (fields >> 8) as u8, fields as u8]);
        fragment.extend_from_slice(&id.to_be_bytes());
        fragment.extend_from_slice(
            &packet[headroom + IPV6_HEADER + at..headroom + IPV6_HEADER + at + body],
        );
        fragments.push(fragment);
        at += body;
    }
    let body = piece.min(payload_len);
    let more = body < payload_len;
    let fields = u16::from(more);
    let payload_at = headroom + IPV6_HEADER;
    let first = if packet.capacity() >= payload_at + 8 + body {
        packet.resize(payload_at + 8 + body, 0);
        packet.copy_within(payload_at..payload_at + body, payload_at + 8);
        packet[..headroom].fill(0);
        let length = (8 + body) as u16;
        packet[headroom + 4..headroom + 6].copy_from_slice(&length.to_be_bytes());
        packet[headroom + 6] = 44;
        packet[payload_at] = next;
        packet[payload_at + 1] = 0;
        packet[payload_at + 2..payload_at + 4].copy_from_slice(&fields.to_be_bytes());
        packet[payload_at + 4..payload_at + 8].copy_from_slice(&id.to_be_bytes());
        packet.truncate(payload_at + 8 + body);
        packet
    } else {
        let mut fragment = Vec::with_capacity(headroom + IPV6_HEADER + 8 + body + TRAILER_ROOM);
        fragment.resize(headroom, 0);
        fragment.extend_from_slice(&packet[headroom..headroom + IPV6_HEADER]);
        let length = (8 + body) as u16;
        fragment[headroom + 4..headroom + 6].copy_from_slice(&length.to_be_bytes());
        fragment[headroom + 6] = 44;
        fragment.extend_from_slice(&[next, 0, (fields >> 8) as u8, fields as u8]);
        fragment.extend_from_slice(&id.to_be_bytes());
        fragment.extend_from_slice(&packet[payload_at..payload_at + body]);
        fragment
    };
    fragments.insert(0, first);
    Ok(fragments)
}

/// What the tunnel reader sends the stack.
type Packets = Receiver<Packet>;

/// One packet the reader decrypted into the client stack.
fn receive_client(stack: &mut ClientStack, packet: Packet) {
    let at = packet.at;
    let bytes = match stack
        .reassembly
        .accept(packet.peer, &packet.bytes[at..], at)
    {
        Reassembled::Pass => packet.bytes,
        Reassembled::Held => {
            stack.device.recycle(packet.bytes, at);
            return;
        }
        Reassembled::Complete(bytes) => {
            stack.device.recycle(packet.bytes, at);
            Buf::from(bytes)
        }
    };
    if inner_protocol(&bytes[at..]) == Some(PROTOCOL_TCP) {
        stack.device.push(bytes, at);
        return;
    }
    let Some(bytes) = stack.deliver_udp(bytes, at) else {
        return;
    };
    if !stack.answer_echo(&bytes[at..]) {
        stack.absorb(packet.peer, &bytes[at..]);
    }
    stack.device.recycle(bytes, at);
}

/// The client's in-flight limits when its peer has a bounded packet queue.
#[derive(Clone, Copy)]
pub(crate) struct ClientWindows {
    pub(crate) send: usize,
    pub(crate) shared_send: usize,
    pub(crate) recv: usize,
}

/// Run the client stack until the outbound is dropped.
#[allow(clippy::needless_pass_by_value, clippy::too_many_arguments)]
pub(crate) fn client(
    config: DeviceConfig,
    to_tunnel: impl Into<ToTunnel>,
    packets: Packets,
    flows: Receiver<ClientFlow>,
    headroom: usize,
    fragment: usize,
    routes: UdpRoutes,
    recycle: Option<Sender<Vec<u8>>>,
    wake: Option<Arc<crate::masque_h2::Wake>>,
    windows: Option<ClientWindows>,
) {
    let mut stack = ClientStack::new(&config, to_tunnel, headroom, fragment);
    stack.routes = routes;
    stack.device.recycle = recycle;
    stack.windows = windows;
    loop {
        while let Ok(flow) = flows.try_recv() {
            if let Err(error) = stack.connect(flow) {
                eprintln!("wireguard client: {error}");
            }
        }
        if client_turn(&mut stack, &packets, wake.as_deref()) {
            return;
        }
    }
}

/// One client turn, or true once the tunnel is closed.
fn client_turn(
    stack: &mut ClientStack,
    packets: &Packets,
    wake: Option<&crate::masque_h2::Wake>,
) -> bool {
    let mut closed = false;
    for _ in 0..RX_BURST {
        match packets.try_recv() {
            Ok(packet) => receive_client(stack, packet),
            Err(std::sync::mpsc::TryRecvError::Empty) => break,
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                closed = true;
                break;
            }
        }
    }
    let progressed = stack.poll();
    if closed {
        return true;
    }
    if progressed {
        return false;
    }
    #[cfg(unix)]
    if let Some(wake) = wake {
        stack.wait_activity(wake);
        return false;
    }
    #[cfg(not(unix))]
    let _ = wake;
    match packets.recv_timeout(TICK) {
        Ok(packet) => receive_client(stack, packet),
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return true,
    }
    false
}

/// Abort was already called; remove each socket once its poll has emitted the RST.
fn retire(
    sockets: &mut SocketSet<'_>,
    ports: &mut HashSet<u16>,
    retiring: &mut Vec<(SocketHandle, u16, bool)>,
    race_bytes: &mut usize,
) {
    retiring.retain(|(handle, port, charged)| {
        if sockets.get::<TcpSocket>(*handle).state() != State::Closed {
            return true;
        }
        sockets.remove(*handle);
        ports.remove(port);
        if *charged {
            *race_bytes -= RACE_BYTES;
        }
        false
    });
}

/// Run the server stack until its inbound is dropped. `fragment` is the widest inner packet a single tunnel record carries: a masque carrier keeps `TUNNEL_FRAGMENT` regardless of the headroom it reserves, a `WireGuard` carrier uses `config.mtu`.
#[allow(clippy::needless_pass_by_value, clippy::too_many_arguments)]
pub(crate) fn server(
    config: DeviceConfig,
    to_tunnel: impl Into<ToTunnel>,
    packets: Packets,
    out: Outbound,
    headroom: usize,
    fragment: usize,
    recycle: Option<Sender<Vec<u8>>>,
    stop: Option<Arc<AtomicBool>>,
    loopback_rewrites: bool,
    udp_idle: Option<Duration>,
    delayed_ack: bool,
    server_send_buffer: Option<usize>,
    wake: Option<Arc<crate::masque_h2::Wake>>,
) {
    server_with_tap(
        config,
        to_tunnel,
        packets,
        out,
        headroom,
        fragment,
        recycle,
        stop,
        loopback_rewrites,
        udp_idle,
        None,
        delayed_ack,
        server_send_buffer,
        wake,
    );
}

/// Run the server stack with an optional destination tap claimed before dialing.
#[allow(clippy::needless_pass_by_value, clippy::too_many_arguments)]
pub(crate) fn server_with_tap(
    config: DeviceConfig,
    to_tunnel: impl Into<ToTunnel>,
    packets: Packets,
    out: Outbound,
    headroom: usize,
    fragment: usize,
    recycle: Option<Sender<Vec<u8>>>,
    stop: Option<Arc<AtomicBool>>,
    loopback_rewrites: bool,
    udp_idle: Option<Duration>,
    tap: Option<Arc<dyn ServerTap>>,
    delayed_ack: bool,
    server_send_buffer: Option<usize>,
    wake: Option<Arc<crate::masque_h2::Wake>>,
) {
    let mut stack = ServerStack::with_mtu(&config, to_tunnel, out, headroom, INNER_MTU, fragment)
        .with_loopback_rewrites(loopback_rewrites)
        .with_udp_idle(udp_idle)
        .with_tap(tap)
        .with_delayed_ack(delayed_ack)
        .with_server_send_buffer(server_send_buffer);
    stack.device.recycle = recycle;
    stack.wake.clone_from(&wake);
    loop {
        if stop
            .as_ref()
            .is_some_and(|stop| stop.load(Ordering::Relaxed))
        {
            return;
        }
        if server_turn(&mut stack, &packets, TICK, wake.as_deref()) {
            return;
        }
    }
}

/// Run the server stack over batches of decrypted peer packets.
#[allow(clippy::needless_pass_by_value, clippy::too_many_arguments)]
pub(crate) fn server_batched(
    config: DeviceConfig,
    to_tunnel: impl Into<ToTunnel>,
    packets: Receiver<Vec<Packet>>,
    out: Outbound,
    headroom: usize,
    fragment: usize,
    recycle: Option<Sender<Vec<u8>>>,
    stop: Option<Arc<AtomicBool>>,
    loopback_rewrites: bool,
    answer_dns: bool,
    udp_idle: Option<Duration>,
    wake: Option<Arc<crate::masque_h2::Wake>>,
    pacing: Arc<AtomicBool>,
) {
    let mut stack = ServerStack::with_mtu(&config, to_tunnel, out, headroom, INNER_MTU, fragment)
        .with_loopback_rewrites(loopback_rewrites)
        .with_dns_answer(answer_dns)
        .with_udp_idle(udp_idle)
        .with_ikev2_server_tuning(pacing);
    stack.device.tailroom = headroom.max(TRAILER_ROOM);
    stack.device.recycle = recycle;
    stack.wake.clone_from(&wake);
    loop {
        if stop
            .as_ref()
            .is_some_and(|stop| stop.load(Ordering::Relaxed))
        {
            return;
        }
        if server_turn_batched(&mut stack, &packets, TICK, wake.as_deref()) {
            return;
        }
    }
}

/// One batched server turn, or true once the inbound is closed.
fn server_turn_batched(
    stack: &mut ServerStack,
    packets: &Receiver<Vec<Packet>>,
    tick: Duration,
    wake: Option<&crate::masque_h2::Wake>,
) -> bool {
    let mut closed = false;
    let mut queued = 0usize;
    while queued < RX_BURST {
        match packets.try_recv() {
            Ok(batch) => {
                queued += batch.len();
                for packet in batch {
                    stack.receive(packet);
                }
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => break,
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                closed = true;
                break;
            }
        }
    }
    let progressed = stack.poll();
    if closed {
        return true;
    }
    if let Some(wait) = stack.pacing_wait() {
        std::thread::sleep(wait);
        return false;
    }
    if progressed {
        return false;
    }
    if let Some(wake) = wake {
        #[cfg(unix)]
        {
            stack.wait_activity(wake);
            return false;
        }
        #[cfg(not(unix))]
        {
            let _ = wake.wait(tick);
            return false;
        }
    }
    match packets.recv_timeout(tick) {
        Ok(batch) => {
            for packet in batch {
                stack.receive(packet);
            }
        }
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return true,
    }
    false
}

/// Run the server stack over a TUN until its reader is dropped.
#[cfg(unix)]
#[allow(clippy::needless_pass_by_value, clippy::too_many_arguments)]
pub(crate) fn serve_tun_device(
    config: DeviceConfig,
    packets: Receiver<Packet>,
    to_tunnel: SyncSender<Vec<u8>>,
    out: Outbound,
    recycle: Option<SyncSender<Vec<u8>>>,
    headroom: usize,
    dns_hijack: (Option<std::net::Ipv4Addr>, Option<std::net::Ipv6Addr>),
    wake: std::os::unix::net::UnixStream,
    failed: Arc<AtomicBool>,
) {
    let mut stack = ServerStack::new_tun(&config, to_tunnel, out, headroom)
        .with_dns_hijacks(dns_hijack.0, dns_hijack.1);
    stack.device.tun_recycle = recycle;
    let _ = wake.set_nonblocking(true);
    loop {
        if failed.load(Ordering::Relaxed) {
            return;
        }
        let mut closed = false;
        for _ in 0..RX_BURST {
            match packets.try_recv() {
                Ok(packet) => stack.receive(packet),
                Err(std::sync::mpsc::TryRecvError::Empty) => break,
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    closed = true;
                    break;
                }
            }
        }
        let progressed = stack.poll();
        if closed {
            return;
        }
        if progressed {
            continue;
        }
        if wait_for_tun(&stack, &wake) {
            return;
        }
    }
}

/// Run the server stack over a TUN until its reader is dropped.
#[cfg(not(unix))]
#[allow(clippy::needless_pass_by_value, clippy::too_many_arguments)]
pub(crate) fn serve_tun_device(
    config: DeviceConfig,
    packets: Receiver<Packet>,
    to_tunnel: SyncSender<Vec<u8>>,
    out: Outbound,
    recycle: Option<SyncSender<Vec<u8>>>,
    headroom: usize,
    dns_hijack: (Option<std::net::Ipv4Addr>, Option<std::net::Ipv6Addr>),
    failed: Arc<AtomicBool>,
) {
    let mut stack = ServerStack::new_tun(&config, to_tunnel, out, headroom)
        .with_dns_hijacks(dns_hijack.0, dns_hijack.1);
    stack.device.tun_recycle = recycle;
    loop {
        if failed.load(Ordering::Relaxed) {
            return;
        }
        let tick = if stack.flows.is_empty() {
            TICK
        } else {
            TUN_TICK
        };
        if server_turn(&mut stack, &packets, tick, None) {
            return;
        }
    }
}

/// Wait until the TUN reader signals a packet or a local stream has bytes; the
/// timeout services smoltcp's retransmit timers.
#[cfg(unix)]
fn wait_for_tun(stack: &ServerStack, wake: &std::os::unix::net::UnixStream) -> bool {
    let mut fds = Vec::with_capacity(stack.flows.len() + 1);
    fds.push(libc::pollfd {
        fd: wake.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    });
    for flow in &stack.flows {
        let can_send = stack.sockets.get::<TcpSocket>(flow.handle).can_send();
        if flow.up_pending() || flow.up_eof || !can_send {
            continue;
        }
        fds.push(libc::pollfd {
            fd: flow.local.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        });
    }
    let timeout = TICK.as_millis() as libc::c_int;
    let answered = loop {
        let answered = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, timeout) };
        if answered < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return true;
        }
        break answered;
    };
    if answered == 0 {
        return false;
    }
    if fds[0].revents & libc::POLLIN != 0 {
        let mut sink = [0u8; 256];
        let _ = unsafe { libc::read(wake.as_raw_fd(), sink.as_mut_ptr().cast(), sink.len()) };
    }
    fds[0].revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0
}

/// Poll each active local stream and the wake descriptor for the next turn.
#[cfg(unix)]
fn wait_flows_activity(
    flows: &[Flow],
    sockets: &SocketSet<'_>,
    wake: &crate::masque_h2::Wake,
    send_cap: Option<usize>,
) {
    let mut fds: Vec<libc::pollfd> = flows
        .iter()
        .filter(|flow| {
            let socket = sockets.get::<TcpSocket>(flow.handle);
            !flow.pending
                && !flow.done
                && !flow.up_eof
                && socket.can_send()
                && send_cap.is_none_or(|cap| socket.send_queue() < cap)
        })
        .map(|flow| libc::pollfd {
            fd: flow.local.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        })
        .collect();
    fds.push(libc::pollfd {
        fd: wake.key(),
        events: libc::POLLIN,
        revents: 0,
    });
    let millis = i32::try_from(TICK.as_micros().div_ceil(1000).max(1)).unwrap_or(i32::MAX);
    loop {
        let answered = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, millis) };
        if answered > 0 && fds.last().is_some_and(|entry| entry.revents != 0) {
            wake.take();
        }
        if answered >= 0 {
            return;
        }
        if std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
            return;
        }
    }
}

/// One server turn, or true once the inbound is closed.
fn server_turn(
    stack: &mut ServerStack,
    packets: &Packets,
    tick: Duration,
    wake: Option<&crate::masque_h2::Wake>,
) -> bool {
    let mut closed = false;
    for _ in 0..RX_BURST {
        match packets.try_recv() {
            Ok(packet) => stack.receive(packet),
            Err(std::sync::mpsc::TryRecvError::Empty) => break,
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                closed = true;
                break;
            }
        }
    }
    let progressed = stack.poll();
    if closed {
        return true;
    }
    if progressed {
        return false;
    }
    if let Some(wake) = wake {
        #[cfg(unix)]
        {
            stack.wait_activity(wake);
            return false;
        }
        #[cfg(not(unix))]
        {
            let _ = wake.wait(tick);
            return false;
        }
    }
    match packets.recv_timeout(tick) {
        Ok(packet) => stack.receive(packet),
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return true,
    }
    false
}

impl ServerStack {
    fn pacing_wait(&mut self) -> Option<Duration> {
        if !self.pending_tx.is_empty() {
            return None;
        }
        self.device.pacing_wait()
    }

    #[cfg(unix)]
    fn wait_activity(&self, wake: &crate::masque_h2::Wake) {
        wait_flows_activity(&self.flows, &self.sockets, wake, None);
    }
}

impl Drop for ServerStack {
    fn drop(&mut self) {
        self.stopping.store(true, Ordering::Relaxed);
        for flow in &self.flows {
            let _ = flow.local.shutdown(Shutdown::Both);
        }
        for worker in self.workers.drain(..) {
            let _ = worker.join();
        }
    }
}

struct ClientStack {
    device: QueueDevice,
    headroom: usize,
    iface: Interface,
    sockets: SocketSet<'static>,
    flows: Vec<Flow>,
    readiness: Readiness,
    ports: HashSet<u16>,
    next_port: u16,
    race_bytes: usize,
    retiring: Vec<(SocketHandle, u16, bool)>,
    to_tunnel: ToTunnel,
    pending_tx: std::collections::VecDeque<Vec<u8>>,
    addresses: Vec<IpAddr>,
    peers: Vec<PeerConfig>,
    reassembly: Reassembly,
    fragment: usize,
    routes: UdpRoutes,
    windows: Option<ClientWindows>,
    started: StdInstant,
}

impl ClientStack {
    /// Build the client's interface, sockets and routes over a device that reserves its headroom.
    fn new(
        config: &DeviceConfig,
        to_tunnel: impl Into<ToTunnel>,
        headroom: usize,
        fragment: usize,
    ) -> Self {
        let mtu = if config.large_segments {
            INNER_MTU
        } else {
            config.mtu
        };
        let mut device = QueueDevice::new(mtu, headroom);
        device.tailroom = headroom.max(TRAILER_ROOM);
        let mut iface = Interface::new(
            iface_config(0x5eed_1234),
            &mut device,
            Instant::from_millis(0),
        );
        add_addresses(&mut iface, &config.addresses);
        add_default_routes(&mut iface, &config.addresses);
        Self {
            device,
            headroom,
            iface,
            sockets: SocketSet::new(Vec::new()),
            flows: Vec::new(),
            readiness: Readiness::new(),
            ports: HashSet::new(),
            next_port: 49_152,
            race_bytes: 0,
            retiring: Vec::new(),
            to_tunnel: to_tunnel.into(),
            pending_tx: std::collections::VecDeque::new(),
            addresses: config.addresses.clone(),
            peers: config.peers.clone(),
            reassembly: Reassembly::default(),
            fragment,
            routes: Arc::default(),
            windows: None,
            started: StdInstant::now(),
        }
    }

    /// Hand a complete UDP packet to the lane waiting on its destination port, in the buffer the
    /// tunnel read it into: the lane returns that buffer to the pool. `Some` is the packet back
    /// when no lane takes it.
    fn deliver_udp(&self, packet: Buf, at: usize) -> Option<Buf> {
        let Some(datagram) = udp_from_packet(&packet[at..]) else {
            return Some(packet);
        };
        if !datagram.verified {
            return Some(packet);
        }
        let destination_port = datagram.destination_port;
        let lane = {
            let table = self
                .routes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            table.get(&destination_port).cloned()
        };
        let Some(lane) = lane else {
            return Some(packet);
        };
        let handed = LanePacket {
            bytes: packet,
            at,
            recycle: self.device.recycle.clone().filter(|_| at != 0),
        };
        match lane.send(handed) {
            Ok(()) => None,
            Err(back) => {
                // The lane is gone (its receiver dropped): remove the stale route so the port is claimable again instead of wedging on a dead entry — only while the table still holds the sender we failed on, never a successor's re-claim.
                let mut table = self
                    .routes
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if table
                    .get(&destination_port)
                    .is_some_and(|current| Arc::ptr_eq(current, &lane))
                {
                    table.remove(&destination_port);
                }
                Some(back.0.into_bytes())
            }
        }
    }

    /// Answer an echo aimed at one of the client's own tunnel addresses.
    fn answer_echo(&self, packet: &[u8]) -> bool {
        answer_echo(packet, &self.addresses, &self.to_tunnel, self.headroom)
    }

    /// A Packet Too Big narrows the shared MTU only on a single-peer client, when
    /// it quotes a flow that peer routes and this client sent.
    fn absorb(&mut self, peer: [u8; 32], packet: &[u8]) {
        if self.peers.len() > 1 {
            return;
        }
        let Some((source, destination)) = icmp_quoted(packet) else {
            return;
        };
        let routed = self.peers.is_empty()
            || self
                .peers
                .iter()
                .any(|known| known.public == peer && known.routes(destination));
        if !self.addresses.contains(&source) || !routed {
            return;
        }
        if self.device.absorb(packet) {
            self.fragment = self.fragment.min(self.device.mtu);
            self.reset_iface();
        }
    }

    /// Rebuild the interface so smoltcp's cached capabilities carry the learned MTU.
    fn reset_iface(&mut self) {
        let now = self.now();
        self.iface = Interface::new(iface_config(0x5eed_1234), &mut self.device, now);
        add_addresses(&mut self.iface, &self.addresses);
        add_default_routes(&mut self.iface, &self.addresses);
    }

    /// Race a client flow's destinations and keep the first connected socket.
    fn connect(&mut self, mut flow: ClientFlow) -> std::io::Result<()> {
        let probe = flow.ready.is_some();
        let ready = flow.ready.take();
        if flow
            .cancelled
            .as_ref()
            .is_some_and(|cancelled| cancelled.load(Ordering::Acquire))
        {
            return Ok(());
        }
        let result = self.connect_flow(flow, probe);
        if let Some(ready) = ready {
            let _ = ready.send(result.is_ok());
        }
        result
    }

    /// Set up one flow after its readiness listener is taken.
    fn connect_flow(&mut self, mut flow: ClientFlow, probe: bool) -> std::io::Result<()> {
        flow.client.set_nonblocking(true)?;
        let mut candidates = Vec::new();
        let mut refused = None;
        for destination in &flow.destinations {
            if candidates.len() == RACES {
                break;
            }
            if destination.port() == 0 || destination.ip().is_unspecified() {
                refused = Some(format!("destination {destination} is not a TCP endpoint"));
                continue;
            }
            if !self
                .addresses
                .iter()
                .any(|address| address.is_ipv4() == destination.ip().is_ipv4())
            {
                continue;
            }
            if !candidates.is_empty() && self.race_bytes + RACE_BYTES > RACE_BUDGET {
                break;
            }
            let Some(local_port) = self.free_port() else {
                break;
            };
            let recv_buffer = self
                .windows
                .map_or(DIAL_RECV_BUFFER, |windows| windows.recv);
            let mut socket = TcpSocket::new(
                SocketBuffer::new(vec![0u8; recv_buffer]),
                SocketBuffer::new(vec![0u8; TCP_SEND_BUFFER]),
            );
            socket.set_nagle_enabled(false);
            socket.set_ack_delay(None);
            socket.set_congestion_control(CongestionControl::Cubic);
            if probe {
                socket.set_timeout(Some(crate::budgets::dial().into()));
            }
            if let Err(error) = socket.connect(
                self.iface.context(),
                IpEndpoint::from(*destination),
                IpListenEndpoint::from(local_port),
            ) {
                refused = Some(format!("cannot connect {destination}: {error:?}"));
                continue;
            }
            let handle = self.sockets.add(socket);
            self.ports.insert(local_port);
            if !candidates.is_empty() {
                self.race_bytes += RACE_BYTES;
            }
            candidates.push((handle, local_port));
        }
        let Some((handle, local_port)) = candidates.first().copied() else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AddrNotAvailable,
                refused.unwrap_or_else(|| "wireguard has no routable destination".to_owned()),
            ));
        };
        candidates.remove(0);
        let mut routed = Flow::new(handle, flow.client, local_port);
        routed.races = candidates;
        routed.pending_up = flow.prefix;
        routed.lease = flow.lease.take();
        routed.cancelled = flow.cancelled;
        self.flows.push(routed);
        Ok(())
    }

    /// Find the next unused local port for a datagram lane.
    fn free_port(&mut self) -> Option<u16> {
        let span = usize::from(u16::MAX) - 49_152 + 1;
        for _ in 0..span {
            let port = self.next_port.max(49_152);
            self.next_port = if port == u16::MAX { 49_152 } else { port + 1 };
            if !self.ports.contains(&port) {
                return Some(port);
            }
        }
        None
    }

    fn send_cap(&self) -> Option<usize> {
        let uploaders = self
            .flows
            .iter()
            .filter(|flow| !flow.pending && !flow.done && !flow.up_eof)
            .count()
            .max(1);
        self.windows.map(|windows| {
            let total = if uploaders == 1 {
                windows.send
            } else {
                windows.shared_send
            };
            (total / uploaders).max(1)
        })
    }

    /// Drive the interface, every flow, and the queued transmits one turn.
    fn poll(&mut self) -> bool {
        let now = self.now();
        self.reassembly.expire_due();
        self.iface.poll(now, &mut self.device, &mut self.sockets);
        let send_cap = self.send_cap();
        let ready = self.readiness.sync(&self.flows);
        let mut retiring = std::mem::take(&mut self.retiring);
        let mut moved = false;
        for (flow, &up_ready) in self.flows.iter_mut().zip(ready) {
            if flow
                .cancelled
                .as_ref()
                .is_some_and(|cancelled| cancelled.load(Ordering::Acquire))
            {
                self.sockets.get_mut::<TcpSocket>(flow.handle).abort();
                flow.done = true;
                moved = true;
                continue;
            }
            flow.adopt(
                &mut self.sockets,
                &mut self.ports,
                &mut retiring,
                &mut self.race_bytes,
            );
            moved |= pump(flow, &mut self.sockets, up_ready, send_cap);
        }
        self.iface.poll(now, &mut self.device, &mut self.sockets);
        retire(
            &mut self.sockets,
            &mut self.ports,
            &mut retiring,
            &mut self.race_bytes,
        );
        self.retiring = retiring;
        if self.windows.is_some() {
            while let Some(packet) = self.pending_tx.pop_front() {
                match self.to_tunnel.try_send(packet) {
                    Ok(()) => moved = true,
                    Err(mpsc::TrySendError::Full(packet)) => {
                        self.pending_tx.push_front(packet);
                        break;
                    }
                    Err(mpsc::TrySendError::Disconnected(_)) => return moved,
                }
            }
            for _ in 0..TX_BURST {
                if !self.pending_tx.is_empty() {
                    break;
                }
                let Some(packet) = self.device.tx.pop_front() else {
                    break;
                };
                match try_send_packet(&self.to_tunnel, packet, self.headroom, self.fragment) {
                    Flush::Sent => moved = true,
                    Flush::Blocked(packet) => {
                        self.device.tx.push_front(packet);
                        break;
                    }
                    Flush::Partial(fragments) => {
                        moved = true;
                        self.pending_tx.extend(fragments);
                        break;
                    }
                    Flush::Closed => return moved,
                }
            }
        } else {
            for _ in 0..TX_BURST {
                let Some(packet) = self.device.tx.pop_front() else {
                    break;
                };
                if !send_packet(&self.to_tunnel, packet, self.headroom, self.fragment) {
                    return moved;
                }
            }
        }
        let mut retiring = std::mem::take(&mut self.retiring);
        self.flows.retain_mut(|flow| {
            if flow.done {
                let _ = flow.local.shutdown(Shutdown::Both);
                self.sockets.remove(flow.handle);
                self.ports.remove(&flow.local_port);
                for (handle, port) in flow.races.drain(..) {
                    self.sockets.get_mut::<TcpSocket>(handle).abort();
                    retiring.push((handle, port, true));
                }
                false
            } else {
                true
            }
        });
        self.retiring = retiring;
        if self.windows.is_some() {
            moved
        } else {
            moved || !self.device.tx.is_empty()
        }
    }

    #[cfg(unix)]
    fn wait_activity(&self, wake: &crate::masque_h2::Wake) {
        wait_flows_activity(&self.flows, &self.sockets, wake, self.send_cap());
    }

    fn now(&self) -> Instant {
        Instant::from_millis(self.started.elapsed().as_millis() as i64)
    }
}

struct Listener {
    handle: SocketHandle,
    since: StdInstant,
}

pub(crate) enum UdpUplink {
    Socket(UdpSocket),
    Lane(SyncSender<(SocketAddr, Vec<u8>)>),
    Direct {
        socket: UdpSocket,
        stop: Option<Arc<AtomicBool>>,
    },
}

impl UdpUplink {
    #[cfg(test)]
    pub(crate) fn send(&self, payload: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Socket(socket) | Self::Direct { socket, .. } => socket.send(payload),
            Self::Lane(_) => unreachable!("a lane record carries its own endpoint"),
        }
    }
}

struct UdpLane {
    uplink: UdpUplink,
    head: Vec<u8>,
    stop: Arc<AtomicBool>,
    last_used: Arc<AtomicU64>,
    /// Set when the lane's relay thread has exited (its association dial failed): poll reaps the lane at once instead of blackholing the tuple until the idle budget lapses.
    dead: Arc<AtomicBool>,
}

impl Drop for UdpLane {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let UdpUplink::Direct {
            stop: Some(stop), ..
        } = &self.uplink
        {
            stop.store(true, Ordering::Relaxed);
        }
    }
}

#[cfg(test)]
thread_local! {
    static LAST_SERVER_DATAGRAM: std::cell::Cell<Option<(usize, usize)>> =
        const { std::cell::Cell::new(None) };
}

#[cfg(test)]
fn remember_server_datagram(head: &[u8], payload: &[u8]) {
    LAST_SERVER_DATAGRAM.with(|sent| {
        sent.set(Some((head.as_ptr() as usize, payload.as_ptr() as usize)));
    });
}

fn elapsed_ms(started: StdInstant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct TcpFlowKey {
    v6: bool,
    a: ([u8; 16], u16),
    b: ([u8; 16], u16),
}

#[derive(Clone, Copy)]
struct TcpSegment {
    v6: bool,
    src: [u8; 16],
    dst: [u8; 16],
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: usize,
    sack: [(u32, u32); 4],
    sack_len: u8,
}

impl TcpSegment {
    fn key_dir(&self) -> (TcpFlowKey, usize) {
        let src = (self.src, self.src_port);
        let dst = (self.dst, self.dst_port);
        let (a, b, dir) = if src <= dst {
            (src, dst, 0)
        } else {
            (dst, src, 1)
        };
        (TcpFlowKey { v6: self.v6, a, b }, dir)
    }
}

fn tcp_sack_blocks(segment: &[u8], ack: u32) -> ([(u32, u32); 4], u8) {
    let mut blocks = [(0u32, 0u32); 4];
    let mut count = 0usize;
    let Some(header) = segment.get(12).map(|byte| usize::from(*byte >> 4) * 4) else {
        return (blocks, 0);
    };
    if header < 20 || header > segment.len() {
        return (blocks, 0);
    }
    // Only blocks above the cumulative ACK prove holes; a DSACK block reports a duplicate and must not trigger another retransmit.
    let mut at = 20;
    while at < header {
        match segment[at] {
            0 => break,
            1 => at += 1,
            kind => {
                let Some(length) = segment.get(at + 1).copied().map(usize::from) else {
                    break;
                };
                if length < 2 || at + length > header {
                    break;
                }
                if kind == 5 {
                    let mut block = at + 2;
                    while block + 8 <= at + length {
                        let start = u32::from_be_bytes([
                            segment[block],
                            segment[block + 1],
                            segment[block + 2],
                            segment[block + 3],
                        ]);
                        let end = u32::from_be_bytes([
                            segment[block + 4],
                            segment[block + 5],
                            segment[block + 6],
                            segment[block + 7],
                        ]);
                        if start.wrapping_sub(ack).cast_signed() > 0
                            && end.wrapping_sub(start).cast_signed() > 0
                            && count < blocks.len()
                        {
                            blocks[count] = (start, end);
                            count += 1;
                        }
                        block += 8;
                    }
                }
                at += length;
            }
        }
    }
    (blocks, u8::try_from(count).unwrap_or(0))
}

fn parse_tcp(packet: &[u8]) -> Option<TcpSegment> {
    let (ip_header, tcp_header, total) = tcp_view(packet)?;
    let (v6, src, dst) = match packet.first()? >> 4 {
        4 => {
            let mut src = [0u8; 16];
            let mut dst = [0u8; 16];
            src[..4].copy_from_slice(packet.get(12..16)?);
            dst[..4].copy_from_slice(packet.get(16..20)?);
            (false, src, dst)
        }
        6 => {
            let mut src = [0u8; 16];
            let mut dst = [0u8; 16];
            src.copy_from_slice(packet.get(8..24)?);
            dst.copy_from_slice(packet.get(24..40)?);
            (true, src, dst)
        }
        _ => return None,
    };
    let segment = packet.get(ip_header..total)?;
    let ack = u32::from_be_bytes([
        *segment.get(8)?,
        *segment.get(9)?,
        *segment.get(10)?,
        *segment.get(11)?,
    ]);
    let (sack, sack_len) = tcp_sack_blocks(segment, ack);
    Some(TcpSegment {
        v6,
        src,
        dst,
        src_port: u16::from_be_bytes([*segment.first()?, *segment.get(1)?]),
        dst_port: u16::from_be_bytes([*segment.get(2)?, *segment.get(3)?]),
        seq: u32::from_be_bytes([
            *segment.get(4)?,
            *segment.get(5)?,
            *segment.get(6)?,
            *segment.get(7)?,
        ]),
        ack,
        flags: *segment.get(13)?,
        payload: total.saturating_sub(ip_header + tcp_header),
        sack,
        sack_len,
    })
}

// Above the receiver's 25ms delayed-ACK tick so a deferred ACK never triggers a duplicate segment.
const RETX_INITIAL_RTO: Duration = Duration::from_millis(50);
const RETX_MIN_RTO: Duration = Duration::from_millis(50);
const RETX_MAX_RTO: Duration = Duration::from_millis(250);
const RETX_SEGMENTS: usize = 1024;
const RETX_FLOWS: usize = 4096;
const RETX_BATCH: usize = 32;
const RETX_FLOW_TTL: Duration = Duration::from_secs(60);
const RETX_EMPTY_TTL: Duration = Duration::from_secs(10);
const RETX_DUP_ACKS: u32 = 3;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct RetxKey {
    key: TcpFlowKey,
    dir: usize,
}

struct RetxSeg {
    seq: u32,
    end: u32,
    at: usize,
    packet: Vec<u8>,
    sent_at: StdInstant,
    retransmitted: bool,
    sacked: bool,
}

struct RetxFlow {
    una: u32,
    max_seq: u32,
    highest_sack: u32,
    segments: VecDeque<RetxSeg>,
    last_progress: StdInstant,
    last_retx: Option<StdInstant>,
    srtt: Option<Duration>,
    rttvar: Duration,
    rto: Duration,
    dups: u32,
    need_retx: bool,
}

fn recycle_packet(pool: &mut Vec<Vec<u8>>, mut packet: Vec<u8>) {
    if pool.len() < RETX_SEGMENTS {
        packet.clear();
        pool.push(packet);
    }
}

/// Rewrite a stored segment so it starts at `ack`, dropping already-acknowledged bytes
/// and refreshing its lengths and checksums.
fn trim_segment(packet: &mut Vec<u8>, at: usize, ack: u32) -> bool {
    let Some((ip_header, tcp_header, total)) = tcp_view(&packet[at..]) else {
        return false;
    };
    let tcp_at = at + ip_header;
    let payload_at = tcp_at + tcp_header;
    let payload_len = total - ip_header - tcp_header;
    let seq = u32::from_be_bytes([
        packet[tcp_at + 4],
        packet[tcp_at + 5],
        packet[tcp_at + 6],
        packet[tcp_at + 7],
    ]);
    let skip = ack.wrapping_sub(seq);
    if skip == 0 {
        return true;
    }
    if skip >= payload_len as u32 {
        return false;
    }
    let skip = skip as usize;
    let new_total = total - skip;
    let new_packet_len = at + new_total;
    packet.copy_within(payload_at + skip..at + total, payload_at);
    packet.truncate(new_packet_len);
    let (source, destination, address_len) = match packet[at] >> 4 {
        4 => {
            let mut source = [0u8; 16];
            let mut destination = [0u8; 16];
            source[..4].copy_from_slice(&packet[at + 12..at + 16]);
            destination[..4].copy_from_slice(&packet[at + 16..at + 20]);
            (source, destination, 4)
        }
        6 => {
            let mut source = [0u8; 16];
            let mut destination = [0u8; 16];
            source.copy_from_slice(&packet[at + 8..at + 24]);
            destination.copy_from_slice(&packet[at + 24..at + 40]);
            (source, destination, 16)
        }
        _ => return false,
    };
    match packet[at] >> 4 {
        4 => {
            let Ok(total) = u16::try_from(new_total) else {
                return false;
            };
            packet[at + 2..at + 4].copy_from_slice(&total.to_be_bytes());
            packet[at + 10..at + 12].copy_from_slice(&0u16.to_be_bytes());
            let checksum = ipv4_checksum(&packet[at..at + ip_header]);
            packet[at + 10..at + 12].copy_from_slice(&checksum.to_be_bytes());
        }
        6 => {
            let Ok(payload) = u16::try_from(new_total - IPV6_HEADER) else {
                return false;
            };
            packet[at + 4..at + 6].copy_from_slice(&payload.to_be_bytes());
        }
        _ => return false,
    }
    packet[tcp_at + 4..tcp_at + 8].copy_from_slice(&ack.to_be_bytes());
    packet[tcp_at + 16..tcp_at + 18].copy_from_slice(&0u16.to_be_bytes());
    let segment = &packet[tcp_at..new_packet_len];
    let checksum = tcp_checksum(&source[..address_len], &destination[..address_len], segment);
    packet[tcp_at + 16..tcp_at + 18].copy_from_slice(&checksum.to_be_bytes());
    true
}

impl RetxFlow {
    fn new(now: StdInstant, seq: u32) -> Self {
        Self {
            una: seq,
            max_seq: seq,
            highest_sack: seq,
            segments: VecDeque::new(),
            last_progress: now,
            last_retx: None,
            srtt: None,
            rttvar: Duration::ZERO,
            rto: RETX_INITIAL_RTO,
            dups: 0,
            need_retx: false,
        }
    }

    fn base_rto(&self) -> Duration {
        self.srtt.map_or(RETX_INITIAL_RTO, |srtt| {
            (srtt + 4 * self.rttvar).clamp(RETX_MIN_RTO, RETX_MAX_RTO)
        })
    }

    fn fresh_hole(&self) -> bool {
        self.segments.iter().any(|seg| {
            !seg.sacked
                && !seg.retransmitted
                && seg.end.wrapping_sub(self.una).cast_signed() > 0
                && seg.seq.wrapping_sub(self.highest_sack).cast_signed() < 0
        })
    }

    fn apply_sack(&mut self, blocks: &[(u32, u32)]) {
        for &(start, end) in blocks {
            let end = if end.wrapping_sub(self.max_seq).cast_signed() > 0 {
                self.max_seq
            } else {
                end
            };
            if end.wrapping_sub(start).cast_signed() <= 0
                || end.wrapping_sub(self.una).cast_signed() <= 0
            {
                continue;
            }
            if end.wrapping_sub(self.highest_sack).cast_signed() > 0 {
                self.highest_sack = end;
            }
            for seg in &mut self.segments {
                if start.wrapping_sub(seg.seq).cast_signed() <= 0
                    && end.wrapping_sub(seg.end).cast_signed() >= 0
                {
                    seg.sacked = true;
                }
            }
        }
    }

    fn due_kind(&self, now: StdInstant) -> (bool, bool) {
        if self.segments.is_empty()
            || !self
                .segments
                .iter()
                .any(|seg| !seg.sacked && seg.end.wrapping_sub(self.una).cast_signed() > 0)
        {
            return (false, false);
        }
        let since_retx = self
            .last_retx
            .map_or(Duration::MAX, |at| now.saturating_duration_since(at));
        let waited = now.saturating_duration_since(self.last_progress);
        let dup_due = self.need_retx && since_retx >= Duration::from_millis(1);
        let time_due = waited >= self.rto && since_retx >= self.rto;
        (dup_due, time_due)
    }

    fn advance(&mut self, ack: u32, now: StdInstant, pool: &mut Vec<Vec<u8>>) -> bool {
        let delta = ack.wrapping_sub(self.una);
        if delta == 0 || delta >= 1 << 30 || ack.wrapping_sub(self.max_seq).cast_signed() > 0 {
            return false;
        }
        self.una = ack;
        let mut sample = None;
        while let Some(seg) = self.segments.front() {
            if seg.end.wrapping_sub(ack).cast_signed() > 0 {
                break;
            }
            let seg = self.segments.pop_front().expect("front was just observed");
            if !seg.retransmitted {
                sample = Some(now.saturating_duration_since(seg.sent_at));
            }
            recycle_packet(pool, seg.packet);
        }
        let mut drop_head = false;
        if let Some(front) = self.segments.front_mut()
            && front.seq.wrapping_sub(ack).cast_signed() < 0
        {
            if trim_segment(&mut front.packet, front.at, ack) {
                front.seq = ack;
                front.sacked = false;
                front.retransmitted = false;
            } else {
                drop_head = true;
            }
        }
        if drop_head && let Some(seg) = self.segments.pop_front() {
            recycle_packet(pool, seg.packet);
        }
        if let Some(sample) = sample {
            match self.srtt {
                None => {
                    self.srtt = Some(sample);
                    self.rttvar = sample / 2;
                }
                Some(srtt) => {
                    let diff = srtt.abs_diff(sample);
                    if diff >= self.rttvar {
                        self.rttvar += diff.saturating_sub(self.rttvar) / 4;
                    } else {
                        self.rttvar = self
                            .rttvar
                            .saturating_sub(self.rttvar.saturating_sub(diff) / 4);
                    }
                    self.srtt = Some(if sample >= srtt {
                        srtt + sample.saturating_sub(srtt) / 8
                    } else {
                        srtt.saturating_sub(srtt.saturating_sub(sample) / 8)
                    });
                }
            }
        }
        if self.highest_sack.wrapping_sub(ack).cast_signed() < 0 {
            self.highest_sack = ack;
        }
        self.last_progress = now;
        self.last_retx = None;
        self.rto = self.base_rto();
        self.dups = 0;
        true
    }

    fn retransmit(
        &mut self,
        now: StdInstant,
        time_due: bool,
        limit: usize,
        out: &mut Vec<Vec<u8>>,
    ) -> usize {
        let mut selected = 0usize;
        if time_due {
            self.rto = (self.rto * 2).min(RETX_MAX_RTO);
            self.highest_sack = self.una;
            for seg in &mut self.segments {
                seg.sacked = false;
                seg.retransmitted = false;
            }
            let una = self.una;
            if let Some(seg) = self
                .segments
                .iter_mut()
                .find(|seg| seg.end.wrapping_sub(una).cast_signed() > 0)
            {
                out.push(seg.packet.clone());
                seg.retransmitted = true;
                selected = 1;
            }
            self.need_retx = false;
        } else {
            let highest = self.highest_sack;
            let una = self.una;
            for seg in &mut self.segments {
                if selected >= limit {
                    break;
                }
                if seg.end.wrapping_sub(una).cast_signed() <= 0 || seg.sacked || seg.retransmitted {
                    continue;
                }
                if seg.seq.wrapping_sub(highest).cast_signed() >= 0 {
                    break;
                }
                out.push(seg.packet.clone());
                seg.retransmitted = true;
                selected += 1;
            }
            if selected == 0
                && self.dups >= RETX_DUP_ACKS
                && let Some(seg) = self
                    .segments
                    .iter_mut()
                    .find(|seg| !seg.sacked && seg.end.wrapping_sub(una).cast_signed() > 0)
            {
                out.push(seg.packet.clone());
                seg.retransmitted = true;
                selected = 1;
            }
            self.need_retx = selected > 0 && self.fresh_hole();
        }
        if selected > 0 {
            self.last_retx = Some(now);
            self.dups = 0;
        }
        selected
    }
}

#[derive(Default)]
struct Retx {
    flows: HashMap<RetxKey, RetxFlow>,
    pool: Vec<Vec<u8>>,
}

impl Retx {
    fn observe(&mut self, packet: &[u8], now: StdInstant) {
        if self.flows.is_empty() {
            return;
        }
        let Some(seg) = parse_tcp(packet) else {
            return;
        };
        let (key, dir) = seg.key_dir();
        let rk = RetxKey { key, dir: 1 - dir };
        if seg.flags & 0x04 != 0 {
            self.flows.remove(&rk);
            return;
        }
        if seg.flags & 0x10 == 0 {
            return;
        }
        let Self { flows, pool } = self;
        let Some(flow) = flows.get_mut(&rk) else {
            return;
        };
        let dup = seg.payload == 0 && seg.ack == flow.una && !flow.segments.is_empty();
        let advanced = flow.advance(seg.ack, now, pool);
        let blocks = &seg.sack[..usize::from(seg.sack_len)];
        if !blocks.is_empty() {
            flow.apply_sack(blocks);
        }
        if flow.segments.is_empty() {
            flow.need_retx = false;
            flow.highest_sack = seg.ack;
            return;
        }
        if advanced {
            flow.need_retx = flow.fresh_hole();
            return;
        }
        if dup {
            flow.dups = flow.dups.saturating_add(1);
            if seg.sack_len > 0 {
                flow.need_retx = flow.fresh_hole();
            } else if flow.dups >= RETX_DUP_ACKS {
                flow.need_retx = true;
            }
        } else if seg.sack_len > 0 && flow.fresh_hole() {
            flow.need_retx = true;
        }
    }

    fn record(
        &mut self,
        seg: TcpSegment,
        packet: &[u8],
        at: usize,
        now: StdInstant,
    ) -> Option<u32> {
        let (key, dir) = seg.key_dir();
        let rk = RetxKey { key, dir };
        if seg.flags & 0x04 != 0 {
            self.flows.remove(&rk);
            return None;
        }
        let data_end = seg.seq.wrapping_add(seg.payload as u32);
        let last_seq = if seg.flags & 0x01 != 0 {
            data_end.wrapping_add(1)
        } else {
            data_end
        };
        let Self { flows, pool } = self;
        if !flows.contains_key(&rk) {
            if seg.payload == 0 || flows.len() >= RETX_FLOWS {
                return None;
            }
            flows.insert(rk, RetxFlow::new(now, seg.seq));
        }
        let flow = flows.get_mut(&rk)?;
        if last_seq.wrapping_sub(flow.max_seq).cast_signed() > 0 {
            flow.max_seq = last_seq;
        }
        if seg.payload == 0 || data_end.wrapping_sub(flow.una).cast_signed() <= 0 {
            return None;
        }
        if flow.segments.len() >= RETX_SEGMENTS {
            return None;
        }
        let stored_seq = if seg.seq.wrapping_sub(flow.una).cast_signed() < 0 {
            flow.una
        } else {
            seg.seq
        };
        if flow
            .segments
            .iter()
            .any(|existing| existing.seq == stored_seq)
        {
            return None;
        }
        if flow.segments.is_empty() {
            flow.last_progress = now;
        }
        let mut copy = pool.pop().unwrap_or_default();
        copy.clear();
        copy.extend_from_slice(packet);
        if stored_seq != seg.seq && !trim_segment(&mut copy, at, stored_seq) {
            recycle_packet(pool, copy);
            return None;
        }
        let item = RetxSeg {
            seq: stored_seq,
            end: data_end,
            at,
            packet: copy,
            sent_at: now,
            retransmitted: false,
            sacked: false,
        };
        if flow
            .segments
            .back()
            .is_none_or(|last| stored_seq.wrapping_sub(last.seq).cast_signed() > 0)
        {
            flow.segments.push_back(item);
        } else {
            let position = flow
                .segments
                .iter()
                .position(|existing| stored_seq.wrapping_sub(existing.seq).cast_signed() < 0)
                .unwrap_or(flow.segments.len());
            flow.segments.insert(position, item);
        }
        Some(stored_seq)
    }

    fn unrecord(&mut self, seg: TcpSegment, stored_seq: u32) {
        let (key, dir) = seg.key_dir();
        let rk = RetxKey { key, dir };
        let Self { flows, pool } = self;
        let Some(flow) = flows.get_mut(&rk) else {
            return;
        };
        if let Some(position) = flow
            .segments
            .iter()
            .position(|existing| existing.seq == stored_seq)
            && let Some(seg) = flow.segments.remove(position)
        {
            recycle_packet(pool, seg.packet);
        }
    }

    fn due(&mut self, now: StdInstant) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        self.flows.retain(|_, flow| {
            let activity = flow
                .last_retx
                .map_or(flow.last_progress, |last| last.max(flow.last_progress));
            let age = now.saturating_duration_since(activity);
            age < RETX_FLOW_TTL && (!flow.segments.is_empty() || age < RETX_EMPTY_TTL)
        });
        let due_count = self
            .flows
            .values()
            .filter(|flow| {
                let (dup_due, time_due) = flow.due_kind(now);
                dup_due || time_due
            })
            .count();
        if due_count == 0 {
            return out;
        }
        let share = (RETX_BATCH / due_count).max(1);
        let mut budget = RETX_BATCH;
        for flow in self.flows.values_mut() {
            if budget == 0 {
                break;
            }
            let (dup_due, time_due) = flow.due_kind(now);
            if !dup_due && !time_due {
                continue;
            }
            let limit = share.min(budget);
            let selected = flow.retransmit(now, time_due, limit, &mut out);
            budget = budget.saturating_sub(selected);
        }
        out
    }
}

/// An inbound TCP destination claimed before the normal dialer, such as an embedded peer API.
pub(crate) trait ServerTap: Send + Sync {
    fn wants(&self, local: SocketAddr) -> bool;
    fn serve(&self, local: SocketAddr, remote: SocketAddr, stream: Connection);
}

struct ServerStack {
    device: QueueDevice,
    headroom: usize,
    iface: Interface,
    sockets: SocketSet<'static>,
    flows: Vec<Flow>,
    readiness: Readiness,
    listeners: HashMap<u16, Vec<Listener>>,
    syn_ports: Vec<u16>,
    udp: HashMap<([u8; 32], SocketAddr, SocketAddr), UdpLane>,
    to_tunnel: ToTunnel,
    /// Fragment tails a full tunnel queue refused mid-run, drained before any newer packet so a run is never interleaved or torn by later traffic.
    pending_tx: std::collections::VecDeque<Vec<u8>>,
    out: Outbound,
    addresses: Vec<IpAddr>,
    syn_mss_mtu: usize,
    reassembly: Reassembly,
    fragment: usize,
    udp_idle: Option<Duration>,
    started: StdInstant,
    dns_hijack_v4: Option<std::net::Ipv4Addr>,
    dns_hijack_v6: Option<std::net::Ipv6Addr>,
    loopback_rewrites: bool,
    answers_dns: bool,
    workers: Vec<JoinHandle<()>>,
    stopping: Arc<AtomicBool>,
    dial_tx: std::sync::mpsc::Sender<(SocketHandle, u64, Option<Connection>)>,
    dial_rx: std::sync::mpsc::Receiver<(SocketHandle, u64, Option<Connection>)>,
    next_dial_generation: u64,
    retx: Retx,
    tap: Option<Arc<dyn ServerTap>>,
    delayed_ack: bool,
    server_send_buffer: usize,
    wake: Option<Arc<crate::masque_h2::Wake>>,
}

impl ServerStack {
    /// Build the server's interface, sockets and routes over a device that reserves its headroom.
    #[cfg(test)]
    fn new(
        config: &DeviceConfig,
        to_tunnel: impl Into<ToTunnel>,
        out: Outbound,
        headroom: usize,
    ) -> Self {
        let fragment = if headroom == 0 {
            TUNNEL_FRAGMENT
        } else {
            config.mtu
        };
        Self::with_mtu(config, to_tunnel, out, headroom, INNER_MTU, fragment)
    }

    /// Build the same interface over a TUN whose packets already carry their IP header.
    fn new_tun(
        config: &DeviceConfig,
        to_tunnel: impl Into<ToTunnel>,
        out: Outbound,
        headroom: usize,
    ) -> Self {
        Self::with_mtu(config, to_tunnel, out, headroom, config.mtu, config.mtu)
    }

    fn with_mtu(
        config: &DeviceConfig,
        to_tunnel: impl Into<ToTunnel>,
        out: Outbound,
        headroom: usize,
        device_mtu: usize,
        fragment: usize,
    ) -> Self {
        let mut device = QueueDevice::new(device_mtu, headroom);
        let mut iface = Interface::new(
            iface_config(0x5eed_5678),
            &mut device,
            Instant::from_millis(0),
        );
        add_addresses(&mut iface, &config.addresses);
        add_default_routes(&mut iface, &config.addresses);
        iface.set_any_ip(true);
        let syn_mss_mtu = if config.large_segments {
            INNER_MTU
        } else {
            config.mtu
        };
        let (dial_tx, dial_rx) = std::sync::mpsc::channel();
        Self {
            device,
            headroom,
            iface,
            sockets: SocketSet::new(Vec::new()),
            flows: Vec::new(),
            readiness: Readiness::new(),
            listeners: HashMap::new(),
            syn_ports: Vec::new(),
            udp: HashMap::new(),
            to_tunnel: to_tunnel.into(),
            pending_tx: std::collections::VecDeque::new(),
            out,
            addresses: config.addresses.clone(),
            syn_mss_mtu,
            reassembly: Reassembly::default(),
            fragment,
            udp_idle: None,
            started: StdInstant::now(),
            dns_hijack_v4: None,
            dns_hijack_v6: None,
            loopback_rewrites: false,
            answers_dns: false,
            workers: Vec::new(),
            stopping: Arc::new(AtomicBool::new(false)),
            dial_tx,
            dial_rx,
            next_dial_generation: 1,
            retx: Retx::default(),
            tap: None,
            delayed_ack: false,
            server_send_buffer: SERVER_TCP_SEND_BUFFER,
            wake: None,
        }
    }

    fn with_ikev2_server_tuning(mut self, pacing: Arc<AtomicBool>) -> Self {
        self.device.pacing = Some(EgressPacer::new(
            SERVER_EGRESS_BURST,
            SERVER_EGRESS_RATE,
            pacing,
        ));
        self.server_send_buffer = SERVER_IKEV2_TCP_SEND_BUFFER;
        self
    }

    /// `dns_mode: hijack`: a port-53 flow dials the resolver while the answer keeps the address the device asked for, rendered from the key's target.
    /// The per-family hijack resolvers a dual-stack config names.
    fn with_dns_hijacks(
        mut self,
        v4: Option<std::net::Ipv4Addr>,
        v6: Option<std::net::Ipv6Addr>,
    ) -> Self {
        self.dns_hijack_v4 = v4;
        self.dns_hijack_v6 = v6;
        self
    }

    fn with_loopback_rewrites(mut self, enabled: bool) -> Self {
        self.loopback_rewrites = enabled;
        self
    }

    fn with_dns_answer(mut self, enabled: bool) -> Self {
        self.answers_dns = enabled;
        self
    }

    fn with_udp_idle(mut self, udp_idle: Option<Duration>) -> Self {
        self.udp_idle = udp_idle;
        self
    }

    fn with_tap(mut self, tap: Option<Arc<dyn ServerTap>>) -> Self {
        self.tap = tap;
        self
    }

    fn with_delayed_ack(mut self, delayed_ack: bool) -> Self {
        self.delayed_ack = delayed_ack;
        self
    }

    fn with_server_send_buffer(mut self, server_send_buffer: Option<usize>) -> Self {
        if let Some(server_send_buffer) = server_send_buffer {
            self.server_send_buffer = server_send_buffer;
        }
        self
    }

    fn rewrite_loopback(&self, address: SocketAddr) -> SocketAddr {
        if !self.loopback_rewrites || !self.addresses.contains(&address.ip()) {
            return address;
        }
        match address.ip() {
            IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), address.port()),
            IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), address.port()),
        }
    }

    fn hijack(&self, destination: SocketAddr) -> SocketAddr {
        if destination.port() != 53 {
            return destination;
        }
        // Single-family config still hijacks the other family's queries (to the configured resolver): leaving them unhijacked silently defeats `dns_mode: hijack` for that family.
        match destination {
            SocketAddr::V4(_) => self
                .dns_hijack_v4
                .map(|dns| SocketAddr::new(IpAddr::V4(dns), 53))
                .or_else(|| {
                    self.dns_hijack_v6
                        .map(|dns| SocketAddr::new(IpAddr::V6(dns), 53))
                })
                .unwrap_or(destination),
            SocketAddr::V6(_) => self
                .dns_hijack_v6
                .map(|dns| SocketAddr::new(IpAddr::V6(dns), 53))
                .or_else(|| {
                    self.dns_hijack_v4
                        .map(|dns| SocketAddr::new(IpAddr::V4(dns), 53))
                })
                .unwrap_or(destination),
        }
    }

    /// Route one packet to TCP, a UDP lane, or the server echo path.
    fn receive(&mut self, packet: Packet) {
        let at = packet.at;
        let mut bytes = match self.reassembly.accept(packet.peer, &packet.bytes[at..], at) {
            Reassembled::Pass => packet.bytes,
            Reassembled::Held => {
                self.device.recycle(packet.bytes, at);
                return;
            }
            Reassembled::Complete(bytes) => {
                self.device.recycle(packet.bytes, at);
                Buf::from(bytes)
            }
        };
        let protocol = inner_protocol(&bytes[at..]);
        match protocol {
            Some(PROTOCOL_TCP) => {
                // `lower_syn_mss` rewrites only a SYN's MSS option, so only a SYN pays the copy that makes the incoming datagram mutable; a data segment is pushed where it lies.
                self.retx.observe(&bytes[at..], StdInstant::now());
                if is_syn(&bytes[at..]) {
                    let mut owned = bytes.into_vec();
                    lower_syn_mss(&mut owned, at, self.syn_mss_mtu);
                    bytes = Buf::from(owned);
                }
                self.device.push(bytes, at);
            }
            Some(PROTOCOL_UDP) => {
                if !self.answer_dns_packet(&bytes[at..]) {
                    self.datagram(packet.peer, &bytes[at..]);
                }
                self.device.recycle(bytes, at);
            }
            _ => {
                // Only the lane's own oversize answer, which carries no peer, may narrow the shared MTU.
                if packet.peer == [0u8; 32] && self.device.absorb(&bytes[at..]) {
                    self.fragment = self.fragment.min(self.device.mtu);
                    self.reset_iface();
                }
                self.answer_echo(&bytes[at..]);
                self.device.recycle(bytes, at);
            }
        }
    }

    /// Answer an echo aimed at one of the server's own tunnel addresses.
    fn answer_echo(&self, packet: &[u8]) -> bool {
        answer_echo(packet, &self.addresses, &self.to_tunnel, self.headroom)
    }

    /// Answer a DNS query against the installed resolver before it reaches a UDP lane.
    fn answer_dns_packet(&self, bytes: &[u8]) -> bool {
        if !self.answers_dns {
            return false;
        }
        let Some(datagram) = udp_from_packet(bytes) else {
            return false;
        };
        if datagram.destination_port != 53 || !datagram.verified {
            return false;
        }
        let Some(question) = ferrox_core::dns::parse_query(datagram.payload) else {
            return false;
        };
        let Some(resolver) = crate::dnsapp::installed() else {
            return false;
        };
        let name = String::from_utf8_lossy(question.name());
        let (rcode, ttl, records): (u16, u32, Vec<Vec<u8>>) = match question.qtype {
            1 | 28 => {
                let v4 = question.qtype == 1;
                match resolver.lookup_hijacked(&name, v4, !v4) {
                    crate::dnsapp::Lookup::Records(ips, ttl) => {
                        let records = ips
                            .into_iter()
                            .filter_map(|ip| match ip {
                                IpAddr::V4(address) if v4 => Some(address.octets().to_vec()),
                                IpAddr::V6(address) if !v4 => Some(address.octets().to_vec()),
                                _ => None,
                            })
                            .collect();
                        (0, ttl, records)
                    }
                    crate::dnsapp::Lookup::Empty | crate::dnsapp::Lookup::Skipped => {
                        (0, 0, Vec::new())
                    }
                    crate::dnsapp::Lookup::Rcode(code) => (code, 0, Vec::new()),
                    crate::dnsapp::Lookup::Failed => (2, 0, Vec::new()),
                }
            }
            _ => (4, 0, Vec::new()),
        };
        let Some(answer) = ferrox_core::dns::ip_answer(&question, rcode, ttl, &records) else {
            return false;
        };
        let reply = UdpDatagram {
            source: datagram.destination,
            destination: datagram.source,
            source_port: 53,
            destination_port: datagram.source_port,
            payload: &answer,
        };
        let mut packet = Vec::with_capacity(self.headroom + answer.len() + 48);
        packet.resize(self.headroom, 0);
        udp_datagram(&reply, &mut packet)
            && send_packet(&self.to_tunnel, packet, self.headroom, self.fragment)
    }

    /// Open or reuse the lane a client's inner datagram names.
    fn datagram(&mut self, peer: [u8; 32], bytes: &[u8]) {
        let Some(datagram) = udp_from_packet(bytes) else {
            return;
        };
        let Some(source) = socket_addr(datagram.source, datagram.source_port) else {
            return;
        };
        let Some(target) = socket_addr(datagram.destination, datagram.destination_port) else {
            return;
        };
        let dial = self.hijack(self.rewrite_loopback(target));
        let key = (peer, source, target);
        let now = elapsed_ms(self.started);
        let lane = if let Some(lane) = self.udp.get_mut(&key) {
            lane
        } else {
            if self.udp.len() >= UDP_FLOWS {
                return;
            }
            let last_used = Arc::new(AtomicU64::new(elapsed_ms(self.started)));
            let Some((uplink, stop, dead)) = server_udp_with_idle(
                key,
                dial,
                self.started,
                &last_used,
                &self.out,
                &self.to_tunnel,
                self.headroom,
                self.udp_idle,
            ) else {
                return;
            };
            self.udp.insert(
                key,
                UdpLane {
                    uplink,
                    head: Vec::new(),
                    stop,
                    last_used,
                    dead,
                },
            );
            let Some(lane) = self.udp.get_mut(&key) else {
                return;
            };
            lane
        };
        lane.last_used.store(now, Ordering::Relaxed);
        match &lane.uplink {
            UdpUplink::Socket(socket) => {
                let (head, payload) =
                    crate::proxy::socks_udp_parts(&mut lane.head, &dial, datagram.payload);
                #[cfg(test)]
                remember_server_datagram(head, payload);
                let _ = crate::proxy::send_two(socket, head, payload);
            }
            UdpUplink::Lane(to_inner) => {
                let _ = to_inner.try_send((source, datagram.payload.to_vec()));
            }
            UdpUplink::Direct { socket, .. } => {
                let _ = socket.send(datagram.payload);
            }
        }
    }

    /// Drive the server interface and hand off every completed flow.
    #[allow(clippy::too_many_lines)]
    fn poll(&mut self) -> bool {
        self.reap_workers();
        self.syn_ports.clear();
        self.reassembly.expire_due();
        for (packet, at) in &self.device.rx {
            if let Some(port) = tcp_syn_port(&packet[*at..]) {
                self.syn_ports.push(port);
            }
        }
        for i in 0..self.syn_ports.len() {
            let port = self.syn_ports[i];
            self.listen(port);
        }
        let now = self.now();
        if let Some(pacing) = self.device.pacing.as_mut() {
            pacing.blocked = false;
        }
        self.iface.poll(now, &mut self.device, &mut self.sockets);
        self.handoff();
        let mut dialed = Vec::new();
        while let Ok(result) = self.dial_rx.try_recv() {
            dialed.push(result);
        }
        for (handle, generation, direct) in dialed {
            let Some(flow) = self
                .flows
                .iter_mut()
                .find(|flow| flow.handle == handle && flow.generation == generation)
            else {
                continue;
            };
            if flow.done {
                continue;
            }
            if let Some(stream) = direct {
                if stream.set_nonblocking(true).is_ok() {
                    let stale = std::mem::replace(&mut flow.local, stream);
                    let _ = stale.shutdown(Shutdown::Both);
                } else {
                    flow.done = true;
                }
            }
            flow.pending = false;
        }
        let ready = self.readiness.sync(&self.flows);
        let mut moved = false;
        for (flow, &up_ready) in self.flows.iter_mut().zip(ready) {
            moved |= pump(flow, &mut self.sockets, up_ready, None);
        }
        self.iface.poll(now, &mut self.device, &mut self.sockets);
        let retx_at = StdInstant::now();
        for packet in self.retx.due(retx_at).into_iter().rev() {
            self.device.tx.push_front(packet);
        }
        // Finish a stashed fragment tail before any newer packet, so its run stays whole and in order.
        while let Some(packet) = self.pending_tx.pop_front() {
            match self.to_tunnel.try_send(packet) {
                Ok(()) => {}
                Err(mpsc::TrySendError::Full(packet)) => {
                    self.pending_tx.push_front(packet);
                    break;
                }
                Err(mpsc::TrySendError::Disconnected(_)) => return moved,
            }
        }
        for _ in 0..TX_BURST {
            if !self.pending_tx.is_empty() {
                break;
            }
            let Some(mut packet) = self.device.tx.pop_front() else {
                break;
            };
            lower_syn_ack_mss(&mut packet, self.headroom, self.syn_mss_mtu);
            let seg = parse_tcp(&packet[self.headroom..])
                .filter(|seg| seg.payload > 0 || seg.flags & 0x05 != 0);
            let sent_at = StdInstant::now();
            let recorded = seg.and_then(|seg| {
                self.retx
                    .record(seg, &packet, self.headroom, sent_at)
                    .map(|stored_seq| (seg, stored_seq))
            });
            match try_send_packet(&self.to_tunnel, packet, self.headroom, self.fragment) {
                Flush::Sent => {}
                Flush::Blocked(packet) => {
                    if let Some((seg, stored_seq)) = recorded {
                        self.retx.unrecord(seg, stored_seq);
                    }
                    self.device.tx.push_front(packet);
                    break;
                }
                Flush::Partial(fragments) => {
                    self.pending_tx.extend(fragments);
                    break;
                }
                Flush::Closed => {
                    if let Some((seg, stored_seq)) = recorded {
                        self.retx.unrecord(seg, stored_seq);
                    }
                    return moved;
                }
            }
        }
        self.flows.retain(|flow| {
            if flow.done {
                let _ = flow.local.shutdown(Shutdown::Both);
                self.sockets.remove(flow.handle);
                false
            } else {
                true
            }
        });
        let dead: Vec<(u16, SocketHandle)> = self
            .listeners
            .iter()
            .flat_map(|(port, listeners)| {
                listeners.iter().filter_map(|listener| {
                    let state = self.sockets.get::<TcpSocket>(listener.handle).state();
                    let live = matches!(state, State::Listen | State::SynReceived)
                        && listener.since.elapsed() < LISTENER_TTL;
                    (!live).then_some((*port, listener.handle))
                })
            })
            .collect();
        for (port, handle) in dead {
            self.sockets.remove(handle);
            if let Some(listeners) = self.listeners.get_mut(&port) {
                listeners.retain(|listener| listener.handle != handle);
                if listeners.is_empty() {
                    self.listeners.remove(&port);
                }
            }
        }
        let idle = self.udp_idle.unwrap_or_else(crate::budgets::udp_idle);
        let idle = u64::try_from(idle.as_micros().div_ceil(1000)).unwrap_or(u64::MAX);
        let now = elapsed_ms(self.started);
        let stale: Vec<_> = self
            .udp
            .iter()
            .filter(|(_, lane)| {
                lane.dead.load(Ordering::Relaxed)
                    || now.saturating_sub(lane.last_used.load(Ordering::Relaxed)) >= idle
            })
            .map(|(key, _)| *key)
            .collect();
        for key in stale {
            if let Some(lane) = self.udp.remove(&key) {
                lane.stop.store(true, Ordering::Relaxed);
            }
        }
        moved || !self.device.tx.is_empty() || !self.pending_tx.is_empty()
    }

    fn listen(&mut self, port: u16) {
        let send_buffer = if self
            .device
            .pacing
            .as_ref()
            .is_some_and(EgressPacer::is_active)
        {
            self.server_send_buffer.min(SERVER_TCP_SEND_BUFFER)
        } else {
            self.server_send_buffer
        };
        let total = self.listeners.values().map(Vec::len).sum::<usize>();
        if total >= LISTENERS {
            return;
        }
        let listeners = self.listeners.entry(port).or_default();
        if listeners.len() >= LISTENERS_PER_PORT {
            return;
        }
        let mut socket = TcpSocket::new(
            SocketBuffer::new(vec![0u8; TCP_RECV_BUFFER]),
            SocketBuffer::new(vec![0u8; send_buffer]),
        );
        socket.set_nagle_enabled(false);
        let ack_delay = self
            .delayed_ack
            .then(|| smoltcp::time::Duration::from_millis(1));
        socket.set_ack_delay(ack_delay);
        socket.set_congestion_control(CongestionControl::None);
        if socket.listen(IpListenEndpoint { addr: None, port }).is_ok() {
            let handle = self.sockets.add(socket);
            listeners.push(Listener {
                handle,
                since: StdInstant::now(),
            });
        }
    }

    /// Join the handoff workers that already finished, keeping unfinished ones tracked for cancellation and shutdown.
    fn reap_workers(&mut self) {
        if !self.workers.iter().any(JoinHandle::is_finished) {
            return;
        }
        let mut live = Vec::with_capacity(self.workers.len());
        for worker in self.workers.drain(..) {
            if worker.is_finished() {
                let _ = worker.join();
            } else {
                live.push(worker);
            }
        }
        self.workers = live;
    }

    /// Hands each established listener to a flow that carries the device's address as its peer.
    fn handoff(&mut self) {
        let mut ready = Vec::new();
        for (port, listeners) in &self.listeners {
            for listener in listeners {
                let socket = self.sockets.get::<TcpSocket>(listener.handle);
                if matches!(socket.state(), State::Established | State::CloseWait)
                    && let (Some(local), Some(remote)) =
                        (socket.local_endpoint(), socket.remote_endpoint())
                {
                    ready.push((*port, listener.handle, local, remote));
                }
            }
        }
        for (port, handle, local, remote) in ready {
            if let Some(listeners) = self.listeners.get_mut(&port) {
                listeners.retain(|listener| listener.handle != handle);
                if listeners.is_empty() {
                    self.listeners.remove(&port);
                }
            }
            let local_address = match local.addr {
                IpAddress::Ipv4(address) => SocketAddr::new(IpAddr::V4(address), local.port),
                IpAddress::Ipv6(address) => SocketAddr::new(IpAddr::V6(address), local.port),
            };
            let destination = self.rewrite_loopback(local_address);
            let peer = match remote.addr {
                IpAddress::Ipv4(address) => SocketAddr::new(IpAddr::V4(address), remote.port),
                IpAddress::Ipv6(address) => SocketAddr::new(IpAddr::V6(address), remote.port),
            };
            let dial = self.hijack(destination);
            let tap = self
                .tap
                .as_ref()
                .filter(|tap| tap.wants(local_address))
                .cloned();
            let Ok((tun, proxy)) = loopback() else {
                self.sockets.remove(handle);
                continue;
            };
            let out = self.out.clone();
            let stopping = Arc::clone(&self.stopping);
            // A lane the rules pick by the client's own addresses or process keeps the relay, which resolves it with the client in hand.
            let dialer = (!self.out.needs_the_client()).then(|| crate::proxy::device_dial(&out));
            let tx = self.dial_tx.clone();
            let wake = self.wake.clone();
            let generation = self.next_dial_generation;
            self.next_dial_generation = self.next_dial_generation.wrapping_add(1).max(1);
            // The worker reports before it relays, so a direct lane installs its origin into the flow and the relay clears the pending bit before draining the loopback.
            let tapped = tap.is_some();
            self.workers.push(std::thread::spawn(move || {
                if let Some(tap) = tap {
                    tap.serve(local_address, peer, proxy);
                    return;
                }
                let asked = Destination::Address(destination);
                let target = Destination::Address(dial);
                let direct = match dialer {
                    Some(dialer) => match dialer(&asked, &target, Arc::clone(&stopping)) {
                        crate::tun::DialOutcome::Direct(stream) => Some(stream),
                        _ => None,
                    },
                    None => None,
                };
                let Some(stream) = direct else {
                    let _ = tx.send((handle, generation, None));
                    if let Some(wake) = &wake {
                        wake.post();
                    }
                    // Keep the handoff dial's handle, so dropping the stack cancels and joins an upstream connect instead of reporting removal while it is pending.
                    let _ = crate::proxy::with_dial_cancel(stopping, || {
                        serve_device_flow(proxy.with_peer(peer), None, &out, &asked, &target)
                    });
                    return;
                };
                let _ = tx.send((handle, generation, Some(stream)));
                if let Some(wake) = &wake {
                    wake.post();
                }
            }));
            if tun.set_nonblocking(true).is_err() {
                self.sockets.remove(handle);
                continue;
            }
            let mut flow = Flow::new(handle, tun, 0);
            flow.generation = generation;
            flow.pending = !tapped;
            self.flows.push(flow);
        }
    }

    /// Rebuild the interface so smoltcp's cached capabilities carry the learned MTU.
    fn reset_iface(&mut self) {
        let now = self.now();
        self.iface = Interface::new(iface_config(0x5eed_5678), &mut self.device, now);
        add_addresses(&mut self.iface, &self.addresses);
        add_default_routes(&mut self.iface, &self.addresses);
        self.iface.set_any_ip(true);
    }

    fn now(&self) -> Instant {
        Instant::from_millis(self.started.elapsed().as_millis() as i64)
    }
}

/// One step of moving the local stream's bytes into the socket's transmit ring.
enum Up {
    Wrote(usize),
    Idle,
    Closed,
    Failed,
}

/// One step of moving the socket's receive ring to the local stream.
enum Down {
    Wrote(usize),
    Staged(usize),
    Idle,
    Closed,
    Failed,
}

/// Read the local stream straight into the socket's transmit ring, so the bytes
/// are copied once instead of into a caller's scratch buffer and then again.
fn upload(socket: &mut TcpSocket, local: &mut impl Read, limit: usize) -> Result<Up, SendError> {
    if limit == 0 {
        return Ok(Up::Idle);
    }
    socket.send(|data| {
        let cap = data.len().min(limit);
        if cap == 0 {
            return (0, Up::Idle);
        }
        match local.read(&mut data[..cap]) {
            Ok(0) => (0, Up::Closed),
            Ok(n) => (n, Up::Wrote(n)),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => (0, Up::Idle),
            Err(_) => (0, Up::Failed),
        }
    })
}

/// Write the socket's receive ring straight to the local stream. A full local
/// stream pulls one bounded slice off the ring into the spill, so the peer never
/// sees a closed window while the local drains.
fn download(
    socket: &mut TcpSocket,
    local: &mut impl Write,
    spill: &mut Vec<u8>,
) -> Result<Down, RecvError> {
    socket.recv(|data| {
        if data.is_empty() {
            return (0, Down::Idle);
        }
        let data = &data[..data.len().min(DOWN_SPILL)];
        match local.write(data) {
            Ok(0) => (0, Down::Closed),
            Ok(n) => (n, Down::Wrote(n)),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                spill.clear();
                spill.extend_from_slice(data);
                (data.len(), Down::Staged(data.len()))
            }
            Err(_) => (0, Down::Failed),
        }
    })
}

/// Move bytes between one flow's local stream and its TCP socket. Every read and
/// write is nonblocking, so a slow local peer parks only its own buffers.
#[allow(clippy::too_many_lines)]
fn pump(
    flow: &mut Flow,
    sockets: &mut SocketSet<'_>,
    up_ready: bool,
    send_cap: Option<usize>,
) -> bool {
    if flow.pending {
        return false;
    }
    let mut moved = false;
    let socket = sockets.get_mut::<TcpSocket>(flow.handle);
    if matches!(socket.state(), State::Established | State::CloseWait) {
        if !flow.established {
            socket.set_timeout(None);
        }
        flow.established = true;
    }
    if socket.state() == State::Closed && !flow.established {
        flow.done = true;
    }

    while flow.down_pending() {
        let at = flow.pending_down_at;
        match flow.local.write(&flow.pending_down[at..]) {
            Ok(0) => {
                flow.down_eof = true;
                break;
            }
            Ok(n) => {
                flow.pending_down_at += n;
                moved = true;
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(_) => {
                flow.done = true;
                socket.abort();
                break;
            }
        }
    }
    if !flow.down_pending() {
        flow.pending_down.clear();
        flow.pending_down_at = 0;
    }

    while !flow.down_pending() {
        match download(socket, &mut flow.local, &mut flow.pending_down) {
            Ok(Down::Wrote(n)) => {
                if n > 0 {
                    moved = true;
                }
            }
            Ok(Down::Staged(n)) => {
                if n > 0 {
                    moved = true;
                }
                break;
            }
            Ok(Down::Idle) | Err(RecvError::InvalidState) => break,
            Ok(Down::Closed) | Err(RecvError::Finished) => {
                flow.down_eof = true;
                break;
            }
            Ok(Down::Failed) => {
                flow.done = true;
                socket.abort();
                break;
            }
        }
    }

    let mut headroom = send_cap.map_or(usize::MAX, |cap| cap.saturating_sub(socket.send_queue()));
    let mut bursts = 0;
    while bursts < UP_BURST && !flow.up_eof && socket.can_send() {
        if flow.up_pending() {
            let at = flow.pending_up_at;
            match socket.send_slice(&flow.pending_up[at..]) {
                Ok(0) => break,
                Ok(n) => {
                    flow.pending_up_at += n;
                    headroom = headroom.saturating_sub(n);
                    moved = true;
                    bursts += 1;
                    if !flow.up_pending() {
                        flow.pending_up.clear();
                        flow.pending_up_at = 0;
                    }
                }
                Err(SendError::InvalidState) => {
                    flow.done = true;
                    socket.abort();
                    break;
                }
            }
        } else if up_ready && headroom > 0 {
            match upload(socket, &mut flow.local, headroom) {
                Ok(Up::Wrote(n)) => {
                    if n > 0 {
                        headroom = headroom.saturating_sub(n);
                        moved = true;
                        bursts += 1;
                    }
                }
                Ok(Up::Idle) => break,
                Ok(Up::Closed) => {
                    flow.up_eof = true;
                    break;
                }
                Ok(Up::Failed) | Err(_) => {
                    flow.done = true;
                    socket.abort();
                    break;
                }
            }
        } else {
            break;
        }
    }
    if flow.up_eof && !flow.up_pending() && socket.is_open() && !flow.sent_fin {
        socket.close();
        flow.sent_fin = true;
    }
    if flow.down_eof && !flow.down_shutdown {
        let _ = flow.local.shutdown(Shutdown::Write);
        flow.down_shutdown = true;
    }
    if socket.state() == State::Closed && flow.established {
        flow.down_eof = true;
        flow.done = true;
    }
    if flow.sent_fin && flow.down_eof && socket.state() == State::Closed {
        flow.done = true;
    }
    moved
}

#[cfg(unix)]
fn loopback() -> std::io::Result<(Connection, Connection)> {
    let (tun, proxy) = std::os::unix::net::UnixStream::pair()?;
    Ok((Connection::from(tun), Connection::from(proxy)))
}

#[cfg(not(unix))]
fn loopback() -> std::io::Result<(Connection, Connection)> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    let tun = std::net::TcpStream::connect(address)?;
    let (proxy, _) = listener.accept()?;
    Ok((Connection::from(tun), Connection::from(proxy)))
}

fn iface_config(seed: u64) -> IfaceConfig {
    let mut config = IfaceConfig::new(HardwareAddress::Ip);
    config.random_seed = seed;
    config
}

fn add_addresses(iface: &mut Interface, addresses: &[IpAddr]) {
    iface.update_ip_addrs(|slots| {
        for address in addresses {
            let prefix = if address.is_ipv4() { 24 } else { 64 };
            let cidr = IpCidr::new(IpAddress::from(*address), prefix);
            if slots.push(cidr).is_err() {
                eprintln!(
                    "userspace stack: its eight address slots are full; {address}/{prefix} is not on the interface"
                );
            }
        }
    });
}

/// A default route via the first configured address of each family. The bridge
/// is `Medium::Ip`, so the gateway is only a route-table choice; the packet
/// keeps the destination the flow asked for.
fn add_default_routes(iface: &mut Interface, addresses: &[IpAddr]) {
    if let Some(IpAddr::V4(address)) = addresses.iter().find(|address| address.is_ipv4()) {
        let _ = iface.routes_mut().add_default_ipv4_route(*address);
    }
    if let Some(IpAddr::V6(address)) = addresses.iter().find(|address| address.is_ipv6()) {
        let _ = iface.routes_mut().add_default_ipv6_route(*address);
    }
}

/// The destination port of an unfragmented TCP SYN, the packet that raises a
/// listener on a server that owns none of the addresses it receives.
fn tcp_syn_port(packet: &[u8]) -> Option<u16> {
    let tcp = match packet.first()? >> 4 {
        4 => {
            let header = usize::from(packet.first()? & 0x0f) * 4;
            if *packet.get(9)? != PROTOCOL_TCP || header < IPV4_HEADER {
                return None;
            }
            packet.get(header..)?
        }
        6 => {
            let (header, proto) = ipv6_transport(packet)?;
            if proto != PROTOCOL_TCP {
                return None;
            }
            packet.get(header..)?
        }
        _ => return None,
    };
    let flags = *tcp.get(13)?;
    if flags & 0x02 == 0 || flags & 0x10 != 0 {
        return None;
    }
    Some(u16::from_be_bytes([*tcp.get(2)?, *tcp.get(3)?]))
}

/// The inner TCP five-tuple and flags of a packet, when its TCP header is visible.
pub(crate) fn tcp_flow(packet: &[u8]) -> Option<(IpAddr, u16, IpAddr, u16, u8)> {
    let tcp = match packet.first()? >> 4 {
        4 => {
            let header = usize::from(packet.first()? & 0x0f) * 4;
            if *packet.get(9)? != PROTOCOL_TCP || header < IPV4_HEADER {
                return None;
            }
            packet.get(header..)?
        }
        6 => {
            let (header, proto) = ipv6_transport(packet)?;
            if proto != PROTOCOL_TCP {
                return None;
            }
            packet.get(header..)?
        }
        _ => return None,
    };
    let (source, destination) = inner_addresses(packet)?;
    let source_port = u16::from_be_bytes([*tcp.first()?, *tcp.get(1)?]);
    let destination_port = u16::from_be_bytes([*tcp.get(2)?, *tcp.get(3)?]);
    let flags = *tcp.get(13)?;
    Some((source, source_port, destination, destination_port, flags))
}

/// Whether an inner packet carries TCP, which the stack takes, or UDP, which
/// the datagram lane takes.
pub(crate) fn inner_protocol(packet: &[u8]) -> Option<u8> {
    match packet.first()? >> 4 {
        4 => packet.get(9).copied(),
        6 => ipv6_transport(packet).map(|(_, proto)| proto),
        _ => None,
    }
}

/// Whether an inner packet belongs to the stack, including an IPv6 fragment
/// whose transport header is not visible until reassembly.
pub(crate) fn stack_packet(packet: &[u8]) -> bool {
    match inner_protocol(packet) {
        Some(PROTOCOL_TCP) => true,
        Some(PROTOCOL_UDP) => ipv4_fragment(packet),
        Some(44) => packet.first().is_some_and(|byte| byte >> 4 == 6),
        _ => false,
    }
}

/// Whether the packet is an IPv4 fragment rather than a complete datagram.
pub(crate) fn ipv4_fragment(packet: &[u8]) -> bool {
    if packet.first().is_none_or(|byte| byte >> 4 != 4) {
        return false;
    }
    let Some(fields) = packet.get(6..8) else {
        return false;
    };
    let fields = u16::from_be_bytes([fields[0], fields[1]]);
    fields & 0x3fff != 0
}

/// The inner source and destination addresses of an IPv4 or IPv6 packet.
pub(crate) fn inner_addresses(packet: &[u8]) -> Option<(IpAddr, IpAddr)> {
    match packet.first()? >> 4 {
        4 => {
            let source: [u8; 4] = packet.get(12..16)?.try_into().ok()?;
            let destination: [u8; 4] = packet.get(16..20)?.try_into().ok()?;
            Some((IpAddr::from(source), IpAddr::from(destination)))
        }
        6 => {
            let source: [u8; 16] = packet.get(8..24)?.try_into().ok()?;
            let destination: [u8; 16] = packet.get(24..40)?.try_into().ok()?;
            Some((IpAddr::from(source), IpAddr::from(destination)))
        }
        _ => None,
    }
}

/// A replied lane sends only to its winner; an unanswered one races the answers
/// its configured source addresses can reach.
/// The targets one datagram is sent to, in the order the answer gave them and capped at `RACES`:
/// a literal is one slot and a name copies only the answers a peer routes, so the lane pays no
/// heap for either.
fn lane_targets(
    destination: &Destination,
    resolve: &dyn Fn(&str, u16) -> Vec<SocketAddr>,
    addresses: &[IpAddr],
    winner: Option<SocketAddr>,
) -> ([SocketAddr; RACES], usize) {
    let mut targets = [UNSPECIFIED; RACES];
    if let Some(won) = winner {
        targets[0] = won;
        return (targets, 1);
    }
    let routed = |target: SocketAddr| {
        addresses
            .iter()
            .any(|address| address.is_ipv4() == target.ip().is_ipv4())
    };
    let mut len = 0;
    match destination {
        Destination::Address(address) => {
            if routed(*address) {
                targets[0] = *address;
                len = 1;
            }
        }
        Destination::Name(host, port) => {
            for target in
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| resolve(host, *port)))
                    .unwrap_or_default()
            {
                if len == RACES {
                    break;
                }
                if routed(target) {
                    targets[len] = target;
                    len += 1;
                }
            }
        }
    }
    (targets, len)
}

/// The slot a target table starts at: every slot a lane uses is written before `len` covers it.
const UNSPECIFIED: SocketAddr = SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0);

/// Build and send one datagram to a target; false means the tunnel is gone.
pub(crate) fn lane_send(
    config: &DeviceConfig,
    source_port: u16,
    target: SocketAddr,
    payload: &[u8],
    to_tunnel: &ToTunnel,
    headroom: usize,
) -> bool {
    let Some(inner_source) = config
        .addresses
        .iter()
        .find(|address| address.is_ipv4() == target.is_ipv4())
    else {
        return true;
    };
    let mut source_room = [0u8; 16];
    let mut destination_room = [0u8; 16];
    let source = ip_bytes_into(*inner_source, &mut source_room);
    let destination = ip_bytes_into(target.ip(), &mut destination_room);
    let header = if source.len() == 4 {
        IPV4_HEADER
    } else {
        IPV6_HEADER
    };
    let mut packet = Vec::with_capacity(headroom + header + 8 + payload.len() + WG_TAG_SIZE);
    packet.resize(headroom, 0);
    let datagram = UdpDatagram {
        source,
        destination,
        source_port,
        destination_port: target.port(),
        payload,
    };
    let limit = if headroom == 0 {
        TUNNEL_FRAGMENT
    } else {
        config.mtu
    };
    udp_datagram(&datagram, &mut packet) && send_packet(to_tunnel, packet, headroom, limit)
}

/// Resolve a name through the tunnel against the configured DNS servers: the
/// query rides the same datagram path as the caller's flows, so a name resolves
/// where the tunnel can reach, not where the host can. A literal is returned
/// unchanged, and an answer this lane cannot use is `None`.
pub(crate) fn resolve_over_tunnel(
    config: &DeviceConfig,
    to_tunnel: &ToTunnel,
    routes: &UdpRoutes,
    servers: &[IpAddr],
    host: &str,
    port: u16,
) -> Option<SocketAddr> {
    resolve_over_tunnel_within(config, to_tunnel, routes, servers, host, port, DNS_TIMEOUT)
}

pub(crate) fn resolve_over_tunnel_within(
    config: &DeviceConfig,
    to_tunnel: &ToTunnel,
    routes: &UdpRoutes,
    servers: &[IpAddr],
    host: &str,
    port: u16,
    timeout: Duration,
) -> Option<SocketAddr> {
    if host.parse::<IpAddr>().is_ok() {
        return crate::proxy::resolve_endpoint(host, port);
    }
    let mut name = Vec::with_capacity(host.len() + 1);
    name.extend_from_slice(host.as_bytes());
    if !host.ends_with('.') {
        name.push(b'.');
    }
    for server in servers {
        let Some(source) = config
            .addresses
            .iter()
            .find(|address| address.is_ipv4() == server.is_ipv4())
            .copied()
        else {
            continue;
        };
        for qtype in [1u16, 28] {
            let family = qtype == 1;
            if !config
                .addresses
                .iter()
                .any(|address| address.is_ipv4() == family)
            {
                continue;
            }
            if let Some(ip) =
                query_tunnel(to_tunnel, routes, source, *server, &name, qtype, timeout)
                && family == ip.is_ipv4()
            {
                return Some(SocketAddr::new(ip, port));
            }
        }
    }
    None
}

/// Resolve a client name with `IKEv2` split-DNS and search-domain rules.
#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_over_tunnel_split_within(
    config: &DeviceConfig,
    to_tunnel: &ToTunnel,
    routes: &UdpRoutes,
    servers: &[IpAddr],
    split_dns: &[String],
    accept_default_resolvers: bool,
    accept_search_domain: bool,
    host: &str,
    port: u16,
    timeout: Duration,
) -> Option<SocketAddr> {
    if host.parse::<IpAddr>().is_ok() {
        return crate::proxy::resolve_endpoint(host, port);
    }
    let canonical = host.trim_end_matches('.').to_ascii_lowercase();
    if canonical.is_empty() {
        return None;
    }
    let labels = canonical
        .split('.')
        .filter(|label| !label.is_empty())
        .count();
    if accept_search_domain && labels == 1 {
        for domain in split_dns {
            let suffix = domain.trim().trim_matches('.').to_ascii_lowercase();
            if suffix.is_empty() {
                continue;
            }
            let expanded = format!("{canonical}.{suffix}");
            if in_split_domain(&expanded, split_dns)
                && let Some(address) = resolve_over_tunnel_within(
                    config, to_tunnel, routes, servers, &expanded, port, timeout,
                )
            {
                return Some(address);
            }
        }
    }
    if in_split_domain(&canonical, split_dns) || (accept_default_resolvers && split_dns.is_empty())
    {
        resolve_over_tunnel_within(
            config, to_tunnel, routes, servers, &canonical, port, timeout,
        )
    } else {
        None
    }
}

fn in_split_domain(name: &str, split_dns: &[String]) -> bool {
    split_dns.iter().any(|domain| {
        let domain = domain.trim().trim_matches('.').to_ascii_lowercase();
        !domain.is_empty()
            && (name == domain
                || name
                    .strip_suffix(&domain)
                    .is_some_and(|prefix| prefix.ends_with('.')))
    })
}

/// One question over the tunnel, answered by the first record of its own type:
/// the route is owned for the whole exchange and removed whether it answered or
/// timed out, so a lost query leaves no port behind.
fn query_tunnel(
    to_tunnel: &ToTunnel,
    routes: &UdpRoutes,
    source: IpAddr,
    server: IpAddr,
    name: &[u8],
    qtype: u16,
    timeout: Duration,
) -> Option<IpAddr> {
    let id = NEXT_DNS_PORT.fetch_add(1, Ordering::Relaxed);
    let query = ferrox_core::dns::build_query(id, name, qtype, None)?;
    let mut source_room = [0u8; 16];
    let mut destination_room = [0u8; 16];
    let source = ip_bytes_into(source, &mut source_room);
    let destination = ip_bytes_into(server, &mut destination_room);
    let (reply_tx, reply_rx) = mpsc::channel();
    let (source_port, dns_sender) = reserve_dns_port(routes, &reply_tx)?;
    let _dns_guard = RouteRemoval {
        routes: Arc::clone(routes),
        port: source_port,
        sender: Some(dns_sender),
    };
    let mut packet = Vec::with_capacity(source.len() + 8 + query.len());
    let datagram = UdpDatagram {
        source,
        destination,
        source_port,
        destination_port: 53,
        payload: &query,
    };
    // Deadline first, send bounded by what remains of it: a full tunnel queue must not outlast the exchange budget.
    let deadline = StdInstant::now() + timeout.min(DNS_TIMEOUT);
    let sent =
        udp_datagram(&datagram, &mut packet) && to_tunnel.send_timeout(packet, deadline).is_ok();
    if sent {
        loop {
            let Some(left) = deadline.checked_duration_since(StdInstant::now()) else {
                break None;
            };
            let Ok(reply) = reply_rx.recv_timeout(left) else {
                break None;
            };
            let Some(datagram) = udp_from_packet(reply.packet()) else {
                continue;
            };
            let Some(answer) = ferrox_core::dns::parse_answer(datagram.payload) else {
                continue;
            };
            if answer.id != id {
                continue;
            }
            if answer.rcode != 0 {
                break None;
            }
            break answer.records.iter().find_map(|record| {
                if record.kind != qtype {
                    return None;
                }
                match record.rdata.len() {
                    4 => Some(IpAddr::from(
                        <[u8; 4]>::try_from(record.rdata.as_slice()).ok()?,
                    )),
                    16 => Some(IpAddr::from(
                        <[u8; 16]>::try_from(record.rdata.as_slice()).ok()?,
                    )),
                    _ => None,
                }
            });
        }
    } else {
        None
    }
}

/// Reserve the port the answer will be addressed to; a lane that already owns it
/// is skipped so the query never steals a reply from a live call.
fn reserve_dns_port(
    routes: &UdpRoutes,
    sender: &Sender<LanePacket>,
) -> Option<(u16, Arc<Sender<LanePacket>>)> {
    let mut table = routes
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for _ in 0..DNS_PORT_SPAN {
        let port = DNS_PORT_BASE + (NEXT_DNS_PORT.fetch_add(1, Ordering::Relaxed) % DNS_PORT_SPAN);
        if let std::collections::hash_map::Entry::Vacant(entry) = table.entry(port) {
            let arc = Arc::new(sender.clone());
            entry.insert(Arc::clone(&arc));
            return Some((port, arc));
        }
    }
    None
}

/// Record the reply's source as this name's winner; false means the name had
/// already pinned a different target.
fn lane_reply(
    winners: &mut HashMap<(String, u16), (SocketAddr, StdInstant)>,
    key: &(String, u16),
    remote: SocketAddr,
) -> bool {
    // An expired pin re-races here too, not only on the next query: otherwise takeover depends on whether a reply or a query lands first.
    if let Some((won, at)) = winners.get(key) {
        if at.elapsed() >= LANE_RACE_AGAIN {
            winners.remove(key);
        } else if *won != remote {
            return false;
        }
    }
    // Bound the pin map: expiry is otherwise lazy per key, so churned names would grow it for the lane's life.
    if !winners.contains_key(key) && winners.len() >= LANE_PORTS {
        winners.retain(|_, (_, at)| at.elapsed() < LANE_RACE_AGAIN);
        if winners.len() >= LANE_PORTS
            && let Some(oldest) = winners
                .iter()
                .min_by_key(|(_, (_, at))| *at)
                .map(|(key, _)| key.clone())
        {
            winners.remove(&oldest);
        }
    }
    winners.insert(key.clone(), (remote, StdInstant::now()));
    true
}

/// Reserve a tunnel source port for one name on this lane.
fn lane_port(
    routes: &UdpRoutes,
    sender: &Sender<LanePacket>,
    lane: u16,
) -> Option<(u16, Arc<Sender<LanePacket>>)> {
    let mut table = routes
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for _ in 0..LANE_PORTS {
        let port = 20000 + (NEXT_LANE_PORT.fetch_add(1, Ordering::Relaxed) % 40000);
        if port != lane && !table.contains_key(&port) {
            let arc = Arc::new(sender.clone());
            table.insert(port, Arc::clone(&arc));
            return Some((port, arc));
        }
    }
    None
}

/// The name's unexpired winner, dropping a pin that has gone quiet.
fn lane_winner(
    winners: &mut HashMap<(String, u16), (SocketAddr, StdInstant)>,
    key: Option<&(String, u16)>,
) -> Option<SocketAddr> {
    let key = key?;
    match winners.get(key) {
        Some((won, at)) if at.elapsed() < LANE_RACE_AGAIN => Some(*won),
        Some(_) => {
            winners.remove(key);
            None
        }
        None => None,
    }
}

/// Give a name its own tunnel source port so its reply pins only its own race.
#[allow(clippy::too_many_arguments)]
fn lane_source_port(
    key: Option<&(String, u16)>,
    sources: &mut HashMap<(String, u16), u16>,
    replies: &mut HashMap<u16, (String, u16)>,
    winners: &mut HashMap<(String, u16), (SocketAddr, StdInstant)>,
    owned: &mut Vec<(u16, Arc<Sender<LanePacket>>)>,
    routes: &UdpRoutes,
    sender: &Sender<LanePacket>,
    lane: u16,
) -> Option<u16> {
    let Some(key) = key else {
        return Some(lane);
    };
    if let Some(port) = sources.get(key) {
        return Some(*port);
    }
    // Allocate first: if no port is free the eviction below never happens, so a failed allocation cannot strip a live name of its port for nothing.
    let (port, arc) = lane_port(routes, sender, lane)?;
    if owned.len() >= LANE_PORTS {
        // At the cap, evict the oldest name port (owned[0] is the relay port and is never evicted): its routes/sources/replies/winner entries go, and the name re-allocates on its next datagram instead of black-holing forever behind the cap.
        let (evict, evict_sender) = owned[1].clone();
        if let Some(old_key) = replies.remove(&evict) {
            sources.remove(&old_key);
            winners.remove(&old_key);
        }
        {
            let mut table = routes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if table
                .get(&evict)
                .is_some_and(|current| Arc::ptr_eq(current, &evict_sender))
            {
                table.remove(&evict);
            }
        }
        owned.remove(1);
    }
    owned.push((port, arc));
    sources.insert(key.clone(), port);
    replies.insert(port, key.clone());
    Some(port)
}

/// Whether a lane has outlived its peer or its idle budget.
fn lane_over(associate: Option<&Connection>, quiet: StdInstant, idle: Duration) -> bool {
    associate.is_some_and(crate::proxy::peer_left) || quiet.elapsed() >= idle
}

pub(crate) type UdpRouteClaim = (Arc<Sender<LanePacket>>, Receiver<LanePacket>);

/// The lifecycle controls of a fixed-target datagram lane.
pub(crate) struct ForwardControl {
    pub(crate) stop: Arc<AtomicBool>,
    pub(crate) ready: Option<Sender<Result<(), String>>>,
    pub(crate) preclaimed: Option<Receiver<LanePacket>>,
    /// The port the caller already claimed for `preclaimed`, so the lane can release it on every exit path — including the local-address failure that returns before the port is otherwise known.
    pub(crate) port: Option<u16>,
}

/// Releases a claimed lane route on drop, recovering a poisoned table instead of skipping the removal.
struct RouteRemoval {
    routes: UdpRoutes,
    port: u16,
    /// The exact sender this guard claimed: removal happens only while the table still holds that sender, so a delayed drop cannot delete a successor lane's re-claimed route.
    sender: Option<Arc<Sender<LanePacket>>>,
}

impl RouteRemoval {
    /// Arm from the claim already in the table (the caller-claimed path): captures the incumbent sender so the guard releases only its own claim.
    fn claimed(routes: &UdpRoutes, port: u16) -> Self {
        let sender = routes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&port)
            .cloned();
        Self {
            routes: Arc::clone(routes),
            port,
            sender,
        }
    }
}

impl Drop for RouteRemoval {
    fn drop(&mut self) {
        let Some(sender) = &self.sender else {
            return;
        };
        let mut table = self
            .routes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if table
            .get(&self.port)
            .is_some_and(|current| Arc::ptr_eq(current, sender))
        {
            table.remove(&self.port);
        }
    }
}

/// Every port a client lane claimed, released together on drop (including poisoned-table recovery and loop panics).
struct OwnedRoutes {
    routes: UdpRoutes,
    ports: Vec<(u16, Arc<Sender<LanePacket>>)>,
}

impl Drop for OwnedRoutes {
    fn drop(&mut self) {
        let mut table = self
            .routes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (port, sender) in &self.ports {
            if table
                .get(port)
                .is_some_and(|current| Arc::ptr_eq(current, sender))
            {
                table.remove(port);
            }
        }
    }
}

/// Claims one relay port for a datagram lane, so a second owner reports the collision before it reads.
pub(crate) fn claim_udp_route(routes: &UdpRoutes, port: u16) -> Result<UdpRouteClaim, String> {
    let (reply_tx, reply_rx) = mpsc::channel();
    let mut table = routes
        .lock()
        .map_err(|_| "the UDP route table is poisoned".to_owned())?;
    if table.contains_key(&port) {
        return Err(format!("UDP relay port {port} is already registered"));
    }
    let tx = Arc::new(reply_tx);
    table.insert(port, Arc::clone(&tx));
    Ok((tx, reply_rx))
}

/// A client datagram lane: every frame the local SOCKS5 front writes becomes an
/// inner UDP packet, and the reply the tunnel returns is framed back to the last
/// app that spoke. Each name gets its own inner source port, so a reply pins
/// only the name that raced it, and the relay port serves a literal address.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(crate) fn client_udp<T: Clone + Into<ToTunnel>>(
    relay: &UdpSocket,
    config: &DeviceConfig,
    to_tunnel: &T,
    routes: &UdpRoutes,
    associate: Option<&Connection>,
    peer: Option<IpAddr>,
    resolve: &dyn Fn(&str, u16) -> Vec<SocketAddr>,
    headroom: usize,
    cancel: Option<&AtomicBool>,
) -> bool {
    client_udp_with_idle(
        relay, config, to_tunnel, routes, associate, peer, resolve, headroom, cancel, None,
    )
}

/// A client datagram lane whose idle budget can come from its device instead of the tree.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(crate) fn client_udp_with_idle<T: Clone + Into<ToTunnel>>(
    relay: &UdpSocket,
    config: &DeviceConfig,
    to_tunnel: &T,
    routes: &UdpRoutes,
    associate: Option<&Connection>,
    peer: Option<IpAddr>,
    resolve: &dyn Fn(&str, u16) -> Vec<SocketAddr>,
    headroom: usize,
    cancel: Option<&AtomicBool>,
    udp_idle: Option<Duration>,
) -> bool {
    let idle = udp_idle.unwrap_or_else(crate::budgets::udp_idle);
    let to_tunnel: ToTunnel = to_tunnel.clone().into();
    let Ok(local) = relay.local_addr() else {
        return false;
    };
    let port = local.port();
    let Ok((reply_tx, reply_rx)) = claim_udp_route(routes, port) else {
        return false;
    };
    let _ = relay.set_read_timeout(Some(LANE_TICK));
    if let Some(associate) = associate {
        let _ = associate.set_read_timeout(Some(crate::budgets::SESSION_POLL));
    }
    let mut buf = crate::proxy::udp_buffer();
    let mut frame = Vec::new();
    let mut app: Option<SocketAddr> = None;
    let mut winners: HashMap<(String, u16), (SocketAddr, StdInstant)> = HashMap::new();
    let mut sources: HashMap<(String, u16), u16> = HashMap::new();
    let mut replies: HashMap<u16, (String, u16)> = HashMap::new();
    let mut owned = OwnedRoutes {
        routes: Arc::clone(routes),
        ports: vec![(port, Arc::clone(&reply_tx))],
    };
    let mut quiet = StdInstant::now();
    'lane: loop {
        if cancel.is_some_and(|cancel| cancel.load(Ordering::Relaxed)) {
            break;
        }
        while let Ok(packet) = reply_rx.try_recv() {
            'packet: {
                let Some(datagram) = udp_from_packet(packet.packet()) else {
                    break 'packet;
                };
                let Some(app) = app else {
                    break 'packet;
                };
                let Some(remote) = socket_addr(datagram.source, datagram.source_port) else {
                    break 'packet;
                };
                if let Some(key) = replies.get(&datagram.destination_port) {
                    if !lane_reply(&mut winners, key, remote) {
                        break 'packet;
                    }
                } else if datagram.destination_port != port {
                    break 'packet;
                }
                let out = crate::proxy::socks_udp_frame(&mut frame, &remote, datagram.payload);
                let _ = relay.send_to(out, app);
                quiet = StdInstant::now();
                drop(packet);
            }
        }
        match relay.recv_from(&mut buf) {
            Ok((n, sender)) => {
                if !crate::proxy::source_ip_ok(peer, sender) {
                    if lane_over(associate, quiet, idle) {
                        break;
                    }
                    continue;
                }
                if app.is_some_and(|bound| bound != sender) {
                    if lane_over(associate, quiet, idle) {
                        break;
                    }
                    continue;
                }
                let Some((destination, payload)) = crate::proxy::parse_socks_udp_dest(&buf[..n])
                else {
                    continue;
                };
                quiet = StdInstant::now();
                app = Some(sender);
                let key = match &destination {
                    Destination::Name(host, port) => Some((host.clone(), *port)),
                    Destination::Address(_) => None,
                };
                let winner = lane_winner(&mut winners, key.as_ref());
                let Some(source_port) = lane_source_port(
                    key.as_ref(),
                    &mut sources,
                    &mut replies,
                    &mut winners,
                    &mut owned.ports,
                    routes,
                    &reply_tx,
                    port,
                ) else {
                    continue;
                };
                let (targets, len) = lane_targets(&destination, resolve, &config.addresses, winner);
                for target in &targets[..len] {
                    if !lane_send(config, source_port, *target, payload, &to_tunnel, headroom) {
                        break 'lane;
                    }
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                if lane_over(associate, quiet, idle) {
                    break;
                }
            }
            Err(error) if crate::proxy::is_udp_gone(&error) => {
                if lane_over(associate, quiet, idle) {
                    break;
                }
                std::thread::sleep(LANE_TICK);
            }
            Err(_) => break,
        }
    }
    true
}

/// A fixed-target client lane that carries another tunnel's datagrams verbatim.
#[allow(clippy::too_many_lines)]
pub(crate) fn client_udp_forward<T: Clone + Into<ToTunnel>>(
    relay: &UdpSocket,
    config: &DeviceConfig,
    to_tunnel: &T,
    routes: &UdpRoutes,
    target: SocketAddr,
    headroom: usize,
    control: ForwardControl,
) -> bool {
    let ForwardControl {
        stop,
        ready,
        preclaimed,
        port: claimed_port,
    } = control;
    // A caller-claimed route releases on drop: the local-address failure below returns before the port is otherwise known, and loop panics must not leak the claim either.
    debug_assert!(
        preclaimed.is_none() || claimed_port.is_some(),
        "a preclaimed route must carry its claimed port so the guard can release it"
    );
    let _claimed_guard = match (preclaimed.is_some(), claimed_port) {
        (true, Some(port)) => Some(RouteRemoval::claimed(routes, port)),
        _ => None,
    };
    let to_tunnel: ToTunnel = to_tunnel.clone().into();
    let Ok(local) = relay.local_addr() else {
        if let Some(ready) = ready {
            let _ = ready.send(Err("the UDP relay has no local address".to_owned()));
        }
        return false;
    };
    let port = local.port();
    let mut _self_guard = None;
    let reply_rx = match preclaimed {
        Some(reply_rx) => reply_rx,
        None => match claim_udp_route(routes, port) {
            Ok((claimed_tx, reply_rx)) => {
                _self_guard = Some(RouteRemoval {
                    routes: Arc::clone(routes),
                    port,
                    sender: Some(claimed_tx),
                });
                reply_rx
            }
            Err(reason) => {
                if let Some(ready) = ready {
                    let _ = ready.send(Err(reason));
                }
                return false;
            }
        },
    };
    if let Some(ready) = ready {
        let _ = ready.send(Ok(()));
    }
    if relay.set_nonblocking(true).is_err() {
        let _ = relay.set_read_timeout(Some(LANE_TICK));
    }
    let mut buf = crate::proxy::udp_buffer();
    let mut app: Option<SocketAddr> = None;
    while !stop.load(Ordering::Relaxed) {
        let mut idle = true;
        while let Ok(packet) = reply_rx.try_recv() {
            idle &= !forward_downlink(&packet, port, app, relay);
            drop(packet);
        }
        match relay.recv_from(&mut buf) {
            Ok((n, sender)) => {
                // The lane is pinned to its first local source: a second process that reaches this socket must not take the replies or feed the target.
                if app.is_some_and(|bound| bound != sender) {
                    continue;
                }
                app = Some(sender);
                if !lane_send(config, port, target, &buf[..n], &to_tunnel, headroom) {
                    break;
                }
                idle = false;
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) => {}
            Err(error) if crate::proxy::is_udp_gone(&error) => {}
            Err(_) => break,
        }
        // Wait on the downlink channel when both are quiet, so an idle uplink never stalls it.
        if idle {
            match reply_rx.recv_timeout(LANE_TICK) {
                Ok(packet) => {
                    forward_downlink(&packet, port, app, relay);
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
    }
    true
}

/// Write one downlink datagram to the pinned app; false when it is not this lane's
/// or the app has not spoken yet.
fn forward_downlink(
    packet: &LanePacket,
    port: u16,
    app: Option<SocketAddr>,
    relay: &UdpSocket,
) -> bool {
    let Some(datagram) = udp_from_packet(packet.packet()) else {
        return false;
    };
    if datagram.destination_port != port {
        return false;
    }
    let Some(app) = app else {
        return false;
    };
    let _ = relay.send_to(datagram.payload, app);
    true
}

/// A server datagram lane: the inner flow is one client source and one target,
/// so its loopback relay carries only that pair. The tree's own UDP dispatcher
/// dials the outbound, and a reader wraps every answer as the packet the client
/// expects back.
#[cfg(test)]
pub(crate) fn server_udp<T: Clone + Into<ToTunnel>>(
    flow: ([u8; 32], SocketAddr, SocketAddr),
    dial: SocketAddr,
    started: StdInstant,
    last_used: &Arc<AtomicU64>,
    out: &Outbound,
    to_tunnel: &T,
    headroom: usize,
) -> Option<(UdpUplink, Arc<AtomicBool>, Arc<AtomicBool>)> {
    server_udp_with_idle(
        flow, dial, started, last_used, out, to_tunnel, headroom, None,
    )
}

#[allow(clippy::too_many_arguments)]
fn server_udp_with_idle<T: Clone + Into<ToTunnel>>(
    flow: ([u8; 32], SocketAddr, SocketAddr),
    dial: SocketAddr,
    started: StdInstant,
    last_used: &Arc<AtomicU64>,
    out: &Outbound,
    to_tunnel: &T,
    headroom: usize,
    udp_idle: Option<Duration>,
) -> Option<(UdpUplink, Arc<AtomicBool>, Arc<AtomicBool>)> {
    let (_, source, target) = flow;
    let outbound = match out {
        Outbound::Route(plan) => plan
            .pick(
                &Destination::Address(dial),
                crate::router::Network::Udp,
                None,
                None,
            )
            .into_owned(),
        other => other.clone(),
    };
    // A bare redirect to a registered loopback lane carries the datagram in-process, skipping the relay.
    if let Outbound::Freedom(freedom) = &outbound
        && let Some((to_inner, reader)) = freedom
            .plain_redirect()
            .and_then(crate::wg::take_inbound_lane)
    {
        if let Some(from_inner) = reader {
            spawn_lane_reader(target, from_inner, to_tunnel.clone().into(), headroom);
        }
        return Some((
            UdpUplink::Lane(to_inner),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
        ));
    }
    if let Some(lane) = direct_udp_lane(
        &outbound, source, target, dial, started, last_used, to_tunnel, headroom,
    ) {
        return Some(lane);
    }
    let relay = UdpSocket::bind("127.0.0.1:0").ok()?;
    let relay_address = relay.local_addr().ok()?;
    let uplink = UdpSocket::bind("127.0.0.1:0").ok()?;
    uplink.connect(relay_address).ok()?;
    let reader = uplink.try_clone().ok()?;
    let _ = relay.set_read_timeout(Some(udp_idle.unwrap_or_else(crate::budgets::udp_idle)));

    let stop = Arc::new(AtomicBool::new(false));
    let relay_stop = Arc::clone(&stop);
    let dead = Arc::new(AtomicBool::new(false));
    let dead_thread = Arc::clone(&dead);
    std::thread::spawn(move || {
        serve_udp_lane(&relay, &outbound, None, None, Some(&relay_stop));
        dead_thread.store(true, Ordering::Relaxed);
    });

    let reader_stop = Arc::clone(&stop);
    let reader_activity = Arc::clone(last_used);
    let tunnel = to_tunnel.clone().into();
    std::thread::spawn(move || {
        let mut buf = crate::proxy::udp_buffer();
        let _ = reader.set_read_timeout(Some(LANE_TICK));
        loop {
            if reader_stop.load(Ordering::Relaxed) {
                break;
            }
            match reader.recv(&mut buf) {
                Ok(n) => {
                    let Some((_, payload)) = crate::proxy::parse_socks_udp(&buf[..n]) else {
                        continue;
                    };
                    reader_activity.store(elapsed_ms(started), Ordering::Relaxed);
                    if send_lane_reply(&tunnel, &reader_stop, headroom, source, target, payload)
                        .is_err()
                    {
                        break;
                    }
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) => {}
                Err(_) => break,
            }
        }
    });
    Some((UdpUplink::Socket(uplink), stop, dead))
}

/// Wrap one datagram reply as the inner packet the client expects, and stop when the tunnel closes.
fn send_lane_reply(
    tunnel: &ToTunnel,
    stop: &AtomicBool,
    headroom: usize,
    source: SocketAddr,
    target: SocketAddr,
    payload: &[u8],
) -> Result<(), ()> {
    let mut source_bytes = [0u8; 16];
    let mut destination_bytes = [0u8; 16];
    let source_bytes = ip_bytes_into(target.ip(), &mut source_bytes);
    let destination_bytes = ip_bytes_into(source.ip(), &mut destination_bytes);
    let header = if source_bytes.len() == 4 {
        IPV4_HEADER
    } else {
        IPV6_HEADER
    };
    let mut packet = Vec::with_capacity(headroom + header + 8 + payload.len() + WG_TAG_SIZE);
    packet.resize(headroom, 0);
    let datagram = UdpDatagram {
        source: source_bytes,
        destination: destination_bytes,
        source_port: target.port(),
        destination_port: source.port(),
        payload,
    };
    if !udp_datagram(&datagram, &mut packet) {
        return Err(());
    }
    tunnel.send_or_stop(packet, stop).map_err(|_| ())
}

/// A fixed freedom destination rides one connected socket and one reply reader, skipping the
/// relay socket pair and its association framing.
#[allow(clippy::too_many_arguments)]
fn direct_udp_lane<T: Clone + Into<ToTunnel>>(
    outbound: &Outbound,
    source: SocketAddr,
    target: SocketAddr,
    dial: SocketAddr,
    started: StdInstant,
    last_used: &Arc<AtomicU64>,
    to_tunnel: &T,
    headroom: usize,
) -> Option<(UdpUplink, Arc<AtomicBool>, Arc<AtomicBool>)> {
    let (socket, tagged_stop) = crate::proxy::direct_freedom_udp(outbound, dial)?;
    let Ok(reader_socket) = socket.try_clone() else {
        if let Some(stop) = tagged_stop {
            stop.store(true, Ordering::Relaxed);
        }
        return None;
    };
    let stop = Arc::new(AtomicBool::new(false));
    let reader_stop = Arc::clone(&stop);
    let dead = Arc::new(AtomicBool::new(false));
    let reader_dead = Arc::clone(&dead);
    let reader_activity = Arc::clone(last_used);
    let tunnel = to_tunnel.clone().into();
    std::thread::spawn(move || {
        let mut buf = crate::proxy::udp_buffer();
        let _ = reader_socket.set_read_timeout(Some(LANE_TICK));
        while !reader_stop.load(Ordering::Relaxed) {
            match reader_socket.recv(&mut buf) {
                Ok(n) => {
                    reader_activity.store(elapsed_ms(started), Ordering::Relaxed);
                    if send_lane_reply(&tunnel, &reader_stop, headroom, source, target, &buf[..n])
                        .is_err()
                    {
                        break;
                    }
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) => {}
                Err(_) => break,
            }
        }
        reader_dead.store(true, Ordering::Relaxed);
    });
    Some((
        UdpUplink::Direct {
            socket,
            stop: tagged_stop,
        },
        stop,
        dead,
    ))
}

/// Serve a registered inbound lane: raw replies from the inner arrive tagged with the peer they
/// answer, so one reader routes every client without a loopback socket.
fn spawn_lane_reader(
    target: SocketAddr,
    from_inner: Receiver<(SocketAddr, Vec<u8>)>,
    tunnel: ToTunnel,
    headroom: usize,
) {
    let stop = Arc::new(AtomicBool::new(false));
    std::thread::spawn(move || {
        loop {
            let (source, payload) = match from_inner.recv_timeout(LANE_TICK) {
                Ok(record) => record,
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            };
            let mut source_bytes = [0u8; 16];
            let mut destination_bytes = [0u8; 16];
            let source_bytes = ip_bytes_into(target.ip(), &mut source_bytes);
            let destination_bytes = ip_bytes_into(source.ip(), &mut destination_bytes);
            let header = if source_bytes.len() == 4 {
                IPV4_HEADER
            } else {
                IPV6_HEADER
            };
            let mut packet =
                Vec::with_capacity(headroom + header + 8 + payload.len() + WG_TAG_SIZE);
            packet.resize(headroom, 0);
            let datagram = UdpDatagram {
                source: source_bytes,
                destination: destination_bytes,
                source_port: target.port(),
                destination_port: source.port(),
                payload: &payload,
            };
            if !udp_datagram(&datagram, &mut packet) {
                continue;
            }
            if tunnel.send_or_stop(packet, &stop).is_err() {
                break;
            }
        }
    });
}

fn socket_addr(bytes: &[u8], port: u16) -> Option<SocketAddr> {
    match bytes.len() {
        4 => Some(SocketAddr::new(
            IpAddr::from(<[u8; 4]>::try_from(bytes).ok()?),
            port,
        )),
        16 => Some(SocketAddr::new(
            IpAddr::from(<[u8; 16]>::try_from(bytes).ok()?),
            port,
        )),
        _ => None,
    }
}

pub(crate) fn ip_bytes(address: IpAddr) -> Vec<u8> {
    match address {
        IpAddr::V4(address) => address.octets().to_vec(),
        IpAddr::V6(address) => address.octets().to_vec(),
    }
}

/// The same octets in the caller's stack room, so a datagram lane builds a packet without a heap buffer per address.
fn ip_bytes_into(address: IpAddr, out: &mut [u8; 16]) -> &[u8] {
    match address {
        IpAddr::V4(address) => {
            out[..4].copy_from_slice(&address.octets());
            &out[..4]
        }
        IpAddr::V6(address) => {
            out.copy_from_slice(&address.octets());
            &out[..]
        }
    }
}

/// The IP protocol number a TCP segment carries.
pub(crate) const PROTOCOL_TCP: u8 = 6;
const PROTOCOL_ICMP: u8 = 1;
const PROTOCOL_ICMPV6: u8 = 58;

/// Answer an echo request the tunnel sent to one of this device's own addresses; the reply
/// rides the same tunnel back, so a ping to the tunnel address returns instead of vanishing.
fn answer_echo(packet: &[u8], addresses: &[IpAddr], to_tunnel: &ToTunnel, headroom: usize) -> bool {
    let Some((source, destination)) = inner_addresses(packet) else {
        return false;
    };
    if !addresses.contains(&destination) {
        return false;
    }
    let Some(message) = icmp_message(packet) else {
        return false;
    };
    let mut reply = Vec::with_capacity(headroom + packet.len() + WG_TAG_SIZE);
    reply.resize(headroom, 0);
    if !icmp_echo_reply(source, destination, message, &mut reply) {
        return false;
    }
    to_tunnel.send(reply).is_ok()
}

/// The ICMP message an inner packet carries, cut at its IP header's length so trailing
/// padding is not read as part of the message.
fn icmp_message(packet: &[u8]) -> Option<&[u8]> {
    match packet.first()? >> 4 {
        4 => {
            let header = usize::from(*packet.first()? & 0x0f) * 4;
            let total = usize::from(u16::from_be_bytes([*packet.get(2)?, *packet.get(3)?]));
            (packet.get(9) == Some(&PROTOCOL_ICMP)
                && header >= IPV4_HEADER
                && header + 8 <= total
                && total <= packet.len())
            .then(|| &packet[header..total])
        }
        6 => {
            let payload = usize::from(u16::from_be_bytes([*packet.get(4)?, *packet.get(5)?]));
            let total = IPV6_HEADER + payload;
            (packet.get(6) == Some(&PROTOCOL_ICMPV6) && total <= packet.len())
                .then(|| &packet[IPV6_HEADER..total])
        }
        _ => None,
    }
}

/// The source and destination the ICMP error quotes, when the quoted header is
/// long enough to carry them.
fn icmp_quoted(packet: &[u8]) -> Option<(IpAddr, IpAddr)> {
    if packet.len() >= 48
        && packet[0] >> 4 == 4
        && packet[9] == PROTOCOL_ICMP
        && packet[20] == 3
        && packet[21] == 4
    {
        let quoted = 28;
        if packet.len() >= quoted + 20 && packet[quoted] >> 4 == 4 {
            let source = <[u8; 4]>::try_from(&packet[quoted + 12..quoted + 16]).ok()?;
            let destination = <[u8; 4]>::try_from(&packet[quoted + 16..quoted + 20]).ok()?;
            return Some((IpAddr::from(source), IpAddr::from(destination)));
        }
    }
    if packet.len() >= 88
        && packet[0] >> 4 == 6
        && packet[6] == PROTOCOL_ICMPV6
        && packet[40] == 2
        && packet[41] == 0
    {
        let quoted = 48;
        if packet[quoted] >> 4 == 6 {
            let source = <[u8; 16]>::try_from(&packet[quoted + 8..quoted + 24]).ok()?;
            let destination = <[u8; 16]>::try_from(&packet[quoted + 24..quoted + 40]).ok()?;
            return Some((IpAddr::from(source), IpAddr::from(destination)));
        }
    }
    None
}

/// The MTU an ICMP Packet Too Big names, when the packet is one at all: a v4 destination-unreachable with code 4, or a v6 packet-too-big, both at or above their family's floor.
fn icmp_mtu(packet: &[u8]) -> Option<usize> {
    match packet.first()? >> 4 {
        4 if packet.len() >= 28
            && packet[9] == PROTOCOL_ICMP
            && packet[20] == 3
            && packet[21] == 4 =>
        {
            let mtu = usize::from(u16::from_be_bytes([packet[26], packet[27]]));
            (mtu >= 68).then_some(mtu)
        }
        6 if packet.len() >= 48
            && packet[6] == PROTOCOL_ICMPV6
            && packet[40] == 2
            && packet[41] == 0 =>
        {
            let mtu = u32::from_be_bytes([packet[44], packet[45], packet[46], packet[47]]);
            if mtu >= 1280 {
                usize::try_from(mtu).ok()
            } else {
                None
            }
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A drop cannot wait on an idle relay: closing each flow's local end ends the copy that has no bound.
    #[cfg(unix)]
    #[test]
    fn dropping_a_stack_shuts_down_an_idle_flow() {
        use std::os::unix::net::UnixStream;

        let config = DeviceConfig {
            secret: [0; 32],
            addresses: vec!["10.0.0.1".parse().expect("address")],
            peers: Vec::new(),
            mtu: 1420,
            reserved: [0; 3],
            is_client: Some(false),
            no_kernel_tun: true,
            large_segments: false,
            dns: Vec::new(),
        };
        let (to_tunnel, _) = mpsc::channel();
        let out = Outbound::Freedom(Arc::new(crate::proxy::FreedomOut::default()));
        let mut stack = ServerStack::new(&config, to_tunnel, out, 0);
        let handle = stack.sockets.add(TcpSocket::new(
            SocketBuffer::new(vec![0u8; 64]),
            SocketBuffer::new(vec![0u8; 64]),
        ));
        let (local, mut peer) = UnixStream::pair().expect("pair");
        stack
            .flows
            .push(Flow::new(handle, Connection::from(local), 0));
        stack.workers.push(std::thread::spawn(move || {
            let mut byte = [0u8; 1];
            let _ = peer.read(&mut byte);
        }));
        let (done, finished) = mpsc::channel();
        std::thread::spawn(move || {
            drop(stack);
            let _ = done.send(());
        });
        finished
            .recv_timeout(Duration::from_secs(2))
            .expect("the drop ends an idle flow");
    }

    /// A datagram's targets are an array, not a heap list: a literal is one routing test, and a
    /// name copies only the answers a peer routes, in the answer's order, up to `RACES`.
    #[test]
    fn a_datagrams_targets_never_reach_the_allocator() {
        let addresses = ["10.0.0.2".parse().expect("an inner address")];
        let literal: SocketAddr = "192.0.2.7:53".parse().expect("a destination");
        let ((targets, count), counts) = ferrox_core::alloc_count::measure(|| {
            lane_targets(
                &Destination::Address(literal),
                &|_, _| Vec::new(),
                &addresses,
                None,
            )
        });
        assert_eq!(count, 1);
        assert_eq!(targets[0], literal);
        assert_eq!(counts.allocs, 0, "a literal target is a stack slot");
        let asked = Destination::Name("example.test".to_owned(), 443);
        let ((targets, count), counts) = ferrox_core::alloc_count::measure(|| {
            lane_targets(
                &asked,
                &|_, port| {
                    vec![
                        SocketAddr::new(IpAddr::V4([192, 0, 2, 1].into()), port),
                        SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST), port),
                        SocketAddr::new(IpAddr::V4([192, 0, 2, 2].into()), port),
                    ]
                },
                &addresses,
                None,
            )
        });
        assert_eq!(count, 2, "the unrouted family is skipped");
        assert_eq!(
            targets[..count],
            [
                SocketAddr::new(IpAddr::V4([192, 0, 2, 1].into()), 443),
                SocketAddr::new(IpAddr::V4([192, 0, 2, 2].into()), 443),
            ],
            "the answer's order survives"
        );
        assert_eq!(
            counts.allocs, 1,
            "only the resolver's answer allocates, not the table"
        );
        let ((_, count), _) = ferrox_core::alloc_count::measure(|| {
            lane_targets(
                &asked,
                &|_, _| vec!["[2001:db8::1]:443".parse().expect("one")],
                &addresses,
                None,
            )
        });
        assert_eq!(count, 0, "an answer no peer routes races nothing");
    }

    #[test]
    fn a_name_resolves_through_the_tunnel() {
        let config = DeviceConfig {
            secret: [0u8; 32],
            addresses: vec!["10.0.0.2".parse().expect("an inner address")],
            peers: Vec::new(),
            mtu: 1420,
            reserved: [0u8; 3],
            is_client: Some(true),
            no_kernel_tun: true,
            large_segments: false,
            dns: Vec::new(),
        };
        let (to_tunnel, queries): (Sender<Vec<u8>>, Receiver<Vec<u8>>) = std::sync::mpsc::channel();
        let routes: UdpRoutes = Arc::default();
        let responder_routes = Arc::clone(&routes);
        let responder = std::thread::spawn(move || {
            let query = queries.recv().expect("a query");
            let datagram = udp_from_packet(&query).expect("an inner datagram");
            assert_eq!(datagram.destination_port, 53);
            let question = ferrox_core::dns::parse_query(datagram.payload).expect("a question");
            let answer = ferrox_core::dns::ip_answer(&question, 0, 60, &[vec![192, 0, 2, 7]])
                .expect("an answer");
            let reply = UdpDatagram {
                source: &[1, 1, 1, 1],
                destination: &[10, 0, 0, 2],
                source_port: 53,
                destination_port: datagram.source_port,
                payload: &answer,
            };
            let mut packet = Vec::new();
            assert!(udp_datagram(&reply, &mut packet), "the reply is built");
            responder_routes
                .lock()
                .expect("routes")
                .get(&datagram.source_port)
                .cloned()
                .expect("the query's route")
                .send(LanePacket {
                    bytes: Buf::from(packet),
                    at: 0,
                    recycle: None,
                })
                .expect("the answer reaches the waiter");
        });
        let answer = resolve_over_tunnel(
            &config,
            &ToTunnel::from(to_tunnel),
            &routes,
            &["192.0.2.53".parse().expect("a resolver")],
            "example.com",
            443,
        );
        responder.join().expect("the responder");
        assert_eq!(answer, Some("192.0.2.7:443".parse().expect("an answer")));
        assert!(
            routes.lock().expect("routes").is_empty(),
            "the query left its route behind"
        );
    }

    #[test]
    fn listeners_share_one_total_budget_and_expire() {
        let config = DeviceConfig {
            secret: [0u8; 32],
            addresses: vec!["10.0.0.1".parse().unwrap()],
            peers: Vec::new(),
            mtu: 1420,
            reserved: [0u8; 3],
            is_client: Some(false),
            no_kernel_tun: true,
            large_segments: false,
            dns: Vec::new(),
        };
        let (to_tunnel, _) = std::sync::mpsc::channel();
        let out = Outbound::Freedom(Arc::new(crate::proxy::FreedomOut::default()));
        let mut stack = ServerStack::new(&config, to_tunnel, out, 0);
        for port in 0..(LISTENERS as u16 + 10) {
            stack.listen(10_000 + port);
        }
        assert_eq!(stack.listeners.len(), LISTENERS);
        let expired = 10_000;
        stack.listeners.get_mut(&expired).expect("listener")[0].since = StdInstant::now()
            .checked_sub(LISTENER_TTL)
            .expect("instant");
        stack.poll();
        assert!(!stack.listeners.contains_key(&expired));
        stack.listen(10_000 + LISTENERS as u16 + 20);
        assert_eq!(stack.listeners.len(), LISTENERS);
    }

    fn checksum(bytes: &[u8]) -> u16 {
        let mut sum = 0u32;
        for pair in bytes.chunks(2) {
            sum += if pair.len() == 2 {
                u32::from(u16::from_be_bytes([pair[0], pair[1]]))
            } else {
                u32::from(pair[0]) << 8
            };
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    /// The SYN-ACK a peer would answer a client's SYN with, so the upload path runs on an established socket without a second stack.
    fn syn_ack(syn: &[u8]) -> Vec<u8> {
        let ihl = usize::from(syn[0] & 0x0f) * 4;
        let source: [u8; 4] = syn[12..16].try_into().expect("source");
        let destination: [u8; 4] = syn[16..20].try_into().expect("destination");
        let source_port = u16::from_be_bytes([syn[ihl], syn[ihl + 1]]);
        let destination_port = u16::from_be_bytes([syn[ihl + 2], syn[ihl + 3]]);
        let sequence = u32::from_be_bytes(
            syn[ihl + 4..ihl + 8]
                .try_into()
                .expect("the client's sequence"),
        );
        let mut packet = vec![0u8; 40];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&40u16.to_be_bytes());
        packet[8] = 64;
        packet[9] = 6;
        packet[12..16].copy_from_slice(&destination);
        packet[16..20].copy_from_slice(&source);
        let header_sum = checksum(&packet[..20]);
        packet[10..12].copy_from_slice(&header_sum.to_be_bytes());
        let tcp = &mut packet[20..];
        tcp[0..2].copy_from_slice(&destination_port.to_be_bytes());
        tcp[2..4].copy_from_slice(&source_port.to_be_bytes());
        tcp[4..8].copy_from_slice(&0x1234u32.to_be_bytes());
        tcp[8..12].copy_from_slice(&(sequence + 1).to_be_bytes());
        tcp[12] = 0x50;
        tcp[13] = 0x12;
        tcp[14..16].copy_from_slice(&0xffffu16.to_be_bytes());
        let mut pseudo = Vec::with_capacity(12 + tcp.len());
        pseudo.extend_from_slice(&destination);
        pseudo.extend_from_slice(&source);
        pseudo.extend_from_slice(&[0, 6]);
        pseudo.extend_from_slice(&(tcp.len() as u16).to_be_bytes());
        pseudo.extend_from_slice(tcp);
        let tcp_sum = checksum(&pseudo);
        tcp[16..18].copy_from_slice(&tcp_sum.to_be_bytes());
        packet
    }

    /// A TCP segment a device would send to the server at `destination`, with `flags` and no payload.
    #[allow(clippy::too_many_arguments)]
    fn tcp_segment(
        source: [u8; 4],
        source_port: u16,
        destination: [u8; 4],
        destination_port: u16,
        sequence: u32,
        acknowledgement: u32,
        flags: u8,
    ) -> Vec<u8> {
        let mut packet = vec![0u8; 40];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&40u16.to_be_bytes());
        packet[8] = 64;
        packet[9] = PROTOCOL_TCP;
        packet[12..16].copy_from_slice(&source);
        packet[16..20].copy_from_slice(&destination);
        let header_sum = checksum(&packet[..20]);
        packet[10..12].copy_from_slice(&header_sum.to_be_bytes());
        let tcp = &mut packet[20..];
        tcp[0..2].copy_from_slice(&source_port.to_be_bytes());
        tcp[2..4].copy_from_slice(&destination_port.to_be_bytes());
        tcp[4..8].copy_from_slice(&sequence.to_be_bytes());
        tcp[8..12].copy_from_slice(&acknowledgement.to_be_bytes());
        tcp[12] = 0x50;
        tcp[13] = flags;
        tcp[14..16].copy_from_slice(&0xffffu16.to_be_bytes());
        let mut pseudo = Vec::with_capacity(12 + tcp.len());
        pseudo.extend_from_slice(&source);
        pseudo.extend_from_slice(&destination);
        pseudo.extend_from_slice(&[0, PROTOCOL_TCP]);
        pseudo.extend_from_slice(&(tcp.len() as u16).to_be_bytes());
        pseudo.extend_from_slice(tcp);
        let tcp_sum = checksum(&pseudo);
        tcp[16..18].copy_from_slice(&tcp_sum.to_be_bytes());
        packet
    }

    /// A TCP data segment a peer would send, with a payload.
    #[allow(clippy::too_many_arguments)]
    fn tcp_segment_data(
        source: [u8; 4],
        source_port: u16,
        destination: [u8; 4],
        destination_port: u16,
        sequence: u32,
        acknowledgement: u32,
        payload: &[u8],
    ) -> Vec<u8> {
        let total = 40 + payload.len();
        let mut packet = vec![0u8; total];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        packet[8] = 64;
        packet[9] = PROTOCOL_TCP;
        packet[12..16].copy_from_slice(&source);
        packet[16..20].copy_from_slice(&destination);
        let header_sum = checksum(&packet[..20]);
        packet[10..12].copy_from_slice(&header_sum.to_be_bytes());
        let tcp = &mut packet[20..];
        tcp[0..2].copy_from_slice(&source_port.to_be_bytes());
        tcp[2..4].copy_from_slice(&destination_port.to_be_bytes());
        tcp[4..8].copy_from_slice(&sequence.to_be_bytes());
        tcp[8..12].copy_from_slice(&acknowledgement.to_be_bytes());
        tcp[12] = 0x50;
        tcp[13] = 0x18;
        tcp[14..16].copy_from_slice(&0xffffu16.to_be_bytes());
        tcp[20..].copy_from_slice(payload);
        let mut pseudo = Vec::with_capacity(12 + total - 20);
        pseudo.extend_from_slice(&source);
        pseudo.extend_from_slice(&destination);
        pseudo.extend_from_slice(&[0, PROTOCOL_TCP]);
        pseudo.extend_from_slice(&((total - 20) as u16).to_be_bytes());
        pseudo.extend_from_slice(&packet[20..]);
        let tcp_sum = checksum(&pseudo);
        packet[36..38].copy_from_slice(&tcp_sum.to_be_bytes());
        packet
    }

    /// A reader that records the buffer it is handed, so a test can see where bytes land.
    struct ProbeReader {
        bytes: Vec<u8>,
        at: usize,
        seen: Option<*mut u8>,
    }

    impl std::io::Read for ProbeReader {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.seen = Some(buf.as_mut_ptr());
            let n = buf.len().min(self.bytes.len() - self.at);
            buf[..n].copy_from_slice(&self.bytes[self.at..self.at + n]);
            self.at += n;
            Ok(n)
        }
    }

    /// A writer that records the buffer it is handed, so a test can see where bytes come from.
    #[derive(Default)]
    struct ProbeWriter {
        seen: Option<*mut u8>,
        bytes: Vec<u8>,
    }

    impl std::io::Write for ProbeWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.seen = Some(buf.as_ptr().cast_mut());
            self.bytes.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// The TCP payload of an inner IPv4 packet, which is where an upload's bytes ride.
    fn tcp_payload(packet: &[u8]) -> &[u8] {
        let ihl = usize::from(packet[0] & 0x0f) * 4;
        let offset = ihl + usize::from(packet[ihl + 12] >> 4) * 4;
        let total = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
        &packet[offset..total.min(packet.len())]
    }

    /// The TCP sequence number of an inner packet, so a test can put a download
    /// back in order even when segments arrive out of order or twice.
    fn tcp_sequence(packet: &[u8]) -> Option<u32> {
        let (ip_header, _, _) = tcp_view(packet)?;
        Some(u32::from_be_bytes(
            packet.get(ip_header + 4..ip_header + 8)?.try_into().ok()?,
        ))
    }

    /// A client stack whose first flow is established, its handshake packets drained, and the local end of the flow kept alive by the returned handle.
    fn established_client() -> (ClientStack, std::sync::mpsc::Receiver<Vec<u8>>, Connection) {
        let (stack, packets, app, _syn) = established_client_with_syn();
        (stack, packets, app)
    }

    /// The same established flow, with the client's SYN so a test can answer in sequence.
    fn established_client_with_syn() -> (
        ClientStack,
        std::sync::mpsc::Receiver<Vec<u8>>,
        Connection,
        Vec<u8>,
    ) {
        let (app, proxy) = loopback().expect("pair");
        let config = DeviceConfig {
            secret: [0u8; 32],
            addresses: vec!["10.0.0.2".parse().unwrap()],
            peers: Vec::new(),
            mtu: 1420,
            reserved: [0u8; 3],
            is_client: Some(true),
            no_kernel_tun: true,
            large_segments: false,
            dns: Vec::new(),
        };
        let (to_tunnel, packets) = std::sync::mpsc::channel();
        let mut stack = ClientStack::new(&config, to_tunnel, 0, TUNNEL_FRAGMENT);
        let (ready, _wait) = std::sync::mpsc::sync_channel(1);
        stack
            .connect(ClientFlow {
                client: proxy,
                destinations: vec!["192.0.2.1:80".parse().expect("destination")],
                prefix: Vec::new(),
                lease: None,
                ready: Some(ready),
                cancelled: None,
            })
            .expect("connect");
        stack.poll();
        let syn = packets
            .recv_timeout(Duration::from_secs(5))
            .expect("the client's SYN");
        assert_eq!(syn[9], 6, "the inner packet is TCP");
        stack.device.push(Buf::from(syn_ack(&syn)), 0);
        stack.poll();
        assert_eq!(
            stack
                .sockets
                .get::<TcpSocket>(stack.flows[0].handle)
                .state(),
            State::Established,
            "the SYN-ACK establishes the flow"
        );
        while packets.try_recv().is_ok() {}
        (stack, packets, app, syn)
    }

    /// A flow the stack cannot set up reports that failure to its caller.
    #[test]
    fn a_flow_that_cannot_be_set_up_reports_failure() {
        let (mut stack, _packets, _app) = established_client();
        let (_client, proxy) = loopback().expect("pair");
        let (ready, wait) = std::sync::mpsc::sync_channel(1);
        let result = stack.connect(ClientFlow {
            client: proxy,
            destinations: vec!["192.0.2.1:0".parse().expect("destination")],
            prefix: Vec::new(),
            lease: None,
            ready: Some(ready),
            cancelled: None,
        });
        assert!(result.is_err(), "port zero is not a TCP endpoint");
        assert!(
            !wait
                .recv_timeout(Duration::from_secs(1))
                .expect("the setup result"),
            "the stack reported a failed flow as ready"
        );
    }

    /// An abandoned flow releases its client without opening a tunnel socket.
    #[test]
    fn an_abandoned_flow_does_not_open_a_socket() {
        let (_app, proxy) = loopback().expect("pair");
        let (to_tunnel, packets) = std::sync::mpsc::channel();
        let mut stack =
            ClientStack::new(&device(&["10.0.0.2"], true), to_tunnel, 0, TUNNEL_FRAGMENT);
        let result = stack.connect(ClientFlow {
            client: proxy,
            destinations: vec!["192.0.2.1:80".parse().expect("destination")],
            prefix: Vec::new(),
            lease: None,
            ready: None,
            cancelled: Some(Arc::new(AtomicBool::new(true))),
        });
        assert!(result.is_ok(), "an abandoned flow is not a setup failure");
        assert!(stack.flows.is_empty(), "no socket was opened");
        assert!(packets.try_recv().is_err(), "no SYN was sent");
    }

    /// A flow abandoned after it opened its socket releases that socket and its port.
    #[test]
    fn an_abandoned_flow_is_retired_after_connect() {
        let (_app, proxy) = loopback().expect("pair");
        let (to_tunnel, packets) = std::sync::mpsc::channel();
        let mut stack =
            ClientStack::new(&device(&["10.0.0.2"], true), to_tunnel, 0, TUNNEL_FRAGMENT);
        let cancelled = Arc::new(AtomicBool::new(false));
        stack
            .connect(ClientFlow {
                client: proxy,
                destinations: vec!["192.0.2.1:80".parse().expect("destination")],
                prefix: Vec::new(),
                lease: None,
                ready: None,
                cancelled: Some(cancelled.clone()),
            })
            .expect("connect");
        stack.poll();
        assert_eq!(stack.flows.len(), 1);
        let port = stack.flows[0].local_port;
        assert!(packets.try_recv().is_ok(), "the client sent its SYN");
        cancelled.store(true, Ordering::Release);
        stack.poll();
        assert!(stack.flows.is_empty(), "the abandoned flow was retired");
        assert!(!stack.ports.contains(&port), "its local port was released");
    }

    /// A connect the destination never answers is retired by its timeout.
    #[test]
    fn an_unanswered_connect_is_retired_by_its_timeout() {
        let (_app, proxy) = loopback().expect("pair");
        let (to_tunnel, _packets) = std::sync::mpsc::channel();
        let mut stack =
            ClientStack::new(&device(&["10.0.0.2"], true), to_tunnel, 0, TUNNEL_FRAGMENT);
        let (ready, _wait) = std::sync::mpsc::sync_channel(1);
        stack
            .connect(ClientFlow {
                client: proxy,
                destinations: vec!["192.0.2.1:80".parse().expect("destination")],
                prefix: Vec::new(),
                lease: None,
                ready: Some(ready),
                cancelled: None,
            })
            .expect("connect");
        stack.poll();
        assert_eq!(stack.flows.len(), 1);
        let port = stack.flows[0].local_port;
        let advance = crate::budgets::dial() + Duration::from_millis(1);
        stack.started = stack
            .started
            .checked_sub(advance)
            .expect("the simulated dial timeout fits before the stack origin");
        stack.poll();
        assert!(stack.flows.is_empty(), "the unanswered connect timed out");
        assert!(!stack.ports.contains(&port), "its local port was released");
    }

    /// A connected flow drops the dial timeout that bounds only its handshake.
    #[test]
    fn an_established_flow_clears_the_dial_timeout() {
        let (stack, _packets, _app) = established_client();
        let socket = stack.sockets.get::<TcpSocket>(stack.flows[0].handle);
        assert!(
            socket.timeout().is_none(),
            "the dial timeout survived establishment"
        );
    }

    /// An upload is read straight into the socket's transmit ring: the reader
    /// sees that ring's slice, not a caller buffer.
    #[test]
    fn an_upload_writes_into_the_socket_transmit_ring() {
        let (mut stack, _packets, _app) = established_client();
        let socket = stack.sockets.get_mut::<TcpSocket>(stack.flows[0].handle);
        let ring = socket.send(|data| (0, data.as_mut_ptr())).expect("a send");
        let mut probe = ProbeReader {
            bytes: b"straight".to_vec(),
            at: 0,
            seen: None,
        };
        match upload(socket, &mut probe, usize::MAX).expect("a direct upload") {
            Up::Wrote(n) => assert_eq!(n, b"straight".len()),
            _ => panic!("the direct upload wrote no bytes"),
        }
        assert_eq!(probe.seen, Some(ring), "the upload copied through a buffer");
    }

    /// A download is written straight out of the socket's receive ring: the
    /// writer sees that ring's slice, not a caller buffer.
    #[test]
    fn a_download_reads_from_the_socket_receive_ring() {
        let (mut stack, _packets, _app, syn) = established_client_with_syn();
        let client_port = u16::from_be_bytes([syn[20], syn[21]]);
        let client_sequence =
            u32::from_be_bytes(syn[24..28].try_into().expect("the client's sequence"));
        let packet = tcp_segment_data(
            [192, 0, 2, 1],
            80,
            [10, 0, 0, 2],
            client_port,
            0x1235,
            client_sequence + 1,
            b"straight",
        );
        stack.device.push(Buf::from(packet), 0);
        let now = stack.now();
        stack.iface.poll(now, &mut stack.device, &mut stack.sockets);
        let socket = stack.sockets.get_mut::<TcpSocket>(stack.flows[0].handle);
        let ring = socket
            .peek(usize::MAX)
            .expect("the download is buffered")
            .as_ptr()
            .cast_mut();
        let mut probe = ProbeWriter::default();
        match download(socket, &mut probe, &mut Vec::new()).expect("a direct download") {
            Down::Wrote(n) => assert_eq!(n, b"straight".len()),
            _ => panic!("the direct download wrote no bytes"),
        }
        assert_eq!(
            probe.seen,
            Some(ring),
            "the download copied through a buffer"
        );
    }

    /// A local stream that is full takes the ring's bytes into the spill, so the
    /// peer keeps its window instead of stalling on a closed one.
    #[test]
    fn a_stalled_download_spills_the_ring_instead_of_closing_the_window() {
        let (mut stack, _packets, _app, syn) = established_client_with_syn();
        let client_port = u16::from_be_bytes([syn[20], syn[21]]);
        let client_sequence =
            u32::from_be_bytes(syn[24..28].try_into().expect("the client's sequence"));
        let packet = tcp_segment_data(
            [192, 0, 2, 1],
            80,
            [10, 0, 0, 2],
            client_port,
            0x1235,
            client_sequence + 1,
            b"straight",
        );
        stack.device.push(Buf::from(packet), 0);
        let now = stack.now();
        stack.iface.poll(now, &mut stack.device, &mut stack.sockets);
        let socket = stack.sockets.get_mut::<TcpSocket>(stack.flows[0].handle);
        let mut spill = Vec::new();
        match download(socket, &mut FullWriter, &mut spill).expect("a stalled download") {
            Down::Staged(n) => assert_eq!(n, b"straight".len()),
            _ => panic!("the stalled download did not spill"),
        }
        assert_eq!(spill, b"straight");
        assert_eq!(socket.peek(1).expect("the ring is drained").len(), 0);
    }

    struct FullWriter;

    impl Write for FullWriter {
        fn write(&mut self, _bytes: &[u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::WouldBlock.into())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_ready_upload_keeps_the_stack_turning_until_it_is_drained() {
        let (mut stack, _packets, mut app) = established_client();
        app.set_nonblocking(true).expect("a nonblocking local peer");
        let chunk = [b'u'; 4096];
        let mut written = 0;
        loop {
            match app.write(&chunk) {
                Ok(0) => break,
                Ok(n) => written += n,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(error) => panic!("the local peer writes: {error}"),
            }
        }
        assert!(written > 0, "the local window holds an upload");
        let mut turns = 0;
        while stack.poll() {
            turns += 1;
            assert!(turns < 1024, "a ready upload drains");
        }
        assert!(turns > 0, "a ready upload kept the stack from parking");
        assert_eq!(
            stack
                .sockets
                .get::<TcpSocket>(stack.flows[0].handle)
                .send_queue(),
            written,
            "the stack read every byte the local peer wrote"
        );
    }

    /// A turn that reports progress still takes the packets the tunnel queued.
    #[test]
    fn a_turn_takes_the_tunnel_packets_even_when_a_flow_progresses() {
        let (_app, proxy) = loopback().expect("pair");
        let config = device(&["10.0.0.2"], true);
        let (to_tunnel, tunnel) = std::sync::mpsc::channel();
        let mut stack = ClientStack::new(&config, to_tunnel, 0, TUNNEL_FRAGMENT);
        stack
            .connect(ClientFlow {
                client: proxy,
                destinations: vec!["192.0.2.1:80".parse().expect("destination")],
                prefix: Vec::new(),
                lease: None,
                ready: None,
                cancelled: None,
            })
            .expect("connect");
        stack.poll();
        let syn = tunnel
            .recv_timeout(Duration::from_secs(5))
            .expect("the client's SYN");
        stack.device.push(Buf::from(syn_ack(&syn)), 0);
        stack.poll();
        assert_eq!(
            stack
                .sockets
                .get::<TcpSocket>(stack.flows[0].handle)
                .state(),
            State::Established,
            "the SYN-ACK establishes the flow"
        );
        while tunnel.try_recv().is_ok() {}

        let (packets_tx, packets) = std::sync::mpsc::channel();
        packets_tx
            .send(Packet {
                peer: [0u8; 32],
                bytes: Buf::from(echo_v4([10, 0, 0, 1], [10, 0, 0, 2], b"ping")),
                at: 0,
            })
            .expect("a queued echo");
        stack.flows[0].pending_up = vec![b'u'; 512];
        stack.flows[0].pending_up_at = 0;
        assert!(
            !client_turn(&mut stack, &packets, None),
            "a live tunnel keeps the client turning"
        );
        assert!(
            !stack.flows[0].up_pending(),
            "this turn's poll took the staged upload"
        );
        let mut answered = false;
        while let Ok(packet) = tunnel.try_recv() {
            answered |=
                packet.get(9) == Some(&PROTOCOL_ICMP) && packet.get(IPV4_HEADER) == Some(&0);
        }
        assert!(answered, "progress on a flow left the tunnel's echo unread");
    }

    #[test]
    fn a_direct_upload_never_builds_the_staging_buffer() {
        let (mut stack, packets, mut app) = established_client();

        app.write_all(b"hello").expect("write");
        let mut seen = false;
        for _ in 0..50 {
            stack.poll();
            while let Ok(packet) = packets.try_recv() {
                if packet
                    .windows(b"hello".len())
                    .any(|window| window == b"hello")
                {
                    seen = true;
                }
            }
            if seen {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(
            stack.flows[0].pending_up.capacity(),
            0,
            "an accepted upload is never copied into pending_up"
        );
        assert!(seen, "the accepted bytes leave on the tunnel");
    }

    #[test]
    fn a_datagram_address_is_written_in_stack_room_and_the_bytes_are_the_allocated_ones() {
        let source: IpAddr = "2001:db8::2".parse().unwrap();
        let destination: IpAddr = "2001:db8::7".parse().unwrap();
        let payload = b"addresses";
        let mut packet = Vec::with_capacity(IPV6_HEADER + 8 + payload.len());

        let ((), new) = ferrox_core::alloc_count::measure(|| {
            let mut source_room = [0u8; 16];
            let mut destination_room = [0u8; 16];
            let source_bytes = ip_bytes_into(source, &mut source_room);
            let destination_bytes = ip_bytes_into(destination, &mut destination_room);
            let datagram = UdpDatagram {
                source: source_bytes,
                destination: destination_bytes,
                source_port: 1234,
                destination_port: 53,
                payload,
            };
            assert!(udp_datagram(&datagram, &mut packet));
        });
        assert_eq!(new.allocs, 0, "the address build takes no heap: {new:?}");

        let mut reference = Vec::with_capacity(IPV6_HEADER + 8 + payload.len());
        let ((), old) = ferrox_core::alloc_count::measure(|| {
            let source_bytes = ip_bytes(source);
            let destination_bytes = ip_bytes(destination);
            let datagram = UdpDatagram {
                source: &source_bytes,
                destination: &destination_bytes,
                source_port: 1234,
                destination_port: 53,
                payload,
            };
            assert!(udp_datagram(&datagram, &mut reference));
        });
        assert_eq!(
            old.allocs, 2,
            "the old build allocated each address: {old:?}"
        );
        assert_eq!(packet, reference, "the stack room writes the same packet");
    }

    /// `dns_mode: hijack` on the smoltcp stack: a port-53 datagram's lane dials the resolver (directly or through its SOCKS header), while its lane key keeps the asked address so the answer is rendered from it, and two asked servers keep two lanes.
    #[test]
    fn a_hijacked_datagram_dials_the_resolver_and_keeps_the_asked_address_per_lane() {
        let config = DeviceConfig {
            secret: [0u8; 32],
            addresses: vec!["10.0.0.1".parse().unwrap()],
            peers: Vec::new(),
            mtu: 1420,
            reserved: [0u8; 3],
            is_client: Some(false),
            no_kernel_tun: true,
            large_segments: false,
            dns: Vec::new(),
        };
        let (to_tunnel, _replies) = std::sync::mpsc::channel();
        let out = Outbound::Freedom(Arc::new(crate::proxy::FreedomOut::default()));
        let mut stack = ServerStack::new(&config, to_tunnel, out, 0)
            .with_dns_hijacks(Some("127.0.0.1".parse().unwrap()), None);
        let source: SocketAddr = "10.0.0.2:1234".parse().unwrap();
        for asked in ["203.0.113.7", "203.0.113.8"] {
            let mut inner = Vec::new();
            assert!(udp_datagram(
                &UdpDatagram {
                    source: &[10, 0, 0, 2],
                    destination: asked
                        .parse::<std::net::Ipv4Addr>()
                        .unwrap()
                        .octets()
                        .as_slice(),
                    source_port: source.port(),
                    destination_port: 53,
                    payload: b"query",
                },
                &mut inner,
            ));
            stack.receive(Packet {
                peer: [0x11; 32],
                bytes: Buf::from(inner),
                at: 0,
            });
        }
        assert_eq!(stack.udp.len(), 2, "each asked server keeps its own lane");
        let resolver: SocketAddr = "127.0.0.1:53".parse().expect("resolver");
        for ((_, _, asked), lane) in &stack.udp {
            assert_eq!(asked.port(), 53);
            assert_ne!(asked.ip(), "127.0.0.1".parse::<IpAddr>().unwrap());
            match &lane.uplink {
                UdpUplink::Direct { socket, .. } => {
                    assert_eq!(socket.peer_addr().expect("peer"), resolver);
                }
                UdpUplink::Socket(_) => {
                    let (dial, _) =
                        crate::proxy::parse_socks_udp(&lane.head).expect("socks header");
                    assert_eq!(dial, resolver);
                }
                UdpUplink::Lane(_) => panic!("expected a direct or relayed lane"),
            }
        }
        let asked: Vec<_> = stack.udp.keys().map(|(_, _, target)| target.ip()).collect();
        assert!(asked.contains(&"203.0.113.7".parse().unwrap()));
        assert!(asked.contains(&"203.0.113.8".parse().unwrap()));
    }

    /// The stream half of `dns_mode: hijack` on this stack: `handoff` dials `hijack`, which moves only a port-53 destination to the resolver and leaves every other port where it was.
    #[test]
    fn a_hijacked_stream_dial_moves_only_a_port_53_destination() {
        let config = DeviceConfig {
            secret: [0u8; 32],
            addresses: vec!["10.0.0.1".parse().unwrap()],
            peers: Vec::new(),
            mtu: 1420,
            reserved: [0u8; 3],
            is_client: Some(false),
            no_kernel_tun: true,
            large_segments: false,
            dns: Vec::new(),
        };
        let (to_tunnel, _replies) = std::sync::mpsc::channel();
        let out = Outbound::Freedom(Arc::new(crate::proxy::FreedomOut::default()));
        let stack = ServerStack::new(&config, to_tunnel, out, 0)
            .with_dns_hijacks(Some("127.0.0.1".parse().unwrap()), None);
        assert_eq!(
            stack.hijack("203.0.113.7:53".parse().expect("asked")),
            "127.0.0.1:53".parse().expect("resolver")
        );
        assert_eq!(
            stack.hijack("203.0.113.7:443".parse().expect("asked")),
            "203.0.113.7:443".parse().expect("asked")
        );
    }

    /// A single-family hijack config still hijacks the other family's port-53 flows (the pre-per-family behaviour): leaving them unhijacked would send them to the device's real resolver past `dns_mode: hijack`. With both families configured each query takes its own family's resolver.
    #[test]
    fn a_single_family_hijack_resolver_applies_to_both_families() {
        let config = DeviceConfig {
            secret: [0u8; 32],
            addresses: vec!["10.0.0.1".parse().unwrap()],
            peers: Vec::new(),
            mtu: 1420,
            reserved: [0u8; 3],
            is_client: Some(false),
            no_kernel_tun: true,
            large_segments: false,
            dns: Vec::new(),
        };
        let (to_tunnel, _replies) = std::sync::mpsc::channel();
        let out = Outbound::Freedom(Arc::new(crate::proxy::FreedomOut::default()));
        let v4_stack = ServerStack::new(&config, to_tunnel.clone(), out.clone(), 0)
            .with_dns_hijacks(Some("203.0.113.53".parse().unwrap()), None);
        assert_eq!(
            v4_stack.hijack("192.0.2.8:53".parse().expect("asked")),
            "203.0.113.53:53".parse().expect("resolver")
        );
        assert_eq!(
            v4_stack.hijack("[2001:db8::53]:53".parse().expect("asked")),
            "203.0.113.53:53".parse().expect("resolver"),
            "a v6 query is hijacked to the only configured resolver, never leaked past hijack mode"
        );
        let v6_stack = ServerStack::new(&config, to_tunnel.clone(), out.clone(), 0)
            .with_dns_hijacks(None, Some("2001:db8::54".parse().unwrap()));
        assert_eq!(
            v6_stack.hijack("192.0.2.8:53".parse().expect("asked")),
            "[2001:db8::54]:53".parse().expect("resolver"),
            "a v4 query is hijacked to the only configured resolver"
        );
        assert_eq!(
            v6_stack.hijack("[2001:db8::53]:53".parse().expect("asked")),
            "[2001:db8::54]:53".parse().expect("resolver")
        );
        let both = ServerStack::new(&config, to_tunnel, out, 0).with_dns_hijacks(
            Some("203.0.113.53".parse().unwrap()),
            Some("2001:db8::54".parse().unwrap()),
        );
        assert_eq!(
            both.hijack("[2001:db8::53]:53".parse().expect("asked")),
            "[2001:db8::54]:53".parse().expect("resolver"),
            "with both configured, each family takes its own resolver"
        );
        assert_eq!(
            both.hijack("192.0.2.8:53".parse().expect("asked")),
            "203.0.113.53:53".parse().expect("resolver")
        );
    }

    /// A server datagram lane carries its payload through the freedom outbound.
    #[test]
    fn a_server_datagram_lane_echoes_through_freedom() {
        let echo = UdpSocket::bind("127.0.0.1:0").expect("echo");
        let target = echo.local_addr().expect("address");
        std::thread::spawn(move || {
            let mut buf = [0u8; 1500];
            if let Ok((n, from)) = echo.recv_from(&mut buf) {
                let _ = echo.send_to(&buf[..n], from);
            }
        });
        let (to_tunnel, replies) = std::sync::mpsc::channel();
        let root = crate::json::parse(
            r#"{"outbounds":[{"protocol":"freedom","settings":{"finalRules":[{"action":"allow"}]}}]}"#,
        )
        .expect("a freedom outbound");
        let freedom = crate::proxy::find_freedom_outbound(&root)
            .expect("the outbound reads")
            .expect("a freedom outbound");
        let out = Outbound::Freedom(Arc::new(freedom));
        let source: SocketAddr = "10.0.0.2:1234".parse().unwrap();
        let started = StdInstant::now()
            .checked_sub(Duration::from_secs(1))
            .expect("instant");
        let last_used = Arc::new(AtomicU64::new(0));
        let (uplink, stop, _) = server_udp(
            ([0x11; 32], source, target),
            target,
            started,
            &last_used,
            &out,
            &to_tunnel,
            0,
        )
        .expect("lane");
        let UdpUplink::Direct { socket, .. } = &uplink else {
            panic!("an allow-only freedom lane dials its destination directly");
        };
        socket.send(b"hi").expect("send");
        let packet = replies.recv_timeout(Duration::from_secs(5)).expect("reply");
        assert!(
            last_used.load(Ordering::Relaxed) > 0,
            "a reply refreshes the lane's activity"
        );
        let datagram = udp_from_packet(&packet).expect("inner datagram");
        assert_eq!(datagram.payload, b"hi");
        assert_eq!(datagram.source, ip_bytes(target.ip()));
        assert_eq!(datagram.source_port, target.port());
        assert_eq!(datagram.destination, ip_bytes(source.ip()));
        assert_eq!(datagram.destination_port, source.port());
        stop.store(true, Ordering::Relaxed);
    }

    /// A server datagram reuses the per-lane frame head across a drain.
    #[test]
    fn a_server_stack_datagram_reuses_its_frame_head() {
        crate::budgets::clear();
        let echo = UdpSocket::bind("127.0.0.1:0").expect("echo");
        let target = echo.local_addr().expect("address");
        std::thread::spawn(move || {
            let mut buf = [0u8; 1500];
            while let Ok((n, from)) = echo.recv_from(&mut buf) {
                let _ = echo.send_to(&buf[..n], from);
            }
        });
        let config = DeviceConfig {
            secret: [0u8; 32],
            addresses: vec!["10.0.0.1".parse().unwrap()],
            peers: Vec::new(),
            mtu: 1420,
            reserved: [0u8; 3],
            is_client: Some(false),
            no_kernel_tun: true,
            large_segments: false,
            dns: Vec::new(),
        };
        let (to_tunnel, replies) = std::sync::mpsc::channel();
        let root = crate::json::parse(
            r#"{"outbounds":[{"protocol":"freedom","settings":{"noises":[{"type":"str","packet":"x","applyTo":"ipv6"}]}}]}"#,
        )
        .expect("a freedom outbound");
        let freedom = crate::proxy::find_freedom_outbound(&root)
            .expect("the outbound reads")
            .expect("a freedom outbound");
        let out = Outbound::Freedom(Arc::new(freedom));
        let mut stack = ServerStack::new(&config, to_tunnel.clone(), out, 0);
        let source: SocketAddr = "10.0.0.2:1234".parse().unwrap();
        let send = |stack: &mut ServerStack, payload: &[u8]| {
            let mut inner = Vec::new();
            assert!(udp_datagram(
                &UdpDatagram {
                    source: &[10, 0, 0, 2],
                    destination: &[127, 0, 0, 1],
                    source_port: source.port(),
                    destination_port: target.port(),
                    payload,
                },
                &mut inner,
            ));
            let parsed = udp_from_packet(&inner).expect("inner datagram");
            let base = inner.as_ptr() as usize;
            let end = base + inner.len();
            let parsed_payload = parsed.payload.as_ptr() as usize;
            assert!((base..end).contains(&parsed_payload));
            LAST_SERVER_DATAGRAM.with(|sent| sent.set(None));
            stack.receive(Packet {
                peer: [0x11; 32],
                bytes: Buf::from(inner),
                at: 0,
            });
            let (head, sent) = LAST_SERVER_DATAGRAM
                .with(std::cell::Cell::get)
                .expect("the server datagram sent");
            let lane = stack.udp.values().next().expect("lane");
            assert_eq!(
                head,
                lane.head.as_ptr() as usize,
                "the head is the lane buffer"
            );
            assert_eq!(
                sent, parsed_payload,
                "the second iovec is the parsed payload, not a frame copy"
            );
            let packet = replies.recv_timeout(Duration::from_secs(5)).expect("reply");
            let datagram = udp_from_packet(&packet).expect("inner datagram");
            assert_eq!(datagram.payload, payload);
        };
        send(&mut stack, b"hi");
        let lane = stack.udp.values().next().expect("lane");
        assert!(
            matches!(&lane.uplink, UdpUplink::Socket(_)),
            "noise keeps the relay lane"
        );
        let first_head = lane.head.as_ptr();
        let first = lane.head.capacity();
        assert!(first > 0, "the head is built once");
        send(&mut stack, b"again");
        let lane = stack.udp.values().next().expect("lane");
        assert_eq!(
            lane.head.as_ptr(),
            first_head,
            "the head allocation does not move"
        );
        assert_eq!(
            lane.head.capacity(),
            first,
            "the head buffer does not grow per datagram"
        );
        crate::budgets::clear();
    }

    #[test]
    fn a_server_datagram_lane_is_reclaimed_when_idle() {
        crate::budgets::apply(&crate::config::Budgets {
            udp_idle: Some(Duration::from_millis(100)),
            ..Default::default()
        });
        let config = DeviceConfig {
            secret: [0u8; 32],
            addresses: vec!["10.0.0.1".parse().unwrap()],
            peers: Vec::new(),
            mtu: 1420,
            reserved: [0u8; 3],
            is_client: Some(false),
            no_kernel_tun: true,
            large_segments: false,
            dns: Vec::new(),
        };
        let (to_tunnel, _) = std::sync::mpsc::channel();
        let out = Outbound::Freedom(Arc::new(crate::proxy::FreedomOut::default()));
        let mut stack = ServerStack::new(&config, to_tunnel.clone(), out.clone(), 0);
        let source: SocketAddr = "10.0.0.2:1234".parse().unwrap();
        let target: SocketAddr = "192.0.2.1:7".parse().unwrap();
        let key = ([0x11; 32], source, target);
        let started = StdInstant::now()
            .checked_sub(Duration::from_secs(1))
            .expect("instant");
        stack.started = started;
        let last_used = Arc::new(AtomicU64::new(0));
        let (uplink, stop, dead) =
            server_udp(key, target, started, &last_used, &out, &to_tunnel, 0).expect("lane");
        stack.udp.insert(
            key,
            UdpLane {
                uplink,
                head: Vec::new(),
                stop: Arc::clone(&stop),
                last_used,
                dead,
            },
        );
        stack.poll();
        assert!(stack.udp.is_empty(), "an idle lane leaves the table");
        assert!(stop.load(Ordering::Relaxed), "its reader is told to stop");
        crate::budgets::clear();
    }

    #[test]
    fn a_devices_udp_idle_overrides_the_tree_budget_for_server_lanes() {
        crate::budgets::apply(&crate::config::Budgets {
            udp_idle: Some(Duration::from_secs(30)),
            ..Default::default()
        });
        let config = DeviceConfig {
            secret: [0u8; 32],
            addresses: vec!["10.0.0.1".parse().unwrap()],
            peers: Vec::new(),
            mtu: 1420,
            reserved: [0u8; 3],
            is_client: Some(false),
            no_kernel_tun: true,
            large_segments: false,
            dns: Vec::new(),
        };
        let (to_tunnel, _) = std::sync::mpsc::channel();
        let out = Outbound::Freedom(Arc::new(crate::proxy::FreedomOut::default()));
        let mut stack = ServerStack::new(&config, to_tunnel.clone(), out.clone(), 0)
            .with_udp_idle(Some(Duration::from_millis(100)));
        let source: SocketAddr = "10.0.0.2:1234".parse().unwrap();
        let target: SocketAddr = "192.0.2.1:7".parse().unwrap();
        let key = ([0x11; 32], source, target);
        let started = StdInstant::now()
            .checked_sub(Duration::from_secs(1))
            .expect("instant");
        stack.started = started;
        let last_used = Arc::new(AtomicU64::new(0));
        let (uplink, stop, dead) =
            server_udp(key, target, started, &last_used, &out, &to_tunnel, 0).expect("lane");
        stack.udp.insert(
            key,
            UdpLane {
                uplink,
                head: Vec::new(),
                stop: Arc::clone(&stop),
                last_used,
                dead,
            },
        );
        stack.poll();
        assert!(
            stack.udp.is_empty(),
            "the device's idle budget reaps the lane"
        );
        assert!(stop.load(Ordering::Relaxed), "its reader is told to stop");
        crate::budgets::clear();
    }

    /// A lane whose relay thread died at dial time is reaped on the next poll even though client traffic just refreshed it — the tuple must not blackhole until the idle budget lapses.
    #[test]
    fn a_lane_whose_relay_thread_died_is_reaped_despite_fresh_activity() {
        let closed_port = {
            let listener =
                std::net::TcpListener::bind("127.0.0.1:0").expect("binds a port to close");
            listener.local_addr().expect("addr").port()
        };
        let config = DeviceConfig {
            secret: [0u8; 32],
            addresses: vec!["10.0.0.1".parse().unwrap()],
            peers: Vec::new(),
            mtu: 1420,
            reserved: [0u8; 3],
            is_client: Some(false),
            no_kernel_tun: true,
            large_segments: false,
            dns: Vec::new(),
        };
        let (to_tunnel, _) = std::sync::mpsc::channel();
        let out = Outbound::Socks(crate::proxy::SocksOut::new(
            "127.0.0.1",
            closed_port,
            "",
            "",
            crate::socks::Version::V5,
        ));
        let mut stack = ServerStack::new(&config, to_tunnel.clone(), out.clone(), 0);
        let source: SocketAddr = "10.0.0.2:1234".parse().unwrap();
        let target: SocketAddr = "192.0.2.1:7".parse().unwrap();
        let key = ([0x11; 32], source, target);
        let started = StdInstant::now()
            .checked_sub(Duration::from_secs(1))
            .expect("instant");
        stack.started = started;
        let last_used = Arc::new(AtomicU64::new(elapsed_ms(started)));
        let (uplink, stop, dead) =
            server_udp(key, target, started, &last_used, &out, &to_tunnel, 0).expect("lane");
        stack.udp.insert(
            key,
            UdpLane {
                uplink,
                head: Vec::new(),
                stop: Arc::clone(&stop),
                last_used,
                dead: Arc::clone(&dead),
            },
        );
        let deadline = StdInstant::now() + Duration::from_secs(10);
        while !dead.load(Ordering::Relaxed) {
            assert!(
                StdInstant::now() < deadline,
                "the relay thread dies on the dead dial"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        stack.poll();
        assert!(
            stack.udp.is_empty(),
            "a dead lane leaves the table on the next poll despite fresh activity"
        );
    }

    fn echo_v4(source: [u8; 4], destination: [u8; 4], payload: &[u8]) -> Vec<u8> {
        let length = IPV4_HEADER + 8 + payload.len();
        let mut packet = vec![0u8; length];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&(length as u16).to_be_bytes());
        packet[8] = 64;
        packet[9] = PROTOCOL_ICMP;
        packet[12..16].copy_from_slice(&source);
        packet[16..20].copy_from_slice(&destination);
        packet[IPV4_HEADER] = 8;
        packet[IPV4_HEADER + 8..].copy_from_slice(payload);
        let sum = checksum(&packet[IPV4_HEADER..]);
        packet[IPV4_HEADER + 2..IPV4_HEADER + 4].copy_from_slice(&sum.to_be_bytes());
        packet
    }

    fn echo_v6(source: [u8; 16], destination: [u8; 16], payload: &[u8]) -> Vec<u8> {
        let length = 8 + payload.len();
        let mut packet = vec![0u8; IPV6_HEADER + length];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&(length as u16).to_be_bytes());
        packet[6] = PROTOCOL_ICMPV6;
        packet[7] = 64;
        packet[8..24].copy_from_slice(&source);
        packet[24..40].copy_from_slice(&destination);
        packet[IPV6_HEADER] = 128;
        packet[IPV6_HEADER + 8..].copy_from_slice(payload);
        let mut covered = Vec::with_capacity(40 + 8 + payload.len());
        covered.extend_from_slice(&source);
        covered.extend_from_slice(&destination);
        covered.extend_from_slice(&((8 + payload.len()) as u32).to_be_bytes());
        covered.extend_from_slice(&[0, 0, 0, PROTOCOL_ICMPV6]);
        covered.extend_from_slice(&packet[IPV6_HEADER..]);
        let sum = checksum(&covered);
        packet[IPV6_HEADER + 2..IPV6_HEADER + 4].copy_from_slice(&sum.to_be_bytes());
        packet
    }

    fn device(addresses: &[&str], is_client: bool) -> DeviceConfig {
        DeviceConfig {
            secret: [0u8; 32],
            addresses: addresses
                .iter()
                .map(|address| address.parse().unwrap())
                .collect(),
            peers: Vec::new(),
            mtu: 1420,
            reserved: [0u8; 3],
            is_client: Some(is_client),
            no_kernel_tun: true,
            large_segments: false,
            dns: Vec::new(),
        }
    }

    #[test]
    fn an_ikev2_client_tx_buffer_holds_the_largest_esp_trailer() {
        let config = device(&["10.0.0.2"], true);
        let (to_tunnel, _packets) = std::sync::mpsc::channel();
        let mut stack = ClientStack::new(&config, to_tunnel, 24, TUNNEL_FRAGMENT);
        let len = 1380;
        stack
            .device
            .transmit(Instant::from_millis(0))
            .expect("a transmit token")
            .consume(len, |_| {});
        let packet = stack.device.tx.pop_front().expect("one packet");
        assert_eq!(packet.len(), 24 + len);
        assert!(
            packet.capacity() >= packet.len() + 15 + 2 + 32,
            "AES-CBC with the longest ICV seals in place"
        );
    }

    #[test]
    fn only_a_plain_unblocked_freedom_dials_a_datagram_directly() {
        let target: SocketAddr = "192.0.2.1:53".parse().unwrap();
        let direct = |settings: &str| {
            let text =
                format!(r#"{{"outbounds":[{{"protocol":"freedom","settings":{settings}}}]}}"#);
            let root = crate::json::parse(&text).expect("json");
            let freedom = crate::proxy::find_freedom_outbound(&root)
                .expect("the outbound reads")
                .expect("a freedom outbound");
            freedom.direct_udp_target(target)
        };
        assert_eq!(direct("{}"), Some(target));
        assert_eq!(
            direct(r#"{"finalRules":[{"action":"allow"}]}"#),
            Some(target)
        );
        assert_eq!(
            direct(r#"{"finalRules":[{"action":"block","port":"7"}]}"#),
            Some(target)
        );
        assert_eq!(direct(r#"{"redirect":"127.0.0.1:9"}"#), None);
        assert_eq!(direct(r#"{"domainStrategy":"useIP"}"#), None);
        assert_eq!(direct(r#"{"proxyProtocol":1}"#), None);
        assert_eq!(
            direct(
                r#"{"fragment":{"packets":"tlshello","length":"10-20","interval":"1-2","maxSplit":4}}"#
            ),
            None
        );
        assert_eq!(
            direct(r#"{"noises":[{"type":"str","packet":"x","applyTo":"ipv6"}]}"#),
            None
        );
        assert_eq!(
            direct(r#"{"finalRules":[{"action":"block","port":"53"}]}"#),
            None
        );
    }

    #[test]
    fn a_direct_datagram_lane_reader_exits_and_drop_stops_its_shim() {
        crate::budgets::clear();
        let echo = UdpSocket::bind("127.0.0.1:0").expect("echo");
        let target = echo.local_addr().expect("target");
        let echo_thread = std::thread::spawn(move || {
            let mut buf = [0u8; 64];
            let (n, from) = echo.recv_from(&mut buf).expect("recv");
            echo.send_to(&buf[..n], from).expect("send");
        });
        let root = crate::json::parse(
            r#"{"outbounds":[{"protocol":"freedom","settings":{"finalRules":[{"action":"allow"}]}}]}"#,
        )
        .expect("json");
        let freedom = crate::proxy::find_freedom_outbound(&root)
            .expect("the outbound reads")
            .expect("a freedom outbound");
        let out = Outbound::Freedom(Arc::new(freedom));
        let (to_tunnel, replies) = std::sync::mpsc::channel();
        let source: SocketAddr = "10.0.0.2:1234".parse().unwrap();
        let started = StdInstant::now();
        let last_used = Arc::new(AtomicU64::new(0));
        let (uplink, stop, dead) = server_udp(
            ([0x11; 32], source, target),
            target,
            started,
            &last_used,
            &out,
            &to_tunnel,
            0,
        )
        .expect("lane");
        let UdpUplink::Direct {
            socket,
            stop: tagged,
        } = &uplink
        else {
            panic!("plain freedom dials directly");
        };
        assert!(tagged.is_none(), "no proxy shim for plain freedom");
        socket.send(b"hi").expect("send");
        let packet = replies.recv_timeout(Duration::from_secs(5)).expect("reply");
        let datagram = udp_from_packet(&packet).expect("inner datagram");
        assert_eq!(datagram.payload, b"hi");
        echo_thread.join().expect("echo thread");
        stop.store(true, Ordering::Relaxed);
        let deadline = StdInstant::now() + Duration::from_secs(5);
        while !dead.load(Ordering::Relaxed) {
            assert!(StdInstant::now() < deadline, "the reader exits on stop");
            std::thread::sleep(Duration::from_millis(1));
        }
        drop(uplink);

        let tagged = Arc::new(AtomicBool::new(false));
        let lane_stop = Arc::new(AtomicBool::new(false));
        let socket = UdpSocket::bind("127.0.0.1:0").expect("socket");
        let lane = UdpLane {
            uplink: UdpUplink::Direct {
                socket,
                stop: Some(Arc::clone(&tagged)),
            },
            head: Vec::new(),
            stop: Arc::clone(&lane_stop),
            last_used: Arc::new(AtomicU64::new(0)),
            dead: Arc::new(AtomicBool::new(false)),
        };
        drop(lane);
        assert!(lane_stop.load(Ordering::Relaxed));
        assert!(
            tagged.load(Ordering::Relaxed),
            "dropping the lane stops the tagged shim"
        );
        crate::budgets::clear();
    }

    /// The interface holds eight addresses, so a config that names more than one per family keeps them instead of losing the tail to a refused slot.
    #[test]
    fn every_configured_address_reaches_the_userspace_interface() {
        let config = device(&["10.0.0.1", "10.0.0.2", "fd00::1", "fd00::2"], true);
        let (to_tunnel, packets) = std::sync::mpsc::channel();
        let stack = ClientStack::new(&config, to_tunnel, 0, TUNNEL_FRAGMENT);
        let mut found = stack
            .iface
            .ip_addrs()
            .iter()
            .map(IpCidr::address)
            .collect::<Vec<_>>();
        found.sort_by_key(std::string::ToString::to_string);
        let mut wanted = config
            .addresses
            .iter()
            .map(|address| IpAddress::from(*address))
            .collect::<Vec<_>>();
        wanted.sort_by_key(std::string::ToString::to_string);
        assert_eq!(
            found, wanted,
            "every configured address is on the interface"
        );
        drop(packets);
    }

    /// An echo to the client's own address is answered on the tunnel.
    #[test]
    fn an_echo_to_the_devices_own_address_is_answered_on_the_tunnel() {
        let (to_tunnel, replies) = std::sync::mpsc::channel();
        let stack = ClientStack::new(
            &device(&["10.0.0.2", "fd00::2"], true),
            to_tunnel,
            WG_HEADER_SIZE,
            1420,
        );

        assert!(stack.answer_echo(&echo_v4([10, 0, 0, 1], [10, 0, 0, 2], b"ping")));
        let reply = replies.try_recv().expect("a v4 reply");
        assert!(reply[..WG_HEADER_SIZE].iter().all(|&byte| byte == 0));
        assert_eq!(reply[WG_HEADER_SIZE], 0x45);
        assert_eq!(
            &reply[WG_HEADER_SIZE + 12..WG_HEADER_SIZE + 16],
            &[10, 0, 0, 2],
            "source is this device"
        );
        assert_eq!(
            &reply[WG_HEADER_SIZE + 16..WG_HEADER_SIZE + 20],
            &[10, 0, 0, 1],
            "target is the pinger"
        );
        assert_eq!(reply[WG_HEADER_SIZE + IPV4_HEADER], 0, "an echo reply");
        assert_eq!(&reply[WG_HEADER_SIZE + IPV4_HEADER + 8..], b"ping");

        assert!(stack.answer_echo(&echo_v6(
            [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
            b"ping",
        )));
        let reply = replies.try_recv().expect("a v6 reply");
        assert!(reply[..WG_HEADER_SIZE].iter().all(|&byte| byte == 0));
        assert_eq!(reply[WG_HEADER_SIZE], 0x60);
        assert_eq!(reply[WG_HEADER_SIZE + IPV6_HEADER], 129, "an echo reply");
        assert_eq!(
            &reply[WG_HEADER_SIZE + IPV6_HEADER + 8..],
            b"ping",
            "the message comes back"
        );

        assert!(
            !stack.answer_echo(&echo_v4([10, 0, 0, 1], [10, 0, 0, 9], b"ping")),
            "not this device's address"
        );
        assert!(replies.try_recv().is_err(), "and no reply was sent");
    }

    /// A bare redirect to a registered loopback lane carries bytes in-process, with no socket.
    #[test]
    fn a_plain_redirect_reaches_a_registered_lane_without_a_socket() {
        let (to_tunnel, replies) = std::sync::mpsc::channel();
        let lane: SocketAddr = "127.0.0.2:40001".parse().unwrap();
        let (to_inner, to_inner_rx) = std::sync::mpsc::sync_channel(8);
        let (from_inner, from_inner_rx) = std::sync::mpsc::sync_channel(8);
        crate::wg::register_inbound_lane(lane, to_inner, from_inner_rx);

        let root = crate::json::parse(&format!(
            r#"{{"outbounds":[{{"protocol":"freedom","settings":{{"redirect":"{lane}"}}}}]}}"#
        ))
        .expect("a freedom outbound");
        let freedom = crate::proxy::find_freedom_outbound(&root)
            .expect("the outbound reads")
            .expect("a freedom outbound");
        let out = Outbound::Freedom(Arc::new(freedom));

        let source: SocketAddr = "10.0.0.2:1234".parse().unwrap();
        let started = StdInstant::now();
        let last_used = Arc::new(AtomicU64::new(0));
        let (uplink, stop, _) = server_udp(
            ([0x11; 32], source, lane),
            lane,
            started,
            &last_used,
            &out,
            &to_tunnel,
            0,
        )
        .expect("lane");
        let UdpUplink::Lane(to_inner) = &uplink else {
            panic!("the redirect resolved to a socket, not an in-process lane");
        };

        to_inner.try_send((source, b"ping".to_vec())).expect("send");
        assert_eq!(
            to_inner_rx
                .recv_timeout(Duration::from_secs(5))
                .expect("the inner stack sees the raw payload, with its endpoint"),
            (source, b"ping".to_vec())
        );

        from_inner.send((source, b"pong".to_vec())).expect("reply");
        let packet = replies.recv_timeout(Duration::from_secs(5)).expect("reply");
        let datagram = udp_from_packet(&packet).expect("inner datagram");
        assert_eq!(datagram.payload, b"pong");
        assert_eq!(datagram.source, ip_bytes(lane.ip()));
        assert_eq!(datagram.source_port, lane.port());
        assert_eq!(datagram.destination, ip_bytes(source.ip()));
        assert_eq!(datagram.destination_port, source.port());
        stop.store(true, Ordering::Relaxed);
    }

    /// One registered lane serves every peer: the first takes the reader, later ones re-clone the
    /// sender, and a reply is routed by the peer it names rather than the peer that opened it.
    #[test]
    fn a_shared_lane_routes_each_peers_reply() {
        let (to_tunnel, replies) = std::sync::mpsc::channel();
        let lane: SocketAddr = "127.0.0.2:40002".parse().unwrap();
        let (to_inner, to_inner_rx) = std::sync::mpsc::sync_channel(8);
        let (from_inner, from_inner_rx) = std::sync::mpsc::sync_channel(8);
        crate::wg::register_inbound_lane(lane, to_inner, from_inner_rx);

        let root = crate::json::parse(&format!(
            r#"{{"outbounds":[{{"protocol":"freedom","settings":{{"redirect":"{lane}"}}}}]}}"#
        ))
        .expect("a freedom outbound");
        let freedom = crate::proxy::find_freedom_outbound(&root)
            .expect("the outbound reads")
            .expect("a freedom outbound");
        let out = Outbound::Freedom(Arc::new(freedom));

        let a: SocketAddr = "10.0.0.2:1000".parse().unwrap();
        let b: SocketAddr = "10.0.0.3:2000".parse().unwrap();
        let started = StdInstant::now();
        let used_a = Arc::new(AtomicU64::new(0));
        let used_b = Arc::new(AtomicU64::new(0));
        let (up_a, _, _) = server_udp(
            ([0x11; 32], a, lane),
            lane,
            started,
            &used_a,
            &out,
            &to_tunnel,
            0,
        )
        .expect("lane a");
        let (up_b, _, _) = server_udp(
            ([0x22; 32], b, lane),
            lane,
            started,
            &used_b,
            &out,
            &to_tunnel,
            0,
        )
        .expect("lane b");
        let UdpUplink::Lane(tx_a) = &up_a else {
            panic!("peer a is not on a lane");
        };
        let UdpUplink::Lane(tx_b) = &up_b else {
            panic!("peer b is not on a lane");
        };

        tx_a.try_send((a, b"A".to_vec())).expect("a sends");
        tx_b.try_send((b, b"B".to_vec())).expect("b sends");
        let mut seen = vec![
            to_inner_rx
                .recv_timeout(Duration::from_secs(5))
                .expect("a reaches the inner"),
            to_inner_rx
                .recv_timeout(Duration::from_secs(5))
                .expect("b reaches the inner"),
        ];
        seen.sort();
        assert_eq!(seen, vec![(a, b"A".to_vec()), (b, b"B".to_vec())]);

        from_inner.send((b, b"rb".to_vec())).expect("reply b");
        from_inner.send((a, b"ra".to_vec())).expect("reply a");
        for _ in 0..2 {
            let packet = replies
                .recv_timeout(Duration::from_secs(5))
                .expect("a reply");
            let datagram = udp_from_packet(&packet).expect("datagram");
            match datagram.destination_port {
                2000 => {
                    assert_eq!(datagram.destination, ip_bytes(b.ip()));
                    assert_eq!(datagram.payload, b"rb");
                }
                1000 => {
                    assert_eq!(datagram.destination, ip_bytes(a.ip()));
                    assert_eq!(datagram.payload, b"ra");
                }
                other => panic!("unexpected reply to port {other}"),
            }
            assert_eq!(datagram.source, ip_bytes(lane.ip()));
            assert_eq!(datagram.source_port, lane.port());
        }
    }

    /// An echo to the server's own tunnel address is answered locally.
    #[test]
    fn a_server_answers_an_echo_to_its_own_address() {
        let (to_tunnel, replies) = std::sync::mpsc::channel();
        let out = Outbound::Freedom(Arc::new(crate::proxy::FreedomOut::default()));
        let mut stack = ServerStack::new(
            &device(&["10.13.0.1"], false),
            to_tunnel,
            out,
            WG_HEADER_SIZE,
        );

        stack.receive(Packet {
            peer: [0u8; 32],
            bytes: Buf::from(echo_v4([10, 13, 0, 2], [10, 13, 0, 1], b"ping")),
            at: 0,
        });
        let reply = replies.try_recv().expect("a reply");
        assert!(reply[..WG_HEADER_SIZE].iter().all(|&byte| byte == 0));
        assert_eq!(
            &reply[WG_HEADER_SIZE + 12..WG_HEADER_SIZE + 16],
            &[10, 13, 0, 1],
            "source is this server"
        );
        assert_eq!(
            &reply[WG_HEADER_SIZE + 16..WG_HEADER_SIZE + 20],
            &[10, 13, 0, 2],
            "target is the pinger"
        );
        assert_eq!(reply[WG_HEADER_SIZE + IPV4_HEADER], 0);

        stack.receive(Packet {
            peer: [0u8; 32],
            bytes: Buf::from(echo_v4([10, 13, 0, 2], [10, 13, 0, 9], b"ping")),
            at: 0,
        });
        assert!(replies.try_recv().is_err(), "an address it does not own");
    }

    /// A handed-off flow carries the device peer in its PROXY header.
    #[test]
    fn the_handoff_names_the_device_peer_in_the_proxy_header() {
        let sink = std::net::TcpListener::bind("127.0.0.1:0").expect("sink");
        let sink_port = sink.local_addr().expect("addr").port();
        let (header, received) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let (mut stream, _) = sink.accept().expect("accepts");
            let mut line = Vec::new();
            while line.len() < 1024 {
                let mut byte = [0u8; 1];
                if stream.read_exact(&mut byte).is_err() {
                    break;
                }
                line.push(byte[0]);
                if line.ends_with(b"\r\n") {
                    break;
                }
            }
            let _ = header.send(line);
        });

        let freedom = crate::json::parse(&format!(
            r#"{{"protocol":"freedom","tag":"f","settings":{{"redirect":"127.0.0.1:{sink_port}","proxyProtocol":1}}}}"#
        ))
        .expect("parses");
        let out = crate::proxy::build_outbound(&freedom, "f").expect("builds");
        let (to_tunnel, packets) = std::sync::mpsc::channel();
        let mut stack = ServerStack::new(&device(&["10.13.0.1"], false), to_tunnel, out, 0);
        let source = [10, 13, 0, 2];
        let destination = [192, 0, 2, 1];
        stack.receive(Packet {
            peer: [0u8; 32],
            bytes: Buf::from(tcp_segment(source, 1234, destination, 80, 1000, 0, 0x02)),
            at: 0,
        });
        stack.poll();
        let syn_ack = packets
            .recv_timeout(Duration::from_secs(5))
            .expect("the server's SYN-ACK");
        let ihl = usize::from(syn_ack[0] & 0x0f) * 4;
        let server_sequence = u32::from_be_bytes(
            syn_ack[ihl + 4..ihl + 8]
                .try_into()
                .expect("the server's sequence"),
        );
        stack.receive(Packet {
            peer: [0u8; 32],
            bytes: Buf::from(tcp_segment(
                source,
                1234,
                destination,
                80,
                1001,
                server_sequence + 1,
                0x10,
            )),
            at: 0,
        });
        stack.poll();

        let line = received
            .recv_timeout(Duration::from_secs(5))
            .expect("the proxy header reached the redirect");
        let fields: Vec<&[u8]> = line.split(|byte| *byte == b' ').collect();
        assert_eq!(fields.first(), Some(&b"PROXY".as_slice()), "{line:?}");
        assert_eq!(fields.get(1), Some(&b"TCP4".as_slice()), "{line:?}");
        assert_eq!(fields.get(2), Some(&b"10.13.0.2".as_slice()), "{line:?}");
        assert_eq!(fields.get(4), Some(&b"1234".as_slice()), "{line:?}");
    }

    /// A client that sends its last data and FIN before the handoff runs is in `CloseWait`, but
    /// its flow still has to reach the target.
    #[test]
    fn a_handoff_keeps_a_client_that_half_closed() {
        let sink = std::net::TcpListener::bind("127.0.0.1:0").expect("sink");
        let sink_port = sink.local_addr().expect("addr").port();
        let (header, received) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let (mut stream, _) = sink.accept().expect("accepts");
            let mut line = Vec::new();
            while line.len() < 1024 {
                let mut byte = [0u8; 1];
                if stream.read_exact(&mut byte).is_err() {
                    break;
                }
                line.push(byte[0]);
                if line.ends_with(b"\r\n") {
                    break;
                }
            }
            let _ = header.send(line);
        });

        let freedom = crate::json::parse(&format!(
            r#"{{"protocol":"freedom","tag":"f","settings":{{"redirect":"127.0.0.1:{sink_port}","proxyProtocol":1}}}}"#
        ))
        .expect("parses");
        let out = crate::proxy::build_outbound(&freedom, "f").expect("builds");
        let (to_tunnel, packets) = std::sync::mpsc::channel();
        let mut stack = ServerStack::new(&device(&["10.13.0.1"], false), to_tunnel, out, 0);
        let source = [10, 13, 0, 2];
        let destination = [192, 0, 2, 1];
        stack.receive(Packet {
            peer: [0u8; 32],
            bytes: Buf::from(tcp_segment(source, 1234, destination, 80, 1000, 0, 0x02)),
            at: 0,
        });
        stack.poll();
        let syn_ack = packets
            .recv_timeout(Duration::from_secs(5))
            .expect("the server's SYN-ACK");
        let ihl = usize::from(syn_ack[0] & 0x0f) * 4;
        let server_sequence = u32::from_be_bytes(
            syn_ack[ihl + 4..ihl + 8]
                .try_into()
                .expect("the server's sequence"),
        );
        stack.receive(Packet {
            peer: [0u8; 32],
            bytes: Buf::from(tcp_segment_data(
                source,
                1234,
                destination,
                80,
                1001,
                server_sequence + 1,
                b"x",
            )),
            at: 0,
        });
        stack.receive(Packet {
            peer: [0u8; 32],
            bytes: Buf::from(tcp_segment(
                source,
                1234,
                destination,
                80,
                1002,
                server_sequence + 1,
                0x11,
            )),
            at: 0,
        });
        stack.poll();

        let line = received
            .recv_timeout(Duration::from_secs(5))
            .expect("the half-closed flow still reached the redirect");
        assert_eq!(
            line.split(|byte| *byte == b' ').next(),
            Some(b"PROXY".as_slice()),
            "{line:?}"
        );
    }

    #[test]
    fn a_server_download_leaves_as_fragments_the_client_reassembles() {
        let payload: Vec<u8> = (0..16 * 1024).map(|byte| (byte % 251) as u8).collect();
        let sink = std::net::TcpListener::bind("127.0.0.1:0").expect("sink");
        let sink_port = sink.local_addr().expect("addr").port();
        let served = payload.clone();
        std::thread::spawn(move || {
            let (mut stream, _) = sink.accept().expect("accepts");
            let _ = stream.write_all(&served);
        });

        let freedom = crate::json::parse(&format!(
            r#"{{"protocol":"freedom","tag":"f","settings":{{"redirect":"127.0.0.1:{sink_port}"}}}}"#
        ))
        .expect("parses");
        let out = crate::proxy::build_outbound(&freedom, "f").expect("builds");
        let (to_tunnel, packets) = std::sync::mpsc::channel();
        let mut stack = ServerStack::new(&device(&["10.13.0.1"], false), to_tunnel, out, 0);
        let source = [10, 0, 0, 2];
        let destination = [192, 0, 2, 1];
        stack.receive(Packet {
            peer: [0u8; 32],
            bytes: Buf::from(syn_with_mss(65_495, 0x02)),
            at: 0,
        });
        stack.poll();
        let syn_ack = packets
            .recv_timeout(Duration::from_secs(5))
            .expect("the server's SYN-ACK");
        let ihl = usize::from(syn_ack[0] & 0x0f) * 4;
        let server_sequence = u32::from_be_bytes(
            syn_ack[ihl + 4..ihl + 8]
                .try_into()
                .expect("the server's sequence"),
        );
        stack.receive(Packet {
            peer: [0u8; 32],
            bytes: Buf::from(tcp_segment(
                source,
                1234,
                destination,
                80,
                1001,
                server_sequence + 1,
                0x10,
            )),
            at: 0,
        });

        let mut reassembly = Reassembly::default();
        let mut chunks = std::collections::BTreeMap::new();
        let mut got = Vec::new();
        let mut want = server_sequence + 1;
        let mut saw_fragment = false;
        for _ in 0..1_000 {
            stack.poll();
            while let Ok(packet) = packets.try_recv() {
                saw_fragment |= fragment([0u8; 32], &packet).is_some();
                let packet = match reassembly.accept([0u8; 32], &packet, 0) {
                    Reassembled::Complete(packet) => packet,
                    Reassembled::Pass => packet,
                    Reassembled::Held => continue,
                };
                if packet.get(9) == Some(&PROTOCOL_TCP) {
                    let sequence = tcp_sequence(&packet).expect("the server's sequence");
                    let data = tcp_payload(&packet);
                    if !data.is_empty() {
                        chunks.insert(sequence, data.to_vec());
                    }
                }
            }
            while let Some(data) = chunks.remove(&want) {
                want = want.wrapping_add(data.len() as u32);
                got.extend_from_slice(&data);
                stack.receive(Packet {
                    peer: [0u8; 32],
                    bytes: Buf::from(tcp_segment(source, 1234, destination, 80, 1001, want, 0x10)),
                    at: 0,
                });
            }
            if got.len() >= payload.len() {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(saw_fragment, "the 16 KiB segment was not fragmented");
        assert_eq!(
            got.get(..payload.len()),
            Some(payload.as_slice()),
            "the client reassembled the download"
        );
    }

    fn tcp_data(source: [u8; 4], destination: [u8; 4], payload: &[u8]) -> Vec<u8> {
        let total = 40 + payload.len();
        let mut packet = vec![0u8; total];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        packet[8] = 64;
        packet[9] = PROTOCOL_TCP;
        packet[12..16].copy_from_slice(&source);
        packet[16..20].copy_from_slice(&destination);
        let header = checksum(&packet[..20]);
        packet[10..12].copy_from_slice(&header.to_be_bytes());
        let tcp = &mut packet[20..];
        tcp[0..2].copy_from_slice(&1234u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&80u16.to_be_bytes());
        tcp[4..8].copy_from_slice(&1000u32.to_be_bytes());
        tcp[8..12].copy_from_slice(&1u32.to_be_bytes());
        tcp[12] = 0x50;
        tcp[13] = 0x18;
        tcp[14..16].copy_from_slice(&0xffffu16.to_be_bytes());
        tcp[20..].copy_from_slice(payload);
        let mut pseudo = Vec::with_capacity(12 + tcp.len());
        pseudo.extend_from_slice(&source);
        pseudo.extend_from_slice(&destination);
        pseudo.extend_from_slice(&[0, PROTOCOL_TCP]);
        pseudo.extend_from_slice(&(tcp.len() as u16).to_be_bytes());
        pseudo.extend_from_slice(tcp);
        let sum = checksum(&pseudo);
        tcp[16..18].copy_from_slice(&sum.to_be_bytes());
        packet
    }

    fn tcp6_data(source: [u8; 16], destination: [u8; 16], payload: &[u8]) -> Vec<u8> {
        let total = 40 + 20 + payload.len();
        let mut packet = vec![0u8; total];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
        packet[6] = PROTOCOL_TCP;
        packet[7] = 64;
        packet[8..24].copy_from_slice(&source);
        packet[24..40].copy_from_slice(&destination);
        let tcp = &mut packet[40..];
        tcp[0..2].copy_from_slice(&1234u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&80u16.to_be_bytes());
        tcp[4..8].copy_from_slice(&1000u32.to_be_bytes());
        tcp[8..12].copy_from_slice(&1u32.to_be_bytes());
        tcp[12] = 0x50;
        tcp[13] = 0x18;
        tcp[14..16].copy_from_slice(&0xffffu16.to_be_bytes());
        tcp[20..].copy_from_slice(payload);
        let mut pseudo = Vec::with_capacity(40 + tcp.len());
        pseudo.extend_from_slice(&source);
        pseudo.extend_from_slice(&destination);
        pseudo.extend_from_slice(&(tcp.len() as u32).to_be_bytes());
        pseudo.extend_from_slice(&[0, 0, 0, PROTOCOL_TCP]);
        pseudo.extend_from_slice(tcp);
        let sum = checksum(&pseudo);
        tcp[16..18].copy_from_slice(&sum.to_be_bytes());
        packet
    }

    fn syn_with_mss(mss: u16, flags: u8) -> Vec<u8> {
        let total = 44;
        let mut packet = vec![0u8; total];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        packet[8] = 64;
        packet[9] = PROTOCOL_TCP;
        packet[12..16].copy_from_slice(&[10, 0, 0, 2]);
        packet[16..20].copy_from_slice(&[192, 0, 2, 1]);
        let header = checksum(&packet[..20]);
        packet[10..12].copy_from_slice(&header.to_be_bytes());
        let tcp = &mut packet[20..];
        tcp[0..2].copy_from_slice(&1234u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&80u16.to_be_bytes());
        tcp[4..8].copy_from_slice(&1000u32.to_be_bytes());
        tcp[12] = 0x60;
        tcp[13] = flags;
        tcp[14..16].copy_from_slice(&0xffffu16.to_be_bytes());
        tcp[20..22].copy_from_slice(&[2, 4]);
        tcp[22..24].copy_from_slice(&mss.to_be_bytes());
        let mut pseudo = Vec::with_capacity(12 + tcp.len());
        pseudo.extend_from_slice(&[10, 0, 0, 2]);
        pseudo.extend_from_slice(&[192, 0, 2, 1]);
        pseudo.extend_from_slice(&[0, PROTOCOL_TCP]);
        pseudo.extend_from_slice(&(tcp.len() as u16).to_be_bytes());
        pseudo.extend_from_slice(tcp);
        let sum = checksum(&pseudo);
        tcp[16..18].copy_from_slice(&sum.to_be_bytes());
        packet
    }

    fn tcp_mss(packet: &[u8]) -> u16 {
        let (ip_header, _, _) = tcp_view(&packet[0..]).expect("a TCP packet");
        let option = tcp_mss_option(&packet[ip_header..]).expect("an MSS option");
        u16::from_be_bytes([packet[ip_header + option], packet[ip_header + option + 1]])
    }

    fn tcp_checksum_verifies(packet: &[u8]) -> bool {
        let Some((ip_header, _, total)) = tcp_view(packet) else {
            return false;
        };
        let mut segment = packet[ip_header..total].to_vec();
        let expected = u16::from_be_bytes([segment[16], segment[17]]);
        segment[16..18].copy_from_slice(&0u16.to_be_bytes());
        let (source, destination) = match packet[0] >> 4 {
            4 => (packet[12..16].to_vec(), packet[16..20].to_vec()),
            6 => (packet[8..24].to_vec(), packet[24..40].to_vec()),
            _ => return false,
        };
        tcp_checksum(&source, &destination, &segment) == expected
    }

    /// An IPv6 SYN behind a Hop-by-Hop header still raises its listener: the transport walk reaches TCP instead of requiring it in the base header.
    #[test]
    fn an_ipv6_syn_behind_a_hop_by_hop_header_still_raises_a_listener() {
        let mut packet = vec![0u8; 40 + 8 + 20];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&28u16.to_be_bytes());
        packet[6] = 0;
        packet[40] = PROTOCOL_TCP;
        packet[41] = 0;
        packet[48 + 2..48 + 4].copy_from_slice(&8080u16.to_be_bytes());
        packet[48 + 12] = 0x50;
        packet[48 + 13] = 0x02;
        assert_eq!(inner_protocol(&packet), Some(PROTOCOL_TCP));
        assert_eq!(tcp_syn_port(&packet), Some(8080));
        assert_eq!(
            tcp_view(&packet).map(|(header, _, _)| header),
            Some(48),
            "the TCP header sits behind the extension header"
        );
    }

    #[test]
    fn a_fragmented_packet_keeps_its_first_buffer() {
        let original = tcp_data([10, 0, 0, 2], [192, 0, 2, 1], &[0x5a; 5000]);
        let pointer = original.as_ptr();
        let capacity = original.capacity();
        let fragments = fragment_packet_owned(original, 0, TUNNEL_FRAGMENT).expect("fragments");
        assert!(fragments.len() > 1);
        assert_eq!(fragments[0].as_ptr(), pointer);
        assert_eq!(fragments[0].capacity(), capacity);
    }

    #[test]
    fn a_large_inner_packet_fragments_to_the_tunnel_and_reassembles() {
        let original = tcp_data([10, 0, 0, 2], [192, 0, 2, 1], &[0x5a; 5000]);
        let fragments = fragment_packet(&original, 0, TUNNEL_FRAGMENT).expect("fragments");
        assert_eq!(TUNNEL_FRAGMENT, 1_344);
        assert_eq!(fragments.len(), 4, "a 5 KiB segment takes four fragments");
        let id = u16::from_be_bytes([fragments[0][4], fragments[0][5]]);
        for fragment in &fragments {
            assert!(
                fragment.len() <= TUNNEL_FRAGMENT,
                "a fragment fits the tunnel"
            );
            assert_eq!(
                u16::from_be_bytes([fragment[4], fragment[5]]),
                id,
                "one packet's fragments share an identification"
            );
        }
        let other = fragment_packet(&original, 0, TUNNEL_FRAGMENT).expect("fragments");
        assert_ne!(
            u16::from_be_bytes([other[0][4], other[0][5]]),
            id,
            "a later packet gets its own identification"
        );
        let mut padded = fragments.clone();
        padded
            .last_mut()
            .expect("the last fragment")
            .extend_from_slice(b"trailing");
        let mut reassembly = Reassembly::default();
        let mut complete = None;
        for fragment in padded.iter().rev() {
            if let Reassembled::Complete(packet) = reassembly.accept([0u8; 32], fragment, 0) {
                complete = Some(packet);
            }
        }
        assert_eq!(complete.as_deref(), Some(original.as_slice()));
    }

    /// A fragment's expiry check and the set it may admit share one stamp: four fragments of one
    /// datagram read the clock four times, where the expiry and the set each read it on the first.
    #[test]
    fn a_fragment_stream_reads_one_clock_per_fragment() {
        let original = tcp_data([10, 0, 0, 2], [192, 0, 2, 1], &[0x5a; 5000]);
        let fragments = fragment_packet(&original, 0, TUNNEL_FRAGMENT).expect("fragments");
        let mut reassembly = Reassembly::default();
        for fragment in &fragments {
            assert!(matches!(
                reassembly.accept([0u8; 32], fragment, 0),
                Reassembled::Held | Reassembled::Complete(_)
            ));
        }
        assert_eq!(
            reassembly.clocks,
            fragments.len(),
            "one stamp per fragment, shared by the expiry check and the set the first one admits"
        );
        assert_eq!(reassembly.scans, 0, "no set ever outlives the timeout walk");
    }

    /// A turn with no set waiting reads no clock at all: nothing can be due.
    #[test]
    fn an_idle_turn_reads_no_clock() {
        let mut reassembly = Reassembly::default();
        reassembly.expire_due();
        assert_eq!(reassembly.clocks, 0, "no set is waiting, so none is timed");
    }

    #[test]
    fn an_ipv6_packet_fragments_and_reassembles_without_its_fragment_header() {
        let source = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        let destination = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let original = tcp6_data(source, destination, &[0x6b; 5000]);
        let fragments = fragment_packet(&original, 0, TUNNEL_FRAGMENT).expect("fragments");
        assert_eq!(fragments.len(), 4, "a 5 KiB segment takes four fragments");
        for fragment in &fragments {
            assert_eq!(fragment[6], 44, "the fragment header is present");
            assert!(fragment.len() <= TUNNEL_FRAGMENT);
        }
        let mut padded = fragments.clone();
        padded
            .last_mut()
            .expect("the last fragment")
            .extend_from_slice(b"trailing");
        let mut reassembly = Reassembly::default();
        let mut complete = None;
        for fragment in &padded {
            if let Reassembled::Complete(packet) = reassembly.accept([0u8; 32], fragment, 0) {
                complete = Some(packet);
            }
        }
        assert_eq!(complete.as_deref(), Some(original.as_slice()));
    }

    #[test]
    fn an_ipv6_fragmented_packet_keeps_its_first_buffer() {
        let source = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        let destination = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let original = tcp6_data(source, destination, &[0x6b; 5000]);
        let pointer = original.as_ptr();
        let capacity = original.capacity();
        let fragments = fragment_packet_owned(original, 0, TUNNEL_FRAGMENT).expect("fragments");
        assert!(fragments.len() > 1);
        assert_eq!(fragments[0].as_ptr(), pointer);
        assert_eq!(fragments[0].capacity(), capacity);
    }

    #[test]
    fn an_ipv6_first_fragment_reuses_spare_capacity() {
        let source = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        let destination = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let piece = (TUNNEL_FRAGMENT - IPV6_HEADER - 8) & !7;
        let mut original = tcp6_data(source, destination, &vec![0x6b; piece - 19]);
        original.reserve(64);
        let pointer = original.as_ptr();
        let capacity = original.capacity();
        let fragments = fragment_packet_owned(original, 0, TUNNEL_FRAGMENT).expect("fragments");
        assert_eq!(fragments.len(), 2);
        assert_eq!(
            fragments[0].as_ptr(),
            pointer,
            "the header forced a new buffer"
        );
        assert_eq!(fragments[0].capacity(), capacity);
    }

    #[test]
    fn the_client_advertises_the_inner_mss() {
        let (app, proxy) = loopback().expect("pair");
        let (to_tunnel, packets) = std::sync::mpsc::channel();
        let mut config = device(&["10.0.0.2"], true);
        config.large_segments = true;
        let mut stack = ClientStack::new(&config, to_tunnel, 0, TUNNEL_FRAGMENT);
        stack
            .connect(ClientFlow {
                client: proxy,
                destinations: vec!["192.0.2.1:80".parse().expect("destination")],
                prefix: Vec::new(),
                lease: None,
                ready: None,
                cancelled: None,
            })
            .expect("connect");
        stack.poll();
        let syn = packets
            .recv_timeout(Duration::from_secs(5))
            .expect("the client's SYN");
        assert_eq!(tcp_mss(&syn), 65_495);
        drop(app);
    }

    /// Without the opt-in the client advertises the configured tunnel MSS.
    #[test]
    fn the_client_keeps_the_tunnel_mss_without_large_segments() {
        let (app, proxy) = loopback().expect("pair");
        let (to_tunnel, packets) = std::sync::mpsc::channel();
        let mut stack =
            ClientStack::new(&device(&["10.0.0.2"], true), to_tunnel, 0, TUNNEL_FRAGMENT);
        stack
            .connect(ClientFlow {
                client: proxy,
                destinations: vec!["192.0.2.1:80".parse().expect("destination")],
                prefix: Vec::new(),
                lease: None,
                ready: None,
                cancelled: None,
            })
            .expect("connect");
        stack.poll();
        let syn = packets
            .recv_timeout(Duration::from_secs(5))
            .expect("the client's SYN");
        assert_eq!(tcp_mss(&syn), 1_380);
        drop(app);
    }

    #[test]
    fn the_server_keeps_the_syn_mss_and_lowers_its_answer() {
        let (to_tunnel, tunneled) = std::sync::mpsc::channel();
        let out = Outbound::Freedom(Arc::new(crate::proxy::FreedomOut::default()));
        let mut stack = ServerStack::new(&device(&["10.13.0.1"], false), to_tunnel, out, 0);
        stack.receive(Packet {
            peer: [0x11; 32],
            bytes: Buf::from(syn_with_mss(1240, 0x02)),
            at: 0,
        });
        let (queued, at) = stack.device.rx.front().expect("the SYN reaches the stack");
        assert_eq!(
            tcp_mss(&queued[*at..]),
            1240,
            "the peer's advertised segment size is kept"
        );
        assert!(tcp_checksum_verifies(&queued[*at..]));
        stack.poll();
        let answer = tunneled
            .recv_timeout(Duration::from_secs(5))
            .expect("the SYN-ACK");
        assert_eq!(tcp_mss(&answer), 1380);
        assert!(tcp_checksum_verifies(&answer));
    }

    #[test]
    fn the_server_caps_a_larger_syn_mss_to_its_mtu() {
        let (to_tunnel, _tunneled) = std::sync::mpsc::channel();
        let out = Outbound::Freedom(Arc::new(crate::proxy::FreedomOut::default()));
        let mut stack = ServerStack::new(&device(&["10.13.0.1"], false), to_tunnel, out, 0);
        stack.receive(Packet {
            peer: [0x11; 32],
            bytes: Buf::from(syn_with_mss(65_495, 0x02)),
            at: 0,
        });
        let (queued, at) = stack.device.rx.front().expect("the SYN reaches the stack");
        assert_eq!(tcp_mss(&queued[*at..]), 1_380);
        assert!(tcp_checksum_verifies(&queued[*at..]));
    }

    #[test]
    fn the_server_keeps_a_large_syn_mss_when_large_segments_is_on() {
        let (to_tunnel, tunneled) = std::sync::mpsc::channel();
        let out = Outbound::Freedom(Arc::new(crate::proxy::FreedomOut::default()));
        let mut config = device(&["10.13.0.1"], false);
        config.large_segments = true;
        let mut stack = ServerStack::new(&config, to_tunnel, out, 0);
        stack.receive(Packet {
            peer: [0x11; 32],
            bytes: Buf::from(syn_with_mss(65_495, 0x02)),
            at: 0,
        });
        let (queued, at) = stack.device.rx.front().expect("the SYN reaches the stack");
        assert_eq!(
            tcp_mss(&queued[*at..]),
            65_495,
            "the opt-in keeps the peer's segment size"
        );
        assert!(tcp_checksum_verifies(&queued[*at..]));
        stack.poll();
        let answer = tunneled
            .recv_timeout(Duration::from_secs(5))
            .expect("the SYN-ACK");
        assert_eq!(
            tcp_mss(&answer),
            65_495,
            "the opt-in advertises the inner MSS"
        );
        assert!(tcp_checksum_verifies(&answer));
    }

    /// A completed fragment is handed to the lane that asked for the datagram.
    #[test]
    fn a_fragmented_udp_reply_reaches_its_lane() {
        let payload = vec![0x5a; 3000];
        for ipv6 in [false, true] {
            let (to_tunnel, _) = std::sync::mpsc::channel();
            let addresses: &[&str] = if ipv6 {
                &["10.0.0.2", "fd00::2"]
            } else {
                &["10.0.0.2"]
            };
            let mut stack =
                ClientStack::new(&device(addresses, true), to_tunnel, 0, TUNNEL_FRAGMENT);
            let (lane, replies) = std::sync::mpsc::channel();
            stack
                .routes
                .lock()
                .expect("routes")
                .insert(4321, Arc::new(lane));
            let (source, destination): (&[u8], &[u8]) = if ipv6 {
                (
                    &[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
                    &[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                )
            } else {
                (&[10, 0, 0, 2], &[192, 0, 2, 1])
            };
            let mut packet = Vec::new();
            let datagram = UdpDatagram {
                source,
                destination,
                source_port: 53,
                destination_port: 4321,
                payload: &payload,
            };
            assert!(udp_datagram(&datagram, &mut packet));
            let fragments =
                fragment_packet(&packet, 0, TUNNEL_FRAGMENT).expect("a fragmented datagram");
            assert!(fragments.len() > 1);
            for fragment in fragments {
                receive_client(
                    &mut stack,
                    Packet {
                        peer: [0u8; 32],
                        bytes: Buf::from(fragment),
                        at: 0,
                    },
                );
            }
            let reply = replies
                .recv_timeout(Duration::from_secs(5))
                .expect("the completed datagram reaches its lane");
            assert_eq!(reply.packet(), &packet[..]);
        }
    }

    #[test]
    fn the_fragment_limit_follows_the_carrier() {
        let out = || Outbound::Freedom(Arc::new(crate::proxy::FreedomOut::default()));
        let (wireguard, _) = std::sync::mpsc::channel();
        let stack = ServerStack::new(
            &device(&["10.13.0.1"], false),
            wireguard,
            out(),
            WG_HEADER_SIZE,
        );
        assert_eq!(stack.fragment, 1420);
        let (masque, _) = std::sync::mpsc::sync_channel(1);
        let stack = ServerStack::new(&device(&["10.13.0.1"], false), masque, out(), 0);
        assert_eq!(stack.fragment, TUNNEL_FRAGMENT);
    }

    fn first_fragment(source: [u8; 4], id: u16) -> Vec<u8> {
        let mut packet = tcp_data(source, [192, 0, 2, 1], &[0x5a; 3000]);
        packet[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
        let mut fragment = fragment_packet(&packet, 0, TUNNEL_FRAGMENT)
            .and_then(|fragments| fragments.into_iter().next())
            .expect("a first fragment");
        fragment[4..6].copy_from_slice(&id.to_be_bytes());
        fragment
    }

    fn fragment_at(source: [u8; 4], id: u16, offset: u16, payload: &[u8], more: bool) -> Vec<u8> {
        let mut packet = tcp_data(source, [192, 0, 2, 1], payload);
        packet[4..6].copy_from_slice(&id.to_be_bytes());
        let flags = (offset / 8) | if more { 0x2000 } else { 0 };
        packet[6..8].copy_from_slice(&flags.to_be_bytes());
        packet
    }

    fn far_fragment(source: [u8; 4], id: u16) -> Vec<u8> {
        fragment_at(source, id, 60_000, &[0x5a; 1_000], true)
    }

    fn empty_fragment(source: [u8; 4], id: u16, offset: u16) -> Vec<u8> {
        let mut packet = vec![0u8; IPV4_HEADER];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&(IPV4_HEADER as u16).to_be_bytes());
        packet[4..6].copy_from_slice(&id.to_be_bytes());
        packet[6..8].copy_from_slice(&((offset / 8) | 0x2000).to_be_bytes());
        packet[8] = 64;
        packet[9] = PROTOCOL_TCP;
        packet[12..16].copy_from_slice(&source);
        packet[16..20].copy_from_slice(&[192, 0, 2, 1]);
        let checksum = ipv4_checksum(&packet[..IPV4_HEADER]);
        packet[10..12].copy_from_slice(&checksum.to_be_bytes());
        packet
    }

    /// Out-of-order fragments keep the range list sorted and merged on insertion,
    /// so a fragment checks only its two neighbours instead of sorting the list.
    #[test]
    fn out_of_order_fragments_keep_the_ranges_sorted() {
        let original = tcp_data([10, 0, 0, 2], [192, 0, 2, 1], &[0x5a; 5000]);
        let fragments = fragment_packet(&original, 0, TUNNEL_FRAGMENT).expect("fragments");
        let mut reassembly = Reassembly::default();
        let mut complete = None;
        for (index, fragment) in fragments.iter().rev().enumerate() {
            if let Reassembled::Complete(packet) = reassembly.accept([0u8; 32], fragment, 0) {
                complete = Some(packet);
                assert_eq!(
                    index,
                    fragments.len() - 1,
                    "the offset-zero fragment completes the set"
                );
            } else if let Some(part) = reassembly.parts.values().next() {
                assert!(
                    part.ranges.windows(2).all(|pair| pair[0].1 < pair[1].0),
                    "ranges stay sorted and separated: {:?}",
                    part.ranges
                );
            }
        }
        assert_eq!(complete.as_deref(), Some(original.as_slice()));
    }

    /// A fragment set survives a moved prefix out of order: the early packet has no prefix and a later one does.
    #[test]
    fn fragments_with_different_prefix_offsets_reassemble_out_of_order() {
        let original = tcp_data([10, 0, 0, 2], [192, 0, 2, 1], &[0x5a; 5000]);
        let fragments = fragment_packet(&original, 0, TUNNEL_FRAGMENT).expect("fragments");
        let mut reassembly = Reassembly::default();
        let mut complete = None;
        for (index, fragment) in fragments.iter().enumerate().rev() {
            let at = if index == 0 { 0 } else { 4 };
            if let Reassembled::Complete(packet) = reassembly.accept([0u8; 32], fragment, at) {
                complete = Some((packet, at));
            }
        }
        let (packet, at) = complete.expect("the set completes after the prefix moves");
        assert_eq!(at, 0);
        assert_eq!(&packet[at..], original.as_slice());
    }

    /// The peer table matches the sets after an eviction and an expiry, and the
    /// byte total is the sum of its rows.
    #[test]
    fn the_peer_table_agrees_with_the_sets() {
        let mut reassembly = Reassembly::default();
        for peer in 0..16u8 {
            for id in 0..REASSEMBLY_PEER_SETS as u16 {
                reassembly.accept([peer; 32], &first_fragment([10, 0, 0, peer + 2], id), 0);
            }
        }
        reassembly.accept([16u8; 32], &first_fragment([10, 0, 0, 18], 0), 0);
        let expired = StdInstant::now()
            .checked_sub(REASSEMBLY_TIMEOUT + Duration::from_secs(1))
            .expect("instant");
        reassembly.parts.values_mut().next().expect("a set").started = expired;
        reassembly.next_expiry = Some(expired + REASSEMBLY_TIMEOUT);
        reassembly.expire(StdInstant::now());
        let peers_in_parts: HashSet<_> = reassembly.parts.keys().map(FragmentKey::peer).collect();
        let peers_in_table: HashSet<_> = reassembly.peers.keys().copied().collect();
        assert_eq!(
            peers_in_parts, peers_in_table,
            "a peer with sets has a row and a peer with a row has sets"
        );
        let mut total = 0;
        for (peer, usage) in &reassembly.peers {
            let mut sets = 0;
            let mut bytes = 0;
            for (key, part) in &reassembly.parts {
                if key.peer() == *peer {
                    sets += 1;
                    bytes += part.payload.len();
                }
            }
            assert_eq!((usage.sets, usage.bytes), (sets, bytes));
            total += usage.bytes;
        }
        assert_eq!(reassembly.bytes, total, "the byte total is the peer rows");
    }

    /// The timeout check is a comparison until the earliest set can expire; the
    /// walk runs once when it does, not on every fragment.
    #[test]
    fn an_unexpired_fragment_does_not_walk_the_sets() {
        let mut reassembly = Reassembly::default();
        for id in 0..REASSEMBLY_PEER_SETS as u16 {
            reassembly.accept([7; 32], &first_fragment([10, 0, 0, 7], id), 0);
        }
        reassembly.scans = 0;
        for id in 0..REASSEMBLY_PEER_SETS as u16 {
            reassembly.accept([8; 32], &first_fragment([10, 0, 0, 8], id), 0);
        }
        assert_eq!(reassembly.scans, 0, "no set can expire yet");
        let aged = *reassembly
            .parts
            .keys()
            .find(|key| key.peer() == [7; 32])
            .expect("a peer-7 set");
        let aged_bytes = reassembly.parts[&aged].payload.len();
        let before_bytes = reassembly.bytes;
        let before_sets = reassembly.peers[&[7; 32]].sets;
        let before_peer_bytes = reassembly.peers[&[7; 32]].bytes;
        let expired = StdInstant::now()
            .checked_sub(REASSEMBLY_TIMEOUT + Duration::from_secs(1))
            .expect("instant");
        reassembly
            .parts
            .get_mut(&aged)
            .expect("the aged set")
            .started = expired;
        reassembly.next_expiry = Some(expired + REASSEMBLY_TIMEOUT);
        reassembly.accept([9; 32], &empty_fragment([10, 0, 0, 9], 0, 0), 0);
        assert_eq!(reassembly.scans, 1, "the walk runs when a set can expire");
        assert!(!reassembly.parts.contains_key(&aged), "the aged set went");
        let after = reassembly
            .peers
            .get(&[7; 32])
            .expect("peer 7 still has sets");
        assert_eq!(after.sets, before_sets - 1, "the peer's set count fell");
        assert_eq!(
            after.bytes,
            before_peer_bytes - aged_bytes,
            "the peer's byte count fell"
        );
        assert_eq!(
            reassembly.bytes,
            before_bytes - aged_bytes,
            "the total byte count fell"
        );
    }

    #[test]
    fn a_flood_of_first_fragments_is_bounded_by_count() {
        let mut reassembly = Reassembly::default();
        for peer in 0..16u8 {
            for id in 0..REASSEMBLY_PEER_SETS as u16 {
                reassembly.accept([peer; 32], &first_fragment([10, 0, 0, peer + 2], id), 0);
            }
        }
        assert_eq!(reassembly.parts.len(), REASSEMBLY_SETS);
        reassembly.accept([16u8; 32], &first_fragment([10, 0, 0, 18], 0), 0);
        assert_eq!(
            reassembly.parts.len(),
            REASSEMBLY_SETS,
            "the set count was not bounded at the cap"
        );
        assert!(
            reassembly.parts.keys().any(|key| key.peer() == [16u8; 32]),
            "a new peer can still admit a fragment under set pressure"
        );
    }

    #[test]
    fn one_peers_fragments_do_not_evict_anothers() {
        let mut reassembly = Reassembly::default();
        for id in 0..REASSEMBLY_PEER_SETS as u16 {
            reassembly.accept([0u8; 32], &first_fragment([10, 0, 0, 2], id), 0);
        }
        reassembly.accept([1u8; 32], &first_fragment([10, 0, 0, 3], 0), 0);
        reassembly.accept([0u8; 32], &first_fragment([10, 0, 0, 2], 64), 0);
        assert!(
            reassembly.parts.keys().any(|key| key.peer() == [1u8; 32]),
            "one peer's flood evicted another peer's set"
        );
        assert_eq!(
            reassembly
                .parts
                .keys()
                .filter(|key| key.peer() == [0u8; 32])
                .count(),
            REASSEMBLY_PEER_SETS,
            "the flooding peer exceeded its own cap"
        );
    }

    #[test]
    fn a_peer_cannot_take_the_whole_reassembly_byte_budget() {
        let mut reassembly = Reassembly::default();
        for id in 0..10 {
            reassembly.accept([0u8; 32], &far_fragment([10, 0, 0, 2], id), 0);
        }
        assert!(
            reassembly.peer_usage([0u8; 32]).1 <= REASSEMBLY_PEER_BYTES,
            "one peer reserved more than its share"
        );
        reassembly.accept([1u8; 32], &first_fragment([10, 0, 0, 3], 0), 0);
        assert!(
            reassembly.parts.keys().any(|key| key.peer() == [1u8; 32]),
            "another peer could not admit a fragment"
        );
    }

    #[test]
    fn a_new_peer_can_admit_a_fragment_under_byte_pressure() {
        let mut reassembly = Reassembly::default();
        for peer in 0..24u8 {
            for id in 0..8 {
                reassembly.accept([peer; 32], &far_fragment([10, 0, 0, peer + 2], id), 0);
            }
        }
        assert!(reassembly.bytes <= REASSEMBLY_BYTES);
        reassembly.accept([99u8; 32], &first_fragment([10, 0, 0, 2], 0), 0);
        assert!(
            reassembly.parts.keys().any(|key| key.peer() == [99u8; 32]),
            "the byte budget was held by the existing peers"
        );
        assert!(reassembly.bytes <= REASSEMBLY_BYTES);
    }

    #[test]
    fn a_growing_set_evicts_another_set_of_its_peer() {
        let peer = [0u8; 32];
        let old = FragmentKey::V4 {
            peer,
            source: [10, 0, 0, 2],
            destination: [192, 0, 2, 1],
            protocol: PROTOCOL_TCP,
            id: 0,
        };
        let key = FragmentKey::V4 {
            peer,
            source: [10, 0, 0, 2],
            destination: [192, 0, 2, 1],
            protocol: PROTOCOL_TCP,
            id: 1,
        };
        let now = StdInstant::now();
        let mut reassembly = Reassembly::default();
        reassembly.parts.insert(
            old,
            FragmentSet {
                at: 0,
                header: Vec::new(),
                next_header: 0,
                payload: vec![0; 510_000],
                ranges: Vec::new(),
                last: None,
                started: now,
            },
        );
        reassembly.parts.insert(
            key,
            FragmentSet {
                at: 0,
                header: Vec::new(),
                next_header: 0,
                payload: vec![0; 128],
                ranges: Vec::new(),
                last: None,
                started: now + Duration::from_millis(1),
            },
        );
        reassembly.rebuild_usage();
        let payload = vec![0x5a; 20_000];
        let packet = fragment_at([10, 0, 0, 2], 1, 0, &payload, true);
        reassembly.accept(peer, &packet, 0);
        assert!(
            reassembly.parts.contains_key(&key),
            "the growing set was dropped instead of evicting its peer's old set"
        );
        assert!(
            !reassembly.parts.contains_key(&old),
            "the peer's own old set was not evicted"
        );
        assert!(reassembly.peer_usage(peer).1 <= REASSEMBLY_PEER_BYTES);
    }

    #[test]
    fn empty_fragments_do_not_grow_range_metadata() {
        let mut reassembly = Reassembly::default();
        let peer = [0u8; 32];
        let first = first_fragment([10, 0, 0, 2], 0);
        reassembly.accept(peer, &first, 0);
        let key = FragmentKey::V4 {
            peer,
            source: [10, 0, 0, 2],
            destination: [192, 0, 2, 1],
            protocol: PROTOCOL_TCP,
            id: 0,
        };
        let before = reassembly
            .parts
            .get(&key)
            .expect("the first fragment")
            .ranges
            .len();
        let bytes = reassembly.bytes;
        for _ in 0..1_000 {
            reassembly.accept(peer, &empty_fragment([10, 0, 0, 2], 0, 0), 0);
        }
        let part = reassembly
            .parts
            .get(&key)
            .expect("the set is still pending");
        assert_eq!(part.ranges.len(), before, "empty fragments added ranges");
        assert_eq!(reassembly.bytes, bytes, "empty fragments reserved bytes");
    }

    #[test]
    fn range_metadata_is_bounded() {
        let mut reassembly = Reassembly::default();
        let peer = [0u8; 32];
        reassembly.accept(peer, &first_fragment([10, 0, 0, 2], 0), 0);
        for index in 0..REASSEMBLY_RANGES - 1 {
            let offset = 2_000 + index as u16 * 32;
            let packet = fragment_at([10, 0, 0, 2], 0, offset, &[0x5a; 8], true);
            reassembly.accept(peer, &packet, 0);
        }
        let part = reassembly
            .parts
            .values()
            .next()
            .expect("the set survives at the cap");
        assert_eq!(part.ranges.len(), REASSEMBLY_RANGES);
        let offset = 2_000 + (REASSEMBLY_RANGES - 1) as u16 * 32;
        reassembly.accept(
            peer,
            &fragment_at([10, 0, 0, 2], 0, offset, &[0x5a; 8], true),
            0,
        );
        assert!(
            reassembly.parts.is_empty(),
            "range metadata grew past its cap"
        );
    }

    #[test]
    fn inconsistent_final_fragment_lengths_drop_the_set() {
        let peer = [0u8; 32];
        let short = tcp_data([10, 0, 0, 2], [192, 0, 2, 1], &[0x5a; 3_000]);
        let long = tcp_data([10, 0, 0, 2], [192, 0, 2, 1], &[0x5b; 4_000]);
        let mut short = fragment_packet(&short, 0, TUNNEL_FRAGMENT).expect("fragments");
        let mut long = fragment_packet(&long, 0, TUNNEL_FRAGMENT).expect("fragments");
        for fragment in short.iter_mut().chain(long.iter_mut()) {
            fragment[4..6].copy_from_slice(&7u16.to_be_bytes());
        }
        let mut reassembly = Reassembly::default();
        reassembly.accept(peer, &short[0], 0);
        reassembly.accept(peer, short.last().expect("a final fragment"), 0);
        assert_eq!(reassembly.parts.len(), 1, "the set is incomplete");
        reassembly.accept(peer, long.last().expect("a final fragment"), 0);
        assert!(
            reassembly.parts.is_empty(),
            "a second final fragment with another total was kept"
        );
    }

    #[test]
    fn a_growing_set_cannot_exceed_the_reassembly_byte_cap() {
        let mut fragment = tcp_data([10, 0, 0, 2], [192, 0, 2, 1], &[0x5a; 2_797]);
        fragment[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
        let mut reassembly = Reassembly::default();
        for id in 0..128 {
            reassembly.parts.insert(
                FragmentKey::V4 {
                    peer: [id as u8; 32],
                    source: [10, 0, 0, 2],
                    destination: [192, 0, 2, 1],
                    protocol: PROTOCOL_TCP,
                    id,
                },
                FragmentSet {
                    at: 0,
                    header: fragment[..20].to_vec(),
                    next_header: 0,
                    payload: vec![0; 65_514],
                    ranges: Vec::new(),
                    last: None,
                    started: StdInstant::now(),
                },
            );
            reassembly.bytes += 65_514;
        }
        let key = FragmentKey::V4 {
            peer: [200u8; 32],
            source: [10, 0, 0, 2],
            destination: [192, 0, 2, 1],
            protocol: PROTOCOL_TCP,
            id: 128,
        };
        reassembly.parts.insert(
            key,
            FragmentSet {
                at: 0,
                header: fragment[..20].to_vec(),
                next_header: 0,
                payload: vec![0; 2_816],
                ranges: Vec::new(),
                last: None,
                started: StdInstant::now(),
            },
        );
        reassembly.rebuild_usage();
        fragment[4..6].copy_from_slice(&128u16.to_be_bytes());
        let _ = reassembly.accept([200u8; 32], &fragment, 0);
        assert!(!reassembly.parts.contains_key(&key));
        assert!(reassembly.bytes <= REASSEMBLY_BYTES);
    }

    /// A client packet cannot lower the server's MTU.
    #[test]
    fn a_client_cannot_narrow_the_server_mtu() {
        let (to_tunnel, _) = std::sync::mpsc::channel();
        let out = Outbound::Freedom(Arc::new(crate::proxy::FreedomOut::default()));
        let mut stack = ServerStack::new(&device(&["10.13.0.1"], false), to_tunnel, out, 0);
        let before = stack.device.capabilities().max_transmission_unit;
        assert_eq!(before, 65_535, "the server stack builds a 64 KiB segment");
        let mut inner = vec![0u8; 28];
        inner[0] = 0x45;
        inner[2..4].copy_from_slice(&28u16.to_be_bytes());
        inner[8] = 64;
        inner[9] = PROTOCOL_UDP;
        inner[12..16].copy_from_slice(&[10, 0, 0, 2]);
        inner[16..20].copy_from_slice(&[198, 51, 100, 7]);
        let too_big =
            ferrox_core::foxy::connectip::icmp_too_large(&inner, 1170).expect("a v4 answer");
        stack.receive(Packet {
            peer: [7u8; 32],
            bytes: Buf::from(too_big),
            at: 0,
        });
        assert_eq!(
            stack.device.capabilities().max_transmission_unit,
            before,
            "a client narrowed the MTU every tunnel shares"
        );
    }

    /// A datagram for a lane whose receiver is gone comes back untouched and removes the stale route, so the port is claimable again instead of wedging.
    #[test]
    fn a_datagram_for_a_dead_lane_removes_its_route() {
        let (to_tunnel, _packets) = std::sync::mpsc::channel();
        let stack = ClientStack::new(&device(&["10.0.0.1"], true), to_tunnel, 0, TUNNEL_FRAGMENT);
        let (lane, replies) = std::sync::mpsc::channel();
        stack
            .routes
            .lock()
            .expect("routes")
            .insert(4321, Arc::new(lane));
        drop(replies);
        let mut bytes = vec![0u8; 16];
        assert!(udp_datagram(
            &UdpDatagram {
                source: &[10, 0, 0, 2],
                destination: &[10, 0, 0, 1],
                source_port: 1234,
                destination_port: 4321,
                payload: b"hi",
            },
            &mut bytes,
        ));
        let want = bytes.clone();
        let returned = stack
            .deliver_udp(Buf::from(bytes), 16)
            .expect("the packet comes back");
        assert_eq!(
            returned.as_ref() as &[u8],
            &want[..],
            "untouched packet bytes"
        );
        assert!(
            !stack.routes.lock().expect("routes").contains_key(&4321),
            "the dead lane's route was removed"
        );
    }

    /// An expired lane pin re-races on the reply path too; an unexpired loser is still rejected and the same remote refreshes.
    #[test]
    fn an_expired_lane_pin_re_races_on_reply() {
        let key = ("example.test".to_owned(), 53);
        let winner: SocketAddr = "198.51.100.1:53".parse().expect("addr");
        let loser: SocketAddr = "198.51.100.2:53".parse().expect("addr");
        let mut winners = HashMap::new();
        winners.insert(
            key.clone(),
            (
                winner,
                StdInstant::now()
                    .checked_sub(LANE_RACE_AGAIN + Duration::from_secs(1))
                    .expect("a past instant"),
            ),
        );
        assert!(lane_reply(&mut winners, &key, loser), "expired pin loses");
        assert_eq!(winners[&key].0, loser);
        assert!(
            !lane_reply(&mut winners, &key, winner),
            "unexpired loser rejected"
        );
        assert!(
            lane_reply(&mut winners, &key, loser),
            "same remote refreshes"
        );
    }

    /// A poisoned route table still releases claimed routes: the guard recovers the lock instead of skipping removal forever.
    #[test]
    fn a_route_removal_guard_releases_through_a_poisoned_table() {
        let routes: UdpRoutes = Arc::default();
        let (reply_tx, _reply_rx) = mpsc::channel();
        let sender = Arc::new(reply_tx);
        routes
            .lock()
            .expect("lock")
            .insert(4321, Arc::clone(&sender));
        let poison_routes = Arc::clone(&routes);
        let panicked = std::thread::spawn(move || {
            let _held = poison_routes.lock().expect("lock");
            panic!("poison the table");
        })
        .join();
        assert!(panicked.is_err());
        {
            let _guard = RouteRemoval {
                routes: Arc::clone(&routes),
                port: 4321,
                sender: Some(sender.clone()),
            };
        }
        assert!(
            !routes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .contains_key(&4321),
            "the guarded route was released through the poison"
        );
    }

    /// A delayed guard drop removes only its own claim: a successor that re-claimed the port keeps its route.
    #[test]
    fn a_stale_route_guard_does_not_delete_a_successor_claim() {
        let routes: UdpRoutes = Arc::default();
        let (tx_a, _rx_a) = mpsc::channel();
        let sender_a = Arc::new(tx_a);
        routes
            .lock()
            .expect("lock")
            .insert(4321, Arc::clone(&sender_a));
        let guard = RouteRemoval {
            routes: Arc::clone(&routes),
            port: 4321,
            sender: Some(sender_a),
        };
        // The port is released and re-claimed by a successor before the old guard drops.
        routes.lock().expect("lock").remove(&4321);
        let (tx_b, _rx_b) = mpsc::channel();
        let sender_b = Arc::new(tx_b);
        routes
            .lock()
            .expect("lock")
            .insert(4321, Arc::clone(&sender_b));
        drop(guard);
        let table = routes.lock().expect("lock");
        assert!(
            table
                .get(&4321)
                .is_some_and(|current| Arc::ptr_eq(current, &sender_b)),
            "the successor's route survives the stale guard"
        );
    }

    /// A reply datagram reaches its lane in the buffer the tunnel read, and the lane's return puts
    /// that same allocation back in the pool; a packet no lane claims comes back untouched.
    #[test]
    fn a_reply_datagram_reaches_its_lane_in_the_readers_buffer() {
        let (to_tunnel, _packets) = std::sync::mpsc::channel();
        let mut stack =
            ClientStack::new(&device(&["10.0.0.1"], true), to_tunnel, 0, TUNNEL_FRAGMENT);
        let (pool, recycled) = std::sync::mpsc::channel();
        stack.device.recycle = Some(pool);
        let (lane, replies) = std::sync::mpsc::channel();
        stack
            .routes
            .lock()
            .expect("routes")
            .insert(4321, Arc::new(lane));
        let mut bytes = vec![0u8; 16];
        assert!(udp_datagram(
            &UdpDatagram {
                source: &[10, 0, 0, 2],
                destination: &[10, 0, 0, 1],
                source_port: 1234,
                destination_port: 4321,
                payload: b"hi",
            },
            &mut bytes,
        ));
        let base = bytes.as_ptr();
        let (want, copy_counts) = ferrox_core::alloc_count::measure(|| bytes[16..].to_vec());
        assert_eq!(copy_counts.allocs, 1, "the old shape copied the datagram");
        assert_eq!(
            stack.deliver_udp(Buf::from(bytes), 16),
            None,
            "the lane takes it"
        );
        let packet = replies.recv().expect("the lane's packet");
        assert_eq!(packet.bytes.as_ptr(), base, "the reader's own buffer");
        assert_eq!(packet.at, 16, "at the packet's offset");
        assert_eq!(packet.packet(), &want[..], "the datagram's own bytes");
        drop(packet);
        let returned = recycled.recv().expect("the pool's buffer");
        assert_eq!(returned.as_ptr(), base, "the same allocation comes back");

        let mut bytes = vec![7u8; 16];
        assert!(udp_datagram(
            &UdpDatagram {
                source: &[10, 0, 0, 2],
                destination: &[10, 0, 0, 1],
                source_port: 1234,
                destination_port: 4322,
                payload: b"hi",
            },
            &mut bytes,
        ));
        let base = bytes.as_ptr();
        let back = stack
            .deliver_udp(Buf::from(bytes), 16)
            .expect("no lane claims it");
        assert_eq!(
            back.as_ptr(),
            base,
            "and the packet comes back as it went in"
        );
    }
}

#[cfg(test)]
mod client_tests {
    use super::*;
    use std::time::Duration;

    /// How long a lane's thread gets to hand back a packet it was told to tunnel: the suite runs its 1 722 tests over four cores, so a starved lane is not a lost packet.
    const LANE_WAIT: Duration = Duration::from_secs(30);

    fn resolve_one(host: &str, port: u16) -> Vec<SocketAddr> {
        crate::proxy::resolve_endpoint(host, port)
            .into_iter()
            .collect()
    }

    fn config() -> DeviceConfig {
        DeviceConfig {
            secret: [0u8; 32],
            addresses: vec!["10.0.0.2".parse().unwrap()],
            peers: Vec::new(),
            mtu: 1420,
            reserved: [0u8; 3],
            is_client: Some(true),
            no_kernel_tun: true,
            large_segments: false,
            dns: Vec::new(),
        }
    }

    #[test]
    fn a_client_datagram_lane_returns_when_its_client_leaves() {
        crate::budgets::apply(&crate::config::Budgets {
            udp_idle: Some(Duration::from_secs(30)),
            ..Default::default()
        });
        let relay = UdpSocket::bind("127.0.0.1:0").expect("relay");
        let port = relay.local_addr().expect("address").port();
        let (associate, remote) = loopback().expect("pair");
        drop(remote);
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let thread_relay = relay.try_clone().expect("clone");
        let thread_config = config();
        let routes: UdpRoutes = Arc::default();
        let thread_routes = Arc::clone(&routes);
        crate::budgets::spawn(move || {
            let (to_tunnel, _) = std::sync::mpsc::channel();
            client_udp(
                &thread_relay,
                &thread_config,
                &to_tunnel,
                &thread_routes,
                Some(&associate),
                crate::proxy::control_peer(Some(&associate)),
                &resolve_one,
                0,
                None,
            );
            let _ = done_tx.send(());
        });
        let returned = done_rx.recv_timeout(Duration::from_secs(5));
        crate::budgets::clear();
        returned.expect("a closed control socket ends the lane");
        assert!(!routes.lock().expect("routes").contains_key(&port));
    }

    /// A preset split-lane cancel ends the lane on its first pass instead of parking until the idle budget, with no control connection to notice.
    #[test]
    fn a_cancelled_client_datagram_lane_returns_immediately() {
        crate::budgets::apply(&crate::config::Budgets {
            udp_idle: Some(Duration::from_secs(30)),
            ..Default::default()
        });
        let relay = UdpSocket::bind("127.0.0.1:0").expect("relay");
        let port = relay.local_addr().expect("address").port();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let thread_relay = relay.try_clone().expect("clone");
        let thread_config = config();
        let routes: UdpRoutes = Arc::default();
        let thread_routes = Arc::clone(&routes);
        let cancel = Arc::new(AtomicBool::new(true));
        crate::budgets::spawn(move || {
            let (to_tunnel, _) = std::sync::mpsc::channel();
            client_udp(
                &thread_relay,
                &thread_config,
                &to_tunnel,
                &thread_routes,
                None,
                None,
                &resolve_one,
                0,
                Some(&cancel),
            );
            let _ = done_tx.send(());
        });
        let returned = done_rx.recv_timeout(Duration::from_secs(5));
        crate::budgets::clear();
        returned.expect("a preset cancel ends the lane without waiting out the idle budget");
        assert!(!routes.lock().expect("routes").contains_key(&port));
    }

    #[test]
    fn a_quiet_client_datagram_lane_returns_on_the_idle_budget() {
        crate::budgets::apply(&crate::config::Budgets {
            udp_idle: Some(Duration::from_millis(250)),
            ..Default::default()
        });
        let relay = UdpSocket::bind("127.0.0.1:0").expect("relay");
        let port = relay.local_addr().expect("address").port();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let thread_relay = relay.try_clone().expect("clone");
        let thread_config = config();
        let routes: UdpRoutes = Arc::default();
        let thread_routes = Arc::clone(&routes);
        crate::budgets::spawn(move || {
            let (to_tunnel, _) = std::sync::mpsc::channel();
            client_udp(
                &thread_relay,
                &thread_config,
                &to_tunnel,
                &thread_routes,
                None,
                None,
                &resolve_one,
                0,
                None,
            );
            let _ = done_tx.send(());
        });
        let returned = done_rx.recv_timeout(Duration::from_secs(5));
        crate::budgets::clear();
        returned.expect("a quiet lane ends on its idle budget");
        assert!(!routes.lock().expect("routes").contains_key(&port));
    }

    #[test]
    fn a_devices_udp_idle_overrides_the_tree_budget_for_client_lanes() {
        crate::budgets::apply(&crate::config::Budgets {
            udp_idle: Some(Duration::from_secs(30)),
            ..Default::default()
        });
        let relay = UdpSocket::bind("127.0.0.1:0").expect("relay");
        let port = relay.local_addr().expect("address").port();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let thread_relay = relay.try_clone().expect("clone");
        let thread_config = config();
        let routes: UdpRoutes = Arc::default();
        let thread_routes = Arc::clone(&routes);
        crate::budgets::spawn(move || {
            let (to_tunnel, _) = std::sync::mpsc::channel();
            client_udp_with_idle(
                &thread_relay,
                &thread_config,
                &to_tunnel,
                &thread_routes,
                None,
                None,
                &resolve_one,
                0,
                None,
                Some(Duration::from_millis(100)),
            );
            let _ = done_tx.send(());
        });
        let returned = done_rx.recv_timeout(Duration::from_secs(5));
        crate::budgets::clear();
        returned.expect("a quiet lane ends on its device's idle budget");
        assert!(!routes.lock().expect("routes").contains_key(&port));
    }

    #[test]
    fn a_client_datagram_lane_frames_and_unframes() {
        let relay = UdpSocket::bind("127.0.0.1:0").expect("relay");
        let relay_address = relay.local_addr().expect("address");
        let app = UdpSocket::bind("127.0.0.1:0").expect("app");
        app.set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        let (to_tunnel, packets) = std::sync::mpsc::channel();
        let routes: UdpRoutes = Arc::default();
        let thread_relay = relay.try_clone().expect("clone");
        let thread_config = config();
        let thread_routes = Arc::clone(&routes);
        std::thread::spawn(move || {
            client_udp(
                &thread_relay,
                &thread_config,
                &to_tunnel,
                &thread_routes,
                None,
                None,
                &resolve_one,
                0,
                None,
            );
        });
        let port = relay_address.port();
        for _ in 0..100 {
            if routes.lock().expect("routes").contains_key(&port) {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(routes.lock().expect("routes").contains_key(&port));

        let target: SocketAddr = "192.0.2.1:53".parse().unwrap();
        let mut buf = Vec::new();
        let frame = crate::proxy::socks_udp_frame(&mut buf, &target, b"query");
        app.send_to(frame, relay_address).expect("send");
        let inner = packets.recv_timeout(LANE_WAIT).expect("inner");
        let datagram = udp_from_packet(&inner).expect("packet");
        assert_eq!(datagram.source_port, port);
        assert_eq!(datagram.destination_port, 53);
        assert_eq!(datagram.payload, b"query");

        let source = ip_bytes(target.ip());
        let destination = ip_bytes("10.0.0.2".parse().unwrap());
        let mut reply = Vec::new();
        let answer = UdpDatagram {
            source: &source,
            destination: &destination,
            source_port: 53,
            destination_port: port,
            payload: b"answer",
        };
        assert!(udp_datagram(&answer, &mut reply));
        routes
            .lock()
            .expect("routes")
            .get(&port)
            .expect("lane")
            .send(LanePacket {
                bytes: Buf::from(reply),
                at: 0,
                recycle: None,
            })
            .expect("reply");
        let mut received = [0u8; 2048];
        let (n, _) = app.recv_from(&mut received).expect("framed reply");
        let (remote, payload) = crate::proxy::parse_socks_udp(&received[..n]).expect("frame");
        assert_eq!(remote, target);
        assert_eq!(payload, b"answer");
    }

    #[test]
    fn a_fixed_datagram_lane_forwards_payloads_verbatim_both_ways() {
        let relay = UdpSocket::bind("127.0.0.1:0").expect("relay");
        let relay_address = relay.local_addr().expect("address");
        let app = UdpSocket::bind("127.0.0.1:0").expect("app");
        app.set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        let (to_tunnel, packets) = std::sync::mpsc::channel();
        let routes: UdpRoutes = Arc::default();
        let stop = Arc::new(AtomicBool::new(false));
        let thread_relay = relay.try_clone().expect("clone");
        let thread_config = config();
        let thread_routes = Arc::clone(&routes);
        let thread_stop = Arc::clone(&stop);
        let target: SocketAddr = "192.0.2.9:2408".parse().unwrap();
        std::thread::spawn(move || {
            client_udp_forward(
                &thread_relay,
                &thread_config,
                &to_tunnel,
                &thread_routes,
                target,
                0,
                ForwardControl {
                    stop: thread_stop,
                    ready: None,
                    port: None,
                    preclaimed: None,
                },
            );
        });
        let port = relay_address.port();
        for _ in 0..100 {
            if routes.lock().expect("routes").contains_key(&port) {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(routes.lock().expect("routes").contains_key(&port));

        app.send_to(b"handshake", relay_address).expect("send");
        let inner = packets.recv_timeout(LANE_WAIT).expect("inner");
        let datagram = udp_from_packet(&inner).expect("packet");
        assert_eq!(datagram.source, ip_bytes("10.0.0.2".parse().unwrap()));
        assert_eq!(datagram.source_port, port);
        assert_eq!(datagram.destination_port, 2408);
        assert_eq!(datagram.payload, b"handshake");

        let source = ip_bytes(target.ip());
        let destination = ip_bytes("10.0.0.2".parse().unwrap());
        let mut reply = Vec::new();
        let answer = UdpDatagram {
            source: &source,
            destination: &destination,
            source_port: 2408,
            destination_port: port,
            payload: b"response",
        };
        assert!(udp_datagram(&answer, &mut reply));
        routes
            .lock()
            .expect("routes")
            .get(&port)
            .expect("lane")
            .send(LanePacket {
                bytes: Buf::from(reply),
                at: 0,
                recycle: None,
            })
            .expect("reply");
        let mut received = [0u8; 2048];
        let (n, _) = app.recv_from(&mut received).expect("reply");
        assert_eq!(&received[..n], b"response");

        stop.store(true, Ordering::Relaxed);
        for _ in 0..100 {
            if !routes.lock().expect("routes").contains_key(&port) {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("the stopped lane left its port behind");
    }

    /// A client datagram name races every answer it was given.
    #[test]
    fn a_client_datagram_name_races_every_supplied_answer() {
        let relay = UdpSocket::bind("127.0.0.1:0").expect("relay");
        let relay_address = relay.local_addr().expect("address");
        let app = UdpSocket::bind("127.0.0.1:0").expect("app");
        app.set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        let (to_tunnel, packets) = std::sync::mpsc::channel();
        let routes: UdpRoutes = Arc::default();
        let thread_relay = relay.try_clone().expect("clone");
        let thread_config = config();
        let thread_routes = Arc::clone(&routes);
        let targets: Vec<SocketAddr> = vec![
            "192.0.2.7:53".parse().unwrap(),
            "192.0.2.8:53".parse().unwrap(),
        ];
        let wanted = targets.clone();
        std::thread::spawn(move || {
            client_udp(
                &thread_relay,
                &thread_config,
                &to_tunnel,
                &thread_routes,
                None,
                None,
                &|host, port| {
                    if host == "other.test" {
                        assert_eq!(port, 54);
                        return vec![
                            "192.0.2.9:54".parse().unwrap(),
                            "192.0.2.10:54".parse().unwrap(),
                        ];
                    }
                    assert_eq!(host, "example.test");
                    assert_eq!(port, 53);
                    wanted.clone()
                },
                0,
                None,
            );
        });
        let port = relay_address.port();
        for _ in 0..100 {
            if routes.lock().expect("routes").contains_key(&port) {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(routes.lock().expect("routes").contains_key(&port));

        let name = b"example.test";
        let mut frame = vec![0, 0, 0, 3, name.len() as u8];
        frame.extend_from_slice(name);
        frame.extend_from_slice(&53u16.to_be_bytes());
        frame.extend_from_slice(b"query");
        app.send_to(&frame, relay_address).expect("send");
        let mut sent = Vec::new();
        for _ in 0..targets.len() {
            let inner = packets.recv_timeout(LANE_WAIT).expect("inner");
            let datagram = udp_from_packet(&inner).expect("packet");
            assert_eq!(datagram.destination_port, 53);
            assert_eq!(datagram.payload, b"query");
            sent.push(socket_addr(datagram.destination, 53).expect("target"));
        }
        sent.sort();
        let mut expected = targets;
        expected.sort();
        assert_eq!(sent, expected);
    }

    /// A lane datagram wider than the tunnel limit takes the same fragmentation path as the
    /// stack's other sends instead of reaching the carrier as one oversized record.
    #[test]
    fn a_lane_datagram_is_split_to_the_tunnel_limit() {
        let (to_tunnel, packets) = std::sync::mpsc::channel();
        let to_tunnel: ToTunnel = to_tunnel.into();
        let mut config = config();
        config.mtu = 576;
        let headroom = WG_TAG_SIZE;
        assert!(lane_send(
            &config,
            1234,
            "192.0.2.1:53".parse().expect("target"),
            &[0x5a; 2_000],
            &to_tunnel,
            headroom,
        ));
        let mut fragments = Vec::new();
        while let Ok(packet) = packets.try_recv() {
            let total = u16::from_be_bytes([packet[headroom + 2], packet[headroom + 3]]);
            assert!(
                usize::from(total) <= config.mtu,
                "a fragment exceeds the limit"
            );
            fragments.push(packet);
        }
        assert!(
            fragments.len() > 1,
            "a {} byte datagram reached the carrier unsplit",
            2_000
        );
    }

    /// A replied datagram lane sends the next datagram only to the winner.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn a_replied_client_datagram_lane_sends_the_next_datagram_only_to_the_winner() {
        crate::budgets::apply(&crate::config::Budgets {
            udp_idle: Some(Duration::from_secs(300)),
            ..Default::default()
        });
        let relay = UdpSocket::bind("127.0.0.1:0").expect("relay");
        let relay_address = relay.local_addr().expect("address");
        let app = UdpSocket::bind("127.0.0.1:0").expect("app");
        app.set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        let (to_tunnel, packets) = std::sync::mpsc::channel();
        let routes: UdpRoutes = Arc::default();
        let thread_relay = relay.try_clone().expect("clone");
        let thread_config = config();
        let thread_routes = Arc::clone(&routes);
        let targets: Vec<SocketAddr> = vec![
            "192.0.2.7:53".parse().unwrap(),
            "192.0.2.8:53".parse().unwrap(),
        ];
        let wanted = targets.clone();
        crate::budgets::spawn(move || {
            client_udp(
                &thread_relay,
                &thread_config,
                &to_tunnel,
                &thread_routes,
                None,
                None,
                &|host, port| {
                    if host == "other.test" {
                        assert_eq!(port, 54);
                        return vec![
                            "192.0.2.9:54".parse().unwrap(),
                            "192.0.2.10:54".parse().unwrap(),
                        ];
                    }
                    assert_eq!(host, "example.test");
                    assert_eq!(port, 53);
                    wanted.clone()
                },
                0,
                None,
            );
        });
        let port = relay_address.port();
        for _ in 0..100 {
            if routes.lock().expect("routes").contains_key(&port) {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(routes.lock().expect("routes").contains_key(&port));

        let name = b"example.test";
        let mut frame = vec![0, 0, 0, 3, name.len() as u8];
        frame.extend_from_slice(name);
        frame.extend_from_slice(&53u16.to_be_bytes());
        frame.extend_from_slice(b"query");
        app.send_to(&frame, relay_address).expect("send");
        let mut raced = Vec::new();
        let mut source_port = 0;
        for _ in 0..targets.len() {
            let inner = packets.recv_timeout(LANE_WAIT).expect("inner");
            let datagram = udp_from_packet(&inner).expect("packet");
            if source_port == 0 {
                source_port = datagram.source_port;
            }
            assert_eq!(datagram.source_port, source_port, "one port per name");
            raced.push(socket_addr(datagram.destination, 53).expect("target"));
        }
        assert_eq!(raced, targets, "the first datagram races every answer");
        assert_ne!(source_port, port, "a name gets its own tunnel source port");

        let winner = targets[0];
        let mut source_room = [0u8; 16];
        let source = ip_bytes_into(winner.ip(), &mut source_room);
        let mut reply = Vec::new();
        assert!(udp_datagram(
            &UdpDatagram {
                source,
                destination: &[10, 0, 0, 2],
                source_port: winner.port(),
                destination_port: source_port,
                payload: b"answer",
            },
            &mut reply,
        ));
        routes
            .lock()
            .expect("routes")
            .get(&source_port)
            .expect("lane")
            .send(LanePacket {
                bytes: Buf::from(reply),
                at: 0,
                recycle: None,
            })
            .expect("reply");

        let mut received = [0u8; 2048];
        let (n, _) = app.recv_from(&mut received).expect("framed reply");
        let (remote, payload) = crate::proxy::parse_socks_udp(&received[..n]).expect("frame");
        assert_eq!(remote, winner);
        assert_eq!(payload, b"answer");

        let loser = targets[1];
        let mut source_room = [0u8; 16];
        let source = ip_bytes_into(loser.ip(), &mut source_room);
        let mut reply = Vec::new();
        assert!(udp_datagram(
            &UdpDatagram {
                source,
                destination: &[10, 0, 0, 2],
                source_port: loser.port(),
                destination_port: source_port,
                payload: b"loser",
            },
            &mut reply,
        ));
        routes
            .lock()
            .expect("routes")
            .get(&port)
            .expect("lane")
            .send(LanePacket {
                bytes: Buf::from(reply),
                at: 0,
                recycle: None,
            })
            .expect("reply");

        app.send_to(&frame, relay_address).expect("send again");
        let inner = packets.recv_timeout(LANE_WAIT).unwrap_or_else(|error| {
            let alive = routes
                .lock()
                .is_ok_and(|table| table.contains_key(&source_port));
            panic!("inner: {error} (lane alive: {alive})");
        });
        let datagram = udp_from_packet(&inner).expect("packet");
        assert_eq!(
            socket_addr(datagram.destination, 53).expect("target"),
            winner
        );
        app.set_read_timeout(Some(Duration::from_millis(150)))
            .expect("timeout");
        assert!(
            app.recv_from(&mut received).is_err(),
            "a reply from outside the pinned target is dropped"
        );
        app.set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        assert!(
            packets.recv_timeout(Duration::from_millis(150)).is_err(),
            "a replied lane must not fan the next datagram out"
        );

        let name = b"other.test";
        let mut other = vec![0, 0, 0, 3, name.len() as u8];
        other.extend_from_slice(name);
        other.extend_from_slice(&54u16.to_be_bytes());
        other.extend_from_slice(b"other");
        app.send_to(&other, relay_address).expect("send other");
        let mut raced = Vec::new();
        let mut other_port = 0;
        for _ in 0..2 {
            let inner = packets.recv_timeout(LANE_WAIT).unwrap_or_else(|error| {
                let alive = routes
                    .lock()
                    .is_ok_and(|table| table.contains_key(&source_port));
                panic!("inner: {error} (lane alive: {alive})");
            });
            let datagram = udp_from_packet(&inner).expect("packet");
            assert_eq!(datagram.destination_port, 54);
            other_port = datagram.source_port;
            raced.push(socket_addr(datagram.destination, 54).expect("target"));
        }
        assert_ne!(other_port, source_port, "each name races on its own port");
        assert_eq!(
            raced,
            vec![
                "192.0.2.9:54".parse::<SocketAddr>().unwrap(),
                "192.0.2.10:54".parse::<SocketAddr>().unwrap()
            ],
            "another destination on the same lane still races"
        );
        crate::budgets::clear();
    }

    /// A consumed device token returns its slot with the same allocation and capacity.
    #[test]
    fn a_queue_token_returns_the_received_buffer() {
        let (recycle, recycled) = mpsc::channel();
        let mut device = QueueDevice::new(1500, 16);
        device.recycle = Some(recycle);
        let mut buffer = vec![0u8; 1500];
        buffer[16..19].copy_from_slice(b"tcp");
        let base = buffer.as_ptr();
        let capacity = buffer.capacity();
        device.push(Buf::from(buffer), 16);
        let (token, _) = device.receive(Instant::from_millis(0)).expect("a token");
        token.consume(|bytes| assert_eq!(&bytes[..3], b"tcp"));
        let back = recycled.try_recv().expect("the slot comes back");
        assert_eq!(back.as_ptr(), base);
        assert_eq!(back.capacity(), capacity);
    }

    /// A Packet Too Big lowers the device MTU once and never widens it.
    #[test]
    fn a_packet_too_big_narrows_the_device_mtu() {
        let mut inner = vec![0u8; 28];
        inner[0] = 0x45;
        inner[2..4].copy_from_slice(&28u16.to_be_bytes());
        inner[8] = 64;
        inner[9] = PROTOCOL_UDP;
        inner[12..16].copy_from_slice(&[10, 0, 0, 2]);
        inner[16..20].copy_from_slice(&[198, 51, 100, 7]);
        let too_big =
            ferrox_core::foxy::connectip::icmp_too_large(&inner, 1170).expect("a v4 answer");
        let mut device = QueueDevice::new(1420, 0);
        assert!(device.absorb(&too_big));
        assert_eq!(device.capabilities().max_transmission_unit, 1170);
        assert!(!device.absorb(&too_big), "never wider again");

        let mut inner = vec![0u8; 48];
        inner[0] = 0x60;
        inner[4..6].copy_from_slice(&8u16.to_be_bytes());
        inner[6] = PROTOCOL_UDP;
        inner[7] = 64;
        inner[24..40]
            .copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7]);
        let too_big =
            ferrox_core::foxy::connectip::icmp_too_large(&inner, 1280).expect("a v6 answer");
        let mut device = QueueDevice::new(1420, 0);
        assert!(device.absorb(&too_big));
        assert_eq!(device.capabilities().max_transmission_unit, 1280);

        let mut forged = too_big;
        forged[40] = 3;
        assert!(!device.absorb(&forged), "not a packet too big");
    }
    /// A learned MTU reaches the SYN's advertised segment size.
    #[test]
    fn a_learned_mtu_reaches_the_client_segment_size() {
        let config = DeviceConfig {
            secret: [0u8; 32],
            addresses: vec!["10.0.0.2".parse().unwrap()],
            peers: vec![crate::wireguard::PeerConfig {
                public: [0u8; 32],
                preshared: [0; 32],
                endpoint: None,
                endpoints: Vec::new(),
                keepalive: 0,
                allowed: vec![("0.0.0.0".parse().unwrap(), 0)],
            }],
            mtu: 1420,
            reserved: [0u8; 3],
            is_client: Some(true),
            no_kernel_tun: true,
            large_segments: false,
            dns: Vec::new(),
        };
        let (to_tunnel, packets) = std::sync::mpsc::channel();
        let mut stack = ClientStack::new(&config, to_tunnel, 0, TUNNEL_FRAGMENT);
        let mut inner = vec![0u8; 28];
        inner[0] = 0x45;
        inner[2..4].copy_from_slice(&28u16.to_be_bytes());
        inner[8] = 64;
        inner[9] = PROTOCOL_UDP;
        inner[12..16].copy_from_slice(&[10, 0, 0, 2]);
        inner[16..20].copy_from_slice(&[198, 51, 100, 7]);
        let too_big =
            ferrox_core::foxy::connectip::icmp_too_large(&inner, 600).expect("a v4 answer");
        receive_client(
            &mut stack,
            Packet {
                peer: [0u8; 32],
                bytes: Buf::from(too_big),
                at: 0,
            },
        );

        let (app, proxy) = loopback().expect("pair");
        stack
            .connect(ClientFlow {
                client: proxy,
                destinations: vec!["192.0.2.1:80".parse().expect("destination")],
                prefix: Vec::new(),
                lease: None,
                ready: None,
                cancelled: None,
            })
            .expect("connect");
        stack.poll();
        let syn = packets.recv_timeout(LANE_WAIT).expect("SYN");
        let header = usize::from(syn[0] & 0x0f) * 4;
        let options = header + 20..header + usize::from(syn[header + 12] >> 4) * 4;
        let mut at = options.start;
        let mut mss = None;
        while at < options.end {
            match syn[at] {
                0 => break,
                1 => at += 1,
                kind => {
                    let len = usize::from(syn[at + 1]);
                    if kind == 2 && len == 4 {
                        mss = Some(u16::from_be_bytes([syn[at + 2], syn[at + 3]]));
                    }
                    at += len;
                }
            }
        }
        assert!(
            usize::from(mss.expect("a SYN advertises MSS")) <= 600 - 20 - 20,
            "the SYN advertises the learned MTU's segment size"
        );
        drop(app);
    }

    /// A MASQUE client has no peer table, so its own Packet Too Big still narrows the path.
    #[test]
    fn a_packet_too_big_narrows_a_client_without_peers() {
        let config = DeviceConfig {
            secret: [0u8; 32],
            addresses: vec!["10.0.0.2".parse().unwrap()],
            peers: Vec::new(),
            mtu: 1420,
            reserved: [0u8; 3],
            is_client: Some(true),
            no_kernel_tun: true,
            large_segments: false,
            dns: Vec::new(),
        };
        let (to_tunnel, _) = std::sync::mpsc::channel();
        let mut stack = ClientStack::new(&config, to_tunnel, 0, TUNNEL_FRAGMENT);
        let mut inner = vec![0u8; 28];
        inner[0] = 0x45;
        inner[2..4].copy_from_slice(&28u16.to_be_bytes());
        inner[8] = 64;
        inner[9] = PROTOCOL_UDP;
        inner[12..16].copy_from_slice(&[10, 0, 0, 2]);
        inner[16..20].copy_from_slice(&[198, 51, 100, 7]);
        let too_big =
            ferrox_core::foxy::connectip::icmp_too_large(&inner, 1200).expect("a v4 answer");
        receive_client(
            &mut stack,
            Packet {
                peer: [0u8; 32],
                bytes: Buf::from(too_big),
                at: 0,
            },
        );
        assert_eq!(
            stack.device.capabilities().max_transmission_unit,
            1200,
            "the client without peers ignored its own Packet Too Big"
        );
    }

    /// One peer's Packet Too Big does not narrow another peer's path.
    #[test]
    fn a_peer_cannot_narrow_another_peers_path() {
        let config = DeviceConfig {
            secret: [0u8; 32],
            addresses: vec!["10.0.0.2".parse().unwrap()],
            peers: vec![
                crate::wireguard::PeerConfig {
                    public: [0x11; 32],
                    preshared: [0; 32],
                    endpoint: None,
                    endpoints: Vec::new(),
                    keepalive: 0,
                    allowed: vec![("198.51.100.0".parse().unwrap(), 24)],
                },
                crate::wireguard::PeerConfig {
                    public: [0x22; 32],
                    preshared: [0; 32],
                    endpoint: None,
                    endpoints: Vec::new(),
                    keepalive: 0,
                    allowed: vec![("203.0.113.0".parse().unwrap(), 24)],
                },
            ],
            mtu: 1420,
            reserved: [0u8; 3],
            is_client: Some(true),
            no_kernel_tun: true,
            large_segments: true,
            dns: Vec::new(),
        };
        let (to_tunnel, _) = std::sync::mpsc::channel();
        let mut stack = ClientStack::new(&config, to_tunnel, 0, TUNNEL_FRAGMENT);
        let mut inner = vec![0u8; 28];
        inner[0] = 0x45;
        inner[2..4].copy_from_slice(&28u16.to_be_bytes());
        inner[8] = 64;
        inner[9] = PROTOCOL_UDP;
        inner[12..16].copy_from_slice(&[10, 0, 0, 2]);
        inner[16..20].copy_from_slice(&[203, 0, 113, 7]);
        let too_big =
            ferrox_core::foxy::connectip::icmp_too_large(&inner, 1000).expect("a v4 answer");
        receive_client(
            &mut stack,
            Packet {
                peer: [0x11; 32],
                bytes: Buf::from(too_big),
                at: 0,
            },
        );
        assert_eq!(
            stack.device.capabilities().max_transmission_unit,
            INNER_MTU,
            "one peer narrowed another peer's path"
        );
    }

    /// One peer's Packet Too Big does not narrow the MTU another peer uses.
    #[test]
    fn a_peer_cannot_narrow_the_mtu_another_peer_uses() {
        let config = DeviceConfig {
            secret: [0u8; 32],
            addresses: vec!["10.0.0.2".parse().unwrap()],
            peers: vec![
                crate::wireguard::PeerConfig {
                    public: [0x11; 32],
                    preshared: [0; 32],
                    endpoint: None,
                    endpoints: Vec::new(),
                    keepalive: 0,
                    allowed: vec![("0.0.0.0".parse().unwrap(), 0)],
                },
                crate::wireguard::PeerConfig {
                    public: [0x22; 32],
                    preshared: [0; 32],
                    endpoint: None,
                    endpoints: Vec::new(),
                    keepalive: 0,
                    allowed: vec![("0.0.0.0".parse().unwrap(), 0)],
                },
            ],
            mtu: 1420,
            reserved: [0u8; 3],
            is_client: Some(true),
            no_kernel_tun: true,
            large_segments: true,
            dns: Vec::new(),
        };
        let (to_tunnel, _) = std::sync::mpsc::channel();
        let mut stack = ClientStack::new(&config, to_tunnel, 0, TUNNEL_FRAGMENT);
        let mut inner = vec![0u8; 28];
        inner[0] = 0x45;
        inner[2..4].copy_from_slice(&28u16.to_be_bytes());
        inner[8] = 64;
        inner[9] = PROTOCOL_UDP;
        inner[12..16].copy_from_slice(&[10, 0, 0, 2]);
        inner[16..20].copy_from_slice(&[198, 51, 100, 7]);
        let too_big =
            ferrox_core::foxy::connectip::icmp_too_large(&inner, 600).expect("a v4 answer");
        receive_client(
            &mut stack,
            Packet {
                peer: [0x11; 32],
                bytes: Buf::from(too_big),
                at: 0,
            },
        );
        assert_eq!(
            stack.device.capabilities().max_transmission_unit,
            INNER_MTU,
            "one peer narrowed the MTU every peer shares"
        );
    }

    fn named_udp_frame(name: &str) -> Vec<u8> {
        let mut frame = vec![0, 0, 0, 3, name.len() as u8];
        frame.extend_from_slice(name.as_bytes());
        frame.extend_from_slice(&53u16.to_be_bytes());
        frame.extend_from_slice(b"q");
        frame
    }

    #[test]
    fn a_full_name_budget_drops_the_datagram_not_the_lane() {
        crate::budgets::apply(&crate::config::Budgets {
            udp_idle: Some(Duration::from_secs(30)),
            ..Default::default()
        });
        let relay = UdpSocket::bind("127.0.0.1:0").expect("relay");
        let relay_address = relay.local_addr().expect("address");
        let port = relay_address.port();
        let app = UdpSocket::bind("127.0.0.1:0").expect("app");
        app.set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        let (to_tunnel, _packets) = std::sync::mpsc::channel();
        let routes: UdpRoutes = Arc::default();
        let thread_relay = relay.try_clone().expect("clone");
        let thread_routes = Arc::clone(&routes);
        std::thread::spawn(move || {
            let resolve = |_: &str, _: u16| Vec::new();
            client_udp(
                &thread_relay,
                &config(),
                &to_tunnel,
                &thread_routes,
                None,
                None,
                &resolve,
                0,
                None,
            );
        });
        for _ in 0..100 {
            if routes.lock().expect("routes").contains_key(&port) {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(routes.lock().expect("routes").contains_key(&port));

        for index in 0..LANE_PORTS - 1 {
            let name = format!("n{index}.example");
            app.send_to(&named_udp_frame(&name), relay_address)
                .expect("send");
            let want = index + 2;
            let deadline = std::time::Instant::now() + Duration::from_secs(2);
            while routes.lock().expect("routes").len() < want {
                assert!(
                    std::time::Instant::now() < deadline,
                    "the name {name} was lost"
                );
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        let overflow = named_udp_frame("overflow.example");
        for _ in 0..10 {
            app.send_to(&overflow, relay_address).expect("send");
        }
        std::thread::sleep(Duration::from_millis(50));
        assert!(
            routes.lock().expect("routes").contains_key(&port),
            "a full name budget removed the whole lane"
        );
    }
}

#[cfg(all(test, unix))]
mod readiness_tests {
    use super::*;
    use std::os::unix::net::UnixStream;

    #[test]
    fn readiness_names_only_the_stream_with_bytes() {
        let (first, mut first_peer) = UnixStream::pair().expect("first pair");
        let (second, _second_peer) = UnixStream::pair().expect("second pair");
        let locals = [Connection::from(first), Connection::from(second)];
        let mut readiness = Readiness::new();
        assert_eq!(readiness.sync_locals(locals.iter()), &[false, false]);
        first_peer.write_all(b"x").expect("write");
        assert_eq!(readiness.sync_locals(locals.iter()), &[true, false]);
    }
}

#[cfg(test)]
mod inbound_tests {
    use super::*;

    #[test]
    fn tcp_flow_reads_the_inner_tuple_and_flags() {
        let mut packet = vec![0u8; 40];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&40u16.to_be_bytes());
        packet[9] = PROTOCOL_TCP;
        packet[12..16].copy_from_slice(&[100, 64, 0, 1]);
        packet[16..20].copy_from_slice(&[100, 64, 0, 2]);
        packet[20..22].copy_from_slice(&44321u16.to_be_bytes());
        packet[22..24].copy_from_slice(&443u16.to_be_bytes());
        packet[33] = 0x12;
        assert_eq!(
            tcp_flow(&packet),
            Some((
                IpAddr::from([100, 64, 0, 1]),
                44321,
                IpAddr::from([100, 64, 0, 2]),
                443,
                0x12
            ))
        );
    }
}

#[cfg(test)]
mod retx_tests {
    use super::*;

    fn packet(
        src: [u8; 4],
        dst: [u8; 4],
        ports: (u16, u16),
        seq: u32,
        ack: u32,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let (sport, dport) = ports;
        let total = 20 + 20 + payload.len();
        let mut p = vec![0u8; total];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[8] = 64;
        p[9] = 6;
        p[12..16].copy_from_slice(&src);
        p[16..20].copy_from_slice(&dst);
        p[20..22].copy_from_slice(&sport.to_be_bytes());
        p[22..24].copy_from_slice(&dport.to_be_bytes());
        p[24..28].copy_from_slice(&seq.to_be_bytes());
        p[28..32].copy_from_slice(&ack.to_be_bytes());
        p[32] = 5 << 4;
        p[33] = flags;
        p[34..36].copy_from_slice(&65535u16.to_be_bytes());
        p[40..].copy_from_slice(payload);
        let header = ipv4_checksum(&p[..20]);
        p[10..12].copy_from_slice(&header.to_be_bytes());
        p[36..38].copy_from_slice(&0u16.to_be_bytes());
        let checksum = tcp_checksum(&src, &dst, &p[20..]);
        p[36..38].copy_from_slice(&checksum.to_be_bytes());
        p
    }

    fn ack(src: [u8; 4], dst: [u8; 4], ports: (u16, u16), ack: u32) -> Vec<u8> {
        packet(src, dst, ports, 1, ack, 0x10, &[])
    }

    fn sack_ack(
        src: [u8; 4],
        dst: [u8; 4],
        ports: (u16, u16),
        ack: u32,
        blocks: &[(u32, u32)],
    ) -> Vec<u8> {
        let (sport, dport) = ports;
        let mut options = vec![5u8, (2 + 8 * blocks.len()) as u8];
        for &(start, end) in blocks {
            options.extend_from_slice(&start.to_be_bytes());
            options.extend_from_slice(&end.to_be_bytes());
        }
        while options.len() % 4 != 0 {
            options.push(1);
        }
        let tcp_header = 20 + options.len();
        let total = 20 + tcp_header;
        let mut p = vec![0u8; total];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[8] = 64;
        p[9] = 6;
        p[12..16].copy_from_slice(&src);
        p[16..20].copy_from_slice(&dst);
        p[20..22].copy_from_slice(&sport.to_be_bytes());
        p[22..24].copy_from_slice(&dport.to_be_bytes());
        p[24..28].copy_from_slice(&1u32.to_be_bytes());
        p[28..32].copy_from_slice(&ack.to_be_bytes());
        p[32] = ((tcp_header / 4) as u8) << 4;
        p[33] = 0x10;
        p[34..36].copy_from_slice(&65535u16.to_be_bytes());
        p[40..40 + options.len()].copy_from_slice(&options);
        let header = ipv4_checksum(&p[..20]);
        p[10..12].copy_from_slice(&header.to_be_bytes());
        p[36..38].copy_from_slice(&0u16.to_be_bytes());
        let checksum = tcp_checksum(&src, &dst, &p[20..]);
        p[36..38].copy_from_slice(&checksum.to_be_bytes());
        p
    }

    fn checksum_valid(packet: &[u8]) -> bool {
        let Some((ip_header, _, total)) = tcp_view(packet) else {
            return false;
        };
        if packet[0] >> 4 == 4 && ipv4_checksum(&packet[..ip_header]) != 0 {
            return false;
        }
        let mut segment = packet[ip_header..total].to_vec();
        let expected = u16::from_be_bytes([segment[16], segment[17]]);
        segment[16..18].copy_from_slice(&0u16.to_be_bytes());
        tcp_checksum(&packet[12..16], &packet[16..20], &segment) == expected
    }

    #[test]
    fn the_head_is_retransmitted_and_acknowledged_segments_are_pruned() {
        let now = StdInstant::now();
        let peer = [10, 0, 0, 2];
        let local = [10, 0, 0, 1];
        let mut retx = Retx::default();
        let first = packet(local, peer, (80, 40000), 1001, 1, 0x18, &[1; 100]);
        let second = packet(local, peer, (80, 40000), 1101, 1, 0x18, &[2; 100]);
        assert!(
            retx.record(parse_tcp(&first).unwrap(), &first, 0, now)
                .is_some()
        );
        assert!(
            retx.record(parse_tcp(&second).unwrap(), &second, 0, now)
                .is_some()
        );
        assert_eq!(
            retx.due(now + Duration::from_millis(1)),
            Vec::<Vec<u8>>::new()
        );
        assert_eq!(retx.due(now + RETX_INITIAL_RTO), vec![first.clone()]);
        let acked_at = now + RETX_INITIAL_RTO + Duration::from_millis(1);
        retx.observe(&ack(peer, local, (40000, 80), 1101), acked_at);
        let flow = retx.flows.values().next().expect("flow");
        assert_eq!(flow.una, 1101);
        assert_eq!(flow.segments.len(), 1);
        assert_eq!(flow.segments.front().unwrap().packet, second);
    }

    #[test]
    fn a_fin_ack_removes_the_flow_and_rst_clears_it() {
        let now = StdInstant::now();
        let peer = [10, 0, 0, 2];
        let local = [10, 0, 0, 1];
        let mut retx = Retx::default();
        let fin = packet(local, peer, (80, 40000), 1001, 1, 0x19, &[3; 10]);
        assert!(
            retx.record(parse_tcp(&fin).unwrap(), &fin, 0, now)
                .is_some()
        );
        retx.observe(
            &ack(peer, local, (40000, 80), 1012),
            now + Duration::from_millis(1),
        );
        assert!(retx.flows.values().all(|flow| flow.segments.is_empty()));
        let data = packet(local, peer, (80, 40000), 1012, 1, 0x18, &[4; 10]);
        assert!(
            retx.record(parse_tcp(&data).unwrap(), &data, 0, now)
                .is_some()
        );
        let rst = packet(peer, local, (40000, 80), 1012, 1, 0x14, &[]);
        retx.observe(&rst, now);
        assert_eq!(retx.flows.len(), 0);
    }

    #[test]
    fn sack_retransmits_the_hole_ahead_of_the_sacked_segment() {
        let now = StdInstant::now();
        let peer = [10, 0, 0, 2];
        let local = [10, 0, 0, 1];
        let mut retx = Retx::default();
        let first = packet(local, peer, (80, 40000), 1001, 1, 0x18, &[5; 100]);
        let second = packet(local, peer, (80, 40000), 1101, 1, 0x18, &[6; 100]);
        assert!(
            retx.record(parse_tcp(&first).unwrap(), &first, 0, now)
                .is_some()
        );
        assert!(
            retx.record(parse_tcp(&second).unwrap(), &second, 0, now)
                .is_some()
        );
        let nr = sack_ack(peer, local, (40000, 80), 1001, &[(1101, 1201)]);
        retx.observe(&nr, now + Duration::from_millis(1));
        let flow = retx.flows.values().next().expect("flow");
        assert!(flow.need_retx);
        assert!(
            flow.segments
                .iter()
                .any(|seg| seg.seq == 1101 && seg.sacked)
        );
        assert_eq!(
            retx.due(now + Duration::from_millis(2)),
            vec![first],
            "sack retransmits the hole without waiting for the rto"
        );
        assert_eq!(
            retx.due(now + Duration::from_millis(3)),
            Vec::<Vec<u8>>::new(),
            "a retransmitted hole is not sent again until a timeout"
        );
        retx.observe(
            &ack(peer, local, (40000, 80), 1201),
            now + Duration::from_millis(5),
        );
        assert!(retx.flows.values().all(|flow| flow.segments.is_empty()));
    }

    #[test]
    fn multiple_sack_blocks_retransmit_each_hole_and_ignore_the_sacked_spans() {
        let now = StdInstant::now();
        let peer = [10, 0, 0, 2];
        let local = [10, 0, 0, 1];
        let mut retx = Retx::default();
        let segs: Vec<Vec<u8>> = (0..4u32)
            .map(|index| {
                packet(
                    local,
                    peer,
                    (80, 40000),
                    1001 + index * 100,
                    1,
                    0x18,
                    &[index as u8; 100],
                )
            })
            .collect();
        for seg in &segs {
            assert!(retx.record(parse_tcp(seg).unwrap(), seg, 0, now).is_some());
        }
        let nr = sack_ack(
            peer,
            local,
            (40000, 80),
            1001,
            &[(1101, 1201), (1301, 1401)],
        );
        retx.observe(&nr, now + Duration::from_millis(1));
        assert_eq!(
            retx.due(now + Duration::from_millis(2)),
            vec![segs[0].clone(), segs[2].clone()]
        );
        retx.observe(
            &ack(peer, local, (40000, 80), 1401),
            now + Duration::from_millis(3),
        );
        assert!(retx.flows.values().all(|flow| flow.segments.is_empty()));
    }

    #[test]
    fn a_sacked_segment_is_not_retransmitted_on_timeout_before_the_hole_heals() {
        let now = StdInstant::now();
        let peer = [10, 0, 0, 2];
        let local = [10, 0, 0, 1];
        let mut retx = Retx::default();
        let first = packet(local, peer, (80, 40000), 1001, 1, 0x18, &[1; 100]);
        let second = packet(local, peer, (80, 40000), 1101, 1, 0x18, &[2; 100]);
        assert!(
            retx.record(parse_tcp(&first).unwrap(), &first, 0, now)
                .is_some()
        );
        assert!(
            retx.record(parse_tcp(&second).unwrap(), &second, 0, now)
                .is_some()
        );
        let nr = sack_ack(peer, local, (40000, 80), 1001, &[(1101, 1201)]);
        retx.observe(&nr, now + Duration::from_millis(1));
        let due = retx.due(now + RETX_INITIAL_RTO);
        assert_eq!(due, vec![first]);
    }

    #[test]
    fn three_duplicate_acks_retransmit_the_head_without_sack() {
        let now = StdInstant::now();
        let peer = [10, 0, 0, 2];
        let local = [10, 0, 0, 1];
        let mut retx = Retx::default();
        let data = packet(local, peer, (80, 40000), 1001, 1, 0x18, &[5; 100]);
        assert!(
            retx.record(parse_tcp(&data).unwrap(), &data, 0, now)
                .is_some()
        );
        for round in 0..3u32 {
            retx.observe(
                &ack(peer, local, (40000, 80), 1001),
                now + Duration::from_millis(u64::from(round) + 1),
            );
        }
        assert_eq!(retx.due(now + Duration::from_millis(5)), vec![data]);
    }

    #[test]
    fn due_sends_every_flow_when_more_than_the_batch_is_due() {
        let now = StdInstant::now();
        let peer = [10, 0, 0, 2];
        let local = [10, 0, 0, 1];
        let mut retx = Retx::default();
        for index in 0..(RETX_BATCH + 8) as u16 {
            let data = packet(local, peer, (80, 40000 + index), 1001, 1, 0x18, &[1; 100]);
            assert!(
                retx.record(parse_tcp(&data).unwrap(), &data, 0, now)
                    .is_some()
            );
        }
        let first = retx.due(now + RETX_INITIAL_RTO);
        assert_eq!(first.len(), RETX_BATCH);
        let second = retx.due(now + RETX_INITIAL_RTO);
        assert_eq!(second.len(), 8);
        assert!(
            first
                .iter()
                .chain(&second)
                .all(|packet| packet.len() == 40 + 100)
        );
    }

    #[test]
    fn a_dsack_below_the_ack_does_not_retransmit_inside_the_delayed_ack_window() {
        let now = StdInstant::now();
        let peer = [10, 0, 0, 2];
        let local = [10, 0, 0, 1];
        let mut retx = Retx::default();
        let data = packet(local, peer, (80, 40000), 1001, 1, 0x18, &[6; 100]);
        assert!(
            retx.record(parse_tcp(&data).unwrap(), &data, 0, now)
                .is_some()
        );
        let mut dsack = packet(peer, local, (40000, 80), 1, 1001, 0x10, &[0; 12]);
        dsack[32] = 8 << 4;
        dsack[40] = 5;
        dsack[41] = 10;
        dsack[42..46].copy_from_slice(&901u32.to_be_bytes());
        dsack[46..50].copy_from_slice(&1001u32.to_be_bytes());
        retx.observe(&dsack, now + Duration::from_millis(1));
        let flow = retx.flows.values().next().expect("flow");
        assert!(!flow.need_retx);
        assert_eq!(
            retx.due(now + Duration::from_millis(25)),
            Vec::<Vec<u8>>::new()
        );
        assert_eq!(retx.due(now + RETX_INITIAL_RTO).len(), 1);
    }

    #[test]
    fn a_partial_ack_trims_the_replayed_segment() {
        let now = StdInstant::now();
        let peer = [10, 0, 0, 2];
        let local = [10, 0, 0, 1];
        let payload: Vec<u8> = (0..100u8).collect();
        let data = packet(local, peer, (80, 40000), 1001, 1, 0x18, &payload);
        assert!(checksum_valid(&data));
        let mut retx = Retx::default();
        assert!(
            retx.record(parse_tcp(&data).unwrap(), &data, 0, now)
                .is_some()
        );
        retx.observe(
            &ack(peer, local, (40000, 80), 1051),
            now + Duration::from_millis(5),
        );
        let flow = retx.flows.values().next().expect("flow");
        assert_eq!(flow.una, 1051);
        assert_eq!(flow.segments.len(), 1);
        assert_eq!(flow.segments.front().unwrap().seq, 1051);
        let due = retx.due(now + Duration::from_millis(105));
        assert_eq!(due.len(), 1);
        let trimmed = &due[0];
        assert_eq!(trimmed.len(), 20 + 20 + 50);
        assert!(checksum_valid(trimmed));
        let parsed = parse_tcp(trimmed).expect("parsed");
        assert_eq!((parsed.seq, parsed.payload), (1051, 50));
        assert_eq!(&trimmed[40..], &payload[50..]);
    }

    #[test]
    fn a_blocked_send_can_be_unrecorded() {
        let now = StdInstant::now();
        let peer = [10, 0, 0, 2];
        let local = [10, 0, 0, 1];
        let mut retx = Retx::default();
        let data = packet(local, peer, (80, 40000), 1001, 1, 0x18, &[7; 100]);
        let seg = parse_tcp(&data).unwrap();
        let stored = retx.record(seg, &data, 0, now).expect("recorded");
        retx.unrecord(seg, stored);
        assert_eq!(retx.pool.len(), 1);
        assert_eq!(retx.due(now + RETX_INITIAL_RTO), Vec::<Vec<u8>>::new());
    }

    #[test]
    fn a_recorded_segment_reuses_the_pooled_buffer_across_ack_cycles() {
        let now = StdInstant::now();
        let peer = [10, 0, 0, 2];
        let local = [10, 0, 0, 1];
        let mut retx = Retx::default();
        let first = packet(local, peer, (80, 40000), 1001, 1, 0x18, &[8; 100]);
        assert!(
            retx.record(parse_tcp(&first).unwrap(), &first, 0, now)
                .is_some()
        );
        retx.observe(
            &ack(peer, local, (40000, 80), 1101),
            now + Duration::from_millis(1),
        );
        assert_eq!(retx.pool.len(), 1);
        let base = retx.pool[0].as_ptr();
        let capacity = retx.pool[0].capacity();
        let pool_capacity = retx.pool.capacity();
        for round in 0..4u32 {
            let seq = 1101 + round * 100;
            let next = packet(local, peer, (80, 40000), seq, 1, 0x18, &[9; 100]);
            assert!(
                retx.record(parse_tcp(&next).unwrap(), &next, 0, now)
                    .is_some()
            );
            retx.observe(
                &ack(peer, local, (40000, 80), seq + 100),
                now + Duration::from_millis(2),
            );
            assert_eq!(retx.pool.len(), 1);
            assert_eq!(retx.pool.capacity(), pool_capacity);
            assert_eq!(retx.pool[0].as_ptr(), base);
            assert_eq!(retx.pool[0].capacity(), capacity);
        }
    }
}
