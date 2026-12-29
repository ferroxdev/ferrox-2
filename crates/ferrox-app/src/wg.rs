//! `WireGuard`'s runtime: the UDP socket, the per-peer tunnels, and the threads
//! that move an inner packet between the tunnel and the userspace stack.
//!
//! One reader owns the tunnel state. It decrypts every datagram, routes it to
//! the peer that authenticated it, and hands a TCP packet to `smoltcp` or a UDP
//! packet to the lane that asked. Writers only enqueue inner packets, so no
//! flow ever locks a session or races a counter.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
#[cfg(target_os = "linux")]
use std::sync::atomic::AtomicU64;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, SyncSender};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ferrox_core::dns::{Answer, build_query, parse_answer};
use ferrox_core::foxy::connectip::{
    IPV4_HEADER, IPV6_HEADER, UDP_HEADER, UdpDatagram, udp_datagram, udp_from_packet,
};
use ferrox_core::wireguard::device::{Event, Tunnel, tai64n};
use ferrox_core::wireguard::handshake::{
    INITIATION_SIZE, TYPE_INITIATION, TYPE_RESPONSE, check_mac1,
};
use ferrox_core::wireguard::transport::{
    COOKIE_NONCE_SIZE, HEADER_SIZE as WG_HEADER_SIZE, MIN_SIZE as WG_MIN_SIZE,
    TAG_SIZE as WG_TAG_SIZE, TYPE_TRANSPORT, check_mac2, clear_reserved, cookie_encryption_key,
    create_reply,
};

use crate::conn::Connection;
use crate::json::Json;
use crate::proxy::{Destination, Outbound};
use crate::tailscale::relay_client::PeerRelayClient;
#[cfg(target_os = "linux")]
use crate::wg_kernel::KernelWireGuard;
use crate::wg_stack::{self, ClientFlow, Packet, UdpRoutes, ip_bytes};
use crate::wireguard::{DeviceConfig, PeerConfig};

/// The reader's wait for a datagram: it also bounds how long a queued inner
/// packet waits before the tunnel encrypts it, because a packet queued while
/// the read waits has no datagram to interrupt it.
const IO_TICK: Duration = Duration::from_millis(1);
const STACK_DEPTH: usize = 2048;
const TUNNEL_DEPTH: usize = 1024;
const CLIENT_SHARDS_MAX: usize = 4;

/// Leave a core for the tunnel reader and the inbound side while giving the client stack more than one poller on larger machines.
fn client_shards() -> usize {
    std::thread::available_parallelism()
        .map_or(1, |cpus| cpus.get().div_ceil(2).clamp(1, CLIENT_SHARDS_MAX))
}
/// The kernel queue one socket keeps for a fast link, as the reference's bind
/// asks for: a default queue holds a few milliseconds of a gigabit stream and
/// a single scheduling gap drops the datagrams a TCP flow then retransmits.
const SOCKET_BUFFER: usize = 7 << 20;
/// The reference's DNS servers when the config names none.
const DEFAULT_DNS: [IpAddr; 4] = [
    IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
    IpAddr::V4(Ipv4Addr::new(1, 0, 0, 1)),
    IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
    IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1001)),
];
/// The wire DNS port; the config names addresses, not ports.
const DNS_PORT: u16 = 53;
/// How long one remote-DNS exchange waits for its answer.
const DNS_TIMEOUT: Duration = Duration::from_secs(5);
/// How long one remote-DNS query waits before it is sent again: the tunnel may
/// still be handshaking when the first datagram is offered, and a lost query
/// is cheaper to repeat than to fail.
const DNS_RETRY: Duration = Duration::from_secs(1);
/// The source-port range reserved for remote-DNS queries, below the ephemeral
/// range the datagram lanes bind.
const DNS_PORT_FIRST: u16 = 1024;
const DNS_PORT_LAST: u16 = 49_152;
/// The most names one outbound caches.
const DNS_CACHE: usize = 256;
/// Seconds a failed lookup is remembered, so a dead name does not stall a lane per datagram.
const DNS_NEGATIVE_TTL: u32 = 5;
/// The most kernel destinations one flow races, and the lane's idle tick.
#[cfg(target_os = "linux")]
const KERNEL_RACES: usize = 8;
#[cfg(target_os = "linux")]
const KERNEL_UDP_POLL: Duration = Duration::from_millis(10);
#[cfg(target_os = "linux")]
const KERNEL_RACE_AGAIN: Duration = Duration::from_secs(2);
#[cfg(target_os = "linux")]
const KERNEL_UPLINKS: usize = 64;
#[cfg(target_os = "linux")]
type KernelLaneKey = (String, u16);
/// One DNS exchange a client name can take through either path.
type Exchange<'a> = dyn Fn(IpAddr, IpAddr, &str, u16) -> Option<(Vec<IpAddr>, u32)> + Sync + 'a;
/// The reference's cookie lifetime and its one-second under-load tail.
const COOKIE_REFRESH: u64 = 120_000;
const UNDER_LOAD: u64 = 1_000;
/// The reference queues 1024 handshakes and treats an eighth of that as load.
const COOKIE_AFTER: u32 = 128;
/// The responder's rotating cookie secret and handshake-load window. `now` is
/// the reader's monotonic milliseconds, not wall time.
#[derive(Default)]
struct CookieGuard {
    secret: [u8; 32],
    secret_set: Option<u64>,
    window: u64,
    initiations: u32,
    under_load_until: u64,
}

impl CookieGuard {
    fn observe(&mut self, now: u64) -> bool {
        if now.saturating_sub(self.window) >= UNDER_LOAD {
            self.window = now;
            self.initiations = 0;
        }
        self.initiations = self.initiations.saturating_add(1);
        if self.initiations >= COOKIE_AFTER && now >= self.under_load_until {
            self.under_load_until = now.saturating_add(UNDER_LOAD);
        }
        now < self.under_load_until
    }

    fn check(&self, now: u64, packet: &[u8], source: &[u8]) -> bool {
        self.secret_set
            .is_some_and(|set| now.saturating_sub(set) <= COOKIE_REFRESH)
            && check_mac2(packet, &self.secret, source)
    }

    fn reply(
        &mut self,
        now: u64,
        packet: &[u8],
        source: &[u8],
        encryption_key: &[u8; 32],
    ) -> Option<[u8; 64]> {
        if self
            .secret_set
            .is_none_or(|set| now.saturating_sub(set) > COOKIE_REFRESH)
        {
            getrandom::fill(&mut self.secret).ok()?;
            self.secret_set = Some(now);
        }
        let mut nonce = [0u8; COOKIE_NONCE_SIZE];
        getrandom::fill(&mut nonce).ok()?;
        let receiver = u32::from_le_bytes(packet.get(4..8)?.try_into().ok()?);
        create_reply(
            packet,
            receiver,
            &self.secret,
            source,
            encryption_key,
            &nonce,
        )
    }
}

/// A mapped IPv6 endpoint reaches the same host over IPv4, so pins choose the family the route table can capture.
fn canonical_endpoint(endpoint: SocketAddr) -> SocketAddr {
    match endpoint {
        SocketAddr::V6(address) => address.ip().to_ipv4_mapped().map_or(endpoint, |ip| {
            SocketAddr::new(IpAddr::V4(ip), address.port())
        }),
        SocketAddr::V4(_) => endpoint,
    }
}

/// The source address bytes the reference hashes: family bytes then the port in
/// big-endian, as `netip.AddrPort.MarshalBinary` writes them.
fn endpoint_bytes(source: SocketAddr) -> ([u8; 18], usize) {
    let mut bytes = [0u8; 18];
    let width = match source.ip() {
        IpAddr::V4(address) => {
            bytes[..4].copy_from_slice(&address.octets());
            4
        }
        IpAddr::V6(address) => {
            bytes[..16].copy_from_slice(&address.octets());
            16
        }
    };
    bytes[width..width + 2].copy_from_slice(&source.port().to_be_bytes());
    (bytes, width + 2)
}

/// A cached remote-DNS answer and the instant it stops being usable.
#[derive(Debug)]
struct Resolved {
    addrs: Arc<[IpAddr]>,
    until: Instant,
}

/// The addresses of `qtype` an answer carries, with the smallest record TTL.
fn addresses(answer: &Answer, qtype: u16) -> Option<(Vec<IpAddr>, u32)> {
    let mut addrs = Vec::new();
    let mut ttl = 300u32;
    for record in &answer.records {
        if record.kind != qtype {
            continue;
        }
        let address = match record.rdata.len() {
            4 => IpAddr::from(<[u8; 4]>::try_from(record.rdata.as_slice()).ok()?),
            16 => IpAddr::from(<[u8; 16]>::try_from(record.rdata.as_slice()).ok()?),
            _ => continue,
        };
        addrs.push(address);
        ttl = ttl.min(record.ttl.max(1));
    }
    (!addrs.is_empty()).then_some((addrs, ttl))
}

/// Decrypted inner packets that belong to the host's TUN rather than the
/// userspace client or server stacks.
pub(crate) trait RawPacketTap: Send + Sync + std::fmt::Debug {
    fn outbound(&self, _packet: &[u8]) {}
    fn wants(&self, packet: &[u8]) -> bool;
    fn deliver(&self, packet: Vec<u8>);
}

/// A client outbound: the flow channel, the inner-packet queue the stack and
/// the datagram lanes write, and the lane table the reader routes replies by.
#[derive(Debug)]
pub(crate) struct WireGuardOut {
    config: Arc<DeviceConfig>,
    flows: Sender<ClientFlow>,
    to_tunnel: SyncSender<Vec<u8>>,
    routes: UdpRoutes,
    stop: Arc<AtomicBool>,
    dns_servers: Vec<IpAddr>,
    dns_port: u16,
    dns_port_next: AtomicU16,
    dns_id: AtomicU16,
    resolved: Mutex<HashMap<String, Resolved>>,
    inbound: bool,
    udp_idle: Option<Duration>,
    raw_tap: Option<Arc<dyn RawPacketTap>>,
    nat64: bool,
    #[cfg(target_os = "linux")]
    kernel: Option<Arc<KernelWireGuard>>,
}

/// Releases one reserved DNS route on drop, only while the table still holds this exact sender (poison-recovering).
struct DnsRouteGuard {
    routes: UdpRoutes,
    port: u16,
    sender: Arc<Sender<wg_stack::LanePacket>>,
}

impl Drop for DnsRouteGuard {
    fn drop(&mut self) {
        let mut table = self
            .routes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if table
            .get(&self.port)
            .is_some_and(|current| Arc::ptr_eq(current, &self.sender))
        {
            table.remove(&self.port);
        }
    }
}

type InboundKey = ([u8; 32], IpAddr, u16, IpAddr, u16);

const FRAGMENT_ROUTE_TTL: Duration = Duration::from_secs(30);
const FRAGMENT_ROUTE_KEYS: usize = 1024;
const FRAGMENT_ROUTE_PENDING: usize = 256;

#[derive(Default)]
struct ClientRouting {
    fragments: HashMap<wg_stack::FragmentKey, (usize, Instant)>,
    pending: HashMap<wg_stack::FragmentKey, (Vec<Packet>, Instant)>,
    pending_packets: usize,
}

impl ClientRouting {
    fn prune(&mut self, now: Instant) {
        self.fragments
            .retain(|_, (_, seen)| now.saturating_duration_since(*seen) < FRAGMENT_ROUTE_TTL);
        let mut dropped = 0;
        self.pending.retain(|_, (packets, seen)| {
            if now.saturating_duration_since(*seen) < FRAGMENT_ROUTE_TTL {
                true
            } else {
                dropped += packets.len();
                false
            }
        });
        self.pending_packets = self.pending_packets.saturating_sub(dropped);
        while self.fragments.len() + self.pending.len() > FRAGMENT_ROUTE_KEYS {
            let fragment = self
                .fragments
                .iter()
                .min_by_key(|(_, (_, seen))| *seen)
                .map(|(key, (_, seen))| (*key, *seen));
            let pending = self
                .pending
                .iter()
                .min_by_key(|(_, (_, seen))| *seen)
                .map(|(key, (packets, seen))| (*key, *seen, packets.len()));
            let drop_fragment = match (fragment, pending) {
                (Some((_, fragment_seen)), Some((_, pending_seen, _))) => {
                    fragment_seen <= pending_seen
                }
                (Some(_), None) => true,
                _ => false,
            };
            if drop_fragment {
                if let Some((key, _)) = fragment {
                    self.fragments.remove(&key);
                }
            } else if let Some((key, _, len)) = pending {
                self.pending.remove(&key);
                self.pending_packets = self.pending_packets.saturating_sub(len);
            } else {
                break;
            }
        }
    }
}

struct ClientPackets {
    senders: Vec<SyncSender<Packet>>,
    routing: Mutex<ClientRouting>,
}

impl ClientPackets {
    fn new(senders: Vec<SyncSender<Packet>>) -> Self {
        debug_assert!(!senders.is_empty());
        Self {
            senders,
            routing: Mutex::new(ClientRouting::default()),
        }
    }

    fn send_to(&self, shard: usize, packet: Packet, lossless: bool) {
        let Some(sender) = self.senders.get(shard).or_else(|| self.senders.first()) else {
            return;
        };
        if lossless {
            let _ = sender.send(packet);
        } else {
            let _ = sender.try_send(packet);
        }
    }

    fn shard_for(&self, packet: &Packet) -> usize {
        let shards = self.senders.len().max(1);
        wg_stack::tcp_flow(&packet.bytes[packet.at..])
            .and_then(|(_, _, _, destination_port, _)| {
                wg_stack::client_port_shard(destination_port, shards)
            })
            .unwrap_or(0)
    }

    fn deliver(&self, packet: Packet, lossless: bool) {
        if self.senders.len() <= 1 {
            self.send_to(0, packet, lossless);
            return;
        }
        let at = packet.at;
        if let Some((key, offset)) = wg_stack::fragment_route(packet.peer, &packet.bytes[at..]) {
            self.deliver_fragment(key, offset, packet, lossless);
            return;
        }
        let shard = self.shard_for(&packet);
        self.send_to(shard, packet, lossless);
    }

    fn deliver_fragment(
        &self,
        key: wg_stack::FragmentKey,
        offset: usize,
        packet: Packet,
        lossless: bool,
    ) {
        let now = Instant::now();
        if offset == 0 {
            let shard = self.shard_for(&packet);
            let pending = {
                let mut routing = self
                    .routing
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                routing.fragments.insert(key, (shard, now));
                let pending = routing.pending.remove(&key).map(|(packets, _)| packets);
                if let Some(packets) = &pending {
                    routing.pending_packets = routing.pending_packets.saturating_sub(packets.len());
                }
                if routing.fragments.len() + routing.pending.len() > FRAGMENT_ROUTE_KEYS {
                    routing.prune(now);
                }
                pending
            };
            if let Some(packets) = pending {
                for held in packets {
                    self.send_to(shard, held, lossless);
                }
            }
            self.send_to(shard, packet, lossless);
            return;
        }
        let mut routing = self
            .routing
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((shard, _)) = routing.fragments.get(&key) {
            let shard = *shard;
            drop(routing);
            self.send_to(shard, packet, lossless);
            return;
        }
        if routing.pending_packets >= FRAGMENT_ROUTE_PENDING {
            return;
        }
        {
            let entry = routing
                .pending
                .entry(key)
                .or_insert_with(|| (Vec::new(), now));
            entry.0.push(packet);
            entry.1 = now;
        }
        routing.pending_packets += 1;
        if routing.fragments.len() + routing.pending.len() > FRAGMENT_ROUTE_KEYS {
            routing.prune(now);
        }
    }
}

/// Split decrypted inner packets between the client stack's outbound TCP replies
/// and the server stack that terminates inbound tailnet flows.
#[allow(clippy::needless_pass_by_value)]
fn dispatch_inbound(
    packets: Receiver<Packet>,
    client: ClientPackets,
    server: Option<SyncSender<Packet>>,
    raw: Option<Arc<dyn RawPacketTap>>,
    stop: Arc<AtomicBool>,
) {
    const FLOW_TTL: Duration = Duration::from_secs(120);
    const FLOWS_MAX: usize = 4096;
    let mut flows: HashMap<InboundKey, (bool, Instant)> = HashMap::new();
    loop {
        if stop.load(Ordering::Relaxed) {
            return;
        }
        let packet = match packets.recv_timeout(Duration::from_millis(100)) {
            Ok(packet) => packet,
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => return,
        };
        let now = Instant::now();
        let inner = &packet.bytes[packet.at..];
        let raw_wanted = raw.as_ref().is_some_and(|tap| tap.wants(inner));
        let side = match wg_stack::tcp_flow(inner) {
            Some((source, source_port, destination, destination_port, flags)) => {
                let key = (
                    packet.peer,
                    source,
                    source_port,
                    destination,
                    destination_port,
                );
                let syn = flags & 0x02 != 0;
                let ack = flags & 0x10 != 0;
                let reset = flags & 0x04 != 0;
                let side = if let Some((side, seen)) = flows.get_mut(&key) {
                    *seen = now;
                    Some(*side)
                } else if syn && !ack {
                    if raw_wanted {
                        None
                    } else {
                        flows.insert(key, (false, now));
                        Some(false)
                    }
                } else if syn && ack {
                    if raw_wanted {
                        None
                    } else {
                        flows.insert(key, (true, now));
                        Some(true)
                    }
                } else if reset {
                    Some(true)
                } else {
                    None
                };
                if reset {
                    flows.remove(&key);
                }
                side
            }
            None => None,
        };
        if let Some(client_side) = side {
            if client_side {
                client.deliver(packet, false);
            } else if let Some(server) = &server {
                let _ = server.try_send(packet);
            } else if raw_wanted {
                if let Some(tap) = &raw {
                    tap.deliver(inner.to_vec());
                }
            } else {
                client.deliver(packet, false);
            }
        } else if raw_wanted {
            if let Some(tap) = &raw {
                tap.deliver(inner.to_vec());
            }
        } else if let Some(server) = &server {
            let _ = server.try_send(packet);
        } else {
            client.deliver(packet, false);
        }
        if flows.len() > FLOWS_MAX {
            flows.retain(|_, (_, seen)| now.saturating_duration_since(*seen) < FLOW_TTL);
            while flows.len() > FLOWS_MAX {
                let oldest = flows
                    .iter()
                    .min_by_key(|(_, (_, seen))| *seen)
                    .map(|(key, _)| *key);
                let Some(oldest) = oldest else {
                    break;
                };
                flows.remove(&oldest);
            }
        }
    }
}

impl WireGuardOut {
    pub(crate) fn inject_packet(&self, packet: &[u8]) -> bool {
        if let Some(tap) = &self.raw_tap {
            tap.outbound(packet);
        }
        let mut framed = vec![0u8; WG_HEADER_SIZE];
        framed.extend_from_slice(packet);
        self.to_tunnel.try_send(framed).is_ok()
    }

    pub(crate) fn matches_config(&self, next: &DeviceConfig) -> bool {
        self.config.secret == next.secret
            && self.config.addresses == next.addresses
            && self.config.mtu == next.mtu
            && self.config.dns == next.dns
            && self.config.peers.len() == next.peers.len()
            && self
                .config
                .peers
                .iter()
                .zip(&next.peers)
                .all(|(have, want)| {
                    have.public == want.public
                        && have.preshared == want.preshared
                        && have.endpoint == want.endpoint
                        && have.endpoints == want.endpoints
                        && have.keepalive == want.keepalive
                        && have.allowed == want.allowed
                })
    }

    /// Build a client outbound that resolves names against the reference's default DNS port.
    pub(crate) fn new(config: DeviceConfig) -> Result<Self, String> {
        Self::with_dns_port(config, DNS_PORT)
    }

    pub(crate) fn new_tailscale(
        config: DeviceConfig,
        bind_port: Option<u16>,
        relay: Option<RelayLane>,
        inbound: Option<Outbound>,
        udp_idle: Option<Duration>,
        tap: Option<Arc<dyn wg_stack::ServerTap>>,
        raw_tap: Option<Arc<dyn RawPacketTap>>,
    ) -> Result<Self, String> {
        Self::with_dns_port_and_noise_and_bind(
            config,
            DNS_PORT,
            crate::noize::WireGuardNoize::off(),
            bind_port,
            relay,
            inbound,
            udp_idle,
            tap,
            raw_tap,
            false,
            None,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_tailcat(
        config: DeviceConfig,
        bind_port: Option<u16>,
        relay: Option<RelayLane>,
        inbound: Option<Outbound>,
        udp_idle: Option<Duration>,
        tap: Option<Arc<dyn wg_stack::ServerTap>>,
        raw_tap: Option<Arc<dyn RawPacketTap>>,
        peer_updates: Option<Receiver<PeerConfig>>,
    ) -> Result<Self, String> {
        let server_only = inbound.is_some();
        Self::with_dns_port_and_noise_and_bind(
            config,
            DNS_PORT,
            crate::noize::WireGuardNoize::off(),
            bind_port,
            relay,
            inbound,
            udp_idle,
            tap,
            raw_tap,
            true,
            peer_updates,
            server_only,
        )
    }

    /// Build the outbound and shape its `WireGuard` handshake with `noise`.
    pub(crate) fn with_noise(
        config: DeviceConfig,
        noise: crate::noize::WireGuardNoize,
    ) -> Result<Self, String> {
        Self::with_dns_port_and_noise(config, DNS_PORT, noise)
    }

    /// Build the outbound and route its DNS queries to `dns_port` through the tunnel.
    fn with_dns_port(config: DeviceConfig, dns_port: u16) -> Result<Self, String> {
        Self::with_dns_port_and_noise(config, dns_port, crate::noize::WireGuardNoize::off())
    }

    fn with_dns_port_and_noise(
        config: DeviceConfig,
        dns_port: u16,
        noise: crate::noize::WireGuardNoize,
    ) -> Result<Self, String> {
        Self::with_dns_port_and_noise_and_bind(
            config, dns_port, noise, None, None, None, None, None, None, false, None, false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn with_dns_port_and_noise_and_bind(
        config: DeviceConfig,
        dns_port: u16,
        noise: crate::noize::WireGuardNoize,
        bind_port: Option<u16>,
        relay: Option<RelayLane>,
        inbound: Option<Outbound>,
        udp_idle: Option<Duration>,
        tap: Option<Arc<dyn wg_stack::ServerTap>>,
        raw_tap: Option<Arc<dyn RawPacketTap>>,
        nat64: bool,
        peer_updates: Option<Receiver<PeerConfig>>,
        server_only: bool,
    ) -> Result<Self, String> {
        if config.is_client == Some(false) {
            return Err("a wireguard outbound must set `isClient: true`".to_owned());
        }
        let dns_servers = if config.dns.is_empty() {
            DEFAULT_DNS.to_vec()
        } else {
            config.dns.clone()
        };
        let userspace_stack = relay.is_some() || inbound.is_some();
        #[cfg(target_os = "linux")]
        if !config.no_kernel_tun && !userspace_stack {
            match KernelWireGuard::new(&config) {
                Ok(kernel) if !noise.is_enabled() => {
                    return Ok(Self::with_kernel(
                        config,
                        kernel,
                        dns_servers,
                        dns_port,
                        udp_idle,
                    ));
                }
                Ok(_) => eprintln!(
                    "wireguard: the kernel device cannot carry handshake noise; serving the userspace stack"
                ),
                Err(error) => eprintln!(
                    "wireguard: kernel mode unavailable, using the userspace stack: {error}"
                ),
            }
        }
        #[cfg(not(target_os = "linux"))]
        if !config.no_kernel_tun && !userspace_stack {
            eprintln!(
                "wireguard: `noKernelTun` is false, but the kernel device is Linux-only; serving the userspace stack"
            );
        }
        let socket = bind_socket_at(&config, bind_port.unwrap_or(0), inbound.is_some())?;
        let transport = match relay {
            Some(relay) => {
                let sender_socket = socket.try_clone().map_err(|error| {
                    format!("cannot clone wireguard's tailscale socket: {error}")
                })?;
                let sender_relay = relay.sender_handle();
                let active = Arc::new(AtomicUsize::new(0));
                let (jobs, queue) = mpsc::channel();
                std::thread::Builder::new()
                    .name("ferrox-wg-tailscale-send".to_owned())
                    .spawn(move || {
                        tailscale_sender(&queue, &sender_socket, &sender_relay);
                    })
                    .map_err(|error| format!("cannot start the tailscale sender: {error}"))?;
                Transport::Tailscale(TailscaleTransport {
                    socket,
                    relay,
                    active,
                    jobs,
                })
            }
            None => Transport::Socket(socket),
        };
        Ok(Self::serve(
            config,
            transport,
            dns_port,
            dns_servers,
            noise,
            inbound,
            udp_idle,
            tap,
            raw_tap,
            nat64,
            peer_updates,
            server_only,
        ))
    }

    /// Build a client outbound whose transport is an in-process masque lane.
    pub(crate) fn with_lane(
        config: DeviceConfig,
        lane: Lane,
        noise: crate::noize::WireGuardNoize,
    ) -> Result<Self, String> {
        if config.is_client == Some(false) {
            return Err("a wireguard outbound must set `isClient: true`".to_owned());
        }
        let dns_servers = if config.dns.is_empty() {
            DEFAULT_DNS.to_vec()
        } else {
            config.dns.clone()
        };
        Ok(Self::serve(
            config,
            Transport::Lane(lane),
            DNS_PORT,
            dns_servers,
            noise,
            None,
            None,
            None,
            None,
            false,
            None,
            false,
        ))
    }

    /// Spawn the userspace reader and stack over `transport`.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn serve(
        config: DeviceConfig,
        transport: Transport,
        dns_port: u16,
        dns_servers: Vec<IpAddr>,
        noise: crate::noize::WireGuardNoize,
        inbound: Option<Outbound>,
        udp_idle: Option<Duration>,
        tap: Option<Arc<dyn wg_stack::ServerTap>>,
        raw_tap: Option<Arc<dyn RawPacketTap>>,
        nat64: bool,
        peer_updates: Option<Receiver<PeerConfig>>,
        server_only: bool,
    ) -> Self {
        let server_only = server_only && inbound.is_some() && raw_tap.is_none();
        // Bounded both ways: a flooding carrier stalls its own IO thread (kernel drops) instead of growing RSS without limit while the stack drains in bursts.
        let shards = if server_only {
            0
        } else if transport.relay().is_some() {
            client_shards()
        } else {
            1
        };
        let (to_tunnel, from_tunnel) = mpsc::sync_channel(TUNNEL_DEPTH);
        let (recycle, recycled) = mpsc::channel();
        let io_recycle = recycle.clone();
        let (flows, flow_rx) = mpsc::channel();
        let stop = Arc::new(AtomicBool::new(false));
        let mut stack_senders = Vec::with_capacity(shards);
        let mut stack_receivers = Vec::with_capacity(shards);
        let mut flow_receivers = Vec::with_capacity(shards);
        if shards > 0 {
            let depth = STACK_DEPTH.div_ceil(shards).max(1);
            for _ in 0..shards {
                let (sender, receiver) = mpsc::sync_channel(depth);
                stack_senders.push(sender);
                stack_receivers.push(receiver);
            }
            if shards == 1 {
                flow_receivers.push(flow_rx);
            } else {
                let mut flow_senders = Vec::with_capacity(shards);
                for _ in 0..shards {
                    let (sender, receiver) = mpsc::channel();
                    flow_senders.push(sender);
                    flow_receivers.push(receiver);
                }
                if std::thread::Builder::new()
                    .name("ferrox-wg-flows".to_owned())
                    .spawn(move || {
                        let mut next = 0usize;
                        while let Ok(mut flow) = flow_rx.recv() {
                            for offset in 0..shards {
                                let at = (next + offset) % shards;
                                match flow_senders[at].send(flow) {
                                    Ok(()) => {
                                        next = (at + 1) % shards;
                                        break;
                                    }
                                    Err(error) => flow = error.0,
                                }
                            }
                        }
                    })
                    .is_err()
                {
                    stop.store(true, Ordering::Relaxed);
                    eprintln!(
                        "wireguard: cannot start the flow dispatcher; the device stays inert"
                    );
                }
            }
        }
        let routes: UdpRoutes = Arc::default();
        let inbound_enabled = inbound.is_some();
        let observe_raw = raw_tap.clone();
        let active = transport.active();
        let windows = transport.relay().map(|_| TAILSCALE_CLIENT_WINDOWS);
        let (io_packets, server_rx) = if server_only {
            let (server_tx, server_rx) = mpsc::sync_channel(STACK_DEPTH);
            (StackInput::Single(server_tx), Some(server_rx))
        } else if inbound.is_some() || raw_tap.is_some() {
            let (dispatch_tx, dispatch_rx) = mpsc::sync_channel(STACK_DEPTH);
            let (server_tx, server_rx) = mpsc::sync_channel(STACK_DEPTH);
            let dispatch_client = ClientPackets::new(stack_senders);
            let dispatch_server = inbound.is_some().then_some(server_tx);
            let server_rx = inbound.is_some().then_some(server_rx);
            let dispatch_raw = raw_tap;
            let dispatch_stop = Arc::clone(&stop);
            if std::thread::Builder::new()
                .name("ferrox-wg-dispatch".to_owned())
                .spawn(move || {
                    dispatch_inbound(
                        dispatch_rx,
                        dispatch_client,
                        dispatch_server,
                        dispatch_raw,
                        dispatch_stop,
                    );
                })
                .is_err()
            {
                stop.store(true, Ordering::Relaxed);
                eprintln!("wireguard: cannot start the inbound dispatcher; the device stays inert");
            }
            (StackInput::Single(dispatch_tx), server_rx)
        } else if shards == 1 {
            let sender = stack_senders.pop().expect("one client stack sender");
            (StackInput::Single(sender), None)
        } else {
            (StackInput::Sharded(ClientPackets::new(stack_senders)), None)
        };
        if let (Some(outbound), Some(server_rx)) = (inbound, server_rx) {
            let stack_config = config.clone();
            let stack_tunnel = to_tunnel.clone();
            let stack_recycle = recycle.clone();
            let stack_stop = Arc::clone(&stop);
            let fragment = stack_config.mtu;
            if std::thread::Builder::new()
                .name("ferrox-wg-inbound".to_owned())
                .spawn(move || {
                    wg_stack::server_with_tap_nat64(
                        stack_config,
                        stack_tunnel,
                        server_rx,
                        outbound,
                        WG_HEADER_SIZE,
                        fragment,
                        Some(stack_recycle),
                        Some(stack_stop),
                        true,
                        udp_idle,
                        tap,
                        false,
                        None,
                        windows.map(|_| TAILSCALE_TCP_WINDOW),
                        None,
                        nat64,
                    );
                })
                .is_err()
            {
                stop.store(true, Ordering::Relaxed);
                eprintln!("wireguard: cannot start the inbound stack; the device stays inert");
            }
        }
        let io_config = config.clone();
        let io_routes = Arc::clone(&routes);
        let io_stop = Arc::clone(&stop);
        if std::thread::Builder::new()
            .name("ferrox-wg-io".to_owned())
            .spawn(move || {
                io(
                    io_config,
                    transport,
                    from_tunnel,
                    io_packets,
                    Some(io_routes),
                    Some(io_stop),
                    io_recycle,
                    recycled,
                    noise,
                    peer_updates,
                );
            })
            .is_err()
        {
            stop.store(true, Ordering::Relaxed);
            eprintln!("wireguard: cannot start the io thread; the device stays inert");
        }
        let stack_fragment = config.mtu;
        for (shard, (packets_rx, flow_rx)) in
            stack_receivers.into_iter().zip(flow_receivers).enumerate()
        {
            let stack_config = config.clone();
            let stack_tunnel = to_tunnel.clone();
            let stack_routes = Arc::clone(&routes);
            let stack_recycle = recycle.clone();
            let stack_active = active.clone();
            let name = if shards == 1 {
                "ferrox-wg-stack".to_owned()
            } else {
                format!("ferrox-wg-stack-{shard}")
            };
            if std::thread::Builder::new()
                .name(name)
                .spawn(move || {
                    wg_stack::client_with_nat64(
                        stack_config,
                        stack_tunnel,
                        packets_rx,
                        flow_rx,
                        WG_HEADER_SIZE,
                        stack_fragment,
                        stack_routes,
                        Some(stack_recycle),
                        None,
                        windows,
                        nat64,
                        stack_active,
                        shard,
                        shards,
                    );
                })
                .is_err()
            {
                stop.store(true, Ordering::Relaxed);
                eprintln!("wireguard: cannot start the stack thread; the device stays inert");
            }
        }
        Self {
            config: Arc::new(config),
            flows,
            to_tunnel,
            routes,
            stop,
            dns_servers,
            dns_port,
            dns_port_next: AtomicU16::new(0),
            dns_id: AtomicU16::new(0),
            resolved: Mutex::new(HashMap::new()),
            inbound: inbound_enabled,
            udp_idle,
            raw_tap: observe_raw,
            nat64,
            #[cfg(target_os = "linux")]
            kernel: None,
        }
    }

    #[cfg(target_os = "linux")]
    fn with_kernel(
        config: DeviceConfig,
        kernel: KernelWireGuard,
        dns_servers: Vec<IpAddr>,
        dns_port: u16,
        udp_idle: Option<Duration>,
    ) -> Self {
        let (flows, _) = mpsc::channel();
        let (to_tunnel, _) = mpsc::sync_channel(1);
        Self {
            config: Arc::new(config),
            flows,
            to_tunnel,
            routes: Arc::default(),
            stop: Arc::new(AtomicBool::new(false)),
            dns_servers,
            dns_port,
            dns_port_next: AtomicU16::new(0),
            dns_id: AtomicU16::new(0),
            resolved: Mutex::new(HashMap::new()),
            inbound: false,
            udp_idle,
            raw_tap: None,
            nat64: false,
            kernel: Some(Arc::new(kernel)),
        }
    }

    pub(crate) fn has_inbound(&self) -> bool {
        self.inbound
    }

    pub(crate) fn edge(&self) -> Option<SocketAddr> {
        self.config
            .peers
            .first()
            .and_then(|peer| peer.endpoint)
            .map(canonical_endpoint)
    }

    /// Every configured endpoint of every peer, deduplicated, so auto capture pins each handshake target.
    pub(crate) fn edges(&self) -> Vec<SocketAddr> {
        let mut edges = Vec::new();
        for peer in &self.config.peers {
            for edge in peer.endpoints.iter().chain(peer.endpoint.iter()) {
                let edge = canonical_endpoint(*edge);
                if !edges.contains(&edge) {
                    edges.push(edge);
                }
            }
        }
        edges
    }

    pub(crate) fn serve_tcp(&self, client: Connection, asked: &Destination, prefix: &[u8]) {
        self.serve_tcp_resolving(client, asked, prefix, &|host, port| {
            self.resolve(host, port)
        });
    }

    pub(crate) fn serve_tcp_resolving(
        &self,
        client: Connection,
        asked: &Destination,
        prefix: &[u8],
        resolve: &dyn Fn(&str, u16) -> Vec<SocketAddr>,
    ) {
        #[cfg(target_os = "linux")]
        if let Some(kernel) = &self.kernel {
            self.serve_tcp_kernel(kernel, client, asked, prefix);
            return;
        }
        let destinations = self.destinations_with(asked, resolve);
        if destinations.is_empty() {
            Self::missing_destination(asked);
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
                cancelled: None,
            })
            .is_err()
        {
            eprintln!("wireguard: the userspace stack is gone");
        }
    }

    pub(crate) fn serve_udp(
        &self,
        relay: &UdpSocket,
        associate: Option<&Connection>,
        peer: Option<IpAddr>,
        cancel: Option<&AtomicBool>,
    ) {
        self.serve_udp_resolving(relay, associate, peer, cancel, &|host, port| {
            self.destinations(&Destination::Name(host.to_owned(), port))
        });
    }

    pub(crate) fn serve_udp_resolving(
        &self,
        relay: &UdpSocket,
        associate: Option<&Connection>,
        peer: Option<IpAddr>,
        cancel: Option<&AtomicBool>,
        resolve: &dyn Fn(&str, u16) -> Vec<SocketAddr>,
    ) {
        if cancel.is_some_and(|cancel| cancel.load(Ordering::Relaxed)) {
            return;
        }
        #[cfg(target_os = "linux")]
        if let Some(kernel) = &self.kernel {
            self.serve_udp_kernel(kernel, relay, associate, peer, cancel);
            return;
        }
        let resolved = |host: &str, port: u16| -> Vec<SocketAddr> {
            resolve(host, port)
                .into_iter()
                .map(|address| {
                    if self.nat64 {
                        wg_stack::nat64_map(address)
                    } else {
                        address
                    }
                })
                .filter(|address| {
                    self.config
                        .peers
                        .iter()
                        .any(|peer| peer.routes(address.ip()))
                })
                .collect()
        };
        if !wg_stack::client_udp_with_idle_nat64(
            relay,
            &self.config,
            &self.to_tunnel,
            &self.routes,
            associate,
            peer,
            &resolved,
            WG_HEADER_SIZE,
            cancel,
            self.udp_idle,
            self.nat64,
        ) {
            eprintln!("wireguard: the UDP relay port is already in use");
        }
    }

    /// A fixed-target datagram lane that carries another tunnel's packets
    /// verbatim, with room for the `WireGuard` header this hop adds.
    pub(crate) fn udp_forwarder(
        &self,
        target: SocketAddr,
    ) -> Result<wg_stack::UdpForwarder, String> {
        // Kernel mode has no userspace lane to carry a forwarder: refuse loudly instead of returning a live-looking handle whose thread dies on its first send.
        #[cfg(target_os = "linux")]
        if self.kernel.is_some() {
            return Err(
                "wireguard forwarder: kernel mode cannot carry a datagram forwarder; set `kernelMode: false`"
                    .to_owned(),
            );
        }
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .map_err(|error| format!("wireguard forwarder: cannot bind: {error}"))?;
        let local = socket
            .local_addr()
            .map_err(|error| format!("wireguard forwarder: no local address: {error}"))?;
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let config = Arc::clone(&self.config);
        let to_tunnel = self.to_tunnel.clone();
        let routes = Arc::clone(&self.routes);
        let (_reply_tx, reply_rx) = wg_stack::claim_udp_route(&routes, local.port())
            .map_err(|reason| format!("wireguard forwarder: {reason}"))?;
        std::thread::spawn(move || {
            wg_stack::client_udp_forward(
                &socket,
                &config,
                &to_tunnel,
                &routes,
                target,
                WG_HEADER_SIZE,
                crate::wg_stack::ForwardControl {
                    stop: thread_stop,
                    ready: None,
                    port: Some(local.port()),
                    preclaimed: Some(reply_rx),
                },
            );
        });
        Ok(wg_stack::UdpForwarder::new(local, stop))
    }

    #[cfg(target_os = "linux")]
    fn serve_tcp_kernel(
        &self,
        kernel: &Arc<KernelWireGuard>,
        client: Connection,
        asked: &Destination,
        prefix: &[u8],
    ) {
        let allowed = self.destinations(asked);
        if allowed.is_empty() {
            Self::missing_destination(asked);
            return;
        }
        let mut destinations = allowed;
        destinations.retain(|target| !crate::wg_kernel::host_local(target.ip()));
        if destinations.is_empty() {
            eprintln!(
                "wireguard: kernel mode cannot carry host-local `{asked:?}`; set `kernelMode: false` for the userspace stack"
            );
            return;
        }
        let kernel = Arc::clone(kernel);
        let prefix = prefix.to_vec();
        std::thread::spawn(move || {
            let (sender, receiver) = mpsc::channel();
            for target in destinations.into_iter().take(KERNEL_RACES) {
                let sender = sender.clone();
                let kernel = Arc::clone(&kernel);
                std::thread::spawn(move || {
                    if let Ok(stream) = kernel.connect_tcp(target, crate::budgets::dial()) {
                        let _ = sender.send(stream);
                    }
                });
            }
            drop(sender);
            let Ok(stream) = receiver.recv() else {
                eprintln!("wireguard: kernel dial failed");
                return;
            };
            let mut upstream = Connection::from(stream);
            if !prefix.is_empty() && upstream.write_all(&prefix).is_err() {
                return;
            }
            crate::proxy::relay_handoff(&client, &upstream);
        });
    }

    #[cfg(target_os = "linux")]
    #[allow(clippy::too_many_lines)]
    fn serve_udp_kernel(
        &self,
        kernel: &KernelWireGuard,
        relay: &UdpSocket,
        associate: Option<&Connection>,
        peer: Option<IpAddr>,
        cancel: Option<&AtomicBool>,
    ) {
        let source: Arc<Mutex<Option<SocketAddr>>> = Arc::new(Mutex::new(None));
        let winner: Arc<Mutex<HashMap<KernelLaneKey, (SocketAddr, Instant)>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let replies = Arc::new(AtomicU64::new(0));
        let (closed, closed_rx) = mpsc::channel();
        let mut uplinks: HashMap<(Option<KernelLaneKey>, SocketAddr), UdpSocket> = HashMap::new();
        let mut buf = crate::proxy::udp_buffer();
        let mut app = None;
        let mut seen = 0u64;
        let mut local_warned = false;
        let mut quiet = Instant::now();
        let _ = relay.set_read_timeout(Some(KERNEL_UDP_POLL));
        if let Some(associate) = associate {
            let _ = associate.set_read_timeout(Some(crate::budgets::SESSION_POLL));
        }
        'lane: loop {
            while let Ok(closed_key) = closed_rx.try_recv() {
                uplinks.remove(&closed_key);
            }
            if cancel.is_some_and(|cancel| cancel.load(Ordering::Relaxed))
                || associate.is_some_and(crate::proxy::peer_left)
            {
                break;
            }
            let (n, src) = match relay.recv_from(&mut buf) {
                Ok(read) => read,
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    let now = replies.load(Ordering::Relaxed);
                    if now != seen {
                        seen = now;
                        quiet = Instant::now();
                    }
                    if quiet.elapsed() >= crate::budgets::udp_idle() {
                        break;
                    }
                    continue;
                }
                Err(_) => break,
            };
            let answered_now = replies.load(Ordering::Relaxed);
            if answered_now != seen {
                seen = answered_now;
                quiet = Instant::now();
            }
            if !crate::proxy::source_ip_ok(peer, src) {
                if quiet.elapsed() >= crate::budgets::udp_idle() {
                    break;
                }
                continue;
            }
            if app.is_some_and(|bound| bound != src) {
                if quiet.elapsed() >= crate::budgets::udp_idle() {
                    break;
                }
                continue;
            }
            let Some((dest, payload)) = crate::proxy::parse_socks_udp_dest(&buf[..n]) else {
                continue;
            };
            quiet = Instant::now();
            seen = replies.load(Ordering::Relaxed);
            app = Some(src);
            if let Ok(mut slot) = source.lock() {
                *slot = Some(src);
            }
            let key: Option<KernelLaneKey> = match &dest {
                Destination::Name(host, port) => Some((host.clone(), *port)),
                Destination::Address(_) => None,
            };
            let mut targets = self.destinations(&dest);
            if targets.is_empty() {
                continue;
            }
            targets.retain(|target| !crate::wg_kernel::host_local(target.ip()));
            if targets.is_empty() {
                if !local_warned {
                    eprintln!(
                        "wireguard: kernel mode cannot carry host-local `{dest:?}`; set `kernelMode: false` for the userspace stack"
                    );
                    local_warned = true;
                }
                continue;
            }
            if let Some(key) = &key
                && let Ok(mut slot) = winner.lock()
            {
                match slot.get(key) {
                    Some((pin, at))
                        if at.elapsed() < KERNEL_RACE_AGAIN && targets.contains(pin) =>
                    {
                        targets = vec![*pin];
                    }
                    Some(_) => {
                        slot.remove(key);
                    }
                    None => {}
                }
            }
            for target in targets.into_iter().take(KERNEL_RACES) {
                let uplink = (key.clone(), target);
                if let Some(up) = uplinks.get(&uplink) {
                    let _ = up.send(payload);
                    continue;
                }
                if uplinks.len() >= KERNEL_UPLINKS {
                    break 'lane;
                }
                let Ok(up) = kernel.udp_socket(target) else {
                    continue;
                };
                let Ok(writer) = up.try_clone() else {
                    continue;
                };
                let peer = Arc::clone(&source);
                let won = Arc::clone(&winner);
                let answered = Arc::clone(&replies);
                let closed = closed.clone();
                let Ok(relay_write) = relay.try_clone() else {
                    continue;
                };
                let key = key.clone();
                let closed_key = uplink.clone();
                let _ = up.set_read_timeout(Some(crate::budgets::udp_idle()));
                std::thread::spawn(move || {
                    let mut back = crate::proxy::udp_buffer();
                    let mut framed = Vec::with_capacity(64 + crate::proxy::UDP_BUF);
                    while let Ok(read) = up.recv(&mut back) {
                        let Some(app) = peer.lock().ok().and_then(|slot| *slot) else {
                            continue;
                        };
                        let chosen = if let Some(key) = &key {
                            let Ok(mut slot) = won.lock() else {
                                continue;
                            };
                            match slot.get(key) {
                                Some((pin, _)) if *pin != target => false,
                                Some(_) => true,
                                None => {
                                    // Bound the winner map like the userspace lane: prune expired pins, then evict the oldest when full.
                                    if slot.len() >= 256 {
                                        slot.retain(|_, (_, at)| at.elapsed() < KERNEL_RACE_AGAIN);
                                        if slot.len() >= 256
                                            && let Some(oldest) = slot
                                                .iter()
                                                .min_by_key(|(_, (_, at))| *at)
                                                .map(|(key, _)| key.clone())
                                        {
                                            slot.remove(&oldest);
                                        }
                                    }
                                    slot.insert(key.clone(), (target, Instant::now()));
                                    true
                                }
                            }
                        } else {
                            true
                        };
                        if !chosen {
                            continue;
                        }
                        let out =
                            crate::proxy::socks_udp_frame(&mut framed, &target, &back[..read]);
                        if relay_write.send_to(out, app).is_err() {
                            break;
                        }
                        answered.fetch_add(1, Ordering::Relaxed);
                    }
                    let _ = closed.send(closed_key);
                });
                uplinks.insert(uplink.clone(), writer);
                let _ = uplinks[&uplink].send(payload);
            }
        }
    }

    /// Name the missing half: a name with no routed answer is a DNS failure, not a routing one.
    fn missing_destination(asked: &Destination) {
        match asked {
            Destination::Name(host, _) => eprintln!(
                "wireguard: no routed address for `{host}`: the tunnel DNS returned nothing this peer carries"
            ),
            Destination::Address(address) => {
                eprintln!("wireguard: no peer allows `{address}`");
            }
        }
    }

    /// The addresses to race: a literal stands, and a name becomes every answer
    /// a peer routes. The stack caps how many it dials at once.
    fn destinations(&self, asked: &Destination) -> Vec<SocketAddr> {
        self.destinations_with(asked, &|host, port| self.resolve(host, port))
    }

    fn destinations_with(
        &self,
        asked: &Destination,
        resolve: &dyn Fn(&str, u16) -> Vec<SocketAddr>,
    ) -> Vec<SocketAddr> {
        let target = |address: SocketAddr| {
            if self.nat64 {
                wg_stack::nat64_map(address)
            } else {
                address
            }
        };
        let mut addresses: Vec<SocketAddr> = match asked {
            Destination::Address(address) => {
                let mapped = target(*address);
                if self
                    .config
                    .peers
                    .iter()
                    .any(|peer| peer.routes(mapped.ip()))
                {
                    return vec![mapped];
                }
                return Vec::new();
            }
            Destination::Name(host, port) => resolve(host, *port).into_iter().map(target).collect(),
        };
        addresses.retain(|address| {
            self.config
                .peers
                .iter()
                .any(|peer| peer.routes(address.ip()))
        });
        addresses
    }

    fn resolve(&self, host: &str, port: u16) -> Vec<SocketAddr> {
        if let Ok(address) = host.parse::<IpAddr>() {
            return vec![SocketAddr::new(address, port)];
        }
        self.lookup(host)
            .iter()
            .map(|address| SocketAddr::new(*address, port))
            .collect()
    }

    /// Answers a name through the kernel when Linux exposes one, and through the tunnel's DNS exchange otherwise.
    fn lookup(&self, host: &str) -> Arc<[IpAddr]> {
        let trimmed = host.strip_suffix('.').unwrap_or(host);
        let key = if trimmed.bytes().any(|byte| byte.is_ascii_uppercase()) {
            std::borrow::Cow::Owned(trimmed.to_ascii_lowercase())
        } else {
            std::borrow::Cow::Borrowed(trimmed)
        };
        if let Ok(cache) = self.resolved.lock()
            && let Some(entry) = cache.get(key.as_ref())
            && entry.until > Instant::now()
        {
            return Arc::clone(&entry.addrs);
        }
        #[cfg(target_os = "linux")]
        let answer = if self.kernel.is_some() {
            self.query_kernel(host)
        } else {
            self.query(host)
        };
        #[cfg(not(target_os = "linux"))]
        let answer = self.query(host);
        let (addrs, ttl) = answer.unwrap_or_else(|| {
            eprintln!("wireguard: the tunnel DNS did not answer `{host}`");
            (Vec::new(), DNS_NEGATIVE_TTL)
        });
        let addrs: Arc<[IpAddr]> = addrs.into();
        self.remember(key.into_owned(), &addrs, ttl);
        addrs
    }

    /// Publish one answer, keeping a fresh positive entry a concurrent query installed while this
    /// one was still waiting: a late negative must not replace a usable address list.
    fn remember(&self, key: String, addrs: &Arc<[IpAddr]>, ttl: u32) {
        let Ok(mut cache) = self.resolved.lock() else {
            return;
        };
        let now = Instant::now();
        if addrs.is_empty()
            && cache
                .get(&key)
                .is_some_and(|entry| !entry.addrs.is_empty() && entry.until > now)
        {
            return;
        }
        if cache.len() >= DNS_CACHE {
            cache.clear();
        }
        cache.insert(
            key,
            Resolved {
                addrs: Arc::clone(addrs),
                until: now + Duration::from_secs(u64::from(ttl)),
            },
        );
    }

    pub(crate) fn probe(&self, host: &str, _port: u16) -> bool {
        self.query(host).is_some()
    }

    fn query(&self, host: &str) -> Option<(Vec<IpAddr>, u32)> {
        self.query_with(host, &|source, server, name, qtype| {
            self.exchange(source, server, name, qtype)
        })
    }

    #[cfg(target_os = "linux")]
    fn query_kernel(&self, host: &str) -> Option<(Vec<IpAddr>, u32)> {
        static LOCAL_DNS_WARNED: AtomicBool = AtomicBool::new(false);
        let kernel = self.kernel.as_ref()?;
        self.query_with(host, &|_source, server, name, qtype| {
            if crate::wg_kernel::host_local(server) {
                if !LOCAL_DNS_WARNED.swap(true, Ordering::Relaxed) {
                    eprintln!(
                        "wireguard: kernel mode cannot carry the host-local DNS server `{server}`; set `kernelMode: false` for the userspace stack"
                    );
                }
                return None;
            }
            self.exchange_kernel(kernel, server, name, qtype)
        })
    }

    fn query_with(&self, host: &str, exchange: &Exchange<'_>) -> Option<(Vec<IpAddr>, u32)> {
        let name = if host.ends_with('.') {
            host.to_owned()
        } else {
            format!("{host}.")
        };
        let has_v4 = self.config.addresses.iter().any(IpAddr::is_ipv4);
        let has_v6 = self.config.addresses.iter().any(IpAddr::is_ipv6);
        let mut answers = Vec::new();
        let mut ttl = 300u32;
        for server in &self.dns_servers {
            if !self.config.peers.iter().any(|peer| peer.routes(*server)) {
                continue;
            }
            let Some(source) = self
                .config
                .addresses
                .iter()
                .find(|address| address.is_ipv4() == server.is_ipv4())
                .copied()
            else {
                continue;
            };
            let (v4, v6) = std::thread::scope(|scope| {
                let v4 = has_v4.then(|| scope.spawn(|| exchange(source, *server, &name, 1)));
                let v6 = has_v6.then(|| scope.spawn(|| exchange(source, *server, &name, 28)));
                (
                    v4.and_then(|handle| handle.join().ok().flatten()),
                    v6.and_then(|handle| handle.join().ok().flatten()),
                )
            });
            for (mut records, answer_ttl) in [v4, v6].into_iter().flatten() {
                answers.append(&mut records);
                ttl = ttl.min(answer_ttl.max(1));
            }
            if !answers.is_empty() {
                break;
            }
        }
        (!answers.is_empty()).then_some((answers, ttl))
    }

    #[cfg(target_os = "linux")]
    fn exchange_kernel(
        &self,
        kernel: &KernelWireGuard,
        server: IpAddr,
        name: &str,
        qtype: u16,
    ) -> Option<(Vec<IpAddr>, u32)> {
        let id = self.dns_id.fetch_add(1, Ordering::Relaxed);
        let query = build_query(id, name.as_bytes(), qtype, None)?;
        let socket = kernel
            .udp_socket(SocketAddr::new(server, self.dns_port))
            .ok()?;
        let mut buf = [0u8; 4096];
        let deadline = Instant::now() + DNS_TIMEOUT;
        let mut resend_at = Instant::now();
        loop {
            let now = Instant::now();
            if now >= deadline {
                return None;
            }
            if now >= resend_at {
                socket.send(&query).ok()?;
                resend_at = now + DNS_RETRY;
            }
            let until = resend_at.min(deadline);
            if until <= now {
                return None;
            }
            socket.set_read_timeout(Some(until - now)).ok()?;
            match socket.recv(&mut buf) {
                Ok(read) => {
                    let payload = &buf[..read];
                    if let Some(header) = payload.get(..12) {
                        let response_id = u16::from_be_bytes([header[0], header[1]]);
                        let flags = u16::from_be_bytes([header[2], header[3]]);
                        if response_id == id && flags.trailing_zeros() >= 4 && flags & 0x0200 != 0 {
                            return self.exchange_kernel_tcp(kernel, server, &query, id, qtype);
                        }
                    }
                    let Some(answer) = parse_answer(payload) else {
                        continue;
                    };
                    if answer.id != id {
                        continue;
                    }
                    if answer.rcode != 0 {
                        return None;
                    }
                    return addresses(&answer, qtype);
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock
                            | std::io::ErrorKind::TimedOut
                            | std::io::ErrorKind::Interrupted
                    ) => {}
                Err(_) => return None,
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn exchange_kernel_tcp(
        &self,
        kernel: &KernelWireGuard,
        server: IpAddr,
        query: &[u8],
        id: u16,
        qtype: u16,
    ) -> Option<(Vec<IpAddr>, u32)> {
        let mut stream = kernel
            .connect_tcp(SocketAddr::new(server, self.dns_port), DNS_TIMEOUT)
            .ok()?;
        stream.set_read_timeout(Some(DNS_TIMEOUT)).ok()?;
        stream.set_write_timeout(Some(DNS_TIMEOUT)).ok()?;
        let len = u16::try_from(query.len()).ok()?;
        stream.write_all(&len.to_be_bytes()).ok()?;
        stream.write_all(query).ok()?;
        let mut prefix = [0u8; 2];
        stream.read_exact(&mut prefix).ok()?;
        let len = usize::from(u16::from_be_bytes(prefix));
        if len == 0 || len > ferrox_core::dns::MESSAGE_MAX {
            return None;
        }
        let mut response = vec![0u8; len];
        stream.read_exact(&mut response).ok()?;
        let answer = parse_answer(&response)?;
        if answer.id != id || answer.rcode != 0 || answer.truncated {
            return None;
        }
        addresses(&answer, qtype)
    }

    /// Send into the bounded tunnel queue within `deadline`, retrying `try_send` in slices: a full queue must not stretch the exchange past it.
    fn send_before(&self, packet: Vec<u8>, deadline: Instant) -> bool {
        let mut packet = packet;
        loop {
            match self.to_tunnel.try_send(packet) {
                Ok(()) => return true,
                Err(mpsc::TrySendError::Full(returned)) => {
                    packet = returned;
                    if Instant::now() >= deadline {
                        return false;
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(mpsc::TrySendError::Disconnected(_)) => return false,
            }
        }
    }

    /// Ask one DNS server through the tunnel, resending a prefixed query when the first is lost.
    fn exchange(
        &self,
        source: IpAddr,
        server: IpAddr,
        name: &str,
        qtype: u16,
    ) -> Option<(Vec<IpAddr>, u32)> {
        let id = self.dns_id.fetch_add(1, Ordering::Relaxed);
        let query = build_query(id, name.as_bytes(), qtype, None)?;
        let (port, dns_sender, replies) = self.reserve_dns_route()?;
        let _dns_guard = DnsRouteGuard {
            routes: Arc::clone(&self.routes),
            port,
            sender: dns_sender,
        };
        let source_bytes = ip_bytes(source);
        let destination_bytes = ip_bytes(server);
        let header = if source.is_ipv4() {
            IPV4_HEADER
        } else {
            IPV6_HEADER
        };
        let dns_port = self.dns_port;
        let build = || {
            let mut packet = Vec::with_capacity(
                WG_HEADER_SIZE + header + UDP_HEADER + query.len() + WG_TAG_SIZE,
            );
            packet.resize(WG_HEADER_SIZE, 0);
            udp_datagram(
                &UdpDatagram {
                    source: &source_bytes,
                    destination: &destination_bytes,
                    source_port: port,
                    destination_port: dns_port,
                    payload: &query,
                },
                &mut packet,
            )
            .then_some(packet)
        };
        let packet = build()?;
        // The deadline is computed before the first send and every send is bounded by what remains of it: a full tunnel queue must not stretch the exchange past DNS_TIMEOUT (the route reserved above leaks with it).
        let deadline = Instant::now() + DNS_TIMEOUT;
        if !self.send_before(packet, deadline) {
            return None;
        }
        let mut resend_at = Instant::now() + DNS_RETRY;
        loop {
            let now = Instant::now();
            if now >= deadline {
                break None;
            }
            if now >= resend_at {
                let Some(packet) = build() else {
                    break None;
                };
                if !self.send_before(packet, deadline) {
                    break None;
                }
                resend_at = now + DNS_RETRY;
            }
            let until = resend_at.min(deadline);
            if until <= now {
                break None;
            }
            let packet = match replies.recv_timeout(until - now) {
                Ok(packet) => packet,
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break None,
            };
            let Some(datagram) = udp_from_packet(packet.packet()) else {
                continue;
            };
            if datagram.source != destination_bytes.as_slice()
                || datagram.source_port != self.dns_port
                || datagram.destination_port != port
            {
                continue;
            }
            let payload = datagram.payload;
            if let Some(header) = payload.get(..12) {
                let response_id = u16::from_be_bytes([header[0], header[1]]);
                let flags = u16::from_be_bytes([header[2], header[3]]);
                if response_id == id && flags.trailing_zeros() >= 4 && flags & 0x0200 != 0 {
                    break self.exchange_tcp(server, &query, id, qtype);
                }
            }
            let Some(answer) = parse_answer(payload) else {
                continue;
            };
            if answer.id != id {
                continue;
            }
            if answer.rcode != 0 {
                break None;
            }
            break addresses(&answer, qtype);
        }
    }

    /// Ask again over a TCP flow through the same tunnel when a UDP answer is
    /// truncated, as the reference does: a local loopback pair hands the stream
    /// to the client stack, and the query travels length-prefixed.
    fn exchange_tcp(
        &self,
        server: IpAddr,
        query: &[u8],
        id: u16,
        qtype: u16,
    ) -> Option<(Vec<IpAddr>, u32)> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).ok()?;
        let mut app = TcpStream::connect(listener.local_addr().ok()?).ok()?;
        let (tunnel, _) = listener.accept().ok()?;
        app.set_read_timeout(Some(DNS_TIMEOUT)).ok()?;
        app.set_write_timeout(Some(DNS_TIMEOUT)).ok()?;
        if self
            .flows
            .send(ClientFlow {
                client: Connection::from(tunnel),
                destinations: vec![SocketAddr::new(server, self.dns_port)],
                prefix: Vec::new(),
                lease: None,
                ready: None,
                cancelled: None,
            })
            .is_err()
        {
            return None;
        }
        let len = u16::try_from(query.len()).ok()?;
        let mut framed = Vec::with_capacity(2 + query.len());
        framed.extend_from_slice(&len.to_be_bytes());
        framed.extend_from_slice(query);
        app.write_all(&framed).ok()?;
        let mut prefix = [0u8; 2];
        app.read_exact(&mut prefix).ok()?;
        let len = usize::from(u16::from_be_bytes(prefix));
        if len == 0 || len > ferrox_core::dns::MESSAGE_MAX {
            return None;
        }
        let mut response = vec![0u8; len];
        app.read_exact(&mut response).ok()?;
        let answer = parse_answer(&response)?;
        if answer.id != id || answer.rcode != 0 || answer.truncated {
            return None;
        }
        addresses(&answer, qtype)
    }

    fn reserve_dns_route(
        &self,
    ) -> Option<(
        u16,
        Arc<Sender<wg_stack::LanePacket>>,
        Receiver<wg_stack::LanePacket>,
    )> {
        let mut routes = self
            .routes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let span = u32::from(DNS_PORT_LAST - DNS_PORT_FIRST);
        for _ in 0..span {
            let offset = u32::from(self.dns_port_next.fetch_add(1, Ordering::Relaxed)) % span;
            let port = DNS_PORT_FIRST + offset as u16;
            if let std::collections::hash_map::Entry::Vacant(entry) = routes.entry(port) {
                let (sender, receiver) = mpsc::channel();
                let arc = Arc::new(sender);
                entry.insert(Arc::clone(&arc));
                return Some((port, arc, receiver));
            }
        }
        None
    }
}

impl Drop for WireGuardOut {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

const VERIFY_ASK_GAP: Duration = Duration::from_millis(600);
/// The longest a probe's receive parks, so the loop drains events and rechecks the deadline.
const VERIFY_POLL: Duration = Duration::from_millis(100);

/// The receive wait left before the caller's deadline, capped by the poll.
fn poll_wait(left: Duration) -> Option<Duration> {
    (!left.is_zero()).then(|| left.min(VERIFY_POLL))
}

/// Open one handshake against a candidate endpoint and ask a DNS question
/// through it, without the stack, so a sweep does not spend two threads per
/// edge.
#[allow(clippy::too_many_lines)]
pub(crate) fn verify_endpoint(
    private: [u8; 32],
    peer: [u8; 32],
    reserved: [u8; 3],
    local: Ipv4Addr,
    endpoint: SocketAddr,
    timeout: Duration,
    noise: crate::noize::WireGuardNoize,
) -> Option<Duration> {
    let bind = match endpoint {
        SocketAddr::V4(_) => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
        SocketAddr::V6(_) => SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
    };
    // Pin + underlay like the data path: a rescan initiation into a live capture would loop into the tunnel it is probing.
    if matches!(
        crate::tun_route::pin_dialled_outcome(endpoint.ip()),
        crate::tun_route::PinOutcome::Refused
    ) {
        return None;
    }
    let socket = {
        use socket2::{Domain, Protocol, SockAddr, Socket, Type};
        let sock = Socket::new(
            if endpoint.is_ipv6() {
                Domain::IPV6
            } else {
                Domain::IPV4
            },
            Type::DGRAM,
            Some(Protocol::UDP),
        )
        .ok()?;
        crate::sockopt::apply_underlay(None, &sock, endpoint, false).ok()?;
        sock.bind(&SockAddr::from(bind)).ok()?;
        UdpSocket::from(sock)
    };
    let started = Instant::now();
    noise.send_before(|packet| {
        let _ = socket.send_to(packet, endpoint);
    });
    let mut tunnel = Tunnel::new(private, peer, [0; 32], endpoint, 0, reserved, tai64n_now());
    let mut events = Vec::new();
    tunnel.initiate(0, &mut events);
    let id = (SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.subsec_nanos())
        & 0xffff) as u16;
    let query = build_query(id, b"one.one.one.one.", 1, None)?;
    let source = ip_bytes(IpAddr::V4(local));
    let destination = ip_bytes(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
    let mut next_ask = Duration::ZERO;
    let mut after_handshake = false;
    let mut buf = [0u8; 4096];
    loop {
        let now = started.elapsed();
        if now >= timeout {
            return None;
        }
        for event in events.drain(..) {
            if let Event::Send { endpoint, packet } = event {
                let _ = socket.send_to(&packet, endpoint);
                if !after_handshake && is_initiation(&packet) {
                    after_handshake = true;
                    noise.send_after(|noise| {
                        let _ = socket.send_to(noise, endpoint);
                    });
                }
            }
        }
        tunnel.poll(now.as_millis() as u64, &mut events);
        if tunnel.established(now.as_millis() as u64) && now >= next_ask {
            let mut packet = Vec::with_capacity(IPV4_HEADER + UDP_HEADER + query.len());
            if !udp_datagram(
                &UdpDatagram {
                    source: &source,
                    destination: &destination,
                    source_port: 33333,
                    destination_port: DNS_PORT,
                    payload: &query,
                },
                &mut packet,
            ) {
                return None;
            }
            tunnel.send(now.as_millis() as u64, &packet, &mut events);
            next_ask = now + VERIFY_ASK_GAP;
        }
        let wait = poll_wait(timeout.saturating_sub(started.elapsed()))?;
        socket.set_read_timeout(Some(wait)).ok()?;
        if let Ok((read, source)) = socket.recv_from(&mut buf) {
            tunnel.receive(
                now.as_millis() as u64,
                recv_endpoint(source, false),
                &mut buf[..read],
                &mut events,
            );
            for event in events.drain(..) {
                match event {
                    Event::Send { endpoint, packet } => {
                        let _ = socket.send_to(&packet, endpoint);
                    }
                    Event::Data(payload) => {
                        let Some(datagram) = udp_from_packet(&payload) else {
                            continue;
                        };
                        if datagram.source != destination.as_slice()
                            || datagram.source_port != DNS_PORT
                            || datagram.destination_port != 33333
                        {
                            continue;
                        }
                        if parse_answer(datagram.payload).is_some_and(|answer| {
                            answer.id == id
                                && answer.rcode == 0
                                && answer
                                    .records
                                    .iter()
                                    .any(|record| record.kind == 1 && record.rdata.len() == 4)
                        }) {
                            let answered = started.elapsed();
                            return (answered < timeout).then_some(answered);
                        }
                    }
                    Event::DataPrefixed(_) => {}
                }
            }
        }
    }
}

/// Open the server's UDP socket and spawn its reader and stack. Returns the
/// port the OS bound, or a refusal the startup names.
#[allow(clippy::too_many_lines)]
pub(crate) fn serve_inbound(
    inbound: &Json,
    out: &Outbound,
    address: &str,
    stop: Option<&Arc<crate::proxy::Stop>>,
    lane: bool,
) -> Result<u16, String> {
    let settings = inbound
        .get("settings")
        .ok_or("wireguard inbound has no settings")?;
    let config = DeviceConfig::from_json(settings)?;
    let sockopt = crate::sockopt::parse_inbound(
        inbound
            .get("streamSettings")
            .and_then(|stream| stream.get("sockopt")),
    )
    .map_err(|error| format!("wireguard `{address}`: {error}"))?;
    if config.is_client == Some(true) {
        return Err("a wireguard inbound must not set `isClient: true`".to_owned());
    }
    if !config.no_kernel_tun {
        eprintln!(
            "wireguard: the reference's server always serves a userspace stack; `noKernelTun` is not read here"
        );
    }
    // A fixed loopback address is served in-process when an outer redirect dials it; any other bind keeps the socket.
    let (transport, port, lane_addr) = if lane && let Some(addr) = loopback_lane(address) {
        let (to_inner, to_inner_rx) = mpsc::sync_channel(LANE_DEPTH);
        let (from_inner, from_inner_rx) = mpsc::sync_channel(LANE_DEPTH);
        register_inbound_lane(addr, to_inner, from_inner_rx);
        (
            Transport::Lane(Lane::new(from_inner, to_inner_rx)),
            addr.port(),
            Some(addr),
        )
    } else {
        let socket = crate::sockopt::bind_datagram_inbound_address(sockopt.as_ref(), address)
            .map_err(|error| format!("cannot bind wireguard `{address}`: {error}"))?;
        let port = socket
            .local_addr()
            .map_err(|error| format!("wireguard `{address}` has no local address: {error}"))?
            .port();
        let _ = socket.set_read_timeout(Some(IO_TICK));
        (Transport::Socket(socket), port, None)
    };
    let (packets_tx, packets_rx) = mpsc::sync_channel(STACK_DEPTH);
    let (to_tunnel, from_tunnel) = mpsc::sync_channel(TUNNEL_DEPTH);
    let (recycle, recycled) = mpsc::channel();
    let io_recycle = recycle.clone();
    let io_config = config.clone();
    let io_packets = packets_tx.clone();
    let io_stop = stop.map(|stop| stop.shared());
    let stack_stop = stop.map(|stop| stop.shared());
    let io_closed = stop.cloned();
    let stack_config = config;
    let stack_fragment = stack_config.mtu;
    let stack_tunnel = to_tunnel;
    let stack_out = out.clone();
    let stack = match std::thread::Builder::new()
        .name("ferrox-wg-server-stack".to_owned())
        .spawn(move || {
            wg_stack::server(
                stack_config,
                stack_tunnel,
                packets_rx,
                stack_out,
                WG_HEADER_SIZE,
                stack_fragment,
                Some(recycle),
                stack_stop,
                false,
                None,
                false,
                None,
                None,
                None,
            );
        }) {
        Ok(handle) => handle,
        Err(error) => {
            if let Some(stop) = &io_closed {
                stop.mark_closed();
            }
            if let Some(addr) = lane_addr {
                deregister_inbound_lane(addr);
            }
            return Err(format!(
                "wireguard inbound: cannot start the stack thread: {error}"
            ));
        }
    };
    let err_closed = io_closed.clone();
    let err_addr = lane_addr;
    if std::thread::Builder::new()
        .name("ferrox-wg-inbound-io".to_owned())
        .spawn(move || {
            io(
                io_config,
                transport,
                from_tunnel,
                StackInput::Single(io_packets),
                None,
                io_stop,
                io_recycle,
                recycled,
                crate::noize::WireGuardNoize::off(),
                None,
            );
            // The stack can still start relay workers from queued packets; closure covers its end.
            let _ = stack.join();
            if let Some(stop) = io_closed {
                stop.mark_closed();
            }
            if let Some(addr) = lane_addr {
                deregister_inbound_lane(addr);
            }
        })
        .is_err()
    {
        if let Some(stop) = err_closed {
            stop.mark_closed();
        }
        if let Some(addr) = err_addr {
            deregister_inbound_lane(addr);
        }
        return Err("wireguard inbound: cannot start the io thread".to_owned());
    }
    Ok(port)
}

/// One peer's configured identity beside the tunnel state the reader owns.
struct Peer {
    config: PeerConfig,
    tunnel: Tunnel,
    noise: PeerNoise,
}

struct PeerNoise {
    profile: crate::noize::WireGuardNoize,
    before: AtomicBool,
    after: AtomicBool,
}

impl PeerNoise {
    fn new(profile: crate::noize::WireGuardNoize) -> Self {
        Self {
            profile,
            before: AtomicBool::new(false),
            after: AtomicBool::new(false),
        }
    }

    fn before_handshake(&self, send: impl FnMut(&[u8])) {
        if !self.before.swap(true, Ordering::Relaxed) {
            self.profile.send_before(send);
        }
    }

    fn after_handshake(&self, send: impl FnMut(&[u8])) {
        if !self.after.swap(true, Ordering::Relaxed) {
            self.profile.send_after(send);
        }
    }

    fn keepalive(&self, send: impl FnMut(&[u8])) {
        self.profile.send_keepalive(send);
    }
}

trait Allowed {
    fn allowed(&self) -> &[(IpAddr, u8)];
    fn longest_prefix(&self, destination: IpAddr) -> Option<u8>;
}

impl Allowed for Peer {
    fn allowed(&self) -> &[(IpAddr, u8)] {
        &self.config.allowed
    }

    fn longest_prefix(&self, destination: IpAddr) -> Option<u8> {
        self.config.longest_prefix(destination)
    }
}

impl Allowed for PeerConfig {
    fn allowed(&self) -> &[(IpAddr, u8)] {
        &self.allowed
    }

    fn longest_prefix(&self, destination: IpAddr) -> Option<u8> {
        PeerConfig::longest_prefix(self, destination)
    }
}

#[allow(clippy::struct_field_names)]
struct Peers {
    owner: usize,
    peers: Vec<Peer>,
    routes: Routes,
    receivers: Receivers,
    #[cfg(test)]
    probes: usize,
}

/// A transport packet names the receiver index it answers to, and the peer that owns that index
/// is the only one that can open it. Learning which peer answered the last time an index was seen
/// turns the per-packet walk of [`Peers`] into one comparison, and an entry is trusted only while
/// its peer still owns the index, so a rotating session falls back to the walk that answers it.
struct Receivers([Option<(u32, usize)>; 64]);

impl Receivers {
    fn get(&self, receiver: u32) -> Option<usize> {
        match self.0[(receiver as usize) & 63] {
            Some((key, at)) if key == receiver => Some(at),
            _ => None,
        }
    }

    fn put(&mut self, receiver: u32, at: usize) {
        self.0[(receiver as usize) & 63] = Some((receiver, at));
    }
}

impl Drop for Peers {
    fn drop(&mut self) {
        release_endpoint_owners(self.owner);
    }
}

impl std::ops::Deref for Peers {
    type Target = [Peer];

    fn deref(&self) -> &[Peer] {
        &self.peers
    }
}

impl std::ops::DerefMut for Peers {
    fn deref_mut(&mut self) -> &mut [Peer] {
        &mut self.peers
    }
}

impl Peers {
    fn new(peers: Vec<Peer>) -> Self {
        let routes = Routes::new(&peers);
        Self {
            owner: OWNER_IDS.fetch_add(1, Ordering::Relaxed),
            peers,
            routes,
            receivers: Receivers([None; 64]),
            #[cfg(test)]
            probes: 0,
        }
    }

    fn peer_for(&self, destination: IpAddr) -> Option<usize> {
        self.routes.peer_for(&self.peers, destination)
    }

    /// The peer whose handshake or session answers to `receiver`, through the learned mapping and,
    /// on a miss, the walk that fills it.
    fn peer_for_receiver(&mut self, receiver: u32) -> Option<usize> {
        #[cfg(test)]
        let mut probes = 0usize;
        if let Some(at) = self.receivers.get(receiver) {
            #[cfg(test)]
            {
                probes += 1;
            }
            if self
                .peers
                .get(at)
                .is_some_and(|peer| peer.tunnel.owns(receiver))
            {
                #[cfg(test)]
                {
                    self.probes += probes;
                }
                return Some(at);
            }
        }
        let mut found = None;
        for (index, peer) in self.peers.iter().enumerate() {
            #[cfg(test)]
            {
                probes += 1;
            }
            if peer.tunnel.owns(receiver) {
                found = Some(index);
                break;
            }
        }
        #[cfg(test)]
        {
            self.probes += probes;
        }
        let at = found?;
        self.receivers.put(receiver, at);
        Some(at)
    }
}

/// The `WireGuard` reader's wire: a real UDP socket, or an in-process masque
/// lane that wraps each transport record for the outer tunnel.
enum Transport {
    Socket(UdpSocket),
    Tailscale(TailscaleTransport),
    Lane(Lane),
}

const TAILSCALE_SEND_RATE: u64 = 480 * 1024 * 1024;
const TAILSCALE_SEND_BURST: usize = 16 * 1024;
const TAILSCALE_TCP_WINDOW: usize = 2 * 1024 * 1024;
const TAILSCALE_CLIENT_WINDOWS: wg_stack::ClientWindows = wg_stack::ClientWindows {
    send: TAILSCALE_TCP_WINDOW,
    shared_send: 8 * 1024 * 1024,
    recv: 512 * 1024,
    congestion: true,
    delayed_ack: true,
};

struct TailscalePacer {
    tokens: f64,
    last: Instant,
}

impl TailscalePacer {
    #[allow(clippy::cast_precision_loss)]
    fn new() -> Self {
        Self {
            tokens: TAILSCALE_SEND_BURST as f64 * 2.0,
            last: Instant::now(),
        }
    }

    #[allow(clippy::cast_precision_loss)]
    fn account(&mut self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let rate = TAILSCALE_SEND_RATE as f64;
        let bytes = bytes as f64;
        let burst = TAILSCALE_SEND_BURST as f64 * 2.0;
        let cap = burst.max(bytes);
        let now = Instant::now();
        let earned = now.saturating_duration_since(self.last).as_secs_f64() * rate;
        self.tokens = (self.tokens + earned).min(cap);
        self.last = now;
        self.tokens -= bytes;
        if self.tokens < -burst {
            let wait = (-self.tokens) / rate;
            std::thread::sleep(Duration::from_secs_f64(wait));
            let after = Instant::now();
            let earned = after.saturating_duration_since(self.last).as_secs_f64() * rate;
            self.tokens = (self.tokens + earned).min(cap);
            self.last = after;
        }
    }
}

struct SendJob {
    endpoint: SocketAddr,
    ipv6: bool,
    packets: Vec<Vec<u8>>,
}

struct TailscaleTransport {
    socket: UdpSocket,
    relay: RelayLane,
    active: Arc<AtomicUsize>,
    jobs: Sender<SendJob>,
}

fn tailscale_sender(jobs: &Receiver<SendJob>, socket: &UdpSocket, relay: &RelaySender) {
    let mut pace = TailscalePacer::new();
    while let Ok(job) = jobs.recv() {
        let mut start = 0;
        while start < job.packets.len() {
            let mut end = start;
            let mut bytes = 0usize;
            while end < job.packets.len() {
                let len = job.packets[end].len();
                if end > start && bytes.saturating_add(len) > TAILSCALE_SEND_BURST {
                    break;
                }
                bytes = bytes.saturating_add(len);
                end += 1;
            }
            pace.account(bytes);
            if relay.is_virtual(job.endpoint) {
                if !relay.send_batch(job.endpoint, &job.packets[start..end]) {
                    for packet in &job.packets[start..end] {
                        if !relay.send(job.endpoint, packet) {
                            let _ = relay.uplink.try_send((job.endpoint, packet.clone()));
                        }
                    }
                }
            } else {
                send_batch(socket, job.ipv6, job.endpoint, &job.packets[start..end]);
            }
            start = end;
        }
    }
}

#[derive(Clone)]
struct RelaySender {
    uplink: SyncSender<(SocketAddr, Vec<u8>)>,
    endpoints: Arc<RwLock<HashSet<SocketAddr>>>,
    client: Option<Arc<PeerRelayClient>>,
}

impl RelaySender {
    fn is_virtual(&self, endpoint: SocketAddr) -> bool {
        self.endpoints
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(&endpoint)
    }

    fn send(&self, endpoint: SocketAddr, packet: &[u8]) -> bool {
        self.client
            .as_ref()
            .is_some_and(|client| client.send(endpoint, packet))
    }

    fn send_batch(&self, endpoint: SocketAddr, packets: &[Vec<u8>]) -> bool {
        self.client
            .as_ref()
            .is_some_and(|client| client.send_batch(endpoint, packets))
    }
}

pub(crate) struct RelayLane {
    downlink: Receiver<(SocketAddr, Vec<u8>)>,
    sender: RelaySender,
    #[cfg(target_os = "linux")]
    recycle: Option<Sender<Vec<u8>>>,
}

impl RelayLane {
    pub(crate) fn new(
        uplink: SyncSender<(SocketAddr, Vec<u8>)>,
        downlink: Receiver<(SocketAddr, Vec<u8>)>,
        endpoints: HashSet<SocketAddr>,
        client: Option<Arc<PeerRelayClient>>,
        recycle: Option<Sender<Vec<u8>>>,
    ) -> Self {
        #[cfg(not(target_os = "linux"))]
        let _ = recycle;
        Self {
            downlink,
            sender: RelaySender {
                uplink,
                endpoints: Arc::new(RwLock::new(endpoints)),
                client,
            },
            #[cfg(target_os = "linux")]
            recycle,
        }
    }

    #[cfg(target_os = "linux")]
    fn recycle(&self) -> Option<&Sender<Vec<u8>>> {
        self.recycle.as_ref()
    }

    pub(crate) fn endpoints_handle(&self) -> Arc<RwLock<HashSet<SocketAddr>>> {
        Arc::clone(&self.sender.endpoints)
    }

    fn sender_handle(&self) -> RelaySender {
        self.sender.clone()
    }

    fn is_virtual(&self, endpoint: SocketAddr) -> bool {
        self.sender.is_virtual(endpoint)
    }

    fn send(&self, endpoint: SocketAddr, packet: &[u8]) -> bool {
        self.sender.send(endpoint, packet)
    }

    fn recv(&self) -> Option<(SocketAddr, Vec<u8>)> {
        self.downlink.try_recv().ok()
    }

    fn recv_timeout(&self, timeout: Duration) -> Option<(SocketAddr, Vec<u8>)> {
        self.downlink.recv_timeout(timeout).ok()
    }
}

impl Drop for RelayLane {
    fn drop(&mut self) {
        if let Some(client) = &self.sender.client {
            client.close();
        }
    }
}

/// A masque lane: an in-process pair to the outer tunnel's bridge, which owns
/// the lease and re-leases on reconnect. The reader sends a transport record to
/// `uplink`; the bridge wraps it for the outer and returns a reply on
/// `downlink` already unwrapped. Each record carries its own endpoint, so one
/// inbound lane serves many peers without a loopback socket between them.
pub(crate) struct Lane {
    uplink: SyncSender<(SocketAddr, Vec<u8>)>,
    downlink: Receiver<(SocketAddr, Vec<u8>)>,
}

impl Lane {
    pub(crate) fn new(
        uplink: SyncSender<(SocketAddr, Vec<u8>)>,
        downlink: Receiver<(SocketAddr, Vec<u8>)>,
    ) -> Self {
        Self { uplink, downlink }
    }

    /// The next record from the outer, unwrapped by the bridge, with its endpoint.
    fn recv(&self) -> Option<(SocketAddr, Vec<u8>)> {
        self.downlink.try_recv().ok()
    }

    /// Wait up to `timeout` for the next record, so an idle reader sleeps
    /// instead of spinning and a full downlink backpressures the bridge
    /// rather than buffering the whole transfer.
    fn recv_timeout(&self, timeout: Duration) -> Option<(SocketAddr, Vec<u8>)> {
        self.downlink.recv_timeout(timeout).ok()
    }
}

const LANE_DEPTH: usize = 256;

/// Loopback `WireGuard` inbounds register an in-process lane so an outer stack's bare
/// redirect reaches them without a loopback socket.
static INBOUND_LANES: Mutex<Option<HashMap<SocketAddr, InboundLane>>> = Mutex::new(None);

type LaneReader = Option<Receiver<(SocketAddr, Vec<u8>)>>;
type LaneEnds = (SyncSender<(SocketAddr, Vec<u8>)>, LaneReader);

struct InboundLane {
    to_inner: SyncSender<(SocketAddr, Vec<u8>)>,
    from_inner: Mutex<LaneReader>,
}

pub(crate) fn register_inbound_lane(
    addr: SocketAddr,
    to_inner: SyncSender<(SocketAddr, Vec<u8>)>,
    from_inner: Receiver<(SocketAddr, Vec<u8>)>,
) {
    let mut guard = INBOUND_LANES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard.get_or_insert_with(HashMap::new).insert(
        addr,
        InboundLane {
            to_inner,
            from_inner: Mutex::new(Some(from_inner)),
        },
    );
}

/// The shared sender and, on the first call only, the reply reader; the lane stays registered so
/// every later peer re-clones the sender and one reader serves them all by endpoint.
pub(crate) fn take_inbound_lane(addr: SocketAddr) -> Option<LaneEnds> {
    let guard = INBOUND_LANES.lock().ok()?;
    let lane = guard.as_ref()?.get(&addr)?;
    let from_inner = lane.from_inner.lock().ok()?.take();
    Some((lane.to_inner.clone(), from_inner))
}

/// Drop a stopped inbound's lane so a reload at the same address starts clean.
pub(crate) fn deregister_inbound_lane(addr: SocketAddr) {
    if let Ok(mut guard) = INBOUND_LANES.lock()
        && let Some(map) = guard.as_mut()
    {
        map.remove(&addr);
    }
}

fn loopback_lane(address: &str) -> Option<SocketAddr> {
    address
        .parse::<SocketAddr>()
        .ok()
        .filter(|addr| addr.ip().is_loopback() && addr.port() != 0)
}

impl Transport {
    fn socket(&self) -> Option<&UdpSocket> {
        match self {
            Self::Socket(socket) => Some(socket),
            Self::Tailscale(tailscale) => Some(&tailscale.socket),
            Self::Lane(_) => None,
        }
    }

    fn relay(&self) -> Option<&RelayLane> {
        match self {
            Self::Tailscale(tailscale) => Some(&tailscale.relay),
            Self::Socket(_) | Self::Lane(_) => None,
        }
    }

    fn active(&self) -> Option<Arc<AtomicUsize>> {
        match self {
            Self::Tailscale(tailscale) => Some(Arc::clone(&tailscale.active)),
            Self::Socket(_) | Self::Lane(_) => None,
        }
    }

    fn is_virtual(&self, endpoint: SocketAddr) -> bool {
        self.relay().is_some_and(|relay| relay.is_virtual(endpoint))
    }

    fn ipv6(&self) -> bool {
        self.socket()
            .is_some_and(|socket| socket.local_addr().is_ok_and(|address| address.is_ipv6()))
    }

    fn widen(&self) {
        if let Some(socket) = self.socket() {
            widen(socket);
        }
    }

    fn set_read_timeout(&self, timeout: Duration) {
        if let Some(socket) = self.socket() {
            let _ = socket.set_read_timeout(Some(timeout));
        }
    }

    /// Send one record to `endpoint`; a lane ignores it and dials its own server.
    fn send_to(&self, packet: &[u8], endpoint: SocketAddr) {
        match self {
            Self::Socket(socket) => {
                let _ = socket.send_to(packet, send_endpoint(endpoint, self.ipv6()));
            }
            Self::Tailscale(tailscale) => {
                if tailscale.relay.is_virtual(endpoint) {
                    if !tailscale.relay.send(endpoint, packet) {
                        let _ = tailscale
                            .relay
                            .sender
                            .uplink
                            .try_send((endpoint, packet.to_vec()));
                    }
                } else {
                    let _ = tailscale
                        .socket
                        .send_to(packet, send_endpoint(endpoint, self.ipv6()));
                }
            }
            Self::Lane(lane) => {
                let _ = lane.uplink.try_send((endpoint, packet.to_vec()));
            }
        }
    }

    /// Send one endpoint's records, batching on a socket and looping a lane.
    fn send_batch(&self, endpoint: SocketAddr, packets: &mut Vec<Vec<u8>>) {
        match self {
            Self::Socket(socket) => send_batch(socket, self.ipv6(), endpoint, packets),
            Self::Tailscale(tailscale) => {
                let _ = tailscale.jobs.send(SendJob {
                    endpoint,
                    ipv6: self.ipv6(),
                    packets: std::mem::take(packets),
                });
            }
            Self::Lane(lane) => {
                for packet in packets.drain(..) {
                    let _ = lane.uplink.try_send((endpoint, packet));
                }
            }
        }
    }
}

/// The tunnel reader and writer: inner packets leave, datagrams arrive, and the
/// timers run on the same clock.
#[allow(clippy::needless_pass_by_value)]
#[allow(clippy::too_many_arguments)]
#[allow(clippy::too_many_lines)]
fn io(
    config: DeviceConfig,
    transport: Transport,
    from_tunnel: Receiver<Vec<u8>>,
    to_stack_input: StackInput,
    routes: Option<UdpRoutes>,
    stop: Option<Arc<AtomicBool>>,
    recycle: Sender<Vec<u8>>,
    recycled: Receiver<Vec<u8>>,
    noise: crate::noize::WireGuardNoize,
    peer_updates: Option<Receiver<PeerConfig>>,
) {
    transport.set_read_timeout(IO_TICK);
    transport.widen();
    let to_stack = match &to_stack_input {
        StackInput::Single(sender) => ToStack::single(sender, transport.relay().is_some()),
        StackInput::Sharded(shards) => ToStack::sharded(shards, transport.relay().is_some()),
    };
    let ipv6_socket = transport.ipv6();
    let epoch = tai64n_now();
    let mut peers = peers(&config, epoch, noise);
    let mut cookies = CookieGuard::default();
    let started = Instant::now();
    #[cfg(target_os = "linux")]
    let mut receive_batch = ReceiveBatch::new(config.mtu, recycled);
    #[cfg(not(target_os = "linux"))]
    let mut buf = vec![0u8; 65_535];
    let mut incoming = Vec::new();
    let mut events = Vec::new();
    let mut sends = Vec::new();
    loop {
        if stop
            .as_ref()
            .is_some_and(|stop| stop.load(Ordering::Relaxed))
        {
            return;
        }
        #[cfg(target_os = "linux")]
        if let Some(relay_recycle) = transport.relay().and_then(RelayLane::recycle) {
            receive_batch.forward_recycled(relay_recycle);
        } else {
            receive_batch.drain_recycled();
        }
        #[cfg(not(target_os = "linux"))]
        while recycled.try_recv().is_ok() {}
        apply_peer_updates(&mut peers, &config, peer_updates.as_ref(), epoch, noise);
        let now = started.elapsed().as_millis() as u64;
        let mut pending = None;
        let mut tunnel_worked = false;
        for _ in 0..TX_DRAIN {
            let packet = match from_tunnel.try_recv() {
                Ok(packet) => {
                    tunnel_worked = true;
                    packet
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => break,
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    if let Some(index) = pending {
                        flush(
                            &mut events,
                            &transport,
                            &to_stack,
                            routes.as_ref(),
                            &peers,
                            Some(index),
                            ipv6_socket,
                            &mut sends,
                            Some(&recycle),
                        );
                    }
                    return;
                }
            };
            if packet.len() < WG_HEADER_SIZE {
                continue;
            }
            let Some((_, destination)) = wg_stack::inner_addresses(&packet[WG_HEADER_SIZE..])
            else {
                continue;
            };
            let Some(index) = peers.peer_for(destination) else {
                continue;
            };
            if pending != Some(index) {
                if let Some(previous) = pending {
                    flush(
                        &mut events,
                        &transport,
                        &to_stack,
                        routes.as_ref(),
                        &peers,
                        Some(previous),
                        ipv6_socket,
                        &mut sends,
                        Some(&recycle),
                    );
                }
                pending = Some(index);
            }
            peers[index]
                .tunnel
                .send_prefixed(now, packet, WG_HEADER_SIZE, &mut events);
        }
        if let Some(index) = pending {
            flush(
                &mut events,
                &transport,
                &to_stack,
                routes.as_ref(),
                &peers,
                Some(index),
                ipv6_socket,
                &mut sends,
                Some(&recycle),
            );
        }
        for index in 0..peers.len() {
            peers[index].tunnel.poll(now, &mut events);
            flush(
                &mut events,
                &transport,
                &to_stack,
                routes.as_ref(),
                &peers,
                Some(index),
                ipv6_socket,
                &mut sends,
                Some(&recycle),
            );
        }

        match &transport {
            Transport::Socket(_) | Transport::Tailscale(_) => {
                let Some(socket) = transport.socket() else {
                    return;
                };
                let mut relay_received = 0usize;
                if let Some(relay) = transport.relay() {
                    #[cfg(target_os = "linux")]
                    let relay_recycle = relay.recycle();
                    while let Some((source, payload)) = relay.recv() {
                        #[cfg(target_os = "linux")]
                        {
                            let returned = if payload.len() >= 4 {
                                receive_datagram_owned(
                                    &mut peers,
                                    &mut cookies,
                                    now,
                                    source,
                                    payload,
                                    &transport,
                                    &to_stack,
                                    &mut incoming,
                                    routes.as_ref(),
                                    ipv6_socket,
                                    &mut sends,
                                    relay_recycle.or(Some(&recycle)),
                                )
                            } else {
                                Some(payload)
                            };
                            if let Some(back) = returned {
                                if let Some(relay_recycle) = relay_recycle {
                                    let _ = relay_recycle.send(back);
                                } else {
                                    receive_batch.put_back(back);
                                }
                            }
                        }
                        #[cfg(not(target_os = "linux"))]
                        {
                            let mut payload = payload;
                            if payload.len() >= 4 {
                                receive_datagram(
                                    &mut peers,
                                    &mut cookies,
                                    now,
                                    source,
                                    &mut payload,
                                    &transport,
                                    &to_stack,
                                    &mut incoming,
                                    routes.as_ref(),
                                    ipv6_socket,
                                    &mut sends,
                                );
                            }
                        }
                        relay_received += 1;
                        if relay_received >= RX_BURST {
                            break;
                        }
                    }
                }
                let socket_received: usize;
                #[cfg(target_os = "linux")]
                {
                    let mut first = transport.relay().is_none();
                    let mut received = relay_received;
                    loop {
                        match receive_batch.recv(socket, first) {
                            Ok(0) => break,
                            Ok(got) => {
                                first = false;
                                apply_peer_updates(
                                    &mut peers,
                                    &config,
                                    peer_updates.as_ref(),
                                    epoch,
                                    noise,
                                );
                                for at in 0..got {
                                    if receive_batch.truncated(at) {
                                        continue;
                                    }
                                    if let Some(source) = receive_batch.source(at) {
                                        let source = recv_endpoint(source, ipv6_socket);
                                        let Some(packet) = receive_batch.take(at) else {
                                            let packet = receive_batch.packet(at);
                                            if packet.len() >= 4 {
                                                receive_datagram(
                                                    &mut peers,
                                                    &mut cookies,
                                                    now,
                                                    source,
                                                    packet,
                                                    &transport,
                                                    &to_stack,
                                                    &mut incoming,
                                                    routes.as_ref(),
                                                    ipv6_socket,
                                                    &mut sends,
                                                );
                                            }
                                            continue;
                                        };
                                        if let Some(back) = receive_datagram_owned(
                                            &mut peers,
                                            &mut cookies,
                                            now,
                                            source,
                                            packet,
                                            &transport,
                                            &to_stack,
                                            &mut incoming,
                                            routes.as_ref(),
                                            ipv6_socket,
                                            &mut sends,
                                            Some(&recycle),
                                        ) {
                                            receive_batch.put_back(back);
                                        }
                                    }
                                }
                                received += got;
                                if got < RX_BATCH || received >= RX_BURST {
                                    break;
                                }
                            }
                            Err(error)
                                if matches!(
                                    error.kind(),
                                    std::io::ErrorKind::WouldBlock
                                        | std::io::ErrorKind::TimedOut
                                        | std::io::ErrorKind::Interrupted
                                ) || crate::proxy::is_udp_gone(&error) =>
                            {
                                break;
                            }
                            Err(_) => return,
                        }
                    }
                    socket_received = received - relay_received;
                }
                #[cfg(windows)]
                {
                    let mut received = relay_received;
                    let timeout = if transport.relay().is_none() {
                        IO_TICK
                    } else {
                        Duration::ZERO
                    };
                    match wait_readable(socket, timeout) {
                        Ok(true) => loop {
                            match socket.recv_from(&mut buf) {
                                Ok((n, source)) => {
                                    received += 1;
                                    apply_peer_updates(
                                        &mut peers,
                                        &config,
                                        peer_updates.as_ref(),
                                        epoch,
                                        noise,
                                    );
                                    if n >= 4 {
                                        let source = recv_endpoint(source, ipv6_socket);
                                        receive_datagram(
                                            &mut peers,
                                            &mut cookies,
                                            now,
                                            source,
                                            &mut buf[..n],
                                            &transport,
                                            &to_stack,
                                            &mut incoming,
                                            routes.as_ref(),
                                            ipv6_socket,
                                            &mut sends,
                                        );
                                    }
                                    let more = match wait_readable(socket, Duration::ZERO) {
                                        Ok(more) => more,
                                        Err(_) => return,
                                    };
                                    if received >= RX_BURST || !more {
                                        break;
                                    }
                                }
                                Err(error)
                                    if matches!(
                                        error.kind(),
                                        std::io::ErrorKind::WouldBlock
                                            | std::io::ErrorKind::TimedOut
                                    ) =>
                                {
                                    break;
                                }
                                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {
                                    continue;
                                }
                                Err(error) if crate::proxy::is_udp_gone(&error) => break,
                                Err(_) => return,
                            }
                        },
                        Ok(false) => {}
                        Err(_) => return,
                    }
                    socket_received = received - relay_received;
                }
                #[cfg(all(not(target_os = "linux"), not(target_os = "windows")))]
                {
                    let mut received = relay_received;
                    let mut nonblocking = false;
                    if transport.relay().is_some() && socket.set_nonblocking(true).is_ok() {
                        nonblocking = true;
                    }
                    loop {
                        match socket.recv_from(&mut buf) {
                            Ok((n, source)) if n >= 4 => {
                                apply_peer_updates(
                                    &mut peers,
                                    &config,
                                    peer_updates.as_ref(),
                                    epoch,
                                    noise,
                                );
                                let source = recv_endpoint(source, ipv6_socket);
                                receive_datagram(
                                    &mut peers,
                                    &mut cookies,
                                    now,
                                    source,
                                    &mut buf[..n],
                                    &transport,
                                    &to_stack,
                                    &mut incoming,
                                    routes.as_ref(),
                                    ipv6_socket,
                                    &mut sends,
                                );
                                received += 1;
                                if received >= RX_BURST {
                                    break;
                                }
                                if !nonblocking {
                                    if socket.set_nonblocking(true).is_err() {
                                        break;
                                    }
                                    nonblocking = true;
                                }
                            }
                            Ok(_) => break,
                            Err(error)
                                if matches!(
                                    error.kind(),
                                    std::io::ErrorKind::WouldBlock
                                        | std::io::ErrorKind::TimedOut
                                        | std::io::ErrorKind::Interrupted
                                ) || crate::proxy::is_udp_gone(&error) =>
                            {
                                break;
                            }
                            Err(_) => {
                                if nonblocking {
                                    let _ = socket.set_nonblocking(false);
                                }
                                return;
                            }
                        }
                    }
                    if nonblocking {
                        let _ = socket.set_nonblocking(false);
                        // A mode switch does not promise the read timeout survived it, and this loop waits on that bound.
                        let _ = socket.set_read_timeout(Some(IO_TICK));
                    }
                    socket_received = received - relay_received;
                }
                if relay_received == 0
                    && socket_received == 0
                    && !tunnel_worked
                    && let Some(relay) = transport.relay()
                    && let Some((source, mut payload)) = relay.recv_timeout(IO_TICK)
                    && payload.len() >= 4
                {
                    receive_datagram(
                        &mut peers,
                        &mut cookies,
                        now,
                        source,
                        &mut payload,
                        &transport,
                        &to_stack,
                        &mut incoming,
                        routes.as_ref(),
                        ipv6_socket,
                        &mut sends,
                    );
                }
            }
            Transport::Lane(lane) => {
                let mut received = 0;
                let mut first = true;
                #[cfg(target_os = "linux")]
                receive_batch.drain_recycled();
                loop {
                    let next = if first {
                        lane.recv_timeout(IO_TICK)
                    } else {
                        lane.recv()
                    };
                    first = false;
                    let Some((source, payload)) = next else {
                        break;
                    };
                    #[cfg(target_os = "linux")]
                    receive_datagram_owned(
                        &mut peers,
                        &mut cookies,
                        now,
                        source,
                        payload,
                        &transport,
                        &to_stack,
                        &mut incoming,
                        routes.as_ref(),
                        ipv6_socket,
                        &mut sends,
                        Some(&recycle),
                    );
                    #[cfg(not(target_os = "linux"))]
                    {
                        let mut payload = payload;
                        receive_datagram(
                            &mut peers,
                            &mut cookies,
                            now,
                            source,
                            &mut payload[..],
                            &transport,
                            &to_stack,
                            &mut incoming,
                            routes.as_ref(),
                            ipv6_socket,
                            &mut sends,
                        );
                    }
                    received += 1;
                    if received >= RX_BURST {
                        break;
                    }
                }
            }
        }
    }
}

/// The client packet sink the tunnel writes: one stack, or the sharded group that owns the flow's port.
enum StackInput {
    Single(SyncSender<Packet>),
    Sharded(ClientPackets),
}

enum ToStackSender<'a> {
    Single(&'a SyncSender<Packet>),
    Sharded(&'a ClientPackets),
}

/// A stack input that drops when full unless its receiver never blocks toward the tunnel.
struct ToStack<'a> {
    sender: ToStackSender<'a>,
    lossless: bool,
}

impl<'a> ToStack<'a> {
    fn single(sender: &'a SyncSender<Packet>, lossless: bool) -> Self {
        Self {
            sender: ToStackSender::Single(sender),
            lossless,
        }
    }

    fn sharded(shards: &'a ClientPackets, lossless: bool) -> Self {
        Self {
            sender: ToStackSender::Sharded(shards),
            lossless,
        }
    }

    fn deliver(&self, packet: Packet) {
        match self.sender {
            ToStackSender::Single(sender) => {
                if self.lossless {
                    let _ = sender.send(packet);
                } else {
                    let _ = sender.try_send(packet);
                }
            }
            ToStackSender::Sharded(shards) => shards.deliver(packet, self.lossless),
        }
    }
}

/// Read one datagram's message kind without slicing past a short packet.
#[allow(clippy::too_many_arguments)]
fn receive_datagram(
    peers: &mut Peers,
    cookies: &mut CookieGuard,
    now: u64,
    source: SocketAddr,
    packet: &mut [u8],
    transport: &Transport,
    to_stack: &ToStack<'_>,
    incoming: &mut Vec<Event>,
    routes: Option<&UdpRoutes>,
    ipv6_socket: bool,
    sends: &mut Vec<Vec<u8>>,
) {
    let Some(&first) = packet.first() else {
        return;
    };
    let kind = u32::from(first);
    if kind == TYPE_INITIATION {
        if packet.len() != INITIATION_SIZE {
            return;
        }
        clear_reserved(packet);
        handle_initiation(
            peers,
            now,
            source,
            &*packet,
            transport,
            to_stack,
            cookies,
            ipv6_socket,
            sends,
        );
        return;
    }
    let at = if kind == TYPE_RESPONSE { 8 } else { 4 };
    let Some(receiver) = packet
        .get(at..at + 4)
        .and_then(|bytes| bytes.try_into().ok())
        .map(u32::from_le_bytes)
    else {
        return;
    };
    let Some(index) = peers.peer_for_receiver(receiver) else {
        return;
    };
    peers[index].tunnel.receive(now, source, packet, incoming);
    flush(
        incoming,
        transport,
        to_stack,
        routes,
        peers,
        Some(index),
        ipv6_socket,
        sends,
        None,
    );
}

/// The owned counterpart of [`receive_datagram`]: a transport record keeps the
/// buffer it was read into, and anything that does not authenticate comes back
/// for the batch to reuse.
#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
fn receive_datagram_owned(
    peers: &mut Peers,
    cookies: &mut CookieGuard,
    now: u64,
    source: SocketAddr,
    mut packet: Vec<u8>,
    transport: &Transport,
    to_stack: &ToStack<'_>,
    incoming: &mut Vec<Event>,
    routes: Option<&UdpRoutes>,
    ipv6_socket: bool,
    sends: &mut Vec<Vec<u8>>,
    recycle: Option<&Sender<Vec<u8>>>,
) -> Option<Vec<u8>> {
    let Some(&first) = packet.first() else {
        return Some(packet);
    };
    let kind = u32::from(first);
    if kind == TYPE_INITIATION {
        if packet.len() != INITIATION_SIZE {
            return Some(packet);
        }
        clear_reserved(&mut packet);
        handle_initiation(
            peers,
            now,
            source,
            &packet,
            transport,
            to_stack,
            cookies,
            ipv6_socket,
            sends,
        );
        return Some(packet);
    }
    let at = if kind == TYPE_RESPONSE { 8 } else { 4 };
    let Some(receiver) = packet
        .get(at..at + 4)
        .and_then(|bytes| bytes.try_into().ok())
        .map(u32::from_le_bytes)
    else {
        return Some(packet);
    };
    let Some(index) = peers.peer_for_receiver(receiver) else {
        return Some(packet);
    };
    let packet = peers[index]
        .tunnel
        .receive_owned(now, source, packet, incoming);
    flush(
        incoming,
        transport,
        to_stack,
        routes,
        peers,
        Some(index),
        ipv6_socket,
        sends,
        recycle,
    );
    packet
}

/// The most tunnel packets one socket turn forwards before it reads again, so
/// a backlog on the stack's channel cannot leave a burst wider than a peer's
/// receive queue.
const RX_BURST: usize = 256;
const TX_DRAIN: usize = 128;

#[cfg(target_os = "linux")]
const RX_BATCH: usize = 64;

/// Read a batch of tunnel datagrams in one `recvmmsg`, so a fast lane is paced
/// by the wire rather than by one syscall for every record.
#[cfg(target_os = "linux")]
struct ReceiveBatch {
    slots: Vec<Vec<u8>>,
    iovecs: Vec<libc::iovec>,
    headers: Vec<libc::mmsghdr>,
    names: Vec<libc::sockaddr_storage>,
    slot: usize,
    extra: usize,
    spare: Vec<Vec<u8>>,
    recycled: Receiver<Vec<u8>>,
}

#[cfg(target_os = "linux")]
impl ReceiveBatch {
    /// Size one slot for this MTU and one receive queue for the stack.
    fn new(mtu: usize, recycled: Receiver<Vec<u8>>) -> Self {
        let slot = mtu
            .saturating_add(WG_HEADER_SIZE + WG_TAG_SIZE)
            .max(INITIATION_SIZE);
        Self {
            slots: (0..RX_BATCH).map(|_| vec![0u8; slot]).collect(),
            iovecs: (0..RX_BATCH)
                .map(|_| libc::iovec {
                    iov_base: std::ptr::null_mut(),
                    iov_len: 0,
                })
                .collect(),
            headers: (0..RX_BATCH)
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
            names: (0..RX_BATCH)
                .map(|_| unsafe { std::mem::zeroed() })
                .collect(),
            slot,
            extra: 0,
            spare: Vec::new(),
            recycled,
        }
    }

    /// Fill every free slot from the socket in one `recvmmsg`.
    fn recv(&mut self, socket: &UdpSocket, first: bool) -> std::io::Result<usize> {
        use std::os::fd::AsRawFd as _;

        let room = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        for at in 0..RX_BATCH {
            let slot = &mut self.slots[at];
            if slot.capacity() < self.slot {
                *slot = vec![0u8; self.slot];
            }
            self.iovecs[at] = libc::iovec {
                iov_base: slot.as_mut_ptr().cast(),
                iov_len: self.slot,
            };
            self.headers[at].msg_hdr = libc::msghdr {
                msg_name: (&raw mut self.names[at]).cast(),
                msg_namelen: room,
                msg_iov: (&raw mut self.iovecs[at]).cast(),
                msg_iovlen: 1,
                msg_control: std::ptr::null_mut(),
                msg_controllen: 0,
                msg_flags: 0,
            };
            self.headers[at].msg_len = 0;
        }
        let mut flags = libc::MSG_WAITFORONE as libc::c_int;
        if !first {
            flags |= libc::MSG_DONTWAIT;
        }
        // SAFETY: every header names a slot, an iovec and a name in `self`, all of which outlive the call, and the kernel writes each slot only as far as the datagram it read.
        let got = unsafe {
            libc::recvmmsg(
                socket.as_raw_fd(),
                self.headers.as_mut_ptr(),
                RX_BATCH as libc::c_uint,
                flags,
                std::ptr::null_mut(),
            )
        };
        if got < 0 {
            return Err(std::io::Error::last_os_error());
        }
        usize::try_from(got).map_err(|_| std::io::Error::other("recvmmsg count"))
    }

    /// Whether the kernel cut this datagram at the slot boundary.
    fn truncated(&self, at: usize) -> bool {
        self.headers[at].msg_hdr.msg_flags & libc::MSG_TRUNC != 0
    }

    /// The bytes a slot received, bounded by what the kernel wrote.
    fn packet(&mut self, at: usize) -> &mut [u8] {
        let len = usize::try_from(self.headers[at].msg_len)
            .unwrap_or(0)
            .min(self.slots[at].len());
        &mut self.slots[at][..len]
    }

    /// Hand out one received slot and leave a replacement for the next read.
    fn take(&mut self, at: usize) -> Option<Vec<u8>> {
        let replacement = if let Some(buffer) = self.spare.pop() {
            buffer
        } else if self.extra < RX_BATCH {
            self.extra += 1;
            vec![0u8; self.slot]
        } else {
            return None;
        };
        let len = usize::try_from(self.headers[at].msg_len)
            .unwrap_or(0)
            .min(self.slot);
        let mut packet = std::mem::replace(&mut self.slots[at], replacement);
        packet.truncate(len);
        Some(packet)
    }

    /// Keep a returned slot only when it still fits the configured MTU.
    fn put_back(&mut self, mut buffer: Vec<u8>) {
        if buffer.capacity() < self.slot || self.spare.len() >= RX_BATCH {
            return;
        }
        if buffer.len() < self.slot {
            buffer.resize(self.slot, 0);
        } else if buffer.len() > self.slot {
            buffer.truncate(self.slot);
        }
        buffer.shrink_to(self.slot);
        self.spare.push(buffer);
    }

    /// Move slots the stack returned into the batch spare list.
    fn drain_recycled(&mut self) {
        while let Ok(buffer) = self.recycled.try_recv() {
            self.put_back(buffer);
        }
    }

    /// Hand slots the stack returned to the relay manager that owns their pool.
    fn forward_recycled(&mut self, target: &Sender<Vec<u8>>) {
        while let Ok(buffer) = self.recycled.try_recv() {
            if buffer.capacity() >= crate::tailscale::relay_client::RECV_SLOT_BYTES {
                let _ = target.send(buffer);
            } else {
                self.put_back(buffer);
            }
        }
    }

    /// The sender address the kernel wrote for this slot.
    fn source(&self, at: usize) -> Option<SocketAddr> {
        crate::proxy::socket_addr_of(&self.names[at], self.headers[at].msg_hdr.msg_namelen)
    }
}

/// Validate an initiation, apply the cookie gate, and answer with a response.
#[allow(clippy::too_many_arguments)]
fn handle_initiation(
    peers: &mut Peers,
    now: u64,
    source: SocketAddr,
    packet: &[u8],
    transport: &Transport,
    to_stack: &ToStack<'_>,
    cookies: &mut CookieGuard,
    ipv6: bool,
    sends: &mut Vec<Vec<u8>>,
) {
    let Some(first) = peers.first() else {
        return;
    };
    let public = first.tunnel.public();
    if !check_mac1(packet, &public) {
        return;
    }
    if cookies.observe(now) {
        let (source_bytes, source_width) = endpoint_bytes(source);
        let source_bytes = &source_bytes[..source_width];
        if !cookies.check(now, packet, source_bytes) {
            if let Some(reply) =
                cookies.reply(now, packet, source_bytes, &cookie_encryption_key(&public))
            {
                transport.send_to(&reply, source);
            }
            return;
        }
    }
    let Some(state) = peers.first().and_then(|peer| {
        let message: &[u8; INITIATION_SIZE] = packet.try_into().ok()?;
        peer.tunnel.consume(message)
    }) else {
        return;
    };
    let remote = state.remote_static();
    let Some(index) = peers.iter().position(|peer| peer.config.public == remote) else {
        return;
    };
    let mut events = Vec::new();
    peers[index].tunnel.answer(now, source, state, &mut events);
    flush(
        &mut events,
        transport,
        to_stack,
        None,
        peers,
        Some(index),
        ipv6,
        sends,
        None,
    );
}

thread_local! {
    static LEARNED: RefCell<HashMap<IpAddr, (u64, u64, bool)>> = RefCell::new(HashMap::new());
    static PEER_ENDPOINTS: RefCell<HashMap<usize, IpAddr>> = RefCell::new(HashMap::new());
}

static OWNER_IDS: AtomicUsize = AtomicUsize::new(0);

fn endpoint_owners() -> &'static Mutex<HashMap<IpAddr, HashSet<usize>>> {
    static OWNERS: OnceLock<Mutex<HashMap<IpAddr, HashSet<usize>>>> = OnceLock::new();
    OWNERS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn release_endpoint_owner(ip: IpAddr, owner: usize) {
    let Ok(mut owners) = endpoint_owners().lock() else {
        return;
    };
    let Some(set) = owners.get_mut(&ip) else {
        return;
    };
    set.remove(&owner);
    if set.is_empty() {
        owners.remove(&ip);
        crate::tun_route::unpin_dialled(ip);
    }
}

fn release_endpoint_owners(owner: usize) {
    let Ok(mut owners) = endpoint_owners().lock() else {
        return;
    };
    let mut released = Vec::new();
    owners.retain(|ip, set| {
        set.remove(&owner);
        let last = set.is_empty();
        if last {
            released.push(*ip);
        }
        !last
    });
    for ip in released {
        crate::tun_route::unpin_dialled(ip);
    }
}

// Pin an endpoint to its underlay before the first send over the new address, once per route generation, so a moved configured endpoint or a roamed one cannot be pulled back into the TUN.
fn pin_learned(to: SocketAddr, owner: usize) -> bool {
    let ip = to.ip();
    let generation = (
        crate::quic::network_generation(),
        crate::tun_route::capture_generation(),
    );
    let Ok(mut owners) = endpoint_owners().lock() else {
        return false;
    };
    if !LEARNED.with(|seen| {
        seen.borrow()
            .get(&ip)
            .is_some_and(|cached| (cached.0, cached.1) == generation)
    }) {
        let uncaptured = match crate::tun_route::pin_dialled_outcome(ip) {
            crate::tun_route::PinOutcome::Pinned => false,
            crate::tun_route::PinOutcome::Uncaptured => true,
            crate::tun_route::PinOutcome::Refused => return false,
        };
        LEARNED.with(|seen| {
            seen.borrow_mut()
                .insert(ip, (generation.0, generation.1, uncaptured));
        });
    }
    owners.entry(ip).or_default().insert(owner);
    true
}

fn retire_learned(peers: &[Peer], index: usize, current: IpAddr, owner: usize) {
    let previous = PEER_ENDPOINTS.with(|seen| seen.borrow_mut().insert(index, current));
    if previous.is_none_or(|previous| previous == current) {
        return;
    }
    let configured: Vec<IpAddr> = peers
        .iter()
        .flat_map(|peer| peer.config.endpoints.iter())
        .map(|endpoint| canonical_endpoint(*endpoint).ip())
        .collect();
    let roamed: Vec<IpAddr> = PEER_ENDPOINTS.with(|seen| seen.borrow().values().copied().collect());
    if let Some(previous) = previous
        && !configured.contains(&previous)
        && !roamed.contains(&previous)
    {
        release_endpoint_owner(previous, owner);
    }
    let stale: Vec<IpAddr> = LEARNED.with(|seen| {
        seen.borrow()
            .keys()
            .filter(|ip| !configured.contains(ip) && !roamed.contains(ip))
            .copied()
            .collect()
    });
    for ip in stale {
        release_endpoint_owner(ip, owner);
        LEARNED.with(|seen| {
            seen.borrow_mut().remove(&ip);
        });
    }
}

/// Send every event, and for each decrypted payload require the authenticating
/// peer to own the source by longest allowed prefix before the upper layer sees
/// it.
#[allow(clippy::too_many_arguments)]
fn flush(
    events: &mut Vec<Event>,
    transport: &Transport,
    to_stack: &ToStack<'_>,
    routes: Option<&UdpRoutes>,
    peers: &Peers,
    peer: Option<usize>,
    ipv6_socket: bool,
    sends: &mut Vec<Vec<u8>>,
    recycle: Option<&Sender<Vec<u8>>>,
) {
    let candidates = peer.map(|index| peers[index].config.endpoints.as_slice());
    let owner = peers.owner;
    let mut endpoint = None;
    for event in events.drain(..) {
        match event {
            Event::Send {
                endpoint: to,
                packet,
            } => {
                if let Some(index) = peer {
                    retire_learned(peers, index, to.ip(), owner);
                }
                let primary = transport.is_virtual(to) || pin_learned(to, owner);
                if !primary && !is_initiation(&packet) {
                    continue;
                }
                if is_initiation(&packet) {
                    flush_sends(transport, ipv6_socket, endpoint, sends);
                    endpoint = None;
                    if primary && let Some(index) = peer {
                        peers[index].noise.before_handshake(|noise| {
                            send_noise(transport, ipv6_socket, to, noise);
                        });
                    }
                    send_packet(
                        transport,
                        ipv6_socket,
                        to,
                        primary,
                        &packet,
                        candidates,
                        owner,
                    );
                    if primary && let Some(index) = peer {
                        peers[index].noise.after_handshake(|noise| {
                            send_noise(transport, ipv6_socket, to, noise);
                        });
                    }
                } else if ipv6_socket || to.is_ipv4() {
                    if endpoint != Some(to) {
                        flush_sends(transport, ipv6_socket, endpoint, sends);
                        endpoint = Some(to);
                    }
                    if is_keepalive(&packet) {
                        flush_sends(transport, ipv6_socket, endpoint, sends);
                        if let Some(index) = peer {
                            peers[index].noise.keepalive(|noise| {
                                send_noise(transport, ipv6_socket, to, noise);
                            });
                        }
                    }
                    sends.push(packet);
                    if sends.len() == SEND_BATCH {
                        flush_sends(transport, ipv6_socket, endpoint, sends);
                    }
                }
            }
            Event::Data(inner) => {
                flush_sends(transport, ipv6_socket, endpoint, sends);
                endpoint = None;
                deliver_data(inner, 0, peers, peer, routes, to_stack, recycle);
            }
            Event::DataPrefixed(inner) => {
                flush_sends(transport, ipv6_socket, endpoint, sends);
                endpoint = None;
                deliver_data(
                    inner,
                    WG_HEADER_SIZE,
                    peers,
                    peer,
                    routes,
                    to_stack,
                    recycle,
                );
            }
        }
    }
    flush_sends(transport, ipv6_socket, endpoint, sends);
}

/// Hand one decrypted packet to its UDP lane or the stack, with `at` naming the
/// first payload byte when the receive buffer kept its transport header.
fn deliver_data(
    inner: Vec<u8>,
    at: usize,
    peers: &Peers,
    peer: Option<usize>,
    routes: Option<&UdpRoutes>,
    to_stack: &ToStack<'_>,
    recycle: Option<&Sender<Vec<u8>>>,
) {
    let Some(index) = peer else {
        recycle_slot(inner, at, recycle);
        return;
    };
    let Some(source) = wg_stack::inner_addresses(&inner[at..]).map(|(source, _)| source) else {
        recycle_slot(inner, at, recycle);
        return;
    };
    if peers.peer_for(source) != Some(index) {
        recycle_slot(inner, at, recycle);
        return;
    }
    if let Some(routes) = routes
        && !wg_stack::ipv4_fragment(&inner[at..])
        && let Some(port) = ferrox_core::foxy::connectip::udp_from_packet(&inner[at..])
            .map(|datagram| datagram.destination_port)
    {
        let lane = routes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&port)
            .cloned();
        if let Some(lane) = lane {
            let packet = wg_stack::LanePacket {
                bytes: inner.into(),
                at,
                recycle: recycle.filter(|_| at != 0).cloned(),
            };
            if lane.send(packet).is_err() {
                let mut table = routes
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if table
                    .get(&port)
                    .is_some_and(|current| Arc::ptr_eq(current, &lane))
                {
                    table.remove(&port);
                }
            }
            return;
        }
        recycle_slot(inner, at, recycle);
        return;
    }
    to_stack.deliver(Packet {
        peer: peers[index].config.public,
        bytes: inner.into(),
        at,
    });
}

/// Return a prefixed receive buffer after a copy, or drop a payload-only one.
fn recycle_slot(inner: Vec<u8>, at: usize, recycle: Option<&Sender<Vec<u8>>>) {
    if let Some(recycle) = recycle.filter(|_| at != 0) {
        let _ = recycle.send(inner);
    }
}

/// The most transport packets one socket batch carries. A batch that cannot be
/// taken whole falls back to the socket for the rest, so a full queue still
/// names every packet.
const SEND_BATCH: usize = 64;

fn flush_sends(
    transport: &Transport,
    ipv6: bool,
    endpoint: Option<SocketAddr>,
    sends: &mut Vec<Vec<u8>>,
) {
    if sends.is_empty() {
        return;
    }
    let Some(endpoint) = endpoint else {
        sends.clear();
        return;
    };
    if ipv6 || endpoint.is_ipv4() {
        transport.send_batch(endpoint, sends);
    }
    sends.clear();
}

#[cfg(target_os = "linux")]
/// `UDP_SEGMENT` coalescing, off on aarch64: the arm pool's reference client
/// collapses to 72 MiB/s on the coalesced super-packet (0.40 leg)
/// where the `sendmmsg` path holds 189 (1.10).
static GSO_SUPPORTED: AtomicBool = AtomicBool::new(!cfg!(target_arch = "aarch64"));

/// Send one endpoint's transport records, coalescing equal-sized runs where the
/// kernel accepts `UDP_SEGMENT` and batching the rest with `sendmmsg`.
#[cfg(target_os = "linux")]
pub(crate) fn send_batch(
    socket: &UdpSocket,
    ipv6: bool,
    endpoint: SocketAddr,
    packets: &[Vec<u8>],
) {
    debug_assert!(packets.len() <= SEND_BATCH);
    let to = send_endpoint(endpoint, ipv6);
    let (storage, name_len) = crate::proxy::sockaddr_of(to);
    let max_payload = if ipv6 { 65_527 } else { 65_507 };
    let mut iovecs: [libc::iovec; SEND_BATCH] = std::array::from_fn(|_| libc::iovec {
        iov_base: std::ptr::null_mut(),
        iov_len: 0,
    });
    // SAFETY: a zeroed `mmsghdr` is the empty header the loop fills below.
    let mut headers: [libc::mmsghdr; SEND_BATCH] =
        std::array::from_fn(|_| unsafe { std::mem::zeroed() });
    let mut start = 0;
    while start < packets.len() {
        let gso = packets[start].len();
        let mut end = start + 1;
        let mut total = gso;
        let mut shorter = false;
        while end < packets.len() && !shorter {
            let len = packets[end].len();
            if len > gso || total + len > max_payload {
                break;
            }
            total += len;
            end += 1;
            shorter = len < gso;
        }
        if end - start > 1 && gso <= 65_535 && GSO_SUPPORTED.load(Ordering::Relaxed) {
            for (at, packet) in packets[start..end].iter().enumerate() {
                iovecs[at] = libc::iovec {
                    iov_base: packet.as_ptr().cast_mut().cast(),
                    iov_len: packet.len(),
                };
            }
            match send_segments(
                socket,
                &storage,
                name_len,
                &mut iovecs[..end - start],
                gso as u16,
            ) {
                Ok(sent) if sent >= total => {
                    start = end;
                    continue;
                }
                Ok(sent) if sent >= gso => {
                    start += sent / gso;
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
        send_messages(
            socket,
            &storage,
            name_len,
            to,
            &packets[start..end],
            &mut iovecs,
            &mut headers,
        );
        start = end;
    }
}

/// Hand every record to one endpoint with `sendmmsg`, then `send_to` for what
/// the call could not take.
#[cfg(target_os = "linux")]
fn send_messages(
    socket: &UdpSocket,
    storage: &libc::sockaddr_storage,
    name_len: libc::socklen_t,
    to: SocketAddr,
    packets: &[Vec<u8>],
    iovecs: &mut [libc::iovec; SEND_BATCH],
    headers: &mut [libc::mmsghdr; SEND_BATCH],
) {
    use std::os::fd::AsRawFd as _;

    for (at, packet) in packets.iter().enumerate() {
        iovecs[at] = libc::iovec {
            iov_base: packet.as_ptr().cast_mut().cast(),
            iov_len: packet.len(),
        };
        headers[at].msg_hdr = libc::msghdr {
            msg_name: (&raw const *storage).cast_mut().cast(),
            msg_namelen: name_len,
            msg_iov: (&raw mut iovecs[at]).cast(),
            msg_iovlen: 1,
            msg_control: std::ptr::null_mut(),
            msg_controllen: 0,
            msg_flags: 0,
        };
    }
    let mut done = 0;
    while done < packets.len() {
        // SAFETY: each header names its own iovec and packet, and `storage` outlives the call.
        let sent = unsafe {
            libc::sendmmsg(
                socket.as_raw_fd(),
                headers[done..].as_mut_ptr(),
                (packets.len() - done) as libc::c_uint,
                0,
            )
        };
        if sent <= 0 {
            break;
        }
        done += usize::try_from(sent).unwrap_or(0);
    }
    for packet in &packets[done..] {
        let _ = socket.send_to(packet, to);
    }
}

/// Send concatenated records as one `UDP_SEGMENT` payload, so the kernel splits
/// them into the datagrams the peer expects.
#[cfg(target_os = "linux")]
fn send_segments(
    socket: &UdpSocket,
    storage: &libc::sockaddr_storage,
    name_len: libc::socklen_t,
    iovecs: &mut [libc::iovec],
    gso: u16,
) -> std::io::Result<usize> {
    use std::os::fd::AsRawFd as _;

    const UDP_SEGMENT: libc::c_int = 103;
    #[repr(align(8))]
    struct Control([u8; 32]);
    let space = unsafe { libc::CMSG_SPACE(2) } as usize;
    let mut control = Control([0u8; 32]);
    if space > control.0.len() {
        return Err(std::io::Error::from(std::io::ErrorKind::InvalidInput));
    }
    // SAFETY: `control` is aligned and large enough for one two-byte control message, which the calls below fill before the header names it.
    unsafe {
        let header = control.0.as_mut_ptr().cast::<libc::cmsghdr>();
        (*header).cmsg_level = libc::IPPROTO_UDP;
        (*header).cmsg_type = UDP_SEGMENT;
        (*header).cmsg_len = libc::CMSG_LEN(2) as _;
        std::ptr::copy_nonoverlapping(gso.to_ne_bytes().as_ptr(), libc::CMSG_DATA(header), 2);
    }
    let message = libc::msghdr {
        msg_name: (&raw const *storage).cast_mut().cast(),
        msg_namelen: name_len,
        msg_iov: iovecs.as_mut_ptr(),
        msg_iovlen: iovecs.len(),
        msg_control: control.0.as_mut_ptr().cast(),
        msg_controllen: space as _,
        msg_flags: 0,
    };
    // SAFETY: the name, iovecs and control all outlive the call, and the kernel only reads them.
    let sent = unsafe { libc::sendmsg(socket.as_raw_fd(), &raw const message, 0) };
    if sent < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(sent as usize)
}

/// Send one endpoint's records one datagram each, batching syscalls with
/// `sendmmsg` without coalescing them into a GSO payload.
#[cfg(target_os = "linux")]
pub(crate) fn send_batch_plain(
    socket: &UdpSocket,
    ipv6: bool,
    endpoint: SocketAddr,
    packets: &[Vec<u8>],
) {
    debug_assert!(packets.len() <= SEND_BATCH);
    let to = send_endpoint(endpoint, ipv6);
    let (storage, name_len) = crate::proxy::sockaddr_of(to);
    let mut iovecs: [libc::iovec; SEND_BATCH] = std::array::from_fn(|_| libc::iovec {
        iov_base: std::ptr::null_mut(),
        iov_len: 0,
    });
    let mut headers: [libc::mmsghdr; SEND_BATCH] =
        std::array::from_fn(|_| unsafe { std::mem::zeroed() });
    send_messages(
        socket,
        &storage,
        name_len,
        to,
        packets,
        &mut iovecs,
        &mut headers,
    );
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn send_batch_plain(
    socket: &UdpSocket,
    ipv6: bool,
    endpoint: SocketAddr,
    packets: &[Vec<u8>],
) {
    let to = send_endpoint(endpoint, ipv6);
    for packet in packets {
        let _ = socket.send_to(packet, to);
    }
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn send_batch(
    socket: &UdpSocket,
    ipv6: bool,
    endpoint: SocketAddr,
    packets: &[Vec<u8>],
) {
    let to = send_endpoint(endpoint, ipv6);
    for packet in packets {
        let _ = socket.send_to(packet, to);
    }
}

fn tai64n_now() -> [u8; 12] {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    tai64n(now.as_secs(), now.subsec_nanos())
}

fn apply_peer_updates(
    peers: &mut Peers,
    config: &DeviceConfig,
    updates: Option<&Receiver<PeerConfig>>,
    epoch: [u8; 12],
    noise: crate::noize::WireGuardNoize,
) {
    let Some(updates) = updates else {
        return;
    };
    let mut changed = false;
    while let Ok(peer) = updates.try_recv() {
        if peers.iter().any(|have| have.config.public == peer.public) {
            continue;
        }
        let added = new_peer(config, &peer, epoch, noise);
        peers.peers.push(added);
        changed = true;
    }
    if changed {
        peers.routes = Routes::new(&peers.peers);
        peers.receivers = Receivers([None; 64]);
    }
}

fn new_peer(
    config: &DeviceConfig,
    peer: &PeerConfig,
    epoch: [u8; 12],
    noise: crate::noize::WireGuardNoize,
) -> Peer {
    Peer {
        config: peer.clone(),
        tunnel: Tunnel::new(
            config.secret,
            peer.public,
            peer.preshared,
            canonical_endpoint(peer.endpoint.unwrap_or_else(|| {
                let address = config
                    .addresses
                    .iter()
                    .find(|address| address.is_ipv4())
                    .or_else(|| config.addresses.first())
                    .copied()
                    .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
                SocketAddr::new(address, 0)
            })),
            peer.keepalive,
            config.reserved,
            epoch,
        ),
        noise: PeerNoise::new(noise),
    }
}

fn peers(config: &DeviceConfig, epoch: [u8; 12], noise: crate::noize::WireGuardNoize) -> Peers {
    Peers::new(
        config
            .peers
            .iter()
            .map(|peer| new_peer(config, peer, epoch, noise))
            .collect(),
    )
}

const ROUTE_V4_LINEAR: usize = 32;
const ROUTE_V6_LINEAR: usize = 128;
const NO_PEER: u32 = u32::MAX;

struct RouteNode {
    child: [u32; 2],
    peer: u32,
}

impl RouteNode {
    fn new() -> Self {
        Self {
            child: [NO_PEER; 2],
            peer: NO_PEER,
        }
    }
}

struct Routes {
    v4: Option<Vec<RouteNode>>,
    v6: Option<Vec<RouteNode>>,
}

impl Routes {
    fn new<A: Allowed>(peers: &[A]) -> Self {
        let mut prefixes = 0usize;
        let mut valid = true;
        let mut v4_prefixes = 0usize;
        let mut v6_prefixes = 0usize;
        for peer in peers {
            prefixes += peer.allowed().len();
            for (address, bits) in peer.allowed() {
                match address {
                    IpAddr::V4(_) if *bits <= 32 => v4_prefixes += 1,
                    IpAddr::V6(_) if *bits <= 128 => v6_prefixes += 1,
                    _ => valid = false,
                }
            }
        }
        if !valid {
            return Self { v4: None, v6: None };
        }
        let mut v4 = (v4_prefixes > 0 && prefixes > ROUTE_V4_LINEAR).then(|| {
            let mut nodes = Vec::with_capacity(v4_prefixes + 1);
            nodes.push(RouteNode::new());
            nodes
        });
        let mut v6 = (v6_prefixes > 0 && prefixes > ROUTE_V6_LINEAR).then(|| {
            let mut nodes = Vec::with_capacity(v6_prefixes + 1);
            nodes.push(RouteNode::new());
            nodes
        });
        for (index, peer) in peers.iter().enumerate() {
            for (address, bits) in peer.allowed() {
                match address {
                    IpAddr::V4(address) => {
                        if let Some(nodes) = v4.as_mut() {
                            insert_route(
                                nodes,
                                u128::from(u32::from_be_bytes(address.octets())),
                                usize::from(*bits),
                                32,
                                index,
                            );
                        }
                    }
                    IpAddr::V6(address) => {
                        if let Some(nodes) = v6.as_mut() {
                            insert_route(
                                nodes,
                                u128::from_be_bytes(address.octets()),
                                usize::from(*bits),
                                128,
                                index,
                            );
                        }
                    }
                }
            }
        }
        Self { v4, v6 }
    }

    fn peer_for<A: Allowed>(&self, peers: &[A], destination: IpAddr) -> Option<usize> {
        match destination {
            IpAddr::V4(address) => {
                let Some(nodes) = &self.v4 else {
                    return peer_for_scan(peers, destination);
                };
                lookup_route(nodes, u128::from(u32::from_be_bytes(address.octets())), 32)
            }
            IpAddr::V6(address) => {
                let Some(nodes) = &self.v6 else {
                    return peer_for_scan(peers, destination);
                };
                lookup_route(nodes, u128::from_be_bytes(address.octets()), 128)
            }
        }
    }
}

fn insert_route(nodes: &mut Vec<RouteNode>, value: u128, bits: usize, width: usize, peer: usize) {
    debug_assert!(peer < NO_PEER as usize);
    let mut at = 0usize;
    for depth in 0..bits {
        let bit = ((value >> (width - 1 - depth)) & 1) as usize;
        let next = nodes[at].child[bit];
        at = if next == NO_PEER {
            nodes.push(RouteNode::new());
            let next = nodes.len() - 1;
            nodes[at].child[bit] = next as u32;
            next
        } else {
            next as usize
        };
    }
    nodes[at].peer = peer as u32;
}

fn lookup_route(nodes: &[RouteNode], value: u128, width: usize) -> Option<usize> {
    let root = nodes.first()?;
    let mut at = 0usize;
    let mut found = (root.peer != NO_PEER).then_some(root.peer as usize);
    for depth in 0..width {
        let bit = ((value >> (width - 1 - depth)) & 1) as usize;
        let next = nodes[at].child[bit];
        if next == NO_PEER {
            break;
        }
        at = next as usize;
        if nodes[at].peer != NO_PEER {
            found = Some(nodes[at].peer as usize);
        }
    }
    found
}

fn peer_for_scan<A: Allowed>(peers: &[A], destination: IpAddr) -> Option<usize> {
    peers
        .iter()
        .enumerate()
        .filter_map(|(index, peer)| peer.longest_prefix(destination).map(|bits| (index, bits)))
        .max_by_key(|(_, bits)| *bits)
        .map(|(index, _)| index)
}

#[cfg(test)]
fn bind_socket(config: &DeviceConfig) -> Result<UdpSocket, String> {
    bind_socket_at(config, 0, false)
}

fn bind_socket_at(
    config: &DeviceConfig,
    port: u16,
    allow_empty: bool,
) -> Result<UdpSocket, String> {
    let mut v4 = false;
    let mut v6 = false;
    let mut any = false;
    for peer in &config.peers {
        for endpoint in peer.endpoints.iter().copied().chain(peer.endpoint) {
            let configured = endpoint;
            let endpoint = canonical_endpoint(endpoint);
            any = true;
            if endpoint.is_ipv4() {
                v4 = true;
            } else {
                v6 = true;
            }
            // A mapped endpoint sends over IPv4 but the peer may roam to its native IPv6 address, so ask for the dual-stack socket the configured family allowed.
            if configured.is_ipv6() && endpoint.is_ipv4() {
                v6 = true;
            }
        }
    }
    if !any {
        if allow_empty {
            return bind_dual_stack_at(port).or_else(|_| {
                UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port))
                    .map_err(|error| format!("cannot bind wireguard's UDP socket: {error}"))
            });
        }
        return Err("wireguard client: no peer has an `endpoint`".to_owned());
    }
    if v4 && v6 {
        match bind_dual_stack_at(port) {
            Ok(socket) => return Ok(socket),
            Err(dual) if v4 => {
                let address = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port);
                return UdpSocket::bind(address).map_err(|ipv4| {
                    format!("cannot bind wireguard's UDP socket: dual-stack: {dual}; IPv4: {ipv4}")
                });
            }
            Err(error) => return Err(error),
        }
    }
    let unspecified = if v4 {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port)
    } else {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port)
    };
    UdpSocket::bind(unspecified)
        .map_err(|error| format!("cannot bind wireguard's UDP socket: {error}"))
}

#[cfg(test)]
fn bind_dual_stack() -> Result<UdpSocket, String> {
    bind_dual_stack_at(0)
}

fn bind_dual_stack_at(port: u16) -> Result<UdpSocket, String> {
    use socket2::{Domain, Protocol, Socket, Type};
    let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))
        .map_err(|error| format!("cannot create wireguard's dual-stack socket: {error}"))?;
    socket
        .set_only_v6(false)
        .map_err(|error| format!("cannot enable wireguard's dual-stack socket: {error}"))?;
    let address = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port);
    socket
        .bind(&address.into())
        .map_err(|error| format!("cannot bind wireguard's dual-stack socket: {error}"))?;
    Ok(socket.into())
}

/// Wait for a datagram without asking `recv_from` to do the waiting:
/// `WSAPoll` reports readiness, and the blocking read runs only once a packet
/// is queued, so a receive timeout never stands between a queued packet and
/// its reader.
#[cfg(windows)]
fn wait_readable(socket: &UdpSocket, timeout: Duration) -> std::io::Result<bool> {
    use std::os::windows::io::AsRawSocket as _;
    use windows_sys::Win32::Networking::WinSock::{
        POLLERR, POLLIN, POLLNVAL, POLLRDNORM, SOCKET, SOCKET_ERROR, WSAPOLLFD, WSAPoll,
    };
    let mut row = WSAPOLLFD {
        fd: socket.as_raw_socket() as SOCKET,
        events: POLLIN | POLLRDNORM,
        revents: 0,
    };
    let millis = i32::try_from(timeout.as_millis()).unwrap_or(i32::MAX);
    let ready = unsafe { WSAPoll(&mut row, 1, millis) };
    if ready == SOCKET_ERROR {
        return Err(std::io::Error::last_os_error());
    }
    Ok(ready > 0 && row.revents & (POLLIN | POLLRDNORM | POLLERR | POLLNVAL) != 0)
}

/// Ask the kernel for the queue the reference gives its `WireGuard` socket. It
/// may cap the request at `net.core.*mem_max`; the default is the smaller
/// number, and a larger ask never costs the flow anything.
pub(crate) fn widen(socket: &UdpSocket) {
    let sock = socket2::SockRef::from(socket);
    let _ = sock.set_recv_buffer_size(SOCKET_BUFFER);
    let _ = sock.set_send_buffer_size(SOCKET_BUFFER);
}

fn is_initiation(packet: &[u8]) -> bool {
    packet.len() == INITIATION_SIZE
        && packet
            .first()
            .is_some_and(|first| u32::from(*first) == TYPE_INITIATION)
}

fn is_keepalive(packet: &[u8]) -> bool {
    packet.len() == WG_MIN_SIZE
        && packet
            .first()
            .is_some_and(|first| u32::from(*first) == TYPE_TRANSPORT)
}

fn send_noise(transport: &Transport, ipv6: bool, endpoint: SocketAddr, packet: &[u8]) {
    if ipv6 || endpoint.is_ipv4() {
        transport.send_to(packet, endpoint);
    }
}

/// Send a handshake to every configured endpoint candidate, so a name that
/// resolves to two families or two hosts is raced; data follows the endpoint
/// the responder pinned.
fn send_packet(
    transport: &Transport,
    ipv6: bool,
    endpoint: SocketAddr,
    primary: bool,
    packet: &[u8],
    candidates: Option<&[SocketAddr]>,
    owner: usize,
) {
    if is_initiation(packet) {
        if primary && (ipv6 || endpoint.is_ipv4()) {
            transport.send_to(packet, endpoint);
        }
        for target in candidates.unwrap_or_default() {
            let target = canonical_endpoint(*target);
            let virtual_endpoint = transport.is_virtual(target);
            if target == endpoint || (!ipv6 && target.is_ipv6() && !virtual_endpoint) {
                continue;
            }
            if !virtual_endpoint && !pin_learned(target, owner) {
                continue;
            }
            transport.send_to(packet, target);
        }
        return;
    }
    if ipv6 || endpoint.is_ipv4() {
        transport.send_to(packet, endpoint);
    }
}

fn send_endpoint(endpoint: SocketAddr, ipv6: bool) -> SocketAddr {
    match endpoint {
        SocketAddr::V4(address) if ipv6 => SocketAddr::new(
            IpAddr::V6(Ipv4Addr::to_ipv6_mapped(address.ip())),
            address.port(),
        ),
        _ => endpoint,
    }
}

/// Normalize a received endpoint to the tunnel's address family.
fn recv_endpoint(socket: SocketAddr, ipv6: bool) -> SocketAddr {
    match socket {
        SocketAddr::V6(address) if ipv6 => match address.ip().to_ipv4_mapped() {
            Some(ip) => SocketAddr::new(IpAddr::V4(ip), address.port()),
            None => SocketAddr::V6(address),
        },
        _ => socket,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wire(socket: &UdpSocket) -> Transport {
        Transport::Socket(socket.try_clone().expect("socket clone"))
    }
    use std::net::TcpListener;
    use std::thread;

    /// The first packet a handshake or data path queued for sending.
    fn sent(events: &[Event]) -> Vec<u8> {
        events
            .iter()
            .find_map(|event| match event {
                Event::Send { packet, .. } => Some(packet.clone()),
                Event::Data(_) | Event::DataPrefixed(_) => None,
            })
            .expect("an outbound packet")
    }

    fn routed_configs(count: u16) -> Vec<PeerConfig> {
        let mut peers = Vec::with_capacity(usize::from(count));
        for index in 0..count {
            let v4 = Ipv4Addr::new(10, (index >> 8) as u8, index as u8, 1);
            let v6 =
                Ipv6Addr::from(0xfd00_0000_0000_0000_0000_0000_0000_0000u128 | u128::from(index));
            peers.push(PeerConfig {
                public: [index as u8; 32],
                preshared: [0; 32],
                endpoint: None,
                endpoints: Vec::new(),
                keepalive: 0,
                allowed: vec![
                    ("10.0.0.0".parse().unwrap(), 8),
                    (IpAddr::V4(v4), 32),
                    ("fd00::".parse().unwrap(), 8),
                    (IpAddr::V6(v6), 128),
                ],
            });
        }
        peers
    }

    #[inline(never)]
    fn route_scan_once(peers: &[PeerConfig], destination: IpAddr) -> Option<usize> {
        peer_for_scan(peers, destination)
    }

    #[inline(never)]
    fn route_table_once(
        peers: &[PeerConfig],
        routes: &Routes,
        destination: IpAddr,
    ) -> Option<usize> {
        routes.peer_for(peers, destination)
    }

    #[test]
    fn a_reserved_word_still_names_the_handshake_and_keepalive() {
        let mut initiation = vec![0u8; INITIATION_SIZE];
        initiation[0] = TYPE_INITIATION as u8;
        initiation[1..4].copy_from_slice(&[9, 8, 7]);
        assert!(is_initiation(&initiation));

        let mut keepalive = vec![0u8; WG_MIN_SIZE];
        keepalive[0] = TYPE_TRANSPORT as u8;
        keepalive[1..4].copy_from_slice(&[9, 8, 7]);
        assert!(is_keepalive(&keepalive));
        assert!(!is_initiation(&keepalive));
    }

    #[test]
    fn a_probe_waits_no_longer_than_the_deadline_or_the_poll() {
        assert_eq!(poll_wait(Duration::ZERO), None);
        assert_eq!(poll_wait(Duration::from_secs(30)), Some(VERIFY_POLL));
        assert_eq!(
            poll_wait(Duration::from_millis(40)),
            Some(Duration::from_millis(40))
        );
    }

    /// The prefix table answers every lookup the peer scan answered, including
    /// the last peer on a tie and the deepest prefix on an overlap.
    #[test]
    fn a_prefix_table_picks_the_peer_the_scan_picks() {
        let peers = routed_configs(512);
        let routes = Routes::new(&peers);
        assert!(
            routes.v4.is_some() && routes.v6.is_some(),
            "both tables are the path under test"
        );
        for destination in [
            "10.0.1.1",
            "10.9.9.9",
            "192.0.2.1",
            "fd00::101",
            "fd00::ffff",
            "2001:db8::1",
        ] {
            let destination: IpAddr = destination.parse().unwrap();
            assert_eq!(
                routes.peer_for(&peers, destination),
                peer_for_scan(&peers, destination)
            );
        }
        let destination = "10.0.1.1".parse().unwrap();
        assert_eq!(
            route_scan_once(&peers, destination),
            route_table_once(&peers, &routes, destination)
        );
    }

    /// A peer cannot claim another peer's source address as its own.
    #[test]
    fn a_peer_may_not_originate_another_peers_source() {
        let config = DeviceConfig {
            secret: [0x11; 32],
            addresses: vec!["10.0.0.1".parse().unwrap()],
            peers: vec![
                PeerConfig {
                    public: [0x22; 32],
                    preshared: [0; 32],
                    endpoint: None,
                    endpoints: Vec::new(),
                    keepalive: 0,
                    allowed: vec![("10.0.0.2".parse().unwrap(), 32)],
                },
                PeerConfig {
                    public: [0x33; 32],
                    preshared: [0; 32],
                    endpoint: None,
                    endpoints: Vec::new(),
                    keepalive: 0,
                    allowed: vec![("10.0.0.0".parse().unwrap(), 8)],
                },
            ],
            mtu: 1420,
            reserved: [0; 3],
            is_client: Some(false),
            no_kernel_tun: true,
            large_segments: false,
            dns: Vec::new(),
        };
        let peers = peers(&config, [0; 12], crate::noize::WireGuardNoize::off());
        let socket = UdpSocket::bind("127.0.0.1:0").expect("socket");
        let (to_stack, packets) = mpsc::sync_channel(256);
        let to_stack = ToStack::single(&to_stack, false);
        let mut packet = vec![0u8; 20];
        packet[0] = 0x45;
        packet[12..16].copy_from_slice(&[10, 0, 0, 2]);
        let mut events = vec![Event::Data(packet)];
        flush(
            &mut events,
            &wire(&socket),
            &to_stack,
            None,
            &peers,
            Some(1),
            false,
            &mut Vec::new(),
            None,
        );
        assert!(packets.try_recv().is_err(), "the owner is peer zero");
        let mut packet = vec![0u8; 20];
        packet[0] = 0x45;
        packet[12..16].copy_from_slice(&[10, 1, 2, 3]);
        let mut events = vec![Event::Data(packet)];
        flush(
            &mut events,
            &wire(&socket),
            &to_stack,
            None,
            &peers,
            Some(1),
            false,
            &mut Vec::new(),
            None,
        );
        assert!(packets.try_recv().is_ok(), "the peer owns its own source");
    }

    /// One `recvmmsg` returns every queued datagram to the batch.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_batch_receives_every_datagram() {
        let receiver = UdpSocket::bind("127.0.0.1:0").expect("receiver");
        receiver
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        let sender = UdpSocket::bind("127.0.0.1:0").expect("sender");
        let packets: Vec<Vec<u8>> = (0..4).map(|i| vec![i; 32]).collect();
        let address = receiver.local_addr().expect("address");
        for packet in &packets {
            sender.send_to(packet, address).expect("datagram");
        }
        let (_recycle, recycled) = mpsc::channel();
        let mut batch = ReceiveBatch::new(1500, recycled);
        let got = batch.recv(&receiver, true).expect("batch");
        assert_eq!(got, packets.len(), "the batch reads all four");
        for (at, packet) in packets.iter().enumerate().take(got) {
            assert_eq!(batch.packet(at), packet.as_slice());
            assert_eq!(batch.source(at), Some(sender.local_addr().unwrap()));
        }
    }

    /// A record the kernel truncated is dropped, not authenticated as a short packet.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_truncated_record_is_not_handed_out() {
        let (_recycle, recycled) = mpsc::channel();
        let mut batch = ReceiveBatch::new(1500, recycled);
        batch.headers[0].msg_hdr.msg_flags = libc::MSG_TRUNC;
        assert!(batch.truncated(0));
        batch.headers[0].msg_hdr.msg_flags = 0;
        assert!(!batch.truncated(0));
    }

    /// A slot consumed through the recycle channel keeps its allocation and capacity.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_taken_slot_returns_to_the_batch() {
        let (recycle, recycled) = mpsc::channel();
        let mut batch = ReceiveBatch::new(1500, recycled);
        let first = batch.take(0).expect("a slot");
        let base = first.as_ptr();
        let capacity = first.capacity();
        recycle.send(first).expect("the slot comes back");
        batch.drain_recycled();
        let _ = batch.take(0).expect("a replacement");
        assert_eq!(batch.slots[0].as_ptr(), base);
        assert_eq!(batch.slots[0].capacity(), capacity);
    }

    /// A batch hands out only its base slots and one extra slot per base slot.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_batch_stops_taking_after_its_extra_budget() {
        let (_recycle, recycled) = mpsc::channel();
        let mut batch = ReceiveBatch::new(1500, recycled);
        for _ in 0..RX_BATCH {
            assert!(
                batch.take(0).is_some(),
                "the base and extra slots are handed out"
            );
        }
        assert!(batch.take(0).is_none(), "the extra budget is bounded");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_batch_sends_every_transport_packet_in_order() {
        let receiver = UdpSocket::bind("127.0.0.1:0").expect("receiver");
        receiver
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        let sender = UdpSocket::bind("127.0.0.1:0").expect("sender");
        let packets: Vec<Vec<u8>> = (0..4).map(|i| vec![i; 32]).collect();
        send_batch(
            &sender,
            false,
            receiver.local_addr().expect("address"),
            &packets,
        );
        let mut got = Vec::new();
        for _ in 0..packets.len() {
            let mut buf = [0u8; 64];
            let (n, _) = receiver.recv_from(&mut buf).expect("datagram");
            got.push(buf[..n].to_vec());
        }
        assert_eq!(got, packets);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_batch_keeps_each_packet_size_after_segmentation() {
        let receiver = UdpSocket::bind("127.0.0.1:0").expect("receiver");
        receiver
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        let sender = UdpSocket::bind("127.0.0.1:0").expect("sender");
        let packets: Vec<Vec<u8>> = [128usize, 128, 64, 256, 256, 32]
            .into_iter()
            .map(|len| vec![len as u8; len])
            .collect();
        send_batch(
            &sender,
            false,
            receiver.local_addr().expect("address"),
            &packets,
        );
        let mut got = Vec::new();
        for _ in 0..packets.len() {
            let mut buf = [0u8; 256];
            let (n, _) = receiver.recv_from(&mut buf).expect("datagram");
            got.push(buf[..n].to_vec());
        }
        assert_eq!(got, packets);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_sendmsg_fallback_keeps_every_transport_packet_in_order() {
        let receiver = UdpSocket::bind("127.0.0.1:0").expect("receiver");
        receiver
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        let sender = UdpSocket::bind("127.0.0.1:0").expect("sender");
        let to = receiver.local_addr().expect("address");
        let (storage, name_len) = crate::proxy::sockaddr_of(to);
        let packets: Vec<Vec<u8>> = (0..4).map(|i| vec![i; 32]).collect();
        let mut iovecs: [libc::iovec; SEND_BATCH] = std::array::from_fn(|_| libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 0,
        });
        // SAFETY: a zeroed `mmsghdr` is the empty header `send_messages` fills.
        let mut headers: [libc::mmsghdr; SEND_BATCH] =
            std::array::from_fn(|_| unsafe { std::mem::zeroed() });
        send_messages(
            &sender,
            &storage,
            name_len,
            to,
            &packets,
            &mut iovecs,
            &mut headers,
        );
        let mut got = Vec::new();
        for _ in 0..packets.len() {
            let mut buf = [0u8; 64];
            let (n, _) = receiver.recv_from(&mut buf).expect("datagram");
            got.push(buf[..n].to_vec());
        }
        assert_eq!(got, packets);
    }

    /// A receiver index is learned on the packet that walks to its owner, so the packets after it
    /// cost one comparison, and a memory that outlived its session falls back to the walk.
    #[test]
    fn a_learned_receiver_reaches_its_peer_without_a_walk() {
        let client_private = [0x11; 32];
        let server_private = [0x22; 32];
        let client_public = ferrox_core::wireguard::device::public_key(&client_private);
        let server_public = ferrox_core::wireguard::device::public_key(&server_private);
        let config = DeviceConfig {
            secret: server_private,
            addresses: vec!["10.0.0.1".parse().unwrap()],
            peers: vec![
                PeerConfig {
                    public: [0x33; 32],
                    preshared: [0; 32],
                    endpoint: None,
                    endpoints: Vec::new(),
                    keepalive: 0,
                    allowed: vec![("10.0.1.0".parse().unwrap(), 24)],
                },
                PeerConfig {
                    public: client_public,
                    preshared: [0; 32],
                    endpoint: None,
                    endpoints: Vec::new(),
                    keepalive: 0,
                    allowed: vec![("10.0.0.2".parse().unwrap(), 32)],
                },
            ],
            mtu: 1420,
            reserved: [0; 3],
            is_client: Some(false),
            no_kernel_tun: true,
            large_segments: false,
            dns: Vec::new(),
        };
        let mut peers = peers(&config, [0; 12], crate::noize::WireGuardNoize::off());
        let socket = UdpSocket::bind("127.0.0.1:0").expect("socket");
        let server = socket.local_addr().expect("the server's address");
        let client = UdpSocket::bind("127.0.0.1:0").expect("client");
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        let source = client.local_addr().expect("the client's address");
        let (to_stack, _keep) = mpsc::sync_channel(256);
        let to_stack = ToStack::single(&to_stack, false);
        let mut cookies = CookieGuard::default();
        let mut initiator = Tunnel::new(
            client_private,
            server_public,
            [0; 32],
            server,
            0,
            [0; 3],
            [0; 12],
        );
        let mut events = Vec::new();
        assert!(initiator.initiate(0, &mut events));
        handle_initiation(
            &mut peers,
            0,
            source,
            &sent(&events),
            &wire(&socket),
            &to_stack,
            &mut cookies,
            false,
            &mut Vec::new(),
        );
        let mut response = [0u8; 128];
        let (n, _) = client.recv_from(&mut response).expect("a response");
        let receiver = u32::from_le_bytes(response[4..8].try_into().expect("an index"));
        assert!(n >= 8, "a response carries its sender index");
        assert_eq!(peers.peer_for_receiver(receiver), Some(1));
        assert_eq!(peers.probes, 2, "the first packet walks to its owner");
        peers.probes = 0;
        for _ in 0..64 {
            assert_eq!(peers.peer_for_receiver(receiver), Some(1));
        }
        assert_eq!(
            peers.probes, 64,
            "every packet after the first is one comparison"
        );
        for candidate in [receiver, receiver ^ 0x5555_5555, 0x7fff_ffff] {
            let walked = peers.iter().position(|peer| peer.tunnel.owns(candidate));
            assert_eq!(peers.peer_for_receiver(candidate), walked);
        }
        peers.receivers.put(receiver, 0);
        assert_eq!(
            peers.peer_for_receiver(receiver),
            Some(1),
            "a stale memory cannot name a peer that does not own the index"
        );
    }

    #[test]
    fn a_short_datagram_is_refused_before_any_slice() {
        let Ok(socket) = UdpSocket::bind("127.0.0.1:0") else {
            return;
        };
        let (to_stack, _stack) = mpsc::sync_channel(256);
        let to_stack = ToStack::single(&to_stack, false);
        let mut peers = Peers::new(Vec::new());
        let mut cookies = CookieGuard::default();
        let mut incoming = Vec::new();
        let mut sends = Vec::new();
        let source = socket.local_addr().expect("address");
        for (kind, len) in [
            (TYPE_RESPONSE, 4),
            (TYPE_RESPONSE, 7),
            (TYPE_RESPONSE, 11),
            (TYPE_INITIATION, 4),
            (TYPE_INITIATION, INITIATION_SIZE - 1),
        ] {
            let mut packet = vec![0u8; len];
            let bytes = kind.to_le_bytes();
            let copied = len.min(bytes.len());
            packet[..copied].copy_from_slice(&bytes[..copied]);
            receive_datagram(
                &mut peers,
                &mut cookies,
                0,
                source,
                &mut packet,
                &wire(&socket),
                &to_stack,
                &mut incoming,
                None,
                false,
                &mut sends,
            );
        }
    }

    #[test]
    fn a_wireguard_inbound_reads_v6only_before_it_binds() {
        let client_public = ferrox_core::wireguard::device::public_key(&[0x11; 32]);
        let hex = ferrox_core::foxy::account::hex_encode;
        let settings = format!(
            r#"{{"secretKey":"{}","endpoint":["10.0.0.1"],"users":[{{"account":{{"publicKey":"{}","allowedIPs":["10.0.0.2/32"]}}}}]}}"#,
            hex(&[0x22; 32]),
            hex(&client_public)
        );
        let inbound = crate::json::parse(&format!(
            r#"{{"settings":{settings},"streamSettings":{{"sockopt":{{"v6only":true}}}}}}"#
        ))
        .expect("inbound");
        let out = Outbound::Freedom(Arc::new(crate::proxy::FreedomOut::default()));
        #[cfg(unix)]
        {
            let mut refused = None;
            for _ in 0..8 {
                let port = serve_inbound(&inbound, &out, "[::]:0", None, false).expect("serve");
                match UdpSocket::bind(("0.0.0.0", port)) {
                    Ok(socket) => {
                        drop(socket);
                        return;
                    }
                    Err(error) => refused = Some(error),
                }
            }
            panic!("a v6-only inbound leaves the v4 port free: {refused:?}");
        }
        #[cfg(not(unix))]
        let _ = serve_inbound(&inbound, &out, "[::]:0", None, false).expect("serve");
    }

    #[test]
    fn a_wireguard_inbound_refuses_an_unreadable_sockopt() {
        let client_public = ferrox_core::wireguard::device::public_key(&[0x11; 32]);
        let hex = ferrox_core::foxy::account::hex_encode;
        let settings = format!(
            r#"{{"secretKey":"{}","endpoint":["10.0.0.1"],"users":[{{"account":{{"publicKey":"{}","allowedIPs":["10.0.0.2/32"]}}}}]}}"#,
            hex(&[0x22; 32]),
            hex(&client_public)
        );
        let inbound = crate::json::parse(&format!(
            r#"{{"settings":{settings},"streamSettings":{{"sockopt":{{"v6only":"yes"}}}}}}"#
        ))
        .expect("inbound");
        let out = Outbound::Freedom(Arc::new(crate::proxy::FreedomOut::default()));
        let error = serve_inbound(&inbound, &out, "127.0.0.1:0", None, false)
            .expect_err("an unreadable sockopt is refused");
        assert!(
            error.contains("v6only"),
            "the error names the field: {error}"
        );
    }

    #[test]
    fn a_tcp_flow_crosses_the_tunnel_to_a_freedom_dial() {
        let echo = TcpListener::bind("127.0.0.1:0").expect("echo");
        let echo_address = echo.local_addr().expect("address");
        std::thread::spawn(move || {
            let Ok((mut stream, _)) = echo.accept() else {
                return;
            };
            let mut buf = [0u8; 1024];
            let mut seen = 0;
            loop {
                let Ok(n) = stream.read(&mut buf) else {
                    return;
                };
                if n == 0 || stream.write_all(&buf[..n]).is_err() {
                    return;
                }
                seen += n;
                if seen >= 9 {
                    return;
                }
            }
        });

        let client_private = [0x11; 32];
        let server_private = [0x22; 32];
        let client_public = ferrox_core::wireguard::device::public_key(&client_private);
        let server_public = ferrox_core::wireguard::device::public_key(&server_private);
        let hex = ferrox_core::foxy::account::hex_encode;
        let server_settings = format!(
            r#"{{"secretKey":"{}","endpoint":["10.0.0.1"],"users":[{{"account":{{"publicKey":"{}","allowedIPs":["10.0.0.2/32"]}}}}]}}"#,
            hex(&server_private),
            hex(&client_public)
        );
        let inbound =
            crate::json::parse(&format!(r#"{{"settings":{server_settings}}}"#)).expect("inbound");
        let out = Outbound::Freedom(Arc::new(crate::proxy::FreedomOut::default()));
        let port = serve_inbound(&inbound, &out, "127.0.0.1:0", None, false).expect("serve");
        assert_ne!(port, 0);

        let client = DeviceConfig::from_json(
            &crate::json::parse(&format!(
                r#"{{"secretKey":"{}","address":["10.0.0.2"],"reserved":[1,2,3],"peers":[{{"publicKey":"{}","endpoint":"127.0.0.1:{port}"}}]}}"#,
                hex(&client_private),
                hex(&server_public)
            ))
            .expect("client config"),
        )
        .expect("device");
        let wireguard = WireGuardOut::new(client).expect("outbound");
        let listener = TcpListener::bind("127.0.0.1:0").expect("pair");
        let tun = std::net::TcpStream::connect(listener.local_addr().expect("pair address"))
            .expect("connect");
        let (mut app, _) = listener.accept().expect("accept");
        app.set_read_timeout(Some(Duration::from_secs(30)))
            .expect("timeout");
        wireguard.serve_tcp(
            Connection::from(tun),
            &Destination::Address(echo_address),
            b"head",
        );
        app.write_all(b"hello").expect("write");
        let mut answer = [0u8; 9];
        app.read_exact(&mut answer).expect("read");
        assert_eq!(&answer, b"headhello");
        let mut eof = [0u8; 1];
        assert_eq!(app.read(&mut eof).expect("eof"), 0);
    }

    #[test]
    fn a_loopback_listener_that_is_not_a_redirect_target_binds_its_socket() {
        let reserved = UdpSocket::bind("127.0.0.1:0").expect("reserve");
        let port = reserved.local_addr().expect("reserved address").port();
        drop(reserved);
        let client_private = [0x11; 32];
        let server_private = [0x22; 32];
        let client_public = ferrox_core::wireguard::device::public_key(&client_private);
        let hex = ferrox_core::foxy::account::hex_encode;
        let server_settings = format!(
            r#"{{"secretKey":"{}","endpoint":["10.0.0.1"],"users":[{{"account":{{"publicKey":"{}","allowedIPs":["10.0.0.2/32"]}}}}]}}"#,
            hex(&server_private),
            hex(&client_public)
        );
        let inbound =
            crate::json::parse(&format!(r#"{{"settings":{server_settings}}}"#)).expect("inbound");
        let out = Outbound::Freedom(Arc::new(crate::proxy::FreedomOut::default()));
        let address = format!("127.0.0.1:{port}");
        let served = serve_inbound(&inbound, &out, &address, None, false).expect("serve");
        assert_eq!(served, port);
        assert!(
            UdpSocket::bind(&address).is_err(),
            "an inbound no redirect targets must own its UDP socket"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn a_name_races_every_routed_answer_before_the_flow() {
        if !crate::conn::in_a_quiet_process(
            "wg::tests::a_name_races_every_routed_answer_before_the_flow",
        ) {
            return;
        }
        let dns = UdpSocket::bind("127.0.0.1:0").expect("dns");
        let dns_address = dns.local_addr().expect("dns address");
        let (answered, answer) = mpsc::channel();
        std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            loop {
                let (n, from) = match dns.recv_from(&mut buf) {
                    Ok(received) => received,
                    Err(error)
                        if matches!(
                            error.kind(),
                            std::io::ErrorKind::Interrupted
                                | std::io::ErrorKind::WouldBlock
                                | std::io::ErrorKind::TimedOut
                                | std::io::ErrorKind::ConnectionReset
                                | std::io::ErrorKind::ConnectionRefused
                        ) =>
                    {
                        continue;
                    }
                    Err(_) => return,
                };
                let Some(question) = ferrox_core::dns::parse_query(&buf[..n]) else {
                    continue;
                };
                let Some(reply) = ferrox_core::dns::ip_answer(
                    &question,
                    0,
                    60,
                    &[vec![192, 0, 2, 1], vec![127, 0, 0, 1]],
                ) else {
                    continue;
                };
                if dns.send_to(&reply, from).is_ok() {
                    let _ = answered.send(());
                }
            }
        });

        let echo = TcpListener::bind("127.0.0.1:0").expect("echo");
        let echo_address = echo.local_addr().expect("echo address");
        std::thread::spawn(move || {
            for _ in 0..2 {
                let Ok((mut stream, _)) = echo.accept() else {
                    return;
                };
                let mut buf = [0u8; 1024];
                let mut seen = 0;
                while let Ok(n) = stream.read(&mut buf) {
                    if n == 0 || stream.write_all(&buf[..n]).is_err() {
                        break;
                    }
                    seen += n;
                    if seen >= 9 {
                        break;
                    }
                }
            }
        });

        let client_private = [0x11; 32];
        let server_private = [0x22; 32];
        let client_public = ferrox_core::wireguard::device::public_key(&client_private);
        let server_public = ferrox_core::wireguard::device::public_key(&server_private);
        let hex = ferrox_core::foxy::account::hex_encode;
        let server_settings = format!(
            r#"{{"secretKey":"{}","endpoint":["10.0.0.1"],"users":[{{"account":{{"publicKey":"{}","allowedIPs":["10.0.0.2/32"]}}}}]}}"#,
            hex(&server_private),
            hex(&client_public)
        );
        let inbound =
            crate::json::parse(&format!(r#"{{"settings":{server_settings}}}"#)).expect("inbound");
        let out = Outbound::Freedom(Arc::new(crate::proxy::FreedomOut::default()));
        let port = serve_inbound(&inbound, &out, "127.0.0.1:0", None, false).expect("serve");

        let dead = UdpSocket::bind("127.0.0.1:0").expect("dead endpoint");
        let client = DeviceConfig {
            secret: client_private,
            addresses: vec!["10.0.0.2".parse().unwrap()],
            peers: vec![
                PeerConfig {
                    public: server_public,
                    preshared: [0; 32],
                    endpoint: Some(dead.local_addr().expect("dead address")),
                    endpoints: vec![dead.local_addr().expect("dead address")],
                    keepalive: 0,
                    allowed: vec![("192.0.2.1".parse().unwrap(), 32)],
                },
                PeerConfig {
                    public: server_public,
                    preshared: [0; 32],
                    endpoint: Some(format!("127.0.0.1:{port}").parse().unwrap()),
                    endpoints: vec![format!("127.0.0.1:{port}").parse().unwrap()],
                    keepalive: 0,
                    allowed: vec![("127.0.0.1".parse().unwrap(), 32)],
                },
            ],
            mtu: 1420,
            reserved: [0; 3],
            is_client: Some(true),
            no_kernel_tun: true,
            large_segments: false,
            dns: vec!["127.0.0.1".parse().unwrap()],
        };
        let wireguard = WireGuardOut::with_dns_port(client, dns_address.port()).expect("outbound");
        let cross = |asked: Destination| {
            let listener = TcpListener::bind("127.0.0.1:0").expect("pair");
            let tun = std::net::TcpStream::connect(listener.local_addr().expect("pair address"))
                .expect("connect");
            let (mut app, _) = listener.accept().expect("accept");
            app.set_read_timeout(Some(Duration::from_secs(30)))
                .expect("timeout");
            wireguard.serve_tcp(Connection::from(tun), &asked, b"head");
            app.write_all(b"hello").expect("write");
            let mut received = [0u8; 9];
            app.read_exact(&mut received).expect("read");
            assert_eq!(&received, b"headhello");
        };
        cross(Destination::Address(echo_address));
        assert_eq!(
            wireguard.resolve("example.test", 7),
            vec![
                "192.0.2.1:7".parse().expect("address"),
                "127.0.0.1:7".parse().expect("address"),
            ]
        );
        answer
            .recv_timeout(Duration::from_secs(5))
            .expect("the resolver asked the tunnel's DNS server");
        cross(Destination::Name(
            "example.test".to_owned(),
            echo_address.port(),
        ));
    }

    /// A routed destination is one list filtered where it sits, and a cached name is shared without a
    /// copy: a routed literal costs one list, while an unrouted one and a cache hit cost none.
    #[test]
    fn a_routed_destination_costs_one_list_and_a_cached_name_no_copy() {
        let config = DeviceConfig {
            secret: [0x33; 32],
            addresses: vec!["10.0.0.2".parse().unwrap()],
            peers: vec![PeerConfig {
                public: [0x44; 32],
                preshared: [0; 32],
                endpoint: Some("127.0.0.1:9".parse().expect("endpoint")),
                endpoints: vec!["127.0.0.1:9".parse().expect("endpoint")],
                keepalive: 0,
                allowed: vec![("192.0.2.0".parse().unwrap(), 24)],
            }],
            mtu: 1420,
            reserved: [0; 3],
            is_client: Some(true),
            no_kernel_tun: true,
            large_segments: false,
            dns: Vec::new(),
        };
        let wireguard = WireGuardOut::with_dns_port(config, 0).expect("outbound");
        let routed: SocketAddr = "192.0.2.9:53".parse().unwrap();
        let (targets, counts) = ferrox_core::alloc_count::measure(|| {
            wireguard.destinations(&Destination::Address(routed))
        });
        assert_eq!(targets, vec![routed]);
        assert_eq!(counts.allocs, 1, "one list, no second collect");
        let unrouted: SocketAddr = "198.51.100.1:53".parse().unwrap();
        let (targets, counts) = ferrox_core::alloc_count::measure(|| {
            wireguard.destinations(&Destination::Address(unrouted))
        });
        assert!(
            targets.is_empty(),
            "a peer that routes nothing dials nothing"
        );
        assert_eq!(counts.allocs, 0, "an unrouted literal allocates no list");
        let addrs: Vec<IpAddr> = vec!["192.0.2.7".parse().unwrap()];
        wireguard.resolved.lock().unwrap().insert(
            "example.test".to_owned(),
            Resolved {
                addrs: addrs.clone().into(),
                until: Instant::now() + Duration::from_secs(60),
            },
        );
        let (got, counts) = ferrox_core::alloc_count::measure(|| wireguard.lookup("example.test."));
        assert_eq!(got.as_ref(), addrs.as_slice());
        assert_eq!(counts.allocs, 0, "a cache hit shares the answer");
        let again = wireguard.lookup("example.test.");
        assert!(Arc::ptr_eq(&got, &again), "the cache hands out one Arc");
        let (_, counts) = ferrox_core::alloc_count::measure(|| wireguard.lookup("Example.Test."));
        assert_eq!(
            counts.allocs, 1,
            "an uppercase name pays the lowercase copy"
        );
    }

    #[test]
    fn a_silent_tunnel_dns_never_falls_back_to_the_host_resolver() {
        let config = DeviceConfig {
            secret: [0x33; 32],
            addresses: vec!["10.0.0.2".parse().unwrap()],
            peers: vec![PeerConfig {
                public: [0x44; 32],
                preshared: [0; 32],
                endpoint: Some("127.0.0.1:9".parse().expect("endpoint")),
                endpoints: vec!["127.0.0.1:9".parse().expect("endpoint")],
                keepalive: 0,
                allowed: vec![("127.0.0.0".parse().unwrap(), 8)],
            }],
            mtu: 1420,
            reserved: [0; 3],
            is_client: Some(true),
            no_kernel_tun: true,
            large_segments: false,
            dns: Vec::new(),
        };
        let wireguard = WireGuardOut::with_dns_port(config, 0).expect("outbound");
        assert!(
            wireguard
                .destinations(&Destination::Name("localhost".to_owned(), 443))
                .is_empty(),
            "a name the tunnel DNS did not answer must not reach the host resolver"
        );
    }

    #[inline(never)]
    fn lookup_shared_probe(wireguard: &WireGuardOut) -> usize {
        let mut sum = 0;
        for _ in 0..4096 {
            let addrs = wireguard.lookup("example.test.");
            sum += std::hint::black_box(&addrs).len();
        }
        sum
    }

    #[inline(never)]
    fn lookup_clone_probe(wireguard: &WireGuardOut) -> usize {
        let mut sum = 0;
        for _ in 0..4096 {
            let addrs = wireguard.lookup("example.test.").to_vec();
            sum += std::hint::black_box(&addrs).len();
        }
        sum
    }

    /// A cache hit shares the Arc, where the Vec cache it replaces copied every answer.
    #[test]
    fn the_shared_lookup_costs_no_clone_where_a_vec_does() {
        let config = DeviceConfig {
            secret: [0x55; 32],
            addresses: vec!["10.0.0.2".parse().unwrap()],
            peers: vec![PeerConfig {
                public: [0x66; 32],
                preshared: [0; 32],
                endpoint: Some("127.0.0.1:9".parse().unwrap()),
                endpoints: Vec::new(),
                keepalive: 0,
                allowed: vec![("192.0.2.0".parse().unwrap(), 24)],
            }],
            mtu: 1420,
            reserved: [0; 3],
            is_client: Some(true),
            no_kernel_tun: true,
            large_segments: false,
            dns: Vec::new(),
        };
        let wireguard = WireGuardOut::with_dns_port(config, 0).expect("outbound");
        let addrs: Arc<[IpAddr]> = vec!["192.0.2.7".parse().unwrap()].into();
        wireguard.resolved.lock().unwrap().insert(
            "example.test".to_owned(),
            Resolved {
                addrs,
                until: Instant::now() + Duration::from_secs(60),
            },
        );
        assert_eq!(
            lookup_shared_probe(&wireguard),
            lookup_clone_probe(&wireguard)
        );
    }

    #[test]
    fn a_late_negative_keeps_a_fresh_positive_answer() {
        let config = DeviceConfig {
            secret: [0x11; 32],
            addresses: vec!["10.0.0.2".parse().unwrap()],
            peers: vec![PeerConfig {
                public: [0x22; 32],
                preshared: [0; 32],
                endpoint: Some("127.0.0.1:9".parse().unwrap()),
                endpoints: Vec::new(),
                keepalive: 0,
                allowed: vec![("192.0.2.0".parse().unwrap(), 24)],
            }],
            mtu: 1420,
            reserved: [0; 3],
            is_client: Some(true),
            no_kernel_tun: true,
            large_segments: false,
            dns: vec!["127.0.0.1".parse().unwrap()],
        };
        let wireguard = WireGuardOut::with_dns_port(config, 0).expect("outbound");
        let positive: Arc<[IpAddr]> = vec!["192.0.2.7".parse().unwrap()].into();
        let negative: Arc<[IpAddr]> = Vec::new().into();
        wireguard.remember("example.test".to_owned(), &positive, 60);
        wireguard.remember("example.test".to_owned(), &negative, DNS_NEGATIVE_TTL);
        {
            let cache = wireguard.resolved.lock().expect("cache");
            let entry = cache.get("example.test").expect("entry");
            assert_eq!(
                entry.addrs.as_ref(),
                positive.as_ref(),
                "the late miss replaced a fresh answer"
            );
        }
        {
            let mut cache = wireguard.resolved.lock().expect("cache");
            let entry = cache.get_mut("example.test").expect("entry");
            entry.until = Instant::now()
                .checked_sub(Duration::from_secs(1))
                .expect("the clock has a past");
        }
        wireguard.remember("example.test".to_owned(), &negative, DNS_NEGATIVE_TTL);
        let cache = wireguard.resolved.lock().expect("cache");
        assert!(
            cache
                .get("example.test")
                .is_some_and(|entry| entry.addrs.is_empty()),
            "an expired positive must yield to the negative"
        );
    }

    #[test]
    fn a_failed_name_is_remembered() {
        let config = DeviceConfig {
            secret: [0x11; 32],
            addresses: vec!["10.0.0.2".parse().unwrap()],
            peers: vec![PeerConfig {
                public: [0x22; 32],
                preshared: [0; 32],
                endpoint: Some("127.0.0.1:9".parse().unwrap()),
                endpoints: Vec::new(),
                keepalive: 0,
                allowed: vec![("192.0.2.0".parse().unwrap(), 24)],
            }],
            mtu: 1420,
            reserved: [0; 3],
            is_client: Some(true),
            no_kernel_tun: true,
            large_segments: false,
            dns: vec!["127.0.0.1".parse().unwrap()],
        };
        let wireguard = WireGuardOut::new(config).expect("outbound");
        assert!(wireguard.lookup("missing.example").is_empty());
        let cache = wireguard.resolved.lock().expect("cache");
        let entry = cache.get("missing.example").expect("negative entry");
        assert!(entry.addrs.is_empty());
        assert!(entry.until > Instant::now());
    }

    /// The retry is driven by the route itself, not a wall clock over a socket: the first query is
    /// dropped and the second is answered, so the count of sends is exact.
    #[test]
    fn a_lost_query_is_sent_again() {
        let config = DeviceConfig {
            secret: [0; 32],
            addresses: vec!["10.0.0.2".parse().unwrap()],
            peers: Vec::new(),
            mtu: 1420,
            reserved: [0; 3],
            is_client: Some(true),
            no_kernel_tun: true,
            large_segments: false,
            dns: Vec::new(),
        };
        let (to_tunnel, packets) = mpsc::sync_channel(256);
        let routes: UdpRoutes = Arc::default();
        let out = WireGuardOut {
            config: Arc::new(config),
            flows: mpsc::channel().0,
            to_tunnel,
            routes: Arc::clone(&routes),
            stop: Arc::new(AtomicBool::new(false)),
            dns_servers: Vec::new(),
            dns_port: 53,
            dns_port_next: AtomicU16::new(0),
            dns_id: AtomicU16::new(0),
            resolved: Mutex::new(HashMap::new()),
            inbound: false,
            udp_idle: None,
            raw_tap: None,
            nat64: false,
            #[cfg(target_os = "linux")]
            kernel: None,
        };
        let (sent, sends) = mpsc::channel();
        thread::scope(|scope| {
            let routes = Arc::clone(&routes);
            scope.spawn(move || {
                let mut count = 0;
                while let Ok(packet) = packets.recv_timeout(Duration::from_secs(10)) {
                    count += 1;
                    if count == 1 {
                        continue;
                    }
                    let Some(datagram) = udp_from_packet(&packet[WG_HEADER_SIZE..]) else {
                        continue;
                    };
                    let Some(question) = ferrox_core::dns::parse_query(datagram.payload) else {
                        continue;
                    };
                    let Some(reply) =
                        ferrox_core::dns::ip_answer(&question, 0, 60, &[vec![192, 0, 2, 1]])
                    else {
                        continue;
                    };
                    let mut inner = Vec::new();
                    assert!(udp_datagram(
                        &UdpDatagram {
                            source: datagram.destination,
                            destination: datagram.source,
                            source_port: datagram.destination_port,
                            destination_port: datagram.source_port,
                            payload: &reply,
                        },
                        &mut inner,
                    ));
                    let table = routes.lock().expect("routes");
                    table
                        .get(&datagram.source_port)
                        .expect("the exchange reserved a route")
                        .send(wg_stack::LanePacket {
                            bytes: inner.into(),
                            at: 0,
                            recycle: None,
                        })
                        .expect("the answer reaches the route");
                    let _ = sent.send(count);
                    return;
                }
            });
            assert_eq!(
                out.exchange(
                    "10.0.0.2".parse().expect("source"),
                    "127.0.0.1".parse().expect("server"),
                    "example.test.",
                    1,
                ),
                Some((vec!["192.0.2.1".parse().expect("address")], 60))
            );
            assert_eq!(sends.recv().expect("the answer was sent"), 2);
        });
    }

    /// The DNS half of the truncated-answer witness: UDP answers the question with the truncation bit set, TCP answers the same one in full on the same port, and both keep serving while the question is asked again until the returned guard is dropped.
    fn dns_servers(udp: UdpSocket, tcp: TcpListener) -> DnsServers {
        udp.set_read_timeout(Some(Duration::from_millis(100)))
            .expect("DNS server poll");
        tcp.set_nonblocking(true).expect("DNS TCP accept poll");
        let stopped = Arc::new(AtomicBool::new(false));
        let udp_stopped = Arc::clone(&stopped);
        let dns_udp = std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            while !udp_stopped.load(Ordering::Relaxed) {
                let (n, from) = match udp.recv_from(&mut buf) {
                    Ok(received) => received,
                    Err(error) if crate::proxy::is_timeout(&error) => continue,
                    Err(error) => panic!("DNS UDP: {error}"),
                };
                let Some(question) = ferrox_core::dns::parse_query(&buf[..n]) else {
                    continue;
                };
                let Some(mut reply) =
                    ferrox_core::dns::ip_answer(&question, 0, 60, &[vec![192, 0, 2, 9]])
                else {
                    continue;
                };
                reply[2] |= 0x02;
                udp.send_to(&reply, from).expect("truncated DNS reply");
            }
        });
        let tcp_stopped = Arc::clone(&stopped);
        // A question asked again is answered again, and a connection that never finishes its frame costs only the reads that waited for it: the accept is polled so a stopped loop leaves even while no question arrives, and each stream's own bound reads put the ceiling on the join below.
        let dns_tcp = std::thread::spawn(move || {
            while !tcp_stopped.load(Ordering::Relaxed) {
                let (mut stream, _) = match tcp.accept() {
                    Ok(accepted) => accepted,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                        continue;
                    }
                    Err(_) => return,
                };
                // Where the platform says so an accepted stream keeps the listener's mode, and a nonblocking read ignores the timeout that bounds it.
                stream.set_nonblocking(false).expect("DNS TCP blocking");
                let bound = Some(Duration::from_secs(1));
                stream.set_read_timeout(bound).expect("DNS TCP read");
                stream.set_write_timeout(bound).expect("DNS TCP write");
                let mut prefix = [0u8; 2];
                if stream.read_exact(&mut prefix).is_err() {
                    continue;
                }
                let mut query = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
                if stream.read_exact(&mut query).is_err() {
                    continue;
                }
                let Some(question) = ferrox_core::dns::parse_query(&query) else {
                    continue;
                };
                let Some(reply) =
                    ferrox_core::dns::ip_answer(&question, 0, 60, &[vec![127, 0, 0, 1]])
                else {
                    continue;
                };
                let len = u16::try_from(reply.len()).expect("fits");
                let mut framed = Vec::with_capacity(2 + reply.len());
                framed.extend_from_slice(&len.to_be_bytes());
                framed.extend_from_slice(&reply);
                let _ = stream.write_all(&framed);
            }
        });
        DnsServers {
            stopped,
            servers: [Some(dns_udp), Some(dns_tcp)],
        }
    }

    /// The two DNS servers of the witness above, stopped and joined on every exit from the test that made them — a deadline panic included — because a thread still parked in `accept` holds the port out of the next test's hands.
    struct DnsServers {
        stopped: Arc<AtomicBool>,
        servers: [Option<std::thread::JoinHandle<()>>; 2],
    }

    impl Drop for DnsServers {
        fn drop(&mut self) {
            self.stopped.store(true, Ordering::Relaxed);
            for handle in self.servers.iter_mut().filter_map(Option::take) {
                let _ = handle.join();
            }
        }
    }

    /// The pending-record batch keeps its allocation across flushes.
    #[test]
    fn a_batch_reuses_its_pending_buffer() {
        let config = DeviceConfig {
            secret: [0x11; 32],
            addresses: vec!["10.0.0.1".parse().unwrap()],
            peers: vec![PeerConfig {
                public: [0x22; 32],
                preshared: [0; 32],
                endpoint: None,
                endpoints: Vec::new(),
                keepalive: 0,
                allowed: vec![("10.0.0.0".parse().unwrap(), 8)],
            }],
            mtu: 1420,
            reserved: [0; 3],
            is_client: Some(false),
            no_kernel_tun: true,
            large_segments: false,
            dns: Vec::new(),
        };
        let peers = peers(&config, [0; 12], crate::noize::WireGuardNoize::off());
        let socket = UdpSocket::bind("127.0.0.1:0").expect("socket");
        let target = UdpSocket::bind("127.0.0.1:0")
            .expect("target")
            .local_addr()
            .expect("address");
        let (to_stack, _packets) = mpsc::sync_channel(256);
        let to_stack = ToStack::single(&to_stack, false);
        let mut sends = Vec::new();
        let mut capacity = 0;
        for _ in 0..2 {
            let mut events: Vec<Event> = (0..4)
                .map(|index| Event::Send {
                    endpoint: target,
                    packet: vec![index; 32],
                })
                .collect();
            flush(
                &mut events,
                &wire(&socket),
                &to_stack,
                None,
                &peers,
                Some(0),
                false,
                &mut sends,
                None,
            );
            assert_eq!(sends.len(), 0, "the batch is drained by the flush");
            if capacity == 0 {
                capacity = sends.capacity();
                assert!(capacity >= 4, "the batch held the four records");
            } else {
                assert_eq!(sends.capacity(), capacity, "the batch does not reallocate");
            }
        }
    }

    /// A truncated UDP response retries the same DNS question over TCP on the reserved server port.
    #[test]
    fn a_truncated_answer_is_asked_again_over_tcp() {
        // The listening transport picks the port: a Windows runner hands out UDP ephemerals that its excluded ranges and TIME_WAIT band hold shut for TCP, which is what ran the retry loop out, and a port TCP just bound is bindable by definition.
        let (tcp, udp, dns_address) = (0..4096)
            .find_map(|_| {
                let tcp = TcpListener::bind("127.0.0.1:0").expect("dns tcp");
                let address = tcp.local_addr().expect("dns address");
                match UdpSocket::bind(address) {
                    Ok(udp) => Some((tcp, udp, address)),
                    Err(error)
                        if matches!(
                            error.kind(),
                            std::io::ErrorKind::AddrInUse
                                | std::io::ErrorKind::PermissionDenied
                                | std::io::ErrorKind::AddrNotAvailable
                        ) =>
                    {
                        None
                    }
                    Err(error) => panic!("dns udp: {error}"),
                }
            })
            .expect("a port free for both DNS transports");
        let _servers = dns_servers(udp, tcp);

        let client_private = [0x11; 32];
        let server_private = [0x22; 32];
        let client_public = ferrox_core::wireguard::device::public_key(&client_private);
        let server_public = ferrox_core::wireguard::device::public_key(&server_private);
        let hex = ferrox_core::foxy::account::hex_encode;
        let server_settings = format!(
            r#"{{"secretKey":"{}","endpoint":["10.0.0.1"],"users":[{{"account":{{"publicKey":"{}","allowedIPs":["10.0.0.2/32"]}}}}]}}"#,
            hex(&server_private),
            hex(&client_public)
        );
        let inbound =
            crate::json::parse(&format!(r#"{{"settings":{server_settings}}}"#)).expect("inbound");
        let out = Outbound::Freedom(Arc::new(crate::proxy::FreedomOut::default()));
        let port = serve_inbound(&inbound, &out, "127.0.0.1:0", None, false).expect("serve");

        let client = DeviceConfig::from_json(
            &crate::json::parse(&format!(
                r#"{{"secretKey":"{}","address":["10.0.0.2"],"remoteDNS":["127.0.0.1"],"kernelMode":false,"peers":[{{"publicKey":"{}","endpoint":"127.0.0.1:{port}"}}]}}"#,
                hex(&client_private),
                hex(&server_public)
            ))
            .expect("client config"),
        )
        .expect("device");
        assert!(
            client.no_kernel_tun,
            "kernelMode:false must keep the userspace UDP stack"
        );
        let wireguard = WireGuardOut::with_dns_port(client, dns_address.port()).expect("outbound");
        // The exchange's own five seconds measure the runner under a 1 700-test suite rather than the tunnel, and a give-up caches its empty answer for five more, so the wall clock bounds the wait, the answer stays the assertion, and a stale negative goes first.
        let until = Instant::now() + Duration::from_secs(30);
        let answer = loop {
            let answer = wireguard.resolve("example.test", 7);
            if !answer.is_empty() {
                break answer;
            }
            assert!(
                Instant::now() < until,
                "the truncated answer never reached the TCP retry"
            );
            wireguard.resolved.lock().expect("cache").clear();
            std::thread::sleep(Duration::from_millis(10));
        };
        assert_eq!(answer, vec!["127.0.0.1:7".parse().expect("address")]);
    }

    #[test]
    fn a_client_with_peers_in_both_families_binds_a_dual_stack_socket() {
        let v4: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let v6: SocketAddr = "[::1]:9".parse().unwrap();
        let config = DeviceConfig {
            secret: [0x11; 32],
            addresses: vec!["10.0.0.2".parse().unwrap()],
            peers: vec![PeerConfig {
                public: [0x22; 32],
                preshared: [0; 32],
                endpoint: Some(v4),
                endpoints: vec![v4, v6],
                keepalive: 0,
                allowed: vec![("0.0.0.0".parse().unwrap(), 0)],
            }],
            mtu: 1420,
            reserved: [0; 3],
            is_client: Some(true),
            no_kernel_tun: true,
            large_segments: false,
            dns: Vec::new(),
        };
        let socket = bind_socket(&config).expect("dual-stack socket");
        assert!(socket.local_addr().expect("address").is_ipv6());
        let v4: SocketAddr = "127.0.0.1:7".parse().unwrap();
        let mapped = send_endpoint(v4, true);
        assert_eq!(mapped, "[::ffff:127.0.0.1]:7".parse().unwrap());
        assert_eq!(recv_endpoint(mapped, true), v4);
    }

    /// A receiver on an ephemeral CI port can see unrelated datagrams; match the sender's port so
    /// a stray packet neither satisfies nor breaks the claim about what `send_packet` wrote.
    fn recv_from_port(socket: &UdpSocket, port: u16, buf: &mut [u8]) -> usize {
        loop {
            let (n, from) = socket.recv_from(buf).expect("a datagram from the sender");
            if from.port() == port {
                return n;
            }
        }
    }

    fn quiet_from_ports(socket: &UdpSocket, ports: &[u16], buf: &mut [u8]) -> bool {
        loop {
            match socket.recv_from(buf) {
                Ok((_, from)) if ports.contains(&from.port()) => return false,
                Ok(_) => {}
                Err(_) => return true,
            }
        }
    }

    #[test]
    fn a_handshake_races_every_endpoint_candidate_and_data_follows_one() {
        let Ok(v4) = UdpSocket::bind("127.0.0.1:0") else {
            return;
        };
        let Ok(v6) = UdpSocket::bind("[::1]:0") else {
            return;
        };
        let Ok(sender) = bind_dual_stack() else {
            return;
        };
        for socket in [&v4, &v6] {
            socket
                .set_read_timeout(Some(Duration::from_secs(1)))
                .expect("timeout");
        }
        let candidates = vec![
            v4.local_addr().expect("v4 address"),
            v6.local_addr().expect("v6 address"),
        ];
        let sender_port = sender.local_addr().expect("sender address").port();
        let mut initiation = vec![0u8; INITIATION_SIZE];
        initiation[..4].copy_from_slice(&TYPE_INITIATION.to_le_bytes());
        send_packet(
            &wire(&sender),
            true,
            candidates[0],
            true,
            &initiation,
            Some(&candidates),
            0,
        );
        let mut buf = [0u8; 256];
        assert_eq!(
            recv_from_port(&v4, sender_port, &mut buf),
            INITIATION_SIZE,
            "v4 initiation"
        );
        assert_eq!(
            recv_from_port(&v6, sender_port, &mut buf),
            INITIATION_SIZE,
            "v6 initiation"
        );
        let mut transport = vec![0u8; 32];
        transport[..4]
            .copy_from_slice(&ferrox_core::wireguard::transport::TYPE_TRANSPORT.to_le_bytes());
        send_packet(
            &wire(&sender),
            true,
            candidates[0],
            true,
            &transport,
            Some(&candidates),
            0,
        );
        assert_eq!(
            recv_from_port(&v4, sender_port, &mut buf),
            transport.len(),
            "v4 transport"
        );
        v6.set_read_timeout(Some(Duration::from_millis(300)))
            .expect("timeout");
        assert!(
            quiet_from_ports(&v6, &[sender_port], &mut buf),
            "data follows the pinned endpoint"
        );
        let Ok(v4_only) = UdpSocket::bind("127.0.0.1:0") else {
            return;
        };
        let fallback_port = v4_only.local_addr().expect("fallback address").port();
        send_packet(
            &wire(&v4_only),
            false,
            candidates[0],
            true,
            &initiation,
            Some(&candidates),
            0,
        );
        assert_eq!(
            recv_from_port(&v4, fallback_port, &mut buf),
            INITIATION_SIZE,
            "v4 fallback"
        );
        assert!(
            quiet_from_ports(&v6, &[sender_port, fallback_port], &mut buf),
            "a v4-only socket skips the v6 candidate"
        );
    }

    #[test]
    fn a_roamed_endpoint_still_receives_a_rekey() {
        let Ok(v4) = UdpSocket::bind("127.0.0.1:0") else {
            return;
        };
        let Ok(v6) = UdpSocket::bind("[::1]:0") else {
            return;
        };
        let Ok(roamed) = UdpSocket::bind("127.0.0.1:0") else {
            return;
        };
        let Ok(sender) = bind_dual_stack() else {
            return;
        };
        let candidates = vec![
            v4.local_addr().expect("v4 address"),
            v6.local_addr().expect("v6 address"),
        ];
        let roamed_address = roamed.local_addr().expect("roamed address");
        for socket in [&v4, &v6, &roamed] {
            socket
                .set_read_timeout(Some(Duration::from_secs(1)))
                .expect("timeout");
        }
        let mut initiation = vec![0u8; INITIATION_SIZE];
        initiation[..4].copy_from_slice(&TYPE_INITIATION.to_le_bytes());
        send_packet(
            &wire(&sender),
            true,
            roamed_address,
            true,
            &initiation,
            Some(&candidates),
            0,
        );
        let mut buf = [0u8; 256];
        assert_eq!(
            v4.recv_from(&mut buf).expect("v4 initiation").0,
            INITIATION_SIZE
        );
        assert_eq!(
            v6.recv_from(&mut buf).expect("v6 initiation").0,
            INITIATION_SIZE
        );
        assert_eq!(
            roamed.recv_from(&mut buf).expect("roamed initiation").0,
            INITIATION_SIZE
        );
        let mut transport = vec![0u8; 32];
        transport[..4]
            .copy_from_slice(&ferrox_core::wireguard::transport::TYPE_TRANSPORT.to_le_bytes());
        send_packet(
            &wire(&sender),
            true,
            roamed_address,
            true,
            &transport,
            Some(&candidates),
            0,
        );
        assert_eq!(
            roamed.recv_from(&mut buf).expect("roamed data").0,
            transport.len()
        );
    }

    #[test]
    fn the_handshake_window_requires_cookies_after_an_eighth_of_the_queue() {
        let mut guard = CookieGuard::default();
        for _ in 0..(COOKIE_AFTER - 1) {
            assert!(!guard.observe(0));
        }
        assert!(guard.observe(0), "the 128th initiation is under load");
        assert!(guard.observe(500), "the load tail outlives the burst");
        assert!(!guard.observe(1_001), "a quiet second clears the window");
    }

    #[test]
    fn cookie_source_bytes_are_the_reference_address_port_form() {
        let (v4, width) = endpoint_bytes("127.0.0.1:51820".parse().unwrap());
        assert_eq!(&v4[..width], &[127, 0, 0, 1, 0xca, 0x6c]);
        let (v6, width) = endpoint_bytes("[::1]:53".parse().unwrap());
        let mut expected = [0u8; 18];
        expected[15] = 1;
        expected[16..].copy_from_slice(&53u16.to_be_bytes());
        assert_eq!(&v6[..width], &expected);
    }

    #[test]
    fn a_loaded_responder_issues_a_cookie_and_accepts_the_retry() {
        let client_private = [0x11; 32];
        let server_private = [0x22; 32];
        let client_public = ferrox_core::wireguard::device::public_key(&client_private);
        let server_public = ferrox_core::wireguard::device::public_key(&server_private);
        let config = DeviceConfig {
            secret: server_private,
            addresses: vec!["10.0.0.1".parse().unwrap()],
            peers: vec![PeerConfig {
                public: client_public,
                preshared: [0; 32],
                endpoint: None,
                endpoints: Vec::new(),
                keepalive: 0,
                allowed: vec![("10.0.0.2".parse().unwrap(), 32)],
            }],
            mtu: 1420,
            reserved: [0; 3],
            is_client: Some(false),
            no_kernel_tun: true,
            large_segments: false,
            dns: Vec::new(),
        };
        let server = UdpSocket::bind("127.0.0.1:0").expect("server");
        let server_address = server.local_addr().expect("server address");
        server
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        let client = UdpSocket::bind("127.0.0.1:0").expect("client");
        let client_address = client.local_addr().expect("client address");
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");

        let mut peer = peers(&config, [0; 12], crate::noize::WireGuardNoize::off());
        let (to_stack, _) = mpsc::sync_channel(256);
        let to_stack = ToStack::single(&to_stack, false);
        let mut guard = CookieGuard::default();
        let mut initiator = Tunnel::new(
            client_private,
            server_public,
            [0; 32],
            server_address,
            0,
            [0; 3],
            [0; 12],
        );
        let mut events = Vec::new();
        assert!(initiator.initiate(0, &mut events));
        let first = sent(&events);
        for _ in 0..200 {
            guard.observe(0);
        }
        handle_initiation(
            &mut peer,
            0,
            client_address,
            &first,
            &wire(&server),
            &to_stack,
            &mut guard,
            false,
            &mut Vec::new(),
        );

        let mut cookie = [0u8; 64];
        let (n, _) = client.recv_from(&mut cookie).expect("cookie reply");
        assert_eq!(n, cookie.len());
        assert_eq!(
            u32::from(cookie[0]),
            ferrox_core::wireguard::transport::TYPE_COOKIE_REPLY
        );

        let mut incoming = Vec::new();
        initiator.receive(0, server_address, &mut cookie, &mut incoming);
        let retry = sent(&incoming);
        assert!(
            retry[INITIATION_SIZE - 16..].iter().any(|byte| *byte != 0),
            "mac2 is set"
        );
        handle_initiation(
            &mut peer,
            1,
            client_address,
            &retry,
            &wire(&server),
            &to_stack,
            &mut guard,
            false,
            &mut Vec::new(),
        );

        let mut answer = [0u8; 128];
        let (n, _) = client.recv_from(&mut answer).expect("handshake response");
        assert_eq!(u32::from(answer[0]), TYPE_RESPONSE);
        assert_eq!(n, 92);
    }

    #[test]
    fn junk_initiations_do_not_latch_cookie_load() {
        let client_private = [0x11; 32];
        let server_private = [0x22; 32];
        let client_public = ferrox_core::wireguard::device::public_key(&client_private);
        let server_public = ferrox_core::wireguard::device::public_key(&server_private);
        let config = DeviceConfig {
            secret: server_private,
            addresses: vec!["10.0.0.1".parse().unwrap()],
            peers: vec![PeerConfig {
                public: client_public,
                preshared: [0; 32],
                endpoint: None,
                endpoints: Vec::new(),
                keepalive: 0,
                allowed: vec![("10.0.0.2".parse().unwrap(), 32)],
            }],
            mtu: 1420,
            reserved: [0; 3],
            is_client: Some(false),
            no_kernel_tun: true,
            large_segments: false,
            dns: Vec::new(),
        };
        let server = UdpSocket::bind("127.0.0.1:0").expect("server");
        let server_address = server.local_addr().expect("server address");
        server
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        let client = UdpSocket::bind("127.0.0.1:0").expect("client");
        let client_address = client.local_addr().expect("client address");
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        let mut peer = peers(&config, [0; 12], crate::noize::WireGuardNoize::off());
        let (to_stack, _) = mpsc::sync_channel(256);
        let to_stack = ToStack::single(&to_stack, false);
        let mut guard = CookieGuard::default();
        let mut junk = [0u8; INITIATION_SIZE];
        junk[0] = 1;
        for _ in 0..200 {
            handle_initiation(
                &mut peer,
                0,
                client_address,
                &junk,
                &wire(&server),
                &to_stack,
                &mut guard,
                false,
                &mut Vec::new(),
            );
        }
        let mut initiator = Tunnel::new(
            client_private,
            server_public,
            [0; 32],
            server_address,
            0,
            [0; 3],
            [0; 12],
        );
        let mut events = Vec::new();
        assert!(initiator.initiate(0, &mut events));
        let first = sent(&events);
        handle_initiation(
            &mut peer,
            0,
            client_address,
            &first,
            &wire(&server),
            &to_stack,
            &mut guard,
            false,
            &mut Vec::new(),
        );
        let mut answer = [0u8; 128];
        let (n, _) = client.recv_from(&mut answer).expect("handshake response");
        assert_eq!(u32::from(answer[0]), TYPE_RESPONSE);
        assert_eq!(n, 92);
    }

    #[test]
    fn a_lossless_stack_input_waits_while_a_dropping_one_discards() {
        let (to_stack, packets) = mpsc::sync_channel(1);
        let lossless = ToStack::single(&to_stack, true);
        let dropping = ToStack::single(&to_stack, false);
        let packet = || Packet {
            peer: [0; 32],
            bytes: wg_stack::Buf::from(vec![0u8; 1]),
            at: 0,
        };
        to_stack.send(packet()).expect("first packet");
        dropping.deliver(packet());
        assert!(packets.try_recv().is_ok(), "the full queue drops");
        to_stack.send(packet()).expect("first packet");
        std::thread::scope(|scope| {
            let sender = &lossless;
            let blocked = scope.spawn(move || sender.deliver(packet()));
            assert!(packets.try_recv().is_ok(), "the blocked sender waits");
            assert!(packets.recv_timeout(Duration::from_secs(1)).is_ok());
            blocked.join().expect("the sender completes");
        });
    }

    #[test]
    fn a_sharded_client_routes_replies_and_fragments_by_their_port() {
        let (shard0, packets0) = mpsc::sync_channel(4);
        let (shard1, packets1) = mpsc::sync_channel(4);
        let client = ClientPackets::new(vec![shard0, shard1]);
        let mut first = vec![0u8; 44];
        first[0] = 0x45;
        first[2..4].copy_from_slice(&44u16.to_be_bytes());
        first[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
        first[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
        first[8] = 64;
        first[9] = 6;
        first[12..16].copy_from_slice(&[10, 0, 0, 2]);
        first[16..20].copy_from_slice(&[192, 0, 2, 1]);
        first[20..22].copy_from_slice(&55_555u16.to_be_bytes());
        first[22..24].copy_from_slice(&60_000u16.to_be_bytes());
        let mut fragment = vec![0u8; 28];
        fragment[..20].copy_from_slice(&first[..20]);
        fragment[2..4].copy_from_slice(&28u16.to_be_bytes());
        fragment[6..8].copy_from_slice(&3u16.to_be_bytes());
        let packet = |bytes: Vec<u8>| Packet {
            peer: [0; 32],
            bytes: wg_stack::Buf::from(bytes),
            at: 0,
        };
        client.deliver(packet(fragment.clone()), false);
        assert!(packets0.try_recv().is_err() && packets1.try_recv().is_err());
        client.deliver(packet(first), false);
        assert!(packets0.try_recv().is_err());
        assert!(packets1.recv_timeout(Duration::from_secs(1)).is_ok());
        assert!(packets1.recv_timeout(Duration::from_secs(1)).is_ok());
        let mut other = vec![0u8; 40];
        other[0] = 0x45;
        other[9] = 6;
        other[12..16].copy_from_slice(&[10, 0, 0, 2]);
        other[16..20].copy_from_slice(&[192, 0, 2, 1]);
        other[22..24].copy_from_slice(&50_000u16.to_be_bytes());
        client.deliver(packet(other), false);
        assert!(packets0.recv_timeout(Duration::from_secs(1)).is_ok());
        assert!(packets1.try_recv().is_err());
    }

    /// A routed datagram reaches its lane in the buffer the tunnel read, not a copy of it, and the
    /// lane hands that same allocation back to the pool instead of freeing it.
    #[test]
    fn a_routed_datagram_reaches_its_lane_in_the_readers_buffer() {
        let config = DeviceConfig {
            secret: [0x11; 32],
            addresses: vec!["10.0.0.1".parse().unwrap()],
            peers: vec![PeerConfig {
                public: [0x22; 32],
                preshared: [0; 32],
                endpoint: None,
                endpoints: Vec::new(),
                keepalive: 0,
                allowed: vec![("10.0.0.2".parse().unwrap(), 32)],
            }],
            mtu: 1420,
            reserved: [0; 3],
            is_client: Some(true),
            no_kernel_tun: true,
            large_segments: false,
            dns: Vec::new(),
        };
        let peers = peers(&config, [0; 12], crate::noize::WireGuardNoize::off());
        let (to_stack, _stack) = mpsc::sync_channel(256);
        let to_stack = ToStack::single(&to_stack, false);
        let routes: UdpRoutes = Arc::default();
        let (lane, received) = mpsc::channel();
        routes.lock().expect("routes").insert(9, Arc::new(lane));
        let (pool, recycled) = mpsc::channel();
        let mut inner = vec![0u8; WG_HEADER_SIZE];
        assert!(udp_datagram(
            &UdpDatagram {
                source: &[10, 0, 0, 2],
                destination: &[192, 0, 2, 1],
                source_port: 5555,
                destination_port: 9,
                payload: b"payload",
            },
            &mut inner,
        ));
        let base = inner.as_ptr();
        let (copied, copy_counts) =
            ferrox_core::alloc_count::measure(|| inner[WG_HEADER_SIZE..].to_vec());
        assert_eq!(copy_counts.allocs, 1, "the old shape copied the datagram");
        deliver_data(
            inner,
            WG_HEADER_SIZE,
            &peers,
            Some(0),
            Some(&routes),
            &to_stack,
            Some(&pool),
        );
        let packet = received.recv().expect("the lane's packet");
        assert_eq!(
            packet.bytes.as_ptr(),
            base,
            "the lane reads the reader's buffer"
        );
        assert_eq!(packet.at, WG_HEADER_SIZE, "at the packet's own offset");
        assert_eq!(packet.packet().first(), Some(&0x45), "and its IP header");
        assert_eq!(
            packet.packet(),
            &copied[..],
            "the same datagram, not a copy"
        );
        drop(packet);
        let returned = recycled.recv().expect("the pool's buffer");
        assert_eq!(returned.as_ptr(), base, "the buffer returns, not a copy");
    }
}
