use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(not(target_os = "linux"))]
use std::sync::mpsc::RecvTimeoutError;
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use super::derp;
use super::disco;
use super::keys::{self, KeyPair};
use super::netmap::{NetMap, NetNode};
use super::relay::{
    self, GENEVE_FIXED_LEN, GENEVE_PROTOCOL_DISCO, GENEVE_PROTOCOL_WIREGUARD, encode_geneve,
};
use super::stun;

const RELAY_TARGET_CAPABILITY: &str = "tailscale.com/cap/relay-target";
const MAX_VNI: u32 = 0x00ff_ffff;
const ALLOC_TIMEOUT: Duration = Duration::from_secs(6);
const ALLOC_RETRY: Duration = Duration::from_secs(1);
const ALLOC_COOLDOWN: Duration = Duration::from_secs(5);
const HANDSHAKE_MAX_LIFETIME: Duration = Duration::from_secs(30);
const HANDSHAKE_PING_INTERVAL: Duration = Duration::from_millis(500);
const MAX_HANDSHAKE_PINGS: usize = 10;
const POLL_INTERVAL: Duration = Duration::from_millis(1);
const DISCOVERY_INTERVAL: Duration = Duration::from_secs(1);
const DIRECT_REFRESH: Duration = Duration::from_secs(5);
const DIRECT_TIMEOUT: Duration = Duration::from_secs(30);
const PING_TIMEOUT: Duration = Duration::from_secs(5);
const STUN_REFRESH: Duration = Duration::from_secs(30);
const MAX_DIRECT_ENDPOINTS: usize = 64;

pub(crate) fn trace(what: &str, detail: &str) {
    use std::sync::OnceLock;
    use std::sync::atomic::{AtomicUsize, Ordering};
    static START: OnceLock<Instant> = OnceLock::new();
    static COUNTS: [AtomicUsize; 16] = [
        AtomicUsize::new(0),
        AtomicUsize::new(0),
        AtomicUsize::new(0),
        AtomicUsize::new(0),
        AtomicUsize::new(0),
        AtomicUsize::new(0),
        AtomicUsize::new(0),
        AtomicUsize::new(0),
        AtomicUsize::new(0),
        AtomicUsize::new(0),
        AtomicUsize::new(0),
        AtomicUsize::new(0),
        AtomicUsize::new(0),
        AtomicUsize::new(0),
        AtomicUsize::new(0),
        AtomicUsize::new(0),
    ];
    static LAST: OnceLock<std::sync::Mutex<[Option<Instant>; 16]>> = OnceLock::new();
    let (slot, limit) = match what {
        "direct-in" => (0, 16),
        "wg-in" => (1, 24),
        "data-enter" => (2, 24),
        "tcp-in" => (3, usize::MAX),
        "tcp-out" => (4, usize::MAX),
        "data-proto" => (5, 20),
        "data-drop" => (6, 40),
        "stack-full" => (7, 40),
        "io-tick" => (8, 1),
        "manager-tick" => (9, 1),
        "downlink-slow" => (10, 20),
        "send-slow" => (11, 20),
        "wg-unused" => (12, 20),
        "stack-tick" => (14, 1),
        "send-drop" => (15, 20),
        _ => (13, 120),
    };
    let at = COUNTS[slot].fetch_add(1, Ordering::Relaxed);
    let start = START.get_or_init(Instant::now);
    let now = Instant::now();
    let mut last = LAST
        .get_or_init(|| std::sync::Mutex::new([None; 16]))
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let since = last[slot].map_or(Duration::ZERO, |at| now.duration_since(at));
    let print = at < limit || since >= Duration::from_millis(200);
    if print {
        last[slot] = Some(now);
    }
    drop(last);
    if !print {
        return;
    }
    eprintln!(
        "tailcat trace {:>6}ms {what} n={at} since={}ms {detail}",
        start.elapsed().as_millis(),
        since.as_millis()
    );
}
pub(crate) struct RelayProbes {
    pub(crate) local: Vec<SocketAddr>,
    pub(crate) stun: Vec<SocketAddr>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RelayTarget {
    pub(crate) node_key: [u8; 32],
    pub(crate) disco_key: [u8; 32],
    pub(crate) endpoint: SocketAddr,
    pub(crate) direct: Vec<SocketAddr>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RelayCandidate {
    pub(crate) node_key: [u8; 32],
    pub(crate) disco_key: [u8; 32],
}

pub(crate) struct RelayPlan {
    pub(crate) targets: Vec<RelayTarget>,
    pub(crate) candidates: Vec<RelayCandidate>,
}

pub(crate) fn plan(map: &NetMap, local_node_key: [u8; 32]) -> RelayPlan {
    let mut plan = RelayPlan {
        targets: Vec::new(),
        candidates: Vec::new(),
    };
    let Some(this) = map.this.as_ref() else {
        return plan;
    };
    for peer in map.peers.values() {
        let Some(node_key) = peer
            .key
            .as_deref()
            .and_then(|key| keys::decode_public_text(key, "nodekey"))
        else {
            continue;
        };
        let Some(disco_key) = peer
            .disco_key
            .as_deref()
            .and_then(|key| keys::decode_public_text(key, "discokey"))
        else {
            continue;
        };
        if node_key == local_node_key || peer.addresses.is_empty() {
            continue;
        }
        let region = if peer.home_derp == 0 {
            this.home_derp
        } else {
            peer.home_derp
        };
        if map.derp_map.node(region).is_none() {
            continue;
        }
        let mut direct: Vec<SocketAddr> = peer
            .endpoints
            .iter()
            .copied()
            .filter(|address| valid_direct_address(*address))
            .collect();
        direct.sort_unstable();
        direct.dedup();
        plan.targets.push(RelayTarget {
            node_key,
            disco_key,
            endpoint: derp::relay_endpoint(&node_key),
            direct,
        });
        if peer.peer_relay && peer_allowed(map, peer, this) {
            plan.candidates.push(RelayCandidate {
                node_key,
                disco_key,
            });
        }
    }
    plan.targets.sort_by_key(|target| target.node_key);
    plan.candidates.sort_by_key(|candidate| candidate.node_key);
    plan.candidates.dedup_by_key(|candidate| candidate.node_key);
    plan
}

fn peer_allowed(map: &NetMap, peer: &NetNode, this: &NetNode) -> bool {
    if peer.unsigned_peer_api_only {
        return false;
    }
    peer.addresses.iter().any(|peer_ip| {
        this.addresses
            .iter()
            .filter(|local_ip| local_ip.is_ipv4() == peer_ip.is_ipv4())
            .any(|local_ip| {
                map.peer_capabilities(*peer_ip, *local_ip)
                    .iter()
                    .any(|capability| capability == RELAY_TARGET_CAPABILITY)
            })
    })
}

struct ActiveRoute {
    server: SocketAddr,
    vni: u32,
}

struct RouteState {
    relay: HashMap<SocketAddr, ActiveRoute>,
    direct: HashMap<SocketAddr, SocketAddr>,
    activity: HashSet<SocketAddr>,
}

struct ClientShared {
    routes: Mutex<RouteState>,
    closed: AtomicBool,
}

enum Command {
    Allocated {
        sender: [u8; 32],
        server_node_key: [u8; 32],
        generation: u32,
        endpoint: disco::UDPRelayEndpoint,
    },
    CallMeMaybeVia {
        sender: [u8; 32],
        peer_node_key: [u8; 32],
        endpoint: disco::UDPRelayEndpoint,
    },
    CallMeMaybe {
        sender: [u8; 32],
        peer_node_key: [u8; 32],
        endpoints: Vec<SocketAddr>,
    },
    AddTarget(RelayTarget),
    Shutdown,
}

pub(crate) type RelayChannels = (
    SyncSender<(SocketAddr, Vec<u8>)>,
    SyncSender<(SocketAddr, Vec<u8>)>,
    Receiver<Vec<u8>>,
);

pub(crate) struct PeerRelayClient {
    shared: Arc<ClientShared>,
    disco: KeyPair,
    socket4: Arc<std::net::UdpSocket>,
    socket6: Option<Arc<std::net::UdpSocket>>,
    commands: SyncSender<Command>,
}

impl PeerRelayClient {
    pub(crate) fn start(
        node_key: [u8; 32],
        disco: KeyPair,
        targets: Vec<RelayTarget>,
        candidates: Vec<RelayCandidate>,
        probes: &RelayProbes,
        channels: RelayChannels,
    ) -> Result<Arc<Self>, String> {
        let (uplink, downlink, recycled) = channels;
        let socket4 = relay::bind_v4(0).map_err(|error| {
            format!("tailscale: cannot bind peer relay client IPv4 socket: {error}")
        })?;
        crate::wg::widen(&socket4);
        socket4.set_nonblocking(true).map_err(|error| {
            format!("tailscale: cannot set peer relay client IPv4 socket nonblocking: {error}")
        })?;
        let socket4 = Arc::new(socket4);
        let socket6 = relay::bind_v6(0).ok().and_then(|socket| {
            crate::wg::widen(&socket);
            socket.set_nonblocking(true).ok().map(|()| Arc::new(socket))
        });
        let port4 = socket4
            .local_addr()
            .map_err(|error| {
                format!("tailscale: peer relay client IPv4 socket has no address: {error}")
            })?
            .port();
        let port6 = socket6
            .as_ref()
            .and_then(|socket| socket.local_addr().ok())
            .map(|address| address.port());
        let base_endpoints =
            relay::dynamic_endpoints(port4, socket6.as_deref(), port6.unwrap_or(0), &probes.local);
        let (command_tx, command_rx) = mpsc::sync_channel(256);
        let shared = Arc::new(ClientShared {
            routes: Mutex::new(RouteState {
                relay: HashMap::new(),
                direct: HashMap::new(),
                activity: HashSet::new(),
            }),
            closed: AtomicBool::new(false),
        });
        let now = Instant::now();
        let targets = targets
            .into_iter()
            .map(|target| TargetState::new(target, now))
            .collect();
        let manager = Manager {
            shared: Arc::clone(&shared),
            socket4: Arc::clone(&socket4),
            socket6: socket6.as_ref().map(Arc::clone),
            uplink,
            downlink,
            commands: command_rx,
            disco: disco.clone(),
            node_key,
            base_endpoints,
            stun_servers: probes.stun.clone(),
            stun_pending: HashMap::new(),
            stun_mapped: vec![None; probes.stun.len()],
            next_stun: now,
            targets,
            candidates,
            pending_alloc: HashMap::new(),
            inbound: HashMap::new(),
            next_allocation_generation: 1,
            next_handshake_generation: 1,
        };
        let spawned = std::thread::Builder::new()
            .name("ferrox-peer-relay-client".to_owned())
            .spawn(move || manager.run(recycled));
        if let Err(error) = spawned {
            return Err(format!(
                "tailscale: cannot start peer relay client: {error}"
            ));
        }
        Ok(Arc::new(Self {
            shared,
            disco,
            socket4,
            socket6,
            commands: command_tx,
        }))
    }

    pub(crate) fn send(&self, endpoint: SocketAddr, packet: &[u8]) -> bool {
        if self.shared.closed.load(Ordering::Acquire) {
            return false;
        }
        let (direct, relay) = {
            let mut routes = self
                .shared
                .routes
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let direct = routes.direct.get(&endpoint).copied();
            if direct.is_none() {
                routes.activity.insert(endpoint);
            }
            let relay = routes
                .relay
                .get(&endpoint)
                .map(|route| (route.server, route.vni));
            (direct, relay)
        };
        if let Some(direct) = direct {
            if send_udp(&self.socket4, self.socket6.as_ref(), direct, packet) {
                return true;
            }
            let mut routes = self
                .shared
                .routes
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if routes.direct.get(&endpoint) == Some(&direct) {
                routes.direct.remove(&endpoint);
            }
            routes.activity.insert(endpoint);
            return false;
        }
        let Some((server, vni)) = relay else {
            return false;
        };
        let payload = encode_geneve(vni, GENEVE_PROTOCOL_WIREGUARD, false, packet);
        send_udp(&self.socket4, self.socket6.as_ref(), server, &payload)
    }

    pub(crate) fn send_batch(&self, endpoint: SocketAddr, packets: &[Vec<u8>]) -> bool {
        if packets.is_empty() {
            return true;
        }
        if self.shared.closed.load(Ordering::Acquire) {
            return false;
        }
        let direct = {
            let routes = self
                .shared
                .routes
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            routes.direct.get(&endpoint).copied()
        };
        let Some(direct) = direct else {
            return false;
        };
        let socket = if direct.is_ipv4() {
            &self.socket4
        } else {
            let Some(socket) = self.socket6.as_ref() else {
                return false;
            };
            socket
        };
        crate::wg::send_batch_plain(socket.as_ref(), direct.is_ipv6(), direct, packets);
        true
    }

    pub(crate) fn add_target(&self, target: RelayTarget) {
        if self.shared.closed.load(Ordering::Acquire) {
            return;
        }
        let _ = self.commands.try_send(Command::AddTarget(target));
    }

    pub(crate) fn handle_derp(&self, sender_node: [u8; 32], payload: &[u8]) -> bool {
        if self.shared.closed.load(Ordering::Acquire) {
            return false;
        }
        let Some((sender, plaintext)) = disco::open(self.disco.private, payload) else {
            return false;
        };
        let Some((kind, body)) = disco::decode_message(&plaintext) else {
            return false;
        };
        match kind {
            disco::ALLOCATE_RESPONSE => {
                let Some((generation, endpoint)) = disco::parse_allocate_response(body) else {
                    return true;
                };
                let _ = self.commands.try_send(Command::Allocated {
                    sender,
                    server_node_key: sender_node,
                    generation,
                    endpoint,
                });
                true
            }
            disco::CALL_ME_MAYBE_VIA => {
                let Some(endpoint) = disco::parse_call_me_maybe_via(body) else {
                    return true;
                };
                let _ = self.commands.try_send(Command::CallMeMaybeVia {
                    sender,
                    peer_node_key: sender_node,
                    endpoint,
                });
                true
            }
            disco::CALL_ME_MAYBE => {
                let Some(endpoints) = disco::parse_call_me_maybe(body) else {
                    return true;
                };
                let _ = self.commands.try_send(Command::CallMeMaybe {
                    sender,
                    peer_node_key: sender_node,
                    endpoints,
                });
                true
            }
            _ => false,
        }
    }

    pub(crate) fn close(&self) {
        self.shared.closed.store(true, Ordering::Release);
        let _ = self.commands.try_send(Command::Shutdown);
    }
}

struct TargetState {
    node_key: [u8; 32],
    disco_key: [u8; 32],
    endpoint: SocketAddr,
    endpoints: Vec<SocketAddr>,
    configured_endpoints: Vec<SocketAddr>,
    cmm_endpoints: Vec<SocketAddr>,
    direct: Option<DirectRoute>,
    pings: Vec<DirectPing>,
    next_direct_ping: Instant,
    next_call_me_maybe: Instant,
    candidate_index: usize,
    retry_at: Instant,
    allocation: Option<AllocationAttempt>,
    handshake: Option<HandshakeAttempt>,
    routed: bool,
}

impl TargetState {
    fn new(target: RelayTarget, now: Instant) -> Self {
        Self {
            node_key: target.node_key,
            disco_key: target.disco_key,
            endpoint: target.endpoint,
            endpoints: target.direct.clone(),
            configured_endpoints: target.direct,
            cmm_endpoints: Vec::new(),
            direct: None,
            pings: Vec::new(),
            next_direct_ping: now,
            next_call_me_maybe: now,
            candidate_index: 0,
            retry_at: now,
            allocation: None,
            handshake: None,
            routed: false,
        }
    }
}

struct DirectRoute {
    endpoint: SocketAddr,
    last_pong: Instant,
    next_ping: Instant,
}

struct DirectPing {
    txid: [u8; 12],
    sent_at: Instant,
}

struct AllocationAttempt {
    generation: u32,
    candidate_index: usize,
    deadline: Instant,
    next_send: Instant,
}

struct HandshakeAttempt {
    server_disco: [u8; 32],
    vni: u32,
    generation: u32,
    lamport_id: u64,
    phase: HandshakePhase,
    deadline: Instant,
    addrs: Vec<SocketAddr>,
    ping_to: Option<SocketAddr>,
    next_ping_at: Instant,
    pings_sent: usize,
    outstanding: Vec<[u8; 12]>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum HandshakePhase {
    BindSent,
    AnswerSent,
}

struct Manager {
    shared: Arc<ClientShared>,
    socket4: Arc<std::net::UdpSocket>,
    socket6: Option<Arc<std::net::UdpSocket>>,
    uplink: SyncSender<(SocketAddr, Vec<u8>)>,
    downlink: SyncSender<(SocketAddr, Vec<u8>)>,
    commands: Receiver<Command>,
    disco: KeyPair,
    node_key: [u8; 32],
    base_endpoints: Vec<SocketAddr>,
    stun_servers: Vec<SocketAddr>,
    stun_pending: HashMap<[u8; 12], usize>,
    stun_mapped: Vec<Option<SocketAddr>>,
    next_stun: Instant,
    targets: Vec<TargetState>,
    candidates: Vec<RelayCandidate>,
    pending_alloc: HashMap<([u8; 32], u32), [u8; 32]>,
    inbound: HashMap<(SocketAddr, u32), SocketAddr>,
    next_allocation_generation: u32,
    next_handshake_generation: u32,
}

struct UdpInbound<'a>(Cow<'a, [u8]>);

impl UdpInbound<'_> {
    #[cfg(not(target_os = "linux"))]
    fn borrowed(bytes: &[u8]) -> UdpInbound<'_> {
        UdpInbound(Cow::Borrowed(bytes))
    }

    #[cfg(any(target_os = "linux", test))]
    fn owned(bytes: Vec<u8>) -> Self {
        Self(Cow::Owned(bytes))
    }

    fn bytes(&self) -> &[u8] {
        &self.0
    }

    fn into_unused(self) -> Option<Vec<u8>> {
        match self.0 {
            Cow::Owned(bytes) => Some(bytes),
            Cow::Borrowed(_) => None,
        }
    }
}

impl Manager {
    fn run(mut self, recycled: Receiver<Vec<u8>>) {
        #[cfg(not(target_os = "linux"))]
        let mut buffer = vec![0u8; 65_535];
        #[cfg(not(target_os = "linux"))]
        let _ = recycled;
        #[cfg(target_os = "linux")]
        let mut batch = RecvBatch::new(recycled);
        let now = Instant::now();
        for target in &mut self.targets {
            target.retry_at = now;
        }
        let mut last_tick = Instant::now();
        loop {
            if self.shared.closed.load(Ordering::Acquire) {
                return;
            }
            if last_tick.elapsed() >= Duration::from_millis(200) {
                last_tick = Instant::now();
                trace("manager-tick", "");
            }
            let mut worked = false;
            loop {
                match self.commands.try_recv() {
                    Ok(Command::Shutdown) | Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                        return;
                    }
                    Ok(command) => {
                        self.handle_command(command, Instant::now());
                        worked = true;
                    }
                    Err(std::sync::mpsc::TryRecvError::Empty) => break,
                }
            }
            let socket4 = Arc::clone(&self.socket4);
            let msgs = {
                #[cfg(target_os = "linux")]
                {
                    self.drain_socket_batch(&socket4, &mut batch, Instant::now())
                }
                #[cfg(not(target_os = "linux"))]
                {
                    self.drain_socket(&socket4, &mut buffer, Instant::now())
                }
            };
            worked |= msgs;
            if let Some(socket6) = self.socket6.as_ref().map(Arc::clone) {
                let msgs = {
                    #[cfg(target_os = "linux")]
                    {
                        self.drain_socket_batch(&socket6, &mut batch, Instant::now())
                    }
                    #[cfg(not(target_os = "linux"))]
                    {
                        self.drain_socket(&socket6, &mut buffer, Instant::now())
                    }
                };
                worked |= msgs;
            }
            if self.shared.closed.load(Ordering::Acquire) {
                return;
            }
            self.tick(Instant::now());
            if worked {
                continue;
            }
            #[cfg(target_os = "linux")]
            {
                wait_sockets(&self.socket4, self.socket6.as_deref(), POLL_INTERVAL);
            }
            #[cfg(not(target_os = "linux"))]
            match self.commands.recv_timeout(POLL_INTERVAL) {
                Ok(Command::Shutdown) | Err(RecvTimeoutError::Disconnected) => return,
                Ok(command) => self.handle_command(command, Instant::now()),
                Err(RecvTimeoutError::Timeout) => {}
            }
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn drain_socket(
        &mut self,
        socket: &Arc<std::net::UdpSocket>,
        buffer: &mut [u8],
        now: Instant,
    ) -> bool {
        let mut received = false;
        for _ in 0..256 {
            match socket.recv_from(buffer) {
                Ok((len, from)) => {
                    received = true;
                    let _ = self.handle_udp(from, UdpInbound::borrowed(&buffer[..len]), now);
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock
                            | std::io::ErrorKind::Interrupted
                            | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    return received;
                }
                Err(_) => return received,
            }
        }
        received
    }

    #[cfg(target_os = "linux")]
    fn drain_socket_batch(
        &mut self,
        socket: &Arc<std::net::UdpSocket>,
        batch: &mut RecvBatch,
        now: Instant,
    ) -> bool {
        let mut received = false;
        for _ in 0..4 {
            let got = match batch.recv(socket) {
                Ok(0) => return received,
                Ok(got) => got,
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock
                            | std::io::ErrorKind::Interrupted
                            | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    return received;
                }
                Err(_) => return received,
            };
            received = true;
            for at in 0..got {
                let Some(from) = batch.address(at) else {
                    continue;
                };
                if batch.truncated(at) {
                    continue;
                }
                let packet = batch.take(at);
                if let Some(back) = self.handle_udp(from, UdpInbound::owned(packet), now) {
                    batch.put_back(back);
                }
            }
        }
        received
    }

    fn handle_command(&mut self, command: Command, now: Instant) {
        match command {
            Command::Allocated {
                sender,
                server_node_key,
                generation,
                endpoint,
            } => self.handle_allocated(sender, server_node_key, generation, endpoint, now),
            Command::CallMeMaybeVia {
                sender,
                peer_node_key,
                endpoint,
            } => self.handle_call_me_maybe_via(sender, peer_node_key, endpoint, now),
            Command::CallMeMaybe {
                sender,
                peer_node_key,
                endpoints,
            } => self.handle_call_me_maybe(sender, peer_node_key, endpoints, now),
            Command::AddTarget(target) => self.handle_add_target(target, now),
            Command::Shutdown => {}
        }
    }

    fn handle_add_target(&mut self, target: RelayTarget, now: Instant) {
        if let Some(index) = self
            .targets
            .iter()
            .position(|current| current.node_key == target.node_key)
        {
            let changed = self.targets[index].disco_key != target.disco_key;
            if changed {
                self.cancel_allocation(index);
                self.targets[index].handshake = None;
                self.clear_direct(index);
                self.targets[index].disco_key = target.disco_key;
                self.targets[index].candidate_index = 0;
                self.targets[index].retry_at = now;
                self.targets[index].next_call_me_maybe = now;
                self.targets[index].next_direct_ping = now;
            }
            for direct in target.direct {
                self.add_direct_endpoint(index, direct);
            }
            if changed {
                self.send_call_me_maybe(index, now);
                self.send_direct_pings(index, now);
            }
            return;
        }
        let index = self.targets.len();
        self.targets.push(TargetState::new(target, now));
        self.send_call_me_maybe(index, now);
        self.send_direct_pings(index, now);
    }

    fn handle_allocated(
        &mut self,
        sender: [u8; 32],
        server_node_key: [u8; 32],
        generation: u32,
        endpoint: disco::UDPRelayEndpoint,
        now: Instant,
    ) {
        let Some(target_node) = self
            .pending_alloc
            .get(&(server_node_key, generation))
            .copied()
        else {
            return;
        };
        let Some(index) = self
            .targets
            .iter()
            .position(|target| target.node_key == target_node)
        else {
            return;
        };
        let Some(attempt) = self.targets[index].allocation.as_ref() else {
            return;
        };
        if attempt.generation != generation {
            return;
        }
        let Some(candidate) = self.candidates.get(attempt.candidate_index).cloned() else {
            return;
        };
        if candidate.node_key != server_node_key
            || candidate.disco_key != sender
            || endpoint.server_disco != sender
        {
            return;
        }
        if !valid_relay_endpoint(
            &self.disco.public,
            &self.targets[index].disco_key,
            &endpoint,
        ) {
            return;
        }
        let mut endpoint = endpoint;
        endpoint
            .addr_ports
            .retain(|address| valid_relay_address(*address));
        if endpoint.addr_ports.is_empty() {
            return;
        }
        self.pending_alloc.remove(&(server_node_key, generation));
        self.targets[index].allocation = None;
        let target_disco = self.targets[index].disco_key;
        let plaintext = disco::encode_call_me_maybe_via(&endpoint);
        if let Some(sealed) = disco::seal(&self.disco, target_disco, &plaintext) {
            let target_endpoint = self.targets[index].endpoint;
            let _ = self.uplink.try_send((target_endpoint, sealed));
        }
        self.begin_handshake(index, endpoint, now);
    }

    fn handle_call_me_maybe_via(
        &mut self,
        sender: [u8; 32],
        peer_node_key: [u8; 32],
        endpoint: disco::UDPRelayEndpoint,
        now: Instant,
    ) {
        let Some(index) = self
            .targets
            .iter()
            .position(|target| target.node_key == peer_node_key)
        else {
            return;
        };
        if self.targets[index].disco_key != sender || self.targets[index].routed {
            return;
        }
        let target_disco = self.targets[index].disco_key;
        if !valid_relay_endpoint(&self.disco.public, &target_disco, &endpoint) {
            return;
        }
        if let Some(handshake) = self.targets[index].handshake.as_ref()
            && (handshake.server_disco != endpoint.server_disco
                || handshake.vni != endpoint.vni
                || endpoint.lamport_id <= handshake.lamport_id)
        {
            return;
        }
        let mut endpoint = endpoint;
        endpoint
            .addr_ports
            .retain(|address| valid_relay_address(*address));
        if endpoint.addr_ports.is_empty() {
            return;
        }
        self.begin_handshake(index, endpoint, now);
    }

    fn handle_call_me_maybe(
        &mut self,
        sender: [u8; 32],
        peer_node_key: [u8; 32],
        endpoints: Vec<SocketAddr>,
        now: Instant,
    ) {
        let Some(index) = self
            .targets
            .iter()
            .position(|target| target.node_key == peer_node_key && target.disco_key == sender)
        else {
            return;
        };
        self.set_call_me_maybe_endpoints(index, endpoints);
        if let Some(target) = self.targets.get_mut(index) {
            target.next_direct_ping = now;
        }
        self.send_direct_pings(index, now);
    }

    fn set_call_me_maybe_endpoints(&mut self, index: usize, advertised: Vec<SocketAddr>) {
        let Some(target) = self.targets.get_mut(index) else {
            return;
        };
        for endpoint in std::mem::take(&mut target.cmm_endpoints) {
            if !target.configured_endpoints.contains(&endpoint) {
                target.endpoints.retain(|candidate| *candidate != endpoint);
            }
        }
        for endpoint in advertised {
            if !valid_direct_address(endpoint) || target.cmm_endpoints.contains(&endpoint) {
                continue;
            }
            if target.cmm_endpoints.len() >= MAX_DIRECT_ENDPOINTS {
                break;
            }
            target.cmm_endpoints.push(endpoint);
            if !target.endpoints.contains(&endpoint)
                && target.endpoints.len() < MAX_DIRECT_ENDPOINTS
            {
                target.endpoints.push(endpoint);
            }
        }
    }

    fn add_direct_endpoint(&mut self, index: usize, endpoint: SocketAddr) {
        if !valid_direct_address(endpoint) {
            return;
        }
        let Some(target) = self.targets.get_mut(index) else {
            return;
        };
        if target.endpoints.contains(&endpoint) {
            return;
        }
        if target.endpoints.len() >= MAX_DIRECT_ENDPOINTS {
            return;
        }
        target.endpoints.push(endpoint);
    }

    fn discover_target(&mut self, index: usize, now: Instant) {
        if self
            .targets
            .get(index)
            .is_none_or(|target| target.direct.is_some())
        {
            return;
        }
        self.send_direct_pings(index, now);
        self.send_call_me_maybe(index, now);
    }

    fn send_call_me_maybe(&mut self, index: usize, now: Instant) {
        let Some(target) = self.targets.get(index) else {
            return;
        };
        if now < target.next_call_me_maybe {
            return;
        }
        let target_disco = target.disco_key;
        let virtual_endpoint = target.endpoint;
        let mut endpoints = self.base_endpoints.clone();
        for endpoint in self.stun_mapped.iter().flatten() {
            if !endpoints.contains(endpoint) {
                endpoints.push(*endpoint);
            }
        }
        let plaintext = disco::encode_call_me_maybe(&endpoints);
        if let Some(sealed) = disco::seal(&self.disco, target_disco, &plaintext) {
            let _ = self.uplink.try_send((virtual_endpoint, sealed));
        }
        if let Some(target) = self.targets.get_mut(index) {
            target.next_call_me_maybe = now + DISCOVERY_INTERVAL;
        }
    }

    fn refresh_stun(&mut self, now: Instant) {
        if now < self.next_stun {
            return;
        }
        self.next_stun = now + STUN_REFRESH;
        self.stun_pending.clear();
        for (index, &server) in self.stun_servers.iter().enumerate() {
            let Some(txid) = new_txid() else {
                continue;
            };
            let packet = stun::request(txid);
            if send_udp(&self.socket4, self.socket6.as_ref(), server, &packet) {
                self.stun_pending.insert(txid, index);
            }
        }
    }

    fn record_stun_endpoint(&mut self, index: usize, endpoint: SocketAddr, now: Instant) {
        if !valid_direct_address(endpoint) {
            return;
        }
        {
            let Some(slot) = self.stun_mapped.get_mut(index) else {
                return;
            };
            if *slot == Some(endpoint) {
                return;
            }
            *slot = Some(endpoint);
        }
        for target in 0..self.targets.len() {
            self.targets[target].next_call_me_maybe = now;
            self.send_call_me_maybe(target, now);
        }
    }

    fn send_direct_pings(&mut self, index: usize, now: Instant) {
        let Some(target) = self.targets.get(index) else {
            return;
        };
        if now < target.next_direct_ping {
            return;
        }
        let endpoints = target.endpoints.clone();
        if let Some(target) = self.targets.get_mut(index) {
            target.next_direct_ping = now + DISCOVERY_INTERVAL;
        }
        for destination in endpoints {
            self.send_direct_ping(index, destination, now);
        }
    }

    fn send_direct_ping(&mut self, index: usize, destination: SocketAddr, now: Instant) {
        let Some(target) = self.targets.get(index) else {
            return;
        };
        let target_disco = target.disco_key;
        let Some(txid) = new_txid() else {
            return;
        };
        let plaintext = disco::encode_ping(txid, Some(self.node_key));
        let Some(sealed) = disco::seal(&self.disco, target_disco, &plaintext) else {
            return;
        };
        if !send_udp(&self.socket4, self.socket6.as_ref(), destination, &sealed) {
            return;
        }
        if let Some(target) = self.targets.get_mut(index) {
            target.pings.push(DirectPing { txid, sent_at: now });
        }
    }

    fn drain_activity(&mut self, now: Instant) {
        let endpoints: Vec<SocketAddr> = {
            let mut routes = self
                .shared
                .routes
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            routes.activity.drain().collect()
        };
        for endpoint in endpoints {
            let Some(index) = self
                .targets
                .iter()
                .position(|target| target.endpoint == endpoint)
            else {
                continue;
            };
            if self.targets[index].direct.is_some() {
                let installed = self.targets[index]
                    .direct
                    .as_ref()
                    .map(|route| route.endpoint);
                let active = {
                    let routes = self
                        .shared
                        .routes
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    routes.direct.get(&endpoint).copied()
                };
                if active == installed {
                    continue;
                }
                self.targets[index].direct = None;
                self.targets[index].pings.clear();
                self.targets[index].next_call_me_maybe = now;
            }
            self.discover_target(index, now);
        }
    }

    fn local_endpoint(&self, endpoint: SocketAddr) -> bool {
        self.base_endpoints
            .iter()
            .any(|local| local.ip() == endpoint.ip())
    }

    fn install_direct(&mut self, index: usize, endpoint: SocketAddr, now: Instant) {
        if !valid_direct_address(endpoint) {
            return;
        }
        let Some(target) = self.targets.get(index) else {
            return;
        };
        let local = self.local_endpoint(endpoint);
        if let Some(existing) = target.direct.as_ref() {
            if existing.endpoint == endpoint {
                if let Some(route) = self.targets[index].direct.as_mut() {
                    route.last_pong = now;
                    route.next_ping = now + DIRECT_REFRESH;
                }
                return;
            }
            let existing_local = self.local_endpoint(existing.endpoint);
            if existing_local && !local {
                return;
            }
            if !local && now.saturating_duration_since(existing.last_pong) < DIRECT_TIMEOUT {
                return;
            }
            if existing_local && local {
                return;
            }
        } else if !local
            && target
                .endpoints
                .iter()
                .any(|candidate| self.local_endpoint(*candidate))
        {
            return;
        }
        let changed = target
            .direct
            .as_ref()
            .is_none_or(|route| route.endpoint != endpoint);
        if changed {
            self.cancel_allocation(index);
            self.targets[index].handshake = None;
            self.targets[index].pings.clear();
            self.add_direct_endpoint(index, endpoint);
        }
        let mapped = self.targets[index].endpoint;
        self.targets[index].direct = Some(DirectRoute {
            endpoint,
            last_pong: now,
            next_ping: now + DIRECT_REFRESH,
        });
        let mut routes = self
            .shared
            .routes
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        routes.direct.insert(mapped, endpoint);
    }

    fn clear_direct(&mut self, index: usize) {
        let Some(target) = self.targets.get_mut(index) else {
            return;
        };
        if target.direct.take().is_none() {
            return;
        }
        target.pings.clear();
        let mapped = target.endpoint;
        let mut routes = self
            .shared
            .routes
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        routes.direct.remove(&mapped);
    }

    fn begin_handshake(&mut self, index: usize, endpoint: disco::UDPRelayEndpoint, now: Instant) {
        self.cancel_allocation(index);
        let generation = self.next_handshake_generation();
        let lifetime = if endpoint.bind_lifetime.is_zero() {
            HANDSHAKE_MAX_LIFETIME
        } else {
            endpoint.bind_lifetime.min(HANDSHAKE_MAX_LIFETIME)
        };
        self.targets[index].handshake = Some(HandshakeAttempt {
            server_disco: endpoint.server_disco,
            vni: endpoint.vni,
            generation,
            lamport_id: endpoint.lamport_id,
            phase: HandshakePhase::BindSent,
            deadline: now + lifetime,
            addrs: endpoint.addr_ports,
            ping_to: None,
            next_ping_at: now,
            pings_sent: 0,
            outstanding: Vec::new(),
        });
        self.send_bind(index);
    }

    fn next_handshake_generation(&mut self) -> u32 {
        let generation = self.next_handshake_generation.max(1);
        self.next_handshake_generation = generation.wrapping_add(1);
        if self.next_handshake_generation == 0 {
            self.next_handshake_generation = 1;
        }
        generation
    }

    fn cancel_allocation(&mut self, index: usize) {
        let Some(attempt) = self.targets[index].allocation.take() else {
            return;
        };
        if let Some(candidate) = self.candidates.get(attempt.candidate_index) {
            self.pending_alloc
                .remove(&(candidate.node_key, attempt.generation));
        }
    }

    fn advance_target(&mut self, index: usize, now: Instant) {
        self.cancel_allocation(index);
        self.targets[index].handshake = None;
        if self.candidates.is_empty() {
            self.targets[index].retry_at = now + ALLOC_COOLDOWN;
            return;
        }
        let next = self.targets[index].candidate_index + 1;
        if next >= self.candidates.len() {
            self.targets[index].candidate_index = 0;
            self.targets[index].retry_at = now + ALLOC_COOLDOWN;
        } else {
            self.targets[index].candidate_index = next;
            self.targets[index].retry_at = now;
        }
    }

    fn tick(&mut self, now: Instant) {
        self.refresh_stun(now);
        self.drain_activity(now);
        for index in 0..self.targets.len() {
            self.targets[index]
                .pings
                .retain(|ping| now.saturating_duration_since(ping.sent_at) <= PING_TIMEOUT);
            if let Some(route) = self.targets[index]
                .direct
                .as_ref()
                .map(|route| (route.endpoint, route.last_pong, route.next_ping))
            {
                if now.saturating_duration_since(route.1) >= DIRECT_TIMEOUT {
                    self.clear_direct(index);
                } else {
                    if now >= route.2 {
                        if let Some(direct) = self.targets[index].direct.as_mut() {
                            direct.next_ping = now + DIRECT_REFRESH;
                        }
                        self.send_direct_ping(index, route.0, now);
                    }
                    continue;
                }
            }
            if self.targets[index].routed {
                continue;
            }
            if self.targets[index].handshake.is_some() {
                let expired = self.targets[index]
                    .handshake
                    .as_ref()
                    .is_some_and(|handshake| now >= handshake.deadline);
                if expired {
                    self.advance_target(index, now);
                    continue;
                }
                let due = self.targets[index]
                    .handshake
                    .as_ref()
                    .is_some_and(|handshake| {
                        handshake.phase == HandshakePhase::AnswerSent
                            && handshake.pings_sent < MAX_HANDSHAKE_PINGS
                            && handshake.ping_to.is_some()
                            && now >= handshake.next_ping_at
                    });
                if due {
                    self.send_handshake_ping(index, now);
                }
                continue;
            }
            if self.targets[index].allocation.is_some() {
                let expired = self.targets[index]
                    .allocation
                    .as_ref()
                    .is_some_and(|attempt| now >= attempt.deadline);
                if expired {
                    self.advance_target(index, now);
                    continue;
                }
                let due = self.targets[index]
                    .allocation
                    .as_ref()
                    .is_some_and(|attempt| now >= attempt.next_send);
                if due {
                    self.send_allocation_request(index, now);
                }
                continue;
            }
            if now >= self.targets[index].retry_at {
                self.start_allocation(index, now);
            }
        }
    }

    fn start_allocation(&mut self, index: usize, now: Instant) {
        if self.candidates.is_empty() {
            self.targets[index].retry_at = now + ALLOC_COOLDOWN;
            return;
        }
        let count = self.candidates.len();
        let start = self.targets[index].candidate_index % count;
        let mut chosen = None;
        for offset in 0..count {
            let candidate_index = (start + offset) % count;
            let candidate = &self.candidates[candidate_index];
            if candidate.node_key == self.node_key
                || candidate.node_key == self.targets[index].node_key
                || candidate.disco_key == self.disco.public
                || candidate.disco_key == self.targets[index].disco_key
            {
                continue;
            }
            chosen = Some(candidate_index);
            break;
        }
        let Some(candidate_index) = chosen else {
            self.targets[index].retry_at = now + ALLOC_COOLDOWN;
            return;
        };
        let candidate_node = self.candidates[candidate_index].node_key;
        let generation = self.allocation_generation(candidate_node);
        self.targets[index].candidate_index = candidate_index;
        self.targets[index].allocation = Some(AllocationAttempt {
            generation,
            candidate_index,
            deadline: now + ALLOC_TIMEOUT,
            next_send: now,
        });
        self.pending_alloc
            .insert((candidate_node, generation), self.targets[index].node_key);
        self.send_allocation_request(index, now);
    }

    fn allocation_generation(&mut self, candidate_node: [u8; 32]) -> u32 {
        loop {
            let generation = self.next_allocation_generation.max(1);
            self.next_allocation_generation = generation.wrapping_add(1);
            if !self
                .pending_alloc
                .contains_key(&(candidate_node, generation))
            {
                return generation;
            }
        }
    }

    fn send_allocation_request(&mut self, index: usize, now: Instant) {
        let Some(attempt) = self.targets[index].allocation.as_ref() else {
            return;
        };
        let candidate_index = attempt.candidate_index;
        let generation = attempt.generation;
        let Some(candidate) = self.candidates.get(candidate_index).cloned() else {
            return;
        };
        let target_disco = self.targets[index].disco_key;
        if let Some(attempt) = self.targets[index].allocation.as_mut() {
            attempt.next_send = now + ALLOC_RETRY;
        }
        let request = disco::AllocateRequest {
            clients: ordered_pair(self.disco.public, target_disco),
            generation,
        };
        let plaintext = disco::encode_allocate_request(&request);
        let Some(sealed) = disco::seal(&self.disco, candidate.disco_key, &plaintext) else {
            return;
        };
        let _ = self
            .uplink
            .try_send((derp::relay_endpoint(&candidate.node_key), sealed));
    }

    fn send_bind(&self, index: usize) {
        let Some(target) = self.targets.get(index) else {
            return;
        };
        let Some(handshake) = target.handshake.as_ref() else {
            return;
        };
        let common = disco::BindCommon {
            vni: handshake.vni,
            generation: handshake.generation,
            remote_key: target.disco_key,
            challenge: [0; 32],
        };
        let plaintext = disco::encode_bind_message(disco::BIND, &common);
        for destination in &handshake.addrs {
            self.send_disco(
                *destination,
                handshake.vni,
                true,
                handshake.server_disco,
                &plaintext,
            );
        }
    }

    fn send_handshake_ping(&mut self, index: usize, now: Instant) {
        let Some(target) = self.targets.get_mut(index) else {
            return;
        };
        let target_disco = target.disco_key;
        let Some(handshake) = target.handshake.as_mut() else {
            return;
        };
        if handshake.phase != HandshakePhase::AnswerSent
            || handshake.pings_sent >= MAX_HANDSHAKE_PINGS
        {
            return;
        }
        let Some(destination) = handshake.ping_to else {
            return;
        };
        let Some(txid) = new_txid() else {
            return;
        };
        handshake.outstanding.push(txid);
        handshake.pings_sent += 1;
        handshake.next_ping_at = now + HANDSHAKE_PING_INTERVAL;
        let vni = handshake.vni;
        let plaintext = disco::encode_ping(txid, Some(self.node_key));
        self.send_disco(destination, vni, false, target_disco, &plaintext);
    }

    fn send_disco(
        &self,
        destination: SocketAddr,
        vni: u32,
        control: bool,
        recipient: [u8; 32],
        plaintext: &[u8],
    ) -> bool {
        let Some(sealed) = disco::seal(&self.disco, recipient, plaintext) else {
            return false;
        };
        let packet = encode_geneve(vni, GENEVE_PROTOCOL_DISCO, control, &sealed);
        send_udp(&self.socket4, self.socket6.as_ref(), destination, &packet)
    }

    fn send_downlink(&self, endpoint: SocketAddr, packet: Vec<u8>) {
        let started = Instant::now();
        let len = packet.len();
        let _ = self.downlink.send((endpoint, packet));
        let waited = started.elapsed();
        if waited >= Duration::from_millis(20) {
            trace(
                "downlink-slow",
                &format!("waited={}ms len={len}", waited.as_millis()),
            );
        }
    }

    fn handle_udp(
        &mut self,
        from: SocketAddr,
        packet: UdpInbound<'_>,
        now: Instant,
    ) -> Option<Vec<u8>> {
        {
            let bytes = packet.bytes();
            if let Some((txid, endpoint)) = stun::response(bytes) {
                if let Some(index) = self.stun_pending.remove(&txid) {
                    self.record_stun_endpoint(index, endpoint, now);
                }
                return packet.into_unused();
            }
            if bytes.starts_with(&disco::MAGIC) {
                self.handle_direct_disco(from, bytes, now);
                return packet.into_unused();
            }
            if bytes.len() > GENEVE_FIXED_LEN && bytes[0] == 0 && matches!(bytes[1], 0 | 0x80) {
                let control = bytes[1] & 0x80 != 0;
                let protocol = u16::from_be_bytes([bytes[2], bytes[3]]);
                let vni = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) >> 8;
                let payload = &bytes[GENEVE_FIXED_LEN..];
                if control && protocol == GENEVE_PROTOCOL_DISCO {
                    let Some((sender, plaintext)) = disco::open(self.disco.private, payload) else {
                        return packet.into_unused();
                    };
                    let Some((kind, body)) = disco::decode_message(&plaintext) else {
                        return packet.into_unused();
                    };
                    if kind != disco::CHALLENGE {
                        return packet.into_unused();
                    }
                    let Some(common) = disco::parse_bind_message(body) else {
                        return packet.into_unused();
                    };
                    if common.vni != vni {
                        return packet.into_unused();
                    }
                    self.handle_challenge(sender, from, &common, now);
                    return packet.into_unused();
                }
                if !control && protocol == GENEVE_PROTOCOL_DISCO {
                    self.handle_relayed_disco(from, vni, payload, now);
                    return packet.into_unused();
                }
                if !control && protocol == GENEVE_PROTOCOL_WIREGUARD {
                    let endpoint = self.inbound.get(&(from, vni)).copied();
                    if let Some(endpoint) = endpoint {
                        self.send_downlink(endpoint, payload.to_vec());
                    }
                    return packet.into_unused();
                }
            }
        }
        let found = self.targets.iter().position(|target| {
            target
                .direct
                .as_ref()
                .is_some_and(|route| route.endpoint == from)
                || target.endpoints.contains(&from)
        });
        if let Some(index) = found {
            let len = packet.bytes().len();
            trace("direct-in", &format!("from={from} len={len}"));
            self.install_direct(index, from, now);
            let endpoint = self.targets[index].endpoint;
            match packet.0 {
                Cow::Borrowed(bytes) => self.send_downlink(endpoint, bytes.to_vec()),
                Cow::Owned(bytes) => self.send_downlink(endpoint, bytes),
            }
        } else {
            let len = packet.bytes().len();
            trace("direct-drop", &format!("from={from} len={len}"));
        }
        None
    }

    fn handle_direct_disco(&mut self, from: SocketAddr, packet: &[u8], now: Instant) {
        let Some((sender, plaintext)) = disco::open(self.disco.private, packet) else {
            return;
        };
        let Some((kind, body)) = disco::decode_message(&plaintext) else {
            return;
        };
        match kind {
            disco::PING => {
                let Some(ping) = disco::parse_ping(body) else {
                    return;
                };
                let Some(index) = self.targets.iter().position(|target| {
                    target.disco_key == sender
                        && ping
                            .node_key
                            .is_none_or(|node_key| node_key == target.node_key)
                }) else {
                    return;
                };
                let reply = disco::encode_pong(ping.txid, from);
                if let Some(sealed) = disco::seal(&self.disco, sender, &reply) {
                    let _ = send_udp(&self.socket4, self.socket6.as_ref(), from, &sealed);
                }
                self.install_direct(index, from, now);
            }
            disco::PONG => {
                let Some(pong) = disco::parse_pong(body) else {
                    return;
                };
                let Some(index) = self.targets.iter().position(|target| {
                    target.disco_key == sender
                        && target.pings.iter().any(|sent| sent.txid == pong.txid)
                }) else {
                    return;
                };
                self.targets[index]
                    .pings
                    .retain(|ping| ping.txid != pong.txid);
                self.install_direct(index, from, now);
            }
            _ => {}
        }
    }

    fn handle_challenge(
        &mut self,
        sender: [u8; 32],
        from: SocketAddr,
        common: &disco::BindCommon,
        now: Instant,
    ) {
        let Some(index) = self.targets.iter().position(|target| {
            target.handshake.as_ref().is_some_and(|handshake| {
                handshake.server_disco == sender
                    && handshake.vni == common.vni
                    && handshake.generation == common.generation
                    && handshake.phase == HandshakePhase::BindSent
                    && now < handshake.deadline
                    && target.disco_key == common.remote_key
            })
        }) else {
            return;
        };
        let target_disco = self.targets[index].disco_key;
        let answer = disco::BindCommon {
            vni: common.vni,
            generation: common.generation,
            remote_key: target_disco,
            challenge: common.challenge,
        };
        let plaintext = disco::encode_bind_message(disco::ANSWER, &answer);
        self.send_disco(from, common.vni, true, sender, &plaintext);
        if let Some(handshake) = self.targets[index].handshake.as_mut() {
            handshake.phase = HandshakePhase::AnswerSent;
            handshake.ping_to = Some(from);
            handshake.next_ping_at = now;
        }
        self.send_handshake_ping(index, now);
    }

    fn handle_relayed_disco(&mut self, from: SocketAddr, vni: u32, payload: &[u8], now: Instant) {
        let Some((sender, plaintext)) = disco::open(self.disco.private, payload) else {
            return;
        };
        let Some((kind, body)) = disco::decode_message(&plaintext) else {
            return;
        };
        match kind {
            disco::PING => {
                let Some(ping) = disco::parse_ping(body) else {
                    return;
                };
                let reply = disco::encode_pong(ping.txid, from);
                self.send_disco(from, vni, false, sender, &reply);
                let Some(index) = self.targets.iter().position(|target| {
                    target.disco_key == sender
                        && target.handshake.as_ref().is_some_and(|handshake| {
                            handshake.vni == vni && handshake.phase == HandshakePhase::AnswerSent
                        })
                }) else {
                    return;
                };
                self.send_handshake_ping(index, now);
            }
            disco::PONG => {
                let Some(pong) = disco::parse_pong(body) else {
                    return;
                };
                let _ = pong.source;
                let Some(index) = self.targets.iter().position(|target| {
                    target.disco_key == sender
                        && target.handshake.as_ref().is_some_and(|handshake| {
                            handshake.vni == vni
                                && handshake.phase == HandshakePhase::AnswerSent
                                && handshake.outstanding.contains(&pong.txid)
                        })
                }) else {
                    return;
                };
                self.install_route(index, from, vni);
            }
            _ => {}
        }
    }

    fn install_route(&mut self, index: usize, server: SocketAddr, vni: u32) {
        let Some(target) = self.targets.get(index) else {
            return;
        };
        let endpoint = target.endpoint;
        self.cancel_allocation(index);
        self.inbound.retain(|_, mapped| *mapped != endpoint);
        self.inbound.insert((server, vni), endpoint);
        {
            let mut routes = self
                .shared
                .routes
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            routes.relay.insert(endpoint, ActiveRoute { server, vni });
        }
        if let Some(target) = self.targets.get_mut(index) {
            target.routed = true;
            target.handshake = None;
            target.allocation = None;
        }
    }
}

fn valid_relay_endpoint(
    local_disco: &[u8; 32],
    remote_disco: &[u8; 32],
    endpoint: &disco::UDPRelayEndpoint,
) -> bool {
    endpoint.vni > 0
        && endpoint.vni <= MAX_VNI
        && endpoint.client_disco == ordered_pair(*local_disco, *remote_disco)
        && disco::valid_public(&endpoint.server_disco)
        && endpoint
            .addr_ports
            .iter()
            .any(|address| valid_relay_address(*address))
}

#[cfg(target_os = "linux")]
fn wait_sockets(
    socket4: &std::net::UdpSocket,
    socket6: Option<&std::net::UdpSocket>,
    timeout: Duration,
) {
    use std::os::fd::AsRawFd as _;

    let mut fds = [libc::pollfd {
        fd: socket4.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    }; 2];
    let count = match socket6 {
        Some(socket) => {
            fds[1] = libc::pollfd {
                fd: socket.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            2
        }
        None => 1,
    };
    let timeout = libc::c_int::try_from(timeout.as_millis()).unwrap_or(libc::c_int::MAX);
    // SAFETY: the pollfd array is valid for `count` entries and lives across the call.
    let _ = unsafe { libc::poll(fds.as_mut_ptr(), count, timeout) };
}

#[cfg(target_os = "linux")]
const RECV_SLOTS: usize = 64;
#[cfg(target_os = "linux")]
pub(crate) const RECV_SLOT_BYTES: usize = 4096;

#[cfg(target_os = "linux")]
struct RecvBatch {
    slots: Vec<Vec<u8>>,
    iovecs: Vec<libc::iovec>,
    headers: Vec<libc::mmsghdr>,
    names: Vec<libc::sockaddr_storage>,
    spare: Vec<Vec<u8>>,
    recycled: Receiver<Vec<u8>>,
}

#[cfg(target_os = "linux")]
impl RecvBatch {
    fn new(recycled: Receiver<Vec<u8>>) -> Self {
        Self {
            slots: (0..RECV_SLOTS)
                .map(|_| Vec::with_capacity(RECV_SLOT_BYTES))
                .collect(),
            iovecs: (0..RECV_SLOTS)
                .map(|_| libc::iovec {
                    iov_base: std::ptr::null_mut(),
                    iov_len: 0,
                })
                .collect(),
            headers: (0..RECV_SLOTS)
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
            names: (0..RECV_SLOTS)
                .map(|_| unsafe { std::mem::zeroed() })
                .collect(),
            spare: Vec::new(),
            recycled,
        }
    }

    fn drain_recycled(&mut self) {
        while let Ok(mut buffer) = self.recycled.try_recv() {
            if buffer.capacity() < RECV_SLOT_BYTES {
                continue;
            }
            buffer.clear();
            if self.spare.len() < RECV_SLOTS {
                self.spare.push(buffer);
            }
        }
    }

    fn recv(&mut self, socket: &std::net::UdpSocket) -> std::io::Result<usize> {
        use std::os::fd::AsRawFd as _;

        self.drain_recycled();
        let room = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        for at in 0..RECV_SLOTS {
            if self.slots[at].capacity() < RECV_SLOT_BYTES {
                self.slots[at] = self
                    .spare
                    .pop()
                    .unwrap_or_else(|| Vec::with_capacity(RECV_SLOT_BYTES));
            }
            self.slots[at].clear();
            self.iovecs[at] = libc::iovec {
                iov_base: self.slots[at].as_mut_ptr().cast(),
                iov_len: RECV_SLOT_BYTES,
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
        // SAFETY: each header names a slot, iovec and address in `self`, all of which outlive the call, and the kernel writes each slot only as far as the datagram it read.
        let got = unsafe {
            libc::recvmmsg(
                socket.as_raw_fd(),
                self.headers.as_mut_ptr(),
                RECV_SLOTS as libc::c_uint,
                0,
                std::ptr::null_mut(),
            )
        };
        if got < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let got = usize::try_from(got).map_err(|_| std::io::Error::other("recvmmsg count"))?;
        for at in 0..got {
            let len = usize::try_from(self.headers[at].msg_len)
                .unwrap_or(0)
                .min(RECV_SLOT_BYTES);
            // SAFETY: `recvmmsg` wrote `msg_len` bytes into the slot's allocation and every slot has at least `RECV_SLOT_BYTES` capacity.
            unsafe {
                self.slots[at].set_len(len);
            }
        }
        Ok(got)
    }

    fn truncated(&self, at: usize) -> bool {
        self.headers[at].msg_hdr.msg_flags & libc::MSG_TRUNC != 0
    }

    fn take(&mut self, at: usize) -> Vec<u8> {
        self.drain_recycled();
        let replacement = self
            .spare
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(RECV_SLOT_BYTES));
        std::mem::replace(&mut self.slots[at], replacement)
    }

    fn put_back(&mut self, mut buffer: Vec<u8>) {
        if buffer.capacity() < RECV_SLOT_BYTES {
            return;
        }
        buffer.clear();
        if self.spare.len() < RECV_SLOTS {
            self.spare.push(buffer);
        }
    }

    fn address(&self, at: usize) -> Option<SocketAddr> {
        let storage = &self.names[at];
        match libc::c_int::from(storage.ss_family) {
            libc::AF_INET => {
                // SAFETY: the family says these bytes are a `sockaddr_in`.
                let address = unsafe { &*std::ptr::from_ref(storage).cast::<libc::sockaddr_in>() };
                Some(SocketAddr::new(
                    std::net::Ipv4Addr::from(address.sin_addr.s_addr.to_ne_bytes()).into(),
                    u16::from_be(address.sin_port),
                ))
            }
            libc::AF_INET6 => {
                // SAFETY: the family says these bytes are a `sockaddr_in6`.
                let address = unsafe { &*std::ptr::from_ref(storage).cast::<libc::sockaddr_in6>() };
                Some(SocketAddr::V6(std::net::SocketAddrV6::new(
                    std::net::Ipv6Addr::from(address.sin6_addr.s6_addr),
                    u16::from_be(address.sin6_port),
                    address.sin6_flowinfo,
                    address.sin6_scope_id,
                )))
            }
            _ => None,
        }
    }
}

fn valid_relay_address(address: SocketAddr) -> bool {
    let ip = address.ip();
    address.port() != 0 && !ip.is_unspecified() && !ip.is_multicast()
}

fn valid_direct_address(address: SocketAddr) -> bool {
    valid_relay_address(address)
        && !matches!(address.ip(), IpAddr::V6(ip) if ip.is_unicast_link_local())
}

fn ordered_pair(first: [u8; 32], second: [u8; 32]) -> [[u8; 32]; 2] {
    if first <= second {
        [first, second]
    } else {
        [second, first]
    }
}

fn new_txid() -> Option<[u8; 12]> {
    let mut txid = [0u8; 12];
    getrandom::fill(&mut txid).ok()?;
    Some(txid)
}

fn send_udp(
    socket4: &Arc<std::net::UdpSocket>,
    socket6: Option<&Arc<std::net::UdpSocket>>,
    destination: SocketAddr,
    packet: &[u8],
) -> bool {
    let socket = if destination.is_ipv4() {
        Some(socket4)
    } else {
        socket6
    };
    socket.is_some_and(|socket| socket.send_to(packet, destination).is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan_map(
        local: &KeyPair,
        candidate: (&KeyPair, &KeyPair),
        relay_false: (&KeyPair, &KeyPair),
        denied: (&KeyPair, &KeyPair),
    ) -> NetMap {
        let response = r#"{
            "Node": {
                "ID": 1,
                "Name": "self.tail.example.ts.net.",
                "Addresses": ["192.0.2.1/32"],
                "HomeDERP": 901,
                "Key": "__LOCAL__"
            },
            "Peers": [
                {
                    "ID": 2,
                    "Name": "candidate.tail.example.ts.net.",
                    "Addresses": ["192.0.2.2/32"],
                    "Endpoints": ["192.0.2.2:41641"],
                    "HomeDERP": 901,
                    "Key": "__CAND__",
                    "DiscoKey": "__CAND_DISCO__",
                    "Hostinfo": {"PeerRelay": true}
                },
                {
                    "ID": 3,
                    "Name": "target.tail.example.ts.net.",
                    "Addresses": ["192.0.2.3/32"],
                    "HomeDERP": 901,
                    "Key": "__RELAY_FALSE__",
                    "DiscoKey": "__RELAY_FALSE_DISCO__",
                    "Hostinfo": {"PeerRelay": false}
                },
                {
                    "ID": 4,
                    "Name": "denied.tail.example.ts.net.",
                    "Addresses": ["192.0.2.4/32"],
                    "HomeDERP": 901,
                    "Key": "__DENIED__",
                    "DiscoKey": "__DENIED_DISCO__",
                    "Hostinfo": {"PeerRelay": true}
                }
            ],
            "PacketFilter": [{
                "SrcIPs": ["192.0.2.2/32", "192.0.2.3/32"],
                "CapGrant": [{
                    "Dsts": ["192.0.2.1/32"],
                    "Caps": ["tailscale.com/cap/relay-target"]
                }]
            }],
            "DERPMap": {
                "Regions": {
                    "901": {
                        "RegionID": 901,
                        "RegionCode": "test",
                        "RegionName": "Test",
                        "Nodes": [{
                            "Name": "901a",
                            "HostName": "derp.example.com",
                            "DERPPort": 443
                        }]
                    }
                }
            }
        }"#
        .replace("__LOCAL__", &local.public_text("nodekey"))
        .replace("__CAND__", &candidate.0.public_text("nodekey"))
        .replace("__CAND_DISCO__", &candidate.1.public_text("discokey"))
        .replace("__RELAY_FALSE__", &relay_false.0.public_text("nodekey"))
        .replace(
            "__RELAY_FALSE_DISCO__",
            &relay_false.1.public_text("discokey"),
        )
        .replace("__DENIED__", &denied.0.public_text("nodekey"))
        .replace("__DENIED_DISCO__", &denied.1.public_text("discokey"));
        let mut map = NetMap::default();
        map.apply(&crate::json::parse(&response).unwrap()).unwrap();
        map
    }

    #[test]
    fn a_direct_datagram_moves_to_the_tunnel_in_its_receive_buffer() {
        let now = Instant::now();
        let endpoint: SocketAddr = "192.0.2.3:41641".parse().unwrap();
        let peer: SocketAddr = "192.0.2.4:41641".parse().unwrap();
        let shared = Arc::new(ClientShared {
            routes: Mutex::new(RouteState {
                relay: HashMap::new(),
                direct: HashMap::new(),
                activity: HashSet::new(),
            }),
            closed: AtomicBool::new(false),
        });
        let socket4 = Arc::new(std::net::UdpSocket::bind("127.0.0.1:0").unwrap());
        let (uplink, _up_rx) = mpsc::sync_channel(1);
        let (downlink, down_rx) = mpsc::sync_channel(1);
        let (_commands, commands) = mpsc::sync_channel(1);
        let mut manager = Manager {
            shared,
            socket4,
            socket6: None,
            uplink,
            downlink,
            commands,
            disco: KeyPair::from_private([5; 32]),
            node_key: [1; 32],
            base_endpoints: Vec::new(),
            stun_servers: Vec::new(),
            stun_pending: HashMap::new(),
            stun_mapped: Vec::new(),
            next_stun: now,
            targets: vec![TargetState::new(
                RelayTarget {
                    node_key: [2; 32],
                    disco_key: [3; 32],
                    endpoint,
                    direct: vec![peer],
                },
                now,
            )],
            candidates: Vec::new(),
            pending_alloc: HashMap::new(),
            inbound: HashMap::new(),
            next_allocation_generation: 1,
            next_handshake_generation: 1,
        };
        let mut packet = Vec::with_capacity(1024);
        packet.extend_from_slice(&[0x42; 100]);
        let base = packet.as_ptr();
        let capacity = packet.capacity();
        assert!(
            manager
                .handle_udp(peer, UdpInbound::owned(packet), now)
                .is_none()
        );
        let (delivered_to, delivered) = down_rx.recv().unwrap();
        assert_eq!(delivered_to, endpoint);
        assert_eq!(delivered.as_ptr(), base, "the receive slot is the delivery");
        assert_eq!(delivered.capacity(), capacity, "the slot does not grow");
        assert_eq!(delivered, vec![0x42; 100]);
    }

    #[test]
    fn plan_targets_derp_peers_and_only_authorized_relays_as_candidates() {
        let local = KeyPair::from_private([10; 32]);
        let candidate = KeyPair::from_private([11; 32]);
        let candidate_disco = KeyPair::from_private([12; 32]);
        let relay_false = KeyPair::from_private([13; 32]);
        let relay_false_disco = KeyPair::from_private([14; 32]);
        let denied = KeyPair::from_private([15; 32]);
        let denied_disco = KeyPair::from_private([16; 32]);
        let map = plan_map(
            &local,
            (&candidate, &candidate_disco),
            (&relay_false, &relay_false_disco),
            (&denied, &denied_disco),
        );
        let plan = plan(&map, local.public);
        assert_eq!(plan.targets.len(), 3);
        assert!(
            plan.targets
                .windows(2)
                .all(|pair| pair[0].node_key <= pair[1].node_key)
        );
        for (node, disco) in [
            (&candidate, &candidate_disco),
            (&relay_false, &relay_false_disco),
            (&denied, &denied_disco),
        ] {
            assert!(plan.targets.iter().any(|target| {
                target.node_key == node.public
                    && target.disco_key == disco.public
                    && target.endpoint == derp::relay_endpoint(&node.public)
            }));
        }
        let candidate_target = plan
            .targets
            .iter()
            .find(|target| target.node_key == candidate.public)
            .unwrap();
        assert_eq!(
            candidate_target.direct,
            vec!["192.0.2.2:41641".parse().unwrap()]
        );
        assert_eq!(
            plan.candidates,
            vec![RelayCandidate {
                node_key: candidate.public,
                disco_key: candidate_disco.public
            }]
        );
    }
}
