use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use blake2::Blake2sMac256;
use blake2::digest::{KeyInit, Mac};

use super::disco;
use super::keys::{self, KeyPair};
use super::netmap::NetMap;

const BIND_LIFETIME: Duration = Duration::from_secs(30);
const STEADY_STATE_LIFETIME: Duration = Duration::from_secs(300);
const MAC_ROTATION: Duration = Duration::from_secs(120);
pub(crate) const GENEVE_FIXED_LEN: usize = 8;
pub(crate) const GENEVE_PROTOCOL_DISCO: u16 = 0x7a11;
pub(crate) const GENEVE_PROTOCOL_WIREGUARD: u16 = 0x7a12;
const MIN_VNI: u32 = 1;
const MAX_VNI: u32 = 0x00ff_ffff;
const RELAY_CAPABILITY: &str = "tailscale.com/cap/relay";

struct MacSecrets {
    current: [u8; 32],
    previous: Option<[u8; 32]>,
    rotated_at: Instant,
}

struct EndpointState {
    closed: bool,
    in_progress: [u32; 2],
    bound: [Option<SocketAddr>; 2],
    last_seen: [Option<Instant>; 2],
}

impl EndpointState {
    fn is_bound(&self) -> bool {
        self.bound[0].is_some() && self.bound[1].is_some()
    }

    fn expire(
        &mut self,
        now: Instant,
        allocated_at: Instant,
        bind: Duration,
        steady: Duration,
    ) -> bool {
        if self.closed {
            return true;
        }
        let expired = if self.is_bound() {
            self.last_seen
                .iter()
                .any(|seen| seen.is_none_or(|seen| now.saturating_duration_since(seen) > steady))
        } else {
            now.saturating_duration_since(allocated_at) >= bind
        };
        if expired {
            self.closed = true;
        }
        expired
    }
}

struct Endpoint {
    pair: [[u8; 32]; 2],
    vni: u32,
    lamport_id: u64,
    allocated_at: Instant,
    state: Mutex<EndpointState>,
}

impl Endpoint {
    fn describe(
        &self,
        now: Instant,
        bind: Duration,
        steady: Duration,
    ) -> Option<(Duration, Duration)> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.expire(now, self.allocated_at, bind, steady) {
            return None;
        }
        let bind = if state.is_bound() {
            bind
        } else {
            bind.saturating_sub(now.saturating_duration_since(self.allocated_at))
        };
        Some((bind, steady))
    }
}

struct Tables {
    by_pair: HashMap<[[u8; 32]; 2], Arc<Endpoint>>,
    by_vni: HashMap<u32, Arc<Endpoint>>,
    next_vni: u32,
    lamport_id: u64,
}

struct RelayState {
    server: KeyPair,
    netmap: Arc<Mutex<NetMap>>,
    tables: Mutex<Tables>,
    mac: Mutex<Option<MacSecrets>>,
    socket4: Arc<UdpSocket>,
    socket6: Option<Arc<UdpSocket>>,
    addr_ports: Vec<SocketAddr>,
    closed: AtomicBool,
}

pub(crate) struct RelayServer {
    state: Arc<RelayState>,
}

impl Drop for RelayServer {
    fn drop(&mut self) {
        self.state.closed.store(true, Ordering::Release);
    }
}

pub(crate) fn bind_v4(port: u16) -> io::Result<UdpSocket> {
    UdpSocket::bind((Ipv4Addr::UNSPECIFIED, port))
}

pub(crate) fn bind_v6(port: u16) -> io::Result<UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_only_v6(true)?;
    socket.bind(&SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port).into())?;
    Ok(socket.into())
}

fn push_unique(addrs: &mut Vec<SocketAddr>, addr: SocketAddr) {
    if !addrs.contains(&addr) {
        addrs.push(addr);
    }
}

#[cfg(unix)]
fn interface_endpoints(port4: u16, port6: Option<u16>) -> Vec<SocketAddr> {
    let mut v4 = None;
    let mut v6 = None;
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: `getifaddrs` initializes `list` on success; `freeifaddrs` releases the list.
    if unsafe { libc::getifaddrs(std::ptr::addr_of_mut!(list)) } != 0 {
        return Vec::new();
    }
    let mut at = list;
    while !at.is_null() {
        // SAFETY: every node belongs to the list and stays alive until `freeifaddrs`.
        let ifa = unsafe { &*at };
        let flags = ifa.ifa_flags as u32;
        if flags & (libc::IFF_UP as u32) != 0
            && flags & (libc::IFF_LOOPBACK as u32) == 0
            && !ifa.ifa_addr.is_null()
        {
            // SAFETY: `ifa_addr` names a sockaddr whose family selects the layout below.
            let family = i32::from(unsafe { &*ifa.ifa_addr }.sa_family);
            if family == libc::AF_INET && v4.is_none() {
                // SAFETY: an AF_INET address is a `sockaddr_in`.
                let addr = unsafe { &*ifa.ifa_addr.cast::<libc::sockaddr_in>() };
                let ip = Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr));
                if !ip.is_unspecified() && !ip.is_multicast() && !ip.is_link_local() {
                    v4 = Some(SocketAddr::new(IpAddr::V4(ip), port4));
                }
            } else if family == libc::AF_INET6
                && v6.is_none()
                && let Some(port6) = port6
            {
                // SAFETY: an AF_INET6 address is a `sockaddr_in6`.
                let addr = unsafe { &*ifa.ifa_addr.cast::<libc::sockaddr_in6>() };
                let ip = Ipv6Addr::from(addr.sin6_addr.s6_addr);
                if !ip.is_unspecified() && !ip.is_multicast() && !ip.is_unicast_link_local() {
                    v6 = Some(SocketAddr::new(IpAddr::V6(ip), port6));
                }
            }
        }
        // SAFETY: `ifa_next` links each node of the list.
        at = unsafe { (*at).ifa_next };
    }
    // SAFETY: the list came from one successful `getifaddrs` and is freed exactly once.
    unsafe { libc::freeifaddrs(list) };
    let mut out = Vec::new();
    if let Some(v4) = v4 {
        out.push(v4);
    }
    if let Some(v6) = v6 {
        out.push(v6);
    }
    out
}

#[cfg(not(unix))]
fn interface_endpoints(_port4: u16, _port6: Option<u16>) -> Vec<SocketAddr> {
    Vec::new()
}

pub(crate) fn dynamic_endpoints(
    port4: u16,
    socket6: Option<&UdpSocket>,
    port6: u16,
    probes: &[SocketAddr],
) -> Vec<SocketAddr> {
    let mut out = interface_endpoints(port4, socket6.map(|_| port6));
    if !out.is_empty() {
        return out;
    }
    for probe in probes {
        let (bind_addr, port) = if probe.is_ipv4() {
            (SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0), port4)
        } else if socket6.is_some() {
            (SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0), port6)
        } else {
            continue;
        };
        let Ok(probe_socket) = UdpSocket::bind(bind_addr) else {
            continue;
        };
        if probe_socket.connect(probe).is_err() {
            continue;
        }
        let Ok(local) = probe_socket.local_addr() else {
            continue;
        };
        let ip = local.ip();
        if ip.is_unspecified()
            || ip.is_multicast()
            || ip.is_loopback()
            || matches!(ip, IpAddr::V6(ip) if ip.is_unicast_link_local())
        {
            continue;
        }
        push_unique(&mut out, SocketAddr::new(ip, port));
    }
    out
}

fn spawn_reader(state: Weak<RelayState>, socket: UdpSocket) -> io::Result<()> {
    socket.set_read_timeout(Some(Duration::from_millis(100)))?;
    std::thread::Builder::new()
        .name("ferrox-peer-relay".to_owned())
        .spawn(move || {
            let mut buffer = vec![0u8; 65_535];
            loop {
                let Some(state) = state.upgrade() else {
                    return;
                };
                if state.closed.load(Ordering::Acquire) {
                    return;
                }
                match socket.recv_from(&mut buffer) {
                    Ok((len, from)) => state.handle_datagram(from, &buffer[..len]),
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::Interrupted
                                | io::ErrorKind::WouldBlock
                                | io::ErrorKind::TimedOut
                        ) => {}
                    Err(_) => return,
                }
            }
        })
        .map(|_| ())
}

impl RelayServer {
    pub(crate) fn start(
        port: u16,
        static_endpoints: Vec<SocketAddr>,
        probes: &[SocketAddr],
        server_key: KeyPair,
        netmap: Arc<Mutex<NetMap>>,
    ) -> Result<Self, String> {
        let socket4 = bind_v4(port).map_err(|error| {
            format!("tailscale: cannot bind peer relay IPv4 UDP port {port}: {error}")
        })?;
        let port4 = socket4
            .local_addr()
            .map_err(|error| format!("tailscale: peer relay IPv4 port has no address: {error}"))?
            .port();
        let socket6 = match bind_v6(port) {
            Ok(socket) => Some(socket),
            Err(_) if port == 0 => None,
            Err(error) => {
                eprintln!("tailscale: peer relay IPv6 UDP port {port} unavailable: {error}");
                None
            }
        };
        let port6 = match &socket6 {
            Some(socket) => socket.local_addr().map_or(0, |address| address.port()),
            None => 0,
        };
        let dynamic = if static_endpoints.is_empty() {
            dynamic_endpoints(port4, socket6.as_ref(), port6, probes)
        } else {
            Vec::new()
        };
        let mut addr_ports = Vec::new();
        for endpoint in static_endpoints.into_iter().chain(dynamic) {
            push_unique(&mut addr_ports, endpoint);
        }
        if addr_ports.is_empty() {
            return Err("tailscale: peer relay has no advertised UDP endpoint".to_owned());
        }
        let reader4 = socket4
            .try_clone()
            .map_err(|error| format!("tailscale: cannot clone peer relay IPv4 socket: {error}"))?;
        let reader6 = match &socket6 {
            Some(socket) => Some(socket.try_clone().map_err(|error| {
                format!("tailscale: cannot clone peer relay IPv6 socket: {error}")
            })?),
            None => None,
        };
        let state = Arc::new(RelayState {
            server: server_key,
            netmap,
            tables: Mutex::new(Tables {
                by_pair: HashMap::new(),
                by_vni: HashMap::new(),
                next_vni: MIN_VNI,
                lamport_id: 0,
            }),
            mac: Mutex::new(None),
            socket4: Arc::new(socket4),
            socket6: socket6.map(Arc::new),
            addr_ports,
            closed: AtomicBool::new(false),
        });
        spawn_reader(Arc::downgrade(&state), reader4)
            .map_err(|error| format!("tailscale: cannot start peer relay IPv4 reader: {error}"))?;
        if let Some(reader6) = reader6 {
            spawn_reader(Arc::downgrade(&state), reader6).map_err(|error| {
                format!("tailscale: cannot start peer relay IPv6 reader: {error}")
            })?;
        }
        Ok(Self { state })
    }

    pub(crate) fn handle_derp(&self, node_key: [u8; 32], payload: &[u8]) -> Option<Vec<u8>> {
        let (sender, plaintext) = disco::open(self.state.server.private, payload)?;
        let (kind, body) = disco::decode_message(&plaintext)?;
        if kind != disco::ALLOCATE_REQUEST {
            return None;
        }
        let request = disco::parse_allocate_request(body)?;
        if request.clients[0] != sender && request.clients[1] != sender {
            return None;
        }
        if !self.state.authorize_pair(node_key, sender) {
            return None;
        }
        let endpoint = self
            .state
            .allocate(request.clients[0], request.clients[1])?;
        let response = disco::encode_allocate_response(request.generation, &endpoint);
        disco::seal(&self.state.server, sender, &response)
    }

    #[cfg(test)]
    fn allocate_endpoint(
        &self,
        first: [u8; 32],
        second: [u8; 32],
    ) -> Option<disco::UDPRelayEndpoint> {
        self.state.allocate(first, second)
    }
}

impl RelayState {
    fn route(&self, destination: SocketAddr, packet: &[u8]) {
        let socket = if destination.is_ipv4() {
            &self.socket4
        } else if let Some(socket) = &self.socket6 {
            socket
        } else {
            return;
        };
        let _ = socket.send_to(packet, destination);
    }

    fn authorize_pair(&self, node_key: [u8; 32], sender: [u8; 32]) -> bool {
        let Ok(map) = self.netmap.lock() else {
            return false;
        };
        let Some(this) = map.this.as_ref() else {
            return false;
        };
        let Some(peer) = map.peers.values().find(|peer| {
            peer.key
                .as_deref()
                .and_then(|key| keys::decode_public_text(key, "nodekey"))
                == Some(node_key)
        }) else {
            return false;
        };
        if peer.unsigned_peer_api_only {
            return false;
        }
        if peer
            .disco_key
            .as_deref()
            .and_then(|key| keys::decode_public_text(key, "discokey"))
            != Some(sender)
        {
            return false;
        }
        for peer_ip in &peer.addresses {
            for local_ip in &this.addresses {
                if peer_ip.is_ipv4() != local_ip.is_ipv4() {
                    continue;
                }
                if map
                    .peer_capabilities(*peer_ip, *local_ip)
                    .iter()
                    .any(|capability| capability == RELAY_CAPABILITY)
                {
                    return true;
                }
            }
        }
        false
    }

    fn remove_endpoint(&self, vni: u32, endpoint: &Arc<Endpoint>) {
        let mut tables = self
            .tables
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if tables
            .by_vni
            .get(&vni)
            .is_some_and(|current| Arc::ptr_eq(current, endpoint))
        {
            tables.by_vni.remove(&vni);
            tables.by_pair.remove(&endpoint.pair);
        }
    }

    fn allocate(&self, first: [u8; 32], second: [u8; 32]) -> Option<disco::UDPRelayEndpoint> {
        if !disco::valid_public(&first) || !disco::valid_public(&second) {
            return None;
        }
        if first == self.server.public || second == self.server.public {
            return None;
        }
        let pair = if first <= second {
            [first, second]
        } else {
            [second, first]
        };
        let now = Instant::now();
        let mut tables = self
            .tables
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(existing) = tables.by_pair.get(&pair).cloned() {
            if let Some((bind, steady)) =
                existing.describe(now, BIND_LIFETIME, STEADY_STATE_LIFETIME)
            {
                return Some(self.endpoint_info(&existing, bind, steady));
            }
            tables.by_pair.remove(&pair);
            tables.by_vni.remove(&existing.vni);
        }
        let vni = loop {
            let candidate = tables.next_vni;
            tables.next_vni = if candidate >= MAX_VNI {
                MIN_VNI
            } else {
                candidate + 1
            };
            if !tables.by_vni.contains_key(&candidate) {
                break candidate;
            }
        };
        tables.lamport_id = tables.lamport_id.wrapping_add(1);
        let endpoint = Arc::new(Endpoint {
            pair,
            vni,
            lamport_id: tables.lamport_id,
            allocated_at: now,
            state: Mutex::new(EndpointState {
                closed: false,
                in_progress: [0; 2],
                bound: [None; 2],
                last_seen: [None; 2],
            }),
        });
        tables.by_pair.insert(pair, Arc::clone(&endpoint));
        tables.by_vni.insert(vni, Arc::clone(&endpoint));
        Some(self.endpoint_info(&endpoint, BIND_LIFETIME, STEADY_STATE_LIFETIME))
    }

    fn endpoint_info(
        &self,
        endpoint: &Endpoint,
        bind_lifetime: Duration,
        steady_state_lifetime: Duration,
    ) -> disco::UDPRelayEndpoint {
        disco::UDPRelayEndpoint {
            server_disco: self.server.public,
            client_disco: endpoint.pair,
            lamport_id: endpoint.lamport_id,
            vni: endpoint.vni,
            bind_lifetime,
            steady_state_lifetime,
            addr_ports: self.addr_ports.clone(),
        }
    }

    fn mac_secrets(&self) -> ([u8; 32], Option<[u8; 32]>) {
        let now = Instant::now();
        let mut guard = self
            .mac
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let rotate = guard.as_ref().is_none_or(|secrets| {
            now.saturating_duration_since(secrets.rotated_at) >= MAC_ROTATION
        });
        if rotate {
            let mut current = [0u8; 32];
            if getrandom::fill(&mut current).is_err() {
                current = self.server.private;
            }
            let previous = guard.as_ref().map(|secrets| secrets.current);
            *guard = Some(MacSecrets {
                current,
                previous,
                rotated_at: now,
            });
        }
        let secrets = guard.as_ref().expect("initialized above");
        (secrets.current, secrets.previous)
    }

    fn handle_datagram(&self, from: SocketAddr, packet: &[u8]) {
        if packet.len() < GENEVE_FIXED_LEN {
            return;
        }
        let control = packet[1] & 0x80 != 0;
        let protocol = u16::from_be_bytes([packet[2], packet[3]]);
        let vni = u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]) >> 8;
        let endpoint = {
            let tables = self
                .tables
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            tables.by_vni.get(&vni).cloned()
        };
        let Some(endpoint) = endpoint else {
            return;
        };
        if control {
            if protocol != GENEVE_PROTOCOL_DISCO {
                return;
            }
            let reply = self.handle_control(&endpoint, from, &packet[GENEVE_FIXED_LEN..]);
            if let Some((destination, payload)) = reply {
                self.route(destination, &payload);
            }
        } else {
            self.handle_data(&endpoint, from, packet);
        }
    }

    fn handle_control(
        &self,
        endpoint: &Arc<Endpoint>,
        from: SocketAddr,
        sealed: &[u8],
    ) -> Option<(SocketAddr, Vec<u8>)> {
        let (sender, plaintext) = disco::open(self.server.private, sealed)?;
        let sender_index = if sender == endpoint.pair[0] {
            0
        } else if sender == endpoint.pair[1] {
            1
        } else {
            return None;
        };
        let other = 1 - sender_index;
        let (kind, body) = disco::decode_message(&plaintext)?;
        let common = disco::parse_bind_message(body)?;
        if common.vni != endpoint.vni || common.remote_key != endpoint.pair[other] {
            return None;
        }
        let now = Instant::now();
        let mut state = endpoint
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.expire(
            now,
            endpoint.allocated_at,
            BIND_LIFETIME,
            STEADY_STATE_LIFETIME,
        ) {
            drop(state);
            self.remove_endpoint(endpoint.vni, endpoint);
            return None;
        }
        match kind {
            disco::BIND => {
                if common.generation == 0 {
                    return None;
                }
                state.in_progress[sender_index] = common.generation;
                let mut challenge = disco::BindCommon {
                    vni: endpoint.vni,
                    generation: common.generation,
                    remote_key: endpoint.pair[other],
                    challenge: [0; 32],
                };
                let (secret, _) = self.mac_secrets();
                challenge.challenge = bind_mac(&secret, from, &challenge)?;
                let plaintext = disco::encode_bind_message(disco::CHALLENGE, &challenge);
                let sealed = disco::seal(&self.server, sender, &plaintext)?;
                let payload = encode_geneve(endpoint.vni, GENEVE_PROTOCOL_DISCO, true, &sealed);
                Some((from, payload))
            }
            disco::ANSWER => {
                if common.generation == 0 || state.in_progress[sender_index] != common.generation {
                    return None;
                }
                let (current, previous) = self.mac_secrets();
                let valid = bind_mac(&current, from, &common)
                    .is_some_and(|mac| constant_time_eq(&mac, &common.challenge))
                    || previous.is_some_and(|secret| {
                        bind_mac(&secret, from, &common)
                            .is_some_and(|mac| constant_time_eq(&mac, &common.challenge))
                    });
                if !valid {
                    return None;
                }
                state.bound[sender_index] = Some(from);
                state.last_seen[sender_index] = Some(now);
                state.in_progress[sender_index] = 0;
                None
            }
            _ => None,
        }
    }

    fn forward_target(&self, endpoint: &Arc<Endpoint>, from: SocketAddr) -> Option<SocketAddr> {
        let now = Instant::now();
        let mut state = endpoint
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.expire(
            now,
            endpoint.allocated_at,
            BIND_LIFETIME,
            STEADY_STATE_LIFETIME,
        ) {
            drop(state);
            self.remove_endpoint(endpoint.vni, endpoint);
            return None;
        }
        if !state.is_bound() {
            return None;
        }
        let index = if state.bound[0] == Some(from) {
            0
        } else if state.bound[1] == Some(from) {
            1
        } else {
            return None;
        };
        let other = 1 - index;
        state.last_seen[index] = Some(now);
        state.bound[other]
    }

    fn handle_data(&self, endpoint: &Arc<Endpoint>, from: SocketAddr, packet: &[u8]) {
        if let Some(destination) = self.forward_target(endpoint, from) {
            self.route(destination, packet);
        }
    }
}

pub(crate) fn encode_geneve(vni: u32, protocol: u16, control: bool, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(GENEVE_FIXED_LEN + payload.len());
    out.push(0);
    out.push(if control { 0x80 } else { 0 });
    out.extend_from_slice(&protocol.to_be_bytes());
    out.extend_from_slice(&(vni << 8).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn append_addr_port(out: &mut Vec<u8>, address: SocketAddr) {
    match address.ip() {
        IpAddr::V4(ip) => out.extend_from_slice(&ip.octets()),
        IpAddr::V6(ip) => out.extend_from_slice(&ip.octets()),
    }
    out.extend_from_slice(&address.port().to_le_bytes());
}

fn bind_mac(secret: &[u8; 32], source: SocketAddr, common: &disco::BindCommon) -> Option<[u8; 32]> {
    let mut input = Vec::with_capacity(4 + 4 + 32 + 18);
    input.extend_from_slice(&common.vni.to_be_bytes());
    input.extend_from_slice(&common.generation.to_be_bytes());
    input.extend_from_slice(&common.remote_key);
    append_addr_port(&mut input, source);
    let mut mac = Blake2sMac256::new_from_slice(secret).ok()?;
    mac.update(&input);
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(bytes.as_slice());
    Some(out)
}

fn constant_time_eq(first: &[u8; 32], second: &[u8; 32]) -> bool {
    let mut difference = 0u8;
    for (left, right) in first.iter().zip(second) {
        difference |= left ^ right;
    }
    difference == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::Json;

    fn key(seed: u8) -> KeyPair {
        let mut private = [0u8; 32];
        private[0] = seed;
        private[31] = seed.wrapping_mul(19);
        KeyPair::from_private(private)
    }

    fn server(static_endpoint: SocketAddr, map: Arc<Mutex<NetMap>>) -> RelayServer {
        RelayServer::start(0, vec![static_endpoint], &[], key(1), map).expect("starts")
    }

    #[test]
    fn allocate_is_stable_and_orders_the_client_keys() {
        let map = Arc::new(Mutex::new(NetMap::default()));
        let server = server("203.0.113.10:40000".parse().unwrap(), map);
        let first = key(10).public;
        let second = key(20).public;
        let alpha = server.allocate_endpoint(second, first).unwrap();
        assert_eq!(alpha.client_disco, [first, second]);
        assert_eq!(alpha.server_disco, key(1).public);
        assert_eq!(alpha.vni, 1);
        assert_eq!(alpha.lamport_id, 1);
        assert_eq!(alpha.bind_lifetime, BIND_LIFETIME);
        assert_eq!(alpha.steady_state_lifetime, STEADY_STATE_LIFETIME);
        assert_eq!(
            alpha.addr_ports,
            vec!["203.0.113.10:40000".parse().unwrap()]
        );
        let again = server.allocate_endpoint(first, second).unwrap();
        assert_eq!(again.client_disco, alpha.client_disco);
        assert_eq!(again.vni, alpha.vni);
        assert_eq!(again.lamport_id, alpha.lamport_id);
        assert!(again.bind_lifetime <= alpha.bind_lifetime);
        let third = key(30).public;
        let beta = server.allocate_endpoint(first, third).unwrap();
        assert_eq!(beta.vni, 2);
        assert_eq!(beta.lamport_id, 2);
        assert_ne!(beta.client_disco, alpha.client_disco);
        assert!(server.allocate_endpoint(first, key(1).public).is_none());
        assert!(server.allocate_endpoint(first, [0; 32]).is_none());
    }

    fn send_bind_answer(
        server: &RelayServer,
        endpoint: &disco::UDPRelayEndpoint,
        client: &KeyPair,
        other: &KeyPair,
        client_socket: SocketAddr,
        generation: u32,
    ) {
        let bind = disco::BindCommon {
            vni: endpoint.vni,
            generation,
            remote_key: other.public,
            challenge: [0; 32],
        };
        let sealed = disco::seal(
            client,
            endpoint.server_disco,
            &disco::encode_bind_message(disco::BIND, &bind),
        )
        .unwrap();
        let packet = encode_geneve(endpoint.vni, GENEVE_PROTOCOL_DISCO, true, &sealed);
        let challenge = server
            .state
            .handle_control_for_test(endpoint.vni, client_socket, &packet)
            .expect("challenge reply");
        assert_eq!(challenge.0, client_socket);
        let payload = &challenge.1[GENEVE_FIXED_LEN..];
        let (sender, opened) = disco::open(client.private, payload).unwrap();
        assert_eq!(sender, endpoint.server_disco);
        let (kind, body) = disco::decode_message(&opened).unwrap();
        assert_eq!(kind, disco::CHALLENGE);
        let challenge_common = disco::parse_bind_message(body).unwrap();
        assert_eq!(challenge_common.remote_key, other.public);
        assert_eq!(challenge_common.generation, generation);
        let answer = disco::BindCommon {
            challenge: challenge_common.challenge,
            ..challenge_common
        };
        let sealed = disco::seal(
            client,
            endpoint.server_disco,
            &disco::encode_bind_message(disco::ANSWER, &answer),
        )
        .unwrap();
        let packet = encode_geneve(endpoint.vni, GENEVE_PROTOCOL_DISCO, true, &sealed);
        assert!(
            server
                .state
                .handle_control_for_test(endpoint.vni, client_socket, &packet)
                .is_none()
        );
    }

    impl RelayState {
        fn handle_control_for_test(
            &self,
            vni: u32,
            from: SocketAddr,
            packet: &[u8],
        ) -> Option<(SocketAddr, Vec<u8>)> {
            let endpoint = {
                let tables = self.tables.lock().unwrap();
                tables.by_vni.get(&vni).cloned()?
            };
            self.handle_control(&endpoint, from, &packet[GENEVE_FIXED_LEN..])
        }
    }

    #[test]
    fn bind_handshake_and_authenticated_forwarding() {
        let map = Arc::new(Mutex::new(NetMap::default()));
        let server = server("203.0.113.10:40000".parse().unwrap(), map);
        let client_a = key(11);
        let client_b = key(12);
        let endpoint = server
            .allocate_endpoint(client_a.public, client_b.public)
            .unwrap();
        let socket_a: SocketAddr = "198.51.100.1:5001".parse().unwrap();
        let socket_b: SocketAddr = "198.51.100.2:5002".parse().unwrap();
        send_bind_answer(&server, &endpoint, &client_a, &client_b, socket_a, 7);
        send_bind_answer(&server, &endpoint, &client_b, &client_a, socket_b, 8);
        let endpoint_arc = {
            let tables = server.state.tables.lock().unwrap();
            tables.by_vni[&endpoint.vni].clone()
        };
        assert_eq!(
            server.state.forward_target(&endpoint_arc, socket_a),
            Some(socket_b)
        );
        assert_eq!(
            server.state.forward_target(&endpoint_arc, socket_b),
            Some(socket_a)
        );
        assert!(
            server
                .state
                .forward_target(&endpoint_arc, "198.51.100.9:9".parse().unwrap())
                .is_none()
        );
        assert!(!endpoint_arc.state.lock().unwrap().closed);
    }

    fn relay_map(this: &KeyPair, peer: &KeyPair, peer_disco: &KeyPair, grant: bool) -> NetMap {
        let filter = if grant {
            r#", "PacketFilter": [{
                "SrcIPs": ["192.0.2.2/32"], "SrcBits": [32],
                "CapGrant": [{
                    "Dsts": ["192.0.2.1/32"],
                    "CapMap": {"tailscale.com/cap/relay": null}
                }]
            }]"#
        } else {
            ""
        };
        let text = format!(
            r#"{{
                "Node": {{
                    "ID": 1, "Name": "relay.tail.example.ts.net.",
                    "Addresses": ["192.0.2.1/32"],
                    "Key": "{}", "DiscoKey": "{}"
                }},
                "Peers": [{{
                    "ID": 2, "Name": "client.tail.example.ts.net.",
                    "Addresses": ["192.0.2.2/32"],
                    "Key": "{}", "DiscoKey": "{}"
                }}]{}
            }}"#,
            this.public_text("nodekey"),
            this.public_text("discokey"),
            peer.public_text("nodekey"),
            peer_disco.public_text("discokey"),
            filter,
        );
        let value: Json = crate::json::parse(&text).expect("valid map");
        let mut map = NetMap::default();
        map.apply(&value).expect("applies map");
        map
    }

    #[test]
    fn allocation_over_derp_requires_the_relay_capability() {
        let relay_key = key(1);
        let peer = key(2);
        let peer_disco = key(3);
        let map = Arc::new(Mutex::new(relay_map(&relay_key, &peer, &peer_disco, false)));
        let server = server("203.0.113.10:40000".parse().unwrap(), Arc::clone(&map));
        let other = key(4);
        let request = disco::AllocateRequest {
            clients: [peer_disco.public, other.public],
            generation: 55,
        };
        let request_plain = disco::encode_allocate_request(&request);
        let request_packet = disco::seal(&peer_disco, relay_key.public, &request_plain).unwrap();
        assert!(server.handle_derp(peer.public, &request_packet).is_none());
        *map.lock().unwrap() = relay_map(&relay_key, &peer, &peer_disco, true);
        let response_packet = server.handle_derp(peer.public, &request_packet).unwrap();
        let (sender, response_plain) = disco::open(peer_disco.private, &response_packet).unwrap();
        assert_eq!(sender, relay_key.public);
        let (kind, body) = disco::decode_message(&response_plain).unwrap();
        assert_eq!(kind, disco::ALLOCATE_RESPONSE);
        let (generation, endpoint) = disco::parse_allocate_response(body).unwrap();
        assert_eq!(generation, 55);
        let mut expected_clients = request.clients;
        expected_clients.sort_unstable();
        assert_eq!(endpoint.client_disco, expected_clients);
        assert_eq!(endpoint.server_disco, relay_key.public);
        let wrong_key = key(5);
        let forged = disco::seal(&wrong_key, relay_key.public, &request_plain).unwrap();
        assert!(server.handle_derp(peer.public, &forged).is_none());
    }

    #[test]
    fn bind_mac_uses_little_endian_ports_and_variable_address_widths() {
        let common = disco::BindCommon {
            vni: 42,
            generation: 9,
            remote_key: [7; 32],
            challenge: [0; 32],
        };
        let mut input = Vec::new();
        input.extend_from_slice(&common.vni.to_be_bytes());
        input.extend_from_slice(&common.generation.to_be_bytes());
        input.extend_from_slice(&common.remote_key);
        input.extend_from_slice(&[198, 51, 100, 4]);
        input.extend_from_slice(&0x4321u16.to_le_bytes());
        let mut mac = Blake2sMac256::new_from_slice(&[3; 32]).unwrap();
        mac.update(&input);
        let bytes = mac.finalize().into_bytes();
        let mut expected = [0u8; 32];
        expected.copy_from_slice(bytes.as_slice());
        let parsed = "198.51.100.4:17185".parse().unwrap();
        assert_eq!(bind_mac(&[3; 32], parsed, &common).unwrap(), expected);
        let mut v6_input = Vec::new();
        v6_input.extend_from_slice(&common.vni.to_be_bytes());
        v6_input.extend_from_slice(&common.generation.to_be_bytes());
        v6_input.extend_from_slice(&common.remote_key);
        v6_input.extend_from_slice(&"2001:db8::5".parse::<Ipv6Addr>().unwrap().octets());
        v6_input.extend_from_slice(&0x4321u16.to_le_bytes());
        let mut v6_mac = Blake2sMac256::new_from_slice(&[3; 32]).unwrap();
        v6_mac.update(&v6_input);
        let bytes = v6_mac.finalize().into_bytes();
        let mut expected_v6 = [0u8; 32];
        expected_v6.copy_from_slice(bytes.as_slice());
        assert_eq!(
            bind_mac(&[3; 32], "[2001:db8::5]:17185".parse().unwrap(), &common).unwrap(),
            expected_v6
        );
    }
}
