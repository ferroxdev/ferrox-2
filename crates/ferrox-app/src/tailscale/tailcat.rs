//! Tailcat: the userspace `WireGuard` tunnel over DERP without a control plane.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use hmac::{Hmac, KeyInit as _, Mac as _};
use sha2::Sha256;

use super::derp::{self, DerpMap, DerpNode, DerpRegion, RelayAction, RelayHook};
use super::keys::KeyPair;
use super::relay_client::{PeerRelayClient, RelayProbes, RelayTarget};
use crate::json::Json;
use crate::wg::{RelayLane, WireGuardOut};
use crate::wireguard::{DeviceConfig, PeerConfig};

const DEFAULT_MAP_URL: &str = "https://tailcat.dev/derpmap.json";
const MAP_MAX_SIZE: usize = 8 << 20;
const MEOW_TIMEOUT: Duration = Duration::from_secs(10);
const MEOW_INTERVAL: Duration = Duration::from_secs(1);
const MEOW_MAGIC: [u8; 4] = *b"meow";

fn strip(settings: &Json, key: &str) -> Option<String> {
    settings.get(key).and_then(Json::as_str).map(str::to_owned)
}

fn parse_key(value: &str, what: &str) -> Result<[u8; 32], String> {
    let bytes = ferrox_core::b64::decode(value.as_bytes())
        .ok_or_else(|| format!("tailcat: parse {what}: decode base64"))?;
    if bytes.len() != 32 {
        return Err(format!(
            "tailcat: parse {what}: unexpected key length: {}",
            bytes.len()
        ));
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&bytes);
    Ok(key)
}

fn optional_key(settings: &Json, key: &str, what: &str) -> Result<Option<[u8; 32]>, String> {
    match settings.get(key) {
        None | Some(Json::Null) => Ok(None),
        Some(Json::Str(text)) if text.is_empty() => Ok(None),
        Some(Json::Str(text)) => parse_key(text, what).map(Some),
        Some(_) => Err(format!("tailcat: parse {what}: not a string")),
    }
}

fn public_of(private: [u8; 32]) -> [u8; 32] {
    KeyPair::from_private(private).public
}

fn clamp(key: &mut [u8; 32]) {
    key[0] &= 0b1111_1000;
    key[31] = (key[31] & 0b0111_1111) | 0b0100_0000;
}

fn disco_private(private: [u8; 32]) -> [u8; 32] {
    const LABEL: &[u8] = b"github.com/tailscale/tailcat disco key v1";
    let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(&private) else {
        return [0u8; 32];
    };
    mac.update(LABEL);
    let mut key = [0u8; 32];
    key.copy_from_slice(&mac.finalize().into_bytes());
    clamp(&mut key);
    key
}

fn random_key() -> Result<[u8; 32], String> {
    let mut key = [0u8; 32];
    getrandom::fill(&mut key).map_err(|error| format!("tailcat: random key: {error}"))?;
    clamp(&mut key);
    Ok(key)
}

fn address_for(public: [u8; 32]) -> IpAddr {
    let mut bytes = [0u8; 16];
    bytes[..6].copy_from_slice(&[0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0]);
    bytes[6..16].copy_from_slice(&public[..10]);
    IpAddr::V6(Ipv6Addr::from(bytes))
}

fn conflict_key(settings: &Json, key: &str) -> Result<bool, String> {
    match settings.get(key) {
        None | Some(Json::Null) => Ok(false),
        Some(Json::Str(text)) => Ok(!text.is_empty()),
        Some(_) => Err(format!("tailcat: `{key}` is not a string")),
    }
}

fn parse_address(value: Option<&Json>, what: &str) -> Result<Option<IpAddr>, String> {
    let Some(value) = value else {
        return Ok(None);
    };
    if matches!(value, Json::Null) {
        return Ok(None);
    }
    let text = value
        .as_str()
        .ok_or_else(|| format!("tailcat: `{what}` is not a string"))?;
    if text.is_empty() || text.eq_ignore_ascii_case("none") {
        return Ok(None);
    }
    text.parse::<IpAddr>()
        .map(Some)
        .map_err(|_| format!("tailcat: `{what}` is not an IP address: {text}"))
}

#[allow(clippy::too_many_lines)]
fn parse_region(settings: &Json, mode: &str, fetch: bool) -> Result<(DerpMap, u32), String> {
    let servers = match settings.get("derp_servers") {
        None | Some(Json::Null) => Vec::new(),
        Some(Json::Arr(items)) => items.clone(),
        Some(_) => return Err("tailcat: `derp_servers` is not an array".to_owned()),
    };
    let region_id = match settings.get("derp_region") {
        None | Some(Json::Null) => 0u32,
        Some(value) => value
            .as_u32()
            .ok_or_else(|| "tailcat: `derp_region` is not an unsigned integer".to_owned())?,
    };
    if !servers.is_empty() && region_id != 0 {
        return Err("tailcat: `derp_region` conflicts with `derp_servers`".to_owned());
    }
    if !servers.is_empty() {
        if conflict_key(settings, "derp_map_url")? {
            return Err("tailcat: `derp_map_url` conflicts with `derp_servers`".to_owned());
        }
        if settings
            .get("http_client")
            .is_some_and(|value| !matches!(value, Json::Null))
        {
            return Err("tailcat: `http_client` conflicts with `derp_servers`".to_owned());
        }
        let mut nodes = Vec::new();
        for entry in servers {
            let server = match entry {
                Json::Str(host) if !host.is_empty() => {
                    Json::Obj(vec![("host".to_owned(), Json::Str(host.clone()))])
                }
                Json::Str(_) => return Err("tailcat: missing `host` in `derp_servers`".to_owned()),
                Json::Obj(_) => entry,
                _ => {
                    return Err(
                        "tailcat: `derp_servers` entry is not a string or object".to_owned()
                    );
                }
            };
            let host = strip(&server, "host").unwrap_or_default();
            if host.is_empty() {
                return Err("tailcat: missing `host` in `derp_servers`".to_owned());
            }
            let port = server
                .get("derp_port")
                .and_then(Json::as_u32)
                .map_or(443, |port| u16::try_from(port).unwrap_or(443));
            let port = if port == 0 { 443 } else { port };
            let stun = server
                .get("stun_port")
                .and_then(Json::as_u32)
                .and_then(|port| u16::try_from(port).ok())
                .filter(|port| *port != 0);
            let ipv4 = parse_address(server.get("ipv4"), "ipv4")?;
            let ipv6 = parse_address(server.get("ipv6"), "ipv6")?;
            nodes.push(DerpNode {
                name: host.clone(),
                region_id: 1,
                host_name: host,
                cert_name: strip(&server, "cert_name").unwrap_or_default(),
                ipv4: match ipv4 {
                    Some(IpAddr::V4(ip)) => Some(ip),
                    _ => None,
                },
                ipv6: match ipv6 {
                    Some(IpAddr::V6(ip)) => Some(ip),
                    _ => None,
                },
                port,
                stun_port: stun,
                stun_only: false,
                can_port_80: false,
            });
        }
        let region = DerpRegion {
            id: 1,
            code: "1".to_owned(),
            name: String::new(),
            nodes,
        };
        let mut map = DerpMap::default();
        map.regions.insert(1, region);
        return Ok((map, 1));
    }
    if region_id == 0 {
        return Err("tailcat: one of `derp_region` or `derp_servers` is required".to_owned());
    }
    if !fetch {
        return Ok((DerpMap::default(), region_id));
    }
    let url = strip(settings, "derp_map_url")
        .filter(|url| !url.is_empty())
        .unwrap_or_else(|| DEFAULT_MAP_URL.to_owned());
    let bytes = crate::geodata::fetch_remote_header(&url, "Tailcat-Mode", mode)?;
    if bytes.len() > MAP_MAX_SIZE {
        return Err(format!(
            "tailcat: DERP map from `{url}` exceeds {MAP_MAX_SIZE} bytes"
        ));
    }
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| format!("tailcat: DERP map from `{url}` is not utf-8"))?;
    let json = crate::json::parse_expanded(text, false)
        .map_err(|error| format!("tailcat: decode DERP map: {error}"))?;
    let map =
        DerpMap::parse(&json).map_err(|error| format!("tailcat: decode DERP map: {error}"))?;
    let Some(region) = map.regions.get(&region_id).cloned() else {
        return Err(format!(
            "tailcat: DERP region {region_id} not found in {url}"
        ));
    };
    if region.id != region_id {
        return Err(format!(
            "tailcat: DERP region {region_id} has mismatched region ID {} in {url}",
            region.id
        ));
    }
    if region.nodes.is_empty() {
        return Err(format!(
            "tailcat: DERP region {region_id} has no nodes in {url}"
        ));
    }
    let mut selected = DerpMap::default();
    selected.regions.insert(region_id, region);
    Ok((selected, region_id))
}

struct ClientHook {
    region: u32,
    server: [u8; 32],
    ping: Vec<u8>,
    last: Mutex<Option<Instant>>,
    ready: Arc<(Mutex<bool>, Condvar)>,
}

fn is_meow(packet: &[u8]) -> bool {
    packet.starts_with(&MEOW_MAGIC)
}

fn encode_ping(node: [u8; 32], disco: [u8; 32]) -> Vec<u8> {
    let mut packet = Vec::with_capacity(5 + 64);
    packet.extend_from_slice(&MEOW_MAGIC);
    packet.push(1);
    packet.extend_from_slice(&node);
    packet.extend_from_slice(&disco);
    packet
}

fn encode_pong(session: [u8; 16]) -> Vec<u8> {
    let mut packet = Vec::with_capacity(5 + 16);
    packet.extend_from_slice(&MEOW_MAGIC);
    packet.push(2);
    packet.extend_from_slice(&session);
    packet
}

impl RelayHook for ClientHook {
    fn incoming(&self, _region: u32, source: [u8; 32], packet: &[u8]) -> RelayAction {
        if !is_meow(packet) {
            return RelayAction::Deliver;
        }
        if packet.len() >= 5 + 16 && packet[4] == 2 && source == self.server {
            let (lock, cond) = &*self.ready;
            if let Ok(mut ready) = lock.lock()
                && !*ready
            {
                *ready = true;
                cond.notify_all();
            }
        }
        RelayAction::Drop
    }

    fn outgoing(&self, region: u32) -> Option<([u8; 32], Vec<u8>)> {
        if region != self.region {
            return None;
        }
        let mut last = self.last.lock().ok()?;
        if last.is_none_or(|at| at.elapsed() >= MEOW_INTERVAL) {
            *last = Some(Instant::now());
            return Some((self.server, self.ping.clone()));
        }
        None
    }
}

type OnMeow = Arc<dyn Fn([u8; 32], [u8; 32], bool) + Send + Sync>;

struct ServerHook {
    region: u32,
    users: HashSet<[u8; 32]>,
    known: Mutex<HashMap<[u8; 32], [u8; 32]>>,
    session: [u8; 16],
    on_meow: Option<OnMeow>,
}

impl RelayHook for ServerHook {
    fn incoming(&self, region: u32, source: [u8; 32], packet: &[u8]) -> RelayAction {
        if !is_meow(packet) {
            return RelayAction::Deliver;
        }
        if region != self.region || packet.len() < 5 + 64 || packet[4] != 1 {
            return RelayAction::Drop;
        }
        let mut node = [0u8; 32];
        node.copy_from_slice(&packet[5..37]);
        let mut disco = [0u8; 32];
        disco.copy_from_slice(&packet[37..69]);
        if node == [0u8; 32]
            || disco.iter().all(|byte| *byte == 0)
            || node != source
            || (!self.users.is_empty() && !self.users.contains(&node))
        {
            return RelayAction::Drop;
        }
        let (changed, fresh) = self.known.lock().map_or((false, false), |mut known| {
            let previous = known.insert(node, disco);
            (previous != Some(disco), previous.is_none())
        });
        if changed && let Some(on_meow) = &self.on_meow {
            on_meow(node, disco, fresh);
        }
        RelayAction::Reply(encode_pong(self.session))
    }
}

pub(crate) struct TailcatRuntime {
    wireguard: Arc<WireGuardOut>,
    ready: Option<Arc<(Mutex<bool>, Condvar)>>,
}

impl TailcatRuntime {
    fn wait_ready(&self) -> bool {
        let Some(ready) = &self.ready else {
            return true;
        };
        let (lock, cond) = &**ready;
        let Ok(mut done) = lock.lock() else {
            return false;
        };
        let deadline = Instant::now() + MEOW_TIMEOUT;
        while !*done {
            let Some(left) = deadline.checked_duration_since(Instant::now()) else {
                return false;
            };
            let Ok((next, timeout)) = cond.wait_timeout(done, left) else {
                return false;
            };
            done = next;
            if timeout.timed_out() && !*done {
                return false;
            }
        }
        true
    }

    pub(crate) fn serve_tcp(
        &self,
        client: crate::conn::Connection,
        asked: &crate::proxy::Destination,
        prefix: &[u8],
    ) {
        if !self.wait_ready() {
            eprintln!("tailcat: timed out waiting for the server");
            return;
        }
        self.wireguard
            .serve_tcp_resolving(client, asked, prefix, &resolve);
    }

    pub(crate) fn serve_udp(
        &self,
        relay: &std::net::UdpSocket,
        associate: Option<&crate::conn::Connection>,
        peer: Option<IpAddr>,
        stop: Option<&std::sync::atomic::AtomicBool>,
    ) {
        if !self.wait_ready() {
            eprintln!("tailcat: timed out waiting for the server");
            return;
        }
        self.wireguard
            .serve_udp_resolving(relay, associate, peer, stop, &resolve);
    }
}

fn resolve(host: &str, port: u16) -> Vec<SocketAddr> {
    use std::net::ToSocketAddrs as _;
    let mut out = Vec::new();
    if let Some(address) = crate::proxy::resolve_outbound(host, port)
        && !out.contains(&address)
    {
        out.push(address);
    }
    if let Ok(addresses) = (host, port).to_socket_addrs() {
        for address in addresses {
            if !out.contains(&address) {
                out.push(address);
            }
        }
    }
    out
}

struct Keys {
    private: [u8; 32],
    preshared: [u8; 32],
    server_public: Option<[u8; 32]>,
    server_disco: Option<[u8; 32]>,
    users: Vec<[u8; 32]>,
}

fn parse_users(settings: &Json) -> Result<Vec<[u8; 32]>, String> {
    let mut users = Vec::new();
    match settings.get("users") {
        None | Some(Json::Null) => {}
        Some(Json::Arr(items)) => {
            for (index, item) in items.iter().enumerate() {
                let public = item
                    .get("public_key")
                    .and_then(Json::as_str)
                    .ok_or_else(|| format!("tailcat: parse users[{index}].public_key: missing"))?;
                users.push(parse_key(public, &format!("users[{index}].public_key"))?);
            }
        }
        Some(_) => return Err("tailcat: `users` is not an array".to_owned()),
    }
    Ok(users)
}

fn parse_keys(settings: &Json, client: bool) -> Result<Keys, String> {
    let private = match optional_key(settings, "private_key", "private_key")? {
        Some(private) => private,
        None if client => random_key()?,
        None => return Err("tailcat: parse private_key: missing".to_owned()),
    };
    let preshared =
        optional_key(settings, "pre_shared_key", "pre_shared_key")?.unwrap_or([0u8; 32]);
    let server_public = if client {
        let value = settings
            .get("server_public_key")
            .and_then(Json::as_str)
            .ok_or_else(|| "tailcat: parse server_public_key: missing".to_owned())?;
        Some(parse_key(value, "server_public_key")?)
    } else {
        None
    };
    let server_disco = if client {
        let value = settings
            .get("server_disco_key")
            .and_then(Json::as_str)
            .ok_or_else(|| "tailcat: parse server_disco_key: missing".to_owned())?;
        Some(parse_key(value, "server_disco_key")?)
    } else {
        None
    };
    Ok(Keys {
        private,
        preshared,
        server_public,
        server_disco,
        users: parse_users(settings)?,
    })
}

pub(crate) fn start_client(settings: &Json) -> Result<Arc<TailcatRuntime>, String> {
    let keys = parse_keys(settings, true)?;
    let server = keys
        .server_public
        .ok_or_else(|| "tailcat: parse server_public_key: missing".to_owned())?;
    let (map, region) = parse_region(settings, "client", true)?;
    let own_public = public_of(keys.private);
    let server_address = address_for(server);
    let endpoint = derp::relay_endpoint(&server);
    let mut targets = HashMap::new();
    targets.insert(endpoint, (region, server));
    let keypair = KeyPair::from_private(keys.private);
    let disco = KeyPair::from_private(random_key()?);
    let ping = encode_ping(own_public, disco.public);
    let ready = Arc::new((Mutex::new(false), Condvar::new()));
    let hook = Arc::new(ClientHook {
        region,
        server,
        ping,
        last: Mutex::new(None),
        ready: Arc::clone(&ready),
    });
    let endpoints: HashSet<SocketAddr> = targets.keys().copied().collect();
    let (up_tx, up_rx) = std::sync::mpsc::sync_channel(derp::RELAY_DEPTH);
    let (down_tx, down_rx) = std::sync::mpsc::sync_channel(derp::RELAY_DEPTH);
    let direct = keys.server_disco.map(|server_disco| RelayTarget {
        node_key: server,
        disco_key: server_disco,
        endpoint,
        direct: Vec::new(),
    });
    let (client, relay_recycle) = direct.map_or((None, None), |target| {
        let probes = RelayProbes {
            local: derp::relay_probes(&map),
            stun: Vec::new(),
        };
        let (relay_recycle, relay_recycled) = std::sync::mpsc::channel();
        match PeerRelayClient::start(
            own_public,
            disco,
            vec![target],
            Vec::new(),
            &probes,
            up_tx.clone(),
            down_tx.clone(),
            relay_recycled,
        ) {
            Ok(client) => (Some(client), Some(relay_recycle)),
            Err(_) => (None, None),
        }
    });
    derp::spawn_relay(
        up_rx,
        &down_tx,
        targets,
        &map,
        &keypair,
        None,
        client.as_ref(),
        Some(hook),
    );
    let lane = RelayLane::new(up_tx, down_rx, endpoints, client, relay_recycle);
    let device = DeviceConfig {
        secret: keys.private,
        addresses: vec![address_for(own_public)],
        peers: vec![PeerConfig {
            public: server,
            preshared: keys.preshared,
            endpoint: Some(endpoint),
            endpoints: vec![endpoint],
            keepalive: 25,
            allowed: vec![
                (server_address, 128),
                (IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
            ],
        }],
        mtu: 1280,
        reserved: [0; 3],
        is_client: Some(true),
        no_kernel_tun: true,
        large_segments: false,
        dns: Vec::new(),
    };
    let wireguard =
        WireGuardOut::new_tailcat(device, None, Some(lane), None, None, None, None, None)?;
    Ok(Arc::new(TailcatRuntime {
        wireguard: Arc::new(wireguard),
        ready: Some(ready),
    }))
}

pub(crate) struct TailcatInbound {
    _runtime: Arc<TailcatRuntime>,
}

#[allow(clippy::too_many_lines)]
pub(crate) fn start_inbound(
    settings: &Json,
    outbound: Option<crate::proxy::Outbound>,
) -> Result<Arc<TailcatInbound>, String> {
    let keys = parse_keys(settings, false)?;
    let (map, region) = parse_region(settings, "server", true)?;
    let own_public = public_of(keys.private);
    let mut peers = Vec::new();
    let mut targets = HashMap::new();
    for user in &keys.users {
        let endpoint = derp::relay_endpoint(user);
        targets.insert(endpoint, (region, *user));
        peers.push(PeerConfig {
            public: *user,
            preshared: keys.preshared,
            endpoint: Some(endpoint),
            endpoints: vec![endpoint],
            keepalive: 0,
            allowed: vec![(address_for(*user), 128)],
        });
    }
    let keypair = KeyPair::from_private(keys.private);
    let mut session = [0u8; 16];
    getrandom::fill(&mut session).map_err(|error| format!("tailcat: random session: {error}"))?;
    let (up_tx, up_rx) = std::sync::mpsc::sync_channel(derp::RELAY_DEPTH);
    let (down_tx, down_rx) = std::sync::mpsc::sync_channel(derp::RELAY_DEPTH);
    let endpoint_set: HashSet<SocketAddr> = targets.keys().copied().collect();
    let probes = RelayProbes {
        local: derp::relay_probes(&map),
        stun: Vec::new(),
    };
    let (relay_recycle, relay_recycled) = std::sync::mpsc::channel();
    let client = PeerRelayClient::start(
        own_public,
        KeyPair::from_private(disco_private(keys.private)),
        Vec::new(),
        Vec::new(),
        &probes,
        up_tx.clone(),
        down_tx.clone(),
        relay_recycled,
    )
    .ok();
    let relay_recycle = client.as_ref().map(|_| relay_recycle);
    let relay_client = client.clone();
    let direct_client = client.clone();
    let lane = RelayLane::new(up_tx, down_rx, endpoint_set, client, relay_recycle);
    let endpoints = lane.endpoints_handle();
    let (peer_tx, peer_rx) = std::sync::mpsc::sync_channel(64);
    let directory = Arc::new(derp::RelayDirectory::new(targets));
    let preshared = keys.preshared;
    let on_meow: OnMeow = {
        let directory = Arc::clone(&directory);
        let endpoints = Arc::clone(&endpoints);
        Arc::new(move |node, disco, fresh| {
            let endpoint = derp::relay_endpoint(&node);
            if fresh {
                directory.add(endpoint, region, node);
                endpoints
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .insert(endpoint);
                let _ = peer_tx.try_send(PeerConfig {
                    public: node,
                    preshared,
                    endpoint: Some(endpoint),
                    endpoints: vec![endpoint],
                    keepalive: 0,
                    allowed: vec![(address_for(node), 128)],
                });
            }
            if let Some(client) = &direct_client {
                client.add_target(RelayTarget {
                    node_key: node,
                    disco_key: disco,
                    endpoint,
                    direct: Vec::new(),
                });
            }
        })
    };
    let user_set: HashSet<[u8; 32]> = keys.users.iter().copied().collect();
    let known = keys.users.iter().map(|node| (*node, [0u8; 32])).collect();
    let hook = Arc::new(ServerHook {
        region,
        known: Mutex::new(known),
        users: user_set,
        session,
        on_meow: Some(on_meow),
    });
    derp::spawn_relay_directory(
        up_rx,
        &down_tx,
        directory,
        BTreeSet::from([region]),
        &map,
        &keypair,
        None,
        relay_client.as_ref(),
        Some(hook),
    );
    let device = DeviceConfig {
        secret: keys.private,
        addresses: vec![address_for(own_public)],
        peers,
        mtu: 1280,
        reserved: [0; 3],
        is_client: Some(true),
        no_kernel_tun: true,
        large_segments: false,
        dns: Vec::new(),
    };
    let wireguard = WireGuardOut::new_tailcat(
        device,
        None,
        Some(lane),
        outbound,
        None,
        None,
        None,
        Some(peer_rx),
    )?;
    let runtime = Arc::new(TailcatRuntime {
        wireguard: Arc::new(wireguard),
        ready: None,
    });
    Ok(Arc::new(TailcatInbound { _runtime: runtime }))
}

pub(crate) fn refusal(settings: &Json, client: bool) -> Option<String> {
    let keys = match parse_keys(settings, client) {
        Ok(keys) => keys,
        Err(reason) => return Some(reason),
    };
    if client && keys.server_public.is_none() {
        return Some("tailcat: parse server_public_key: missing".to_owned());
    }
    parse_region(settings, if client { "client" } else { "server" }, false).err()
}

type InboundRegistry = Mutex<HashMap<String, Arc<TailcatInbound>>>;

fn inbounds() -> &'static InboundRegistry {
    static INBOUNDS: std::sync::OnceLock<InboundRegistry> = std::sync::OnceLock::new();
    INBOUNDS.get_or_init(|| Mutex::new(HashMap::new()))
}

pub(crate) fn register_inbound(tag: &str, inbound: Arc<TailcatInbound>) {
    if let Ok(mut entries) = inbounds().lock() {
        entries.insert(tag.to_owned(), inbound);
    }
}

pub(crate) fn inbound_public_keys(settings: &Json) -> Result<([u8; 32], Vec<[u8; 32]>), String> {
    let keys = parse_keys(settings, false)?;
    Ok((public_of(keys.private), keys.users))
}
