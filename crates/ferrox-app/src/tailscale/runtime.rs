use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use crate::conn::Connection;
use crate::json::{self, Json};
use crate::proxy::Destination;
use crate::wg::{RelayLane, WireGuardOut};
use crate::wireguard::{DeviceConfig, PeerConfig};

use super::control::{self, Control};
use super::derp::{self, DerpMap};
use super::keys::{self, KeyState};
use super::netmap::{NetMap, NetNode};
use super::taildrop::{self, PEERAPI_PORT, PeerApiTap, TaildropError, TaildropManager};
use super::{DnsLookup, TailscaleConfig};

const DEFAULT_CONTROL_URL: &str = "https://controlplane.tailscale.com";
const VERSION: u16 = 130;
const IPN_VERSION: &str = "1.90.0";
const ON_DEMAND_IDLE: Duration = Duration::from_secs(30);

pub(crate) struct Activity<'a> {
    runtime: &'a Runtime,
}

impl Drop for Activity<'_> {
    fn drop(&mut self) {
        let mut lifecycle = self
            .runtime
            .lifecycle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        lifecycle.last_activity = Instant::now();
        lifecycle.active = lifecycle.active.saturating_sub(1);
    }
}

struct Lifecycle {
    started: bool,
    active: usize,
    last_activity: Instant,
}

pub(crate) struct Runtime {
    config: TailscaleConfig,
    keys: KeyState,
    state: Arc<Mutex<NetMap>>,
    taildrop: Arc<TaildropManager>,
    dataplane: Mutex<Option<Arc<WireGuardOut>>>,
    relay_map: Mutex<DerpMap>,
    relay_targets: Mutex<HashMap<SocketAddr, (u32, [u8; 32])>>,
    inbound: Mutex<Option<crate::proxy::Outbound>>,
    stop: AtomicBool,
    suspend: AtomicBool,
    lifecycle: Mutex<Lifecycle>,
    wake: Condvar,
    auth_url: Mutex<Option<String>>,
    last_warn: Mutex<Option<String>>,
}

fn hostname(config: &TailscaleConfig) -> String {
    if let Some(hostname) = &config.hostname {
        return hostname.clone();
    }
    for key in ["HOSTNAME", "COMPUTERNAME"] {
        if let Ok(value) = std::env::var(key) {
            let value = value.trim();
            if !value.is_empty() {
                return value.to_owned();
            }
        }
    }
    "ferrox".to_owned()
}

fn push_key(out: &mut String, first: &mut bool, key: &str) {
    if !*first {
        out.push(',');
    }
    *first = false;
    json::write_string(key, out);
    out.push(':');
}

fn push_str(out: &mut String, first: &mut bool, key: &str, value: &str) {
    push_key(out, first, key);
    json::write_string(value, out);
}

fn push_raw(out: &mut String, first: &mut bool, key: &str, value: &str) {
    push_key(out, first, key);
    out.push_str(value);
}

fn push_strings(out: &mut String, first: &mut bool, key: &str, values: &[String]) {
    push_key(out, first, key);
    out.push('[');
    for (at, value) in values.iter().enumerate() {
        if at > 0 {
            out.push(',');
        }
        json::write_string(value, out);
    }
    out.push(']');
}

fn routable_ips(config: &TailscaleConfig) -> Vec<String> {
    let mut routes = config.advertise_routes.clone();
    if config.advertise_exit_node {
        for prefix in ["0.0.0.0/0", "::/0"] {
            if !routes.iter().any(|route| route == prefix) {
                routes.push(prefix.to_owned());
            }
        }
    }
    routes
}

fn exit_node_id(config: &TailscaleConfig, map: Option<&NetMap>) -> Option<String> {
    let selector = config.exit_node.as_deref()?.trim();
    if selector.is_empty() {
        return None;
    }
    if let Some(map) = map
        && let Some(peer) = map
            .peers
            .values()
            .find(|peer| peer.exit_node_option && peer_selected(peer, selector, &map.domain))
    {
        if !peer.stable_id.is_empty() {
            return Some(peer.stable_id.clone());
        }
        if peer.id != 0 {
            return Some(peer.id.to_string());
        }
    }
    selector.parse::<i64>().ok().map(|_| selector.to_owned())
}

fn host_info(config: &TailscaleConfig, map: Option<&NetMap>) -> String {
    let mut out = String::from("{");
    let mut first = true;
    push_str(&mut out, &mut first, "OS", std::env::consts::OS);
    push_str(&mut out, &mut first, "Hostname", &hostname(config));
    push_str(&mut out, &mut first, "App", "ferrox");
    push_str(&mut out, &mut first, "IPNVersion", IPN_VERSION);
    push_raw(&mut out, &mut first, "Userspace", "true");
    if !config.advertise_tags.is_empty() {
        push_strings(&mut out, &mut first, "RequestTags", &config.advertise_tags);
    }
    let routes = routable_ips(config);
    if !routes.is_empty() {
        push_strings(&mut out, &mut first, "RoutableIPs", &routes);
    }
    if let Some(exit) = exit_node_id(config, map) {
        push_str(&mut out, &mut first, "ExitNodeID", &exit);
    }
    push_raw(
        &mut out,
        &mut first,
        "Services",
        &format!(
            r#"[{{"Proto":"peerapi4","Port":{PEERAPI_PORT}}},{{"Proto":"peerapi6","Port":{PEERAPI_PORT}}}]"#
        ),
    );
    out.push('}');
    out
}

fn register_body(config: &TailscaleConfig, keys: &KeyState, followup: Option<&str>) -> String {
    let mut out = String::from("{");
    let mut first = true;
    push_key(&mut out, &mut first, "Version");
    out.push_str(&VERSION.to_string());
    push_str(
        &mut out,
        &mut first,
        "NodeKey",
        &keys.node.public_text("nodekey"),
    );
    push_str(
        &mut out,
        &mut first,
        "NLKey",
        &keys.network_lock.public_text("nlpub"),
    );
    if let Some(auth_key) = &config.auth_key {
        let mut auth = String::from("{");
        let mut auth_first = true;
        push_str(&mut auth, &mut auth_first, "AuthKey", auth_key);
        auth.push('}');
        push_raw(&mut out, &mut first, "Auth", &auth);
    }
    if let Some(followup) = followup {
        push_str(&mut out, &mut first, "Followup", followup);
    }
    push_raw(&mut out, &mut first, "Hostinfo", &host_info(config, None));
    if config.ephemeral {
        push_raw(&mut out, &mut first, "Ephemeral", "true");
    }
    out.push('}');
    out
}

fn map_body(config: &TailscaleConfig, keys: &KeyState, map: &NetMap) -> String {
    let mut out = String::from("{");
    let mut first = true;
    push_key(&mut out, &mut first, "Version");
    out.push_str(&VERSION.to_string());
    push_raw(&mut out, &mut first, "KeepAlive", "true");
    push_str(
        &mut out,
        &mut first,
        "NodeKey",
        &keys.node.public_text("nodekey"),
    );
    push_str(
        &mut out,
        &mut first,
        "DiscoKey",
        &keys.disco.public_text("discokey"),
    );
    push_raw(&mut out, &mut first, "Stream", "true");
    push_raw(&mut out, &mut first, "OmitPeers", "false");
    push_raw(
        &mut out,
        &mut first,
        "HostInfo",
        &host_info(config, Some(map)),
    );
    if !map.session_handle.is_empty() {
        push_str(
            &mut out,
            &mut first,
            "MapSessionHandle",
            &map.session_handle,
        );
        if map.seq > 0 {
            push_key(&mut out, &mut first, "MapSessionSeq");
            out.push_str(&map.seq.to_string());
        }
    }
    out.push('}');
    out
}

fn add_prefix(prefixes: &mut Vec<(IpAddr, u8)>, address: IpAddr, bits: u8) {
    if !prefixes
        .iter()
        .any(|(have, have_bits)| *have == address && *have_bits == bits)
    {
        prefixes.push((address, bits));
    }
}

fn peer_selected(peer: &NetNode, selector: &str, domain: &str) -> bool {
    let selector = selector.trim().trim_end_matches('.');
    if selector.is_empty() {
        return false;
    }
    if !peer.stable_id.is_empty() && peer.stable_id == selector {
        return true;
    }
    if let Ok(id) = selector.parse::<i64>()
        && peer.id == id
    {
        return true;
    }
    if let Ok(ip) = selector.parse::<IpAddr>()
        && peer.addresses.contains(&ip)
    {
        return true;
    }
    let wanted = selector.to_ascii_lowercase();
    if peer.name == wanted {
        return true;
    }
    if peer.hostname.eq_ignore_ascii_case(&wanted) {
        return true;
    }
    if peer.name.split('.').next() == Some(wanted.as_str()) {
        return true;
    }
    if !domain.is_empty() {
        let suffix = format!(".{domain}");
        if peer
            .name
            .strip_suffix(&suffix)
            .is_some_and(|label| label.eq_ignore_ascii_case(&wanted))
        {
            return true;
        }
    }
    false
}

struct RelaySetup {
    targets: HashMap<SocketAddr, (u32, [u8; 32])>,
    endpoints: HashSet<SocketAddr>,
}

#[cfg(test)]
fn device_config(config: &TailscaleConfig, keys: &KeyState, map: &NetMap) -> Option<DeviceConfig> {
    device_plan(config, keys, map).map(|(device, _)| device)
}

fn device_plan(
    config: &TailscaleConfig,
    keys: &KeyState,
    map: &NetMap,
) -> Option<(DeviceConfig, RelaySetup)> {
    let this = map.this.as_ref()?;
    if this.addresses.is_empty() {
        return None;
    }
    let exit_selector = config.exit_node.as_deref();
    let mut map_peers: Vec<&NetNode> = map.peers.values().collect();
    map_peers.sort_by_key(|peer| peer.id);
    let mut peers = Vec::new();
    let mut setup = RelaySetup {
        targets: HashMap::new(),
        endpoints: HashSet::new(),
    };
    for peer in map_peers {
        let Some(key) = peer.key.as_deref() else {
            continue;
        };
        let Some(public) = keys::decode_public_text(key, "nodekey") else {
            continue;
        };
        if public == keys.node.public {
            continue;
        }
        let mut endpoints = peer.endpoints.clone();
        let region = if peer.home_derp == 0 {
            this.home_derp
        } else {
            peer.home_derp
        };
        if map.derp_map.node(region).is_some() {
            let relay = derp::relay_endpoint(&public);
            if !endpoints.contains(&relay) {
                endpoints.push(relay);
            }
            setup.endpoints.insert(relay);
            setup.targets.insert(relay, (region, public));
        }
        if endpoints.is_empty() {
            continue;
        }
        let selected_exit = peer.exit_node_option
            && exit_selector.is_some_and(|selector| peer_selected(peer, selector, &map.domain));
        let mut allowed = Vec::new();
        for address in &peer.addresses {
            let bits = if address.is_ipv4() { 32 } else { 128 };
            add_prefix(&mut allowed, *address, bits);
        }
        if config.accept_routes || selected_exit {
            for prefix in &peer.allowed_ips {
                add_prefix(&mut allowed, prefix.addr, prefix.bits);
            }
        }
        if selected_exit {
            add_prefix(&mut allowed, IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
            add_prefix(&mut allowed, IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0);
        }
        if allowed.is_empty() {
            continue;
        }
        peers.push(PeerConfig {
            public,
            preshared: [0u8; 32],
            endpoint: endpoints.first().copied(),
            endpoints,
            keepalive: if selected_exit { 25 } else { 0 },
            allowed,
        });
    }
    if peers.is_empty() {
        return None;
    }
    let device = DeviceConfig {
        secret: keys.node.private,
        addresses: this.addresses.clone(),
        peers,
        mtu: config
            .system_interface_mtu
            .filter(|mtu| *mtu != 0)
            .map_or(1280, |mtu| mtu as usize),
        reserved: [0; 3],
        is_client: Some(true),
        no_kernel_tun: true,
        large_segments: false,
        dns: Vec::new(),
    };
    Some((device, setup))
}

impl Runtime {
    pub(crate) fn new(config: TailscaleConfig, keys: KeyState) -> Self {
        let taildrop = TaildropManager::new(
            config.taildrop_directory.clone(),
            config.taildrop_disabled != Some(true),
        );
        Self {
            config,
            keys,
            state: Arc::new(Mutex::new(NetMap::default())),
            taildrop,
            dataplane: Mutex::new(None),
            relay_map: Mutex::new(DerpMap::default()),
            relay_targets: Mutex::new(HashMap::new()),
            inbound: Mutex::new(None),
            stop: AtomicBool::new(false),
            suspend: AtomicBool::new(false),
            lifecycle: Mutex::new(Lifecycle {
                started: false,
                active: 0,
                last_activity: Instant::now(),
            }),
            wake: Condvar::new(),
            auth_url: Mutex::new(None),
            last_warn: Mutex::new(None),
        }
    }

    pub(crate) fn start(self: &Arc<Self>) {
        let mut lifecycle = self
            .lifecycle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.stop.load(Ordering::Acquire) {
            return;
        }
        self.suspend.store(false, Ordering::Release);
        self.wake.notify_all();
        if lifecycle.started {
            return;
        }
        lifecycle.started = true;
        drop(lifecycle);
        let runtime = Arc::clone(self);
        if std::thread::Builder::new()
            .name("ferrox-tailscale".to_owned())
            .spawn(move || runtime.run())
            .is_err()
        {
            self.lifecycle
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .started = false;
            eprintln!("tailscale: cannot start the control loop");
        }
    }

    pub(crate) fn stop(&self) {
        let _lifecycle = self
            .lifecycle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.stop.store(true, Ordering::Release);
        self.suspend.store(true, Ordering::Release);
        self.wake.notify_all();
    }

    pub(crate) fn begin_activity(&self) -> Activity<'_> {
        let mut lifecycle = self
            .lifecycle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        lifecycle.active += 1;
        lifecycle.last_activity = Instant::now();
        if !self.stop.load(Ordering::Relaxed) && self.suspend.swap(false, Ordering::AcqRel) {
            self.wake.notify_all();
        }
        drop(lifecycle);
        Activity { runtime: self }
    }

    fn idle_expired(&self) -> bool {
        let lifecycle = self
            .lifecycle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.stop.load(Ordering::Relaxed)
            || lifecycle.active != 0
            || lifecycle.last_activity.elapsed() < ON_DEMAND_IDLE
        {
            return false;
        }
        self.suspend.store(true, Ordering::Release);
        self.wake.notify_all();
        true
    }

    fn clear_dataplane(&self) {
        *self
            .dataplane
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        *self
            .relay_map
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = DerpMap::default();
        self.relay_targets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }

    fn warn(&self, message: &str) {
        let mut last = self
            .last_warn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if last.as_deref() != Some(message) {
            eprintln!("tailscale: {message}");
            *last = Some(message.to_owned());
        }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, NetMap> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(crate) fn dataplane(&self) -> Option<Arc<WireGuardOut>> {
        self.dataplane
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub(crate) fn wait_dataplane(&self, timeout: Duration) -> Option<Arc<WireGuardOut>> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(plane) = self.dataplane() {
                return Some(plane);
            }
            if self.stop.load(Ordering::Relaxed) || Instant::now() >= deadline {
                return None;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn wait_state(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            if self.state().this.is_some() {
                return true;
            }
            if self.stop.load(Ordering::Relaxed) || Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn sync_dataplane(&self) {
        let (device, setup, derp_map, addresses) = {
            let map = self.state();
            let Some((device, setup)) = device_plan(&self.config, &self.keys, &map) else {
                drop(map);
                self.clear_dataplane();
                return;
            };
            let addresses = map
                .this
                .as_ref()
                .map_or_default(|node| node.addresses.clone());
            (device, setup, map.derp_map.clone(), addresses)
        };
        let inbound = self
            .inbound
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
            .map(|out| crate::proxy::route_with_local_rewrites(&out, addresses));
        let want_inbound = inbound.is_some();
        let mut slot = self
            .dataplane
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let same_relay = *self
            .relay_targets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            == setup.targets
            && (setup.targets.is_empty()
                || *self
                    .relay_map
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    == derp_map);
        if slot.as_ref().is_some_and(|current| {
            current.matches_config(&device) && current.has_inbound() == want_inbound
        }) && same_relay
        {
            return;
        }
        let tap: Arc<dyn crate::wg_stack::ServerTap> = Arc::new(PeerApiTap::new(
            Arc::clone(&self.state),
            Arc::clone(&self.taildrop),
        ));
        let built = if setup.endpoints.is_empty() {
            WireGuardOut::new_tailscale(
                device,
                self.config.listen_port,
                None,
                inbound,
                self.config.udp_timeout,
                Some(tap),
            )
        } else {
            let (up_tx, up_rx) = mpsc::sync_channel(256);
            let (down_tx, down_rx) = mpsc::sync_channel(256);
            derp::spawn_relay(
                up_rx,
                &down_tx,
                setup.targets.clone(),
                &derp_map,
                &self.keys.node,
            );
            let lane = RelayLane::new(up_tx, down_rx, setup.endpoints);
            WireGuardOut::new_tailscale(
                device,
                self.config.listen_port,
                Some(lane),
                inbound,
                self.config.udp_timeout,
                Some(tap),
            )
        };
        match built {
            Ok(wireguard) => {
                *slot = Some(Arc::new(wireguard));
                *self
                    .relay_map
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = derp_map;
                *self
                    .relay_targets
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = setup.targets;
            }
            Err(error) => {
                eprintln!("tailscale: cannot start the userspace WireGuard stack: {error}");
            }
        }
    }

    pub(crate) fn install_inbound(&self, outbound: crate::proxy::Outbound) {
        *self
            .inbound
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(outbound);
        self.sync_dataplane();
    }

    pub(crate) fn send_taildrop_file(
        &self,
        peer_stable_id: &str,
        file_name: &str,
        size: i64,
        content: &mut dyn io::Read,
        progress: &mut dyn FnMut(i64),
    ) -> Result<(), TaildropError> {
        let _activity = self.begin_activity();
        if !self.taildrop.enabled() {
            return Err(TaildropError::Unavailable);
        }
        if !self.wait_state(Duration::from_secs(5)) {
            return Err(TaildropError::Other(
                "taildrop: not connected to the tailnet".to_owned(),
            ));
        }
        let target = {
            let map = self.state();
            taildrop::sender_target(&map, peer_stable_id, file_name)?
        };
        let Some(plane) = self.wait_dataplane(Duration::from_secs(5)) else {
            return Err(TaildropError::Other(
                "taildrop: not connected to the tailnet".to_owned(),
            ));
        };
        let host = taildrop::authority(target.ip(), target.port());
        let path = format!("/v0/put/{}", taildrop::escape_path_segment(file_name));
        let (offset, prefix) = match peer_api_stream(&plane, target) {
            Ok(mut probe) => {
                let _ = probe.set_read_timeout(Some(Duration::from_secs(10)));
                let _ = probe.set_write_timeout(Some(Duration::from_secs(10)));
                taildrop::probe_resume(&mut probe, &host, &path, content)
            }
            Err(_) => (0, Vec::new()),
        };
        let mut stream = peer_api_stream(&plane, target).map_err(|error| {
            TaildropError::Other(format!("taildrop: send {file_name}: {error}"))
        })?;
        taildrop::upload_stream(
            &mut stream,
            &host,
            &path,
            file_name,
            offset,
            &prefix,
            size,
            content,
            progress,
        )
    }

    pub(crate) fn cert_domains(&self) -> Vec<String> {
        self.state().dns.cert_domains.clone()
    }

    pub(crate) fn set_dns(&self, name: &str, value: &str) -> Result<(), String> {
        let url = self
            .config
            .control_url
            .as_deref()
            .unwrap_or(DEFAULT_CONTROL_URL);
        let control = Control::connect(url, &self.keys)?;
        control.set_dns(name, value)
    }

    pub(crate) fn lookup_dns(&self, name: &str, v6: bool, search: bool) -> DnsLookup {
        if !self.wait_state(Duration::from_secs(5)) {
            return DnsLookup::Failed;
        }
        let map = self.state();
        map.lookup_dns(name, v6, search)
    }

    pub(crate) fn resolve(&self, host: &str, port: u16) -> Result<SocketAddr, String> {
        if let Ok(address) = host.parse::<IpAddr>() {
            return Ok(SocketAddr::new(address, port));
        }
        match self.lookup_dns(host, false, true) {
            DnsLookup::Found(addresses) if !addresses.is_empty() => {
                return Ok(SocketAddr::new(addresses[0], port));
            }
            DnsLookup::Found(_) | DnsLookup::NotFound => match self.lookup_dns(host, true, true) {
                DnsLookup::Found(addresses) if !addresses.is_empty() => {
                    return Ok(SocketAddr::new(addresses[0], port));
                }
                DnsLookup::Found(_) | DnsLookup::NotFound | DnsLookup::Failed => {
                    return Err(format!("tailscale: cannot resolve `{host}`"));
                }
                DnsLookup::Outside => {}
            },
            DnsLookup::Outside => {}
            DnsLookup::Failed => return Err(format!("tailscale: cannot resolve `{host}`")),
        }
        crate::proxy::resolve_client_endpoint(host, port)
            .ok_or_else(|| format!("tailscale: cannot resolve `{host}`"))
    }

    fn register(&self, control: &Control) -> Result<(), String> {
        loop {
            if self.stop.load(Ordering::Relaxed) {
                return Err("tailscale: control loop stopped".to_owned());
            }
            let followup = self
                .auth_url
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            let body = register_body(&self.config, &self.keys, followup.as_deref());
            let deadline =
                Instant::now() + crate::budgets::handshake().max(Duration::from_secs(30));
            let (status, raw) = control.register(&body, deadline)?;
            if !(200..300).contains(&status) {
                let text = String::from_utf8_lossy(&raw);
                let text: String = text.chars().take(256).collect();
                return Err(format!("register returned {status}: {text}"));
            }
            let text = std::str::from_utf8(&raw)
                .map_err(|_| "tailscale: register response is not utf-8".to_owned())?;
            let document = json::parse_expanded(text, false)
                .map_err(|error| format!("tailscale: parse register response: {error}"))?;
            if document
                .get("MachineAuthorized")
                .and_then(Json::as_bool)
                .unwrap_or(false)
            {
                *self
                    .auth_url
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
                return Ok(());
            }
            let url = document.get("AuthURL").and_then(Json::as_str).unwrap_or("");
            if !url.is_empty() {
                self.warn(&format!("open this URL to authorize the node: {url}"));
                *self
                    .auth_url
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(url.to_owned());
                std::thread::sleep(Duration::from_secs(1));
                continue;
            }
            if let Some(error) = document.get("Error").and_then(Json::as_str)
                && !error.is_empty()
            {
                return Err(format!("registration failed: {error}"));
            }
            return Err("machine is not authorized".to_owned());
        }
    }

    fn run(self: Arc<Self>) {
        if self.config.on_demand {
            let weak = Arc::downgrade(&self);
            std::thread::spawn(move || {
                loop {
                    std::thread::sleep(Duration::from_secs(1));
                    let Some(runtime) = weak.upgrade() else {
                        return;
                    };
                    let started = runtime
                        .lifecycle
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .started;
                    if !started {
                        return;
                    }
                    runtime.idle_expired();
                }
            });
        }
        loop {
            {
                let mut lifecycle = self
                    .lifecycle
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                while !self.stop.load(Ordering::Acquire) && self.suspend.load(Ordering::Acquire) {
                    self.clear_dataplane();
                    lifecycle = self
                        .wake
                        .wait(lifecycle)
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                }
                if self.stop.load(Ordering::Acquire) {
                    self.clear_dataplane();
                    lifecycle.started = false;
                    return;
                }
            }
            let outcome = self.run_once();
            {
                let mut lifecycle = self
                    .lifecycle
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if self.stop.load(Ordering::Acquire) {
                    self.clear_dataplane();
                    lifecycle.started = false;
                    return;
                }
                if self.suspend.load(Ordering::Acquire) {
                    self.clear_dataplane();
                    continue;
                }
            }
            if let Err(error) = outcome {
                self.warn(&error);
                let lifecycle = self
                    .lifecycle
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let _wait = self
                    .wake
                    .wait_timeout(lifecycle, Duration::from_secs(2))
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
            }
        }
    }

    fn run_once(&self) -> Result<(), String> {
        let url = self
            .config
            .control_url
            .as_deref()
            .unwrap_or(DEFAULT_CONTROL_URL);
        let control = Control::connect(url, &self.keys)?;
        self.register(&control)?;
        let body = {
            let map = self.state();
            map_body(&self.config, &self.keys, &map)
        };
        let deadline = Instant::now() + crate::budgets::handshake().max(Duration::from_secs(30));
        let (status, mut reader) = control.map(&body, deadline)?;
        if !(200..300).contains(&status) {
            return Err(format!("map request returned {status}"));
        }
        loop {
            let Some(frame) = control::read_map_frame(&mut reader, &self.stop, &self.suspend)?
            else {
                if self.stop.load(Ordering::Relaxed) || self.suspend.load(Ordering::Acquire) {
                    return Ok(());
                }
                return Err("map stream ended".to_owned());
            };
            let touched = self.state().apply(&frame)?;
            if touched {
                self.sync_dataplane();
            }
        }
    }
}

fn peer_api_stream(plane: &Arc<WireGuardOut>, target: SocketAddr) -> io::Result<TcpStream> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let client = TcpStream::connect(listener.local_addr()?)?;
    let _ = client.set_nodelay(true);
    let (server, _) = listener.accept()?;
    plane.serve_tcp(Connection::Tcp(server), &Destination::Address(target), b"");
    Ok(client)
}

pub(crate) fn resolve_name(runtime: &Runtime, asked: &Destination) -> Result<Destination, String> {
    match asked {
        Destination::Address(address) => Ok(Destination::Address(*address)),
        Destination::Name(host, port) => runtime.resolve(host, *port).map(Destination::Address),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys() -> KeyState {
        KeyState {
            machine: keys::KeyPair::from_private([1; 32]),
            node: keys::KeyPair::from_private([2; 32]),
            network_lock: keys::KeyPair::from_private([3; 32]),
            disco: keys::KeyPair::from_private([4; 32]),
        }
    }

    fn config(text: &str) -> TailscaleConfig {
        TailscaleConfig::parse(&crate::json::parse(text).unwrap()).unwrap()
    }

    #[test]
    fn bodies_encode_wire_names_and_session_state() {
        let cfg = config(
            r#"{
                "hostname": "node-one",
                "ephemeral": true,
                "advertise_tags": ["tag:web"],
                "advertise_routes": ["10.20.0.0/16"],
                "exit_node": "12345"
            }"#,
        );
        let keys = keys();
        let body = register_body(&cfg, &keys, Some("https://login.tailscale.com/a/abc"));
        let document = crate::json::parse(&body).unwrap();
        assert!(document.get("Hostinfo").is_some());
        assert!(document.get("HostInfo").is_none());
        assert!(body.contains("\"Hostname\":\"node-one\""));
        assert!(body.contains("\"RequestTags\":[\"tag:web\"]"));
        assert!(body.contains("\"RoutableIPs\":[\"10.20.0.0/16\"]"));
        assert!(body.contains("\"ExitNodeID\":\"12345\""));
        assert!(body.contains("\"Ephemeral\":true"));
        assert!(body.contains("\"Followup\":\"https://login.tailscale.com/a/abc\""));

        let mut map = NetMap::default();
        let body = map_body(&cfg, &keys, &map);
        assert!(body.contains("\"HostInfo\":{\"OS\":"));
        assert!(!body.contains("MapSessionHandle"));
        map.session_handle = "session-1".to_owned();
        map.seq = 17;
        let body = map_body(&cfg, &keys, &map);
        assert!(body.contains("\"MapSessionHandle\":\"session-1\""));
        assert!(body.contains("\"MapSessionSeq\":17"));
    }

    #[test]
    fn map_hostinfo_reports_the_selected_exit_stable_id() {
        let cfg = config(r#"{"exit_node":"exit.tail.example.ts.net"}"#);
        let keys = keys();
        let mut map = NetMap::default();
        let response = crate::json::parse(
            r#"{
                "Domain": "tail.example.ts.net",
                "Node": {
                    "ID": 1,
                    "Name": "self.tail.example.ts.net.",
                    "Addresses": ["192.0.2.1/32"]
                },
                "Peers": [{
                    "ID": 2,
                    "StableID": "n12345ABCDE",
                    "Name": "exit.tail.example.ts.net.",
                    "ExitNodeOption": true,
                    "Addresses": ["192.0.2.2/32"],
                    "Key": "nodekey:2222222222222222222222222222222222222222222222222222222222222222"
                }]
            }"#,
        )
        .unwrap();
        map.apply(&response).unwrap();
        let body = map_body(&cfg, &keys, &map);
        assert!(body.contains("\"ExitNodeID\":\"n12345ABCDE\""));
        assert!(!body.contains("\"ExitNodeID\":\"exit.tail.example.ts.net\""));
    }

    #[test]
    fn exit_node_selection_requires_an_exit_node_option() {
        let cfg = config(r#"{"exit_node":"exit.tail.example.ts.net"}"#);
        let keys = keys();
        let mut map = NetMap::default();
        let response = crate::json::parse(
            r#"{
                "Domain": "tail.example.ts.net",
                "Node": {
                    "ID": 1,
                    "Name": "self.tail.example.ts.net.",
                    "Addresses": ["192.0.2.1/32"]
                },
                "Peers": [{
                    "ID": 2,
                    "StableID": "n12345ABCDE",
                    "Name": "exit.tail.example.ts.net.",
                    "Addresses": ["192.0.2.2/32"],
                    "Endpoints": ["192.0.2.2:41641"],
                    "Key": "nodekey:2222222222222222222222222222222222222222222222222222222222222222"
                }]
            }"#,
        )
        .unwrap();
        map.apply(&response).unwrap();
        assert_eq!(exit_node_id(&cfg, Some(&map)), None);
        let device = device_config(&cfg, &keys, &map).unwrap();
        assert_eq!(device.peers.len(), 1);
        assert!(!device.peers[0].routes("198.51.100.1".parse().unwrap()));
        assert_eq!(device.peers[0].keepalive, 0);

        let patch =
            crate::json::parse(r#"{"PeersChangedPatch":[{"NodeID":2,"ExitNodeOption":true}]}"#)
                .unwrap();
        map.apply(&patch).unwrap();
        assert_eq!(
            exit_node_id(&cfg, Some(&map)).as_deref(),
            Some("n12345ABCDE")
        );
        let device = device_config(&cfg, &keys, &map).unwrap();
        assert!(device.peers[0].routes("198.51.100.1".parse().unwrap()));
        assert_eq!(device.peers[0].keepalive, 25);
    }

    #[test]
    fn peers_without_endpoints_use_their_home_derp() {
        let cfg = config(r#"{"accept_routes": true}"#);
        let keys = keys();
        let peer = keys::KeyPair::from_private([5; 32]);
        let key_text = peer.public_text("nodekey");
        let response = r#"{
            "Node": {
                "ID": 1,
                "Name": "self.tail.example.ts.net.",
                "Addresses": ["192.0.2.1/32"]
            },
            "Peers": [{
                "ID": 2,
                "Name": "relay.tail.example.ts.net.",
                "Addresses": ["192.0.2.2/32"],
                "HomeDERP": 901,
                "Key": "__KEY__"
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
        .replace("__KEY__", &key_text);
        let mut map = NetMap::default();
        map.apply(&crate::json::parse(&response).unwrap()).unwrap();
        let (device, setup) = device_plan(&cfg, &keys, &map).unwrap();
        let relay = derp::relay_endpoint(&peer.public);
        assert_eq!(device.peers.len(), 1);
        assert_eq!(device.peers[0].public, peer.public);
        assert_eq!(device.peers[0].endpoint, Some(relay));
        assert!(device.peers[0].endpoints.contains(&relay));
        assert!(setup.endpoints.contains(&relay));
        assert_eq!(setup.targets.get(&relay), Some(&(901, peer.public)));
    }

    #[test]
    fn resolve_falls_back_to_ipv6_for_magic_dns_names() {
        let runtime = Runtime::new(config("{}"), keys());
        let response = crate::json::parse(
            r#"{
                "Domain": "tail.example.ts.net",
                "Node": {
                    "ID": 1,
                    "Name": "self.tail.example.ts.net.",
                    "Addresses": ["192.0.2.1/32"]
                },
                "Peers": [{
                    "ID": 2,
                    "Name": "v6peer.tail.example.ts.net.",
                    "Addresses": ["fd7a:115c:a1e0::2/128"],
                    "Key": "nodekey:2222222222222222222222222222222222222222222222222222222222222222",
                    "Endpoints": ["192.0.2.2:41641"]
                }],
                "DNSConfig": {
                    "Domains": ["tail.example.ts.net"],
                    "Proxied": true
                }
            }"#,
        )
        .unwrap();
        assert!(runtime.state().apply(&response).unwrap());
        let address = runtime.resolve("v6peer", 443).unwrap();
        assert_eq!(address, "[fd7a:115c:a1e0::2]:443".parse().unwrap());
        assert!(runtime.resolve("missing", 443).is_err());
    }

    #[test]
    fn device_peers_are_ordered_by_node_id() {
        let cfg = config(r#"{"accept_routes": true}"#);
        let keys = keys();
        let peer_two = keys::KeyPair::from_private([12; 32]).public_text("nodekey");
        let peer_nine = keys::KeyPair::from_private([19; 32]).public_text("nodekey");
        let response = r#"{
            "Node": {
                "ID": 1,
                "Name": "self.tail.example.ts.net.",
                "Addresses": ["192.0.2.1/32"]
            },
            "Peers": [
                {
                    "ID": 9,
                    "Name": "nine.tail.example.ts.net.",
                    "Addresses": ["192.0.2.9/32"],
                    "AllowedIPs": ["192.0.2.9/32", "10.9.0.0/16"],
                    "Key": "__NINE__",
                    "Endpoints": ["192.0.2.9:41641"]
                },
                {
                    "ID": 2,
                    "Name": "two.tail.example.ts.net.",
                    "Addresses": ["192.0.2.2/32"],
                    "AllowedIPs": ["192.0.2.2/32", "10.2.0.0/16"],
                    "Key": "__TWO__",
                    "Endpoints": ["192.0.2.2:41641"]
                }
            ]
        }"#
        .replace("__NINE__", &peer_nine)
        .replace("__TWO__", &peer_two);
        let mut map = NetMap::default();
        map.apply(&crate::json::parse(&response).unwrap()).unwrap();
        let device = device_config(&cfg, &keys, &map).unwrap();
        assert_eq!(device.peers.len(), 2);
        assert_eq!(
            device.peers[0].public,
            keys::decode_public_text(&peer_two, "nodekey").unwrap()
        );
        assert_eq!(
            device.peers[1].public,
            keys::decode_public_text(&peer_nine, "nodekey").unwrap()
        );
        assert_eq!(
            device.peers[0].endpoint,
            Some("192.0.2.2:41641".parse().unwrap())
        );
        assert_eq!(device.peers[0].allowed.len(), 2);
        assert_eq!(device.mtu, 1280);
        assert_eq!(device.is_client, Some(true));
        assert!(device.no_kernel_tun);
    }
}
