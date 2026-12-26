use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::tun::{self, Device};
use crate::tun_route::{self, Guard};
use crate::wg::{RawPacketTap, WireGuardOut};
use crate::wireguard::DeviceConfig;

use super::TailscaleConfig;

const LAN_KEEP: &[(&str, u8)] = &[
    ("10.0.0.0", 8),
    ("172.16.0.0", 12),
    ("192.168.0.0", 16),
    ("169.254.0.0", 16),
    ("127.0.0.0", 8),
    ("fc00::", 7),
    ("fe80::", 10),
    ("::1", 128),
    ("ff00::", 8),
];

type FlowKey = (IpAddr, u16, IpAddr, u16);

pub(crate) struct SystemTap {
    tx: SyncSender<Vec<u8>>,
    local: Vec<IpAddr>,
    local_services: bool,
    ssh: bool,
    flows: Mutex<HashMap<FlowKey, Instant>>,
}

impl std::fmt::Debug for SystemTap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SystemTap").finish_non_exhaustive()
    }
}

impl SystemTap {
    pub(crate) fn new(
        local: &[IpAddr],
        local_services: bool,
        ssh: bool,
    ) -> (Arc<Self>, Receiver<Vec<u8>>) {
        let (tx, rx) = std::sync::mpsc::sync_channel(256);
        (
            Arc::new(Self {
                tx,
                local: local.to_vec(),
                local_services,
                ssh,
                flows: Mutex::new(HashMap::new()),
            }),
            rx,
        )
    }

    fn tracked(&self, key: FlowKey) -> bool {
        self.flows
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains_key(&key)
    }

    fn record(&self, key: FlowKey) {
        let now = Instant::now();
        let mut flows = self
            .flows
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if flows.len() >= 4096 {
            flows.retain(|_, seen| now.saturating_duration_since(*seen) < Duration::from_secs(120));
            if flows.len() >= 4096 {
                flows.clear();
            }
        }
        flows.insert(key, now);
    }
}

impl RawPacketTap for SystemTap {
    fn outbound(&self, packet: &[u8]) {
        if let Some((source, source_port, destination, destination_port, _)) =
            crate::wg_stack::tcp_flow(packet)
        {
            self.record((source, source_port, destination, destination_port));
        }
        if let Some(datagram) = ferrox_core::foxy::connectip::udp_from_packet(packet)
            && let Some((source, destination)) = crate::wg_stack::inner_addresses(packet)
        {
            self.record((
                source,
                datagram.source_port,
                destination,
                datagram.destination_port,
            ));
        }
    }

    fn wants(&self, packet: &[u8]) -> bool {
        if let Some((source, source_port, destination, destination_port, flags)) =
            crate::wg_stack::tcp_flow(packet)
        {
            if self.tracked((destination, destination_port, source, source_port)) {
                return true;
            }
            let local = self.local.contains(&destination);
            let syn = flags & 0x02 != 0;
            let ack = flags & 0x10 != 0;
            if syn && ack {
                return false;
            }
            if local
                && self.local_services
                && (destination_port == super::taildrop::PEERAPI_PORT
                    || (self.ssh && destination_port == 22))
            {
                return false;
            }
            if syn && !ack {
                return true;
            }
            if local && (destination_port == 53 || (self.ssh && destination_port == 22)) {
                return false;
            }
            return true;
        }
        if let Some(datagram) = ferrox_core::foxy::connectip::udp_from_packet(packet) {
            if let Some((source, destination)) = crate::wg_stack::inner_addresses(packet) {
                if self.tracked((
                    destination,
                    datagram.destination_port,
                    source,
                    datagram.source_port,
                )) {
                    return true;
                }
                return !self.local.contains(&destination);
            }
            return true;
        }
        false
    }

    fn deliver(&self, packet: Vec<u8>) {
        let _ = self.tx.try_send(packet);
    }
}

pub(crate) struct SystemInterface {
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
    _routes: Option<Arc<Guard>>,
}

impl Drop for SystemInterface {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

fn add_unique(routes: &mut Vec<(IpAddr, u8)>, address: IpAddr, bits: u8) {
    if !routes
        .iter()
        .any(|(have, have_bits)| *have == address && *have_bits == bits)
    {
        routes.push((address, bits));
    }
}

fn tailnet_prefix(address: IpAddr) -> Option<(IpAddr, u8)> {
    match address {
        IpAddr::V4(v4) if v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64 => {
            Some((IpAddr::V4(Ipv4Addr::new(100, 64, 0, 0)), 10))
        }
        IpAddr::V6(v6) if v6.segments()[0] == 0xfd7a => Some((
            IpAddr::V6(Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0)),
            48,
        )),
        _ => None,
    }
}

fn control_pins(control_url: Option<&str>) -> Vec<(IpAddr, u8)> {
    let url = control_url.unwrap_or("https://controlplane.tailscale.com");
    let host = url
        .split("://")
        .nth(1)
        .unwrap_or(url)
        .split('/')
        .next()
        .unwrap_or(url);
    let host = if host.starts_with('[') {
        host.split(']')
            .next()
            .unwrap_or(host)
            .trim_start_matches('[')
            .to_owned()
    } else {
        host.split(':').next().unwrap_or(host).to_owned()
    };
    if host.is_empty() {
        return Vec::new();
    }
    if let Ok(address) = host.parse::<IpAddr>() {
        let bits = if address.is_ipv4() { 32 } else { 128 };
        return vec![(address, bits)];
    }
    (host.as_str(), 443u16)
        .to_socket_addrs()
        .map_or_default(|addresses| {
            let mut pins = Vec::new();
            for address in addresses.take(4) {
                let ip = address.ip();
                let bits = if ip.is_ipv4() { 32 } else { 128 };
                if !pins.contains(&(ip, bits)) {
                    pins.push((ip, bits));
                }
            }
            pins
        })
}

impl SystemInterface {
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub(crate) fn start(
        config: &TailscaleConfig,
        device_config: &DeviceConfig,
        plane: &Arc<WireGuardOut>,
        inbound: Receiver<Vec<u8>>,
        endpoints: &HashSet<SocketAddr>,
    ) -> io::Result<Self> {
        let Some(first) = device_config.addresses.first().copied() else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "tailscale: system_interface needs a tailnet address",
            ));
        };
        let prefix = if first.is_ipv4() { 32 } else { 128 };
        let requested = config.system_interface_name.as_deref();
        let name = if cfg!(target_os = "macos") {
            requested.filter(|name| name.starts_with("utun"))
        } else {
            requested
        };
        let spec = tun::Spec::with(
            name,
            Some(device_config.mtu),
            Some(first),
            Some(prefix),
            Some(1),
        )
        .with_addresses(
            device_config
                .addresses
                .iter()
                .map(|address| (*address, if address.is_ipv4() { 32 } else { 128 }))
                .collect(),
        )
        .with_gso(false)
        .with_routes(false, Vec::new(), Vec::new());
        let mut devices = Device::open_all(&spec)?;
        let Some(mut device) = devices.pop() else {
            return Err(io::Error::other(
                "tailscale: system_interface opened no tun queue",
            ));
        };
        let interface = device.name().to_owned();
        let mut writer = device.clone_writer()?;
        let v4 = device_config.addresses.iter().any(IpAddr::is_ipv4);
        let v6 = device_config.addresses.iter().any(IpAddr::is_ipv6);
        let mut routes = Vec::new();
        for peer in &device_config.peers {
            for &(address, bits) in &peer.allowed {
                add_unique(&mut routes, address, bits);
            }
        }
        for address in &device_config.addresses {
            if let Some(prefix) = tailnet_prefix(*address) {
                add_unique(&mut routes, prefix.0, prefix.1);
            }
        }
        let keep = if config.exit_node_allow_lan_access && routes.iter().any(|(_, bits)| *bits == 0)
        {
            let mut keep: Vec<_> = LAN_KEEP
                .iter()
                .filter_map(|(address, bits)| address.parse::<IpAddr>().ok().map(|ip| (ip, *bits)))
                .collect();
            keep.push((IpAddr::V4(Ipv4Addr::new(224, 0, 0, 0)), 4));
            keep
        } else {
            Vec::new()
        };
        let mut pin_ips = Vec::new();
        for endpoint in endpoints {
            let ip = endpoint.ip();
            let bits = if ip.is_ipv4() { 32 } else { 128 };
            if !pin_ips.contains(&(ip, bits)) {
                pin_ips.push((ip, bits));
            }
        }
        for endpoint in &config.relay_server_static_endpoints {
            let ip = endpoint.ip();
            let bits = if ip.is_ipv4() { 32 } else { 128 };
            if !pin_ips.contains(&(ip, bits)) {
                pin_ips.push((ip, bits));
            }
        }
        for pin in control_pins(config.control_url.as_deref()) {
            if !pin_ips.contains(&pin) {
                pin_ips.push(pin);
            }
        }
        let plan = tun_route::Plan::routed(v4, v6, &routes, &keep).with_pins(&pin_ips);
        let routes_guard = if interface.is_empty() || !plan.is_servable() {
            None
        } else {
            Some(Guard::install(&interface, &plan)?)
        };
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let thread_plane = Arc::clone(plane);
        let join = std::thread::Builder::new()
            .name("ferrox-tailscale-tun".to_owned())
            .spawn(move || {
                let mut buf = vec![0u8; 65_536];
                loop {
                    if thread_stop.load(Ordering::Relaxed) {
                        return;
                    }
                    loop {
                        match inbound.try_recv() {
                            Ok(packet) => {
                                if !packet.is_empty() {
                                    let _ = writer.write_packet(&packet);
                                }
                            }
                            Err(std::sync::mpsc::TryRecvError::Empty) => break,
                            Err(std::sync::mpsc::TryRecvError::Disconnected) => return,
                        }
                    }
                    #[cfg(unix)]
                    match device.wait_readable(Duration::from_millis(20)) {
                        Ok(true) => match device.read_packet(&mut buf) {
                            Ok(size) if size > 0 => {
                                let _ = thread_plane.inject_packet(&buf[..size]);
                            }
                            Ok(_) => {}
                            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                            Err(error) => {
                                eprintln!("tailscale: system_interface read: {error}");
                                return;
                            }
                        },
                        Ok(false) => {}
                        Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                        Err(error) => {
                            eprintln!("tailscale: system_interface wait: {error}");
                            return;
                        }
                    }
                    #[cfg(not(unix))]
                    match device.try_read_packet(&mut buf) {
                        Ok(Some(size)) if size > 0 => {
                            let _ = thread_plane.inject_packet(&buf[..size]);
                        }
                        Ok(_) => std::thread::sleep(Duration::from_millis(2)),
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(2));
                        }
                        Err(error) => {
                            eprintln!("tailscale: system_interface read: {error}");
                            return;
                        }
                    }
                }
            })?;
        Ok(Self {
            stop,
            join: Some(join),
            _routes: routes_guard,
        })
    }
}
