use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, SyncSender, TryRecvError};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::{Duration, Instant};

use ferrox_core::sstp::auth::{AuthConfig, EapTlsConfig, User, certificate_identity};
use ferrox_core::sstp::ip::{DiscoveryConfig, Pool};
use ferrox_core::sstp::{Call, Setup, should_disconnect};
use ferrox_core::tls::{
    Anchors, CertEntry, ClientAuthMode, Fingerprint, RecordAlignment, ServerClientAuth, TlsConfig,
    TlsError, TlsProvider, TlsServerConfig,
};

use crate::conn::{Connection, dial_tcp};
use crate::json::Json;
use crate::masque_h2::{Readiness, Wake};
use crate::proxy::{Destination, Outbound, resolve_endpoint};
use crate::wg_stack::{self, Buf, ClientFlow, Packet, ToTunnel, UdpRoutes};
use crate::wireguard::{DeviceConfig, parse_address, parse_prefix};

pub(crate) const DEFAULT_PORT: u16 = 443;
const DEFAULT_MTU: u32 = 1500;
const MIN_MTU: u32 = 68;
const MAX_MTU: u32 = 4087;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(60);
const DIAL_TIMEOUT: Duration = Duration::from_secs(10);
const IO_POLL: Duration = Duration::from_millis(50);
const ACTIVE_POLL: Duration = Duration::from_millis(1);
const ACTIVE_HOLD: Duration = Duration::from_millis(100);
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_TCP_SESSIONS: usize = 256;
const CLIENT_WINDOWS: wg_stack::ClientWindows = wg_stack::ClientWindows {
    send: 640 * 1024,
    shared_send: 768 * 1024,
    recv: 88 * 1024,
};
const SMALL_PACKET_MAX: usize = 128;
const SMALL_BATCH: usize = 32;
const CLIENT_DATA_BATCH: usize = 16;
const SERVER_DATA_BATCH: usize = 256;
const READ_PREFETCH: usize = 64 * 1024;
const DEFAULT_ALPN: &[u8] = b"http/1.1";
const DEFAULT_DNS: [IpAddr; 2] = [
    IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
    IpAddr::V4(Ipv4Addr::new(1, 0, 0, 1)),
];

#[derive(Clone, Debug)]
struct ClientConfig {
    server_host: String,
    server_port: u16,
    host: String,
    mtu: u32,
    mppe: bool,
    tls: Arc<TlsConfig>,
    auth: AuthConfig,
}

#[derive(Clone)]
struct ServerConfig {
    identity: Arc<TlsServerConfig>,
    client_auth: ServerClientAuth,
    eap_anchors: Option<Vec<Vec<u8>>>,
    auth: AuthConfig,
    pool: Arc<Mutex<Pool>>,
    mppe: bool,
    mtu: u32,
    local_addresses: Vec<(IpAddr, u8)>,
    dns: Vec<IpAddr>,
    wins: Vec<IpAddr>,
    routes: Vec<(IpAddr, u8)>,
    search_domains: Vec<String>,
}

type Ready = Arc<(Mutex<Option<Result<Arc<Tunnel>, String>>>, Condvar)>;

struct LiveConfig {
    config: DeviceConfig,
    dns_servers: Vec<IpAddr>,
    search_domains: Vec<String>,
}

struct Tunnel {
    live: Arc<RwLock<LiveConfig>>,
    tun: ToTunnel,
    routes: UdpRoutes,
    stop: Arc<AtomicBool>,
    packets: SyncSender<Packet>,
}

impl std::fmt::Debug for Tunnel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let live = self
            .live
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        f.debug_struct("Tunnel")
            .field("mtu", &live.config.mtu)
            .field("dns_servers", &live.dns_servers)
            .finish_non_exhaustive()
    }
}

pub(crate) struct SstpOut {
    flows: Sender<ClientFlow>,
    ready: Ready,
    stop: Arc<AtomicBool>,
}

impl std::fmt::Debug for SstpOut {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SstpOut").finish_non_exhaustive()
    }
}

pub(crate) fn refusal(outbound: &Json) -> Option<String> {
    ClientConfig::parse(outbound)
        .err()
        .map(|reason| format!("sstp outbound: {reason}"))
}

pub(crate) fn validate_inbound(inbound: &Json) -> Result<(), String> {
    ServerConfig::parse(inbound).map(|_| ())
}

impl SstpOut {
    pub(crate) fn new(outbound: &Json) -> Result<Self, String> {
        let config = ClientConfig::parse(outbound)?;
        let (flows, flow_rx) = mpsc::channel();
        let (to_tunnel, from_tunnel) = mpsc::sync_channel::<Vec<u8>>(256);
        let (packets_tx, packets_rx) = mpsc::sync_channel::<Packet>(1024);
        let routes: UdpRoutes = Arc::default();
        let stop = Arc::new(AtomicBool::new(false));
        let ready = Arc::new((Mutex::new(None), Condvar::new()));
        let thread_ready = Arc::clone(&ready);
        let thread_stop = Arc::clone(&stop);
        let thread_routes = Arc::clone(&routes);
        let wake = Wake::new();
        let thread_tunnel: ToTunnel = match &wake {
            Some(wake) => ToTunnel::woken(to_tunnel, Arc::clone(wake)),
            None => to_tunnel.into(),
        };
        std::thread::Builder::new()
            .name("ferrox-sstp".to_owned())
            .spawn(move || {
                let outcome = run_client(
                    &config,
                    &from_tunnel,
                    packets_rx,
                    &packets_tx,
                    flow_rx,
                    &thread_tunnel,
                    &thread_routes,
                    &thread_stop,
                    &thread_ready,
                    wake.as_ref(),
                );
                if let Err(error) = &outcome {
                    eprintln!("sstp: {error}");
                    let (lock, condvar) = &*thread_ready;
                    let mut slot = lock
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if slot.is_none() {
                        *slot = Some(Err(error.clone()));
                        condvar.notify_all();
                    }
                }
            })
            .map_err(|error| format!("cannot start the client thread: {error}"))?;
        Ok(Self { flows, ready, stop })
    }

    fn wait_ready(&self, timeout: Duration, cancel: Option<&AtomicBool>) -> Option<Arc<Tunnel>> {
        let (lock, condvar) = &*self.ready;
        let deadline = Instant::now() + timeout;
        let mut slot = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        loop {
            if let Some(state) = slot.as_ref() {
                return state.as_ref().ok().cloned();
            }
            if cancel.is_some_and(|cancel| cancel.load(Ordering::Relaxed)) {
                return None;
            }
            let now = Instant::now();
            if now >= deadline {
                return None;
            }
            let wait = (deadline - now).min(IO_POLL);
            let (next, _) = condvar
                .wait_timeout(slot, wait)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            slot = next;
        }
    }

    fn destinations(tunnel: &Tunnel, asked: &Destination) -> Vec<SocketAddr> {
        match asked {
            Destination::Address(address) => vec![*address],
            Destination::Name(host, port) => {
                let (config, dns_servers, search_domains) = {
                    let live = tunnel
                        .live
                        .read()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    (
                        live.config.clone(),
                        live.dns_servers.clone(),
                        live.search_domains.clone(),
                    )
                };
                wg_stack::resolve_over_tunnel_search(
                    &config,
                    &tunnel.tun,
                    &tunnel.routes,
                    &dns_servers,
                    &search_domains,
                    host,
                    *port,
                    Duration::from_secs(5),
                )
                .into_iter()
                .collect()
            }
        }
    }

    pub(crate) fn serve_tcp(&self, client: Connection, asked: &Destination, prefix: &[u8]) {
        let Some(tunnel) = self.wait_ready(HANDSHAKE_TIMEOUT + Duration::from_secs(5), None) else {
            eprintln!("sstp: the tunnel is not ready");
            return;
        };
        let destinations = Self::destinations(&tunnel, asked);
        if destinations.is_empty() {
            eprintln!("sstp: cannot resolve {}", asked.authority());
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
                cancelled: Some(Arc::clone(&tunnel.stop)),
            })
            .is_err()
        {
            eprintln!("sstp: the userspace stack is gone");
        }
    }

    pub(crate) fn serve_udp(
        &self,
        relay: &UdpSocket,
        associate: Option<&Connection>,
        peer: Option<IpAddr>,
        cancel: Option<&AtomicBool>,
    ) {
        if cancel.is_some_and(|cancel| cancel.load(Ordering::Relaxed)) {
            return;
        }
        let Some(tunnel) = self.wait_ready(HANDSHAKE_TIMEOUT + Duration::from_secs(5), cancel)
        else {
            eprintln!("sstp: the tunnel is not ready");
            return;
        };
        let stop = Arc::clone(&tunnel.stop);
        let cancel = cancel.unwrap_or_else(|| stop.as_ref());
        let config = tunnel
            .live
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .config
            .clone();
        let resolve_live = Arc::clone(&tunnel.live);
        let tun = tunnel.tun.clone();
        let routes = Arc::clone(&tunnel.routes);
        let _ = wg_stack::client_udp(
            relay,
            &config,
            &tun,
            &routes,
            associate,
            peer,
            &|host, port| {
                let (config, dns_servers, search_domains) = {
                    let live = resolve_live
                        .read()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    (
                        live.config.clone(),
                        live.dns_servers.clone(),
                        live.search_domains.clone(),
                    )
                };
                wg_stack::resolve_over_tunnel_search(
                    &config,
                    &tun,
                    &routes,
                    &dns_servers,
                    &search_domains,
                    host,
                    port,
                    Duration::from_secs(5),
                )
                .into_iter()
                .collect()
            },
            0,
            Some(cancel),
        );
    }
}

impl Drop for SstpOut {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

fn timeout_millis(timeout: Duration) -> u64 {
    u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX)
}

fn tunnel_wait_ms(full_batch: bool) -> u64 {
    if full_batch {
        0
    } else {
        timeout_millis(IO_POLL)
    }
}

const PACE_BYTES_PER_SEC: u64 = 256 * 1024 * 1024;
const PACE_BURST: usize = 24 * 1024;

struct Pacer {
    at: Instant,
    credit: usize,
}

impl Pacer {
    fn new() -> Self {
        Self {
            at: Instant::now(),
            credit: PACE_BURST,
        }
    }

    fn pace(&mut self, bytes: usize) {
        let bytes = bytes.min(PACE_BURST);
        loop {
            let now = Instant::now();
            let elapsed = now.duration_since(self.at).as_nanos();
            self.at = now;
            let added = (elapsed * u128::from(PACE_BYTES_PER_SEC) / 1_000_000_000) as usize;
            self.credit = self.credit.saturating_add(added).min(PACE_BURST);
            if self.credit >= bytes {
                self.credit -= bytes;
                return;
            }
            std::hint::spin_loop();
        }
    }
}

struct WokenIo {
    io: Connection,
    wake: Option<Arc<Wake>>,
    wait_ms: Arc<AtomicU64>,
    prefetch: Vec<u8>,
    at: usize,
    len: usize,
}

impl WokenIo {
    fn new(io: Connection, wake: Option<Arc<Wake>>, wait_ms: Arc<AtomicU64>) -> Self {
        Self {
            io,
            wake,
            wait_ms,
            prefetch: vec![0; READ_PREFETCH],
            at: 0,
            len: 0,
        }
    }
}

impl Read for WokenIo {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.at < self.len {
            let n = (self.len - self.at).min(buf.len());
            buf[..n].copy_from_slice(&self.prefetch[self.at..self.at + n]);
            self.at += n;
            return Ok(n);
        }
        if let Some(wake) = &self.wake {
            let wait = Duration::from_millis(self.wait_ms.load(Ordering::Relaxed));
            match wake.wait_connection(&self.io, wait)? {
                Readiness::Socket => {}
                Readiness::Wake | Readiness::Timeout => {
                    return Err(std::io::ErrorKind::WouldBlock.into());
                }
            }
        }
        if buf.len() >= self.prefetch.len() {
            return self.io.read(buf);
        }
        let n = self.io.read(&mut self.prefetch)?;
        if n == 0 {
            return Ok(0);
        }
        self.at = 0;
        self.len = n;
        let copied = n.min(buf.len());
        buf[..copied].copy_from_slice(&self.prefetch[..copied]);
        self.at = copied;
        Ok(copied)
    }
}

impl Write for WokenIo {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.io.write(buf)
    }

    fn write_vectored(&mut self, bufs: &[std::io::IoSlice<'_>]) -> std::io::Result<usize> {
        self.io.write_vectored(bufs)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.io.flush()
    }
}

impl ferrox_core::tls::RecordAlignment for WokenIo {}

fn arm_read_timeout(
    raw: &Connection,
    armed: &mut Option<Duration>,
    wait: Duration,
) -> std::io::Result<()> {
    if *armed == Some(wait) {
        return Ok(());
    }
    raw.set_read_timeout(Some(wait))?;
    *armed = Some(wait);
    Ok(())
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn run_client(
    config: &ClientConfig,
    from_tunnel: &Receiver<Vec<u8>>,
    packets_rx: Receiver<Packet>,
    packets_tx: &SyncSender<Packet>,
    flows: Receiver<ClientFlow>,
    to_tunnel: &ToTunnel,
    routes: &UdpRoutes,
    stop: &Arc<AtomicBool>,
    ready: &Ready,
    wake: Option<&Arc<Wake>>,
) -> Result<(), String> {
    let address = resolve_endpoint(&config.server_host, config.server_port).ok_or_else(|| {
        format!(
            "cannot resolve `{}:{}`",
            config.server_host, config.server_port
        )
    })?;
    let stream = dial_tcp(&address, DIAL_TIMEOUT).map_err(|error| {
        format!(
            "cannot connect to {}:{}: {error}",
            config.server_host, config.server_port
        )
    })?;
    let raw = stream
        .try_clone()
        .map_err(|error| format!("cannot clone the transport: {error}"))?;
    raw.set_read_timeout(Some(HANDSHAKE_TIMEOUT))
        .map_err(|error| format!("cannot arm the read timeout: {error}"))?;
    raw.set_write_timeout(Some(HANDSHAKE_TIMEOUT))
        .map_err(|error| format!("cannot arm the write timeout: {error}"))?;
    let wait_ms = Arc::new(AtomicU64::new(timeout_millis(HANDSHAKE_TIMEOUT)));
    let stream = WokenIo::new(stream, wake.cloned(), Arc::clone(&wait_ms));
    let mut session = ferrox_core::tls::connect(&config.tls, stream)
        .map_err(|error| format!("TLS setup: {error}"))?;
    session.handshake().map_err(|error| match error {
        TlsError::BadCertificate(reason) => format!("TLS certificate refused: {reason}"),
        other => format!("TLS handshake: {other}"),
    })?;
    wait_ms.store(timeout_millis(IO_POLL), Ordering::Relaxed);
    let certificate = session
        .peer_leaf()
        .ok_or("the TLS peer presented no certificate")?
        .to_vec();
    let mut call = Call::new(
        session,
        false,
        &config.host,
        config.auth.clone(),
        config.mtu,
        certificate,
        Setup::Client { mppe: config.mppe },
        Instant::now(),
    )
    .map_err(|error| format!("call setup: {error}"))?;
    raw.set_read_timeout(Some(IO_POLL))
        .map_err(|error| format!("cannot arm the tunnel read timeout: {error}"))?;
    raw.set_write_timeout(Some(WRITE_TIMEOUT))
        .map_err(|error| format!("cannot arm the tunnel write timeout: {error}"))?;
    let has_wake = wake.is_some();
    let stack_wake = Wake::new();
    let mut read_wait = Some(IO_POLL);
    let mut active_until = Instant::now() + ACTIVE_HOLD;
    let mut pacer = Pacer::new();
    let mut last_inbound: Option<Instant> = None;
    let mut outbound = Vec::with_capacity(64);
    let mut packets_rx = Some(packets_rx);
    let mut flows = Some(flows);
    let mut tunnel: Option<Arc<Tunnel>> = None;
    let mut last_configuration: Option<DiscoveryConfig> = None;
    let mut stack_updates: Option<Sender<DeviceConfig>> = None;
    loop {
        if stop.load(Ordering::Relaxed) {
            call.terminate();
            call.disconnect();
            return Ok(());
        }
        let now = Instant::now();
        let mut full_batch = false;
        let mut held = false;
        if tunnel.is_some() {
            while outbound.len() < CLIENT_DATA_BATCH {
                match from_tunnel.try_recv() {
                    Ok(packet) => outbound.push(packet),
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => {
                        if stop.load(Ordering::Relaxed) {
                            call.terminate();
                            call.disconnect();
                        }
                        return Ok(());
                    }
                }
            }
            let has_data = outbound
                .iter()
                .any(|packet| packet.len() > SMALL_PACKET_MAX);
            let flush = has_data || outbound.len() >= SMALL_BATCH || !has_wake;
            if !outbound.is_empty() && flush {
                full_batch = outbound.len() == CLIENT_DATA_BATCH;
                let bytes: usize = outbound.iter().map(|packet| packet.len() + 12).sum();
                if last_inbound.is_some_and(|at| at.elapsed() < Duration::from_millis(2)) {
                    pacer.pace(bytes);
                }
                if let Err(error) = call.send_ips(outbound.iter().map(Vec::as_slice)) {
                    return Err(format!("cannot send a tunnel packet: {error}"));
                }
                outbound.clear();
                if let Some(wake) = &stack_wake {
                    wake.post();
                }
                active_until = now + ACTIVE_HOLD;
            } else {
                held = !outbound.is_empty();
            }
        }
        if let Err(error) = call.tick(now) {
            let error = format!("call tick: {error}");
            if should_disconnect(&error) {
                call.disconnect();
            }
            return Err(error);
        }
        if tunnel.is_none() {
            let configuration = call.configuration().clone();
            let pending = configuration.ipv4_pending || call.discovery_pending();
            if !configuration.addresses.is_empty() && !pending {
                let device = client_device(config, &configuration)?;
                let live = Arc::new(RwLock::new(LiveConfig {
                    dns_servers: device.dns.clone(),
                    search_domains: configuration.search_domains.clone(),
                    config: device.clone(),
                }));
                let (updates_tx, updates_rx) = mpsc::channel::<DeviceConfig>();
                stack_updates = Some(updates_tx);
                let device = Arc::new(device);
                let stack_config = Arc::clone(&device);
                let stack_tunnel = to_tunnel.clone();
                let stack_routes = Arc::clone(routes);
                let (Some(packets_rx), Some(flows)) = (packets_rx.take(), flows.take()) else {
                    return Err("the SSTP stack was already started".to_owned());
                };
                let stack_wake_for_thread = stack_wake.clone();
                std::thread::Builder::new()
                    .name("ferrox-sstp-stack".to_owned())
                    .spawn(move || {
                        wg_stack::client(
                            (*stack_config).clone(),
                            stack_tunnel,
                            packets_rx,
                            flows,
                            0,
                            stack_config.mtu,
                            stack_routes,
                            None,
                            stack_wake_for_thread,
                            Some(CLIENT_WINDOWS),
                            Some(updates_rx),
                        );
                    })
                    .map_err(|error| format!("cannot start the stack thread: {error}"))?;
                let established = Arc::new(Tunnel {
                    live,
                    tun: to_tunnel.clone(),
                    routes: Arc::clone(routes),
                    stop: Arc::clone(stop),
                    packets: packets_tx.clone(),
                });
                {
                    let (lock, condvar) = &**ready;
                    let mut slot = lock
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    *slot = Some(Ok(Arc::clone(&established)));
                    condvar.notify_all();
                }
                tunnel = Some(established);
                last_configuration = Some(configuration);
            }
        }
        if has_wake {
            wait_ms.store(
                if held { 0 } else { tunnel_wait_ms(full_batch) },
                Ordering::Relaxed,
            );
        } else {
            let wait = if now < active_until {
                ACTIVE_POLL
            } else {
                IO_POLL
            };
            if let Err(error) = arm_read_timeout(&raw, &mut read_wait, wait) {
                return Err(format!("cannot arm the tunnel read timeout: {error}"));
            }
        }
        match call.poll_packet() {
            Ok(Some((message, packet))) => {
                active_until = Instant::now() + ACTIVE_HOLD;
                match call.handle_packet(message, packet, now) {
                    Ok(inner) => {
                        if let Some((payload, at)) = inner
                            && let Some(tunnel) = &tunnel
                        {
                            if payload.len() > SMALL_PACKET_MAX {
                                last_inbound = Some(Instant::now());
                            }
                            if tunnel
                                .packets
                                .send(Packet {
                                    peer: [0; 32],
                                    bytes: Buf::Bytes(payload),
                                    at,
                                })
                                .is_err()
                            {
                                if stop.load(Ordering::Relaxed) {
                                    call.terminate();
                                    call.disconnect();
                                }
                                return Ok(());
                            }
                            if let Some(wake) = &stack_wake {
                                wake.post();
                            }
                        }
                    }
                    Err(error) => {
                        let error = format!("call packet: {error}");
                        if should_disconnect(&error) {
                            call.disconnect();
                        }
                        return Err(error);
                    }
                }
            }
            Ok(None) => {
                if !outbound.is_empty() {
                    let bytes: usize = outbound.iter().map(|packet| packet.len() + 12).sum();
                    if last_inbound.is_some_and(|at| at.elapsed() < Duration::from_millis(2)) {
                        pacer.pace(bytes);
                    }
                    if let Err(error) = call.send_ips(outbound.iter().map(Vec::as_slice)) {
                        return Err(format!("cannot send a tunnel packet: {error}"));
                    }
                    outbound.clear();
                    if let Some(wake) = &stack_wake {
                        wake.post();
                    }
                    active_until = Instant::now() + ACTIVE_HOLD;
                }
            }
            Err(error) => return Err(format!("tunnel: {error}")),
        }
        if let Some(established) = &tunnel
            && last_configuration.as_ref() != Some(call.configuration())
        {
            let discovered = call.configuration().clone();
            apply_live_config(
                config,
                &discovered,
                established.live.as_ref(),
                stack_updates.as_ref(),
            )?;
            last_configuration = Some(discovered);
            if let Some(wake) = &stack_wake {
                wake.post();
            }
        }
    }
}

fn apply_live_config(
    config: &ClientConfig,
    discovered: &DiscoveryConfig,
    live: &RwLock<LiveConfig>,
    updates: Option<&Sender<DeviceConfig>>,
) -> Result<(), String> {
    let device = client_device(config, discovered)?;
    {
        let mut current = live
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        current.dns_servers.clone_from(&device.dns);
        current
            .search_domains
            .clone_from(&discovered.search_domains);
        current.config = device.clone();
    }
    if let Some(updates) = updates {
        let _ = updates.send(device);
    }
    Ok(())
}

fn client_device(
    config: &ClientConfig,
    discovered: &DiscoveryConfig,
) -> Result<DeviceConfig, String> {
    let mtu = if discovered.mtu == 0 {
        config.mtu
    } else {
        discovered.mtu
    };
    if !(MIN_MTU..=MAX_MTU).contains(&mtu) {
        return Err(format!("the server supplied an invalid tunnel MTU: {mtu}"));
    }
    let mut dns = discovered.dns.clone();
    if dns.is_empty() {
        dns = DEFAULT_DNS.to_vec();
    }
    Ok(DeviceConfig {
        secret: [0; 32],
        addresses: discovered
            .addresses
            .iter()
            .map(|(address, _)| *address)
            .collect(),
        peers: Vec::new(),
        mtu: mtu as usize,
        reserved: [0; 3],
        is_client: Some(true),
        no_kernel_tun: true,
        large_segments: false,
        dns,
    })
}

impl ClientConfig {
    #[allow(clippy::field_reassign_with_default, clippy::too_many_lines)]
    fn parse(outbound: &Json) -> Result<Self, String> {
        let protocol = outbound
            .get("protocol")
            .and_then(Json::as_str)
            .unwrap_or("");
        if protocol == "sstp-server" {
            return Err("`sstp-server` is inbound-only".to_owned());
        }
        let settings = outbound
            .get("settings")
            .filter(|node| matches!(node, Json::Obj(_)));
        let entry = Some(server_entry(settings, outbound));
        let raw_host = entry
            .and_then(|entry| entry.get("address").or_else(|| entry.get("server")))
            .and_then(Json::as_str)
            .ok_or("no SSTP server address")?;
        let (embedded_host, embedded_port) = split_host_port(raw_host)?;
        let port_field = entry
            .and_then(|entry| entry.get("port").or_else(|| entry.get("server_port")))
            .or_else(|| first_field(settings, outbound, &["server_port", "serverPort"]))
            .filter(|value| !matches!(value, Json::Null));
        let server_port = match port_field {
            Some(value) => parse_port(value).ok_or("the SSTP server port is not a number")?,
            None => embedded_port.unwrap_or(DEFAULT_PORT),
        };
        let server_port = if server_port == 0 {
            DEFAULT_PORT
        } else {
            server_port
        };
        let server_host = if embedded_host.is_empty() {
            return Err("the SSTP server address is empty".to_owned());
        } else {
            embedded_host
        };
        let mtu = match client_field(settings, outbound, entry, &["mtu"]) {
            None | Some(Json::Null) => DEFAULT_MTU,
            Some(value) => {
                let mtu = value.as_u32().ok_or("`mtu` is not a number")?;
                if mtu == 0 { DEFAULT_MTU } else { mtu }
            }
        };
        if !(MIN_MTU..=MAX_MTU).contains(&mtu) {
            return Err(format!("invalid SSTP MTU: {mtu}"));
        }
        let explicit_host =
            string_value(client_field(settings, outbound, entry, &["host"]), "host")?;
        let host = match explicit_host.filter(|value| !value.is_empty()) {
            Some(host) => host,
            None if server_port == DEFAULT_PORT => server_host.clone(),
            None if server_host.contains(':') => format!("[{server_host}]:{server_port}"),
            None => format!("{server_host}:{server_port}"),
        };
        let username = string_value(
            client_field(settings, outbound, entry, &["username"]),
            "username",
        )?
        .unwrap_or_default();
        let password = string_value(
            client_field(settings, outbound, entry, &["password"]),
            "password",
        )?
        .unwrap_or_default();
        let identity = string_value(
            client_field(settings, outbound, entry, &["identity"]),
            "identity",
        )?
        .unwrap_or_default();
        let methods = string_list(
            client_field(settings, outbound, entry, &["auth_methods", "authMethods"]),
            "auth_methods",
        )?;
        let mppe = bool_value(client_field(settings, outbound, entry, &["mppe"]), "mppe")?
            .unwrap_or(false);
        let tls = client_tls(outbound, &server_host)?;
        let eap_block = client_field(settings, outbound, entry, &["eap_tls", "eapTls"]);
        let inner = match eap_block {
            Some(eap @ Json::Obj(_)) => flat_tls(eap, &tls.server_name, None, false)?,
            Some(_) => return Err("`eap_tls` is not an object".to_owned()),
            None => Arc::new(TlsConfig {
                server_name: tls.server_name.clone(),
                omit_sni: tls.omit_sni,
                roots: Arc::clone(&tls.roots),
                cert_pins: Arc::clone(&tls.cert_pins),
                spki_pins: tls.spki_pins.clone(),
                insecure: tls.insecure,
                ..TlsConfig::default()
            }),
        };
        let client_cert = inner.client_cert.is_some();
        let client_identity = inner
            .client_cert
            .as_ref()
            .and_then(|entry| entry.cert_chain.first())
            .map(|leaf| certificate_identity(leaf));
        let raw = ferrox_core::tls::raw_client_config(&inner)
            .map_err(|error| format!("eap_tls: {error}"))?;
        let eap = EapTlsConfig {
            client: Some((raw, inner.server_name.clone())),
            client_cert,
            client_identity,
            server: None,
            server_client_auth: None,
            server_verifies_client: false,
        };
        let mut auth = AuthConfig::default();
        auth.server = false;
        auth.username = username;
        auth.password = password;
        auth.identity = identity;
        auth.users = Vec::new();
        auth.methods = methods;
        auth.eap = Some(eap);
        auth.validate()
            .map_err(|error| format!("authentication: {error}"))?;
        Ok(Self {
            server_host,
            server_port,
            host,
            mtu,
            mppe,
            tls,
            auth,
        })
    }
}

impl ServerConfig {
    #[allow(clippy::field_reassign_with_default, clippy::too_many_lines)]
    fn parse(inbound: &Json) -> Result<Self, String> {
        let protocol = inbound.get("protocol").and_then(Json::as_str).unwrap_or("");
        if protocol == "sstp-client" {
            return Err("`sstp-client` is outbound-only".to_owned());
        }
        let settings = inbound
            .get("settings")
            .filter(|node| matches!(node, Json::Obj(_)));
        let identity = server_identity(inbound)?;
        let client_auth = server_client_auth(inbound)?;
        let local_addresses = prefix_list(
            field_any(settings, inbound, &["address", "addresses"]),
            "address",
        )?;
        if local_addresses.is_empty() {
            return Err("missing SSTP server address pools".to_owned());
        }
        let mut users = Vec::new();
        let mut user_pools: HashMap<String, Vec<(IpAddr, u8)>> = HashMap::new();
        let mut all_pool_prefixes: Vec<(IpAddr, u8)> = Vec::new();
        let user_list: &[Json] = match field_any(settings, inbound, &["users"]) {
            None | Some(Json::Null) => &[][..],
            Some(Json::Arr(list)) => list.as_slice(),
            Some(_) => return Err("`users` is not an array".to_owned()),
        };
        for (index, node) in user_list.iter().enumerate() {
            if !matches!(node, Json::Obj(_) | Json::Null) {
                return Err(format!("users[{index}] is not an object"));
            }
            let username = match node.get("username") {
                None | Some(Json::Null) => String::new(),
                Some(Json::Str(text)) => text.clone(),
                Some(_) => return Err(format!("users[{index}].username is not a string")),
            };
            let password = match node.get("password") {
                None | Some(Json::Null) => String::new(),
                Some(Json::Str(text)) => text.clone(),
                Some(_) => return Err(format!("users[{index}].password is not a string")),
            };
            users.push(User {
                username: username.clone(),
                password,
            });
            let prefixes = prefix_list(node.get("address"), "users.address")?;
            if prefixes.is_empty() {
                continue;
            }
            if username.is_empty() {
                return Err(format!("users[{index}].address requires a username"));
            }
            for (prefix_index, prefix) in prefixes.iter().enumerate() {
                if masked(*prefix) != *prefix {
                    return Err(format!(
                        "users[{index}].address[{prefix_index}]: expected a network prefix, got {}/{}",
                        prefix.0, prefix.1
                    ));
                }
                if !local_addresses
                    .iter()
                    .any(|server| prefix_contains(*server, *prefix))
                {
                    return Err(format!(
                        "users[{index}].address[{prefix_index}]: {}/{} is outside the server address pools",
                        prefix.0, prefix.1
                    ));
                }
            }
            if let Some(previous) = user_pools.get(&username) {
                if previous != &prefixes {
                    return Err(format!(
                        "users[{index}].address conflicts with another entry for the same username"
                    ));
                }
                continue;
            }
            all_pool_prefixes.extend(prefixes.iter().copied());
            user_pools.insert(username, prefixes);
        }
        for (index, left) in all_pool_prefixes.iter().enumerate() {
            for right in all_pool_prefixes.iter().skip(index + 1) {
                if prefixes_overlap(*left, *right) {
                    return Err(format!(
                        "overlapping user address pools: {}/{} and {}/{}",
                        left.0, left.1, right.0, right.1
                    ));
                }
            }
        }
        let pool = Pool::new(&local_addresses, &user_pools)
            .map_err(|error| format!("address pool: {error}"))?;
        let methods = string_list(
            field_any(settings, inbound, &["auth_methods", "authMethods"]),
            "auth_methods",
        )?;
        let mppe = bool_field(settings, inbound, &["mppe"])?.unwrap_or(false);
        let mtu = match first_field(settings, inbound, &["mtu"]) {
            None | Some(Json::Null) => DEFAULT_MTU,
            Some(value) => {
                let mtu = value.as_u32().ok_or("`mtu` is not a number")?;
                if mtu == 0 { DEFAULT_MTU } else { mtu }
            }
        };
        if !(MIN_MTU..=MAX_MTU).contains(&mtu) {
            return Err(format!("invalid SSTP MTU: {mtu}"));
        }
        let dns = ip_list(field_any(settings, inbound, &["dns"]), "dns")?;
        let wins = ip_list(field_any(settings, inbound, &["wins"]), "wins")?;
        let routes = prefix_list(
            field_any(settings, inbound, &["advertise_routes", "advertiseRoutes"]),
            "advertise_routes",
        )?;
        let search_domains = string_list(
            field_any(settings, inbound, &["search_domains", "searchDomains"]),
            "search_domains",
        )?;
        let eap_block = match field_any(settings, inbound, &["eap_tls", "eapTls"]) {
            None | Some(Json::Null) => None,
            Some(eap @ Json::Obj(_)) => Some(eap),
            Some(_) => return Err("`eap_tls` is not an object".to_owned()),
        };
        let inner = eap_server_identity(identity.certs.clone());
        let peap = inner
            .raw_server_config(None)
            .map_err(|error| format!("eap_tls: {error}"))?;
        let mut eap = EapTlsConfig {
            client: None,
            client_cert: false,
            client_identity: None,
            server: Some(Arc::new(peap)),
            server_client_auth: None,
            server_verifies_client: false,
        };
        let mut eap_anchors = None;
        if let Some(eap_block) = eap_block {
            let anchors = server_client_cas(eap_block)?;
            let raw = inner
                .raw_server_config(Some(&anchors))
                .map_err(|error| format!("eap_tls: {error}"))?;
            eap.server_client_auth = Some(Arc::new(raw));
            eap.server_verifies_client = true;
            eap_anchors = Some(anchors);
        }
        let mut auth = AuthConfig::default();
        auth.server = true;
        auth.users = users;
        auth.methods = methods;
        auth.eap = Some(eap);
        auth.validate()
            .map_err(|error| format!("authentication: {error}"))?;
        Ok(Self {
            identity,
            client_auth,
            eap_anchors,
            auth,
            pool: Arc::new(Mutex::new(pool)),
            mppe,
            mtu,
            local_addresses,
            dns,
            wins,
            routes,
            search_domains,
        })
    }

    fn device(&self) -> DeviceConfig {
        DeviceConfig {
            secret: [0; 32],
            addresses: self
                .local_addresses
                .iter()
                .map(|(address, _)| *address)
                .collect(),
            peers: Vec::new(),
            mtu: self.mtu as usize,
            reserved: [0; 3],
            is_client: Some(false),
            no_kernel_tun: true,
            large_segments: false,
            dns: self.dns.clone(),
        }
    }
}

pub(crate) fn serve_inbound(
    address: &str,
    inbound: &Json,
    path: &str,
    out: Outbound,
    stop: Option<&Arc<crate::proxy::Stop>>,
) -> bool {
    let config = match ServerConfig::parse(inbound) {
        Ok(config) => Arc::new(config),
        Err(error) => {
            eprintln!("sstp inbound in {path}: {error}");
            return false;
        }
    };
    let target = match crate::conn::parse_target(address) {
        Ok(target) => target,
        Err(error) => {
            eprintln!("sstp inbound in {path} cannot resolve {address}: {error}");
            return false;
        }
    };
    let listener = match crate::conn::Listener::bind(&target) {
        Ok(listener) => listener,
        Err(error) => {
            eprintln!("sstp inbound in {path} cannot listen on {address}: {error}");
            return false;
        }
    };
    let halted = stop.map_or_else(|| Arc::new(AtomicBool::new(false)), |stop| stop.shared());
    let live = Arc::new(AtomicUsize::new(0));
    let gate = Arc::new(StartGate::new());
    let worker_gate = Arc::clone(&gate);
    let worker_stop = stop.cloned();
    let listener_thread = std::thread::Builder::new()
        .name("ferrox-sstp-listen".to_owned())
        .spawn(move || {
            if !worker_gate.wait() {
                return;
            }
            let mut exit = ListenerExit { stop: worker_stop };
            for stream in listener.incoming() {
                if halted.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(stream) = stream else {
                    continue;
                };
                let session = match exit.stop.as_ref() {
                    None => None,
                    Some(stop) => match stop.track_session(&stream) {
                        Some(session) => Some(session),
                        None if stop.tracks_sessions() => continue,
                        None => None,
                    },
                };
                let Some(slot) = admit_slot(&live, MAX_TCP_SESSIONS) else {
                    continue;
                };
                let config = Arc::clone(&config);
                let out = out.clone();
                let halted = Arc::clone(&halted);
                let _ = std::thread::Builder::new()
                    .name("ferrox-sstp-session".to_owned())
                    .spawn(move || {
                        let _slot = slot;
                        let _session = session;
                        serve_session(stream, &config, &out, &halted);
                    });
            }
            drop(listener);
            exit.close();
        });
    if listener_thread.is_err() {
        eprintln!("sstp inbound in {path} cannot start the listener thread");
        gate.release(false);
        return false;
    }
    gate.release(true);
    true
}

struct ListenerExit {
    stop: Option<Arc<crate::proxy::Stop>>,
}

impl ListenerExit {
    fn close(&mut self) {
        if let Some(stop) = self.stop.take() {
            stop.mark_closed();
        }
    }
}

impl Drop for ListenerExit {
    fn drop(&mut self) {
        self.close();
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StartState {
    Waiting,
    Serve,
    Abort,
}

struct StartGate {
    state: Mutex<StartState>,
    ready: Condvar,
}

impl StartGate {
    fn new() -> Self {
        Self {
            state: Mutex::new(StartState::Waiting),
            ready: Condvar::new(),
        }
    }

    fn wait(&self) -> bool {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while *state == StartState::Waiting {
            state = self
                .ready
                .wait(state)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        *state == StartState::Serve
    }

    fn release(&self, serve: bool) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *state = if serve {
            StartState::Serve
        } else {
            StartState::Abort
        };
        drop(state);
        self.ready.notify_all();
    }
}

struct WorkerSlot(Arc<AtomicUsize>);

impl Drop for WorkerSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn admit_slot(live: &Arc<AtomicUsize>, cap: usize) -> Option<WorkerSlot> {
    live.try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
        (current < cap).then_some(current + 1)
    })
    .ok()
    .map(|_| WorkerSlot(Arc::clone(live)))
}

#[allow(clippy::too_many_lines)]
fn serve_session(
    stream: Connection,
    config: &Arc<ServerConfig>,
    out: &Outbound,
    halted: &Arc<AtomicBool>,
) {
    let _ = stream.set_nodelay(true);
    let Ok(raw) = stream.try_clone() else {
        return;
    };
    if raw.set_read_timeout(Some(HANDSHAKE_TIMEOUT)).is_err() {
        return;
    }
    if raw.set_write_timeout(Some(HANDSHAKE_TIMEOUT)).is_err() {
        return;
    }
    let wake = Wake::new();
    let has_wake = wake.is_some();
    let wait_ms = Arc::new(AtomicU64::new(timeout_millis(HANDSHAKE_TIMEOUT)));
    let stream = WokenIo::new(stream, wake.clone(), Arc::clone(&wait_ms));
    let Ok(mut provider) = ferrox_core::tls::accept_with_client_auth(
        config.identity.as_ref(),
        &config.client_auth,
        stream,
    ) else {
        return;
    };
    if provider.handshake().is_err() {
        return;
    }
    wait_ms.store(timeout_millis(IO_POLL), Ordering::Relaxed);
    let sni = provider
        .sni()
        .and_then(|name| std::str::from_utf8(name).ok());
    let Some(entry) = config.identity.entry_for_sni(sni) else {
        eprintln!("sstp session: no certificate for SNI {sni:?}");
        return;
    };
    let Some(leaf) = entry.cert_chain.first().cloned() else {
        eprintln!("sstp session: certificate chain is empty for SNI {sni:?}");
        return;
    };
    let mut auth = config.auth.clone();
    if let Some(eap) = auth.eap.as_mut() {
        let identity = eap_server_identity(vec![entry]);
        match identity.raw_server_config(None) {
            Ok(server) => eap.server = Some(Arc::new(server)),
            Err(error) => {
                eprintln!("sstp session: EAP TLS server: {error}");
                return;
            }
        }
        if let Some(anchors) = &config.eap_anchors {
            match identity.raw_server_config(Some(anchors)) {
                Ok(server) => eap.server_client_auth = Some(Arc::new(server)),
                Err(error) => {
                    eprintln!("sstp session: EAP TLS client authentication: {error}");
                    return;
                }
            }
        }
    }
    let mut call = match Call::new(
        provider,
        true,
        "",
        auth,
        config.mtu,
        leaf,
        Setup::Server {
            pool: Arc::clone(&config.pool),
            mppe: config.mppe,
            dns: config.dns.clone(),
            wins: config.wins.clone(),
            routes: config.routes.clone(),
            search_domains: config.search_domains.clone(),
        },
        Instant::now(),
    ) {
        Ok(call) => call,
        Err(error) => {
            eprintln!("sstp session: {error}");
            return;
        }
    };
    if raw.set_read_timeout(Some(IO_POLL)).is_err() {
        return;
    }
    if raw.set_write_timeout(Some(WRITE_TIMEOUT)).is_err() {
        return;
    }
    let device = config.device();
    let fragment = device.mtu;
    let (to_tunnel, from_tunnel) = mpsc::sync_channel::<Buf>(SERVER_DATA_BATCH);
    let to_tunnel: ToTunnel = match &wake {
        Some(wake) => ToTunnel::shared_woken(to_tunnel, Arc::clone(wake)),
        None => ToTunnel::shared(to_tunnel),
    };
    let (packets_tx, packets_rx) = mpsc::sync_channel::<Packet>(256);
    let session_stop = Arc::new(AtomicBool::new(false));
    let stack_stop = Arc::clone(&session_stop);
    let stack_out = out.clone();
    let stack_wake = Wake::new();
    let stack_wake_for_thread = stack_wake.clone();
    let stack = std::thread::Builder::new()
        .name("ferrox-sstp-stack".to_owned())
        .spawn(move || {
            wg_stack::server(
                device,
                to_tunnel,
                packets_rx,
                stack_out,
                0,
                fragment,
                None,
                Some(stack_stop),
                false,
                None,
                false,
                None,
                stack_wake_for_thread,
            );
        });
    if stack.is_err() {
        eprintln!("sstp session: cannot start the stack thread");
        return;
    }
    run_server_call(
        &mut call,
        &raw,
        &from_tunnel,
        &packets_tx,
        &session_stop,
        halted,
        &wait_ms,
        has_wake,
        stack_wake.as_deref(),
    );
    session_stop.store(true, Ordering::Relaxed);
    drop(packets_tx);
}

#[allow(clippy::too_many_arguments)]
fn run_server_call<S: Read + Write + RecordAlignment>(
    call: &mut Call<S>,
    raw: &Connection,
    from_tunnel: &Receiver<Buf>,
    packets: &SyncSender<Packet>,
    stop: &AtomicBool,
    halted: &Arc<AtomicBool>,
    wait_ms: &AtomicU64,
    wake_enabled: bool,
    stack_wake: Option<&Wake>,
) {
    let mut read_wait = Some(IO_POLL);
    let mut active_until = Instant::now() + ACTIVE_HOLD;
    let mut outbound = Vec::with_capacity(SERVER_DATA_BATCH);
    let mut grouped = Vec::with_capacity(SERVER_DATA_BATCH);
    loop {
        if stop.load(Ordering::Relaxed) || halted.load(Ordering::Relaxed) {
            call.terminate();
            call.disconnect();
            return;
        }
        let now = Instant::now();
        while outbound.len() < SERVER_DATA_BATCH {
            match from_tunnel.try_recv() {
                Ok(packet) => outbound.push(packet),
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => return,
            }
        }
        let full_batch = outbound.len() == SERVER_DATA_BATCH;
        if !outbound.is_empty() && (!wake_enabled || full_batch) {
            group_flows(&mut outbound, &mut grouped);
            if let Err(error) = call.send_ips(outbound.iter().map(|packet| &packet[..])) {
                eprintln!("sstp session: {error}");
                return;
            }
            outbound.clear();
            active_until = now + ACTIVE_HOLD;
        }
        if let Err(error) = call.tick(now) {
            if should_disconnect(&error) {
                call.disconnect();
            }
            eprintln!("sstp session: {error}");
            return;
        }
        if wake_enabled {
            wait_ms.store(
                tunnel_wait_ms(full_batch || !outbound.is_empty()),
                Ordering::Relaxed,
            );
        } else {
            let wait = if now < active_until {
                ACTIVE_POLL
            } else {
                IO_POLL
            };
            if let Err(error) = arm_read_timeout(raw, &mut read_wait, wait) {
                eprintln!("sstp session: cannot arm the tunnel read timeout: {error}");
                return;
            }
        }
        match call.poll_packet() {
            Ok(Some((message, packet))) => {
                active_until = Instant::now() + ACTIVE_HOLD;
                match call.handle_packet(message, packet, now) {
                    Ok(Some((payload, at))) => {
                        if packets
                            .send(Packet {
                                peer: [0; 32],
                                bytes: Buf::Bytes(payload),
                                at,
                            })
                            .is_err()
                        {
                            return;
                        }
                        if let Some(wake) = stack_wake {
                            wake.post();
                        }
                    }
                    Ok(None) => {}
                    Err(error) => {
                        if should_disconnect(&error) {
                            call.disconnect();
                        }
                        eprintln!("sstp session: {error}");
                        return;
                    }
                }
            }
            Ok(None) => {
                if !outbound.is_empty() {
                    group_flows(&mut outbound, &mut grouped);
                    if let Err(error) = call.send_ips(outbound.iter().map(|packet| &packet[..])) {
                        eprintln!("sstp session: {error}");
                        return;
                    }
                    outbound.clear();
                    active_until = Instant::now() + ACTIVE_HOLD;
                }
            }
            Err(error) => {
                eprintln!("sstp session: {error}");
                return;
            }
        }
    }
}

fn flow_tag(packet: &[u8]) -> Option<u64> {
    if wg_stack::ipv4_fragment(packet) {
        return None;
    }
    let (source, source_port, destination, destination_port, _) = wg_stack::tcp_flow(packet)?;
    let mut tag = (u64::from(source_port) << 48) | (u64::from(destination_port) << 32);
    match (source, destination) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            let addresses = (u64::from(u32::from_ne_bytes(a.octets())) << 32)
                | u64::from(u32::from_ne_bytes(b.octets()));
            tag ^= addresses.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            let a = a.octets();
            let b = b.octets();
            for bytes in [a, b] {
                for chunk in bytes.as_chunks::<8>().0 {
                    tag = tag.rotate_left(11) ^ u64::from_ne_bytes(*chunk);
                }
            }
        }
        _ => return None,
    }
    Some(tag)
}

/// Reorder a batch so each flow's packets reach the peer together.
fn group_flows<T: AsRef<[u8]> + Default>(packets: &mut Vec<T>, scratch: &mut Vec<T>) {
    let len = packets.len();
    if !(2..=SERVER_DATA_BATCH).contains(&len) {
        return;
    }
    let mut keys = [0u64; SERVER_DATA_BATCH];
    let mut ids = [0u16; SERVER_DATA_BATCH];
    let mut counts = [0u16; SERVER_DATA_BATCH];
    let mut flows = 0usize;
    for (slot, packet) in packets.iter().enumerate() {
        let Some(tag) = flow_tag(packet.as_ref()) else {
            return;
        };
        let mut id = 0usize;
        while id < flows && keys[id] != tag {
            id += 1;
        }
        if id == flows {
            keys[id] = tag;
            flows += 1;
        }
        let Ok(id) = u16::try_from(id) else {
            return;
        };
        ids[slot] = id;
        counts[usize::from(id)] += 1;
    }
    let mut offsets = [0u16; SERVER_DATA_BATCH];
    let mut next = 0u16;
    for (offset, &count) in offsets.iter_mut().zip(counts.iter()).take(flows) {
        *offset = next;
        next += count;
    }
    scratch.clear();
    scratch.extend((0..len).map(|_| T::default()));
    for (slot, &id) in ids[..len].iter().enumerate() {
        let id = usize::from(id);
        let at = usize::from(offsets[id]);
        offsets[id] += 1;
        scratch[at] = std::mem::take(&mut packets[slot]);
    }
    std::mem::swap(packets, scratch);
}

fn first_field<'a>(settings: Option<&'a Json>, root: &'a Json, keys: &[&str]) -> Option<&'a Json> {
    keys.iter().find_map(|key| {
        settings
            .and_then(|settings| settings.get(key))
            .or_else(|| root.get(key))
    })
}

fn client_field<'a>(
    settings: Option<&'a Json>,
    root: &'a Json,
    entry: Option<&'a Json>,
    keys: &[&str],
) -> Option<&'a Json> {
    first_field(settings, root, keys)
        .or_else(|| entry.and_then(|entry| keys.iter().find_map(|key| entry.get(key))))
}

fn field_any<'a>(settings: Option<&'a Json>, root: &'a Json, keys: &[&str]) -> Option<&'a Json> {
    first_field(settings, root, keys)
}

fn string_field(
    settings: Option<&Json>,
    root: &Json,
    keys: &[&str],
) -> Result<Option<String>, String> {
    string_value(first_field(settings, root, keys), keys[0])
}

fn string_value(value: Option<&Json>, field: &str) -> Result<Option<String>, String> {
    match value {
        None | Some(Json::Null) => Ok(None),
        Some(Json::Str(value)) => Ok(Some(value.clone())),
        Some(_) => Err(format!("`{field}` is not a string")),
    }
}

fn bool_field(settings: Option<&Json>, root: &Json, keys: &[&str]) -> Result<Option<bool>, String> {
    bool_value(first_field(settings, root, keys), keys[0])
}

fn bool_value(value: Option<&Json>, field: &str) -> Result<Option<bool>, String> {
    match value {
        None | Some(Json::Null) => Ok(None),
        Some(Json::Bool(value)) => Ok(Some(*value)),
        Some(_) => Err(format!("`{field}` is not a bool")),
    }
}

fn string_list(value: Option<&Json>, field: &str) -> Result<Vec<String>, String> {
    match value {
        None | Some(Json::Null) => Ok(Vec::new()),
        Some(Json::Str(text)) => {
            if text.is_empty() {
                Ok(Vec::new())
            } else {
                Ok(vec![text.clone()])
            }
        }
        Some(Json::Arr(items)) => items
            .iter()
            .map(|item| {
                item.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| format!("`{field}` entries must be strings"))
            })
            .collect(),
        Some(_) => Err(format!("`{field}` is not a string or list of strings")),
    }
}

fn prefix_list(value: Option<&Json>, field: &str) -> Result<Vec<(IpAddr, u8)>, String> {
    let mut prefixes = Vec::new();
    for text in string_list(value, field)? {
        let prefix = parse_prefix(&text).map_err(|error| format!("{field}: {error}"))?;
        prefixes.push(prefix);
    }
    Ok(prefixes)
}

fn ip_list(value: Option<&Json>, field: &str) -> Result<Vec<IpAddr>, String> {
    let mut addresses = Vec::new();
    for text in string_list(value, field)? {
        let address = parse_address(&text).map_err(|error| format!("{field}: {error}"))?;
        addresses.push(address);
    }
    Ok(addresses)
}

fn parse_port(value: &Json) -> Option<u16> {
    value
        .as_port()
        .or_else(|| value.as_str().and_then(|text| text.trim().parse().ok()))
}

fn server_entry<'a>(settings: Option<&'a Json>, outbound: &'a Json) -> &'a Json {
    if let Some(server) = settings
        .and_then(|settings| settings.get("servers"))
        .and_then(Json::as_arr)
        .and_then(|servers| servers.first())
    {
        return server;
    }
    if let Some(server) = settings
        .and_then(|settings| settings.get("server"))
        .filter(|value| matches!(value, Json::Obj(_)))
    {
        return server;
    }
    if let Some(server) = outbound
        .get("server")
        .filter(|value| matches!(value, Json::Obj(_)))
    {
        return server;
    }
    settings.unwrap_or(outbound)
}

fn split_host_port(raw: &str) -> Result<(String, Option<u16>), String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err("the SSTP server address is empty".to_owned());
    }
    if raw.contains("://") || raw.contains('/') || raw.contains('?') || raw.contains('#') {
        return Err("the SSTP server address has a scheme, path, query or fragment".to_owned());
    }
    if let Some(rest) = raw.strip_prefix('[') {
        let end = rest
            .find(']')
            .ok_or("the SSTP server's IPv6 literal is not closed")?;
        let host = rest[..end].to_owned();
        let port = match rest.get(end + 1..) {
            None | Some("") => None,
            Some(rest) => Some(
                rest.strip_prefix(':')
                    .ok_or("the SSTP server's IPv6 literal has trailing bytes")?
                    .parse()
                    .map_err(|_| "the SSTP server's port is not a number".to_owned())?,
            ),
        };
        return Ok((host, port));
    }
    if raw.matches(':').count() == 1 {
        let (host, port) = raw
            .rsplit_once(':')
            .ok_or("the SSTP server address is malformed")?;
        if port.bytes().all(|byte| byte.is_ascii_digit()) {
            let port = port
                .parse()
                .map_err(|_| "the SSTP server's port is not a number".to_owned())?;
            return Ok((host.to_owned(), Some(port)));
        }
    }
    Ok((raw.to_owned(), None))
}

fn client_tls(outbound: &Json, address: &str) -> Result<Arc<TlsConfig>, String> {
    if outbound.get("streamSettings").is_some() {
        let configuration = crate::config::outbound_tls(outbound, address)?;
        let mut configuration = (*configuration).clone();
        if configuration.alpn.is_empty() {
            configuration.alpn = Arc::from(vec![DEFAULT_ALPN.to_vec()]);
        }
        return Ok(Arc::new(configuration));
    }
    let tls = outbound
        .get("tls")
        .ok_or("no streamSettings or tls block in the SSTP outbound")?;
    if tls.get("enabled").and_then(Json::as_bool) == Some(false) {
        return Err("the SSTP outbound requires TLS".to_owned());
    }
    flat_tls(tls, address, Some(DEFAULT_ALPN), true)
}

#[allow(clippy::too_many_lines)]
fn flat_tls(
    block: &Json,
    default_server_name: &str,
    default_alpn: Option<&[u8]>,
    require_enabled: bool,
) -> Result<Arc<TlsConfig>, String> {
    if require_enabled && block.get("enabled").and_then(Json::as_bool) == Some(false) {
        return Err("the SSTP TLS block is disabled".to_owned());
    }
    let server_name = block
        .get("server_name")
        .or_else(|| block.get("serverName"))
        .and_then(Json::as_str)
        .filter(|value| !value.is_empty())
        .unwrap_or(default_server_name)
        .to_owned();
    let insecure = block
        .get("insecure")
        .or_else(|| block.get("allowInsecure"))
        .and_then(Json::as_bool)
        .unwrap_or(false);
    let omit_sni = block
        .get("disable_sni")
        .or_else(|| block.get("disableSni"))
        .and_then(Json::as_bool)
        .unwrap_or(false);
    let cert_pins: Arc<[[u8; 32]]> =
        crate::shadowtls::pins(block.get("certificate_sha256"), "certificate_sha256")?.into();
    let spki_strings = crate::shadowtls::strict_pin_strings(
        block.get("certificate_public_key_sha256"),
        "certificate_public_key_sha256",
    )?;
    let has_spki = !spki_strings.is_empty();
    let spki_pins = ferrox_core::foxy::pin::Pins::parse_checked(spki_strings)
        .ok_or("certificate_public_key_sha256 is not base64 over 32 bytes")?;
    let pinned = !cert_pins.is_empty() || has_spki;
    let names_roots = block
        .get("certificate")
        .is_some_and(|value| !matches!(value, Json::Arr(items) if items.is_empty()))
        || block
            .get("certificate_path")
            .or_else(|| block.get("certificatePath"))
            .is_some_and(|value| match value {
                Json::Str(path) => !path.is_empty(),
                Json::Arr(items) => !items.is_empty(),
                _ => false,
            });
    if pinned && names_roots {
        return Err(
            "certificate_sha256 or certificate_public_key_sha256 conflicts with certificate or certificate_path"
                .to_owned(),
        );
    }
    let roots = flat_roots(block, insecure && !pinned)?;
    if roots.is_empty() && !insecure && !pinned {
        return Err(
            "no certificate authorities: certificate/certificate_path names none and the system roots are empty"
                .to_owned(),
        );
    }
    let mut alpn = match block.get("alpn") {
        Some(value) => string_list(Some(value), "alpn")?
            .into_iter()
            .filter(|item| !item.is_empty())
            .map(String::into_bytes)
            .collect::<Vec<_>>(),
        None => Vec::new(),
    };
    if alpn.is_empty()
        && let Some(default) = default_alpn
    {
        alpn.push(default.to_vec());
    }
    let client_cert = flat_client_cert(block)?;
    let min_version = flat_version(block, &["min_version", "minVersion"])?;
    let max_version = flat_version(block, &["max_version", "maxVersion"])?;
    let resumption = block
        .get("enable_session_resumption")
        .or_else(|| block.get("enableSessionResumption"))
        .and_then(Json::as_bool)
        .unwrap_or(false);
    let fingerprint_name = block
        .get("fingerprint")
        .and_then(Json::as_str)
        .filter(|name| !name.trim().is_empty())
        .or_else(|| {
            let utls = block.get("utls")?;
            if utls.get("enabled").and_then(Json::as_bool) != Some(true) {
                return None;
            }
            utls.get("fingerprint")
                .and_then(Json::as_str)
                .filter(|name| !name.trim().is_empty())
        });
    let fingerprint =
        match fingerprint_name {
            Some(name) => Some(Fingerprint::resolve(name).ok_or_else(|| {
                format!("unknown fingerprint: {}", name.trim().to_ascii_lowercase())
            })?),
            None => None,
        };
    let cipher_suites = cipher_suites_for(
        block
            .get("cipher_suites")
            .or_else(|| block.get("cipherSuites")),
        min_version.unwrap_or(0x0301),
        max_version.unwrap_or(0x0304),
    );
    let curves = curve_preferences(
        block
            .get("curve_preferences")
            .or_else(|| block.get("curvePreferences")),
        fingerprint.is_some_and(Fingerprint::is_shaped),
    )?;
    Ok(Arc::new(TlsConfig {
        server_name,
        omit_sni,
        alpn: Arc::from(alpn),
        roots,
        cert_pins,
        spki_pins,
        insecure: insecure || pinned,
        resumption,
        fingerprint,
        cipher_suites: cipher_suites.into(),
        curves,
        min_version,
        max_version,
        client_cert,
        ..TlsConfig::default()
    }))
}

fn flat_roots(block: &Json, insecure: bool) -> Result<Anchors, String> {
    if insecure {
        return Ok(Arc::from(Vec::new()));
    }
    let mut pem = Vec::new();
    if let Some(value) = block.get("certificate") {
        append_pem(value, &mut pem)?;
    }
    if pem.is_empty()
        && let Some(value) = block
            .get("certificate_path")
            .or_else(|| block.get("certificatePath"))
    {
        for path in string_list(Some(value), "certificate_path")? {
            let bytes = crate::config::read_cert_file(&path)
                .ok_or_else(|| format!("certificate_path `{path}` cannot be read"))?;
            pem.extend_from_slice(&bytes);
            if !pem.ends_with(b"\n") {
                pem.push(b'\n');
            }
        }
    }
    if pem.is_empty() {
        if block
            .get("system_trust_disabled")
            .and_then(Json::as_bool)
            .unwrap_or(false)
        {
            return Ok(Arc::from(Vec::new()));
        }
        return Ok(crate::quic::system_roots());
    }
    let mut roots: Anchors = crate::quic::parse_ca_pem(&pem).into();
    if roots.is_empty() {
        return Err("certificate carries no certificate authority".to_owned());
    }
    if !block
        .get("system_trust_disabled")
        .and_then(Json::as_bool)
        .unwrap_or(false)
    {
        let system = crate::quic::system_roots();
        if !system.is_empty() {
            let mut all = Vec::with_capacity(system.len() + roots.len());
            all.extend(system.iter().cloned());
            all.extend(roots.iter().cloned());
            roots = all.into();
        }
    }
    Ok(roots)
}

fn append_pem(value: &Json, pem: &mut Vec<u8>) -> Result<(), String> {
    match value {
        Json::Str(text) => {
            if !text.is_empty() {
                pem.extend_from_slice(text.as_bytes());
                if !pem.ends_with(b"\n") {
                    pem.push(b'\n');
                }
            }
            Ok(())
        }
        Json::Arr(items) => {
            for item in items {
                let text = item
                    .as_str()
                    .ok_or("certificate list entries must be strings")?;
                if text.is_empty() {
                    continue;
                }
                pem.extend_from_slice(text.as_bytes());
                pem.push(b'\n');
            }
            Ok(())
        }
        _ => Err("certificate must be a string or list of strings".to_owned()),
    }
}

fn flat_client_cert(block: &Json) -> Result<Option<Arc<CertEntry>>, String> {
    let certificate_value = block
        .get("client_certificate")
        .or_else(|| block.get("clientCertificate"));
    let key_value = block.get("client_key").or_else(|| block.get("clientKey"));
    let certificate = match certificate_value {
        Some(value) => Some(string_list(Some(value), "client_certificate")?.join("\n")),
        None => None,
    }
    .filter(|value| !value.is_empty());
    let key = match key_value {
        Some(value) => Some(string_list(Some(value), "client_key")?.join("\n")),
        None => None,
    }
    .filter(|value| !value.is_empty());
    if certificate.is_some() || key.is_some() {
        let (Some(certificate), Some(key)) = (certificate, key) else {
            return Err(
                "a client certificate needs both client_certificate and client_key".to_owned(),
            );
        };
        let entry = ferrox_core::tls::parse_pem_entry(certificate.as_bytes(), key.as_bytes())
            .map_err(|error| format!("client certificate: {error}"))?;
        return Ok(Some(Arc::new(entry)));
    }
    let certificate_path = block
        .get("client_certificate_path")
        .or_else(|| block.get("clientCertificatePath"));
    let key_path = block
        .get("client_key_path")
        .or_else(|| block.get("clientKeyPath"));
    let certificate_path = match certificate_path {
        Some(value) => string_list(Some(value), "client_certificate_path")?
            .into_iter()
            .next(),
        None => None,
    };
    let key_path = match key_path {
        Some(value) => string_list(Some(value), "client_key_path")?
            .into_iter()
            .next(),
        None => None,
    };
    if certificate_path.is_some() || key_path.is_some() {
        let (Some(certificate_path), Some(key_path)) = (certificate_path, key_path) else {
            return Err(
                "a client certificate needs both client_certificate_path and client_key_path"
                    .to_owned(),
            );
        };
        let certificate = crate::config::read_cert_file(&certificate_path).ok_or_else(|| {
            format!("client_certificate_path `{certificate_path}` cannot be read")
        })?;
        let key = crate::config::read_cert_file(&key_path)
            .ok_or_else(|| format!("client_key_path `{key_path}` cannot be read"))?;
        let entry = ferrox_core::tls::parse_pem_entry(&certificate, &key)
            .map_err(|error| format!("client certificate: {error}"))?;
        return Ok(Some(Arc::new(entry)));
    }
    Ok(None)
}

fn flat_version(block: &Json, keys: &[&str]) -> Result<Option<u16>, String> {
    let value = keys.iter().find_map(|key| block.get(key));
    let Some(value) = value.filter(|value| !matches!(value, Json::Null)) else {
        return Ok(None);
    };
    let text = value
        .as_str()
        .ok_or_else(|| format!("`{}` is not a string", keys[0]))?;
    match text
        .trim()
        .trim_start_matches("tls")
        .trim_start_matches('v')
    {
        "1.0" => Ok(Some(0x0301)),
        "1.1" => Ok(Some(0x0302)),
        "1.2" => Ok(Some(0x0303)),
        "1.3" => Ok(Some(0x0304)),
        _ => Err(format!("unsupported TLS version `{text}`")),
    }
}

fn curve_preferences(list: Option<&Json>, shaped: bool) -> Result<Arc<[u16]>, String> {
    let Some(list) = list else {
        return Ok(Arc::default());
    };
    let names: Vec<&str> = match list {
        Json::Str(text) => text.split(',').map(str::trim).collect(),
        Json::Arr(items) => {
            let mut names = Vec::with_capacity(items.len());
            for item in items {
                names.push(
                    item.as_str()
                        .ok_or_else(|| "curve_preferences is not a list of strings".to_owned())?,
                );
            }
            names
        }
        _ => return Err("curve_preferences is not a list of strings".to_owned()),
    };
    let mut groups: Vec<u16> = Vec::with_capacity(names.len());
    for name in names.into_iter().filter(|name| !name.is_empty()) {
        let Some(group) = crate::config::curve_id(name) else {
            eprintln!("unsupported curve name: {name}");
            continue;
        };
        if !ferrox_core::tls::curve_supported(group, shaped) {
            eprintln!("curve_preferences: {name} is not wired; the hello keeps its own groups");
            continue;
        }
        if !groups.contains(&group) {
            groups.push(group);
        }
    }
    Ok(groups.into())
}

fn cipher_suites_for(list: Option<&Json>, min: u16, max: u16) -> Vec<u16> {
    let Some(text) = list.and_then(|value| match value {
        Json::Str(text) => Some(text.replace(',', ":")),
        Json::Arr(items) => {
            let mut names = Vec::with_capacity(items.len());
            for item in items {
                names.push(item.as_str()?.to_owned());
            }
            Some(names.join(":"))
        }
        _ => None,
    }) else {
        return Vec::new();
    };
    if text.is_empty() {
        return Vec::new();
    }
    let parsed = ferrox_core::tls::cipher_suites::parse(&text);
    ferrox_core::tls::cipher_suites::hello_ids(&parsed, min, max, true)
}

fn eap_server_identity(certs: Vec<CertEntry>) -> TlsServerConfig {
    TlsServerConfig {
        certs,
        alpn: Vec::new(),
        min_version: None,
        max_version: None,
        cipher_suites: Vec::new(),
        curves: Vec::new(),
        send_tickets: true,
        reject_unknown_sni: false,
        server_config_cache: Arc::default(),
        issuer: None,
        ech_server_keys: None,
        master_key_log: None,
        kernel_tx: false,
        kernel_rx: false,
    }
}

fn server_identity(inbound: &Json) -> Result<Arc<TlsServerConfig>, String> {
    if inbound.get("streamSettings").is_some() {
        let mut identity = crate::config::inbound_tls_identity(inbound)
            .ok_or("unreadable SSTP TLS identity (certificate and key required)")?
            .as_ref()
            .clone();
        if identity.alpn.is_empty() {
            identity.alpn = vec![DEFAULT_ALPN.to_vec()];
        }
        return Ok(Arc::new(identity));
    }
    let tls = inbound
        .get("tls")
        .ok_or("the SSTP inbound has no streamSettings or tls block")?;
    if tls.get("enabled").and_then(Json::as_bool) == Some(false) {
        return Err("the SSTP inbound TLS block is disabled".to_owned());
    }
    let pairs = flat_server_tls_settings(tls)?;
    let synthetic = Json::Obj(vec![(
        "streamSettings".to_owned(),
        Json::Obj(vec![
            ("security".to_owned(), Json::Str("tls".to_owned())),
            ("tlsSettings".to_owned(), Json::Obj(pairs)),
        ]),
    )]);
    let mut identity = crate::config::inbound_tls_identity(&synthetic)
        .ok_or("unreadable SSTP TLS identity (certificate and key required)")?
        .as_ref()
        .clone();
    if identity.alpn.is_empty() {
        identity.alpn = vec![DEFAULT_ALPN.to_vec()];
    }
    Ok(Arc::new(identity))
}

#[allow(clippy::too_many_lines)]
fn server_client_auth(inbound: &Json) -> Result<ServerClientAuth, String> {
    let tls = if inbound.get("streamSettings").is_some() {
        inbound
            .get("streamSettings")
            .and_then(|stream| stream.get("tlsSettings"))
    } else {
        inbound.get("tls")
    };
    let Some(tls) = tls.filter(|tls| !matches!(tls, Json::Null)) else {
        return Ok(ServerClientAuth::default());
    };
    let mode = match string_field(
        None,
        tls,
        &["client_authentication", "clientAuthentication"],
    )? {
        None => ClientAuthMode::NoClientCert,
        Some(value) => match value.as_str() {
            "no" => ClientAuthMode::NoClientCert,
            "request" => ClientAuthMode::RequestClientCert,
            "require-any" => ClientAuthMode::RequireAnyClientCert,
            "verify-if-given" => ClientAuthMode::VerifyIfGiven,
            "require-and-verify" => ClientAuthMode::RequireAndVerify,
            _ => return Err(format!("unknown client authentication type: {value}")),
        },
    };
    let inline = string_list(
        first_field(None, tls, &["client_certificate", "clientCertificate"]),
        "client_certificate",
    )?;
    let paths = string_list(
        first_field(
            None,
            tls,
            &["client_certificate_path", "clientCertificatePath"],
        ),
        "client_certificate_path",
    )?;
    let cert_pins = client_auth_pins(
        tls,
        &["client_certificate_sha256", "clientCertificateSha256"],
        "client_certificate_sha256",
    )?;
    let spki_pins = client_auth_pins(
        tls,
        &[
            "client_certificate_public_key_sha256",
            "clientCertificatePublicKeySha256",
        ],
        "client_certificate_public_key_sha256",
    )?;
    let configured =
        !inline.is_empty() || !paths.is_empty() || !cert_pins.is_empty() || !spki_pins.is_empty();
    let mode = if mode == ClientAuthMode::NoClientCert && configured {
        ClientAuthMode::RequireAndVerify
    } else {
        mode
    };
    let mut auth = ServerClientAuth {
        mode,
        cert_pins,
        spki_pins,
        ..ServerClientAuth::default()
    };
    if !matches!(
        mode,
        ClientAuthMode::VerifyIfGiven | ClientAuthMode::RequireAndVerify
    ) {
        return Ok(auth);
    }
    if (!auth.cert_pins.is_empty() || !auth.spki_pins.is_empty())
        && (!inline.is_empty() || !paths.is_empty())
    {
        return Err(
            "client_certificate_sha256 or client_certificate_public_key_sha256 is conflict with \
             client_certificate or client_certificate_path"
                .to_owned(),
        );
    }
    if !inline.is_empty() {
        let mut pem = Vec::new();
        for value in inline {
            pem.extend_from_slice(value.as_bytes());
            pem.push(b'\n');
        }
        auth.client_ca = crate::quic::parse_ca_pem(&pem);
        if auth.client_ca.is_empty() {
            return Err("invalid client certificate strings".to_owned());
        }
    } else if !paths.is_empty() {
        for path in paths {
            let bytes = crate::config::read_cert_file(&path).ok_or_else(|| {
                format!("read client certificate from {path}: file cannot be read")
            })?;
            let parsed = crate::quic::parse_ca_pem(&bytes);
            if parsed.is_empty() {
                return Err(format!("invalid client certificate file: {path}"));
            }
            auth.client_ca.extend(parsed);
        }
    } else if auth.cert_pins.is_empty() && auth.spki_pins.is_empty() {
        return Err(
            "missing client_certificate, client_certificate_path, client_certificate_sha256 or \
             client_certificate_public_key_sha256 for client authentication"
                .to_owned(),
        );
    }
    Ok(auth)
}

fn client_auth_pins(tls: &Json, keys: &[&str], field: &str) -> Result<Vec<[u8; 32]>, String> {
    let mut pins = Vec::new();
    for value in string_list(first_field(None, tls, keys), field)? {
        let decoded = ferrox_core::b64::decode(value.as_bytes())
            .ok_or_else(|| format!("`{field}` contains invalid base64"))?;
        let pin = <[u8; 32]>::try_from(decoded.as_slice())
            .map_err(|_| format!("`{field}` entries must be 32 bytes"))?;
        pins.push(pin);
    }
    Ok(pins)
}

fn flat_server_tls_settings(tls: &Json) -> Result<Vec<(String, Json)>, String> {
    let mut pairs = Vec::new();
    let certificates = if let Some(list) = tls.get("certificates").and_then(Json::as_arr) {
        list.to_vec()
    } else {
        flat_server_certificates(tls)?
    };
    if certificates.is_empty() {
        return Err("the SSTP inbound TLS block names no certificate".to_owned());
    }
    pairs.push(("certificates".to_owned(), Json::Arr(certificates)));
    if let Some(alpn) = tls.get("alpn") {
        let values = string_list(Some(alpn), "alpn")?;
        if !values.is_empty() {
            pairs.push((
                "alpn".to_owned(),
                Json::Arr(values.into_iter().map(Json::Str).collect()),
            ));
        }
    }
    if let Some(version) = flat_version(tls, &["min_version", "minVersion"])? {
        pairs.push((
            "minVersion".to_owned(),
            Json::Str(version_text(version).to_owned()),
        ));
    }
    if let Some(version) = flat_version(tls, &["max_version", "maxVersion"])? {
        pairs.push((
            "maxVersion".to_owned(),
            Json::Str(version_text(version).to_owned()),
        ));
    }
    for (from, to) in [
        ("cipher_suites", "cipherSuites"),
        ("curve_preferences", "curvePreferences"),
        ("reject_unknown_sni", "rejectUnknownSni"),
    ] {
        if let Some(value) = tls.get(from).or_else(|| tls.get(to)) {
            pairs.push((to.to_owned(), value.clone()));
        }
    }
    Ok(pairs)
}

fn version_text(version: u16) -> &'static str {
    match version {
        0x0301 => "1.0",
        0x0302 => "1.1",
        0x0303 => "1.2",
        _ => "1.3",
    }
}

fn flat_server_certificates(tls: &Json) -> Result<Vec<Json>, String> {
    let inline_cert = match tls.get("certificate") {
        Some(value) => {
            let mut pem = Vec::new();
            append_pem(value, &mut pem)?;
            let text =
                String::from_utf8(pem).map_err(|_| "certificate is not UTF-8 PEM".to_owned())?;
            Some(text).filter(|text| !text.is_empty())
        }
        None => None,
    };
    let inline_key = match tls.get("key") {
        Some(value) => {
            let mut pem = Vec::new();
            append_pem(value, &mut pem)?;
            let text = String::from_utf8(pem).map_err(|_| "key is not UTF-8 PEM".to_owned())?;
            Some(text).filter(|text| !text.is_empty())
        }
        None => None,
    };
    if inline_cert.is_some() || inline_key.is_some() {
        let (Some(certificate), Some(key)) = (inline_cert, inline_key) else {
            return Err("the SSTP inbound TLS block needs both certificate and key".to_owned());
        };
        return Ok(vec![Json::Obj(vec![
            ("certificate".to_owned(), Json::Str(certificate)),
            ("key".to_owned(), Json::Str(key)),
        ])]);
    }
    let certificate_paths = string_list(
        tls.get("certificate_path")
            .or_else(|| tls.get("certificatePath")),
        "certificate_path",
    )?;
    let key_paths = string_list(
        tls.get("key_path").or_else(|| tls.get("keyPath")),
        "key_path",
    )?;
    if certificate_paths.is_empty() && key_paths.is_empty() {
        return Ok(Vec::new());
    }
    if certificate_paths.len() != key_paths.len() {
        return Err(
            "the SSTP inbound TLS block needs one key_path for every certificate_path".to_owned(),
        );
    }
    Ok(certificate_paths
        .into_iter()
        .zip(key_paths)
        .map(|(certificate, key)| {
            Json::Obj(vec![
                ("certificateFile".to_owned(), Json::Str(certificate)),
                ("keyFile".to_owned(), Json::Str(key)),
            ])
        })
        .collect())
}

fn server_client_cas(eap: &Json) -> Result<Vec<Vec<u8>>, String> {
    let mut pem = Vec::new();
    if let Some(value) = eap.get("client_certificate") {
        append_pem(value, &mut pem)?;
    }
    let mut anchors = crate::quic::parse_ca_pem(&pem);
    if eap.get("client_certificate").is_some() && anchors.is_empty() {
        return Err("invalid client certificate".to_owned());
    }
    for path in string_list(
        eap.get("client_certificate_path")
            .or_else(|| eap.get("clientCertificatePath")),
        "client_certificate_path",
    )? {
        let bytes = crate::config::read_cert_file(&path)
            .ok_or_else(|| format!("read client certificate from {path}: file cannot be read"))?;
        let parsed = crate::quic::parse_ca_pem(&bytes);
        if parsed.is_empty() {
            return Err(format!("invalid client certificate file: {path}"));
        }
        anchors.extend(parsed);
    }
    if anchors.is_empty() {
        return Err("missing client certificate".to_owned());
    }
    Ok(anchors)
}

fn masked((address, bits): (IpAddr, u8)) -> (IpAddr, u8) {
    match address {
        IpAddr::V4(address) => {
            let bits = bits.min(32);
            let mask = if bits == 0 {
                0
            } else {
                u32::MAX << (32 - bits)
            };
            (IpAddr::V4(Ipv4Addr::from(u32::from(address) & mask)), bits)
        }
        IpAddr::V6(address) => {
            let bits = bits.min(128);
            let mask = if bits == 0 {
                0
            } else if bits == 128 {
                u128::MAX
            } else {
                u128::MAX << (128 - bits)
            };
            (IpAddr::V6(Ipv6Addr::from(u128::from(address) & mask)), bits)
        }
    }
}

fn prefix_contains(outer: (IpAddr, u8), inner: (IpAddr, u8)) -> bool {
    if outer.0.is_ipv4() != inner.0.is_ipv4() || outer.1 > inner.1 {
        return false;
    }
    masked(outer) == (masked(inner).0, outer.1)
}

fn prefixes_overlap(left: (IpAddr, u8), right: (IpAddr, u8)) -> bool {
    if left.0.is_ipv4() != right.0.is_ipv4() {
        return false;
    }
    if left.1 <= right.1 {
        prefix_contains(left, right)
    } else {
        prefix_contains(right, left)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refreshes_discovery_configuration_on_search_domain_expiry() {
        assert!(ferrox_core::sstp::search_domain_expiry_refreshes_configuration(Instant::now()));
    }

    fn tcp_packet(
        source: [u8; 4],
        source_port: u16,
        destination: [u8; 4],
        destination_port: u16,
        tag: u8,
    ) -> Vec<u8> {
        let mut packet = vec![0u8; 41];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&41u16.to_be_bytes());
        packet[8] = 64;
        packet[9] = 6;
        packet[12..16].copy_from_slice(&source);
        packet[16..20].copy_from_slice(&destination);
        packet[20..22].copy_from_slice(&source_port.to_be_bytes());
        packet[22..24].copy_from_slice(&destination_port.to_be_bytes());
        packet[32] = 0x50;
        packet[40] = tag;
        packet
    }

    #[test]
    fn groups_packets_by_tcp_flow_without_reordering_a_flow() {
        let mut packets = vec![
            tcp_packet([10, 0, 0, 2], 80, [10, 0, 0, 1], 1000, 1),
            tcp_packet([10, 0, 0, 3], 443, [10, 0, 0, 1], 1001, 2),
            tcp_packet([10, 0, 0, 2], 80, [10, 0, 0, 1], 1000, 3),
            tcp_packet([10, 0, 0, 3], 443, [10, 0, 0, 1], 1001, 4),
        ];
        group_flows(&mut packets, &mut Vec::new());
        let tags: Vec<u8> = packets.iter().map(|packet| packet[40]).collect();
        assert_eq!(tags, [1, 3, 2, 4]);
    }

    #[test]
    fn groups_a_full_server_batch_by_tcp_flow() {
        let mut packets = Vec::new();
        for round in 0..32u8 {
            for flow in 0..8u8 {
                packets.push(tcp_packet(
                    [10, 0, 0, 2],
                    1000 + u16::from(flow),
                    [10, 0, 0, 1],
                    80,
                    round * 8 + flow,
                ));
            }
        }
        group_flows(&mut packets, &mut Vec::new());
        for flow in 0..8u8 {
            for (round, packet) in packets[usize::from(flow) * 32..(usize::from(flow) + 1) * 32]
                .iter()
                .enumerate()
            {
                assert_eq!(packet[40], round as u8 * 8 + flow);
            }
        }
    }

    #[test]
    fn leaves_mixed_or_fragmented_batches_in_order() {
        let tcp = tcp_packet([10, 0, 0, 2], 80, [10, 0, 0, 1], 1000, 1);
        let mut udp = tcp.clone();
        udp[9] = 17;
        let mut fragmented = tcp.clone();
        fragmented[6] = 0x20;
        let mut mixed = vec![tcp.clone(), udp, tcp.clone()];
        group_flows(&mut mixed, &mut Vec::new());
        assert_eq!(mixed[1][9], 17);
        let mut pieces = vec![fragmented.clone(), tcp.clone(), fragmented];
        group_flows(&mut pieces, &mut Vec::new());
        assert_eq!(pieces[0][6], 0x20);
        assert_eq!(pieces[1][40], 1);
    }
}
