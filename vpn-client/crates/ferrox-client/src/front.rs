//! The metering front: a loopback SOCKS5/HTTP proxy that sits between the
//! system and the engine's own SOCKS inbound.
//!
//! The front exists for one reason the engine cannot supply cheaply from
//! outside: per-flow byte counts. Every relayed byte passes through this loop,
//! so totals, live speed and per-connection rows are exact rather than sampled
//! from an operating-system counter that cannot attribute a flow.
//!
//! One thread per flow, a 64 KiB stack and a 16 KiB buffer per direction. The
//! accept loops are non-blocking so shutdown is a flag and a short poll, and a
//! flow cap keeps a runaway client from exhausting the process.

use crate::model::{ConnectionStat, Stats, now_ms};
use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::net::{
    IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs,
    UdpSocket,
};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const BUFFER: usize = 16 * 1024;
const MAX_FLOWS: usize = 2048;

// Test seam: name the listener kind whose accept spawn `Front::start` should refuse, so the cleanup path (stop + join the loops already running) is exercisable without exhausting real threads.
#[cfg(test)]
thread_local! {
    static FAIL_ACCEPT_KIND: std::cell::Cell<Option<Kind>> = const { std::cell::Cell::new(None) };
}
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
const BUFFER_POOL: usize = 64;

#[derive(Debug, Default)]
struct Counters {
    up: AtomicU64,
    down: AtomicU64,
}

#[derive(Debug)]
struct Live {
    target: String,
    started_ms: u64,
    counters: Arc<Counters>,
}

struct AcceptGuard(Arc<AtomicUsize>);

impl Drop for AcceptGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// The shared counters every flow updates.
#[derive(Debug, Default)]
pub struct Meter {
    up: AtomicU64,
    down: AtomicU64,
    total: AtomicU64,
    active: AtomicUsize,
    started_ms: AtomicU64,
    live: Mutex<BTreeMap<u64, Live>>,
    pool: Mutex<Vec<Vec<u8>>>,
    next_id: AtomicU64,
}

impl Meter {
    fn begin(&self, target: String) -> (u64, Arc<Counters>) {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed) + 1;
        let counters = Arc::new(Counters::default());
        if self.started_ms.load(Ordering::Relaxed) == 0 {
            self.started_ms.store(now_ms(), Ordering::Relaxed);
        }
        if let Ok(mut live) = self.live.lock() {
            live.insert(
                id,
                Live {
                    target,
                    started_ms: now_ms(),
                    counters: Arc::clone(&counters),
                },
            );
        }
        self.active.fetch_add(1, Ordering::Relaxed);
        self.total.fetch_add(1, Ordering::Relaxed);
        (id, counters)
    }

    fn end(&self, id: u64) {
        if let Ok(mut live) = self.live.lock() {
            live.remove(&id);
        }
        self.active.fetch_sub(1, Ordering::Relaxed);
    }

    fn add_up(&self, counters: &Counters, bytes: u64) {
        counters.up.fetch_add(bytes, Ordering::Relaxed);
        self.up.fetch_add(bytes, Ordering::Relaxed);
    }

    fn add_down(&self, counters: &Counters, bytes: u64) {
        counters.down.fetch_add(bytes, Ordering::Relaxed);
        self.down.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn totals(&self) -> (u64, u64, usize, u64) {
        (
            self.up.load(Ordering::Relaxed),
            self.down.load(Ordering::Relaxed),
            self.active.load(Ordering::Relaxed),
            self.total.load(Ordering::Relaxed),
        )
    }

    fn take_buffer(&self) -> Vec<u8> {
        self.pool
            .lock()
            .ok()
            .and_then(|mut pool| pool.pop())
            .unwrap_or_else(|| vec![0u8; BUFFER])
    }

    fn give_buffer(&self, buffer: Vec<u8>) {
        if buffer.len() == BUFFER
            && let Ok(mut pool) = self.pool.lock()
            && pool.len() < BUFFER_POOL
        {
            pool.push(buffer);
        }
    }

    pub fn reset(&self) {
        self.up.store(0, Ordering::Relaxed);
        self.down.store(0, Ordering::Relaxed);
        self.total.store(0, Ordering::Relaxed);
        self.started_ms.store(now_ms(), Ordering::Relaxed);
    }

    pub fn snapshot(&self, up_speed: u64, down_speed: u64, include_connections: bool) -> Stats {
        let (up, down, active, total) = self.totals();
        let mut connections = Vec::new();
        if include_connections && let Ok(live) = self.live.lock() {
            connections.reserve(live.len());
            for (id, entry) in live.iter() {
                connections.push(ConnectionStat {
                    id: *id,
                    target: entry.target.clone(),
                    started_ms: entry.started_ms,
                    up_bytes: entry.counters.up.load(Ordering::Relaxed),
                    down_bytes: entry.counters.down.load(Ordering::Relaxed),
                });
            }
        }
        Stats {
            up_bytes: up,
            down_bytes: down,
            up_speed,
            down_speed,
            active_connections: active,
            total_connections: total,
            connections,
            started_ms: self.started_ms.load(Ordering::Relaxed),
        }
    }
}

/// The listeners an operator asked for; a missing entry is a port the app keeps closed.
#[derive(Clone, Copy, Debug, Default)]
pub struct Listeners {
    pub socks: Option<u16>,
    pub http: Option<u16>,
    pub mixed: Option<u16>,
}

#[derive(Debug)]
pub struct Front {
    socks_port: u16,
    http_port: u16,
    mixed_port: u16,
    stop: Arc<AtomicBool>,
    meter: Arc<Meter>,
    threads: Vec<JoinHandle<()>>,
}

impl Front {
    /// Binds each requested listener and starts its accept loop. A port of `0`
    /// asks the system for one; a `None` listener stays closed. The mixed
    /// listener accepts SOCKS5 and HTTP on one port.
    pub fn start(
        listeners: Listeners,
        allow_lan: bool,
        upstream_port: u16,
        credentials: Option<(String, String)>,
    ) -> io::Result<Self> {
        if allow_lan && credentials.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "LAN listening requires proxy credentials",
            ));
        }
        let bind = if allow_lan {
            Ipv4Addr::UNSPECIFIED
        } else {
            Ipv4Addr::LOCALHOST
        };
        let bind_one = |port: Option<u16>| -> io::Result<Option<(TcpListener, u16)>> {
            let Some(port) = port else { return Ok(None) };
            let listener = TcpListener::bind((bind, port))?;
            let chosen = listener.local_addr()?.port();
            Ok(Some((listener, chosen)))
        };
        let socks = bind_one(listeners.socks)?;
        let http = bind_one(listeners.http)?;
        let mixed = bind_one(listeners.mixed)?;
        Self::start_bound(socks, http, mixed, upstream_port, credentials)
    }

    fn start_bound(
        socks: Option<(TcpListener, u16)>,
        http: Option<(TcpListener, u16)>,
        mixed: Option<(TcpListener, u16)>,
        upstream_port: u16,
        credentials: Option<(String, String)>,
    ) -> io::Result<Self> {
        if socks.is_none() && http.is_none() && mixed.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "no local listener is enabled",
            ));
        }
        for (listener, _) in [&socks, &http, &mixed].into_iter().flatten() {
            listener.set_nonblocking(true)?;
        }
        let socks_port = socks.as_ref().map_or(0, |(_, port)| *port);
        let http_port = http.as_ref().map_or(0, |(_, port)| *port);
        let mixed_port = mixed.as_ref().map_or(0, |(_, port)| *port);
        let credentials =
            Arc::new(credentials.map(|(user, pass)| FrontCredentials::new(&user, &pass)));
        let stop = Arc::new(AtomicBool::new(false));
        let meter = Arc::new(Meter::default());
        let accepts = Arc::new(AtomicUsize::new(0));
        let mut threads = Vec::with_capacity(3);
        let mut spawn_error: Option<io::Error> = None;
        for (listener, kind) in [
            (socks, Kind::Socks),
            (http, Kind::Http),
            (mixed, Kind::Mixed),
        ] {
            if let Some((listener, _)) = listener {
                #[cfg(test)]
                if FAIL_ACCEPT_KIND.with(std::cell::Cell::get) == Some(kind) {
                    spawn_error = Some(io::Error::other("accept spawn failed (test seam)"));
                    break;
                }
                match accept_loop(
                    listener,
                    Arc::clone(&stop),
                    Arc::clone(&meter),
                    Arc::clone(&accepts),
                    upstream_port,
                    kind,
                    Arc::clone(&credentials),
                ) {
                    Ok(handle) => threads.push(handle),
                    Err(error) => {
                        spawn_error = Some(error);
                        break;
                    }
                }
            }
        }
        // A failed accept spawn must not leak the loops already running: dropping their handles detaches them with `stop` still false, holding the bound ports forever. Stop and join them before returning the error.
        if let Some(error) = spawn_error {
            stop.store(true, Ordering::SeqCst);
            for handle in threads {
                let _ = handle.join();
            }
            return Err(error);
        }
        Ok(Self {
            socks_port,
            http_port,
            mixed_port,
            stop,
            meter,
            threads,
        })
    }

    pub fn socks_port(&self) -> u16 {
        self.socks_port
    }

    pub fn http_port(&self) -> u16 {
        self.http_port
    }

    pub fn mixed_port(&self) -> u16 {
        self.mixed_port
    }

    /// The HTTP-capable port a system proxy points at: the HTTP front, else the
    /// mixed front, which speaks the same CONNECT a proxy needs.
    pub fn proxy_http_port(&self) -> u16 {
        if self.http_port == 0 {
            self.mixed_port
        } else {
            self.http_port
        }
    }

    pub fn meter(&self) -> Arc<Meter> {
        Arc::clone(&self.meter)
    }
}

impl Drop for Front {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        for handle in self.threads.drain(..) {
            let _ = handle.join();
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Socks,
    Http,
    Mixed,
}

struct FrontCredentials {
    user: Vec<u8>,
    pass: Vec<u8>,
    basic: String,
}

impl FrontCredentials {
    fn new(user: &str, pass: &str) -> Self {
        use base64::Engine;
        Self {
            user: user.as_bytes().to_vec(),
            pass: pass.as_bytes().to_vec(),
            basic: base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}")),
        }
    }

    fn matches(&self, user: &[u8], pass: &[u8]) -> bool {
        constant_time_eq(user, &self.user) & constant_time_eq(pass, &self.pass)
    }
}

/// Constant-time slice equality (length folded in): the one compare every credential check in this file shares, so a LAN attacker cannot prefix-time the Basic token byte by byte.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = (a.len() ^ b.len()) as u8;
    for i in 0..a.len().max(b.len()) {
        diff |= a.get(i).copied().unwrap_or(0) ^ b.get(i).copied().unwrap_or(0);
    }
    diff == 0
}

fn accept_loop(
    listener: TcpListener,
    stop: Arc<AtomicBool>,
    meter: Arc<Meter>,
    accepts: Arc<AtomicUsize>,
    upstream_port: u16,
    kind: Kind,
    credentials: Arc<Option<FrontCredentials>>,
) -> io::Result<JoinHandle<()>> {
    thread::Builder::new()
        .name(match kind {
            Kind::Socks => "ferrox-front-socks".to_owned(),
            Kind::Http => "ferrox-front-http".to_owned(),
            Kind::Mixed => "ferrox-front-mixed".to_owned(),
        })
        .stack_size(512 * 1024)
        .spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        if accepts.load(Ordering::Relaxed) >= MAX_FLOWS {
                            let _ = stream.shutdown(Shutdown::Both);
                            continue;
                        }
                        let meter = Arc::clone(&meter);
                        let credentials = Arc::clone(&credentials);
                        let held = Arc::clone(&accepts);
                        spawn_counted(&accepts, move || {
                            thread::Builder::new()
                                .name("ferrox-front-flow".to_owned())
                                .stack_size(512 * 1024)
                                .spawn(move || {
                                    let _guard = AcceptGuard(held);
                                    let _ = stream.set_nonblocking(false);
                                    let _ = stream.set_nodelay(true);
                                    let _ = stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT));
                                    let _ = match kind {
                                        Kind::Socks => serve_socks(
                                            stream,
                                            upstream_port,
                                            &meter,
                                            (*credentials).as_ref(),
                                        ),
                                        Kind::Http => serve_http(
                                            stream,
                                            upstream_port,
                                            &meter,
                                            (*credentials).as_ref(),
                                        ),
                                        Kind::Mixed => serve_mixed(
                                            stream,
                                            upstream_port,
                                            &meter,
                                            (*credentials).as_ref(),
                                        ),
                                    };
                                })
                        });
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(80));
                    }
                    Err(_) => thread::sleep(Duration::from_millis(80)),
                }
            }
        })
}

/// Admit one flow thread against the accepts counter: the increment lands before the spawn and is handed back on spawn failure (the closure — and its decrementing guard — never exists then), so transient spawn refusals cannot leak the counter to a permanent `MAX_FLOWS` refusal.
fn spawn_counted(
    accepts: &AtomicUsize,
    spawn: impl FnOnce() -> io::Result<JoinHandle<()>>,
) -> bool {
    accepts.fetch_add(1, Ordering::Relaxed);
    let spawned = spawn().is_ok();
    if !spawned {
        accepts.fetch_sub(1, Ordering::Relaxed);
    }
    spawned
}

#[derive(Clone, Debug)]
enum Target {
    Ip(SocketAddr),
    Domain(String, u16),
}

impl Target {
    fn label(&self) -> String {
        match self {
            Self::Ip(addr) => addr.to_string(),
            Self::Domain(host, port) => format!("{host}:{port}"),
        }
    }
}

fn read_exact_into(stream: &mut TcpStream, buffer: &mut [u8]) -> io::Result<()> {
    stream.read_exact(buffer)
}

/// One listener for both local clients: the first byte separates a SOCKS5
/// greeting (`0x05`) from an HTTP request, and the chosen server reads that
/// byte itself because `peek` leaves it queued.
fn serve_mixed(
    client: TcpStream,
    upstream_port: u16,
    meter: &Arc<Meter>,
    credentials: Option<&FrontCredentials>,
) -> io::Result<()> {
    let mut first = [0u8; 1];
    if client.peek(&mut first)? == 0 {
        return Ok(());
    }
    if first[0] == 5 {
        serve_socks(client, upstream_port, meter, credentials)
    } else {
        serve_http(client, upstream_port, meter, credentials)
    }
}

fn serve_socks(
    mut client: TcpStream,
    upstream_port: u16,
    meter: &Arc<Meter>,
    credentials: Option<&FrontCredentials>,
) -> io::Result<()> {
    let mut greeting = [0u8; 2];
    read_exact_into(&mut client, &mut greeting)?;
    if greeting[0] != 5 {
        return Ok(());
    }
    let mut methods = [0u8; 255];
    read_exact_into(&mut client, &mut methods[..greeting[1] as usize])?;
    if let Some(credentials) = credentials {
        if !methods[..greeting[1] as usize].contains(&2) {
            let _ = client.write_all(&[5, 0xff]);
            return Ok(());
        }
        client.write_all(&[5, 2])?;
        let mut sub = [0u8; 2];
        read_exact_into(&mut client, &mut sub)?;
        if sub[0] != 1 {
            return Ok(());
        }
        let mut user = vec![0u8; usize::from(sub[1])];
        read_exact_into(&mut client, &mut user)?;
        let mut plen = [0u8; 1];
        read_exact_into(&mut client, &mut plen)?;
        let mut pass = vec![0u8; usize::from(plen[0])];
        read_exact_into(&mut client, &mut pass)?;
        if credentials.matches(&user, &pass) {
            client.write_all(&[1, 0])?;
        } else {
            let _ = client.write_all(&[1, 1]);
            return Ok(());
        }
    } else {
        // No-auth must be one of the methods the client actually offered; selecting it anyway would let a client that only offered username/password in without credentials (and misanswer clients that offered nothing at all).
        if !methods[..greeting[1] as usize].contains(&0) {
            let _ = client.write_all(&[5, 0xff]);
            return Ok(());
        }
        client.write_all(&[5, 0])?;
    }

    let mut head = [0u8; 4];
    read_exact_into(&mut client, &mut head)?;
    if head[0] != 5 {
        return Ok(());
    }
    let Ok(target) = read_target(&mut client, head[3]) else {
        let _ = client.write_all(&[5, 8, 0, 1, 0, 0, 0, 0, 0, 0]);
        return Ok(());
    };
    if head[1] == 3 {
        return serve_socks_udp(&mut client, upstream_port, meter);
    }
    if head[1] != 1 {
        let _ = client.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]);
        return Ok(());
    }
    let Ok(upstream) = socks_connect(upstream_port, &target) else {
        let _ = client.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]);
        return Ok(());
    };
    client.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])?;
    relay(client, upstream, target.label(), meter)
}

fn read_target(stream: &mut TcpStream, atyp: u8) -> io::Result<Target> {
    match atyp {
        1 => {
            let mut bytes = [0u8; 4];
            read_exact_into(stream, &mut bytes)?;
            let mut port = [0u8; 2];
            read_exact_into(stream, &mut port)?;
            Ok(Target::Ip(SocketAddr::from((
                Ipv4Addr::from(bytes),
                u16::from_be_bytes(port),
            ))))
        }
        4 => {
            let mut bytes = [0u8; 16];
            read_exact_into(stream, &mut bytes)?;
            let mut port = [0u8; 2];
            read_exact_into(stream, &mut port)?;
            Ok(Target::Ip(SocketAddr::from((
                Ipv6Addr::from(bytes),
                u16::from_be_bytes(port),
            ))))
        }
        3 => {
            let mut length = [0u8; 1];
            read_exact_into(stream, &mut length)?;
            let mut host = [0u8; 255];
            let host = &mut host[..length[0] as usize];
            read_exact_into(stream, host)?;
            let mut port = [0u8; 2];
            read_exact_into(stream, &mut port)?;
            let host = std::str::from_utf8(host)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "host is not UTF-8"))?
                .to_owned();
            Ok(Target::Domain(host, u16::from_be_bytes(port)))
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unknown address type",
        )),
    }
}

fn encode_target(target: &Target, out: &mut Vec<u8>) {
    match target {
        Target::Ip(SocketAddr::V4(addr)) => {
            out.push(1);
            out.extend_from_slice(&addr.ip().octets());
            out.extend_from_slice(&addr.port().to_be_bytes());
        }
        Target::Ip(SocketAddr::V6(addr)) => {
            out.push(4);
            out.extend_from_slice(&addr.ip().octets());
            out.extend_from_slice(&addr.port().to_be_bytes());
        }
        Target::Domain(host, port) => {
            out.push(3);
            out.push(host.len().min(255) as u8);
            out.extend_from_slice(&host.as_bytes()[..host.len().min(255)]);
            out.extend_from_slice(&port.to_be_bytes());
        }
    }
}

fn socks_connect(upstream_port: u16, target: &Target) -> io::Result<TcpStream> {
    let mut stream = ferrox_core::tcp::connect_timeout(
        &SocketAddr::from((Ipv4Addr::LOCALHOST, upstream_port)),
        Duration::from_secs(4),
    )?;
    stream.set_nodelay(true)?;
    // The upstream handshake is bounded: whatever owns the engine port may accept TCP and never speak SOCKS, and an unbounded read would park this flow thread (holding an accepts slot) forever.
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    stream.write_all(&[5, 1, 0])?;
    let mut reply = [0u8; 2];
    read_exact_into(&mut stream, &mut reply)?;
    if reply != [5, 0] {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "the engine refused the SOCKS greeting",
        ));
    }
    let mut request = vec![5, 1, 0];
    encode_target(target, &mut request);
    stream.write_all(&request)?;
    let mut head = [0u8; 4];
    read_exact_into(&mut stream, &mut head)?;
    if head[1] != 0 {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("the engine answered SOCKS status {}", head[1]),
        ));
    }
    // Drain the bound address so the stream starts at the tunnel payload.
    match head[3] {
        1 => {
            let mut skip = [0u8; 6];
            read_exact_into(&mut stream, &mut skip)?;
        }
        4 => {
            let mut skip = [0u8; 18];
            read_exact_into(&mut stream, &mut skip)?;
        }
        3 => {
            let mut length = [0u8; 1];
            read_exact_into(&mut stream, &mut length)?;
            let mut skip = vec![0u8; length[0] as usize + 2];
            read_exact_into(&mut stream, &mut skip)?;
        }
        _ => {}
    }
    // Handshake done: the relay pumps block without a deadline from here.
    let _ = stream.set_read_timeout(None);
    let _ = stream.set_write_timeout(None);
    Ok(stream)
}

enum Bound {
    Ip(IpAddr),
    Name(String),
}

fn socks_udp_associate(upstream_port: u16) -> io::Result<(TcpStream, SocketAddr)> {
    let mut stream = ferrox_core::tcp::connect_timeout(
        &SocketAddr::from((Ipv4Addr::LOCALHOST, upstream_port)),
        Duration::from_secs(4),
    )?;
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    stream.write_all(&[5, 1, 0])?;
    let mut reply = [0u8; 2];
    read_exact_into(&mut stream, &mut reply)?;
    if reply != [5, 0] {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "the engine refused the SOCKS greeting",
        ));
    }
    stream.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])?;
    let mut head = [0u8; 4];
    read_exact_into(&mut stream, &mut head)?;
    if head[1] != 0 {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("the engine answered SOCKS status {}", head[1]),
        ));
    }
    let bound = match head[3] {
        1 => {
            let mut bytes = [0u8; 4];
            read_exact_into(&mut stream, &mut bytes)?;
            Bound::Ip(IpAddr::V4(Ipv4Addr::from(bytes)))
        }
        4 => {
            let mut bytes = [0u8; 16];
            read_exact_into(&mut stream, &mut bytes)?;
            Bound::Ip(IpAddr::V6(Ipv6Addr::from(bytes)))
        }
        3 => {
            let mut length = [0u8; 1];
            read_exact_into(&mut stream, &mut length)?;
            let mut name = vec![0u8; length[0] as usize];
            read_exact_into(&mut stream, &mut name)?;
            Bound::Name(String::from_utf8_lossy(&name).into_owned())
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the engine answered an unknown address type",
            ));
        }
    };
    let mut port = [0u8; 2];
    read_exact_into(&mut stream, &mut port)?;
    let port = u16::from_be_bytes(port);
    let peer_ip = stream.peer_addr()?.ip();
    let host = match bound {
        Bound::Ip(ip) if ip.is_unspecified() => peer_ip,
        Bound::Ip(ip) => ip,
        Bound::Name(name) => format!("{name}:{port}")
            .to_socket_addrs()?
            .next()
            .map(|addr| addr.ip())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "engine relay name did not resolve",
                )
            })?,
    };
    // The control stream stays open for the association's life; reads on it belong to the watcher.
    let _ = stream.set_read_timeout(None);
    let _ = stream.set_write_timeout(None);
    Ok((stream, SocketAddr::new(host, port)))
}

#[allow(clippy::too_many_lines)]
fn serve_socks_udp(
    client: &mut TcpStream,
    upstream_port: u16,
    meter: &Arc<Meter>,
) -> io::Result<()> {
    let Ok((control, relay)) = socks_udp_associate(upstream_port) else {
        let _ = client.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]);
        return Ok(());
    };
    let local_ip = client.local_addr()?.ip();
    let client_udp = Arc::new(UdpSocket::bind(SocketAddr::new(local_ip, 0))?);
    let upstream_udp = Arc::new(UdpSocket::bind(if relay.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    })?);
    upstream_udp.connect(relay)?;
    let mut reply = vec![5, 0, 0];
    encode_target(&Target::Ip(client_udp.local_addr()?), &mut reply);
    client.write_all(&reply)?;
    let allowed = client.peer_addr()?.ip();
    let (flow_id, counters) = meter.begin("udp".to_owned());
    let stopped = Arc::new(AtomicBool::new(false));
    let peer: Arc<Mutex<Option<SocketAddr>>> = Arc::new(Mutex::new(None));
    // The engine ending the control stream ends the association; the watcher's short reads keep its join bounded after the main loop stops.
    let watch_stop = Arc::clone(&stopped);
    let mut watch_stream = control.try_clone()?;
    watch_stream.set_read_timeout(Some(Duration::from_millis(500)))?;
    let watch_thread = thread::spawn(move || {
        let mut byte = [0u8; 1];
        while !watch_stop.load(Ordering::Relaxed) {
            match watch_stream.read(&mut byte) {
                Ok(0) => break,
                Ok(_) => {}
                Err(ref error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::Interrupted
                    ) => {}
                Err(_) => break,
            }
        }
        watch_stop.store(true, Ordering::Relaxed);
    });
    // Engine relay replies go back to the one client address that has sent through this association.
    let up_stop = Arc::clone(&stopped);
    let up_peer = Arc::clone(&peer);
    let up_client = Arc::clone(&client_udp);
    let up_socket = Arc::clone(&upstream_udp);
    up_socket.set_read_timeout(Some(Duration::from_millis(500)))?;
    let up_meter = Arc::clone(meter);
    let up_counters = Arc::clone(&counters);
    let upstream_thread = thread::spawn(move || {
        let mut buffer = vec![0u8; BUFFER];
        while !up_stop.load(Ordering::Relaxed) {
            match up_socket.recv(&mut buffer) {
                Ok(read) => {
                    let Some(to) = up_peer.lock().ok().and_then(|peer| *peer) else {
                        continue;
                    };
                    up_meter.add_down(&up_counters, read as u64);
                    let _ = up_client.send_to(&buffer[..read], to);
                }
                Err(ref error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::Interrupted
                            | io::ErrorKind::ConnectionRefused
                    ) => {}
                Err(_) => break,
            }
        }
    });
    client_udp.set_read_timeout(Some(Duration::from_millis(500)))?;
    let mut buffer = vec![0u8; BUFFER];
    let mut last_seen = Instant::now();
    while !stopped.load(Ordering::Relaxed) {
        match client_udp.recv_from(&mut buffer) {
            Ok((read, src)) => {
                if !allowed.is_unspecified() && src.ip() != allowed {
                    continue;
                }
                last_seen = Instant::now();
                if let Ok(mut peer) = peer.lock() {
                    *peer = Some(src);
                }
                meter.add_up(&counters, read as u64);
                let _ = upstream_udp.send(&buffer[..read]);
            }
            Err(ref error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) =>
            {
                if last_seen.elapsed() > Duration::from_secs(300) {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    stopped.store(true, Ordering::Relaxed);
    let _ = watch_thread.join();
    let _ = upstream_thread.join();
    meter.end(flow_id);
    drop(control);
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn serve_http(
    mut client: TcpStream,
    upstream_port: u16,
    meter: &Arc<Meter>,
    credentials: Option<&FrontCredentials>,
) -> io::Result<()> {
    let mut head = Vec::with_capacity(1024);
    let mut extra = Vec::new();
    let mut buf = [0u8; 4096];
    let mut complete = false;
    while head.len() < 64 * 1024 {
        let read = client.read(&mut buf)?;
        if read == 0 {
            return Ok(());
        }
        head.extend_from_slice(&buf[..read]);
        if let Some(position) = head.windows(4).position(|window| window == b"\r\n\r\n") {
            let end = position + 4;
            if head.len() > end {
                extra.extend_from_slice(&head[end..]);
                head.truncate(end);
            }
            complete = true;
            break;
        }
    }
    // A head that fills the cap without its terminator is not a complete request: parsing and relaying the truncation as if whole would forward a mutilated request line/headers upstream.
    if !complete {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "HTTP head exceeded 64 KiB without a terminator",
        ));
    }
    let text = String::from_utf8_lossy(&head);
    if let Some(credentials) = credentials {
        let authorized = text.split("\r\n").any(|line| {
            line.split_once(':').is_some_and(|(name, value)| {
                let mut parts = value.split_whitespace();
                name.eq_ignore_ascii_case("proxy-authorization")
                    && parts
                        .next()
                        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("basic"))
                    && parts.next().is_some_and(|token| {
                        constant_time_eq(token.as_bytes(), credentials.basic.as_bytes())
                    })
            })
        });
        if !authorized {
            let _ = client.write_all(
                b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"ferrox\"\r\nContent-Length: 0\r\n\r\n",
            );
            return Ok(());
        }
    }
    let mut lines = text.split("\r\n");
    let request = lines.next().unwrap_or_default();
    let mut parts = request.split_whitespace();
    let method = parts.next().unwrap_or_default();
    let uri = parts.next().unwrap_or_default();
    if method.eq_ignore_ascii_case("CONNECT") {
        let target = parse_authority(uri, None)?;
        let mut upstream = socks_connect(upstream_port, &target)?;
        client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
        if !extra.is_empty() {
            upstream.write_all(&extra)?;
        }
        return relay(client, upstream, target.label(), meter);
    }
    // Collected first, so scanning for Host consumes no header it scans past.
    let header_lines: Vec<&str> = lines.collect();
    let host_header = header_lines.iter().find_map(|line| {
        line.split_once(':')
            .filter(|(name, _)| name.eq_ignore_ascii_case("host"))
            .map(|(_, value)| value.trim().to_owned())
    });
    let (target, _path, authority) = if let Some(rest) = uri.strip_prefix("http://") {
        let (authority, path) = match rest.find(['/', '?']) {
            Some(at) if rest[at..].starts_with('?') => {
                (authority_host(&rest[..at]), format!("/{}", &rest[at..]))
            }
            Some(at) => (authority_host(&rest[..at]), rest[at..].to_owned()),
            None => (authority_host(rest), "/".to_owned()),
        };
        let target = parse_authority(authority, Some(80))?;
        (target, path, authority.to_owned())
    } else {
        let authority = host_header.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "no Host header and no absolute URI",
            )
        })?;
        let target = parse_authority(&authority, Some(80))?;
        (target, uri.to_owned(), authority)
    };
    let mut upstream = socks_connect(upstream_port, &target)?;
    // Forward the original header bytes: the lossy text view above is for parsing only, and re-encoding it would corrupt obs-text values (bytes >= 0x80) into replacement characters.
    let mut raw_lines: Vec<&[u8]> = Vec::new();
    let mut start = 0;
    while let Some(at) = head[start..]
        .windows(2)
        .position(|window| window == b"\r\n")
    {
        raw_lines.push(&head[start..start + at]);
        start += at + 2;
    }
    // The request line is rebuilt from the original bytes too: method and path keep any obs-text the lossy parse replaced.
    let request_line = raw_lines.first().copied().unwrap_or_default();
    let mut req_parts = request_line
        .split(|byte| *byte == b' ' || *byte == b'\t')
        .filter(|part| !part.is_empty());
    let method_b = req_parts.next().unwrap_or_default();
    let uri_b = req_parts.next().unwrap_or_default();
    let path_b: Vec<u8> = if uri_b.len() >= 7 && uri_b[..7].eq_ignore_ascii_case(b"http://") {
        match uri_b[7..]
            .iter()
            .position(|byte| *byte == b'/' || *byte == b'?')
        {
            Some(at) if uri_b[7 + at] == b'?' => {
                let mut path = vec![b'/'];
                path.extend_from_slice(&uri_b[7 + at..]);
                path
            }
            Some(at) => uri_b[7 + at..].to_vec(),
            None => b"/".to_vec(),
        }
    } else {
        uri_b.to_vec()
    };
    let mut rewritten = Vec::new();
    rewritten.extend_from_slice(method_b);
    rewritten.push(b' ');
    rewritten.extend_from_slice(&path_b);
    rewritten.extend_from_slice(b" HTTP/1.1\r\n");
    let mut saw_host = false;
    for line in raw_lines.iter().skip(1) {
        if line.is_empty() {
            break;
        }
        let mut lower: Vec<u8> = line[..line.len().min("proxy-authorization:".len())].to_vec();
        lower.make_ascii_lowercase();
        if lower.starts_with(b"proxy-connection:") || lower.starts_with(b"proxy-authorization:") {
            continue;
        }
        if line
            .split(|byte| *byte == b':')
            .next()
            .is_some_and(|name| name.eq_ignore_ascii_case(b"host"))
        {
            saw_host = true;
        }
        rewritten.extend_from_slice(line);
        rewritten.extend_from_slice(b"\r\n");
    }
    if !saw_host {
        rewritten.extend_from_slice(format!("Host: {authority}\r\n").as_bytes());
    }
    rewritten.extend_from_slice(b"\r\n");
    upstream.write_all(&rewritten)?;
    if !extra.is_empty() {
        upstream.write_all(&extra)?;
    }
    relay(client, upstream, target.label(), meter)
}

/// The authority without any userinfo: the host a request is for never carries credentials.
fn authority_host(authority: &str) -> &str {
    authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host)
}

fn parse_authority(text: &str, default_port: Option<u16>) -> io::Result<Target> {
    let invalid = |what: &str| io::Error::new(io::ErrorKind::InvalidData, what.to_owned());
    let text = authority_host(text.trim());
    let (host, port): (&str, u16) = if let Some(rest) = text.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .ok_or_else(|| invalid("authority bracket"))?;
        let port = if let Some(port) = tail.strip_prefix(':') {
            port.parse().map_err(|_| invalid("authority port"))?
        } else if tail.is_empty() {
            default_port.ok_or_else(|| invalid("authority has no port"))?
        } else {
            return Err(invalid("authority bracket tail"));
        };
        (host, port)
    } else if let Some((host, port)) = text.rsplit_once(':') {
        (host, port.parse().map_err(|_| invalid("authority port"))?)
    } else {
        (
            text,
            default_port.ok_or_else(|| invalid("authority has no port"))?,
        )
    };
    if port == 0
        || host.is_empty()
        || host
            .bytes()
            .any(|byte| byte <= b' ' || byte == 0x7f || matches!(byte, b'/' | b'?' | b'#'))
    {
        return Err(invalid("authority host"));
    }
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return Ok(Target::Ip(SocketAddr::from((ip, port))));
    }
    if let Ok(ip) = host.parse::<Ipv6Addr>() {
        return Ok(Target::Ip(SocketAddr::from((ip, port))));
    }
    // A domain longer than a SOCKS length byte cannot be encoded: refuse it here instead of truncating to a different host downstream.
    if host.len() > 255 {
        return Err(invalid("authority domain too long"));
    }
    Ok(Target::Domain(host.to_owned(), port))
}

fn relay(
    client: TcpStream,
    upstream: TcpStream,
    label: String,
    meter: &Arc<Meter>,
) -> io::Result<()> {
    let (id, counters) = meter.begin(label);
    let mut client_read = client.try_clone()?;
    let mut client_write = client;
    let mut upstream_read = upstream.try_clone()?;
    let mut upstream_write = upstream;
    // The handshake timeouts are for the greeting/head phase only: a relay pump that inherits the client's 30 s read timeout kills idle long-lived flows (SSH/WebSocket) at 30 s of client silence. The upstream side already clears its own at handshake end.
    for stream in [&client_read, &client_write, &upstream_read, &upstream_write] {
        let _ = stream.set_read_timeout(None);
        let _ = stream.set_write_timeout(None);
    }
    let up_meter = Arc::clone(meter);
    let up_counters = Arc::clone(&counters);
    let client_read_wake = client_write.try_clone()?;
    let up = thread::Builder::new()
        .name("ferrox-front-up".to_owned())
        .stack_size(512 * 1024)
        .spawn(move || {
            let moved = pump(
                &mut client_read,
                &mut upstream_write,
                &up_counters,
                &up_meter,
                true,
            );
            let _ = upstream_write.shutdown(Shutdown::Write);
            moved
        });
    // A failed up-spawn must fail the flow loudly: proceeding down-only leaves the client with a success reply already sent and its upload direction silently unpumped until timeout.
    let up_handle = match up {
        Ok(handle) => handle,
        Err(error) => {
            let _ = client_write.shutdown(Shutdown::Both);
            let _ = upstream_read.shutdown(Shutdown::Both);
            meter.end(id);
            return Err(error);
        }
    };
    let moved_down = pump(
        &mut upstream_read,
        &mut client_write,
        &counters,
        meter,
        false,
    );
    let _ = client_write.shutdown(Shutdown::Write);
    // Wake the up pump's read on the client socket before joining: without it the join waits out the client's remaining handshake timeout (30 s) after the downstream already ended. Both directions, because a receive-only shutdown does not reliably interrupt a blocked recv on Windows.
    let _ = client_read_wake.shutdown(Shutdown::Both);
    let _ = up_handle.join();
    meter.end(id);
    moved_down
}

fn pump(
    from: &mut TcpStream,
    to: &mut TcpStream,
    counters: &Counters,
    meter: &Meter,
    up: bool,
) -> io::Result<()> {
    let mut buffer = meter.take_buffer();
    let result = pump_loop(from, to, counters, meter, up, &mut buffer);
    meter.give_buffer(buffer);
    result
}

fn pump_loop<R: std::io::Read, W: std::io::Write>(
    from: &mut R,
    to: &mut W,
    counters: &Counters,
    meter: &Meter,
    up: bool,
    buffer: &mut [u8],
) -> io::Result<()> {
    loop {
        let read = match from.read(buffer) {
            Ok(0) => return Ok(()),
            Ok(read) => read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        // Meter only bytes the write actually accepted: counting before the write overstates delivered traffic exactly when the peer dies mid-flow.
        let mut written = 0usize;
        while written < read {
            match to.write(&buffer[written..read]) {
                Ok(0) => {
                    add_metered(meter, counters, up, written as u64);
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "front write accepted nothing",
                    ));
                }
                Ok(n) => written += n,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => {
                    add_metered(meter, counters, up, written as u64);
                    return Err(error);
                }
            }
        }
        add_metered(meter, counters, up, written as u64);
    }
}

fn add_metered(meter: &Meter, counters: &Counters, up: bool, bytes: u64) {
    if bytes == 0 {
        return;
    }
    if up {
        meter.add_up(counters, bytes);
    } else {
        meter.add_down(counters, bytes);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    /// A failed second accept spawn stops and joins the loop already running: dropping its handle would detach it holding the bound port forever.
    #[test]
    fn a_failed_accept_spawn_releases_the_bound_ports() {
        let socks = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("socks binds");
        let socks_port = socks.local_addr().expect("addr").port();
        let http = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("http binds");
        let http_port = http.local_addr().expect("addr").port();
        FAIL_ACCEPT_KIND.with(|cell| cell.set(Some(Kind::Http)));
        let result = Front::start_bound(
            Some((socks, socks_port)),
            Some((http, http_port)),
            None,
            1,
            None,
        );
        FAIL_ACCEPT_KIND.with(|cell| cell.set(None));
        assert!(result.is_err(), "the refused spawn fails the start");
        // The ports must be free once start_bound returns (joined threads dropped their listeners); retry briefly because a parallel test may transiently hold the same ephemeral port, which is not this loop holding it.
        let released = |port: u16| {
            (0..50).any(|_| {
                TcpListener::bind((Ipv4Addr::LOCALHOST, port)).is_ok() || {
                    thread::sleep(Duration::from_millis(10));
                    false
                }
            })
        };
        assert!(
            released(socks_port),
            "the first listener's port is released, not held by a detached loop"
        );
        assert!(
            released(http_port),
            "the refused listener's port is released"
        );
    }

    /// An upstream that accepts TCP and never speaks SOCKS fails the handshake at the timeout instead of parking the flow thread (and its accepts slot) forever.
    #[test]
    fn a_silent_upstream_fails_the_socks_handshake_promptly() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("binds");
        let port = listener.local_addr().expect("addr").port();
        thread::spawn(move || {
            let mut accepted = listener.accept().expect("accepts").0;
            let mut sink = [0u8; 64];
            // Hold the connection open without ever answering the greeting.
            let _ = accepted.set_read_timeout(Some(Duration::from_secs(30)));
            let _ = accepted.read(&mut sink);
            thread::sleep(Duration::from_secs(30));
        });
        let target = Target::Ip(SocketAddr::from((Ipv4Addr::LOCALHOST, 443)));
        let started = std::time::Instant::now();
        let result = socks_connect(port, &target);
        assert!(result.is_err(), "the silent upstream fails the handshake");
        assert!(
            started.elapsed() < Duration::from_secs(15),
            "the failure lands at the handshake timeout, not when the peer eventually closes"
        );
    }

    /// A head that fills the 64 KiB cap without its terminator is refused, not parsed and relayed as if complete.
    #[test]
    fn an_http_head_past_the_cap_without_a_terminator_is_refused() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("binds");
        let addr = listener.local_addr().expect("addr");
        let meter = Arc::new(Meter::default());
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accepts");
            let outcome = serve_http(stream, 1, &meter, None);
            let _ = done_tx.send(outcome.map_err(|error| error.kind()));
        });
        let mut client = TcpStream::connect(addr).expect("connects");
        // A well-formed CONNECT line padded past the cap with no terminator: the truncated head must be refused, not parsed-and-relayed as if complete (which would dial with the truncated authority).
        let mut wire = b"CONNECT 127.0.0.1:443 HTTP/1.1\r\n".to_vec();
        while wire.len() < 70 * 1024 {
            wire.extend_from_slice(b"X-Pad: aaaa\r\n");
        }
        let _ = client.write_all(&wire);
        let outcome = done_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("serve_http returns promptly");
        assert_eq!(
            outcome,
            Err(io::ErrorKind::InvalidData),
            "the truncated head is refused"
        );
    }

    /// When the upstream ends the flow, relay returns promptly even though the client stays open and silent: the up pump is woken by a read shutdown instead of blocking the join on the client's read.
    #[test]
    fn relay_returns_promptly_when_the_upstream_ends() {
        fn pair() -> (TcpStream, TcpStream) {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("binds");
            let addr = listener.local_addr().expect("addr");
            let client = TcpStream::connect(addr).expect("connects");
            let (accepted, _) = listener.accept().expect("accepts");
            (client, accepted)
        }
        let (client_end, relay_client) = pair();
        let (relay_upstream, upstream_end) = pair();
        drop(upstream_end);
        let meter = Arc::new(Meter::default());
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        thread::spawn(move || {
            let outcome = relay(relay_client, relay_upstream, "test".to_owned(), &meter);
            let _ = done_tx.send(outcome.map_err(|error| error.kind()));
        });
        assert!(
            done_rx.recv_timeout(Duration::from_secs(10)).is_ok(),
            "relay returns promptly instead of joining a parked up pump"
        );
        drop(client_end);
    }

    /// A spawn refusal hands the accepts increment back (the guard closure never exists), so transient failures cannot leak the counter to a permanent `MAX_FLOWS` refusal.
    #[test]
    fn a_failed_flow_spawn_hands_the_counter_back() {
        let accepts = Arc::new(AtomicUsize::new(0));
        assert!(
            !spawn_counted(&accepts, || {
                Err(io::Error::from(io::ErrorKind::WouldBlock))
            }),
            "the failed spawn reports false"
        );
        assert_eq!(
            accepts.load(Ordering::Relaxed),
            0,
            "the increment was handed back"
        );
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let held = Arc::clone(&accepts);
        assert!(
            spawn_counted(&accepts, || {
                thread::Builder::new().spawn(move || {
                    let _guard = AcceptGuard(held);
                    let _ = rx.recv();
                })
            }),
            "the successful spawn reports true"
        );
        assert_eq!(
            accepts.load(Ordering::Relaxed),
            1,
            "the live flow holds its count"
        );
        drop(tx);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while accepts.load(Ordering::Relaxed) != 0 && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert_eq!(
            accepts.load(Ordering::Relaxed),
            0,
            "the guard hands it back on exit"
        );
    }

    /// Bytes are metered only once the write accepts them: a failed write counts nothing.
    #[cfg(unix)]
    #[test]
    fn a_failed_write_meters_nothing() {
        let (mut from_read, mut from_write) = std::os::unix::net::UnixStream::pair().expect("pair");
        let (to_read, mut to_write) = std::os::unix::net::UnixStream::pair().expect("pair");
        drop(to_read);
        from_write.write_all(b"hello").expect("queues");
        from_write
            .shutdown(std::net::Shutdown::Write)
            .expect("half-close");
        let meter = Meter::default();
        let counters = Counters::default();
        let mut buffer = [0u8; 64];
        let result = pump_loop(
            &mut from_read,
            &mut to_write,
            &counters,
            &meter,
            true,
            &mut buffer,
        );
        assert!(result.is_err(), "the write to the closed peer fails");
        assert_eq!(
            meter.totals().0,
            0,
            "nothing was delivered, nothing is metered"
        );
    }

    #[test]
    fn an_http_connect_flow_forwards_pipelined_bytes() {
        let echo = TcpListener::bind(("127.0.0.1", 0)).expect("echo");
        let echo_port = echo.local_addr().expect("addr").port();
        thread::spawn(move || {
            if let Ok((mut stream, _)) = echo.accept() {
                let mut buffer = [0u8; 64];
                if let Ok(read) = stream.read(&mut buffer) {
                    let _ = stream.write_all(&buffer[..read]);
                }
            }
        });

        let upstream = TcpListener::bind(("127.0.0.1", 0)).expect("upstream");
        let upstream_port = upstream.local_addr().expect("addr").port();
        thread::spawn(move || {
            if let Ok((mut stream, _)) = upstream.accept() {
                let mut greeting = [0u8; 2];
                let _ = stream.read_exact(&mut greeting);
                let mut methods = vec![0u8; greeting[1] as usize];
                let _ = stream.read_exact(&mut methods);
                let _ = stream.write_all(&[5, 0]);
                let mut head = [0u8; 4];
                let _ = stream.read_exact(&mut head);
                let mut skip = [0u8; 4 + 2];
                let _ = stream.read_exact(&mut skip);
                let _ = stream.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
                let mut target = TcpStream::connect(("127.0.0.1", echo_port)).expect("echo");
                let mut ping = [0u8; 4];
                if stream.read_exact(&mut ping).is_ok() {
                    let _ = target.write_all(&ping);
                    let mut echoed = [0u8; 4];
                    if target.read_exact(&mut echoed).is_ok() {
                        let _ = stream.write_all(&echoed);
                    }
                }
            }
        });

        let front = Front::start(
            Listeners {
                socks: Some(0),
                http: Some(0),
                mixed: Some(0),
            },
            false,
            upstream_port,
            None,
        )
        .expect("front");
        let mut client = TcpStream::connect(("127.0.0.1", front.http_port())).expect("client");
        client
            .write_all(
                format!("CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\nping")
                    .as_bytes(),
            )
            .expect("request");
        let mut response = [0u8; 39];
        client.read_exact(&mut response).expect("response");
        let mut echoed = [0u8; 4];
        client.read_exact(&mut echoed).expect("echo");
        assert_eq!(&echoed, b"ping");
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn an_http_get_reaches_the_target_with_every_header_but_the_proxy_ones() {
        let echo = TcpListener::bind(("127.0.0.1", 0)).expect("echo");
        let echo_port = echo.local_addr().expect("addr").port();
        let (seen_tx, seen_rx) = std::sync::mpsc::channel::<Vec<u8>>();
        thread::spawn(move || {
            if let Ok((mut stream, _)) = echo.accept() {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let mut captured = Vec::new();
                let mut chunk = [0u8; 512];
                while !captured.windows(4).any(|window| window == b"\r\n\r\n")
                    && captured.len() < 8192
                {
                    match stream.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(read) => captured.extend_from_slice(&chunk[..read]),
                    }
                }
                let _ = seen_tx.send(captured);
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            }
        });

        let upstream = TcpListener::bind(("127.0.0.1", 0)).expect("upstream");
        let upstream_port = upstream.local_addr().expect("addr").port();
        thread::spawn(move || {
            if let Ok((mut stream, _)) = upstream.accept() {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let mut greeting = [0u8; 2];
                let _ = stream.read_exact(&mut greeting);
                let mut methods = vec![0u8; greeting[1] as usize];
                let _ = stream.read_exact(&mut methods);
                let _ = stream.write_all(&[5, 0]);
                let mut head = [0u8; 4];
                let _ = stream.read_exact(&mut head);
                let mut skip = [0u8; 4 + 2];
                let _ = stream.read_exact(&mut skip);
                let _ = stream.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
                let mut target = TcpStream::connect(("127.0.0.1", echo_port)).expect("echo");
                let mut target_read = target.try_clone().expect("target clone");
                let mut stream_write = stream.try_clone().expect("stream clone");
                thread::spawn(move || {
                    let _ = std::io::copy(&mut target_read, &mut stream_write);
                });
                let _ = std::io::copy(&mut stream, &mut target);
            }
        });

        let front = Front::start(
            Listeners {
                socks: Some(0),
                http: Some(0),
                mixed: Some(0),
            },
            false,
            upstream_port,
            None,
        )
        .expect("front");
        let mut client = TcpStream::connect(("127.0.0.1", front.http_port())).expect("client");
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        client
            .write_all(
                format!(
                    "GET http://127.0.0.1:{echo_port}/path?q=1 HTTP/1.1\r\n\
                     X-Custom: before-host\r\n\
                     Proxy-Authorization: Basic SECRET\r\n\
                     Host: 127.0.0.1:{echo_port}\r\n\
                     X-After: yes\r\n\r\n"
                )
                .as_bytes(),
            )
            .expect("request");
        let mut response = Vec::new();
        let _ = client.read_to_end(&mut response);
        let captured = seen_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("the target saw a request");
        let captured = String::from_utf8_lossy(&captured).into_owned();
        assert!(
            captured.starts_with("GET /path?q=1 HTTP/1.1\r\n"),
            "origin-form request line: {captured:?}"
        );
        assert!(
            captured.contains("X-Custom: before-host"),
            "a header before Host survives: {captured:?}"
        );
        assert!(
            captured.contains(&format!("Host: 127.0.0.1:{echo_port}")),
            "the Host header is forwarded: {captured:?}"
        );
        assert!(
            captured.contains("X-After: yes"),
            "a header after Host survives: {captured:?}"
        );
        assert!(
            !captured.contains("SECRET") && !captured.contains("Proxy-Authorization"),
            "proxy credentials are not forwarded: {captured:?}"
        );
        assert!(
            String::from_utf8_lossy(&response).starts_with("HTTP/1.1 200 OK"),
            "the client receives the target's answer, not its own request: {response:?}"
        );
    }

    #[test]
    fn an_absolute_form_get_without_a_host_header_gets_a_clean_synthesized_one() {
        let echo = TcpListener::bind(("127.0.0.1", 0)).expect("echo");
        let echo_port = echo.local_addr().expect("addr").port();
        let (seen_tx, seen_rx) = std::sync::mpsc::channel::<Vec<u8>>();
        thread::spawn(move || {
            if let Ok((mut stream, _)) = echo.accept() {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let mut captured = Vec::new();
                let mut chunk = [0u8; 512];
                while !captured.windows(4).any(|window| window == b"\r\n\r\n")
                    && captured.len() < 8192
                {
                    match stream.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(read) => captured.extend_from_slice(&chunk[..read]),
                    }
                }
                let _ = seen_tx.send(captured);
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            }
        });

        let upstream = TcpListener::bind(("127.0.0.1", 0)).expect("upstream");
        let upstream_port = upstream.local_addr().expect("addr").port();
        thread::spawn(move || {
            if let Ok((mut stream, _)) = upstream.accept() {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let mut greeting = [0u8; 2];
                let _ = stream.read_exact(&mut greeting);
                let mut methods = vec![0u8; greeting[1] as usize];
                let _ = stream.read_exact(&mut methods);
                let _ = stream.write_all(&[5, 0]);
                let mut head = [0u8; 4];
                let _ = stream.read_exact(&mut head);
                let mut skip = [0u8; 4 + 2];
                let _ = stream.read_exact(&mut skip);
                let _ = stream.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
                let mut target = TcpStream::connect(("127.0.0.1", echo_port)).expect("echo");
                let mut target_read = target.try_clone().expect("target clone");
                let mut stream_write = stream.try_clone().expect("stream clone");
                thread::spawn(move || {
                    let _ = std::io::copy(&mut target_read, &mut stream_write);
                });
                let _ = std::io::copy(&mut stream, &mut target);
            }
        });

        let front = Front::start(
            Listeners {
                socks: Some(0),
                http: Some(0),
                mixed: Some(0),
            },
            false,
            upstream_port,
            None,
        )
        .expect("front");
        let mut client = TcpStream::connect(("127.0.0.1", front.http_port())).expect("client");
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        client
            .write_all(
                format!(
                    "GET http://user:pass@127.0.0.1:{echo_port}/second HTTP/1.1\r\n\
                     X-Custom: yes\r\n\r\n"
                )
                .as_bytes(),
            )
            .expect("request");
        let mut response = Vec::new();
        let _ = client.read_to_end(&mut response);
        let captured = seen_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("the target saw a request");
        let captured = String::from_utf8_lossy(&captured).into_owned();
        assert!(
            captured.starts_with("GET /second HTTP/1.1\r\n"),
            "origin-form request line: {captured:?}"
        );
        assert!(
            captured.contains(&format!("Host: 127.0.0.1:{echo_port}\r\n")),
            "the synthesized Host is the bare authority: {captured:?}"
        );
        assert!(
            !captured.contains("pass@") && !captured.contains("user:"),
            "URI userinfo never reaches the target: {captured:?}"
        );
        assert!(
            captured.contains("X-Custom: yes"),
            "the one sent header survives: {captured:?}"
        );
    }

    #[test]
    fn a_mixed_port_answers_a_socks_greeting() {
        let front = Front::start(
            Listeners {
                socks: Some(0),
                http: Some(0),
                mixed: Some(0),
            },
            false,
            1,
            None,
        )
        .expect("front");
        let mut client = TcpStream::connect(("127.0.0.1", front.mixed_port())).expect("client");
        client.write_all(&[5, 1, 0]).expect("greeting");
        let mut reply = [0u8; 2];
        client.read_exact(&mut reply).expect("reply");
        assert_eq!(reply, [5, 0]);
    }

    #[test]
    fn a_disabled_listener_keeps_its_port_closed() {
        let front = Front::start(
            Listeners {
                socks: Some(0),
                http: None,
                mixed: None,
            },
            false,
            1,
            None,
        )
        .expect("front");
        assert_eq!(front.http_port(), 0);
        assert_eq!(front.mixed_port(), 0);
        assert_eq!(front.proxy_http_port(), 0);
        assert!(TcpStream::connect(("127.0.0.1", front.socks_port())).is_ok());
    }

    #[test]
    fn a_mixed_only_front_is_the_proxy_port() {
        let front = Front::start(
            Listeners {
                socks: None,
                http: None,
                mixed: Some(0),
            },
            false,
            1,
            None,
        )
        .expect("front");
        assert_eq!(front.http_port(), 0);
        assert_ne!(front.mixed_port(), 0);
        assert_eq!(front.proxy_http_port(), front.mixed_port());
    }

    #[test]
    fn an_http_only_front_is_the_proxy_port() {
        let front = Front::start(
            Listeners {
                socks: None,
                http: Some(0),
                mixed: None,
            },
            false,
            1,
            None,
        )
        .expect("front");
        assert_ne!(front.http_port(), 0);
        assert_eq!(front.mixed_port(), 0);
        assert_eq!(front.proxy_http_port(), front.http_port());
    }

    #[test]
    fn both_fronts_prefer_the_http_port() {
        let front = Front::start(
            Listeners {
                socks: None,
                http: Some(0),
                mixed: Some(0),
            },
            false,
            1,
            None,
        )
        .expect("front");
        assert_ne!(front.http_port(), 0);
        assert_ne!(front.mixed_port(), 0);
        assert_ne!(front.http_port(), front.mixed_port());
        assert_eq!(front.proxy_http_port(), front.http_port());
    }

    #[test]
    fn lan_without_credentials_is_refused() {
        let error = Front::start(
            Listeners {
                socks: Some(0),
                http: None,
                mixed: None,
            },
            true,
            1,
            None,
        )
        .expect_err("LAN front needs credentials");
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn no_enabled_listener_is_refused() {
        let error = Front::start(Listeners::default(), false, 1, None).expect_err("no listener");
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn a_mixed_port_answers_an_http_connect() {
        let echo = TcpListener::bind(("127.0.0.1", 0)).expect("echo");
        let echo_port = echo.local_addr().expect("addr").port();
        thread::spawn(move || {
            if let Ok((mut stream, _)) = echo.accept() {
                let mut buffer = [0u8; 4];
                if stream.read_exact(&mut buffer).is_ok() {
                    let _ = stream.write_all(&buffer);
                }
            }
        });

        let upstream = TcpListener::bind(("127.0.0.1", 0)).expect("upstream");
        let upstream_port = upstream.local_addr().expect("addr").port();
        thread::spawn(move || {
            if let Ok((mut stream, _)) = upstream.accept() {
                let mut greeting = [0u8; 2];
                let _ = stream.read_exact(&mut greeting);
                let mut methods = vec![0u8; greeting[1] as usize];
                let _ = stream.read_exact(&mut methods);
                let _ = stream.write_all(&[5, 0]);
                let mut head = [0u8; 4];
                let _ = stream.read_exact(&mut head);
                let mut skip = [0u8; 4 + 2];
                let _ = stream.read_exact(&mut skip);
                let _ = stream.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
                let mut target = TcpStream::connect(("127.0.0.1", echo_port)).expect("echo");
                let mut ping = [0u8; 4];
                if stream.read_exact(&mut ping).is_ok() {
                    let _ = target.write_all(&ping);
                    let mut echoed = [0u8; 4];
                    if target.read_exact(&mut echoed).is_ok() {
                        let _ = stream.write_all(&echoed);
                    }
                }
            }
        });

        let front = Front::start(
            Listeners {
                socks: Some(0),
                http: Some(0),
                mixed: Some(0),
            },
            false,
            upstream_port,
            None,
        )
        .expect("front");
        let mut client = TcpStream::connect(("127.0.0.1", front.mixed_port())).expect("client");
        client
            .write_all(
                format!("CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\nping")
                    .as_bytes(),
            )
            .expect("request");
        let mut response = [0u8; 39];
        client.read_exact(&mut response).expect("response");
        let mut echoed = [0u8; 4];
        client.read_exact(&mut echoed).expect("echo");
        assert_eq!(&echoed, b"ping");
    }

    #[test]
    fn a_socks_flow_is_metered_and_relayed() {
        let echo = TcpListener::bind(("127.0.0.1", 0)).expect("echo");
        let echo_port = echo.local_addr().expect("addr").port();
        thread::spawn(move || {
            if let Ok((mut stream, _)) = echo.accept() {
                let mut buffer = [0u8; 64];
                if let Ok(read) = stream.read(&mut buffer) {
                    let _ = stream.write_all(&buffer[..read]);
                }
            }
        });

        let upstream = TcpListener::bind(("127.0.0.1", 0)).expect("upstream");
        let upstream_port = upstream.local_addr().expect("addr").port();
        thread::spawn(move || {
            // A one-shot SOCKS5 server that connects every request to the echo port.
            if let Ok((mut stream, _)) = upstream.accept() {
                let mut greeting = [0u8; 2];
                let _ = stream.read_exact(&mut greeting);
                let mut methods = vec![0u8; greeting[1] as usize];
                let _ = stream.read_exact(&mut methods);
                let _ = stream.write_all(&[5, 0]);
                let mut head = [0u8; 4];
                let _ = stream.read_exact(&mut head);
                let mut skip = [0u8; 4 + 2];
                let _ = stream.read_exact(&mut skip);
                let _ = stream.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
                let mut target = TcpStream::connect(("127.0.0.1", echo_port)).expect("echo");
                let mut ping = [0u8; 4];
                if stream.read_exact(&mut ping).is_ok() {
                    let _ = target.write_all(&ping);
                    let mut echoed = [0u8; 4];
                    if target.read_exact(&mut echoed).is_ok() {
                        let _ = stream.write_all(&echoed);
                    }
                }
            }
        });

        let front = Front::start(
            Listeners {
                socks: Some(0),
                http: Some(0),
                mixed: Some(0),
            },
            false,
            upstream_port,
            None,
        )
        .expect("front");
        let mut client = TcpStream::connect(("127.0.0.1", front.socks_port())).expect("client");
        client.write_all(&[5, 1, 0]).expect("greeting");
        let mut reply = [0u8; 2];
        client.read_exact(&mut reply).expect("reply");
        let mut request = vec![5, 1, 0, 1, 127, 0, 0, 1];
        request.extend_from_slice(&echo_port.to_be_bytes());
        client.write_all(&request).expect("request");
        let mut head = [0u8; 10];
        client.read_exact(&mut head).expect("head");
        client.write_all(b"ping").expect("write");
        let mut echoed = [0u8; 4];
        client.read_exact(&mut echoed).expect("echo");
        assert_eq!(&echoed, b"ping");
        let meter = front.meter();
        let mut waited = 0;
        while meter.totals().0 < 4 && waited < 100 {
            thread::sleep(Duration::from_millis(20));
            waited += 1;
        }
        assert!(meter.totals().0 >= 4);
    }

    #[test]
    fn credentialed_front_rejects_a_wrong_password() {
        let upstream = TcpListener::bind(("127.0.0.1", 0)).expect("upstream");
        let upstream_port = upstream.local_addr().expect("addr").port();
        thread::spawn(move || {
            if let Ok((mut stream, _)) = upstream.accept() {
                let mut greeting = [0u8; 2];
                let _ = stream.read_exact(&mut greeting);
                let mut methods = vec![0u8; greeting[1] as usize];
                let _ = stream.read_exact(&mut methods);
                let _ = stream.write_all(&[5, 0]);
            }
        });
        let front = Front::start(
            Listeners {
                socks: Some(0),
                http: Some(0),
                mixed: Some(0),
            },
            true,
            upstream_port,
            Some(("alice".to_owned(), "secret".to_owned())),
        )
        .expect("front");
        let mut client = TcpStream::connect(("127.0.0.1", front.socks_port())).expect("client");
        client.write_all(&[5, 1, 2]).expect("greeting");
        let mut reply = [0u8; 2];
        client.read_exact(&mut reply).expect("reply");
        assert_eq!(reply, [5, 2]);
        client
            .write_all(&[
                1, 5, b'a', b'l', b'i', b'c', b'e', 4, b'w', b'r', b'o', b'n', b'g',
            ])
            .expect("auth");
        let mut verdict = [0u8; 2];
        client.read_exact(&mut verdict).expect("verdict");
        assert_eq!(verdict, [1, 1]);
    }

    #[test]
    fn a_no_auth_front_refuses_a_greeting_without_the_no_auth_method() {
        let front = Front::start(
            Listeners {
                socks: Some(0),
                http: None,
                mixed: None,
            },
            false,
            1,
            None,
        )
        .expect("front");
        let mut client = TcpStream::connect(("127.0.0.1", front.socks_port())).expect("client");
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        client.write_all(&[5, 1, 2]).expect("greeting");
        let mut reply = [0u8; 2];
        client.read_exact(&mut reply).expect("reply");
        assert_eq!(reply, [5, 0xff]);
    }

    #[test]
    fn authority_parsing_defaults_ports_and_refuses_unencodable_hosts() {
        assert!(matches!(
            parse_authority("example.com", Some(80)).expect("default port"),
            Target::Domain(ref host, 80) if host == "example.com"
        ));
        assert!(matches!(
            parse_authority("user:pass@host.example:8443", None).expect("userinfo stripped"),
            Target::Domain(ref host, 8443) if host == "host.example"
        ));
        assert!(matches!(
            parse_authority("[2001:db8::1]", Some(80)).expect("bracketed default"),
            Target::Ip(addr) if addr.port() == 80 && addr.is_ipv6()
        ));
        assert!(parse_authority("host.example", None).is_err());
        assert!(parse_authority(":443", None).is_err());
        assert!(parse_authority("host.example:0", None).is_err());
        assert!(parse_authority("ho\u{1}st.example:443", None).is_err());
        let overlong = format!("{}:443", "a".repeat(256));
        assert!(parse_authority(&overlong, None).is_err());
        let exact = format!("{}:443", "a".repeat(255));
        assert!(parse_authority(&exact, None).is_ok());
    }

    #[test]
    fn an_absolute_form_get_without_a_port_dials_port_80() {
        let upstream = TcpListener::bind(("127.0.0.1", 0)).expect("upstream");
        let upstream_port = upstream.local_addr().expect("addr").port();
        let (seen_tx, seen_rx) = std::sync::mpsc::channel::<Vec<u8>>();
        thread::spawn(move || {
            if let Ok((mut stream, _)) = upstream.accept() {
                let mut greeting = [0u8; 2];
                let _ = stream.read_exact(&mut greeting);
                let mut methods = vec![0u8; greeting[1] as usize];
                let _ = stream.read_exact(&mut methods);
                let _ = stream.write_all(&[5, 0]);
                let mut head = [0u8; 4];
                let _ = stream.read_exact(&mut head);
                let mut addr = [0u8; 4];
                let _ = stream.read_exact(&mut addr);
                let mut port = [0u8; 2];
                let _ = stream.read_exact(&mut port);
                let mut seen = head.to_vec();
                seen.extend_from_slice(&addr);
                seen.extend_from_slice(&port);
                let _ = seen_tx.send(seen);
                let _ = stream.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
                let mut captured = Vec::new();
                let mut chunk = [0u8; 512];
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                while !captured.windows(4).any(|window| window == b"\r\n\r\n")
                    && captured.len() < 8192
                {
                    match stream.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(read) => captured.extend_from_slice(&chunk[..read]),
                    }
                }
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
            }
        });
        let front = Front::start(
            Listeners {
                socks: None,
                http: Some(0),
                mixed: None,
            },
            false,
            upstream_port,
            None,
        )
        .expect("front");
        let mut client = TcpStream::connect(("127.0.0.1", front.http_port())).expect("client");
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        client
            .write_all(b"GET http://127.0.0.1/path HTTP/1.1\r\n\r\n")
            .expect("request");
        let mut response = [0u8; 64];
        let mut read_total = 0;
        while read_total < response.len() {
            match client.read(&mut response[read_total..]) {
                Ok(0) | Err(_) => break,
                Ok(read) => read_total += read,
            }
            if response[..read_total].windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        assert!(
            String::from_utf8_lossy(&response[..read_total]).contains("200"),
            "absolute-form without a port is served, not dropped: {:?}",
            String::from_utf8_lossy(&response[..read_total])
        );
        let seen = seen_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("upstream saw the request");
        assert_eq!(seen, vec![5, 1, 0, 1, 127, 0, 0, 1, 0, 80]);
    }

    #[test]
    fn socks_udp_associate_relays_datagrams_through_the_front() {
        let echo = UdpSocket::bind("127.0.0.1:0").expect("echo");
        let echo_port = echo.local_addr().expect("addr").port();
        let upstream = TcpListener::bind(("127.0.0.1", 0)).expect("upstream");
        let upstream_port = upstream.local_addr().expect("addr").port();
        thread::spawn(move || {
            if let Ok((mut stream, _)) = upstream.accept() {
                let mut greeting = [0u8; 2];
                let _ = stream.read_exact(&mut greeting);
                let mut methods = vec![0u8; greeting[1] as usize];
                let _ = stream.read_exact(&mut methods);
                let _ = stream.write_all(&[5, 0]);
                let mut request = [0u8; 10];
                let _ = stream.read_exact(&mut request);
                assert_eq!(request[1], 3, "the front asked for UDP associate");
                let mut reply = vec![5, 0, 0, 1, 127, 0, 0, 1];
                reply.extend_from_slice(&echo_port.to_be_bytes());
                let _ = stream.write_all(&reply);
                // Hold the control stream open for the association's life, echoing through the shared socket.
                let mut buffer = [0u8; 2048];
                let _ = echo.set_read_timeout(Some(Duration::from_secs(10)));
                while let Ok((read, from)) = echo.recv_from(&mut buffer) {
                    let _ = echo.send_to(&buffer[..read], from);
                }
            }
        });
        let front = Front::start(
            Listeners {
                socks: Some(0),
                http: None,
                mixed: None,
            },
            false,
            upstream_port,
            None,
        )
        .expect("front");
        let mut client = TcpStream::connect(("127.0.0.1", front.socks_port())).expect("client");
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        client.write_all(&[5, 1, 0]).expect("greeting");
        let mut reply = [0u8; 2];
        client.read_exact(&mut reply).expect("reply");
        assert_eq!(reply, [5, 0]);
        client
            .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
            .expect("associate");
        let mut head = [0u8; 4];
        client.read_exact(&mut head).expect("associate head");
        assert_eq!(head, [5, 0, 0, 1]);
        let mut addr = [0u8; 4];
        client.read_exact(&mut addr).expect("associate addr");
        let mut port = [0u8; 2];
        client.read_exact(&mut port).expect("associate port");
        let relay = SocketAddr::from((Ipv4Addr::from(addr), u16::from_be_bytes(port)));
        let udp = UdpSocket::bind("127.0.0.1:0").expect("client udp");
        udp.set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        udp.send_to(b"ping", relay).expect("send");
        let mut echoed = [0u8; 4];
        let (read, _from) = udp.recv_from(&mut echoed).expect("echo");
        assert_eq!(&echoed[..read], b"ping");
    }

    #[test]
    fn forwarded_header_bytes_survive_obs_text() {
        let upstream = TcpListener::bind(("127.0.0.1", 0)).expect("upstream");
        let upstream_port = upstream.local_addr().expect("addr").port();
        let (seen_tx, seen_rx) = std::sync::mpsc::channel::<Vec<u8>>();
        thread::spawn(move || {
            if let Ok((mut stream, _)) = upstream.accept() {
                let mut greeting = [0u8; 2];
                let _ = stream.read_exact(&mut greeting);
                let mut methods = vec![0u8; greeting[1] as usize];
                let _ = stream.read_exact(&mut methods);
                let _ = stream.write_all(&[5, 0]);
                let mut head = [0u8; 4];
                let _ = stream.read_exact(&mut head);
                let mut length = [0u8; 1];
                let _ = stream.read_exact(&mut length);
                let mut skip = vec![0u8; length[0] as usize + 2];
                let _ = stream.read_exact(&mut skip);
                let _ = stream.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let mut captured = Vec::new();
                let mut chunk = [0u8; 512];
                while !captured.windows(4).any(|window| window == b"\r\n\r\n")
                    && captured.len() < 8192
                {
                    match stream.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(read) => captured.extend_from_slice(&chunk[..read]),
                    }
                }
                let _ = seen_tx.send(captured);
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
            }
        });
        let front = Front::start(
            Listeners {
                socks: None,
                http: Some(0),
                mixed: None,
            },
            false,
            upstream_port,
            None,
        )
        .expect("front");
        let mut client = TcpStream::connect(("127.0.0.1", front.http_port())).expect("client");
        client
            .write_all(b"GET http://example.test:8443/caf\xe9 HTTP/1.1\r\nX-Test: caf\xe9\r\n\r\n")
            .expect("request");
        let forwarded = seen_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("upstream captured the forwarded request");
        assert!(
            forwarded.windows(4).any(|window| window == b"caf\xe9"),
            "obs-text header byte forwarded intact: {forwarded:?}"
        );
        assert!(
            forwarded.windows(5).any(|window| window == b"/caf\xe9"),
            "obs-text request-path byte forwarded intact: {forwarded:?}"
        );
        assert!(
            !forwarded.windows(3).any(|window| window == b"\xef\xbf\xbd"),
            "no replacement character in forwarded bytes: {forwarded:?}"
        );
    }

    #[test]
    fn a_mixed_port_answers_a_socks_greeting_when_it_is_the_only_listener() {
        let front = Front::start(
            Listeners {
                socks: None,
                http: None,
                mixed: Some(0),
            },
            false,
            1,
            None,
        )
        .expect("front");
        assert_eq!(front.socks_port(), 0);
        assert_eq!(front.proxy_http_port(), front.mixed_port());
        let mut client = TcpStream::connect(("127.0.0.1", front.mixed_port())).expect("client");
        client.write_all(&[5, 1, 0]).expect("greeting");
        let mut reply = [0u8; 2];
        client.read_exact(&mut reply).expect("reply");
        assert_eq!(reply, [5, 0]);
    }

    #[test]
    fn a_front_with_no_listeners_is_refused() {
        let error =
            Front::start(Listeners::default(), false, 1, None).expect_err("no listeners enabled");
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }
}
