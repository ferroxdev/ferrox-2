use crate::conn::Connection;
use bytes::BufMut as _;
use std::cell::RefCell;
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// The buffers quiche keeps: `Bytes` is what `stream_send_zc` appends without copying, a clone is a refcount bump, and a datagram can be a `Bytes` slice of the caller's buffer rather than a fresh `Vec`.
#[derive(Debug, Clone, Default)]
pub(crate) struct BytesBufFactory;

impl quiche::BufFactory for BytesBufFactory {
    type Buf = bytes::Bytes;
    type DgramBuf = bytes::Bytes;

    fn buf_from_slice(buf: &[u8]) -> bytes::Bytes {
        bytes::Bytes::copy_from_slice(buf)
    }

    fn dgram_buf_from_slice(buf: &[u8]) -> bytes::Bytes {
        bytes::Bytes::copy_from_slice(buf)
    }
}

pub(crate) type QuicheConnection = quiche::Connection<BytesBufFactory>;

/// One request stream's last moved byte, so a quiet direction does not idle a tunnel whose other direction is busy.
#[derive(Debug)]
pub(crate) struct Activity {
    base: Instant,
    last_ms: AtomicU64,
}

impl Activity {
    /// A clock whose first byte counts from now.
    pub(crate) fn new() -> Self {
        Self {
            base: Instant::now(),
            last_ms: AtomicU64::new(0),
        }
    }

    /// Records a byte this request moved in either direction.
    pub(crate) fn touch(&self) {
        let millis = Instant::now()
            .saturating_duration_since(self.base)
            .as_millis();
        self.last_ms.store(millis as u64, Ordering::Relaxed);
    }

    /// How long since this request last moved a byte.
    pub(crate) fn age(&self) -> Duration {
        let now = Instant::now()
            .saturating_duration_since(self.base)
            .as_millis() as u64;
        let last = self.last_ms.load(Ordering::Relaxed);
        Duration::from_millis(now.saturating_sub(last))
    }
}

#[derive(Debug, Clone)]
pub(crate) struct QuicDial {
    pub(crate) id: [u8; 16],
    /// The edge's name and the address it is dialled at, shared rather than copied: a dial names the same bytes twice, and the flow's dial copies the pair again per carrier.
    pub(crate) host: std::sync::Arc<str>,
    pub(crate) address: std::sync::Arc<str>,
    pub(crate) port: u16,
    /// A pooled connection through a hop is its own connection, never reused for a direct dial.
    pub(crate) upstream: Option<crate::foxy::UpstreamProxy>,
    pub(crate) roots: Option<ferrox_core::tls::Anchors>,
    /// The sealed client hello a server can open; it belongs to the connection, so a lane that offered one is never lent to a dial that did not.
    pub(crate) ech_config_list: Option<std::sync::Arc<[u8]>>,
    /// The controller this lane dials with when it names none: the Foxy service takes the reference's BBR, the raw QUIC transports keep quiche's CUBIC as the reference's do.
    pub(crate) default_cc: Option<ferrox_core::hysteria::Congestion>,
    /// The v2 opener: a Foxy h3 dial sends a v2 Initial before the real handshake so a path that filters v1 sees the version it allows; every other dial keeps the wire it had.
    pub(crate) quic_v2: bool,
    /// The device the datagram socket binds to, when the lane has to leave past a TUN that owns the default route.
    pub(crate) interface: Option<std::sync::Arc<str>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct QuicServer {
    address: std::sync::Arc<str>,
    port: u16,
    host: std::sync::Arc<str>,
    upstream: Option<crate::foxy::UpstreamProxy>,
    roots: Option<ferrox_core::tls::Anchors>,
    ech_config_list: Option<std::sync::Arc<[u8]>>,
    default_cc: Option<ferrox_core::hysteria::Congestion>,
    interface: Option<std::sync::Arc<str>>,
}

impl QuicServer {
    /// What a dial shares with the connections it can ride: everything that changes which edge and which trust the connection belongs to.
    fn of(dial: &QuicDial) -> Self {
        Self {
            address: dial.address.clone(),
            port: dial.port,
            host: dial.host.clone(),
            upstream: dial.upstream.clone(),
            roots: dial.roots.clone(),
            ech_config_list: dial.ech_config_list.clone(),
            default_cc: dial.default_cc,
            interface: dial.interface.clone(),
        }
    }
}

/// The flow's socket options with the dial's interface pinned on top, so a lane past a TUN binds
/// the same device for its datagram as for its stream and a pool key tells two devices apart.
fn flow_options(dial: &QuicDial) -> Option<Arc<crate::sockopt::SocketOptions>> {
    let base = crate::proxy::flow_sockopts();
    let Some(interface) = dial.interface.as_deref() else {
        return base;
    };
    Some(Arc::new(match base.as_deref() {
        Some(options) => options.on_interface(interface),
        None => crate::sockopt::SocketOptions::default().on_interface(interface),
    }))
}

/// What a pooled lane is shared by: the edge and its trust, plus the flow's own bind policy. Two flows that differ in source or socket options cannot ride one socket.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct PoolKey {
    server: QuicServer,
    source: Option<SocketAddr>,
    options: Option<Arc<crate::sockopt::SocketOptions>>,
}

impl PoolKey {
    fn of(dial: &QuicDial) -> Option<Self> {
        Some(Self {
            server: QuicServer::of(dial),
            source: crate::proxy::flow_source().ok()?,
            options: flow_options(dial),
        })
    }
}

/// How many flows one lane lends before it is handed back for a fresh dial: reuse without a bound is the leak the lane was first closed for, and a stream id only comes back if the edge grants it.
pub(crate) const MAX_FLOWS_ON_LANE: u64 = 64;
const MAX_SERVER_CONNECTIONS: usize = 1024;
const MAX_UNVERIFIED_CONNECTIONS: usize = MAX_SERVER_CONNECTIONS / 4;

struct PooledState {
    /// One handle per flow, shared by every burst it arrives in: a hand-off takes a refcount, not a `dup`.
    sessions: HashMap<u64, Arc<Connection>>,
    opening: HashSet<u64>,
    /// Directions that ended while the other was still live: a flow leaves the lane only when both are done.
    upload_done: HashSet<u64>,
    reply_done: HashSet<u64>,
    next_id: u64,
    /// The generation of the pump thread that owns the lane's read side, or zero: a thread clears only its own, so a lane a later lease has already re-armed is left untouched.
    pump: u64,
    /// Never reused, even after `pump` returns to zero: an older owner cannot match a later lease's generation.
    next_pump: u64,
    /// When the lane's pump left and no thread owns it: the thread follows only the leases it can serve, so an idle edge and a flow that reads its own socket pin none and the next flow rides the same handshake.
    parked: Option<Instant>,
    /// The route generation this lane last followed: shared by every pump the lane starts, so a park and a restart do not re-probe a route that has not moved.
    net: Arc<AtomicU64>,
    /// The local the lane's socket writes from: the pump updates it on a move, so a flow that reads its own socket stamps a packet with the path it arrived on.
    local: SocketAddr,
}

/// The shared connection a flow rides, its socket, its local address, and the bidirectional stream id it opened.
pub(crate) struct PooledStream {
    pub(crate) conn: Arc<Mutex<QuicheConnection>>,
    pub(crate) sock: Arc<Datagram>,
    pub(crate) local: SocketAddr,
    pub(crate) id: u64,
    /// The connection clock this lease's stream handles share.
    activity: Arc<Activity>,
    /// The pool entry the stream was taken from, or none when it was built outside the pool: dropping the stream is what hands the id back, so no path that ends a flow has to remember to.
    entry: Option<PooledConn>,
}

impl Drop for PooledStream {
    /// One owner, so a lane that finishes, an open that fails and a caller that returns early all pay the pool back; an id left on the table would be a stream the lane lent and never got back.
    fn drop(&mut self) {
        if let Some(entry) = self.entry.take() {
            leave_session(&entry.table, self.id);
        }
    }
}

impl PooledStream {
    /// Half-closes this stream: the peer reads what was sent, then the end. A FIN costs no flow-control credit, so one attempt is the whole wait.
    pub(crate) fn fin(&self) -> bool {
        let Ok(mut conn) = self.conn.lock() else {
            return false;
        };
        let sent = conn.stream_send(self.id, &[], true).is_ok();
        flush_egress(&mut conn, &self.sock);
        sent
    }

    /// Stops this stream in both directions: an unreset flow keeps being filled into a window nobody drains, charged to the account.
    pub(crate) fn cancel(&self) {
        stop_stream(&self.conn, &self.sock, self.id);
    }

    /// The local address the lane's socket writes from now: a pooled lane follows the pump's move, and a lane built outside the pool keeps the one it dialled.
    pub(crate) fn current_local(&self) -> SocketAddr {
        self.entry
            .as_ref()
            .and_then(|entry| entry.table.lock().ok().map(|table| table.local))
            .unwrap_or(self.local)
    }

    /// Move this lease's connection to `new_local`: the path the next packet takes carries the new
    /// source, and the peer's path validation makes the old path dead without a new handshake. The
    /// migration issues spare SCIDs first, so a fresh path has IDs to walk on; lanes the pool handed
    /// out keep the same connection and the same stream id.
    #[allow(dead_code)]
    pub(crate) fn migrate_source(&self, new_local: SocketAddr) -> std::io::Result<u64> {
        let Ok(mut conn) = self.conn.lock() else {
            return Err(std::io::Error::other("quic connection lock poisoned"));
        };
        issue_two_scids(&mut conn, quiche::MAX_CONN_ID_LEN)?;
        let at = conn
            .migrate_source(new_local)
            .map_err(|error| std::io::Error::other(format!("quic migrate: {error:?}")))?;
        flush_egress(&mut conn, &self.sock);
        Ok(at)
    }

    /// A byte-stream handle on this lease: the same connection and id, without a second lease, so the caller keeps this one alive until both directions end.
    pub(crate) fn stream_handle(&self) -> QuicStream {
        QuicStream {
            conn: Arc::clone(&self.conn),
            sock: Arc::clone(&self.sock),
            id: self.id,
            meter: crate::stats::Meter::default(),
            peer_fin: Arc::new(AtomicBool::new(false)),
            fin_sent: Arc::new(AtomicBool::new(false)),
            prefaced: Arc::new(Mutex::new(true)),
            activity: Arc::clone(&self.activity),
            stop: Arc::new(AtomicBool::new(false)),
            stalled: Arc::new(AtomicBool::new(false)),
            blocking_send: false,
            flush_on_read: true,
            drained_wait: false,
            read_unflushed: 0,
            window_poll: crate::budgets::RELAY_POLL,
            waiter: None,
            owner: None,
        }
    }
}

/// Stops one stream in both directions: the connection itself is untouched and keeps carrying other flows.
fn stop_stream(conn: &Mutex<QuicheConnection>, sock: &Datagram, id: u64) {
    if let Ok(mut conn) = conn.lock() {
        let _ = conn.stream_shutdown(id, quiche::Shutdown::Write, 0);
        let _ = conn.stream_shutdown(id, quiche::Shutdown::Read, 0);
        flush_egress(&mut conn, sock);
    }
}

#[derive(Clone)]
struct PooledConn {
    conn: Arc<Mutex<QuicheConnection>>,
    table: Arc<Mutex<PooledState>>,
    sock: Arc<Datagram>,
    peer: SocketAddr,
    key: Arc<PoolKey>,
}

struct QuicPool {
    inner: Mutex<HashMap<PoolKey, PooledConn>>,
}

impl QuicPool {
    /// The connection already open to this edge, if there is one a flow can still ride.
    fn stream(&self, dial: &QuicDial) -> Option<PooledConn> {
        let key = PoolKey::of(dial)?;
        let entry = self.inner.lock().ok()?.get(&key).cloned()?;
        // Spent or let go by the edge while parked: hand the lane back rather than ride it, and the caller's `or_else` dials the next one.
        if flow_credit(&entry) && lane_is_live(&entry) {
            return Some(entry);
        }
        self.retire(&key, &entry);
        None
    }

    /// Drop this lane and no other: a concurrent dial can have put a fresh connection under the same key while we were reading the old one.
    fn retire(&self, key: &PoolKey, entry: &PooledConn) {
        if let Ok(mut pool) = self.inner.lock()
            && pool
                .get(key)
                .is_some_and(|live| Arc::ptr_eq(&live.conn, &entry.conn))
        {
            pool.remove(key);
        }
        // A lane still carrying flows leaves the pool without a goodbye: a `done` frame here would end streams a flow is mid-write to. Its own last lease parks it, and the connection goes with the leases that held it.
        let Ok(mut conn) = entry.conn.lock() else {
            return;
        };
        if entry
            .table
            .lock()
            .is_ok_and(|table| table.sessions.is_empty() && table.opening.is_empty())
        {
            let _ = conn.close(false, 0, b"done");
            flush_egress(&mut conn, &entry.sock);
        }
    }
}

/// Publish a freshly built lane unless another thread already published one this dial can ride: a
/// concurrent lookup must not have its live lane replaced by the one we dialled after it passed.
fn install_lane(fresh: PooledConn) -> PooledConn {
    let key = fresh.key.as_ref().clone();
    let Ok(mut pool) = pool().inner.lock() else {
        return fresh;
    };
    let live = pool
        .get(&key)
        .filter(|live| flow_credit(live) && lane_is_live(live))
        .cloned();
    if let Some(live) = live {
        if let Ok(mut conn) = fresh.conn.lock() {
            let _ = conn.close(false, 0, b"superseded");
        }
        return live;
    }
    pool.insert(key, fresh.clone());
    fresh
}

static QUIC_POOL: OnceLock<QuicPool> = OnceLock::new();

fn pool() -> &'static QuicPool {
    QUIC_POOL.get_or_init(|| QuicPool {
        inner: Mutex::new(HashMap::new()),
    })
}

pub(crate) const ALPN: &[u8] = b"h3";

const SCID_LEN: usize = 16;

/// The source connection ID a hysteria dial presents: the reference's `ChromeParrot` sends a zero-length one, and
/// `disableChromeParrot` alone brings the random identifier back. A stream with no `quicParams` block parrots too.
pub(crate) fn hysteria_client_cid(
    params: Option<&ferrox_core::hysteria::QuicParams>,
) -> Option<quiche::ConnectionId<'static>> {
    if params.is_none_or(|params| !params.disable_chrome_parrot) {
        return Some(quiche::ConnectionId::from_ref(&[]));
    }
    let mut scid = [0u8; SCID_LEN];
    crate::entropy::fill(&mut scid)?;
    Some(quiche::ConnectionId::from_vec(scid.to_vec()))
}

pub(crate) const MAX_DATAGRAM: usize = 1350;

/// The widest UDP payload a lane may put on the wire: Juicity advertises the quic-go ceiling of 1452 bytes, so its packets and the batch slots that hold them are sized for it while the shared default stays at 1350.
pub(crate) const WIRE_DATAGRAM: usize = 1452;

/// A datagram larger than the reader's room: `EMSGSIZE` is `InvalidData` on unix but `Uncategorized` (`WSAEMSGSIZE`) on Windows.
pub(crate) fn oversized_datagram(error: &std::io::Error) -> bool {
    #[cfg(windows)]
    let code = windows_sys::Win32::Networking::WinSock::WSAEMSGSIZE;
    #[cfg(unix)]
    let code = libc::EMSGSIZE;
    error.raw_os_error() == Some(code) || error.kind() == std::io::ErrorKind::InvalidData
}

/// A datagram buffer reused from a thread-local pool: a new size pays one zero pass, a returned buffer pays none, and every slice names initialized bytes.
pub(crate) struct Unfilled<const N: usize> {
    bytes: Vec<u8>,
}

/// The buffers one thread has returned, capped so a burst is reused without the pool becoming a heap of its own.
const BUFFER_CACHE: usize = 1024 * 1024;

#[derive(Default)]
struct BufferPool {
    classes: Vec<(usize, Vec<Vec<u8>>)>,
    cached: usize,
    #[cfg(test)]
    probes: usize,
}

impl BufferPool {
    const fn new() -> Self {
        Self {
            classes: Vec::new(),
            cached: 0,
            #[cfg(test)]
            probes: 0,
        }
    }

    fn take(&mut self, len: usize) -> Option<Vec<u8>> {
        #[cfg(test)]
        {
            self.probes += self.classes.len();
        }
        let at = self.classes.iter().position(|(class, _)| *class == len)?;
        let bytes = self.classes[at].1.pop()?;
        self.cached -= bytes.len();
        Some(bytes)
    }

    fn put(&mut self, bytes: Vec<u8>) {
        if self.cached + bytes.len() > BUFFER_CACHE {
            return;
        }
        self.cached += bytes.len();
        let len = bytes.len();
        if let Some((_, class)) = self.classes.iter_mut().find(|(class, _)| *class == len) {
            class.push(bytes);
        } else {
            self.classes.push((len, vec![bytes]));
        }
    }
}

thread_local! {
    static BUFFERS: RefCell<BufferPool> = const { RefCell::new(BufferPool::new()) };
    static ADDRESS: RefCell<String> = const { RefCell::new(String::new()) };
}

fn push_decimal(out: &mut String, mut value: u16) {
    let mut digits = [0u8; 5];
    let mut at = digits.len();
    loop {
        at -= 1;
        digits[at] = b'0' + (value % 10) as u8;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    out.push_str(std::str::from_utf8(&digits[at..]).expect("decimal digits"));
}

fn push_socket_addr(out: &mut String, to: SocketAddr) {
    out.clear();
    if let SocketAddr::V4(to) = to {
        for (index, octet) in to.ip().octets().iter().enumerate() {
            if index > 0 {
                out.push('.');
            }
            push_decimal(out, u16::from(*octet));
        }
        out.push(':');
        push_decimal(out, to.port());
        return;
    }
    let _ = std::fmt::write(out, format_args!("{to}"));
}

// The pool takes this thread's sends have made, so a test can show a sweep of empty slots borrows nothing until quiche fills one.
#[cfg(test)]
thread_local! {
    static BORROWS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

impl<const N: usize> Unfilled<N> {
    /// A slot with no bytes yet: a sweep builds `SEND_SLOTS` of them and quiche fills only the ones it has packets for, so construction takes nothing from the pool and the first write pays the one take.
    #[must_use]
    pub(crate) fn new() -> Self {
        Self { bytes: Vec::new() }
    }

    #[must_use]
    pub(crate) fn as_mut(&mut self) -> &mut [u8] {
        if self.bytes.len() != N {
            #[cfg(test)]
            BORROWS.with(|borrows| borrows.set(borrows.get() + 1));
            self.bytes = BUFFERS
                .with(|pool| pool.borrow_mut().take(N))
                .unwrap_or_else(|| vec![0; N]);
        }
        &mut self.bytes
    }

    /// The first `len` bytes, which the call this buffer was handed wrote before it published `len`.
    #[cfg(target_os = "linux")]
    #[must_use]
    pub(crate) fn written(&self, len: usize) -> &[u8] {
        &self.bytes[..len.min(N)]
    }
}

impl<const N: usize> Drop for Unfilled<N> {
    fn drop(&mut self) {
        if self.bytes.len() != N {
            return;
        }
        let bytes = std::mem::take(&mut self.bytes);
        let _ = BUFFERS.try_with(|pool| pool.borrow_mut().put(bytes));
    }
}

pub(crate) const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

/// A handshake that has processed no packet at all for this long is on a path that drops datagrams: quiche retransmits the Initial several times inside it, and a peer that answers at all answers before.
pub(crate) const SILENT_HANDSHAKE: Duration = Duration::from_secs(5);

pub(crate) const IDLE_TIMEOUT_MS: u64 = 300_000;

/// The receive credit an edge may hold against this process at the first byte: quiche parks every delivered byte here until the app reads it, so the advertised window is the memory the edge gets to spend before the first `MAX_STREAM_DATA` update.
pub(crate) const MAX_DATA: u64 = 16_777_216;
pub(crate) const MAX_STREAM_DATA: u64 = 4_194_304;
pub(crate) const MAX_STREAMS: u64 = 100;

/// The rate every window in this file is sized for, in bytes per second: 1 Gbit/s, the fastest link a lane's own socket is expected to feed.
const WINDOW_RATE: u64 = 125_000_000;

/// The bytes a link of `rate` holds in flight over one round trip — the window a flow must be allowed before the window, and not the link, is what limits it. A window narrower than this caps a flow at `window / rtt`; a wider one buys nothing. Integer arithmetic throughout, because the product is a count of bytes and rounding it is the whole answer.
const fn in_flight(rate: u64, rtt_ms: u64) -> u64 {
    rate * rtt_ms / 1000
}

/// The ceilings quiche's own receiver autotuner may double up to, one round trip at a time. They are strictly wider than the initial credit above, which is the point: quiche doubles a window when it is drained twice inside two round trips, and a ceiling equal to the initial window turns every one of those doublings into a no-op, leaving the flow paced by `window / rtt` on every path where the product is larger than a megabyte.
pub(crate) const MAX_CONNECTION_WINDOW: u64 = in_flight(WINDOW_RATE, 256);
pub(crate) const MAX_STREAM_WINDOW: u64 = in_flight(WINDOW_RATE, 64);

const PUMP_POLL: Duration = Duration::from_millis(500);

/// The pump drain's read window: one lock is amortised over this many bytes on the downlink, and it is the uplink relay's read quantum on the same lane.
const PUMP_WINDOW: usize = 32 * 1024;

/// How many downlink buffers a lane recycles: a stalled client holds at most one per stream, and the rest return here instead of the allocator.
const PUMP_BUFFERS: usize = 8;

pub(crate) const SEND_WAIT: Duration = Duration::from_secs(10);

static TRUST_SEQ: AtomicU64 = AtomicU64::new(0);

#[cfg(test)]
pub(crate) static QSTAGES: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

#[cfg(test)]
pub(crate) fn qstage(ev: String) {
    if let Ok(mut log) = QSTAGES.lock() {
        log.push(ev);
    }
}

/// A loopback edge's wait for the next packet before quiche runs timers; it keeps an idle test connection alive.
#[cfg(test)]
pub(crate) const SERVER_POLL: Duration = Duration::from_millis(100);

#[cfg(test)]
pub(crate) fn qms() -> u128 {
    static QT0: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    QT0.get_or_init(std::time::Instant::now)
        .elapsed()
        .as_millis()
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

const fn b64_table() -> [u8; 256] {
    let mut table = [255u8; 256];
    let mut i = 0usize;
    while i < 64 {
        table[B64[i] as usize] = i as u8;
        i += 1;
    }
    table
}

const B64_TABLE: [u8; 256] = b64_table();

fn base64_encode_block(out: &mut [u8; 64], bytes: &[u8]) -> usize {
    assert!(bytes.len() <= 48, "base64 lines are 48 input bytes");
    // A PEM line is 48 input bytes except the last, so the full line is the hot case. Over it the group index is a fixed-range induction variable: bytes[gi*3..][..3] stays under 48 and out[gi*4..][..4] under 64 for every gi in 0..16, so the compiler proves every access in range and the line encodes as straight-line loads, shifts and stores with no bounds check and no per-group slice re-slicing.
    if bytes.len() == 48 {
        for gi in 0..16 {
            let (s, d) = (gi * 3, gi * 4);
            let word = (u32::from(bytes[s]) << 16)
                | (u32::from(bytes[s + 1]) << 8)
                | u32::from(bytes[s + 2]);
            out[d] = B64[(word >> 18) as usize];
            out[d + 1] = B64[((word >> 12) & 63) as usize];
            out[d + 2] = B64[((word >> 6) & 63) as usize];
            out[d + 3] = B64[(word & 63) as usize];
        }
        return 64;
    }
    let mut written = 0;
    let mut rest = bytes;
    // A full three-byte group needs no serial shift-and-or to build the word and no per-slot branch: the three bytes load straight into a 24-bit window at fixed shifts, and the four sextets are fixed shifts written as four stores. This is the whole 48-byte line sixteen times over; the padding case lands once, on the line's tail.
    while let Some(g) = rest.first_chunk::<3>() {
        let word = (u32::from(g[0]) << 16) | (u32::from(g[1]) << 8) | u32::from(g[2]);
        out[written] = B64[(word >> 18) as usize];
        out[written + 1] = B64[((word >> 12) & 63) as usize];
        out[written + 2] = B64[((word >> 6) & 63) as usize];
        out[written + 3] = B64[(word & 63) as usize];
        written += 4;
        rest = &rest[3..];
    }
    // The trailing one or two bytes, the only place a pad appears, reached once per line.
    match rest {
        [a] => {
            let w = u32::from(*a) << 16;
            out[written] = B64[(w >> 18) as usize];
            out[written + 1] = B64[((w >> 12) & 63) as usize];
            out[written + 2] = b'=';
            out[written + 3] = b'=';
            written += 4;
        }
        [a, b] => {
            let w = (u32::from(*a) << 16) | (u32::from(*b) << 8);
            out[written] = B64[(w >> 18) as usize];
            out[written + 1] = B64[((w >> 12) & 63) as usize];
            out[written + 2] = B64[((w >> 6) & 63) as usize];
            out[written + 3] = b'=';
            written += 4;
        }
        _ => {}
    }
    written
}

fn base64_value(byte: u8) -> Option<u8> {
    let v = B64_TABLE[byte as usize];
    if v == 255 { None } else { Some(v) }
}

fn base64_decode(text: &[u8], out: &mut Vec<u8>) -> bool {
    let mut word = 0u32;
    let mut slots = 0;
    let mut pads = 0;
    for byte in text {
        if byte.is_ascii_whitespace() {
            continue;
        }
        if *byte == b'=' {
            pads += 1;
            word <<= 6;
        } else {
            if pads > 0 {
                return false;
            }
            let Some(digit) = base64_value(*byte) else {
                return false;
            };
            word = (word << 6) | u32::from(digit);
        }
        slots += 1;
        if slots == 4 {
            if pads > 2 {
                return false;
            }
            out.push((word >> 16) as u8);
            if pads < 2 {
                out.push((word >> 8) as u8);
            }
            if pads == 0 {
                out.push(word as u8);
            }
            word = 0;
            slots = 0;
            pads = 0;
        }
    }
    slots == 0
}

/// The exact byte length `der_to_pem` writes: two header lines of `11 + label + 6` and `9 + label + 6`, plus one base64 line per 48 input bytes (64 chars full, `4 · ⌈rem/3⌉` partial) and its newline.
fn pem_capacity(der_len: usize, label_len: usize) -> usize {
    let full = der_len / 48;
    let rem = der_len % 48;
    let lines = full + usize::from(rem != 0);
    (11 + label_len + 6) + (full * 64 + rem.div_ceil(3) * 4) + lines + (9 + label_len + 6)
}

pub(crate) fn der_to_pem(der: &[u8], label: &str) -> Vec<u8> {
    let mut pem = Vec::with_capacity(pem_capacity(der.len(), label.len()));
    append_pem(&mut pem, der, label);
    pem
}

/// Append one PEM block into a buffer the caller has already reserved to `pem_capacity`, so the fill is memcpy into live capacity — no reallocation moves the bytes already there. The reservation is the caller's single job: `der_to_pem` opens the exact length and the chain and bundle open the summed length, so re-reserving per block would only recompute `pem_capacity`'s arithmetic and hit a no-op the callers already proved.
#[inline(never)]
fn append_pem(pem: &mut Vec<u8>, der: &[u8], label: &str) {
    pem.extend_from_slice(b"-----BEGIN ");
    pem.extend_from_slice(label.as_bytes());
    pem.extend_from_slice(b"-----\n");
    let mut block = [0u8; 64];
    for line in der.chunks(48) {
        let n = base64_encode_block(&mut block, line);
        pem.extend_from_slice(&block[..n]);
        pem.push(b'\n');
    }
    pem.extend_from_slice(b"-----END ");
    pem.extend_from_slice(label.as_bytes());
    pem.extend_from_slice(b"-----\n");
}

pub(crate) fn parse_ca_pem(pem: &[u8]) -> Vec<Vec<u8>> {
    const BEGIN: &[u8] = b"-----BEGIN CERTIFICATE-----";
    const END: &[u8] = b"-----END CERTIFICATE-----";
    let mut certs = Vec::new();
    let mut rest = pem;
    while let Some(start) = ferrox_core::foxy::bytes_in(rest, 0, BEGIN) {
        let after = &rest[start + BEGIN.len()..];
        let Some(end) = ferrox_core::foxy::bytes_in(after, 0, END) else {
            return Vec::new();
        };
        let mut der = Vec::new();
        if !base64_decode(&after[..end], &mut der) {
            return Vec::new();
        }
        certs.push(der);
        rest = &after[end + END.len()..];
    }
    certs
}

// create_new is O_EXCL, so a name already in a shared tmp fails instead of being followed or truncated.
fn stage_trust_file(bundle: &[u8]) -> Option<(std::path::PathBuf, String)> {
    let mut random = [0u8; 8];
    let _ = crate::entropy::fill(&mut random);
    let mut suffix = String::with_capacity(random.len() * 2);
    for byte in &random {
        suffix.push(char::from_digit(u32::from(byte >> 4), 16).unwrap_or('0'));
        suffix.push(char::from_digit(u32::from(byte & 0x0f), 16).unwrap_or('0'));
    }
    let name = format!(
        "ferrox-quic-roots-{}-{}-{suffix}.pem",
        std::process::id(),
        TRUST_SEQ.fetch_add(1, Ordering::Relaxed)
    );
    stage_at(&std::env::temp_dir().join(name), bundle)
}

#[cfg(test)]
thread_local! {
    static STAGE_FAIL_AFTER_OPEN: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn stage_at(path: &std::path::Path, bundle: &[u8]) -> Option<(std::path::PathBuf, String)> {
    let text = path.to_str()?.to_owned();
    let mut cleanup = StageCleanup { path, armed: false };
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(path).ok()?;
    cleanup.armed = true;
    #[cfg(test)]
    if STAGE_FAIL_AFTER_OPEN.with(std::cell::Cell::get) {
        STAGE_FAIL_AFTER_OPEN.with(|fail| fail.set(false));
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = file.set_permissions(std::fs::Permissions::from_mode(0o600));
    }
    std::io::Write::write_all(&mut file, bundle).ok()?;
    cleanup.armed = false;
    Some((path.to_path_buf(), text))
}

struct StageCleanup<'a> {
    path: &'a std::path::Path,
    armed: bool,
}

impl Drop for StageCleanup<'_> {
    fn drop(&mut self) {
        if self.armed {
            let _ = std::fs::remove_file(self.path);
        }
    }
}

/// The transport shape every lane in this file shares, in one place: the initial credit, the ceiling its autotuner may grow to, and the datagram both ends are bounded to.
///
/// The datagram is the whole arithmetic of a QUIC lane's syscall count. A packet carries 1350 bytes of UDP payload instead of the 1200 quiche defaults to, so a megabyte leaves in 776 datagrams rather than 874 — 11.2 percent fewer sends, fewer ACKs, and fewer receive interrupts for the same bytes, and the lane's own receive buffer is already exactly this wide, so what it advertises is what it can hold.
pub(crate) fn tune_transport(config: &mut quiche::Config) {
    tune_transport_without_early_data(config);
    // Resumption rides one stored session per edge, so a later dial leaves with 0-RTT.
    config.enable_early_data();
}

pub(crate) fn tune_transport_without_early_data(config: &mut quiche::Config) {
    config.set_max_idle_timeout(IDLE_TIMEOUT_MS);
    // Four spare source IDs let a queued lane migrate without asking for identifiers mid-move.
    config.set_active_connection_id_limit(4);
    let _ = config.set_ticket_key(ticket_key());
    config.set_initial_max_data(MAX_DATA);
    config.set_initial_max_stream_data_bidi_local(MAX_STREAM_DATA);
    config.set_initial_max_stream_data_bidi_remote(MAX_STREAM_DATA);
    config.set_initial_max_stream_data_uni(MAX_STREAM_DATA);
    config.set_initial_max_streams_bidi(MAX_STREAMS);
    config.set_initial_max_streams_uni(MAX_STREAMS);
    config.set_max_connection_window(MAX_CONNECTION_WINDOW);
    config.set_max_stream_window(MAX_STREAM_WINDOW);
    config.set_max_send_udp_payload_size(MAX_DATAGRAM);
    // What the lane may be handed is what its own receive buffer holds: advertising quiche's 65527 while reading into `MAX_DATAGRAM` truncates any wider datagram a peer takes the advertisement at its word on.
    config.set_max_recv_udp_payload_size(MAX_DATAGRAM);
}

/// The reference's `finalmask.quicParams` windows, idle bound, stream cap, congestion and BBR profile, with `bbrProfile` reaching quiche behind `internal`; a zero field takes the reference's default. The controller is `apply_lane_congestion`, the Brutal rate is `apply_hysteria_pacing`, the parrot's zero-length source ID is `hysteria_client_cid`, and `brutalDisableLossCompensation` has no sender here.
pub(crate) fn apply_hysteria_quic(
    config: &mut quiche::Config,
    params: &ferrox_core::hysteria::QuicParams,
    server: bool,
) {
    use ferrox_core::hysteria::QuicParams;
    config.set_max_idle_timeout(params.idle_seconds().saturating_mul(1000));
    let stream = QuicParams::stream_window(params.init_stream_window, false);
    config.set_initial_max_stream_data_bidi_local(stream);
    config.set_initial_max_stream_data_bidi_remote(stream);
    config.set_initial_max_stream_data_uni(stream);
    config.set_max_stream_window(QuicParams::stream_window(params.max_stream_window, false));
    config.set_initial_max_data(QuicParams::stream_window(
        params.init_connection_window,
        true,
    ));
    config.set_max_connection_window(QuicParams::stream_window(
        params.max_connection_window,
        true,
    ));
    if server || params.max_incoming_streams != 0 {
        let streams = if params.max_incoming_streams == 0 {
            1024
        } else {
            params.max_incoming_streams
        };
        config.set_initial_max_streams_bidi(streams);
        config.set_initial_max_streams_uni(streams);
    }
    apply_path_mtu(config, params.no_path_mtu);
}

/// The reference disables path-MTU discovery when the block names it or the platform is outside linux, windows and macOS.
pub(crate) fn apply_path_mtu(config: &mut quiche::Config, disabled: bool) {
    if disabled
        || !cfg!(any(
            target_os = "linux",
            target_os = "windows",
            target_os = "macos"
        ))
    {
        config.discover_pmtu(false);
    }
}

/// The knobs a `bbrProfile` names in quiche's BBR2, read against the reference's three profiles: the standard
/// profile is quiche's own gains, so it overrides nothing; the other two move the startup and drain gains and
/// the rounds startup waits before it exits.
#[must_use]
pub(crate) fn bbr_params(profile: ferrox_core::hysteria::BbrProfile) -> quiche::BbrParams {
    use ferrox_core::hysteria::BbrProfile;
    let mut params = quiche::BbrParams::default();
    match profile {
        BbrProfile::Standard => {}
        BbrProfile::Conservative => {
            params.startup_cwnd_gain = Some(1.75);
            params.startup_pacing_gain = Some(2.25);
            params.startup_full_bw_rounds = Some(2);
            params.drain_cwnd_gain = Some(1.75);
            params.drain_pacing_gain = Some(1.0 / 2.25);
            params.probe_bw_cwnd_gain = Some(1.75);
            params.probe_bw_up_cwnd_gain = Some(1.75);
            params.enable_overestimate_avoidance = Some(true);
        }
        BbrProfile::Aggressive => {
            params.startup_cwnd_gain = Some(2.25);
            params.startup_pacing_gain = Some(3.0);
            params.startup_full_bw_rounds = Some(4);
            params.drain_cwnd_gain = Some(2.25);
            params.drain_pacing_gain = Some(1.0 / 3.0);
            params.probe_bw_cwnd_gain = Some(2.5);
            params.probe_bw_up_cwnd_gain = Some(2.25);
        }
    }
    params
}

/// The controller a lane runs: the `quicParams` choice when the block names one, else the lane's own default.
#[must_use]
pub(crate) fn lane_controller(
    cc: Option<ferrox_core::hysteria::Congestion>,
    default_bbr: bool,
) -> Option<ferrox_core::hysteria::Congestion> {
    cc.or(default_bbr.then_some(ferrox_core::hysteria::Congestion::Bbr))
}

/// Install one lane's controller. `None` leaves quiche's CUBIC default alone; BBR, and a Brutal block whose
/// reference fallback is BBR, also take the profile's knobs.
pub(crate) fn apply_congestion(
    config: &mut quiche::Config,
    cc: Option<ferrox_core::hysteria::Congestion>,
    profile: ferrox_core::hysteria::BbrProfile,
) -> Option<()> {
    use ferrox_core::hysteria::Congestion;
    let Some(cc) = cc else {
        return Some(());
    };
    config.set_cc_algorithm_name(cc.quiche_name()).ok()?;
    if matches!(cc, Congestion::Bbr | Congestion::Brutal) {
        config.set_custom_bbr_params(bbr_params(profile));
    }
    Some(())
}

/// The controller a lane with a `quicParams` block runs: the block's profile, or the reference's standard where no block is present.
pub(crate) fn apply_lane_congestion(
    config: &mut quiche::Config,
    cc: Option<ferrox_core::hysteria::Congestion>,
    params: Option<&ferrox_core::hysteria::QuicParams>,
) -> Option<()> {
    use ferrox_core::hysteria::BbrProfile;
    let profile = params.map_or(BbrProfile::Standard, |params| params.bbr_profile);
    apply_congestion(config, cc, profile)
}

/// The peak rate a Brutal lane's own `brutalUp` names, in the megabits per second quiche's pacing ceiling
/// takes: bytes per second times eight, floored, with one megabit the smallest ceiling the unit can express.
#[must_use]
pub(crate) fn brutal_pacing_mbps(
    cc: Option<ferrox_core::hysteria::Congestion>,
    up: u64,
) -> Option<u64> {
    if up == 0 || cc != Some(ferrox_core::hysteria::Congestion::Brutal) {
        return None;
    }
    Some((up.saturating_mul(8) / 1_000_000).max(1))
}

/// The reference's Brutal send rate, as far as a config-time ceiling can carry it: after auth the reference
/// runs `force-brutal` at this rate exactly and `brutal` (or no named controller) at the lesser of it and the
/// peer's advertised receive rate, and no quiche setter changes the controller once the handshake is done. So
/// the cap is exact for `force-brutal` and, where a peer advertises less, only ever looser than the reference.
pub(crate) fn apply_hysteria_pacing(
    config: &mut quiche::Config,
    params: &ferrox_core::hysteria::QuicParams,
) {
    if let Some(mbps) = brutal_pacing_mbps(params.cc, params.brutal_up) {
        config.set_max_pacing_rate(mbps);
    }
}

/// One ALPN and one flow-control shape for the lane: a weaker peer negotiates down, never up.
pub(crate) fn tune(config: &mut quiche::Config, alpn: &[u8]) -> bool {
    if config.set_application_protos(&[alpn]).is_err() {
        return false;
    }
    tune_transport(config);
    true
}

pub(crate) fn tune_without_early_data(config: &mut quiche::Config, alpn: &[u8]) -> bool {
    if config.set_application_protos(&[alpn]).is_err() {
        return false;
    }
    tune_transport_without_early_data(config);
    true
}

/// A serving identity: the lane's own tuning plus the certificate chain quiche reads at load time.
pub(crate) fn serve_config(identity: &ferrox_core::tls::TlsServerConfig) -> Option<quiche::Config> {
    let mut config = tls_config(identity)?;
    if !tune(&mut config, ALPN) {
        return None;
    }
    Some(config)
}

/// The TLS half of a serving identity, before a carrier adds its own ALPN and tuning.
pub(crate) fn tls_config(identity: &ferrox_core::tls::TlsServerConfig) -> Option<quiche::Config> {
    let builder = if identity.ech_server_keys.is_some() {
        identity.ech_server_context_builder().ok()?
    } else {
        ferrox_core::tls::quic_server_context_builder(identity).ok()?
    };
    quiche::Config::with_boring_ssl_ctx_builder(quiche::PROTOCOL_VERSION, builder).ok()
}

pub(crate) fn quiche_config(roots: &[Vec<u8>], cc: Option<&str>) -> Option<quiche::Config> {
    quiche_config_alpn(roots, cc, &[ALPN])
}

/// The RFC 5705 exporter a TUIC or Juicity handshake turns into its authentication token.
pub(crate) fn export_token(
    conn: &mut QuicheConnection,
    label: &[u8],
    context: &[u8],
) -> Option<[u8; 32]> {
    use foreign_types::ForeignTypeRef as _;
    let mut token = [0u8; 32];
    let ssl = <QuicheConnection as AsMut<boring::ssl::SslRef>>::as_mut(conn);
    let ok = unsafe {
        boring_sys::SSL_export_keying_material(
            ssl.as_ptr(),
            token.as_mut_ptr(),
            token.len(),
            label.as_ptr().cast(),
            label.len(),
            if context.is_empty() {
                std::ptr::null()
            } else {
                context.as_ptr()
            },
            context.len(),
            i32::from(!context.is_empty()),
        )
    };
    (ok == 1).then_some(token)
}

/// A dial that accepts the presented chain, as `allowInsecure` names: no anchor is read, so no staged bundle is needed.
pub(crate) fn quiche_config_insecure(cc: Option<&str>) -> Option<quiche::Config> {
    quiche_config_insecure_alpn(cc, &[ALPN])
}

/// A pinned dial checks the chain inside the handshake, where the peer certificates are always present, rather than reading them back after a no-verify handshake.
pub(crate) fn quiche_config_pinned(
    pins: std::sync::Arc<[[u8; 32]]>,
    host: String,
    names: std::sync::Arc<[String]>,
    alpn: &[&[u8]],
) -> Option<quiche::Config> {
    use boring::ssl::{SslAlert, SslMethod, SslVerifyError, SslVerifyMode};
    let mut builder = boring::ssl::SslContextBuilder::new(SslMethod::tls()).ok()?;
    builder.set_custom_verify_callback(SslVerifyMode::PEER, move |ssl| {
        let Some(chain) = ssl.peer_cert_chain() else {
            return Err(SslVerifyError::Invalid(SslAlert::BAD_CERTIFICATE));
        };
        let mut chain_der = Vec::with_capacity(chain.len());
        for cert in chain {
            let Ok(der) = cert.to_der() else {
                return Err(SslVerifyError::Invalid(SslAlert::BAD_CERTIFICATE));
            };
            chain_der.push(der);
        }
        if ferrox_core::tls::verify_cert_pinned_names(&chain_der, &pins, &host, &names) {
            Ok(())
        } else {
            Err(SslVerifyError::Invalid(SslAlert::UNKNOWN_CA))
        }
    });
    let mut config =
        quiche::Config::with_boring_ssl_ctx_builder(quiche::PROTOCOL_VERSION, builder).ok()?;
    config.set_application_protos(alpn).ok()?;
    tune_transport_without_early_data(&mut config);
    config.enable_early_data();
    Some(config)
}

/// The unverified dial under another ALPN: v1's `allowInsecure` presents its own protocol, not this tree's carrier.
pub(crate) fn quiche_config_insecure_alpn(
    cc: Option<&str>,
    alpn: &[&[u8]],
) -> Option<quiche::Config> {
    build_quiche_config(&[], cc, alpn, false, true)
}

/// The same staged trust bundle and tuning under another ALPN, for a client
/// whose protocol is not this tree's own transport (`doq` is DNS-over-QUIC).
pub(crate) fn quiche_config_alpn(
    roots: &[Vec<u8>],
    cc: Option<&str>,
    alpn: &[&[u8]],
) -> Option<quiche::Config> {
    build_quiche_config(roots, cc, alpn, true, true)
}

pub(crate) fn quiche_config_alpn_without_early_data(
    roots: &[Vec<u8>],
    cc: Option<&str>,
    alpn: &[&[u8]],
) -> Option<quiche::Config> {
    build_quiche_config(roots, cc, alpn, true, false)
}

fn build_quiche_config(
    roots: &[Vec<u8>],
    cc: Option<&str>,
    alpn: &[&[u8]],
    verify: bool,
    early: bool,
) -> Option<quiche::Config> {
    if verify && roots.is_empty() {
        return None;
    }
    let mut bundle = Vec::with_capacity(
        roots
            .iter()
            .map(|der| pem_capacity(der.len(), "CERTIFICATE".len()))
            .sum(),
    );
    for root in roots {
        append_pem(&mut bundle, root, "CERTIFICATE");
    }
    let staged = if verify {
        Some(stage_trust_file(&bundle)?)
    } else {
        None
    };
    let config = quiche::Config::new(quiche::PROTOCOL_VERSION)
        .ok()
        .and_then(|mut config| {
            config.verify_peer(verify);
            config.set_application_protos(alpn).ok()?;
            if let Some(name) = cc {
                config.set_cc_algorithm_name(name).ok()?;
            }
            tune_transport_without_early_data(&mut config);
            if early {
                config.enable_early_data();
            }
            if let Some((_, path_text)) = &staged {
                config.load_verify_locations_from_file(path_text).ok()?;
            }
            Some(config)
        });
    if let Some((path, _)) = staged {
        let _ = std::fs::remove_file(&path);
    }
    config
}

/// The built configs, keyed by the controller choice and the trust bundle they were staged from.
type BuiltConfigs = Mutex<
    HashMap<
        Option<ferrox_core::hysteria::Congestion>,
        HashMap<Vec<Vec<u8>>, Arc<Mutex<quiche::Config>>>,
    >,
>;

/// One built config per choice and trust bundle: quiche documents a `Config` as shared between connections, and building one writes every anchor out as PEM, parses it back off the filesystem and deletes the file.
static CONFIGS: OnceLock<BuiltConfigs> = OnceLock::new();

/// Dial through the config this trust bundle was built into: the first dial of a bundle pays the staged file, a later one is handed the built config with no copy of the anchors. A bundle that will not build is not cached, so it names itself per dial as it always did.
pub(crate) fn with_config<T>(
    roots: &[Vec<u8>],
    default_cc: Option<ferrox_core::hysteria::Congestion>,
    dial: impl FnOnce(&mut quiche::Config) -> Option<T>,
) -> Option<T> {
    let cell = {
        let mut configs = CONFIGS.get_or_init(Default::default).lock().ok()?;
        let by_roots = configs.entry(default_cc).or_default();
        if let Some(cell) = by_roots.get(roots) {
            Arc::clone(cell)
        } else {
            let staged = crate::foxy::debug_on().then(Instant::now);
            let mut config = quiche_config(roots, None)?;
            if let Some(cc) = default_cc {
                apply_congestion(
                    &mut config,
                    Some(cc),
                    ferrox_core::hysteria::BbrProfile::Standard,
                )?;
            }
            debug_staged(staged);
            let cell = Arc::new(Mutex::new(config));
            by_roots.insert(roots.to_vec(), Arc::clone(&cell));
            cell
        }
    };
    let mut config = cell.lock().ok()?;
    dial(&mut config)
}

/// The one phase a warm dial stops paying, behind `FOXY_DEBUG`: the bundle written out, parsed back and deleted. An untraced lane makes no clock call here.
fn debug_staged(staged: Option<Instant>) {
    let Some(staged) = staged else { return };
    eprintln!(
        "foxy-debug: quic config staged in {}ms",
        staged.elapsed().as_millis()
    );
}

/// The datagrams one egress sweep hands the socket in one call: a 64 KiB relay read queues about fifty behind each other, so a batch of sixty-four sends a whole frame where the loop paid one syscall per packet.
#[cfg(target_os = "linux")]
const SEND_SLOTS: usize = 64;

/// The most full packets one GSO datagram may carry: 45 × 1452 stays under the 65507-byte UDP ceiling, so a
/// sixty-four packet sweep leaves as two GSO datagrams instead of one that the kernel refuses whole.
#[cfg(target_os = "linux")]
const GSO_SEGMENTS: usize = 45;

/// One paced egress sweep's allowance, in the millisecond grain of non-Linux timers.
#[cfg(not(target_os = "linux"))]
const PACING_SLACK: Duration = Duration::from_millis(1);

/// The most packets one non-Linux pacing sweep releases, matching the reference pacer's burst cap.
#[cfg(not(target_os = "linux"))]
const PACED_BURST: usize = 10;

/// Sends queued packets in paced bursts and returns when the next packet is due.
#[cfg(target_os = "linux")]
pub(crate) fn flush_paced(conn: &mut QuicheConnection, sock: &Datagram) -> Option<Instant> {
    flush_egress(conn, sock);
    None
}

/// Sends queued packets in paced bursts and returns when the next packet is due.
#[cfg(not(target_os = "linux"))]
pub(crate) fn flush_paced(conn: &mut QuicheConnection, sock: &Datagram) -> Option<Instant> {
    sock.retry_held();
    if sock.held.holding.load(Ordering::Relaxed) {
        return None;
    }
    let mut room = Unfilled::<WIRE_DATAGRAM>::new();
    let out = room.as_mut();
    let deadline = Instant::now() + PACING_SLACK;
    let mut sent = 0usize;
    while sent < PACED_BURST {
        let Ok((written, info)) = conn.send(out) else {
            break;
        };
        sent += 1;
        let at = info.at;
        if !sock.send_or_hold(&out[..written], info.to) {
            break;
        }
        if at > deadline {
            return Some(at);
        }
    }
    if sent == PACED_BURST {
        return Some(
            conn.get_next_release_time()
                .and_then(|decision| decision.time(Instant::now()))
                .unwrap_or_else(Instant::now),
        );
    }
    None
}

pub(crate) fn flush_egress(conn: &mut QuicheConnection, sock: &Datagram) {
    sock.retry_held();
    if sock.held.holding.load(Ordering::Relaxed) {
        return;
    }
    #[cfg(target_os = "linux")]
    if sock.batchable() {
        flush_burst(conn, sock);
        return;
    }
    let mut room = Unfilled::<WIRE_DATAGRAM>::new();
    let out = room.as_mut();
    while let Ok((written, info)) = conn.send(out) {
        if !sock.send_or_hold(&out[..written], info.to) {
            break;
        }
    }
}

/// Every datagram quiche has ready, in batches of `SEND_SLOTS`. Each packet is written straight into its own slot and addressed by the peer quiche named for it, and only the slots a sweep fills pay a header, so the batch costs neither a copy nor any wiring the per-packet loop did not already make.
#[cfg(target_os = "linux")]
fn flush_burst(conn: &mut QuicheConnection, sock: &Datagram) {
    let mut slots: [Unfilled<WIRE_DATAGRAM>; SEND_SLOTS] =
        std::array::from_fn(|_| Unfilled::<WIRE_DATAGRAM>::new());
    let mut lens = [0usize; SEND_SLOTS];
    let mut tos: [Option<SocketAddr>; SEND_SLOTS] = [None; SEND_SLOTS];
    // The sweep is over when quiche has nothing more to hand, so a frame wider than the slots leaves in batch after batch, exactly as the per-packet loop drained it.
    let mut at = 0usize;
    let mut drained = false;
    while !drained {
        match conn.send(slots[at].as_mut()) {
            Ok((written, info)) if written > 0 => {
                lens[at] = written;
                tos[at] = Some(info.to);
                at += 1;
            }
            Ok(_) | Err(_) => drained = true,
        }
        if at == SEND_SLOTS {
            if !send_batch(sock, &slots, at, &lens, &tos) {
                drained = true;
            }
            at = 0;
        }
    }
    if at > 0 {
        send_batch(sock, &slots, at, &lens, &tos);
    }
}

/// One GSO datagram carries up to `GSO_SEGMENTS` packets: the kernel cuts it at the segment size before the wire, so
/// a burst that was one `sendmmsg` with sixty-four headers becomes one `sendmsg` with one header and one control
/// message. Every packet in the run goes to the same peer and every one but the last is a full segment. A batch
/// that cannot be one GSO datagram keeps the `sendmmsg` path.
#[cfg(target_os = "linux")]
fn send_batch(
    sock: &Datagram,
    slots: &[Unfilled<WIRE_DATAGRAM>; SEND_SLOTS],
    want: usize,
    lens: &[usize],
    tos: &[Option<SocketAddr>],
) -> bool {
    let mut done = 0usize;
    while done < want {
        let n = (want - done).min(GSO_SEGMENTS);
        if sock.gso() && n >= 2 && can_gso(&lens[done..done + n], &tos[done..done + n]) {
            match send_gso(sock, slots, lens, done, n, tos[done]) {
                Gso::Sent => {
                    done += n;
                    continue;
                }
                Gso::Refused => {
                    for i in done + n..want {
                        if let Some(to) = tos[i] {
                            sock.hold(slots[i].written(lens[i]), to);
                        }
                    }
                    return false;
                }
                Gso::Unsupported => {}
            }
        }
        return send_mmsg(sock, slots, want, done, lens, tos);
    }
    true
}

/// Whether the slots below `want` are one GSO datagram: every packet but the last is a full segment of the first
/// packet's size, and every packet goes to the same peer.
#[cfg(target_os = "linux")]
fn can_gso(lens: &[usize], tos: &[Option<SocketAddr>]) -> bool {
    let Some(to) = tos.first().copied().flatten() else {
        return false;
    };
    let Some(&size) = lens.first() else {
        return false;
    };
    lens.len() >= 2
        && size > 0
        && tos.iter().all(|peer| *peer == Some(to))
        && lens[..lens.len() - 1].iter().all(|len| *len == size)
        && lens.last().is_some_and(|len| *len > 0 && *len <= size)
}

/// The result of trying the one-datagram path: `Unsupported` is the kernel refusing the control message, which
/// falls back to `sendmmsg`; `Refused` is a full queue, which holds the whole burst for the next sweep.
#[cfg(target_os = "linux")]
enum Gso {
    Sent,
    Refused,
    Unsupported,
}

/// One `sendmsg` with a `UDP_SEGMENT` control message: each packet is its own iovec, so the run costs one header and
/// no copy, and the kernel cuts and checksums every segment itself. The bytes on the wire are the bytes `sendmmsg`
/// would have written.
#[cfg(target_os = "linux")]
fn send_gso(
    sock: &Datagram,
    slots: &[Unfilled<WIRE_DATAGRAM>; SEND_SLOTS],
    lens: &[usize],
    start: usize,
    want: usize,
    to: Option<SocketAddr>,
) -> Gso {
    use std::os::fd::AsRawFd as _;
    #[repr(C)]
    struct Segment {
        header: libc::cmsghdr,
        size: u16,
    }
    let Some(to) = to else {
        return Gso::Unsupported;
    };
    let mut parts: [std::mem::MaybeUninit<libc::iovec>; SEND_SLOTS] =
        std::array::from_fn(|_| std::mem::MaybeUninit::uninit());
    let mut total = 0usize;
    for (at, part) in parts.iter_mut().enumerate().take(want) {
        let slot = start + at;
        let bytes = slots[slot].written(lens[slot]);
        total += bytes.len();
        part.write(libc::iovec {
            iov_base: bytes.as_ptr().cast_mut().cast(),
            iov_len: bytes.len(),
        });
    }
    let (mut storage, name_len) = crate::proxy::sockaddr_of(to);
    let mut control = Segment {
        header: libc::cmsghdr {
            cmsg_len: unsafe { libc::CMSG_LEN(2) } as usize,
            cmsg_level: libc::SOL_UDP,
            cmsg_type: libc::UDP_SEGMENT,
        },
        size: lens[start] as u16,
    };
    let message = libc::msghdr {
        msg_name: (&raw mut storage).cast(),
        msg_namelen: name_len,
        msg_iov: parts.as_mut_ptr().cast(),
        msg_iovlen: want,
        msg_control: (&raw mut control).cast(),
        msg_controllen: unsafe { libc::CMSG_SPACE(2) } as usize,
        msg_flags: 0,
    };
    // SAFETY: `message` names `parts`, `storage` and `control`, which outlive the call, and each part points at a slot the caller filled for the same sweep.
    let sent = unsafe {
        libc::sendmsg(
            sock.as_raw_fd(),
            &raw const message,
            libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
        )
    };
    if sent == isize::try_from(total).unwrap_or(isize::MAX) {
        return Gso::Sent;
    }
    if sent < 0 {
        let error = std::io::Error::last_os_error();
        if refused(&error) {
            for i in start..start + want {
                sock.hold(slots[i].written(lens[i]), to);
            }
            return Gso::Refused;
        }
    }
    Gso::Unsupported
}

/// One `sendmmsg` over the slots the sweep filled, retried from the first message the kernel did not take. A datagram
/// the kernel still refuses is held for the next sweep rather than dropped: quiche never retransmits a DATAGRAM frame,
/// so the loss would be an inner TCP hole only a retransmit timer repairs. Nothing is held back when every message was
/// taken. The headers are wired here, so a sweep the kernel takes as one GSO datagram never builds them.
#[cfg(target_os = "linux")]
fn send_mmsg(
    sock: &Datagram,
    slots: &[Unfilled<WIRE_DATAGRAM>; SEND_SLOTS],
    want: usize,
    start: usize,
    lens: &[usize],
    tos: &[Option<SocketAddr>],
) -> bool {
    use std::os::fd::AsRawFd as _;
    let mut peers: [std::mem::MaybeUninit<libc::sockaddr_storage>; SEND_SLOTS] =
        std::array::from_fn(|_| std::mem::MaybeUninit::uninit());
    let mut parts: [std::mem::MaybeUninit<libc::iovec>; SEND_SLOTS] =
        std::array::from_fn(|_| std::mem::MaybeUninit::uninit());
    let mut batch: [std::mem::MaybeUninit<libc::mmsghdr>; SEND_SLOTS] =
        std::array::from_fn(|_| std::mem::MaybeUninit::uninit());
    for i in start..want {
        // A gap would leave `sendmmsg` reading a header nobody wrote, so a missing peer ends the batch instead.
        let Some(to) = tos[i] else {
            return false;
        };
        let bytes = slots[i].written(lens[i]);
        let (storage, name_len) = crate::proxy::sockaddr_of(to);
        peers[i].write(storage);
        parts[i].write(libc::iovec {
            iov_base: bytes.as_ptr().cast_mut().cast(),
            iov_len: bytes.len(),
        });
        batch[i].write(libc::mmsghdr {
            msg_hdr: libc::msghdr {
                msg_name: peers[i].as_mut_ptr().cast(),
                msg_namelen: name_len,
                msg_iov: parts[i].as_mut_ptr(),
                msg_iovlen: 1,
                msg_control: std::ptr::null_mut(),
                msg_controllen: 0,
                msg_flags: 0,
            },
            msg_len: 0,
        });
    }
    let mut done = start;
    while done < want {
        let rest = &mut batch[done..want];
        // SAFETY: every header below `want` was written above, `MaybeUninit` is transparent over the header the call reads, and the buffers each names outlive the call.
        let sent = unsafe {
            libc::sendmmsg(
                sock.as_raw_fd(),
                rest.as_mut_ptr().cast::<libc::mmsghdr>(),
                rest.len() as libc::c_uint,
                libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
            )
        };
        match sent {
            n if n <= 0 => {
                if refused(&std::io::Error::last_os_error()) {
                    for (i, slot) in slots.iter().enumerate().take(want).skip(done) {
                        if let Some(to) = tos[i] {
                            sock.hold(slot.written(lens[i]), to);
                        }
                    }
                    return false;
                }
                // The kernel rejected this datagram, not the sweep: the per-packet loop dropped it and kept the tail.
                done += 1;
            }
            n => done += usize::try_from(n).unwrap_or(0),
        }
    }
    true
}

/// The datagrams one receive takes at a time: sixteen coalesced slots are up to a thousand packets per call, and a
/// plain peer still fills sixteen per call. A slot is a whole `GRO_ROOM` burst, so this count is the batch's memory
/// and is kept apart from the segment cap. A lane with no batched call reads one datagram at a time.
pub(crate) const RECV_SLOTS: usize = 16;

/// The most segments one `UDP_GRO` datagram carries, a kernel constant independent of how many
/// entries a batch reads per call.
#[cfg(target_os = "linux")]
const GRO_SEGMENTS: usize = 64;

/// The largest coalesced datagram a GSO peer can hand back: a full `GRO_SEGMENTS` burst of
/// `WIRE_DATAGRAM` packets.
#[cfg(target_os = "linux")]
const GRO_ROOM: usize = WIRE_DATAGRAM * GRO_SEGMENTS;

/// Room for one `UDP_GRO` control message, which is a header and a segment size.
#[cfg(target_os = "linux")]
const CONTROL_ROOM: usize = 64;

/// Control-message storage shaped for the kernel's `cmsghdr`: a byte array alone is only byte-aligned.
#[cfg(target_os = "linux")]
#[repr(C, align(8))]
#[derive(Clone, Copy)]
struct ControlSlot([u8; CONTROL_ROOM]);

/// The arrays one thread's batch reads into. Kept out of `Batch` itself so a pool can hand the same allocation to
/// every pump on a thread: the slots are a GSO burst wide, which is too much to build again for each visit.
#[cfg(target_os = "linux")]
struct BatchData {
    slots: Vec<Unfilled<GRO_ROOM>>,
    peers: Vec<std::mem::MaybeUninit<libc::sockaddr_storage>>,
    names: Vec<std::mem::MaybeUninit<libc::socklen_t>>,
    lens: Vec<std::mem::MaybeUninit<libc::c_uint>>,
    controls: Vec<ControlSlot>,
    segs: Vec<usize>,
    starts: Vec<usize>,
    used: usize,
    len: usize,
    /// Whether the last read cut any slot into segments: a plain batch indexes slots by packet, so it skips the prefix sums.
    coalesced: bool,
}

#[cfg(target_os = "linux")]
impl BatchData {
    fn new(slots: usize) -> Self {
        Self {
            slots: (0..slots).map(|_| Unfilled::new()).collect(),
            peers: (0..slots)
                .map(|_| std::mem::MaybeUninit::uninit())
                .collect(),
            names: (0..slots)
                .map(|_| std::mem::MaybeUninit::uninit())
                .collect(),
            lens: (0..slots)
                .map(|_| std::mem::MaybeUninit::uninit())
                .collect(),
            controls: vec![ControlSlot([0u8; CONTROL_ROOM]); slots],
            segs: vec![0; slots],
            starts: vec![0; slots + 1],
            used: 0,
            len: 0,
            coalesced: false,
        }
    }
}

#[cfg(target_os = "linux")]
thread_local! {
    #[allow(
        clippy::vec_box,
        reason = "a batch's slots are megabytes wide, so the pool keeps them behind the box that the batch's stack handle names"
    )]
    static BATCH_POOL: std::cell::RefCell<Vec<Box<BatchData>>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// One batch per live pump on a thread: a nested `take_queued` may hold a second, and more than that is memory a thread no longer needs.
#[cfg(target_os = "linux")]
const BATCH_POOL_MAX: usize = 2;

/// A batch of datagrams read off a lane's socket: the bytes of each, the peer it came from and the length of that
/// peer's name. A slot can be one datagram or a coalesced GSO burst; `starts` maps the packet index a caller walks
/// to the slot and the segment inside it, so a coalesced burst reads exactly like the packets it carried.
#[cfg(target_os = "linux")]
pub(crate) struct Batch {
    slots: usize,
    data: Option<Box<BatchData>>,
}

#[cfg(target_os = "linux")]
impl Batch {
    pub(crate) fn new() -> Self {
        Self::with_slots(RECV_SLOTS)
    }

    /// A batch with at most `slots` receive slots, for a lane whose thread count makes a full batch's memory add up.
    pub(crate) fn with_slots(slots: usize) -> Self {
        Self {
            slots: slots.clamp(1, RECV_SLOTS),
            data: None,
        }
    }

    fn data(&self) -> Option<&BatchData> {
        self.data.as_deref()
    }

    /// The slots this batch reads into, taken from the thread's pool on its first read.
    fn data_mut(&mut self) -> &mut BatchData {
        if self.data.is_none() {
            let slots = self.slots;
            let data = BATCH_POOL
                .try_with(|pool| {
                    let mut pool = pool.borrow_mut();
                    let at = pool.iter().position(|data| data.slots.len() == slots)?;
                    Some(pool.swap_remove(at))
                })
                .ok()
                .flatten()
                .unwrap_or_else(|| Box::new(BatchData::new(slots)));
            self.data = Some(data);
        }
        self.data.as_deref_mut().expect("a batch owns its slots")
    }

    /// How many packets the last read filled, with a coalesced slot counted as the segments it carries.
    pub(crate) fn len(&self) -> usize {
        self.data().map_or(0, |data| data.len)
    }

    /// How many receive slots the last read filled: a full batch may have more queued, a short one is the kernel's drain.
    pub(crate) fn slots(&self) -> usize {
        self.data().map_or(0, |data| data.used)
    }

    /// The slot holding packet `at`, found through the prefix sums `recv_batch` wrote; a read the kernel did not coalesce has one packet per slot.
    fn slot_of(&self, at: usize) -> Option<usize> {
        let data = self.data()?;
        if at >= data.len {
            return None;
        }
        if !data.coalesced {
            return Some(at);
        }
        let starts = &data.starts[..=data.used];
        starts.partition_point(|&start| start <= at).checked_sub(1)
    }

    /// The byte range of packet `at` inside its slot: a slot read without GRO has one packet, and a coalesced one
    /// is cut at the segment size the kernel named.
    fn range(&self, slot: usize, at: usize) -> Option<(usize, usize)> {
        let data = self.data()?;
        // SAFETY: `recv_batch` wrote this slot's length before it published the slot in `len`.
        let raw = usize::try_from(unsafe { *data.lens.get(slot)?.assume_init_ref() }).ok()?;
        if !data.coalesced {
            return Some((0, raw));
        }
        let seg = data.segs.get(slot).copied().unwrap_or(0);
        if seg == 0 {
            return Some((0, raw));
        }
        let index = at.checked_sub(*data.starts.get(slot)?)?;
        let start = index.checked_mul(seg)?;
        if start >= raw {
            return None;
        }
        Some((start, (start + seg).min(raw)))
    }

    /// One packet of the batch, with the peer it came from: the bytes are read out of the slot the kernel wrote, and
    /// the address out of the storage it filled.
    pub(crate) fn at(&mut self, at: usize) -> Option<(&mut [u8], SocketAddr)> {
        let slot = self.slot_of(at)?;
        let (start, end) = self.range(slot, at)?;
        // SAFETY: `recv_batch` wrote this slot's name and peer before it published the slot in `len`.
        let data = self.data()?;
        let from = crate::proxy::socket_addr_of(
            unsafe { data.peers.get(slot)?.assume_init_ref() },
            unsafe { *data.names.get(slot)?.assume_init_ref() },
        )?;
        let bytes = self
            .data_mut()
            .slots
            .get_mut(slot)?
            .as_mut()
            .get_mut(start..end)?;
        Some((bytes, from))
    }

    /// The routing key of one packet, borrowed from the bytes the kernel wrote there: a run of datagrams for one lane
    /// is compared and looked up without copying a key out of the batch.
    pub(crate) fn key(&self, at: usize) -> Option<&[u8]> {
        let slot = self.slot_of(at)?;
        let (start, end) = self.range(slot, at)?;
        packet_key(self.data()?.slots.get(slot)?.written(end).get(start..)?)
    }
}

#[cfg(target_os = "linux")]
impl Drop for Batch {
    /// Return the slots to the thread's pool, keeping only the batches a live pump may still ask for.
    fn drop(&mut self) {
        if let Some(data) = self.data.take() {
            let _ = BATCH_POOL.try_with(|pool| {
                let mut pool = pool.borrow_mut();
                if pool.len() < BATCH_POOL_MAX {
                    pool.push(data);
                }
            });
        }
    }
}

/// A platform with no batched call has no batch to own, and the lane says so before it reads.
#[cfg(not(target_os = "linux"))]
pub(crate) struct Batch;

#[cfg(not(target_os = "linux"))]
impl Batch {
    pub(crate) fn new() -> Self {
        Self
    }

    /// A platform with no batched call has no slots to size, so the request is the same empty batch.
    pub(crate) fn with_slots(_slots: usize) -> Self {
        Self
    }

    /// How many datagrams the last read filled: a platform with no batched call never fills one.
    #[allow(
        clippy::unused_self,
        reason = "the batched read is Linux's, and this is where the other platforms say so"
    )]
    pub(crate) fn len(&self) -> usize {
        0
    }

    /// One datagram of the batch: a platform with no batched call has none to give.
    pub(crate) fn at(&mut self, _at: usize) -> Option<(&mut [u8], SocketAddr)> {
        let _ = self;
        None
    }
}

/// How one batched read ended: `Read` is a batch the kernel filled, `Empty` is a queue with nothing in it,
/// `Unbatchable` is a lane whose read is a shape of its own, and `Unreadable` is a batchable lane whose batched read
/// failed, so its single-datagram fallback must not run against a socket that still coalesces.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[allow(
    dead_code,
    reason = "a platform with no batched call never reads a batch, so it never builds one either"
)]
pub(crate) enum Drain {
    Read,
    Empty,
    Unbatchable,
    Unreadable,
}

/// Every datagram the socket has queued, in at most the batch's slot count per call, read straight into its own slots.
/// A lane that reads one datagram per syscall is paced by the syscall, not by the wire: a QUIC packet is 1350 bytes,
/// and a fast link delivers one every ten microseconds, which a syscall per packet cannot keep up with. A GSO peer's
/// burst lands as one large datagram and is cut back into packets here, so quiche still sees one packet per call.
#[cfg(target_os = "linux")]
pub(crate) fn recv_batch(sock: &Datagram, batch: &mut Batch) -> Drain {
    use std::os::fd::AsRawFd as _;
    if !sock.batchable() {
        return Drain::Unbatchable;
    }
    let data = batch.data_mut();
    let slot_count = data.slots.len();
    let mut parts: [libc::iovec; RECV_SLOTS] = std::array::from_fn(|_| libc::iovec {
        iov_base: std::ptr::null_mut(),
        iov_len: GRO_ROOM,
    });
    let mut headers: [std::mem::MaybeUninit<libc::mmsghdr>; RECV_SLOTS] =
        std::array::from_fn(|_| std::mem::MaybeUninit::uninit());
    let room = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    for at in 0..slot_count {
        parts[at].iov_base = data.slots[at].as_mut().as_mut_ptr().cast();
        headers[at].write(libc::mmsghdr {
            msg_hdr: libc::msghdr {
                msg_name: data.peers[at].as_mut_ptr().cast(),
                msg_namelen: room,
                msg_iov: (&raw mut parts[at]).cast(),
                msg_iovlen: 1,
                msg_control: data.controls[at].0.as_mut_ptr().cast(),
                msg_controllen: CONTROL_ROOM,
                msg_flags: 0,
            },
            msg_len: 0,
        });
    }
    // `MSG_WAITFORONE` returns on the first datagram that is there rather than waiting for the whole batch: the caller's deadline is the socket's own arm, and a batch that waited for eight would turn one slow packet into eight slow packets.
    //
    // The timeout is the socket's own arm and not the call's. The first receive of a batch runs without `MSG_DONTWAIT`, so it waits exactly as long as a `recvfrom` on this socket waits — which is the `SO_RCVTIMEO` the lane armed — and the reads behind it carry `MSG_DONTWAIT`, so they take what is already queued and answer at once. A call's own deadline would have been checked only between the reads, never against the first one.
    //
    // SAFETY: every header names a slot of `batch`, a peer of `batch` and a part of `parts`, all of which outlive the call, and the kernel writes each slot only as far as the datagram it read.
    let got = loop {
        let got = unsafe {
            libc::recvmmsg(
                sock.as_raw_fd(),
                headers.as_mut_ptr().cast::<libc::mmsghdr>(),
                slot_count as libc::c_uint,
                libc::MSG_WAITFORONE as _,
                std::ptr::null_mut(),
            )
        };
        if got >= 0 {
            break got;
        }
        // A queue with nothing in it is the socket's own arm expiring: the empty batch is that answer.
        let error = std::io::Error::last_os_error();
        data.used = 0;
        data.len = 0;
        match error.kind() {
            // A signal between the call and the queue took no datagram: the next call waits the rest of the arm.
            std::io::ErrorKind::Interrupted => {}
            std::io::ErrorKind::WouldBlock => break -1,
            // A failed read leaves a coalescing socket: a one-segment fallback would cut the next burst down to it.
            _ => return Drain::Unreadable,
        }
    };
    if got < 0 {
        return Drain::Empty;
    }
    if got == 0 {
        data.used = 0;
        data.len = 0;
        return Drain::Empty;
    }
    // A read that ran dry after some datagrams is the count, not the error: the kernel answers with what it took.
    let got = usize::try_from(got).unwrap_or(0).min(slot_count);
    data.starts[0] = 0;
    data.coalesced = false;
    for (at, header) in headers.iter().enumerate().take(got) {
        // SAFETY: `recvmmsg` wrote `msg_len` for every message it reported, and the name length is the one the kernel filled beside it.
        let header = unsafe { header.assume_init_ref() };
        let raw = usize::try_from(header.msg_len).unwrap_or(0);
        data.lens[at].write(header.msg_len);
        data.names[at].write(header.msg_hdr.msg_namelen);
        let seg = if header.msg_hdr.msg_controllen == 0 {
            0
        } else {
            gro_segment(&header.msg_hdr, raw)
        };
        data.segs[at] = seg;
        data.coalesced |= seg != 0;
        let count = if seg == 0 { 1 } else { raw.div_ceil(seg) };
        data.starts[at + 1] = data.starts[at] + count;
    }
    data.used = got;
    data.len = data.starts[got];
    Drain::Read
}

/// The segment size the kernel named for a coalesced read, or zero when the datagram is one packet.
#[cfg(target_os = "linux")]
fn gro_segment(header: &libc::msghdr, raw: usize) -> usize {
    let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(header) };
    while !cmsg.is_null() {
        // SAFETY: the kernel wrote each header the linked list names inside the control buffer the caller owns.
        let control = unsafe { &*cmsg };
        if control.cmsg_level == libc::SOL_UDP && control.cmsg_type == libc::UDP_GRO {
            // SAFETY: `CMSG_DATA` names the payload of a header the kernel wrote, and the length check below keeps the read inside it.
            let len = control
                .cmsg_len
                .saturating_sub(unsafe { libc::CMSG_LEN(0) } as usize);
            if len >= std::mem::size_of::<libc::c_int>() {
                let data = unsafe { libc::CMSG_DATA(cmsg) };
                let mut bytes = [0u8; std::mem::size_of::<libc::c_int>()];
                // SAFETY: the header's payload holds the `int` the kernel wrote, which `len` just checked.
                unsafe { std::ptr::copy_nonoverlapping(data, bytes.as_mut_ptr(), bytes.len()) };
                let seg = usize::try_from(libc::c_int::from_ne_bytes(bytes)).unwrap_or(0);
                if seg > 0 && seg <= raw {
                    return seg;
                }
            }
        }
        cmsg = unsafe { libc::CMSG_NXTHDR(header, cmsg) };
    }
    0
}

/// A platform with no batched call has no batch: the read is one datagram at a time, and the lane says so.
#[cfg(not(target_os = "linux"))]
#[allow(
    dead_code,
    reason = "the batched read is Linux's, and the drain is the answer on the platforms that have one"
)]
pub(crate) fn recv_batch(_sock: &Datagram, _batch: &mut Batch) -> Drain {
    Drain::Unbatchable
}

/// The HTTP/3 opening, carried exactly once per connection: a second control stream is a connection error.
pub(crate) fn send_h3_opening(conn: &mut QuicheConnection, sock: &Datagram) -> bool {
    for (stream, payload) in crate::foxy::H3::h3_opening() {
        let mut rest = payload;
        while !rest.is_empty() {
            match conn.stream_send(stream, rest, false) {
                Ok(0) | Err(_) => return false,
                Ok(wrote) => rest = &rest[wrote..],
            }
        }
    }
    flush_egress(conn, sock);
    true
}

/// The server half of `send_h3_opening`: the same control stream on the server's unidirectional
/// ids (3, 7, 11) rather than the client's (2, 6, 10).
pub(crate) fn send_h3_server_opening(conn: &mut QuicheConnection, sock: &Datagram) -> bool {
    for (index, (_, payload)) in crate::foxy::H3::h3_opening().into_iter().enumerate() {
        let stream = [3u64, 7, 11][index];
        let mut rest = payload;
        while !rest.is_empty() {
            match conn.stream_send(stream, rest, false) {
                Ok(0) | Err(_) => return false,
                Ok(wrote) => rest = &rest[wrote..],
            }
        }
    }
    flush_egress(conn, sock);
    true
}

/// The most datagrams one pump takes before it hands the connection back, so a busy socket cannot hold the lock from the other flows.
pub(crate) const PUMP_BURST: usize = 64;

/// How long a pump waits for a datagram once it has taken the one it came for: long enough to catch what is already in flight, far shorter than the caller's own deadline.
pub(crate) const PUMP_TAIL: Duration = Duration::from_millis(1);

/// Whether another datagram is already queued on a socket whose readiness answers for `recv_from`; never blocks, so a tail costs no wait the platform rounds up.
#[cfg(not(target_os = "linux"))]
pub(crate) fn ready_now(sock: &Datagram) -> bool {
    #[cfg(any(unix, windows))]
    {
        sock.waits_here().is_some() && sock.wait_readable(Duration::ZERO).unwrap_or(false)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = sock;
        false
    }
}

pub(crate) fn pump_once(
    conn: &mut QuicheConnection,
    sock: &Datagram,
    local: SocketAddr,
    wait: Duration,
) -> bool {
    let timer = conn.timeout().map_or(wait, |left| left.min(wait));
    if !sock.refresh_read_timeout(timer.max(Duration::from_millis(1))) {
        return false;
    }
    let mut room = Unfilled::<RECV_ROOM>::new();
    let buf = room.as_mut();
    // One armed wait, then the queue already full behind it: a 16 KiB DATA frame is a dozen datagrams, and absorbing one per visit paid a timer set and an egress sweep for each.
    let mut taken = 0usize;
    // The batched read is Linux's, and only where the datagram is the datagram on the wire: a gecko fragment, a hop, an obfuscation or a relay frame all rewrite the bytes, so those lanes keep the one-datagram read.
    #[cfg(target_os = "linux")]
    let mut batch = Batch::new();
    loop {
        // The batch first: a socket with datagrams queued hands over all of them in one call, and the per-datagram read below then finds the queue empty.
        #[cfg(target_os = "linux")]
        match recv_batch(sock, &mut batch) {
            Drain::Read => {
                for at in 0..batch.len() {
                    let Some((bytes, from)) = batch.at(at) else {
                        continue;
                    };
                    let info = quiche::RecvInfo { from, to: local };
                    let _ = conn.recv(bytes, info);
                    taken += 1;
                }
                // Re-armed once the packets the visit waited for land: what follows is queued and costs no wait, or is not coming yet and the caller's deadline should wait for it; a failed re-arm leaves the first arm in place. Egress is swept here so whatever quiche has ready for the landing, the acknowledgement it owes when it owes one, leaves before that wait instead of at the drain's end, where a peer is paced by this loop's own millisecond rather than its round trip.
                if taken > 0 {
                    let _ = sock.refresh_read_timeout(PUMP_TAIL);
                    flush_egress(conn, sock);
                }
                if taken >= PUMP_BURST {
                    break;
                }
                continue;
            }
            // An empty queue is the socket's own arm expiring, and the tick is what it owes the connection.
            Drain::Empty => {
                conn.on_timeout();
                flush_egress(conn, sock);
                if taken > 0 {
                    drained_lanes(sock);
                }
                return true;
            }
            Drain::Unbatchable => {}
            // A socket that coalesces must not be read one segment wide.
            Drain::Unreadable => return false,
        }
        #[cfg(not(target_os = "linux"))]
        if taken > 0 && sock.waits_here().is_some() && !ready_now(sock) {
            break;
        }
        match sock.recv_from(buf) {
            Ok((n, from)) => {
                let info = quiche::RecvInfo { from, to: local };
                let _ = conn.recv(&mut buf[..n], info);
                taken += 1;
                // Re-armed once the packet the visit waited for lands: what follows is queued and costs no wait, or is not coming yet and the caller's deadline should wait for it; a failed re-arm leaves the first arm in place. No early egress sweep here: this read takes one datagram per visit, so a sweep per datagram buys nothing the round trip does not, and a rewritten lane pays it per packet.
                #[cfg(target_os = "linux")]
                if taken == 1 {
                    let _ = sock.refresh_read_timeout(PUMP_TAIL);
                }
                if taken == PUMP_BURST {
                    break;
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                conn.on_timeout();
                flush_egress(conn, sock);
                if taken > 0 {
                    drained_lanes(sock);
                }
                return true;
            }
            Err(_) => return false,
        }
    }
    flush_egress(conn, sock);
    if taken > 0 {
        drained_lanes(sock);
    }
    true
}

/// Drain the datagrams already queued on `sock` without arming a wait or holding the connection lock across one: a relay lane whose readiness poll parked on the socket calls this, so a shared connection's lock is never held through an idle tail and one lane's pump does not stall its peers. Returns how many datagrams were fed to the connection.
pub(crate) fn pump_ready(conn: &mut QuicheConnection, sock: &Datagram, local: SocketAddr) -> usize {
    let mut room = Unfilled::<RECV_ROOM>::new();
    let buf = room.as_mut();
    let mut taken = 0usize;
    #[cfg(target_os = "linux")]
    let mut batch = Batch::new();
    loop {
        if sock.waits_here().is_none() || !sock.wait_readable(Duration::ZERO).unwrap_or(false) {
            break;
        }
        #[cfg(target_os = "linux")]
        match recv_batch(sock, &mut batch) {
            Drain::Read => {
                for at in 0..batch.len() {
                    let Some((bytes, from)) = batch.at(at) else {
                        continue;
                    };
                    let info = quiche::RecvInfo { from, to: local };
                    let _ = conn.recv(bytes, info);
                    taken += 1;
                }
                if taken >= PUMP_BURST {
                    break;
                }
                continue;
            }
            Drain::Empty => break,
            Drain::Unreadable => return 0,
            Drain::Unbatchable => {}
        }
        match sock.recv_from(buf) {
            Ok((n, from)) => {
                let info = quiche::RecvInfo { from, to: local };
                let _ = conn.recv(&mut buf[..n], info);
                taken += 1;
                if taken >= PUMP_BURST {
                    break;
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                break;
            }
            Err(_) => return 0,
        }
    }
    if taken > 0 {
        if conn.timeout().is_some_and(|left| left.is_zero()) {
            conn.on_timeout();
        }
        flush_egress(conn, sock);
        drained_lanes(sock);
    }
    taken
}

/// A datagram this pump took cannot fire the descriptor wait a lane armed on the same socket.
pub(crate) fn drained_lanes(sock: &Datagram) {
    if let Some(here) = sock.waits_here() {
        crate::proxy::lane_pool::note_drained(crate::proxy::wait_key(here));
    }
}

pub(crate) fn drive_handshake(
    conn: &mut QuicheConnection,
    sock: &Datagram,
    local: SocketAddr,
) -> Option<()> {
    drive_handshake_by(conn, sock, local, HANDSHAKE_TIMEOUT)
}

/// The handshake loop under the caller's budget: only the deadline differs, and a probe chooses a smaller one.
pub(crate) fn drive_handshake_by(
    conn: &mut QuicheConnection,
    sock: &Datagram,
    local: SocketAddr,
    budget: Duration,
) -> Option<()> {
    drive_handshake_watching(conn, sock, local, budget, SILENT_HANDSHAKE)
}

/// The handshake loop with the silence floor named, so a test can watch a dead path be abandoned without waiting five seconds.
fn drive_handshake_watching(
    conn: &mut QuicheConnection,
    sock: &Datagram,
    local: SocketAddr,
    budget: Duration,
    silence: Duration,
) -> Option<()> {
    let start = Instant::now();
    let trace = crate::foxy::debug_on().then_some(start);
    let deadline = start + budget;
    let mut turns = 0u32;
    while !conn.is_established() {
        turns += 1;
        let now = Instant::now();
        if conn.is_closed() || now >= deadline {
            debug_handshake(trace, "died", turns, conn);
            return None;
        }
        let quiet = now.saturating_duration_since(start);
        flush_egress(conn, sock);
        let left = deadline.saturating_duration_since(Instant::now());
        // Cut the wait to the silence floor, so a dead path is abandoned on time rather than at the next backoff.
        if !pump_once(conn, sock, local, left.min(silence.saturating_sub(quiet))) {
            debug_handshake(trace, "socket", turns, conn);
            return None;
        }
        // A path that drops QUIC answers no packet at all, so silence past the floor is the path rather than a slow handshake. The read comes first: an answer already queued behind a starved thread is not a dropped path.
        if start.elapsed() >= silence && conn.stats().recv == 0 {
            debug_handshake(trace, "silent", turns, conn);
            return None;
        }
    }
    debug_handshake(trace, "ok", turns, conn);
    Some(())
}

/// One handshake's shape behind `FOXY_DEBUG`: the seconds it took, the turns it waited in and the packets each way — the three numbers that tell a slow edge from a slow pump.
fn debug_handshake(trace: Option<Instant>, how: &str, turns: u32, conn: &QuicheConnection) {
    let Some(started) = trace else { return };
    let stats = conn.stats();
    eprintln!(
        "foxy-debug: quic hand {how} {}ms turns={turns} recv={} sent={}",
        started.elapsed().as_millis(),
        stats.recv,
        stats.sent,
    );
}

/// A cold lane's phases behind `FOXY_DEBUG`: the name lookup, the socket, the handshake and the opening settings the first flow pays and its successors ride past. An untraced build hands these `None`, so a lane that is not being read makes no clock call.
fn debug_pool(
    dial: &QuicDial,
    built: Option<Instant>,
    resolved: Option<Instant>,
    bound: Option<Instant>,
    handed: Option<Instant>,
) {
    let (Some(built), Some(resolved), Some(bound), Some(handed)) = (built, resolved, bound, handed)
    else {
        return;
    };
    eprintln!(
        "foxy-debug: quic pool {}:{} resolve={}ms bind={}ms hand={}ms opening={}ms",
        dial.address,
        dial.port,
        resolved.duration_since(built).as_millis(),
        bound.duration_since(resolved).as_millis(),
        handed.duration_since(bound).as_millis(),
        Instant::now().duration_since(handed).as_millis(),
    );
}

pub(crate) fn stream_send_all(
    conn: &mut QuicheConnection,
    sock: &Datagram,
    stream: u64,
    mut buf: &[u8],
    mut fin: bool,
    deadline: Instant,
) -> bool {
    while !buf.is_empty() || fin {
        let end = fin && buf.is_empty();
        match conn.stream_send(stream, buf, end) {
            Ok(written) => {
                buf = &buf[written..];
                if end {
                    fin = false;
                }
                if buf.is_empty() && !fin {
                    flush_egress(conn, sock);
                    return true;
                }
                if written == 0 && !end && !send_credit_wait(conn, sock, deadline) {
                    return false;
                }
            }
            Err(quiche::Error::Done) => {
                if !send_credit_wait(conn, sock, deadline) {
                    return false;
                }
            }
            Err(_) => return false,
        }
    }
    flush_egress(conn, sock);
    true
}

/// Flush, then read the socket before retrying a blocked send: sleeping deaf to it leaves the peer's
/// `MAX_STREAM_DATA` unread, so a send past the initial flow window never resumes.
fn send_credit_wait(conn: &mut QuicheConnection, sock: &Datagram, deadline: Instant) -> bool {
    flush_egress(conn, sock);
    if Instant::now() >= deadline {
        return false;
    }
    let Ok(local) = sock.local_addr() else {
        return false;
    };
    let left = deadline.saturating_duration_since(Instant::now());
    pump_once(conn, sock, local, left)
}

/// A send on a lane whose pump owns the socket: the caller never reads it, so a blocked send waits for the pump's ACK instead of stealing its datagram.
pub(crate) fn stream_send_all_parked(
    shared: &Mutex<QuicheConnection>,
    sock: &Datagram,
    stream: u64,
    mut buf: &[u8],
    mut fin: bool,
    deadline: Instant,
) -> bool {
    while !buf.is_empty() || fin {
        let outcome = {
            let Ok(mut conn) = shared.lock() else {
                return false;
            };
            if conn.is_closed() {
                return false;
            }
            let end = fin && buf.is_empty();
            match conn.stream_send(stream, buf, end) {
                Ok(written) => {
                    flush_egress(&mut conn, sock);
                    Some((written, end))
                }
                Err(quiche::Error::Done) => None,
                Err(_) => return false,
            }
        };
        match outcome {
            Some((written, end)) => {
                buf = &buf[written..];
                if end {
                    fin = false;
                }
                if buf.is_empty() && !fin {
                    return true;
                }
                if written > 0 {
                    continue;
                }
            }
            None if buf.is_empty() && !fin => return true,
            None => {}
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(STREAM_POLL);
    }
    true
}

/// The receive half of `stream_send_all_parked`: the pump feeds the connection, so the waiter polls it without reading the socket.
fn stream_recv_exact_parked(
    shared: &Mutex<QuicheConnection>,
    stream: u64,
    want: usize,
    deadline: Instant,
) -> Option<(Vec<u8>, bool)> {
    let mut out = Vec::with_capacity(want);
    let mut fin = false;
    while out.len() < want {
        let end = want - out.len();
        let found = {
            let Ok(mut conn) = shared.lock() else {
                return None;
            };
            if conn.is_closed() {
                return None;
            }
            match conn.stream_recv_buf(stream, (&mut out).limit(end)) {
                Ok((0, true)) => return None,
                Ok((0, false)) | Err(quiche::Error::Done) => None,
                Ok((_, ended)) => Some(ended),
                Err(_) => return None,
            }
        };
        if let Some(ended) = found {
            fin = ended;
            if fin {
                break;
            }
        } else if Instant::now() >= deadline {
            return None;
        } else {
            std::thread::sleep(STREAM_POLL);
        }
    }
    (out.len() == want).then_some((out, fin))
}

pub(crate) fn stream_recv_exact(
    conn: &mut QuicheConnection,
    sock: &Datagram,
    local: SocketAddr,
    stream: u64,
    want: usize,
    deadline: Instant,
) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(want);
    while out.len() < want {
        let end = want - out.len();
        match conn.stream_recv_buf(stream, (&mut out).limit(end)) {
            Ok((0, true)) => return None,
            Ok((0, false)) | Err(quiche::Error::Done) => {
                if conn.is_closed() || Instant::now() >= deadline {
                    return None;
                }
                let left = deadline.saturating_duration_since(Instant::now());
                if !pump_once(conn, sock, local, left) {
                    return None;
                }
            }
            Ok((_, fin)) => {
                if fin {
                    break;
                }
            }
            Err(_) => return None,
        }
    }
    (out.len() == want).then_some(out)
}

/// Platform CA bundle fallback layouts; an empty root store is trust-nothing, not "trust the platform".
const BUNDLES: [&str; 10] = [
    "/etc/ssl/cert.pem",
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/opt/homebrew/etc/ca-certificates/cert.pem",
    "/usr/local/etc/ca-certificates/cert.pem",
    "C:/Program Files/Git/mingw64/ssl/certs/ca-bundle.crt",
    "C:/Program Files/Git/usr/ssl/certs/ca-bundle.crt",
    "C:/msys64/mingw64/ssl/certs/ca-bundle.crt",
    "C:/msys64/usr/ssl/certs/ca-bundle.crt",
];

const MAX_BUNDLE_BYTES: u64 = 16 * 1024 * 1024;

fn read_capped(path: &std::path::Path, cap: u64) -> Option<Vec<u8>> {
    use std::io::Read as _;
    let mut file = std::fs::File::open(path).ok()?;
    let mut bytes = Vec::new();
    std::io::Read::by_ref(&mut file)
        .take(cap + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    (bytes.len() as u64 <= cap).then_some(bytes)
}

pub(crate) fn system_roots() -> ferrox_core::tls::Anchors {
    // Read once for the process: the platform store is not a per-flow input, and every dial that asked for it was paying a walk of the filesystem and a copy of every certificate in it.
    static READ_ONCE: OnceLock<ferrox_core::tls::Anchors> = OnceLock::new();
    Arc::clone(READ_ONCE.get_or_init(|| Arc::from(platform_roots())))
}

fn platform_roots() -> Vec<Vec<u8>> {
    // Platform store first: macOS bundle files hold a handful of roots, so bundle-first answers unknown issuer.
    let native = rustls_native_certs::load_native_certs();
    let roots: Vec<Vec<u8>> = native
        .certs
        .into_iter()
        .map(|cert| cert.to_vec())
        .filter(|der| !der.is_empty())
        .collect();
    if !roots.is_empty() {
        return roots;
    }
    if let Ok(path) = std::env::var("SSL_CERT_FILE")
        && let Some(pem) = read_capped(std::path::Path::new(&path), MAX_BUNDLE_BYTES)
    {
        let roots = parse_ca_pem(&pem);
        if !roots.is_empty() {
            return roots;
        }
    }
    for path in BUNDLES {
        if let Some(pem) = read_capped(std::path::Path::new(path), MAX_BUNDLE_BYTES) {
            let roots = parse_ca_pem(&pem);
            if !roots.is_empty() {
                return roots;
            }
        }
    }
    // Android keeps one file per CA under this directory rather than a bundle; PEM or DER halves are accepted.
    if let Ok(entries) = std::fs::read_dir("/system/etc/security/cacerts") {
        let mut roots = Vec::new();
        for entry in entries.flatten() {
            let Some(bytes) = read_capped(&entry.path(), MAX_BUNDLE_BYTES) else {
                continue;
            };
            if bytes.starts_with(b"-----BEGIN") {
                roots.extend(parse_ca_pem(&bytes));
            } else if !bytes.is_empty() {
                roots.push(bytes);
            }
        }
        if !roots.is_empty() {
            return roots;
        }
    }
    Vec::new()
}

/// A socket that accepts the kernel's coalesced datagrams: Linux hands a GSO burst back as one buffer and names
/// the segment size in a `UDP_GRO` control message, so the batch splits it before quiche sees a packet. Every lane
/// asks for a receive buffer before a first datagram can land on it.
pub(crate) fn bind_datagram(address: &str) -> std::io::Result<UdpSocket> {
    bind_datagram_gro(address, true)
}

/// Bind `workers` datagram sockets to `address`, all sharing the port, so the kernel spreads each
/// peer's flow across them. A platform without `SO_REUSEPORT`, an ephemeral port, or a single
/// worker falls back to one socket.
pub(crate) fn bind_datagram_workers(
    address: &str,
    workers: usize,
) -> std::io::Result<Vec<UdpSocket>> {
    let count = worker_sockets(address, workers);
    let mut socks = Vec::with_capacity(count);
    for _ in 0..count {
        match bind_worker_socket(address, count > 1) {
            Ok(sock) => socks.push(armed_lane(sock, true)),
            // A refused share keeps the sockets already bound serving; a first refusal falls back to one plain bind.
            Err(error) => {
                if socks.is_empty() {
                    let plain = bind_worker_socket(address, false).map_err(|_| error)?;
                    socks.push(armed_lane(plain, true));
                }
                break;
            }
        }
    }
    Ok(socks)
}

/// How many sockets a worker group binds: its `workers` when the port can be shared, one otherwise.
fn worker_sockets(address: &str, workers: usize) -> usize {
    #[cfg(unix)]
    {
        if workers > 1 && fixed_port(address) {
            return workers;
        }
    }
    #[cfg(not(unix))]
    let _ = (address, workers);
    1
}

/// One socket in a shared worker group: `SO_REUSEPORT` when the group shares, a plain bind otherwise.
fn bind_worker_socket(address: &str, share: bool) -> std::io::Result<UdpSocket> {
    let flow = crate::proxy::flow_sockopts();
    #[cfg(unix)]
    {
        if share {
            return crate::sockopt::bind_datagram_sharing(flow.as_deref(), address);
        }
    }
    #[cfg(not(unix))]
    let _ = share;
    crate::sockopt::bind_datagram(flow.as_deref(), address)
}

/// Whether `address` names a port a second socket can share; `:0` would hand each worker its own port.
#[cfg(unix)]
fn fixed_port(address: &str) -> bool {
    address
        .rsplit_once(':')
        .and_then(|(_, port)| port.parse::<u16>().ok())
        .is_some_and(|port| port != 0)
}

/// A socket for a lane that reads one datagram per `recv_from`: GRO stays off, because a
/// coalesced burst would be truncated to the caller's buffer.
pub(crate) fn bind_datagram_plain(address: &str) -> std::io::Result<UdpSocket> {
    bind_datagram_gro(address, false)
}

/// An inbound lane that refuses the other family, with `v6only` set before the bind.
pub(crate) fn bind_datagram_v6_only(address: &str) -> std::io::Result<UdpSocket> {
    bind_datagram_v6_only_gro(address, true)
}

/// A v6-only inbound lane that reads one datagram per `recv_from`, so GRO stays off.
pub(crate) fn bind_datagram_plain_v6_only(address: &str) -> std::io::Result<UdpSocket> {
    bind_datagram_v6_only_gro(address, false)
}

fn bind_datagram_v6_only_gro(address: &str, gro: bool) -> std::io::Result<UdpSocket> {
    Ok(armed_lane(
        crate::sockopt::bind_datagram_inbound_v6_only(address)?,
        gro,
    ))
}

/// What a network change did to a lane: a moved source, a route that still picks
/// the same source, a lane whose own schedule owns its descriptors, or a failed
/// move that leaves the caller to dial afresh.
pub(crate) enum Rebind {
    Moved(SocketAddr),
    Same,
    Retry,
    Unsupported,
    Failed,
}

/// The route table's generation, bumped by a listener thread on every route add,
/// delete or change and polled for address-only changes: a QUIC carrier compares
/// it on a tick and moves its socket when the default path has moved under it. A
/// platform without a listener leaves the generation at one, and the carrier keeps
/// the path it dialled.
pub(crate) fn network_generation() -> u64 {
    static NETWORK: OnceLock<Arc<AtomicU64>> = OnceLock::new();
    NETWORK
        .get_or_init(|| {
            let generation = Arc::new(AtomicU64::new(1));
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
            let bump = Arc::clone(&generation);
            let poll = Arc::clone(&generation);
            let _ = std::thread::Builder::new()
                .name("ferrox-routes-poll".to_owned())
                .spawn(move || {
                    loop {
                        std::thread::sleep(Duration::from_secs(10));
                        poll.fetch_add(1, Ordering::Relaxed);
                    }
                });
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
            let _ = std::thread::Builder::new()
                .name("ferrox-routes".to_owned())
                .spawn(move || {
                    loop {
                        let Ok(mut listener) = route_manager::RouteManager::listener() else {
                            std::thread::sleep(Duration::from_secs(1));
                            continue;
                        };
                        while listener.listen().is_ok() {
                            bump.fetch_add(1, Ordering::Relaxed);
                        }
                        std::thread::sleep(Duration::from_secs(1));
                    }
                });
            generation
        })
        .load(Ordering::Relaxed)
}

/// Move a client connection to a fresh socket on the route the kernel picks for
/// `peer`: the connection keeps its IDs and stream ids, and the next write leaves
/// from the new source. A lane that cannot move says so rather than closing.
pub(crate) fn rebind_path(
    conn: &mut QuicheConnection,
    sock: &Datagram,
    peer: SocketAddr,
) -> Rebind {
    if !sock.rebindable() {
        return Rebind::Unsupported;
    }
    #[cfg(test)]
    if take_rebind_retry() {
        return Rebind::Retry;
    }
    let Ok(bound) = sock.local_addr() else {
        return Rebind::Retry;
    };
    let current = if bound.ip().is_unspecified() {
        sock.source
            .lock()
            .ok()
            .and_then(|source| *source)
            .unwrap_or(bound)
    } else {
        bound
    };
    if sock.fixed_source.is_some() {
        return Rebind::Same;
    }
    let options = sock.options.as_deref();
    let Some(source) = probe_source(peer, options) else {
        return Rebind::Retry;
    };
    // A wildcard lane sends from whatever the kernel picks: record it and leave the socket be.
    if current.ip().is_unspecified() {
        if let Ok(mut slot) = sock.source.lock() {
            *slot = Some(source);
        }
        return Rebind::Same;
    }
    let same = match (source, current) {
        (SocketAddr::V4(found), SocketAddr::V4(now)) => found.ip() == now.ip(),
        (SocketAddr::V6(found), SocketAddr::V6(now)) => {
            found.ip() == now.ip() && found.scope_id() == now.scope_id()
        }
        _ => false,
    };
    if same {
        return Rebind::Same;
    }
    let at = match source {
        SocketAddr::V4(addr) => SocketAddr::new(IpAddr::V4(*addr.ip()), 0),
        SocketAddr::V6(addr) => SocketAddr::V6(std::net::SocketAddrV6::new(
            *addr.ip(),
            0,
            addr.flowinfo(),
            addr.scope_id(),
        )),
    };
    let Ok(fresh) = UdpSocket::bind(at) else {
        return Rebind::Retry;
    };
    if let Some(options) = options
        && options.apply_to_udp(&fresh, peer).is_err()
    {
        return Rebind::Retry;
    }
    set_gro(&fresh, sock.gro && sock.gso && sock.whole_datagrams());
    set_receive_buffer(&fresh, DATAGRAM_BUFFER);
    set_send_buffer(&fresh, DATAGRAM_BUFFER);
    arm_send_timeout(&fresh);
    if let Ok(mut slot) = sock.source.lock() {
        *slot = Some(source);
    }
    move_socket(conn, sock, fresh)
}

/// Hand a connection and its lane the fresh socket `rebind_path` bound: spare IDs first, so the
/// peer can walk to a new path, then the migration and the swap, then the packet that proves it.
fn move_socket(conn: &mut QuicheConnection, sock: &Datagram, fresh: UdpSocket) -> Rebind {
    let Ok(new_local) = fresh.local_addr() else {
        return Rebind::Failed;
    };
    if issue_two_scids(conn, quiche::MAX_CONN_ID_LEN).is_err()
        || conn.migrate_source(new_local).is_err()
    {
        let _ = conn.close(false, 0, b"rebind");
        flush_egress(conn, sock);
        return Rebind::Failed;
    }
    if sock.rebind(fresh).is_err() {
        let _ = conn.close(false, 0, b"rebind");
        flush_egress(conn, sock);
        return Rebind::Failed;
    }
    flush_egress(conn, sock);
    Rebind::Moved(new_local)
}

/// Whether quiche has failed to validate `local` as a path, which leaves the move without
/// a source the peer can answer on and lets the carrier end instead of waiting for idle.
pub(crate) fn path_failed(conn: &mut QuicheConnection, local: SocketAddr) -> bool {
    let mut failed = false;
    while let Some(event) = conn.path_event_next() {
        if let quiche::PathEvent::FailedValidation(from, _) = event {
            failed |= from == local;
        }
    }
    failed
}

/// Bind a datagram socket with a lane's buffers, coalescing only when the lane can read a coalesced datagram.
fn bind_datagram_gro(address: &str, gro: bool) -> std::io::Result<UdpSocket> {
    let flow = crate::proxy::flow_sockopts();
    Ok(armed_lane(
        crate::sockopt::bind_datagram(flow.as_deref(), address)?,
        gro,
    ))
}

/// A lane socket's buffers, and coalescing only where its reader splits a burst.
fn armed_lane(sock: UdpSocket, gro: bool) -> UdpSocket {
    #[cfg(target_os = "linux")]
    if gro {
        set_gro(&sock, true);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = gro;
    set_receive_buffer(&sock, DATAGRAM_BUFFER);
    set_send_buffer(&sock, DATAGRAM_BUFFER);
    arm_send_timeout(&sock);
    sock
}

/// A platform without a per-call send flag gets a one-millisecond write timeout, so a full buffer
/// cannot park the relay worker in the kernel.
#[cfg(not(target_os = "linux"))]
fn arm_send_timeout(sock: &UdpSocket) {
    let _ = sock.set_write_timeout(Some(Duration::from_millis(1)));
}

#[cfg(target_os = "linux")]
fn arm_send_timeout(_sock: &UdpSocket) {}

#[cfg(target_os = "linux")]
fn set_gro(sock: &UdpSocket, on: bool) {
    use std::os::fd::AsRawFd as _;
    let value: libc::c_int = libc::c_int::from(on);
    // SAFETY: `value` outlives the call, and the size is its own.
    unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::SOL_UDP,
            libc::UDP_GRO,
            std::ptr::addr_of!(value).cast(),
            libc::socklen_t::try_from(std::mem::size_of::<libc::c_int>())
                .unwrap_or(libc::socklen_t::MAX),
        );
    }
}

#[cfg(not(target_os = "linux"))]
fn set_gro(_sock: &UdpSocket, _on: bool) {}

fn clear_gro(sock: &UdpSocket) {
    set_gro(sock, false);
}

/// The buffer a lane's socket asks for, in each direction: the edge is granted a whole stream window of
/// datagrams at once (`MAX_STREAM_DATA`), so a socket holding a few of them turns every pause in the pump into
/// loss the lane pays for in retransmit timers rather than in packets. The send side is the same number for the
/// mirror reason: quiche hands the socket a burst of a window's worth of datagrams and a `send_to` the kernel
/// cannot queue is a datagram quiche has already counted as sent.
const DATAGRAM_BUFFER: i32 = 1 << 20;

/// The least the ask has to land as for the lane to be worth reading back: a Linux default already clears it, a macOS and a Windows default do not, which is where the arm is observable.
#[cfg(test)]
const DATAGRAM_RECV_BUF_FLOOR: i32 = 1 << 18;

/// Ask the socket for `bytes` of a buffer; a platform that caps the ask hands back what it granted.
#[cfg(unix)]
fn set_buffer(sock: &UdpSocket, option: libc::c_int, bytes: i32) {
    use std::os::fd::AsRawFd as _;
    // SAFETY: `bytes` outlives the call, and the size is its own.
    unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            option,
            std::ptr::addr_of!(bytes).cast(),
            libc::socklen_t::try_from(std::mem::size_of::<libc::c_int>())
                .unwrap_or(libc::socklen_t::MAX),
        );
    }
}

#[cfg(unix)]
pub(crate) fn set_receive_buffer(sock: &UdpSocket, bytes: i32) {
    set_buffer(sock, libc::SO_RCVBUF, bytes);
}

/// A macOS socket's send buffer defaults to a few kilobytes, so a burst quiche has already declared sent is refused
/// by the kernel and lost: the lane asks for the same buffer in both directions and lets the kernel cap it.
#[cfg(unix)]
pub(crate) fn set_send_buffer(sock: &UdpSocket, bytes: i32) {
    set_buffer(sock, libc::SO_SNDBUF, bytes);
}

/// What the socket actually holds, as the kernel reports it.
#[cfg(all(test, unix))]
fn get_buffer(sock: &UdpSocket, option: libc::c_int) -> i32 {
    use std::os::fd::AsRawFd as _;
    let mut got: libc::c_int = 0;
    let mut len = libc::socklen_t::try_from(std::mem::size_of::<libc::c_int>())
        .unwrap_or(libc::socklen_t::MAX);
    // SAFETY: `got` and `len` are the buffer and the length the kernel writes through.
    let ok = unsafe {
        libc::getsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            option,
            std::ptr::addr_of_mut!(got).cast(),
            std::ptr::addr_of_mut!(len),
        )
    };
    if ok == 0 { got } else { 0 }
}

#[cfg(all(test, unix))]
fn receive_buffer(sock: &UdpSocket) -> i32 {
    get_buffer(sock, libc::SO_RCVBUF)
}

#[cfg(all(test, unix))]
fn send_buffer(sock: &UdpSocket) -> i32 {
    get_buffer(sock, libc::SO_SNDBUF)
}

/// Ask the socket for `bytes` of a buffer; a platform that caps the ask hands back what it granted.
#[cfg(windows)]
fn set_buffer(sock: &UdpSocket, option: i32, bytes: i32) {
    use std::os::windows::io::AsRawSocket as _;
    use windows_sys::Win32::Networking::WinSock::setsockopt;
    // SAFETY: `bytes` outlives the call, the handle is the socket's own, and the length is that of the value pointed at.
    unsafe {
        setsockopt(
            sock.as_raw_socket() as usize,
            windows_sys::Win32::Networking::WinSock::SOL_SOCKET,
            option,
            std::ptr::addr_of!(bytes).cast(),
            i32::try_from(std::mem::size_of::<i32>()).unwrap_or(i32::MAX),
        );
    }
}

#[cfg(windows)]
pub(crate) fn set_receive_buffer(sock: &UdpSocket, bytes: i32) {
    set_buffer(
        sock,
        windows_sys::Win32::Networking::WinSock::SO_RCVBUF,
        bytes,
    );
}

#[cfg(all(test, windows))]
fn receive_buffer(sock: &UdpSocket) -> i32 {
    get_buffer(sock, windows_sys::Win32::Networking::WinSock::SO_RCVBUF)
}

#[cfg(all(test, windows))]
fn send_buffer(sock: &UdpSocket) -> i32 {
    get_buffer(sock, windows_sys::Win32::Networking::WinSock::SO_SNDBUF)
}

#[cfg(windows)]
pub(crate) fn set_send_buffer(sock: &UdpSocket, bytes: i32) {
    set_buffer(
        sock,
        windows_sys::Win32::Networking::WinSock::SO_SNDBUF,
        bytes,
    );
}

/// What the socket actually holds, as the kernel reports it.
#[cfg(all(test, windows))]
fn get_buffer(sock: &UdpSocket, option: i32) -> i32 {
    use std::os::windows::io::AsRawSocket as _;
    use windows_sys::Win32::Networking::WinSock::{SOL_SOCKET, getsockopt};
    let mut got: i32 = 0;
    let mut len = i32::try_from(std::mem::size_of::<i32>()).unwrap_or(i32::MAX);
    // SAFETY: `got` and `len` are the buffer and the length the kernel writes through, on the socket's own handle.
    let ok = unsafe {
        getsockopt(
            sock.as_raw_socket() as usize,
            SOL_SOCKET,
            option,
            std::ptr::addr_of_mut!(got).cast(),
            std::ptr::addr_of_mut!(len),
        )
    };
    if ok == 0 { got } else { 0 }
}

/// What a datagram socket is armed to wait for: `Some(None)` blocks forever, `Some(Some(d))` waits `d`, and `None` records no arm yet.
type Arm = Option<Option<Duration>>;

/// The datagram masks this tree carries: Hysteria v2's salamander/gecko key and Hysteria v1's xplus key.
#[derive(Clone)]
pub(crate) enum Mask {
    Salamander(ferrox_core::hysteria::Salamander),
    XPlus(ferrox_core::hysteria_v1::XPlus),
}

impl Mask {
    fn seal_into(&self, plain: &[u8], out: &mut [u8]) -> Option<usize> {
        match self {
            Self::Salamander(mask) => mask.seal_into(plain, out),
            Self::XPlus(mask) => mask.seal_into(plain, out),
        }
    }

    fn deobfuscate_in_place(&self, datagram: &mut [u8]) -> Option<usize> {
        match self {
            Self::Salamander(mask) => mask.deobfuscate_in_place(datagram),
            Self::XPlus(mask) => mask.deobfuscate_in_place(datagram),
        }
    }
}

/// A `finalmask.udp` chain above the socket: one encoder per lane, because a
/// header stage counts its own sequence, and the source filters the reference
/// applies on the serving side.
pub(crate) struct UdpMask {
    mask: ferrox_core::kcp::Mask,
    encoder: Mutex<ferrox_core::kcp::Encoder>,
    room: Mutex<Vec<u8>>,
    filters: Vec<ferrox_core::finalmask::SourceFilter>,
    noise: Option<Arc<ferrox_core::kcp::NoiseStage>>,
}

impl UdpMask {
    pub(crate) fn new(
        mask: ferrox_core::kcp::Mask,
        filters: Vec<ferrox_core::finalmask::SourceFilter>,
        noise: Option<Arc<ferrox_core::kcp::NoiseStage>>,
    ) -> Self {
        let room = vec![0u8; MAX_DATAGRAM + mask.overhead()];
        Self {
            encoder: Mutex::new(ferrox_core::kcp::Encoder::new(&mask)),
            room: Mutex::new(room),
            mask,
            filters,
            noise,
        }
    }

    pub(crate) fn overhead(&self) -> usize {
        self.mask.overhead()
    }

    fn rejects(&self, source: SocketAddr) -> bool {
        self.filters
            .iter()
            .any(|filter| filter.rejects(Some(source.ip())))
    }

    /// Read one whole masked frame, unmask it where it landed when the caller's
    /// room holds the chain's overhead, and otherwise unmask in the lane's own
    /// room before copying the plaintext back.
    fn recv(
        &self,
        read: impl FnOnce(&mut [u8]) -> std::io::Result<(usize, SocketAddr)>,
        buf: &mut [u8],
    ) -> std::io::Result<(usize, SocketAddr)> {
        let needed = MAX_DATAGRAM + self.overhead();
        if buf.len() >= needed {
            let (found, from) = read(&mut buf[..needed])?;
            if self.rejects(from) {
                return Err(std::io::Error::from(std::io::ErrorKind::WouldBlock));
            }
            let base = buf.as_ptr() as usize;
            let Some(plain) = self.mask.decode_in_place(&mut buf[..found]) else {
                return Err(std::io::Error::from(std::io::ErrorKind::WouldBlock));
            };
            let start = plain.as_ptr() as usize - base;
            let len = plain.len();
            if start != 0 {
                buf.copy_within(start..start + len, 0);
            }
            return Ok((len, from));
        }
        let Ok(mut room) = self.room.lock() else {
            return Err(std::io::Error::other("the udp mask room is gone"));
        };
        let (found, from) = read(&mut room[..needed])?;
        if self.rejects(from) {
            return Err(std::io::Error::from(std::io::ErrorKind::WouldBlock));
        }
        let Some(plain) = self.mask.decode_in_place(&mut room[..found]) else {
            return Err(std::io::Error::from(std::io::ErrorKind::WouldBlock));
        };
        let out = buf
            .get_mut(..plain.len())
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
        out.copy_from_slice(plain);
        Ok((plain.len(), from))
    }
}

#[cfg(test)]
type RebindPause = std::sync::Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>;

#[cfg(test)]
thread_local! {
    static REBIND_PAUSE: std::cell::RefCell<Option<RebindPause>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
thread_local! {
    static REBIND_RETRY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
pub(crate) fn retry_next_rebind() {
    REBIND_RETRY.with(|retry| retry.set(true));
}

#[cfg(test)]
fn take_rebind_retry() -> bool {
    REBIND_RETRY.with(std::cell::Cell::take)
}

#[cfg(test)]
fn pause_rebind_after_arm() {
    REBIND_PAUSE.with(|slot| {
        let pause = slot.borrow().as_ref().cloned();
        if let Some(pause) = pause {
            let (lock, cvar) = &*pause;
            let mut paused = lock.lock().expect("rebind pause");
            *paused = true;
            cvar.notify_all();
            while *paused {
                paused = cvar.wait(paused).expect("rebind pause");
            }
        }
    });
}

/// One datagram socket: a relay or an obfuscation below changes no handshake, frame or stream above, so the hops live here.
pub(crate) struct Datagram {
    sock: UdpSocket,
    relay: Option<Relay>,
    obfs: Option<Mask>,
    /// The `finalmask.udp` chain, above every other layer, encoded on send and
    /// decoded where the wire bytes landed on receive.
    udp_mask: Option<Arc<UdpMask>>,
    /// Whether the platform may coalesce a burst into one GSO write.
    gso: bool,
    /// Whether this lane's reader splits a coalesced burst: a kernel that hands back one read per
    /// `recv_batch` slot must not coalesce under a reader that takes one datagram per read.
    gro: bool,
    /// The destination a `dialerProxy` shim answers for: the socket is connected
    /// to the shim, so sends ignore their target and reads are relabelled.
    proxy_peer: Option<SocketAddr>,
    /// The shim's stop flag; dropping the lane wakes its loops.
    proxy_stop: Option<Arc<AtomicBool>>,
    /// The `sockopt` this lane was dialled under, so a route move re-probes and
    /// rebinds under the same mark or device.
    options: Option<Arc<crate::sockopt::SocketOptions>>,
    /// The source the flow named, not the one the kernel picked: a route move must
    /// not replace an explicit bind with a default source.
    fixed_source: Option<SocketAddr>,
    /// A hopped client dial: the server port moves on a schedule and the socket
    /// with it, so a UDP flow keeps ending and a new one starting to a filter.
    /// Shared behind an `Arc` so a writer clone and a reader clone move together.
    hop: Option<Arc<Hopper>>,
    /// A `obfs: gecko` client dial: long-header packets are fragmented and padded on
    /// the way out and reassembled on the way in, masking still salamander's. Shared
    /// behind an `Arc` so the reassembly table and message counter are one owner.
    gecko: Option<Arc<Gecko>>,
    /// The read wait this file description carries, shared behind an `Arc` because
    /// `SO_RCVTIMEO` belongs to the socket and not the handle: a wait remembered per
    /// holder lets the next read by another holder skip an arm the first one undid.
    armed: Arc<Mutex<Arm>>,
    /// The datagrams a full peer queue refused, retried before the next sweep.
    /// Shared behind an `Arc` because a clone describes the same file description
    /// and the same peer, and a datagram one clone holds must be retried by both.
    held: Arc<Held>,
    /// The socket a network change moved this lane to, and the flag a send reads
    /// before it pays the lock: a lane that never roams keeps the direct descriptor.
    moved: Arc<AtomicBool>,
    rebound: Arc<Mutex<Option<Arc<UdpSocket>>>>,
    /// The source the kernel picked when this lane dialled, kept for a wildcard
    /// socket so a later route event compares against that source rather than the
    /// unspecified address the socket was bound to.
    source: Arc<Mutex<Option<SocketAddr>>>,
}

impl Drop for Datagram {
    fn drop(&mut self) {
        if let Some(stop) = self.proxy_stop.as_ref() {
            stop.store(true, Ordering::Relaxed);
        }
    }
}

/// The datagrams the kernel refused that a later sweep retries, in the order quiche
/// wrote them: a QUIC DATAGRAM frame is never retransmitted, so a dropped write is an
/// inner TCP hole only a retransmit timer repairs. `holding` gates the lock, so the
/// path that never refuses pays one atomic load.
#[derive(Default)]
struct Held {
    queue: Mutex<VecDeque<(Vec<u8>, SocketAddr)>>,
    holding: AtomicBool,
}

/// The most datagrams one lane holds for a peer that is not reading: the queue is
/// drained by the next sweep, so a peer this far behind is not coming back.
const HELD_LIMIT: usize = 256;

/// The out-of-buffer code is a Winsock error on Windows, not the C runtime's `ENOBUFS`.
#[cfg(not(windows))]
const NO_BUFFER: i32 = libc::ENOBUFS;
#[cfg(windows)]
const NO_BUFFER: i32 = 10055;

/// A write the kernel refused for a reason that clears: a non-blocking socket with a
/// full path, or a full queue on the far side. Any other error is the path ending.
fn refused(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::WouldBlock
            | std::io::ErrorKind::Interrupted
            | std::io::ErrorKind::TimedOut
    ) || error.raw_os_error() == Some(NO_BUFFER)
}

/// One datagram send that cannot wait in the kernel: a relay lane parks on a full send buffer
/// instead of holding the connection lock its other streams need.
fn sendto_ready(sock: &UdpSocket, buf: &[u8], to: SocketAddr) -> std::io::Result<usize> {
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd as _;
        let (storage, name_len) = crate::proxy::sockaddr_of(to);
        let fd = sock.as_raw_fd();
        let sent = sendto_flags(fd, buf, &storage, name_len);
        if sent < 0 {
            let error = std::io::Error::last_os_error();
            // A socket the flow already connected refuses `sendto` on BSD; its one destination is `send`.
            if error.raw_os_error() == Some(libc::EISCONN) {
                let sent = send_flags(fd, buf);
                return if sent < 0 {
                    Err(std::io::Error::last_os_error())
                } else {
                    Ok(sent as usize)
                };
            }
            Err(error)
        } else {
            Ok(sent as usize)
        }
    }
    #[cfg(not(unix))]
    {
        sock.send_to(buf, to)
    }
}

/// One connected send with the same per-call decision, for a lane a proxy shim owns.
fn send_ready(sock: &UdpSocket, buf: &[u8]) -> std::io::Result<usize> {
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd as _;
        let fd = sock.as_raw_fd();
        let sent = send_flags(fd, buf);
        if sent < 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(sent as usize)
        }
    }
    #[cfg(not(unix))]
    {
        sock.send(buf)
    }
}

#[cfg(unix)]
fn sendto_flags(
    fd: std::os::fd::RawFd,
    buf: &[u8],
    storage: &libc::sockaddr_storage,
    name_len: libc::socklen_t,
) -> isize {
    let name = std::ptr::from_ref(storage).cast();
    #[cfg(target_os = "linux")]
    {
        unsafe {
            libc::sendto(
                fd,
                buf.as_ptr().cast(),
                buf.len(),
                libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
                name,
                name_len,
            )
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        // No per-call flag here: the lane's one-millisecond write timeout bounds a full buffer.
        unsafe { libc::sendto(fd, buf.as_ptr().cast(), buf.len(), 0, name, name_len) }
    }
}

#[cfg(unix)]
fn send_flags(fd: std::os::fd::RawFd, buf: &[u8]) -> isize {
    #[cfg(target_os = "linux")]
    {
        unsafe {
            libc::send(
                fd,
                buf.as_ptr().cast(),
                buf.len(),
                libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
            )
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        unsafe { libc::send(fd, buf.as_ptr().cast(), buf.len(), 0) }
    }
}

/// Where datagrams go. The association's control connection is held, never read: dropping it ends it.
#[derive(Clone)]
struct Relay {
    via: SocketAddr,
    _control: Arc<Connection>,
}

/// The most one datagram costs in headers: two reserved bytes, one flag byte, the longest address and the port.
const RELAY_HEADER: usize = 22;

/// One obfuscated datagram is a salt ahead of the QUIC packet it masks, so the wire frame is the widest salt wider than the largest plain datagram.
const SALAMANDER_SALT: usize = ferrox_core::hysteria_v1::XPLUS_SALT;

/// The widest frame a masked lane reads: the largest datagram plus the salt in front of it. A receive room this wide unmasks where the wire bytes landed; a narrower one reads into a scratch a salt wider and copies the plaintext back.
pub(crate) const RECV_ROOM: usize = WIRE_DATAGRAM + SALAMANDER_SALT;

/// Read one datagram and unmask it where it landed when the caller's room holds the salt too, so no second buffer carries the plaintext.
fn masked_read(
    read: impl FnOnce(&mut [u8]) -> std::io::Result<(usize, SocketAddr)>,
    buf: &mut [u8],
    obfs: &Mask,
) -> std::io::Result<(usize, SocketAddr)> {
    if let Some(room) = buf.get_mut(..RECV_ROOM) {
        let (found, from) = read(room)?;
        return obfs
            .deobfuscate_in_place(&mut room[..found])
            .map(|plain| (plain, from))
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::InvalidData));
    }
    let mut room = Unfilled::<RECV_ROOM>::new();
    let (found, from) = read(room.as_mut())?;
    let plain = obfs
        .deobfuscate_in_place(&mut room.as_mut()[..found])
        .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::InvalidData))?;
    let out = buf
        .get_mut(..plain)
        .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
    out.copy_from_slice(&room.as_mut()[..plain]);
    Ok((plain, from))
}

/// How long a socket the schedule just left stays readable, so a reply still in
/// flight on the old flow is not lost the instant the port moves. The reference
/// lingers the same ten seconds; a datagram that misses both windows is a real loss.
const HOP_LINGER: u64 = 10_000;

/// How many sockets a move may leave readable behind itself. A gecko reply splits
/// into at most eight datagrams and reading each one can move the schedule again, so
/// sixteen outlives every fragment of one reply while a zero stay stays bounded.
const HOP_LINGER_SOCKETS: usize = 16;

/// The moving part of a hopped dial: the socket the current stay reads and writes
/// through, the server port it is aimed at, when the stay ends, and — until their
/// linger expires — the sockets earlier stays left, still read for their replies. A
/// reply may split across datagrams, and each read of one moves the schedule, so one
/// previous socket is not enough to drain it.
struct HopState {
    current: Arc<UdpSocket>,
    ip: IpAddr,
    port: u16,
    until: Instant,
    linger: Vec<(Arc<UdpSocket>, Instant)>,
}

/// A client datagram socket that moves its server destination port among `ports`
/// every `interval_ms`, binding a fresh local socket on each move so a filter sees a
/// new flow rather than one long-lived one. Only the server's own port moves: a
/// datagram addressed elsewhere passes through on the same flow. A reply from any
/// hopped port is turned back to the nominal `server` port so QUIC above, which
/// named the connection by one peer, keeps accepting it. The rotation and the stay
/// come from the core's pure `pick_next`/`stay_ms`, fed one rng roll each, so nothing
/// here is left to prove by reading.
pub(crate) struct Hopper {
    server: SocketAddr,
    ports: Vec<u16>,
    ips: Vec<ferrox_core::kcp::IpPrefix>,
    local: bool,
    remote: bool,
    interval_ms: (u64, u64),
    bind: &'static str,
    /// The dial's resolved source and socket options, re-applied on every rotation rebind so a moved flow egresses where the outbound says.
    settings: Mutex<(
        Option<SocketAddr>,
        Option<Arc<crate::sockopt::SocketOptions>>,
    )>,
    /// The socket the dial opened with, kept so a poisoned schedule lock — unreachable
    /// while the guarded sections panic-free — can still carry a fixed flow.
    anchor: Arc<UdpSocket>,
    timeout: Mutex<Option<Duration>>,
    state: Mutex<HopState>,
}

/// One 64-bit draw folded into the core's pure pick and stay. A failure yields 0,
/// which still names a valid port and stay, so the hop degrades to a fixed schedule
/// rather than failing the dial outright.
fn entropy() -> u64 {
    let mut bytes = [0u8; 8];
    crate::entropy::fill(&mut bytes).map_or(0, |()| u64::from_le_bytes(bytes))
}

impl Hopper {
    /// Begin a plan from `first`, the socket the dial opened to the nominal port: its
    /// clone is the first current socket, so a handshake named for `server` can finish
    /// before the schedule ever moves. The port and stay are drawn up front.
    fn open(
        server: SocketAddr,
        mut ports: Vec<u16>,
        interval_ms: (u64, u64),
        bind: &'static str,
        first: &UdpSocket,
        settings: (
            Option<SocketAddr>,
            Option<Arc<crate::sockopt::SocketOptions>>,
        ),
    ) -> std::io::Result<Self> {
        ports.sort_unstable();
        ports.dedup();
        let anchor = Arc::new(first.try_clone()?);
        let current = Arc::clone(&anchor);
        let port = ferrox_core::hysteria::pick_next(&ports, server.port(), entropy() as usize);
        let until = Instant::now()
            + Duration::from_millis(ferrox_core::hysteria::stay_ms(interval_ms, entropy()));
        let captured = crate::proxy::flow_bind_settings();
        let source = settings.0.or(captured.0);
        let sockopts = settings.1.or(captured.1);
        Ok(Self {
            server,
            ports,
            ips: Vec::new(),
            local: true,
            remote: true,
            interval_ms,
            bind,
            settings: Mutex::new((source, sockopts)),
            timeout: Mutex::new(None),
            anchor,
            state: Mutex::new(HopState {
                current,
                ip: server.ip(),
                port,
                until,
                linger: Vec::new(),
            }),
        })
    }

    /// A `udphop` plan: the modes choose whether a move binds a fresh local
    /// socket, picks a new destination, or both. `first` is the socket the
    /// dial opened, kept as the anchor and the first flow.
    pub(crate) fn from_spec(
        server: SocketAddr,
        spec: &ferrox_core::kcp::HopSpec,
        first: &UdpSocket,
        settings: (
            Option<SocketAddr>,
            Option<Arc<crate::sockopt::SocketOptions>>,
        ),
    ) -> std::io::Result<Self> {
        let mut ports = spec.remote_ports.clone();
        if ports.is_empty() {
            ports.push(server.port());
        }
        ports.sort_unstable();
        ports.dedup();
        let anchor = Arc::new(first.try_clone()?);
        let mut current = Arc::clone(&anchor);
        let ip = if (spec.remote || spec.remote_once) && !spec.remote_ips.is_empty() {
            let index = entropy() as usize % spec.remote_ips.len();
            spec.remote_ips[index].pick(entropy())
        } else {
            server.ip()
        };
        let port = if (spec.remote || spec.remote_once) && !spec.remote_ports.is_empty() {
            spec.remote_ports[entropy() as usize % spec.remote_ports.len()]
        } else {
            server.port()
        };
        let captured = crate::proxy::flow_bind_settings();
        let source = settings.0.or(captured.0);
        let sockopts = settings.1.or(captured.1);
        if first
            .local_addr()
            .is_ok_and(|local| local.is_ipv6() != ip.is_ipv6())
            && let Some(sock) =
                Self::bind_hopped((source, sockopts.clone()), SocketAddr::new(ip, port))
        {
            current = Arc::new(sock);
        }
        let until = Instant::now()
            + Duration::from_millis(ferrox_core::hysteria::stay_ms(spec.interval, entropy()));
        Ok(Self {
            server,
            ports,
            ips: spec.remote_ips.clone(),
            local: spec.local,
            remote: spec.remote,
            interval_ms: spec.interval,
            bind: if server.is_ipv6() {
                "[::]:0"
            } else {
                "0.0.0.0:0"
            },
            settings: Mutex::new((source, sockopts)),
            timeout: Mutex::new(None),
            anchor,
            state: Mutex::new(HopState {
                current,
                ip,
                port,
                until,
                linger: Vec::new(),
            }),
        })
    }

    /// Bind a rotated socket egressing per the dial's captured source and options; a dialer-proxy option or a source of the other family refuses (no plain fallback may widen the egress).
    fn bind_hopped(
        settings: (
            Option<SocketAddr>,
            Option<Arc<crate::sockopt::SocketOptions>>,
        ),
        dest: SocketAddr,
    ) -> Option<UdpSocket> {
        use socket2::{Domain, Protocol, SockAddr, Socket, Type};
        let (source, sockopts) = settings;
        if sockopts
            .as_ref()
            .is_some_and(|options| options.dialer_proxy().is_some())
        {
            return None;
        }
        if source.is_some_and(|source| source.is_ipv6() != dest.is_ipv6()) {
            return None;
        }
        let domain = if dest.is_ipv6() {
            Domain::IPV6
        } else {
            Domain::IPV4
        };
        let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP)).ok()?;
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        let _routes = crate::tun_route::route_read();
        if let Some(options) = &sockopts {
            options.apply_to_datagram(&socket, dest).ok()?;
            crate::sockopt::apply_underlay(Some(options.as_ref()), &socket, dest, false).ok()?;
        }
        let mut bind = source.unwrap_or_else(|| {
            SocketAddr::new(
                if dest.is_ipv6() {
                    IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)
                } else {
                    IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)
                },
                0,
            )
        });
        bind.set_port(0);
        socket.bind(&SockAddr::from(bind)).ok()?;
        Some(UdpSocket::from(socket))
    }

    fn set_source(&self, source: Option<SocketAddr>) {
        if let Ok(mut settings) = self.settings.lock() {
            settings.0 = source;
        }
    }

    fn set_options(&self, options: Option<Arc<crate::sockopt::SocketOptions>>) {
        if let Ok(mut settings) = self.settings.lock() {
            settings.1 = options;
        }
    }

    /// Stamp the dial's current read timeout onto a freshly bound socket, so a
    /// timeout set before a rotation still bites the socket bound in between.
    fn apply_timeout(&self, sock: &UdpSocket) {
        if let Ok(timeout) = self.timeout.lock() {
            let _ = sock.set_read_timeout(*timeout);
        }
    }

    /// The socket and server port for now, moving the schedule first when the current
    /// stay has run out: a fresh socket is bound and the old one kept until its linger
    /// expires, a new port picked and a new stay armed. A bind failure keeps the
    /// current socket rather than stalling the flow, but still repicks and re-arms so
    /// the next attempt moves on. Called on both send and receive, so one clock drives
    /// the whole connection.
    fn current(&self) -> (Arc<UdpSocket>, SocketAddr) {
        let Ok(mut state) = self.state.lock() else {
            return (Arc::clone(&self.anchor), self.server);
        };
        let now = Instant::now();
        if now >= state.until {
            let mut ip = state.ip;
            let mut port = state.port;
            if self.remote {
                if !self.ips.is_empty() {
                    let index = entropy() as usize % self.ips.len();
                    ip = self.ips[index].pick(entropy());
                }
                if !self.ports.is_empty() {
                    port = ferrox_core::hysteria::pick_next(
                        &self.ports,
                        state.port,
                        entropy() as usize,
                    );
                }
            }
            let stay =
                Duration::from_millis(ferrox_core::hysteria::stay_ms(self.interval_ms, entropy()));
            let bind = if self.ips.is_empty() {
                self.bind
            } else if ip.is_ipv6() {
                "[::]:0"
            } else {
                "0.0.0.0:0"
            };
            let rebind = self.local
                || state
                    .current
                    .local_addr()
                    .is_ok_and(|local| local.is_ipv6() != ip.is_ipv6());
            let (source, sockopts) = self
                .settings
                .lock()
                .map_or((None, None), |settings| (settings.0, settings.1.clone()));
            let settings_captured = source.is_some() || sockopts.is_some();
            let rebound = if rebind {
                Self::bind_hopped((source, sockopts.clone()), SocketAddr::new(ip, port)).or_else(
                    || {
                        (!settings_captured)
                            .then(|| bind_datagram_plain(bind).ok())
                            .flatten()
                    },
                )
            } else {
                None
            };
            let moved = !rebind || rebound.is_some();
            if rebind && let Some(sock) = rebound {
                self.apply_timeout(&sock);
                let linger = now + Duration::from_millis(HOP_LINGER);
                let left = std::mem::replace(&mut state.current, Arc::new(sock));
                let _ = left.set_nonblocking(true);
                state.linger.retain(|(_, until)| *until > now);
                if state.linger.len() >= HOP_LINGER_SOCKETS {
                    state.linger.remove(0);
                }
                state.linger.push((left, linger));
            }
            if moved {
                state.ip = ip;
                state.port = port;
                state.until = now + stay;
            } else {
                // The rebind failed (pinned source family mismatch, dialer-proxy refusal): keep aiming at the socket we still hold and retry the move shortly instead of advertising the new destination over the old socket for a whole stay.
                state.until = now + Duration::from_millis(250);
            }
        }
        (
            Arc::clone(&state.current),
            SocketAddr::new(state.ip, state.port),
        )
    }

    /// The socket and destination for a datagram aimed at `to`: only the server's own
    /// address moves, so a datagram to any other target keeps its address and the flow.
    fn egress(&self, to: SocketAddr) -> (Arc<UdpSocket>, SocketAddr) {
        let (sock, dest) = self.current();
        if to != self.server {
            return (sock, to);
        }
        (sock, dest)
    }

    /// Write one datagram on the current flow, salting it first when obfuscated. Only
    /// the server's own datagram has its port rewritten; anything else is passed on.
    fn send(&self, buf: &[u8], to: SocketAddr, obfs: Option<&Mask>) -> std::io::Result<usize> {
        let (sock, dest) = self.egress(to);
        let Some(obfs) = obfs else {
            return sendto_ready(&sock, buf, dest);
        };
        let mut wire = Unfilled::<{ MAX_DATAGRAM + SALAMANDER_SALT }>::new();
        let sealed = obfs
            .seal_into(buf, wire.as_mut())
            .ok_or(std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
        sendto_ready(&sock, &wire.as_mut()[..sealed], dest)
    }

    /// Read one datagram, advancing the schedule first so a reader sees the same
    /// rotation a writer would and the sockets just left still linger. The current
    /// flow is tried, then every socket a move left behind, newest first, until one
    /// answers; a hopped reply source is turned back to the nominal server port. The
    /// lingering sockets are read non-blocking, so a dry sweep costs no wait and only
    /// the current flow is waited on, once. Its dry read is the same `WouldBlock` a
    /// plain socket returns, so the drive loop keeps its no-packet path.
    fn recv(&self, buf: &mut [u8], obfs: Option<&Mask>) -> std::io::Result<(usize, SocketAddr)> {
        let (current, _) = self.current();
        if let Some((found, mut from)) = Self::try_read(&current, buf, obfs)? {
            self.nominal_source(&mut from);
            return Ok((found, from));
        }
        let Ok(mut state) = self.state.lock() else {
            return Err(std::io::Error::from(std::io::ErrorKind::WouldBlock));
        };
        let now = Instant::now();
        state.linger.retain(|(_, until)| *until > now);
        for index in (0..state.linger.len()).rev() {
            if let Some((found, mut from)) = Self::try_read(&state.linger[index].0, buf, obfs)? {
                self.nominal_source(&mut from);
                return Ok((found, from));
            }
        }
        Err(std::io::Error::from(std::io::ErrorKind::WouldBlock))
    }

    /// One datagram already waiting on `sock`, or `None` when it has none.
    fn try_read(
        sock: &UdpSocket,
        buf: &mut [u8],
        obfs: Option<&Mask>,
    ) -> std::io::Result<Option<(usize, SocketAddr)>> {
        match Self::read_into(sock, buf, obfs) {
            Ok(read) => Ok(Some(read)),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                Ok(None)
            }
            Err(e) => Err(e),
        }
    }

    /// A reply from any hopped port names the nominal server port, the address QUIC above dialed.
    fn nominal_source(&self, from: &mut SocketAddr) {
        let known = if self.ips.is_empty() {
            from.ip() == self.server.ip()
        } else {
            self.ips.iter().any(|prefix| prefix.contains(from.ip()))
        };
        if known && ferrox_core::hysteria::is_hop_port(&self.ports, self.server.port(), from.port())
        {
            from.set_ip(self.server.ip());
            from.set_port(self.server.port());
        }
    }

    /// Read one datagram off `sock`, unmasking it into the caller's buffer when the
    /// lane is obfuscated.
    fn read_into(
        sock: &UdpSocket,
        buf: &mut [u8],
        obfs: Option<&Mask>,
    ) -> std::io::Result<(usize, SocketAddr)> {
        let Some(obfs) = obfs else {
            return sock.recv_from(buf);
        };
        masked_read(|room| sock.recv_from(room), buf, obfs)
    }

    /// The current flow's address, read without moving the schedule.
    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        let Ok(state) = self.state.lock() else {
            return self.anchor.local_addr();
        };
        state.current.local_addr()
    }

    /// Record the timeout for sockets bound by later moves, and stamp it on the one
    /// reads will use now.
    fn set_read_timeout(&self, timeout: Option<Duration>) -> std::io::Result<()> {
        if let Ok(mut applied) = self.timeout.lock() {
            *applied = timeout;
        }
        let Ok(state) = self.state.lock() else {
            return Ok(());
        };
        state.current.set_read_timeout(timeout)
    }
}

/// How long one half-reassembled gecko message may sit before a reader drops it, and
/// how many the socket will hold in total and per source. The reference gives these
/// the same numbers; a message that outlives its ttl is a real loss, not a leak.
const GECKO_TTL: Duration = Duration::from_secs(8);
const GECKO_MAX_MESSAGES: usize = 4096;
const GECKO_MAX_PER_SOURCE: usize = 8;
/// The largest frame the `obfs: gecko` window sizes against, so the stack scratch a
/// fragment is built in is big enough for any padded frame the plan can ask for.
const GECKO_BUFFER: usize = ferrox_core::hysteria::Gecko::MAX_BUFFER as usize;

/// The fragments a refused gecko write still owes, so a retry resumes the same message id
/// and chunk sequence instead of starting a second partial message.
struct FragmentState {
    msg_id: u8,
    total: usize,
    next: usize,
    /// When the first chunk left, so a pause past the reassembly ttl restarts under a new id.
    started: Instant,
    /// The bytes the first attempt framed, so a retry finishes those chunks rather than a re-encoding.
    buf: Vec<u8>,
    /// The caller's plaintext before any mask, so a re-encoded retry still names the same message.
    key: Vec<u8>,
    to: SocketAddr,
}

/// One message mid-reassembly: its chunk count, the offsets of the payloads landed so
/// far indexed by chunk into the one arena, and when it expires.
struct GeckoMessage {
    slots: Vec<Option<(usize, usize)>>,
    arena: Vec<u8>,
    total: usize,
    received: usize,
    until: Instant,
}

/// The messages mid-reassembly under one lock, and the earliest instant any of them can
/// expire: a reader compares that instant instead of walking every partial message on a
/// datagram that lands on an unexpired table.
#[derive(Default)]
struct Reassembly {
    messages: HashMap<(IpAddr, u16, u8), GeckoMessage>,
    per_source: HashMap<IpAddr, usize>,
    spare: Vec<GeckoMessage>,
    next_expiry: Option<Instant>,
    #[cfg(test)]
    walked: usize,
    #[cfg(test)]
    copies: usize,
}

impl Reassembly {
    fn sweep(&mut self, now: Instant) {
        if self.next_expiry.is_some_and(|at| at > now) {
            return;
        }
        #[cfg(test)]
        let mut walked = 0usize;
        let per_source = &mut self.per_source;
        self.messages.retain(|key, message| {
            #[cfg(test)]
            {
                walked += 1;
            }
            if message.until > now {
                return true;
            }
            let empty = match per_source.get_mut(&key.0) {
                Some(count) => {
                    *count = count.saturating_sub(1);
                    *count == 0
                }
                None => false,
            };
            if empty {
                per_source.remove(&key.0);
            }
            false
        });
        self.next_expiry = self.messages.values().map(|message| message.until).min();
        #[cfg(test)]
        {
            self.walked += walked;
        }
    }

    /// Whether one source may open another partial message under the per-source cap,
    /// read from the count kept beside the table rather than walked out of its keys.
    fn source_has_room(&self, source: IpAddr) -> bool {
        self.per_source.get(&source).copied().unwrap_or(0) < GECKO_MAX_PER_SOURCE
    }
}

/// A `obfs: gecko` datagram socket: salamander-masks every datagram, and on a QUIC
/// long-header write splits it into `2..=8` padded frames sent as separate datagrams,
/// reassembling them on read keyed by `(peer, message id)`. A short-header packet is
/// masked whole and passes through, so only the handshake Initial is fragmented — the
/// stream and datagram lanes above see one packet in, one packet out, exactly as an
/// unobfuscated dial. The chunk count, pad length and message id are drawn here from
/// the core's pure `gecko_pad_len`/`gecko_chunk_range`, so the frame bytes stay a
/// bit-tested construction while only the randomisation lives beside the socket.
/// Expiry is swept lazily on the reader rather than by a background timer thread.
pub(crate) struct Gecko {
    sock: UdpSocket,
    hop: Option<Arc<Hopper>>,
    obfs: ferrox_core::hysteria::Salamander,
    min: usize,
    max: usize,
    msg: AtomicU64,
    fragment: Mutex<Option<FragmentState>>,
    reassembly: Mutex<Reassembly>,
}

/// Entropy-seeded start for the 1-byte fragment message id: two clients behind one NAT must not both begin at 0 and collide deterministically inside the reassembly TTL.
fn gecko_seed() -> u64 {
    let mut bytes = [0u8; 8];
    crate::entropy::fill(&mut bytes).map_or(0, |()| u64::from_le_bytes(bytes))
}

/// The next fragment message id from a Gecko's counter: the counter steps by the golden gamma and the id is the murmur-finalized top byte, so two seeds that agree in their low byte (the old sequential ids' lockstep collision: a guaranteed 256-message colliding run behind one NAT) decorrelate immediately and any remaining collision is a transient 1-in-256, not a run.
fn gecko_msg_id(counter: &std::sync::atomic::AtomicU64) -> u8 {
    let z = counter.fetch_add(0x9E37_79B9_7F4A_7C15, Ordering::Relaxed);
    let mut x = z ^ z.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x ^= x >> 33;
    x = x.wrapping_mul(0xFF51_AFD7_ED55_8CCD);
    x ^= x >> 33;
    (x >> 56) as u8
}

impl Gecko {
    fn new(
        sock: UdpSocket,
        obfs: ferrox_core::hysteria::Salamander,
        window: ferrox_core::hysteria::Gecko,
    ) -> Self {
        Self {
            sock,
            hop: None,
            obfs,
            min: usize::from(window.min_pkt),
            max: usize::from(window.max_pkt),
            msg: AtomicU64::new(gecko_seed()),
            fragment: Mutex::new(None),
            reassembly: Mutex::new(Reassembly::default()),
        }
    }

    /// A gecko lane whose every frame leaves through the hop's current socket, so port-hopping and the fragmenting mask ride one dial.
    fn hopped(
        obfs: ferrox_core::hysteria::Salamander,
        window: ferrox_core::hysteria::Gecko,
        hop: Arc<Hopper>,
    ) -> std::io::Result<Self> {
        Ok(Self {
            sock: hop.anchor.try_clone()?,
            hop: Some(hop),
            obfs,
            min: usize::from(window.min_pkt),
            max: usize::from(window.max_pkt),
            msg: AtomicU64::new(gecko_seed()),
            fragment: Mutex::new(None),
            reassembly: Mutex::new(Reassembly::default()),
        })
    }

    /// Write one wire datagram through the hop when this lane has one, else straight out of the socket it was built on.
    fn send_wire(&self, buf: &[u8], to: SocketAddr) -> std::io::Result<usize> {
        match self.hop.as_ref() {
            Some(hop) => hop.send(buf, to, None),
            None => sendto_ready(&self.sock, buf, to),
        }
    }

    /// Read one wire datagram from the hop's current (and lingering) sockets, else from the fixed one.
    fn recv_wire(&self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
        match self.hop.as_ref() {
            Some(hop) => hop.recv(buf, None),
            None => self.sock.recv_from(buf),
        }
    }

    /// Seal one masked datagram and write it, returning the plain bytes consumed.
    fn send_masked(&self, buf: &[u8], to: SocketAddr) -> std::io::Result<usize> {
        let mut wire = Unfilled::<{ MAX_DATAGRAM + SALAMANDER_SALT }>::new();
        let sealed = self
            .obfs
            .seal_into(buf, wire.as_mut())
            .ok_or(invalid(std::io::ErrorKind::InvalidInput))?;
        self.send_wire(&wire.as_mut()[..sealed], to)
    }

    /// Split a long-header packet into `2..=8` chunks, each framed, padded to the
    /// window and masked as its own datagram. The message id is one draw for the whole
    /// packet; the chunk count and each pad are drawn per write.
    fn send_fragmented(&self, buf: &[u8], to: SocketAddr, key: &[u8]) -> std::io::Result<usize> {
        let mut fragment = self
            .fragment
            .lock()
            .map_err(|_| std::io::Error::other("gecko fragment lock poisoned"))?;
        let resume = fragment
            .as_ref()
            .filter(|state| {
                state.key == key && state.to == to && state.started.elapsed() < GECKO_TTL
            })
            .map(|state| (state.msg_id, state.total, state.next, state.buf.clone()));
        let (msg_id, total, start, source) = if let Some((msg_id, total, next, buf)) = resume {
            (msg_id, total, next, buf)
        } else {
            let total = ferrox_core::hysteria::GECKO_MIN_CHUNKS
                + (entropy()
                    % (ferrox_core::hysteria::GECKO_MAX_CHUNKS
                        - ferrox_core::hysteria::GECKO_MIN_CHUNKS
                        + 1) as u64) as usize;
            let msg_id = gecko_msg_id(&self.msg);
            *fragment = Some(FragmentState {
                msg_id,
                total,
                next: 0,
                started: Instant::now(),
                buf: buf.to_vec(),
                key: key.to_vec(),
                to,
            });
            (msg_id, total, 0, buf.to_vec())
        };
        let mut pad = [0u8; GECKO_BUFFER];
        let mut frame = Unfilled::<GECKO_BUFFER>::new();
        let mut wire = Unfilled::<{ GECKO_BUFFER + SALAMANDER_SALT }>::new();
        for idx in start..total {
            let (start, end) = ferrox_core::hysteria::gecko_chunk_range(source.len(), idx, total)
                .ok_or(invalid(std::io::ErrorKind::InvalidInput))?;
            let chunk = &source[start..end];
            let base = ferrox_core::hysteria::SALAMANDER_SALT
                + ferrox_core::hysteria::GECKO_HEADER
                + chunk.len();
            let pad_len = usize::from(ferrox_core::hysteria::gecko_pad_len(
                self.min,
                self.max,
                base,
                entropy(),
            ));
            if pad_len > 0 {
                // Padding is the point of the lane; a failed draw leaves zeros, which salamander still masks to noise.
                let _ = crate::entropy::fill(&mut pad[..pad_len]);
            }
            let written = ferrox_core::hysteria::encode_gecko_frame(
                ferrox_core::hysteria::GeckoFrame {
                    msg_id,
                    chunk_idx: idx as u8,
                    total_chunks: total as u8,
                    pad_len: pad_len as u16,
                },
                &pad[..pad_len],
                chunk,
                frame.as_mut(),
            )
            .ok_or(invalid(std::io::ErrorKind::InvalidInput))?;
            let sealed = self
                .obfs
                .seal_into(&frame.as_mut()[..written], wire.as_mut())
                .ok_or(invalid(std::io::ErrorKind::InvalidInput))?;
            match self.send_wire(&wire.as_mut()[..sealed], to) {
                Ok(0) => return Err(std::io::ErrorKind::WouldBlock.into()),
                Ok(_) => {
                    if let Some(state) = fragment.as_mut() {
                        state.next = idx + 1;
                    }
                }
                Err(error) => return Err(error),
            }
        }
        *fragment = None;
        Ok(buf.len())
    }

    fn send(&self, buf: &[u8], to: SocketAddr, key: &[u8]) -> std::io::Result<usize> {
        let resuming = self
            .fragment
            .lock()
            .ok()
            .and_then(|state| {
                state.as_ref().map(|state| {
                    state.key == key && state.to == to && state.started.elapsed() < GECKO_TTL
                })
            })
            .unwrap_or(false);
        if resuming
            || key
                .first()
                .is_some_and(|b| b & ferrox_core::hysteria::GECKO_FLAG != 0)
        {
            return self.send_fragmented(buf, to, key);
        }
        self.send_masked(buf, to)
    }

    /// Land one frame's payload and, once every chunk has arrived, write the whole message
    /// into the caller's buffer and return its length. A duplicate, an inconsistent count,
    /// an out-of-range index or a source or global cap already reached all drop the chunk
    /// rather than growing state.
    fn accept(
        &self,
        from: SocketAddr,
        frame: ferrox_core::hysteria::GeckoFrame,
        payload: &[u8],
        out: &mut [u8],
    ) -> std::io::Result<Option<usize>> {
        let total = usize::from(frame.total_chunks);
        let index = usize::from(frame.chunk_idx);
        // Keyed by address only: a hopped sender arrives from several source ports mid-message, and the receiver cannot tell a hopping sender from two fixed clients behind one NAT — the entropy-seeded message id is what separates those clients (see `gecko_seed`).
        let key = (from.ip(), 0, frame.msg_id);
        let now = Instant::now();
        let Ok(mut table) = self.reassembly.lock() else {
            return Ok(None);
        };
        table.sweep(now);
        if !table.messages.contains_key(&key) {
            if table.messages.len() >= GECKO_MAX_MESSAGES {
                return Ok(None);
            }
            if !table.source_has_room(key.0) {
                return Ok(None);
            }
            let until = now + GECKO_TTL;
            table.next_expiry = Some(table.next_expiry.map_or(until, |at| at.min(until)));
            // A message a reader just handed over comes back with its slots and arena intact, so a steady reassembly grows neither.
            let mut message = table.spare.pop().unwrap_or(GeckoMessage {
                slots: Vec::new(),
                arena: Vec::new(),
                total: 0,
                received: 0,
                until,
            });
            message.slots.clear();
            message
                .slots
                .reserve(ferrox_core::hysteria::GECKO_MAX_CHUNKS);
            message.slots.resize(total, None);
            message.arena.clear();
            message.total = total;
            message.received = 0;
            message.until = until;
            table.messages.insert(key, message);
            *table.per_source.entry(key.0).or_insert(0) += 1;
        }
        let complete = {
            let Some(message) = table.messages.get_mut(&key) else {
                return Ok(None);
            };
            if message.total != total || index >= total || message.slots[index].is_some() {
                return Ok(None);
            }
            let at = message.arena.len();
            message.arena.extend_from_slice(payload);
            message.slots[index] = Some((at, payload.len()));
            message.received += 1;
            message.received == total
        };
        if !complete {
            return Ok(None);
        }
        let Some(mut message) = table.messages.remove(&key) else {
            return Ok(None);
        };
        let empty = match table.per_source.get_mut(&key.0) {
            Some(count) => {
                *count = count.saturating_sub(1);
                *count == 0
            }
            None => false,
        };
        if empty {
            table.per_source.remove(&key.0);
        }
        let len = message.arena.len();
        let Some(out) = out.get_mut(..len) else {
            return Err(invalid(std::io::ErrorKind::InvalidInput));
        };
        let mut next = 0usize;
        // Chunks that arrived in index order already sit in that order, so the arena is the message and one copy hands it over; an out-of-order arrival walks the slots instead.
        let ordered = message.slots.iter().all(|slot| match *slot {
            Some((at, n)) if at == next => {
                next += n;
                true
            }
            _ => false,
        });
        if ordered {
            out.copy_from_slice(&message.arena);
        } else {
            let mut written = 0usize;
            for &(from, n) in message.slots.iter().flatten() {
                out[written..written + n].copy_from_slice(&message.arena[from..from + n]);
                written += n;
            }
        }
        #[cfg(test)]
        {
            table.copies += 2 * len;
        }
        message.slots.clear();
        message.arena.clear();
        if table.spare.len() < GECKO_MAX_MESSAGES {
            table.spare.push(message);
        }
        Ok(Some(len))
    }

    /// Read frames until a whole message assembles or the socket runs dry, so one call
    /// consumes every datagram currently waiting — the reference reader's shape. A
    /// short-header packet is handed straight up; an empty socket is the same
    /// `WouldBlock` a plain read gives, so the drive loop keeps its no-packet path.
    fn recv(&self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
        loop {
            let mut wire = Unfilled::<{ GECKO_BUFFER + SALAMANDER_SALT }>::new();
            let (found, from) = match self.recv_wire(wire.as_mut()) {
                Ok(read) => read,
                Err(err)
                    if matches!(
                        err.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    return Err(std::io::Error::from(std::io::ErrorKind::WouldBlock));
                }
                Err(err) => return Err(err),
            };
            let Some(plain) = self
                .obfs
                .deobfuscate_in_place(&mut wire.as_mut()[..found])
                .map(|len| &wire.as_mut()[..len])
            else {
                return Err(invalid(std::io::ErrorKind::InvalidData));
            };
            if plain
                .first()
                .is_none_or(|b| b & ferrox_core::hysteria::GECKO_FLAG == 0)
            {
                let Some(out) = buf.get_mut(..plain.len()) else {
                    return Err(invalid(std::io::ErrorKind::InvalidInput));
                };
                out.copy_from_slice(plain);
                return Ok((plain.len(), from));
            }
            let Some((frame, payload)) = ferrox_core::hysteria::decode_gecko_frame(plain) else {
                // A malformed frame is dropped, exactly as the reference reader does.
                continue;
            };
            match self.accept(from, frame, payload, buf) {
                Ok(Some(len)) => return Ok((len, from)),
                Ok(None) => {}
                Err(error) => return Err(error),
            }
        }
    }
}

/// An `io::Error` of the given kind, the shape the datagram lane already returns.
fn invalid(kind: std::io::ErrorKind) -> std::io::Error {
    std::io::Error::from(kind)
}

impl Datagram {
    pub(crate) fn plain(sock: UdpSocket) -> Self {
        Self {
            sock,
            relay: None,
            obfs: None,
            hop: None,
            gecko: None,
            armed: Arc::default(),
            held: Arc::default(),
            moved: Arc::default(),
            rebound: Arc::default(),
            source: Arc::default(),
            udp_mask: None,
            gso: true,
            gro: true,
            proxy_peer: None,
            proxy_stop: None,
            options: None,
            fixed_source: None,
        }
    }

    /// A socket whose every datagram passes a `finalmask.udp` chain, with the
    /// reference's source filters on the serving side. GRO stays off: a
    /// coalesced burst would be handed to the decoder as one frame.
    pub(crate) fn masked(
        sock: UdpSocket,
        mask: ferrox_core::kcp::Mask,
        filters: Vec<ferrox_core::finalmask::SourceFilter>,
        noise: Option<Arc<ferrox_core::kcp::NoiseStage>>,
    ) -> Self {
        clear_gro(&sock);
        Self {
            sock,
            relay: None,
            obfs: None,
            hop: None,
            gecko: None,
            armed: Arc::default(),
            held: Arc::default(),
            moved: Arc::default(),
            rebound: Arc::default(),
            source: Arc::default(),
            udp_mask: Some(Arc::new(UdpMask::new(mask, filters, noise))),
            gso: true,
            gro: false,
            proxy_peer: None,
            proxy_stop: None,
            options: None,
            fixed_source: None,
        }
    }

    /// A socket connected to a `dialerProxy` shim: every send reaches the shim,
    /// and every reply is relabelled as the peer the shim dialled.
    pub(crate) fn proxied(sock: UdpSocket, peer: SocketAddr, stop: Arc<AtomicBool>) -> Self {
        clear_gro(&sock);
        Self {
            sock,
            relay: None,
            obfs: None,
            hop: None,
            gecko: None,
            armed: Arc::default(),
            held: Arc::default(),
            moved: Arc::default(),
            rebound: Arc::default(),
            source: Arc::default(),
            udp_mask: None,
            gso: true,
            gro: false,
            proxy_peer: Some(peer),
            proxy_stop: Some(stop),
            options: None,
            fixed_source: None,
        }
    }

    /// Put a `finalmask.udp` chain above whatever layer this lane already has.
    pub(crate) fn with_udp_mask(
        mut self,
        mask: ferrox_core::kcp::Mask,
        filters: Vec<ferrox_core::finalmask::SourceFilter>,
        noise: Option<Arc<ferrox_core::kcp::NoiseStage>>,
    ) -> Self {
        clear_gro(&self.sock);
        self.udp_mask = Some(Arc::new(UdpMask::new(mask, filters, noise)));
        self
    }

    /// Put a `udphop` schedule above whatever layer this lane already has. The
    /// first socket is the first flow; a move binds a fresh one and keeps the
    /// old readable until its linger expires.
    pub(crate) fn with_udp_hop(
        mut self,
        spec: &ferrox_core::kcp::HopSpec,
        server: SocketAddr,
    ) -> std::io::Result<Self> {
        if spec.local || spec.remote || spec.remote_once {
            clear_gro(&self.sock);
            self.hop = Some(Arc::new(Hopper::from_spec(
                server,
                spec,
                &self.sock,
                (self.fixed_source, self.options.clone()),
            )?));
        }
        Ok(self)
    }

    /// Size both kernel queues for a burst the carrier already accepted.
    pub(crate) fn tune_buffers(&self, bytes: i32) {
        set_receive_buffer(&self.sock, bytes);
        #[cfg(any(unix, windows))]
        set_send_buffer(&self.sock, bytes);
    }

    /// Keep the lane's `sockopt` for a later route move, which re-probes the source and rebinds
    /// under the same mark or device.
    pub(crate) fn with_options(
        mut self,
        options: Option<Arc<crate::sockopt::SocketOptions>>,
    ) -> Self {
        if let Some(hop) = &self.hop {
            hop.set_options(options.clone());
        }
        self.options = options;
        self
    }

    /// Keep the flow's explicit source so a route move cannot replace it with a kernel default.
    pub(crate) fn with_source(mut self, source: Option<SocketAddr>) -> Self {
        if let Some(hop) = &self.hop {
            hop.set_source(source);
        }
        self.fixed_source = source;
        self
    }

    /// Whether the platform may coalesce a burst into one GSO write.
    #[cfg(target_os = "linux")]
    pub(crate) fn gso(&self) -> bool {
        self.gso
    }

    /// Stop coalescing writes when the config names `disableGSO`; a lane that no longer takes the
    /// batched read also stops GRO, so one wire datagram stays one read.
    pub(crate) fn with_gso(mut self, gso: bool) -> Self {
        if !gso {
            clear_gro(&self.sock);
        }
        self.gso = gso;
        self
    }

    /// Record the source the kernel picks for `peer` without binding it, for a
    /// lane whose wildcard socket must keep receiving the peer's replies.
    pub(crate) fn remember_source(&self, peer: SocketAddr) -> Option<SocketAddr> {
        let source = probe_source(peer, None)?;
        if let Ok(mut slot) = self.source.lock() {
            *slot = Some(source);
        }
        Some(source)
    }

    /// A socket whose every datagram is salamander-masked under `obfs`, the Hysteria v2 `obfs: salamander` lane.
    pub(crate) fn obfuscated(sock: UdpSocket, obfs: ferrox_core::hysteria::Salamander) -> Self {
        clear_gro(&sock);
        Self {
            sock,
            relay: None,
            obfs: Some(Mask::Salamander(obfs)),
            hop: None,
            gecko: None,
            armed: Arc::default(),
            held: Arc::default(),
            moved: Arc::default(),
            rebound: Arc::default(),
            source: Arc::default(),
            udp_mask: None,
            gso: true,
            gro: false,
            proxy_peer: None,
            proxy_stop: None,
            options: None,
            fixed_source: None,
        }
    }

    /// A socket whose every datagram is xplus-masked under `obfs`, the Hysteria v1 obfuscation.
    pub(crate) fn xplus(sock: UdpSocket, obfs: ferrox_core::hysteria_v1::XPlus) -> Self {
        clear_gro(&sock);
        Self {
            sock,
            relay: None,
            obfs: Some(Mask::XPlus(obfs)),
            hop: None,
            gecko: None,
            armed: Arc::default(),
            held: Arc::default(),
            moved: Arc::default(),
            rebound: Arc::default(),
            source: Arc::default(),
            udp_mask: None,
            gso: true,
            gro: false,
            proxy_peer: None,
            proxy_stop: None,
            options: None,
            fixed_source: None,
        }
    }

    pub(crate) fn relayed(sock: UdpSocket, via: SocketAddr, control: Arc<Connection>) -> Self {
        clear_gro(&sock);
        Self {
            sock,
            relay: Some(Relay {
                via,
                _control: control,
            }),
            obfs: None,
            hop: None,
            gecko: None,
            armed: Arc::default(),
            held: Arc::default(),
            moved: Arc::default(),
            rebound: Arc::default(),
            source: Arc::default(),
            udp_mask: None,
            gso: true,
            gro: false,
            proxy_peer: None,
            proxy_stop: None,
            options: None,
            fixed_source: None,
        }
    }

    /// A client dial that fragments its long-header packets and pads them into
    /// `window`, salamander-masking every frame — the Hysteria v2 `obfs: gecko` lane.
    /// `obfs` is the mask `Gecko` seals each frame with; the fixed socket never moves.
    pub(crate) fn gecked(
        sock: UdpSocket,
        obfs: ferrox_core::hysteria::Salamander,
        window: ferrox_core::hysteria::Gecko,
    ) -> std::io::Result<Self> {
        clear_gro(&sock);
        let handle = sock.try_clone()?;
        Ok(Self {
            sock,
            relay: None,
            obfs: None,
            hop: None,
            gecko: Some(Arc::new(Gecko::new(handle, obfs, window))),
            armed: Arc::default(),
            held: Arc::default(),
            moved: Arc::default(),
            rebound: Arc::default(),
            source: Arc::default(),
            udp_mask: None,
            gso: true,
            gro: false,
            proxy_peer: None,
            proxy_stop: None,
            options: None,
            fixed_source: None,
        })
    }

    /// A gecko dial that also hops its server port: every fragment is sealed, padded and written through the hop's current socket, so the two lanes compose instead of one dropping the other's bytes.
    pub(crate) fn gecked_hopped(
        server: SocketAddr,
        ports: Vec<u16>,
        interval_ms: (u64, u64),
        bind: &'static str,
        first: &UdpSocket,
        obfs: ferrox_core::hysteria::Salamander,
        window: ferrox_core::hysteria::Gecko,
    ) -> std::io::Result<Self> {
        clear_gro(first);
        let hop = Arc::new(Hopper::open(
            server,
            ports,
            interval_ms,
            bind,
            first,
            (None, None),
        )?);
        Ok(Self {
            sock: first.try_clone()?,
            relay: None,
            obfs: None,
            hop: Some(Arc::clone(&hop)),
            gecko: Some(Arc::new(Gecko::hopped(obfs, window, hop)?)),
            armed: Arc::default(),
            held: Arc::default(),
            moved: Arc::default(),
            rebound: Arc::default(),
            source: Arc::default(),
            udp_mask: None,
            gso: true,
            gro: false,
            proxy_peer: None,
            proxy_stop: None,
            options: None,
            fixed_source: None,
        })
    }

    /// A client dial that moves its server port among `ports` every `interval_ms`,
    /// opening a fresh local socket on each move so NAT sees a distinct flow. `server`
    /// is the address QUIC above names the connection by (the nominal port); replies
    /// from any hopped port are turned back to it. `obfs` still seals each datagram.
    pub(crate) fn hopped(
        server: SocketAddr,
        ports: Vec<u16>,
        interval_ms: (u64, u64),
        bind: &'static str,
        first: &UdpSocket,
        obfs: Option<Mask>,
    ) -> std::io::Result<Self> {
        clear_gro(first);
        let hopper = Hopper::open(server, ports, interval_ms, bind, first, (None, None))?;
        Ok(Self {
            sock: first.try_clone()?,
            relay: None,
            obfs,
            hop: Some(Arc::new(hopper)),
            gecko: None,
            armed: Arc::default(),
            held: Arc::default(),
            moved: Arc::default(),
            rebound: Arc::default(),
            source: Arc::default(),
            udp_mask: None,
            gso: true,
            gro: false,
            proxy_peer: None,
            proxy_stop: None,
            options: None,
            fixed_source: None,
        })
    }

    /// Whether one read is one wire datagram: no connected proxy shim, no mask, gecko fragment, hop,
    /// obfuscation or relay frame rewrites the bytes or their destination.
    fn whole_datagrams(&self) -> bool {
        self.proxy_peer.is_none()
            && self.udp_mask.is_none()
            && self.gecko.is_none()
            && self.hop.is_none()
            && self.obfs.is_none()
            && self.relay.is_none()
    }

    /// A lane the kernel can speak to in batches: the datagram quiche wrote is the datagram on the
    /// wire, and Linux is where the batched call exists.
    #[cfg(target_os = "linux")]
    fn batchable(&self) -> bool {
        self.gso && self.whole_datagrams()
    }

    /// Send one datagram, or hold it when the kernel refused it for a reason that
    /// clears. A QUIC DATAGRAM frame is never retransmitted, so a held datagram is
    /// the difference between a pacing blip and a hole the inner TCP must time out.
    fn send_or_hold(&self, buf: &[u8], to: SocketAddr) -> bool {
        if let Err(error) = self.send_to(buf, to)
            && refused(&error)
        {
            self.hold(buf, to);
            return false;
        }
        true
    }

    /// Park a refused datagram behind the ones already waiting, in quiche's order.
    fn hold(&self, buf: &[u8], to: SocketAddr) {
        let Ok(mut queue) = self.held.queue.lock() else {
            return;
        };
        if queue.len() < HELD_LIMIT {
            queue.push_back((buf.to_vec(), to));
            self.held.holding.store(true, Ordering::Relaxed);
        }
    }

    /// Retry what a refusal left behind, oldest first, stopping at the first
    /// refusal so a peer sees the order quiche wrote.
    fn retry_held(&self) {
        if !self.held.holding.load(Ordering::Relaxed) {
            return;
        }
        let Ok(mut queue) = self.held.queue.lock() else {
            return;
        };
        while let Some((bytes, to)) = queue.pop_front() {
            if let Err(error) = self.send_to(&bytes, to)
                && refused(&error)
            {
                queue.push_front((bytes, to));
                return;
            }
        }
        self.held.holding.store(false, Ordering::Relaxed);
    }

    /// Whether a network change can move this lane: a hop and a gecko lane own the
    /// descriptors they write through, so their schedule is the move, and a relayed
    /// lane is addressed to a proxy association a new source would break.
    pub(crate) fn rebindable(&self) -> bool {
        self.proxy_peer.is_none()
            && self.hop.is_none()
            && self.gecko.is_none()
            && self.relay.is_none()
    }

    /// The socket a move installed, cloned under the lock so a blocking read never
    /// holds the lock a writer or the next move needs.
    fn rebound(&self) -> Option<Arc<UdpSocket>> {
        if !self.moved.load(Ordering::Acquire) {
            return None;
        }
        self.rebound.lock().ok()?.as_ref().cloned()
    }

    /// Move every write and read after this call to `sock`, which is bound to the
    /// new path: the old descriptor stays for a reply already in flight, and the
    /// flag keeps a lane that never roams on the direct path.
    pub(crate) fn rebind(&self, sock: UdpSocket) -> std::io::Result<()> {
        set_gro(&sock, self.gro && self.gso && self.whole_datagrams());
        let armed = self
            .armed
            .lock()
            .map_err(|_| std::io::Error::other("datagram armed lock poisoned"))?;
        if let Some(Some(timeout)) = *armed {
            sock.set_read_timeout(Some(timeout))?;
        }
        #[cfg(test)]
        pause_rebind_after_arm();
        let mut rebound = self
            .rebound
            .lock()
            .map_err(|_| std::io::Error::other("datagram rebound lock poisoned"))?;
        *rebound = Some(Arc::new(sock));
        self.moved.store(true, Ordering::Release);
        drop(armed);
        Ok(())
    }

    fn send_on(&self, buf: &[u8], to: SocketAddr) -> std::io::Result<usize> {
        if self.proxy_peer.is_some() {
            return send_ready(&self.sock, buf);
        }
        if let Some(sock) = self.rebound() {
            return sendto_ready(&sock, buf, to);
        }
        sendto_ready(&self.sock, buf, to)
    }

    fn recv_on(&self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
        let (found, from) = if let Some(sock) = self.rebound() {
            sock.recv_from(buf)?
        } else {
            self.sock.recv_from(buf)?
        };
        Ok((found, self.proxy_peer.unwrap_or(from)))
    }

    pub(crate) fn send_to(&self, buf: &[u8], to: SocketAddr) -> std::io::Result<usize> {
        let Some(mask) = self.udp_mask.as_ref() else {
            return self.send_layered(buf, to, buf);
        };
        if let Some(noise) = mask.noise.as_ref() {
            return ADDRESS.with_borrow_mut(|addr| {
                push_socket_addr(addr, to);
                let mut last = None;
                let written = noise.write(buf, addr, &mut |wire| {
                    last = Some(self.send_layered(wire, to, wire));
                });
                if written.is_none() {
                    return Err(std::io::Error::other("no entropy for the mask"));
                }
                last.unwrap_or(Ok(0))
            });
        }
        let Ok(mut encoder) = mask.encoder.lock() else {
            return Err(std::io::Error::other("the udp mask encoder is gone"));
        };
        let Some(wire) = encoder.encode(buf) else {
            return Err(std::io::Error::from(std::io::ErrorKind::InvalidInput));
        };
        self.send_layered(wire, to, buf)
    }

    fn send_layered(&self, buf: &[u8], to: SocketAddr, key: &[u8]) -> std::io::Result<usize> {
        if let Some(gecko) = self.gecko.as_ref() {
            return gecko.send(buf, to, key);
        }
        if let Some(hop) = self.hop.as_ref() {
            return hop.send(buf, to, self.obfs.as_ref());
        }
        if self.obfs.is_none() && self.relay.is_none() {
            return self.send_on(buf, to);
        }
        let mut room = Unfilled::<{ RELAY_HEADER + MAX_DATAGRAM }>::new();
        let framed = room.as_mut();
        // The socket is addressed to the hop rather than the target whenever a relay frames the datagram.
        let target = self.relay.as_ref().map_or(to, |relay| relay.via);
        let plain = match self.relay.as_ref() {
            None => buf,
            Some(_) => relay_frame(buf, to, framed)
                .ok_or(std::io::Error::from(std::io::ErrorKind::InvalidInput))?,
        };
        let Some(obfs) = self.obfs.as_ref() else {
            return self.send_on(plain, target);
        };
        // A fresh salt masks whatever the hop above produced.
        let mut wire = Unfilled::<{ MAX_DATAGRAM + SALAMANDER_SALT }>::new();
        let sealed = obfs
            .seal_into(plain, wire.as_mut())
            .ok_or(std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
        self.send_on(&wire.as_mut()[..sealed], target)
    }

    pub(crate) fn recv_from(&self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
        let Some(mask) = self.udp_mask.as_ref() else {
            return self.recv_layered(buf);
        };
        mask.recv(|room| self.recv_layered(room), buf)
    }

    fn recv_layered(&self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
        if let Some(gecko) = self.gecko.as_ref() {
            return gecko.recv(buf);
        }
        if let Some(hop) = self.hop.as_ref() {
            return hop.recv(buf, self.obfs.as_ref());
        }
        let Some(obfs) = self.obfs.as_ref() else {
            return self.raw_recv_from(buf);
        };
        masked_read(|room| self.raw_recv_from(room), buf, obfs)
    }

    /// A read with no obfuscation on it: plain bytes straight from the socket, or the relay hop stripped.
    fn raw_recv_from(&self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
        let Some(relay) = self.relay.as_ref() else {
            return self.recv_on(buf);
        };
        let mut room = Unfilled::<{ RELAY_HEADER + MAX_DATAGRAM }>::new();
        let want = RELAY_HEADER + buf.len().min(MAX_DATAGRAM);
        let (found, from) = self.recv_on(&mut room.as_mut()[..want])?;
        if from != relay.via {
            // A datagram from anywhere but the hop is not for this association.
            return Err(std::io::Error::from(std::io::ErrorKind::WouldBlock));
        }
        let room = room.as_mut();
        let Some((header, peer)) = relay_inbound(&room[..found]) else {
            return Err(std::io::Error::from(std::io::ErrorKind::InvalidData));
        };
        let payload = &room[header..found];
        buf[..payload.len()].copy_from_slice(payload);
        Ok((payload.len(), peer))
    }

    pub(crate) fn local_addr(&self) -> std::io::Result<SocketAddr> {
        if let Some(hop) = self.hop.as_ref() {
            return hop.local_addr();
        }
        if let Some(sock) = self.rebound() {
            return sock.local_addr();
        }
        self.sock.local_addr()
    }

    #[cfg(test)]
    pub(crate) fn socket(&self) -> &UdpSocket {
        &self.sock
    }

    pub(crate) fn try_clone(&self) -> std::io::Result<Self> {
        Ok(Self {
            sock: self.sock.try_clone()?,
            relay: self.relay.clone(),
            obfs: self.obfs.clone(),
            hop: self.hop.clone(),
            gecko: self.gecko.clone(),
            armed: Arc::clone(&self.armed),
            held: Arc::clone(&self.held),
            moved: Arc::clone(&self.moved),
            rebound: Arc::clone(&self.rebound),
            source: Arc::clone(&self.source),
            udp_mask: self.udp_mask.clone(),
            gso: self.gso,
            gro: self.gro,
            proxy_peer: self.proxy_peer,
            proxy_stop: self.proxy_stop.clone(),
            options: self.options.clone(),
            fixed_source: self.fixed_source,
        })
    }

    pub(crate) fn set_read_timeout(&self, timeout: Option<Duration>) -> std::io::Result<()> {
        // The arm and its record are one step under the shared cell, so a concurrent holder cannot leave the cell naming a wait the socket does not carry.
        let guard = self.armed.lock();
        let result = if let Some(hop) = self.hop.as_ref() {
            hop.set_read_timeout(timeout)
        } else if let Some(sock) = self.rebound() {
            sock.set_read_timeout(timeout)
        } else {
            self.sock.set_read_timeout(timeout)
        };
        if result.is_ok()
            && let Ok(mut armed) = guard
        {
            *armed = Some(timeout);
        }
        result
    }

    /// Arm the read wait only when this file description does not already carry it: the record is shared by every handle of the socket, so an arm made through one cannot be skipped past by a read through another.
    pub(crate) fn refresh_read_timeout(&self, want: Duration) -> bool {
        if self
            .armed
            .lock()
            .is_ok_and(|armed| *armed == Some(Some(want)))
        {
            return true;
        }
        self.set_read_timeout(Some(want)).is_ok()
    }

    /// This socket, when a readiness wait on it answers for `recv_from`: a hopped dial reads a descriptor that moves and a gecko reader reassembles inside its own table, so on those two a packet can be ready here and still not be one the reader will hand over.
    pub(crate) fn waits_here(&self) -> Option<&Self> {
        (self.hop.is_none() && self.gecko.is_none()).then_some(self)
    }

    /// Wait for a datagram to land without taking it: `Ok(true)` is readiness, and the next `recv_from` through this socket is what delivers the packet. A lane's own reader is never displaced by a wait.
    #[cfg(unix)]
    pub(crate) fn wait_readable(&self, timeout: Duration) -> std::io::Result<bool> {
        use std::os::fd::AsRawFd as _;
        let millis = i32::try_from(timeout.as_millis()).unwrap_or(i32::MAX);
        let mut row = libc::pollfd {
            fd: self.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        loop {
            // SAFETY: one descriptor this socket holds, one element in the array, and the call writes only `revents`.
            let ready = unsafe { libc::poll(&raw mut row, 1, millis) };
            if ready > 0 {
                return Ok(row.revents != 0);
            }
            if ready == 0 {
                return Ok(false);
            }
            let error = std::io::Error::last_os_error();
            if error.kind() != std::io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
    }

    /// The Windows spelling of the same wait: one `WSAPoll` row, whose error code comes from `WSAGetLastError`.
    #[cfg(windows)]
    pub(crate) fn wait_readable(&self, timeout: Duration) -> std::io::Result<bool> {
        use std::os::windows::io::AsRawSocket as _;
        use windows_sys::Win32::Networking::WinSock::{
            POLLERR, POLLHUP, POLLIN, POLLRDNORM, SOCKET, WSAGetLastError, WSAPOLLFD, WSAPoll,
        };
        let millis = i32::try_from(timeout.as_millis()).unwrap_or(i32::MAX);
        let mut row = WSAPOLLFD {
            fd: self.as_raw_socket() as SOCKET,
            events: POLLIN | POLLRDNORM,
            revents: 0,
        };
        // SAFETY: one handle this socket holds and one element the call writes `revents` into.
        let ready = unsafe { WSAPoll(&raw mut row, 1, millis) };
        if ready < 0 {
            return Err(std::io::Error::from_raw_os_error(unsafe {
                WSAGetLastError()
            }));
        }
        let readable = POLLIN | POLLRDNORM | POLLHUP | POLLERR;
        Ok(ready > 0 && row.revents & readable != 0)
    }
}

#[cfg(unix)]
impl std::os::fd::AsRawFd for Datagram {
    /// The descriptor `recv_from` reads, which is not one for a hopped dial — see [`Datagram::waits_here`].
    fn as_raw_fd(&self) -> std::os::fd::RawFd {
        if let Some(sock) = self.rebound() {
            return sock.as_raw_fd();
        }
        self.sock.as_raw_fd()
    }
}

#[cfg(windows)]
impl std::os::windows::io::AsRawSocket for Datagram {
    /// The handle `recv_from` reads, which is not one for a hopped dial — see [`Datagram::waits_here`].
    fn as_raw_socket(&self) -> std::os::windows::io::RawSocket {
        if let Some(sock) = self.rebound() {
            return sock.as_raw_socket();
        }
        self.sock.as_raw_socket()
    }
}

/// Frame one datagram behind the relay header that carries its real target, returning the bytes for the hop; `None` when `into` has no room. The socket itself is addressed to the hop, not `to`.
fn relay_frame<'a>(buf: &[u8], to: SocketAddr, into: &'a mut [u8]) -> Option<&'a [u8]> {
    let into = into.get_mut(..RELAY_HEADER + buf.len())?;
    // The hop reads these three before the target, so they are filled rather than left as stack garbage.
    into[..3].fill(0);
    let header = match to {
        SocketAddr::V4(addr) => {
            into[3] = 1;
            into[4..8].copy_from_slice(&addr.ip().octets());
            into[8..10].copy_from_slice(&addr.port().to_be_bytes());
            10
        }
        SocketAddr::V6(addr) => {
            into[3] = 4;
            into[4..20].copy_from_slice(&addr.ip().octets());
            into[20..22].copy_from_slice(&addr.port().to_be_bytes());
            22
        }
    };
    into[header..header + buf.len()].copy_from_slice(buf);
    Some(&into[..header + buf.len()])
}

/// A relayed datagram's header and target address; fragments are never reassembled, so they do not read.
fn relay_inbound(head: &[u8]) -> Option<(usize, SocketAddr)> {
    let [_, _, 0, kind] = *head.get(..4)? else {
        return None;
    };
    let (raw, width) = match kind {
        1 => (head.get(4..8)?, 4),
        4 => (head.get(4..20)?, 16),
        _ => return None,
    };
    let port = head.get(4 + width..6 + width)?;
    let ip = if width == 4 {
        let mut octets = [0u8; 4];
        octets.copy_from_slice(raw);
        std::net::IpAddr::from(octets)
    } else {
        let mut octets = [0u8; 16];
        octets.copy_from_slice(raw);
        std::net::IpAddr::from(octets)
    };
    Some((
        6 + width,
        SocketAddr::new(ip, u16::from_be_bytes([port[0], port[1]])),
    ))
}

pub(crate) fn udp_to_server(
    address: &str,
    port: u16,
) -> Option<(UdpSocket, SocketAddr, SocketAddr)> {
    udp_to_server_with(address, port, None)
}

/// The same dial with the stream's `sockopt` applied to the socket before the
/// first QUIC packet, so mark, interface and the rest reach the kernel.
pub(crate) fn udp_to_server_with(
    address: &str,
    port: u16,
    options: Option<&crate::sockopt::SocketOptions>,
) -> Option<(UdpSocket, SocketAddr, SocketAddr)> {
    udp_to_server_with_source(address, port, options, None)
}

/// The same dial with the flow's `sendThrough` source, so a carrier that binds its own socket does
/// not leave from the address the kernel would pick.
pub(crate) fn udp_to_server_with_source(
    address: &str,
    port: u16,
    options: Option<&crate::sockopt::SocketOptions>,
    source: Option<SocketAddr>,
) -> Option<(UdpSocket, SocketAddr, SocketAddr)> {
    let peer = crate::proxy::resolve_outbound_with_options_source(
        options,
        address,
        port,
        source.map(|source| source.ip()),
    )?;
    let (sock, local) = datagram_to_with_source(peer, options, source)?;
    Some((sock, peer, local))
}

/// Bind a datagram socket to the source the kernel picks for `peer`, so a later route
/// event can compare that source with a fresh probe instead of a wildcard.
#[cfg(test)]
pub(crate) fn datagram_to(peer: SocketAddr) -> Option<(UdpSocket, SocketAddr)> {
    datagram_to_with_source(peer, None, None)
}

fn datagram_to_with_source(
    peer: SocketAddr,
    options: Option<&crate::sockopt::SocketOptions>,
    source: Option<SocketAddr>,
) -> Option<(UdpSocket, SocketAddr)> {
    let bind = if peer.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let explicit = source.is_some();
    let at = match source {
        Some(mut source) if source.is_ipv4() == peer.is_ipv4() => {
            source.set_port(0);
            source
        }
        Some(_) => return None,
        None => match probe_source(peer, options)? {
            SocketAddr::V4(addr) => SocketAddr::new(IpAddr::V4(*addr.ip()), 0),
            SocketAddr::V6(addr) => SocketAddr::V6(std::net::SocketAddrV6::new(
                *addr.ip(),
                0,
                addr.flowinfo(),
                addr.scope_id(),
            )),
        },
    };
    let sock = if explicit {
        armed_lane(
            crate::sockopt::bind_datagram_at_underlay(options, at, peer).ok()?,
            true,
        )
    } else if let Ok(sock) = crate::sockopt::bind_datagram_at_underlay(options, at, peer) {
        armed_lane(sock, true)
    } else {
        let wildcard: SocketAddr = bind.parse().ok()?;
        armed_lane(
            crate::sockopt::bind_datagram_at_underlay(options, wildcard, peer).ok()?,
            true,
        )
    };
    let local = sock.local_addr().ok()?;
    Some((sock, local))
}

/// Pick the source under the config's interface and mark, so a policy route or a
/// bound device chooses it, then keep the same options on the socket that sends.
fn probe_source(
    peer: SocketAddr,
    options: Option<&crate::sockopt::SocketOptions>,
) -> Option<SocketAddr> {
    let probe = crate::sockopt::probe_datagram(options, peer).ok()?;
    probe.connect(peer).ok()?;
    probe.local_addr().ok()
}

/// The in-process resumption blobs: one captured session per edge, so a later dial can offer
/// it for 0-RTT. The pool's key is what a session belongs to: edge, trust and ECH together,
/// the same identity the pool deduplicates on.
const RESUMPTION_CAP: usize = 128;
type ResumptionCache = Vec<(QuicServer, Vec<u8>)>;
static RESUMPTION: OnceLock<Mutex<ResumptionCache>> = OnceLock::new();

/// One ticket key for the process, so a server issues a ticket a later dial can offer.
static TICKET_KEY: OnceLock<[u8; 48]> = OnceLock::new();

fn ticket_key() -> &'static [u8; 48] {
    TICKET_KEY.get_or_init(|| {
        let mut key = [0u8; 48];
        getrandom::fill(&mut key).expect("random");
        key
    })
}

/// A captured session for this edge, if an earlier dial's peer issued a ticket.
fn resumption_entry(key: &QuicServer) -> Option<Vec<u8>> {
    let entries = RESUMPTION.get_or_init(Default::default).lock().ok()?;
    entries
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.clone())
}

/// Keep the ticket a completed handshake read, already stamped with the keys of that handshake.
/// A peer that issues none leaves nothing behind, and a later dial retries the cold path.
fn resumption_remember(key: &QuicServer, conn: &QuicheConnection) {
    let Some(blob) = conn.session().map(<[u8]>::to_vec) else {
        return;
    };
    if let Ok(mut entries) = RESUMPTION.get_or_init(Default::default).lock() {
        remember(&mut entries, key, blob);
    }
}

/// Keep one session per edge and evict the oldest once the cache is full, so a process that dials
/// many edges cannot grow the table without bound.
fn remember(entries: &mut ResumptionCache, key: &QuicServer, blob: Vec<u8>) {
    if let Some(entry) = entries.iter_mut().find(|(k, _)| k == key) {
        entry.1 = blob;
        return;
    }
    entries.push((key.clone(), blob));
    while entries.len() > RESUMPTION_CAP {
        entries.remove(0);
    }
}

/// Handshake under the caller's budget: a probe pays it once for silence, a named carrier gets the full budget.
///
/// With `resume`, a captured session for this edge is offered before any packet is sent, and
/// the h3 opening rides 0-RTT whenever the resumption landed; the returned `bool` says whether
/// it was sent that early, so the caller does not send it twice.
#[allow(clippy::too_many_arguments)]
pub(crate) fn handshake_within(
    sock: &Datagram,
    peer: SocketAddr,
    local: SocketAddr,
    server_name: &str,
    roots: &[Vec<u8>],
    ech_config_list: Option<&[u8]>,
    default_cc: Option<ferrox_core::hysteria::Congestion>,
    budget: Duration,
    resume: Option<&QuicServer>,
) -> Option<(QuicheConnection, bool)> {
    let mut scid = [0u8; SCID_LEN];
    crate::entropy::fill(&mut scid)?;
    let cid = quiche::ConnectionId::from_ref(&scid);
    let mut conn = with_config(roots, default_cc, |config| {
        quiche::connect_with_buffer_factory::<crate::quic::BytesBufFactory>(
            Some(server_name),
            &cid,
            local,
            peer,
            config,
        )
        .ok()
    })?;
    if let Some(list) = ech_config_list {
        conn.as_mut().set_ech_config_list(list).ok()?;
    }
    // The session is offered before the first packet, or the dialer reads no 0-RTT for it.
    if let Some(key) = resume
        && let Some(blob) = resumption_entry(key)
    {
        let _ = conn.set_session(&blob);
    }
    // Emit the handshake first: `is_in_early_data` turns after it, then the h3 opening rides 0-RTT.
    let mut first = [0u8; MAX_DATAGRAM];
    if let Ok((written, info)) = conn.send(&mut first) {
        let _ = sock.send_to(&first[..written], info.to);
    }
    let opened_early = conn.is_in_early_data() && send_h3_opening(&mut conn, sock);
    drive_handshake_by(&mut conn, sock, local, budget)?;
    if !opened_early && !send_h3_opening(&mut conn, sock) {
        return None;
    }
    if let Some(key) = resume {
        // Capture waits for the ticket after the handshake: none is issued, nothing is stored.
        let start = Instant::now();
        while conn.session().is_none() && start.elapsed() < Duration::from_millis(200) {
            let left = Duration::from_millis(200).saturating_sub(start.elapsed());
            if !pump_once(&mut conn, sock, local, left.min(Duration::from_millis(50))) {
                break;
            }
        }
        resumption_remember(key, &conn);
    }
    Some((conn, opened_early))
}

/// The leases a readable stream belongs to: a stream nobody rides is drained here, so its bytes do not sit on a connection waiting for a flow that already ended.
fn hand_off(
    conn: &mut QuicheConnection,
    table: &Arc<Mutex<PooledState>>,
    ready: &mut Vec<(u64, Arc<Connection>)>,
) {
    for id in conn.readable() {
        let Ok(leases) = table.lock() else {
            break;
        };
        if leases.opening.contains(&id) {
            continue;
        }
        let Some(half) = leases.sessions.get(&id).cloned() else {
            drop(leases);
            while let Ok((n, fin)) = conn.stream_discard(id, usize::MAX) {
                if n == 0 || fin {
                    break;
                }
            }
            continue;
        };
        ready.push((id, half));
    }
}

/// Hand every datagram a batch holds to quiche as its own packet, in the order the kernel wrote them.
fn deliver_batch(conn: &mut QuicheConnection, batch: &mut Batch, local: SocketAddr) {
    for at in 0..batch.len() {
        let Some((bytes, from)) = batch.at(at) else {
            continue;
        };
        let info = quiche::RecvInfo { from, to: local };
        let _ = conn.recv(bytes, info);
    }
}

/// Whether the route moved under this lane: the first pump to see a generation takes it, so two lanes that share the event move once each and the pumps that follow a parked one do not re-probe a route that has not moved again.
fn route_changed(net: &AtomicU64, now: u64) -> bool {
    let seen = net.load(Ordering::Relaxed);
    now != seen
        && net
            .compare_exchange(seen, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
}

/// Move this lane when the route generation changed: a moved source updates the local the pump stamps on every received datagram, and a failed move ends the turn so the next lease redials.
fn rebind_if_moved(
    shared: &Arc<Mutex<QuicheConnection>>,
    sock: &Datagram,
    peer: SocketAddr,
    net: &AtomicU64,
    local: &mut SocketAddr,
) -> bool {
    if !route_changed(net, network_generation()) {
        return true;
    }
    let Ok(mut conn) = shared.lock() else {
        return false;
    };
    match rebind_path(&mut conn, sock, peer) {
        Rebind::Moved(moved) => *local = moved,
        Rebind::Same | Rebind::Retry | Rebind::Unsupported => {}
        Rebind::Failed => {
            let _ = conn.close(false, 0, b"rebind");
            return false;
        }
    }
    true
}

/// How long a downlink write may sit against a client that is not reading; the pump's other streams keep moving because this is a per-stream buffer, not a hold on the lane.
const PUMP_WRITE: Duration = Duration::from_millis(1);
/// While a stream still owes bytes, the pump must come back sooner than the connection's own timer so
/// a client that starts reading again is not made to wait out `PUMP_POLL`.
const PUMP_RETRY: Duration = Duration::from_millis(5);

/// Bytes a client has not taken yet: one chunk per stream, because the pump does not read that stream again until this drains.
struct PendingWrite {
    id: u64,
    up: Arc<Connection>,
    bytes: Vec<u8>,
    at: usize,
    fin: bool,
}

/// Take one downlink chunk into a recycled buffer: `stream_recv_buf` appends only the readable bytes, so the old scratch-and-`to_vec` copy is gone.
fn read_downlink(
    conn: &mut QuicheConnection,
    id: u64,
    pool: &mut Vec<Vec<u8>>,
) -> Result<(Vec<u8>, usize, bool), quiche::Error> {
    let mut bytes = pool
        .pop()
        .unwrap_or_else(|| Vec::with_capacity(PUMP_WINDOW));
    bytes.clear();
    match conn.stream_recv_buf(id, (&mut bytes).limit(PUMP_WINDOW)) {
        Ok((n, fin)) => Ok((bytes, n, fin)),
        Err(error) => {
            recycle_downlink(bytes, pool);
            Err(error)
        }
    }
}

/// Keep a drained chunk for the next read; a lane holds a bounded number, so a stalled stream cannot grow the pool without limit.
fn recycle_downlink(mut bytes: Vec<u8>, pool: &mut Vec<Vec<u8>>) {
    if pool.len() < PUMP_BUFFERS {
        bytes.clear();
        pool.push(bytes);
    }
}

/// Offer each pending chunk again; a short write keeps its tail, and a timeout leaves it for the next turn instead of failing a flow whose client is merely slower than the lane.
fn flush_downlink(
    pending: &mut Vec<PendingWrite>,
    pool: &mut Vec<Vec<u8>>,
    table: &Arc<Mutex<PooledState>>,
    conn: &Arc<Mutex<QuicheConnection>>,
    sock: &Datagram,
    only: Option<u64>,
) {
    let mut at = 0;
    while at < pending.len() {
        let write = &mut pending[at];
        if only.is_some_and(|id| write.id != id) {
            at += 1;
            continue;
        }
        let mut up = &*write.up;
        match up.write(&write.bytes[write.at..]) {
            Ok(0) => {
                stop_stream(conn, sock, write.id);
                fail_session(table, write.id);
                let done = pending.swap_remove(at);
                recycle_downlink(done.bytes, pool);
            }
            Ok(n) => {
                write.at += n;
                if write.at == write.bytes.len() {
                    if write.fin {
                        let _ = write.up.shutdown(Shutdown::Write);
                        finish_session(table, write.id, false);
                    }
                    let done = pending.swap_remove(at);
                    recycle_downlink(done.bytes, pool);
                } else {
                    at += 1;
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                at += 1;
            }
            Err(_) => {
                stop_stream(conn, sock, write.id);
                fail_session(table, write.id);
                let done = pending.swap_remove(at);
                recycle_downlink(done.bytes, pool);
            }
        }
    }
}

/// Drive one connection's reads and writes until its socket or connection ends, taking a batch of datagrams per turn.
#[allow(clippy::too_many_lines)]
fn pump(
    shared: &Arc<Mutex<QuicheConnection>>,
    table: &Arc<Mutex<PooledState>>,
    sock: &Datagram,
    peer: SocketAddr,
    net: &AtomicU64,
    local: &mut SocketAddr,
    generation: u64,
) {
    let mut ready: Vec<(u64, Arc<Connection>)> = Vec::new();
    // One lock per 32 KiB rather than per 8: the drain is the connection's busiest shared path, and every pass pays the mutex twice.
    let mut pool: Vec<Vec<u8>> = Vec::new();
    // The obfuscated fallback lands the salt in the room too, so `masked_read` unmasks in place rather than staging every plaintext through a scratch.
    let mut room = Unfilled::<RECV_ROOM>::new();
    let buf = room.as_mut();
    // The batch lives across the turns, so a turn does not build the slots again.
    let mut batch = Batch::new();
    // A client that stops reading parks only its own stream: the bytes already taken from quiche wait here, and the next turn retries them instead of spending the pump's read clock.
    let mut pending: Vec<PendingWrite> = Vec::new();
    let mut exit = PumpExit {
        table,
        generation,
        armed: true,
    };
    loop {
        flush_downlink(&mut pending, &mut pool, table, shared, sock, None);
        let before = *local;
        if !rebind_if_moved(shared, sock, peer, net, local) {
            return;
        }
        if *local != before
            && let Ok(mut state) = table.lock()
        {
            state.local = *local;
        }
        // The lock covers quiche calls only: a stalled peer must not stall the sessions sharing the connection.
        let timeout = {
            let Ok(mut conn) = shared.lock() else {
                return;
            };
            if conn.is_closed() {
                return;
            }
            // The previous pass read streams after its flush, so the window updates and ACKs that reading produced are still queued: send them before waiting, or the peer stalls on a closed window.
            flush_egress(&mut conn, sock);
            let wait = conn
                .timeout()
                .map_or(PUMP_POLL, |left| left.min(PUMP_POLL))
                .max(Duration::from_millis(1));
            let wait = if pending.is_empty() {
                wait
            } else {
                wait.min(PUMP_RETRY)
            };
            // The kernel arms milliseconds, so rounding the shrinking timeout up re-arms it once per millisecond.
            Duration::from_millis(
                u64::try_from(wait.as_nanos().div_ceil(1_000_000)).unwrap_or(u64::MAX),
            )
        };
        if !sock.refresh_read_timeout(timeout) {
            return;
        }
        // The batched read is Linux's, and only where the datagram is the datagram on the wire: a gecko fragment, a hop, an obfuscation or a relay frame all rewrite the bytes, so those lanes keep the one-datagram read.
        let drain = recv_batch(sock, &mut batch);
        // An empty batch is the socket's own arm expiring, and the tick is what it owes the connection: a read that timed out is the same answer the batch gives, so the two are one case.
        let mut timed_out = false;
        let incoming = match drain {
            Drain::Read => None,
            Drain::Empty => {
                timed_out = true;
                None
            }
            Drain::Unbatchable => match sock.recv_from(buf) {
                Ok(found) => Some(found),
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    timed_out = true;
                    None
                }
                Err(_) => return,
            },
            // A socket that coalesces must not be read one segment wide.
            Drain::Unreadable => return,
        };
        ready.clear();
        {
            #[cfg(test)]
            let took = Instant::now();
            let Ok(mut conn) = shared.lock() else {
                return;
            };
            #[cfg(test)]
            qstage(format!("pump-lock {}ms", took.elapsed().as_millis()));
            if conn.is_closed() {
                return;
            }
            if drain == Drain::Read {
                deliver_batch(&mut conn, &mut batch, *local);
            }

            match incoming {
                Some((n, from)) => {
                    let info = quiche::RecvInfo { from, to: *local };
                    let _ = conn.recv(&mut buf[..n], info);
                    #[cfg(not(target_os = "linux"))]
                    if drain == Drain::Unbatchable {
                        let mut taken = 1usize;
                        while taken < PUMP_BURST && ready_now(sock) {
                            match sock.recv_from(buf) {
                                Ok((n, from)) => {
                                    let info = quiche::RecvInfo { from, to: *local };
                                    let _ = conn.recv(&mut buf[..n], info);
                                    taken += 1;
                                }
                                Err(_) => break,
                            }
                        }
                    }
                }
                None if timed_out => conn.on_timeout(),
                None => {}
            }
            if conn.timeout() == Some(Duration::ZERO) {
                conn.on_timeout();
            }
            flush_egress(&mut conn, sock);
            hand_off(&mut conn, table, &mut ready);
            if conn.is_closed() {
                return;
            }
            // A quiet socket and an empty lane ends the thread; the lease that follows it starts the next one on the same connection.
            if timed_out && park_if_idle(table) {
                exit.armed = false;
                return;
            }
        }
        for (id, up) in ready.drain(..) {
            // A pending chunk is the earlier bytes of this stream: read no more until the client takes them, or the two writes can leave out of order.
            if pending.iter().any(|write| write.id == id) {
                continue;
            }
            loop {
                let received = {
                    let Ok(mut conn) = shared.lock() else {
                        return;
                    };
                    match read_downlink(&mut conn, id, &mut pool) {
                        Err(quiche::Error::Done) => break,
                        Err(_) => Err(()),
                        Ok(found) => Ok(found),
                    }
                };
                let Ok((bytes, n, fin)) = received else {
                    fail_session(table, id);
                    break;
                };
                if n == 0 {
                    recycle_downlink(bytes, &mut pool);
                    if !fin {
                        break;
                    }
                } else {
                    let _ = up.set_write_timeout(Some(PUMP_WRITE));
                    pending.push(PendingWrite {
                        id,
                        up: Arc::clone(&up),
                        bytes,
                        at: 0,
                        fin,
                    });
                    flush_downlink(&mut pending, &mut pool, table, shared, sock, Some(id));
                    if fin || pending.iter().any(|write| write.id == id) {
                        break;
                    }
                }
                if fin {
                    let _ = up.shutdown(Shutdown::Write);
                    finish_session(table, id, false);
                    break;
                }
            }
        }
    }
}

/// Whether the lane still has streams to lend: `next_id` moves one bidi id per lease, so it counts every flow the connection has carried.
fn flow_credit(entry: &PooledConn) -> bool {
    entry
        .table
        .lock()
        .is_ok_and(|table| table.next_id / 4 < MAX_FLOWS_ON_LANE)
}

/// Whether the edge still holds the lane: quiche's idle timer is an absolute instant, so one timeout call across a park gap is the peer's arithmetic, not a budget of ours.
fn lane_is_live(entry: &PooledConn) -> bool {
    let Ok(mut conn) = entry.conn.lock() else {
        return false;
    };
    conn.on_timeout();
    !conn.is_closed() && !conn.is_draining()
}

/// Take a stream on the lane, and put a pump behind a parked one that this lease can use in the same table lock: a thread leaving an empty lane and a lease landing on it cannot both win the flag, so no flow waits on a thread that already ended.
fn lend(pooled: &PooledConn, up: Option<Connection>, drive: bool) -> Option<u64> {
    let mut table = pooled.table.lock().ok()?;
    if table.sessions.len() + table.opening.len() >= MAX_STREAMS as usize
        || table.next_id / 4 >= MAX_FLOWS_ON_LANE
    {
        return None;
    }
    // A lease that hands its stream to a client and one that reads the stream itself both need the lane's datagrams taken; the second kind gets the driver because no client thread will read for it, and `hand_off` skips an id still opening.
    if drive && table.parked.take().is_some() {
        let (Ok(pump_sock), Ok(mut local)) = (pooled.sock.try_clone(), pooled.sock.local_addr())
        else {
            table.parked = Some(Instant::now());
            return None;
        };
        table.next_pump += 1;
        table.pump = table.next_pump;
        let generation = table.pump;
        let (shared, leases) = (Arc::clone(&pooled.conn), Arc::clone(&pooled.table));
        let net = Arc::clone(&table.net);
        let peer = pooled.peer;
        std::thread::spawn(move || {
            pump(
                &shared, &leases, &pump_sock, peer, &net, &mut local, generation,
            );
        });
    }
    let id = table.next_id;
    table.next_id += 4;
    if let Some(up) = up {
        table.sessions.insert(id, Arc::new(up));
    }
    table.opening.insert(id);
    Some(id)
}

/// Whether the pump in hand should end: a lane no lease rides parks with its thread gone, so an idle edge costs no thread and keeps its handshake. The decision and the hand-back are one lock, so a lease landing on the lane either joins before it parks or starts the next pump after it.
fn park_if_idle(table: &Arc<Mutex<PooledState>>) -> bool {
    table.lock().is_ok_and(|mut state| {
        if !state.sessions.is_empty() || !state.opening.is_empty() {
            return false;
        }
        state.parked = Some(Instant::now());
        true
    })
}

/// Hand the stream id back: the lane stays, and the pump parks itself once nothing else rides it, so the next flow rides the same handshake instead of paying for a new one.
fn leave_session(table: &Arc<Mutex<PooledState>>, id: u64) {
    if let Ok(mut table) = table.lock() {
        table.sessions.remove(&id);
        table.opening.remove(&id);
        table.upload_done.remove(&id);
        table.reply_done.remove(&id);
    }
}

/// Record one direction ending; the lane keeps the flow while the other direction still moves.
fn finish_session(table: &Arc<Mutex<PooledState>>, id: u64, upload: bool) {
    let Ok(mut state) = table.lock() else {
        return;
    };
    if !state.sessions.contains_key(&id) {
        return;
    }
    if upload {
        state.upload_done.insert(id);
    } else {
        state.reply_done.insert(id);
    }
    if state.upload_done.contains(&id) && state.reply_done.contains(&id) {
        state.sessions.remove(&id);
        state.opening.remove(&id);
        state.upload_done.remove(&id);
        state.reply_done.remove(&id);
    }
}

/// A failed direction ends both: the client side is shut so a blocked uplink returns, and the lane forgets the flow.
fn fail_session(table: &Arc<Mutex<PooledState>>, id: u64) {
    let up = table.lock().ok().and_then(|mut state| {
        state.opening.remove(&id);
        state.upload_done.remove(&id);
        state.reply_done.remove(&id);
        state.sessions.remove(&id)
    });
    if let Some(up) = up {
        let _ = up.shutdown(Shutdown::Read);
    }
}

/// Every flow a pump was serving when it left: the lane is no longer driven, so the client halves end here.
struct PumpExit<'a> {
    table: &'a Arc<Mutex<PooledState>>,
    generation: u64,
    /// Cleared when idle parking hands the lane to a replacement pump, whose sessions are not ours to end.
    armed: bool,
}

impl Drop for PumpExit<'_> {
    fn drop(&mut self) {
        let Ok(mut state) = self.table.lock() else {
            return;
        };
        if state.pump != self.generation {
            return;
        }
        state.pump = 0;
        state.parked = Some(Instant::now());
        if !self.armed {
            return;
        }
        state.opening.clear();
        state.upload_done.clear();
        state.reply_done.clear();
        let sessions = std::mem::take(&mut state.sessions);
        drop(state);
        for up in sessions.values() {
            let _ = up.shutdown(Shutdown::Both);
        }
    }
}

#[allow(clippy::too_many_lines)]
fn uplink_stream(pooled: &PooledConn, id: u64, client: &Connection) {
    #[cfg(test)]
    let port = pooled.key.server.port;
    let Ok(flush_sock) = pooled.sock.try_clone() else {
        leave_session(&pooled.table, id);
        return;
    };
    let Ok(mut plain) = client.try_clone() else {
        leave_session(&pooled.table, id);
        return;
    };
    let mut chunk = crate::proxy::RelayBuf::with_len(PUMP_WINDOW).into_vec();
    loop {
        #[cfg(test)]
        let read_at = Instant::now();
        match plain.read(&mut chunk) {
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => {
                stop_stream(&pooled.conn, &pooled.sock, id);
                fail_session(&pooled.table, id);
                return;
            }
            Ok(0) => break,
            Ok(n) => {
                #[cfg(test)]
                qstage(format!(
                    "{} t={} up-read {id} {n} waited {}ms",
                    port,
                    qms(),
                    read_at.elapsed().as_millis()
                ));
                let mut rest = bytes::Bytes::copy_from_slice(&chunk[..n]);
                let deadline = Instant::now() + SEND_WAIT;
                let sent = loop {
                    #[cfg(test)]
                    let waited = Instant::now();
                    let Ok(mut conn) = pooled.conn.lock() else {
                        #[cfg(test)]
                        qstage(format!("{} t={} up-lock-none {id}", port, qms()));
                        break false;
                    };
                    #[cfg(test)]
                    qstage(format!(
                        "{} t={} up-lock {id} {}ms",
                        port,
                        qms(),
                        waited.elapsed().as_millis()
                    ));
                    if conn.is_closed() {
                        #[cfg(test)]
                        qstage(format!("{} t={} up-closed {id}", port, qms()));
                        break false;
                    }
                    match conn.stream_send_zc(id, rest.clone(), false) {
                        Ok((written, remainder)) => {
                            rest = remainder.unwrap_or_default();
                            flush_egress(&mut conn, &flush_sock);
                            if rest.is_empty() {
                                break true;
                            }
                            if written == 0 {
                                if Instant::now() >= deadline {
                                    #[cfg(test)]
                                    qstage(format!("{} t={} up-stall {id}", port, qms()));
                                    break false;
                                }
                                drop(conn);
                                std::thread::sleep(Duration::from_millis(5));
                            }
                        }
                        Err(quiche::Error::Done) => {
                            if Instant::now() >= deadline {
                                #[cfg(test)]
                                qstage(format!("{} t={} up-done-timeout {id}", port, qms()));
                                break false;
                            }
                            drop(conn);
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => {
                            #[cfg(test)]
                            qstage(format!("{} t={} up-err {id}", port, qms()));
                            break false;
                        }
                    }
                };
                if !sent {
                    #[cfg(test)]
                    qstage(format!("{} t={} up-unsent {id}", port, qms()));
                    stop_stream(&pooled.conn, &pooled.sock, id);
                    fail_session(&pooled.table, id);
                    return;
                }
                #[cfg(test)]
                qstage(format!("{} t={} up {id} {n}", port, qms()));
            }
        }
    }
    if let Ok(mut conn) = pooled.conn.lock() {
        let _ = conn.stream_send(id, &[], true);
    }
    #[cfg(test)]
    qstage(format!("{} t={} uplink-end {id}", port, qms()));
    finish_session(&pooled.table, id, true);
}

pub(crate) fn dial_pooled(
    client: &Connection,
    dial: &QuicDial,
    target: &crate::proxy::Destination,
) {
    let header = crate::proxy::vless_header(&dial.id, 1, target);
    dial_pooled_with(client, dial, &header, true);
}

/// A pooled stream whose first bytes are the caller's own header, and whose reply the protocol either owes or does not.
pub(crate) fn dial_pooled_with(
    client: &Connection,
    dial: &QuicDial,
    header: &[u8],
    expect_reply: bool,
) {
    let pooled = pool().stream(dial);
    #[cfg(test)]
    qstage(format!(
        "{} t={} lookup hit={}",
        dial.port,
        qms(),
        pooled.is_some()
    ));
    let mut pooled = if let Some(pooled) = pooled {
        pooled
    } else {
        let Some(fresh) = build_pooled(dial) else {
            #[cfg(test)]
            qstage(format!("{} t={} build-none", dial.port, qms()));
            return;
        };
        #[cfg(test)]
        qstage(format!("{} t={} built", dial.port, qms()));
        install_lane(fresh)
    };
    let mut opened = None;
    for _ in 0..2 {
        if let Some(id) = lend(&pooled, client.try_clone().ok(), true) {
            opened = Some(id);
            break;
        }
        pool().retire(pooled.key.as_ref(), &pooled);
        let Some(fresh) = build_pooled(dial) else {
            #[cfg(test)]
            qstage(format!("{} t={} build-none", dial.port, qms()));
            return;
        };
        #[cfg(test)]
        qstage(format!("{} t={} rebuilt", dial.port, qms()));
        pooled = install_lane(fresh);
    }
    let Some(id) = opened else {
        #[cfg(test)]
        qstage(format!("{} t={} open-none", dial.port, qms()));
        return;
    };
    #[cfg(test)]
    qstage(format!("{} t={} opened {id}", dial.port, qms()));
    let _ = client.set_write_timeout(Some(SEND_WAIT));
    let Ok(flush_sock) = pooled.sock.try_clone() else {
        leave_session(&pooled.table, id);
        return;
    };
    let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
    let opened = stream_send_all_parked(&pooled.conn, &flush_sock, id, header, false, deadline)
        && (!expect_reply
            || match stream_recv_exact_parked(&pooled.conn, id, 2, deadline) {
                Some((reply, fin)) => {
                    // The opening read drains the stream, so a FIN it saw is the only chance to record and forward it.
                    if fin {
                        let _ = client.shutdown(Shutdown::Write);
                        finish_session(&pooled.table, id, false);
                    }
                    reply.as_slice() == &[0u8, 0u8][..]
                }
                None => false,
            });
    #[cfg(test)]
    qstage(format!("{} t={} header {id} {opened}", dial.port, qms()));
    if !opened {
        stop_stream(&pooled.conn, &pooled.sock, id);
        leave_session(&pooled.table, id);
        return;
    }
    if let Ok(mut table) = pooled.table.lock() {
        table.opening.remove(&id);
    }
    #[cfg(test)]
    qstage(format!("{} t={} graduated {id}", dial.port, qms()));
    uplink_stream(&pooled, id, client);
}

/// A stream on the pooled connection under the named budget; a connection the budget missed is never pooled.
pub(crate) fn pooled_stream_within(dial: &QuicDial, budget: Duration) -> Option<PooledStream> {
    lease_within(dial, budget, false)
}

/// A lease that reads its own stream: the lane's pump drives the connection while the lease is alive, since no client thread reads the socket for it.
pub(crate) fn pumped_stream_within(dial: &QuicDial, budget: Duration) -> Option<PooledStream> {
    lease_within(dial, budget, true)
}

fn lease_within(dial: &QuicDial, budget: Duration, drive: bool) -> Option<PooledStream> {
    let mut pooled = match pool().stream(dial) {
        Some(pooled) => pooled,
        None => install_lane(build_pooled_within(dial, budget)?),
    };
    for _ in 0..2 {
        // The address is read before the id is taken: a lease that cannot say where it is has no id to give back yet.
        let local = pooled.sock.local_addr().ok()?;
        if let Some(id) = lend(&pooled, None, drive) {
            return Some(PooledStream {
                conn: Arc::clone(&pooled.conn),
                sock: Arc::clone(&pooled.sock),
                local,
                id,
                activity: Arc::new(Activity::new()),
                entry: Some(pooled),
            });
        }
        // A lane that spent its grant between the pool's check and the id lock is handed back and replaced, not refused.
        pool().retire(pooled.key.as_ref(), &pooled);
        pooled = install_lane(build_pooled_within(dial, budget)?);
    }
    None
}

/// Whether the pool still holds a connection for this dial: an entry that has lent its whole grant is still held until a lease looks at it.
#[cfg(test)]
pub(crate) fn pool_holds(dial: &QuicDial) -> bool {
    peek(dial).is_some()
}

/// Whether a held lane has no pump: the flag is the pump's own way of saying it left, so this is the witness that an idle edge costs no thread.
#[cfg(test)]
pub(crate) fn lane_parked(dial: &QuicDial) -> bool {
    peek(dial).is_some_and(|lane| lane.table.lock().is_ok_and(|table| table.parked.is_some()))
}

/// Whether a held lane has no stream left to lend: past the grant a lease looks at it, the lane is handed back for a fresh dial.
#[cfg(test)]
pub(crate) fn lane_spent(dial: &QuicDial) -> bool {
    peek(dial).is_some_and(|lane| !flow_credit(&lane))
}

/// Whether a lookup hands this lane back: the judgement the pool makes, run without taking a lease or dialling the next one, so the witness sees the hand-back rather than a fresh connection.
#[cfg(test)]
pub(crate) fn lane_handed_back(dial: &QuicDial) -> bool {
    pool().stream(dial).is_none()
}

/// The lane a dial would be handed, read without judging it: a witness that retired what it was looking at would hide the leak it names.
#[cfg(test)]
fn peek(dial: &QuicDial) -> Option<PooledConn> {
    let key = PoolKey::of(dial)?;
    pool()
        .inner
        .lock()
        .ok()
        .and_then(|pool| pool.get(&key).cloned())
}

/// The long-header version a v1-only path is primed with: a bait carries the v2 version and the minimum Initial size, and a v1 server answers it with a version negotiation instead of a handshake.
pub(crate) const QUIC_V2_VERSION: u32 = 0x6b33_43cf;
pub(crate) const QUIC_V2_BAIT_LEN: usize = 1200;
pub(crate) const QUIC_V2_BAIT_WAIT: Duration = Duration::from_millis(600);
pub(crate) const QUIC_V2_VERIFY_WAIT: Duration = Duration::from_millis(500);
pub(crate) const QUIC_V2_BAIT_TRIES: usize = 2;

fn quic_varint2(value: u64) -> [u8; 2] {
    (((value & 0x3fff) as u16) | 0x4000).to_be_bytes()
}

pub(crate) fn build_version_bait() -> [u8; QUIC_V2_BAIT_LEN] {
    let mut dcid = [0u8; 8];
    let mut scid = [0u8; 8];
    let mut packet_number = [0u8; 4];
    let _ = crate::entropy::fill(&mut dcid);
    let _ = crate::entropy::fill(&mut scid);
    let _ = crate::entropy::fill(&mut packet_number);

    let mut bait = [0u8; QUIC_V2_BAIT_LEN];
    let mut at = 0;
    bait[at] = 0xc3;
    at += 1;
    bait[at..at + 4].copy_from_slice(&QUIC_V2_VERSION.to_be_bytes());
    at += 4;
    bait[at] = dcid.len() as u8;
    at += 1;
    bait[at..at + dcid.len()].copy_from_slice(&dcid);
    at += dcid.len();
    bait[at] = scid.len() as u8;
    at += 1;
    bait[at..at + scid.len()].copy_from_slice(&scid);
    at += scid.len();
    bait[at] = 0;
    at += 1;
    let remaining = QUIC_V2_BAIT_LEN - at - 2;
    bait[at..at + 2].copy_from_slice(&quic_varint2(remaining as u64));
    at += 2;
    bait[at..at + packet_number.len()].copy_from_slice(&packet_number);
    bait
}

pub(crate) fn send_version_bait(sock: &Datagram, peer: SocketAddr, wait: Duration, tries: usize) {
    let bait = build_version_bait();
    let mut answer = [0u8; 2048];
    for _ in 0..tries.max(1) {
        if sock.send_to(&bait, peer).is_err() {
            return;
        }
        let _ = sock.set_read_timeout(Some(wait));
        match sock.recv_from(&mut answer) {
            Err(error) if crate::proxy::is_timeout(&error) => {}
            _ => return,
        }
    }
}

fn build_pooled(dial: &QuicDial) -> Option<PooledConn> {
    build_pooled_within(dial, HANDSHAKE_TIMEOUT)
}

fn build_pooled_within(dial: &QuicDial, budget: Duration) -> Option<PooledConn> {
    let built = crate::foxy::debug_on().then(Instant::now);
    // One attempt per resolved address: the first answer is not always the reachable one.
    let peers = crate::proxy::resolve_edge_addrs(&dial.address, dial.port)?;
    let resolved = built.map(|_| Instant::now());
    build_pooled_peers_within(dial, budget, peers, built, resolved)
}

fn build_pooled_peers_within(
    dial: &QuicDial,
    budget: Duration,
    peers: Vec<SocketAddr>,
    built: Option<Instant>,
    resolved: Option<Instant>,
) -> Option<PooledConn> {
    let roots = dial.roots.as_deref().unwrap_or(&[]);
    // One hop per connection, not per address. An HTTP hop is TCP-only: refusing beats bypassing the proxy.
    let relay = match dial.upstream.as_ref() {
        Some(proxy) if proxy.http() => return None,
        Some(proxy) => Some(crate::foxy::associate_udp(proxy)?),
        None => None,
    };
    let flow = flow_options(dial);
    let source = crate::proxy::flow_source().ok()?;
    let deadline = Instant::now() + budget;
    for peer in peers {
        let wildcard = if peer.is_ipv6() {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        };
        // A plain lane binds the kernel-picked source so the route poll compares an address, not a wildcard.
        let (sock, local) = if let Some((_, via)) = relay.as_ref() {
            let Ok(wildcard) = wildcard.parse::<SocketAddr>() else {
                continue;
            };
            let Ok(sock) =
                crate::sockopt::bind_datagram_at_underlay(flow.as_deref(), wildcard, *via)
            else {
                continue;
            };
            let Ok(local) = sock.local_addr() else {
                continue;
            };
            (sock, local)
        } else if let Some(bound) = datagram_to_with_source(peer, flow.as_deref(), source) {
            bound
        } else {
            continue;
        };
        let sock = match relay.as_ref() {
            Some((control, via)) => Datagram::relayed(sock, *via, Arc::clone(control)),
            None => Datagram::plain(sock),
        }
        .with_options(flow.clone())
        .with_source(source);
        let bound = resolved.map(|_| Instant::now());
        // One bait bounds the opener to a single wait: a path that answers the v2 Initial ends it early, and one that ignores it costs the wait once, not once per retry. The bait spends the same deadline the handshake does.
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        if dial.quic_v2 {
            send_version_bait(&sock, peer, QUIC_V2_BAIT_WAIT.min(left), 1);
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        let Some((conn, _early)) = handshake_within(
            &sock,
            peer,
            local,
            &dial.host,
            roots,
            dial.ech_config_list.as_deref(),
            dial.default_cc,
            left,
            Some(&QuicServer::of(dial)),
        ) else {
            continue;
        };
        let handed = bound.map(|_| Instant::now());
        let table = Arc::new(Mutex::new(PooledState {
            sessions: HashMap::new(),
            opening: HashSet::new(),
            upload_done: HashSet::new(),
            reply_done: HashSet::new(),
            next_id: 0,
            pump: 0,
            next_pump: 0,
            // No thread yet: only a lease whose bytes the pump can hand over starts one, so a connection nobody rode and a flow that reads its own socket cost none.
            parked: Some(Instant::now()),
            net: Arc::new(AtomicU64::new(network_generation())),
            local,
        }));
        debug_pool(dial, built, resolved, bound, handed);
        return Some(PooledConn {
            conn: Arc::new(Mutex::new(conn)),
            table,
            sock: Arc::new(sock),
            peer,
            key: Arc::new(PoolKey {
                server: QuicServer::of(dial),
                source,
                options: flow,
            }),
        });
    }
    None
}

/// A blocked stream reader's wake: the connection driver bumps the sequence once the connection has bytes for that stream, so the reader does not wait a poll grain.
pub(crate) struct StreamRegistry {
    waiters: Mutex<HashMap<u64, std::sync::Weak<StreamWake>>>,
}

impl StreamRegistry {
    /// An empty reader wake table for one connection.
    pub(crate) fn new() -> Self {
        Self {
            waiters: Mutex::new(HashMap::new()),
        }
    }

    /// Register a blocked read on `id`.
    pub(crate) fn waiter(self: &Arc<Self>, id: u64) -> Arc<StreamWaiter> {
        let wake = Arc::new(StreamWake {
            seq: Mutex::new(0),
            wake: Condvar::new(),
        });
        if let Ok(mut waiters) = self.waiters.lock() {
            waiters.insert(id, Arc::downgrade(&wake));
        }
        Arc::new(StreamWaiter {
            id,
            registry: Arc::clone(self),
            wake,
        })
    }

    /// Wake readers whose streams the connection just made readable.
    pub(crate) fn wake_ready(&self, conn: &mut QuicheConnection) {
        let Ok(waiters) = self.waiters.lock() else {
            return;
        };
        if waiters.is_empty() {
            return;
        }
        if conn.is_closed() || conn.is_draining() {
            for weak in waiters.values() {
                if let Some(wake) = weak.upgrade() {
                    wake.notify();
                }
            }
            return;
        }
        for id in conn.readable() {
            if let Some(wake) = waiters.get(&id).and_then(std::sync::Weak::upgrade) {
                wake.notify();
            }
        }
    }
}

struct StreamWake {
    seq: Mutex<u64>,
    wake: Condvar,
}

impl StreamWake {
    fn seq(&self) -> u64 {
        *self
            .seq
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn notify(&self) {
        let mut seq = self
            .seq
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *seq = seq.wrapping_add(1);
        self.wake.notify_all();
    }

    fn wait(&self, seen: u64, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        let mut seq = self
            .seq
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        loop {
            if *seq != seen {
                return;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return;
            }
            match self.wake.wait_timeout(seq, left) {
                Ok((guard, _)) => seq = guard,
                Err(poison) => {
                    let _ = poison.into_inner();
                    return;
                }
            }
        }
    }
}

/// One stream's wake handle.
pub(crate) struct StreamWaiter {
    id: u64,
    registry: Arc<StreamRegistry>,
    wake: Arc<StreamWake>,
}

impl StreamWaiter {
    fn seq(&self) -> u64 {
        self.wake.seq()
    }

    fn wait(&self, seen: u64, timeout: Duration) {
        self.wake.wait(seen, timeout);
    }
}

impl Drop for StreamWaiter {
    fn drop(&mut self) {
        if let Ok(mut waiters) = self.registry.waiters.lock() {
            let remove = waiters.get(&self.id).is_some_and(|weak| {
                weak.upgrade()
                    .is_some_and(|wake| Arc::ptr_eq(&wake, &self.wake))
            });
            if remove {
                waiters.remove(&self.id);
            }
        }
    }
}

/// One VLESS session on a serving connection: stream bytes through the shared connection lock.
#[derive(Clone)]
pub(crate) struct QuicStream {
    conn: Arc<Mutex<QuicheConnection>>,
    sock: Arc<Datagram>,
    id: u64,
    meter: crate::stats::Meter,
    /// The peer's FIN can arrive with the last bytes, and `Read` has nowhere to report it; keeping it makes the next read the EOF instead of a read the poll repeats.
    peer_fin: Arc<AtomicBool>,
    /// Our FIN was accepted by the connection, so a relay that ended gracefully must not reset it.
    fin_sent: Arc<AtomicBool>,
    /// One H3 server preface per connection: the first request stream sends it, and a client-side
    /// handle starts true because it must never send one.
    prefaced: Arc<Mutex<bool>>,
    /// The request clock this stream's reads and writes refresh.
    activity: Arc<Activity>,
    /// Set by the serving driver when it stops: a worker parked in a read or write leaves instead of holding the socket past the loop.
    stop: Arc<AtomicBool>,
    /// A partial frame spent its send deadline: the next `write_all` retry fails instead of starting a second wait.
    stalled: Arc<AtomicBool>,
    /// A client-side relay lane takes the connection lock instead of spinning off it: the driver's hold is one batch, and a lock answer is not a window.
    blocking_send: bool,
    /// Whether a short read flushes egress for the window update; a carrier whose driver coalesces ACKs handles it there instead.
    flush_on_read: bool,
    /// Whether an empty relay read waits for the connection driver's drained wake instead of socket readability.
    drained_wait: bool,
    /// Relayed bytes consumed since the last window-update flush.
    read_unflushed: usize,
    /// How long a flow-control-blocked write waits before asking quiche again.
    window_poll: Duration,
    /// The connection's reader wake, when its driver announces readable streams.
    waiter: Option<Arc<StreamWaiter>>,
    /// The serving connection's identity, absent on a client-side handle whose sessions no listener owns.
    owner: Option<Arc<ConnectionToken>>,
}

/// How long one stream read polls quiche before idling: FIN and close land inside the next quantum.
const STREAM_QUANTUM: Duration = Duration::from_millis(100);

/// Consumed relayed bytes between window-update flushes: a quarter of the initial stream window keeps the peer's credit open without an egress sweep after every full read.
const WINDOW_UPDATE_BYTES: usize = MAX_STREAM_DATA as usize / 4;

/// What a flow-control-blocked writer waits before it asks quiche again: the window reopens on an ack that lands in microseconds, and a quantum of 5 ms caps a stream at window/quantum.
const SEND_POLL: Duration = Duration::from_micros(250);

/// Between polls of quiche state, so a waiting read never holds the connection lock.
const STREAM_POLL: Duration = Duration::from_millis(5);

impl Read for QuicStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.peer_fin.load(Ordering::Relaxed) {
            return Ok(0);
        }
        if self.stop.load(Ordering::Relaxed) {
            return Ok(0);
        }
        // An empty read in a lane step hands the lane back to the pool's readiness wait; sleeping a grain here holds a worker that the datagram filling this stream cannot wake.
        let relayed = crate::proxy::relay_step_owns_poll();
        let quantum = if relayed {
            crate::budgets::RELAY_POLL
        } else {
            STREAM_QUANTUM
        };
        let deadline = Instant::now() + quantum;
        loop {
            let seen = if relayed {
                None
            } else {
                self.waiter.as_deref().map(StreamWaiter::seq)
            };
            match self.conn.lock() {
                Ok(mut conn) => {
                    let (n, fin) = match conn.stream_recv(self.id, buf) {
                        Ok(got) => got,
                        Err(quiche::Error::Done) => (0, false),
                        Err(quiche::Error::StreamReset(code)) => {
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::ConnectionReset,
                                format!("quic stream reset: {code}"),
                            ));
                        }
                        Err(error) => {
                            return Err(std::io::Error::other(format!(
                                "quic stream read: {error:?}"
                            )));
                        }
                    };
                    if n > 0 {
                        self.peer_fin.store(fin, Ordering::Relaxed);
                        self.activity.touch();
                        if self.flush_on_read {
                            self.read_unflushed += n;
                            if !relayed || fin || self.read_unflushed >= WINDOW_UPDATE_BYTES {
                                self.read_unflushed = 0;
                                flush_egress(&mut conn, &self.sock);
                            }
                        }
                        self.meter.read(n);
                        return Ok(n);
                    }
                    if fin {
                        self.peer_fin.store(true, Ordering::Relaxed);
                        return Ok(0);
                    }
                    if conn.is_closed() {
                        return Err(std::io::Error::from(std::io::ErrorKind::ConnectionReset));
                    }
                }
                Err(_) => {
                    return Err(std::io::Error::other("quic connection lock poisoned"));
                }
            }
            if relayed {
                self.note_datagram_wait();
                // The pump thread reads this socket too and can take the datagram this wait arms for, so the park keeps a quantum behind the descriptor wake.
                crate::proxy::note_carrier_idle(STREAM_QUANTUM);
                return Err(std::io::Error::from(std::io::ErrorKind::WouldBlock));
            }
            if Instant::now() >= deadline {
                return Err(std::io::Error::from(std::io::ErrorKind::WouldBlock));
            }
            let left = deadline.saturating_duration_since(Instant::now());
            let wait = STREAM_POLL.min(left);
            match (&self.waiter, seen) {
                (Some(waiter), Some(seen)) => waiter.wait(seen, wait),
                _ => std::thread::sleep(wait),
            }
        }
    }
}

impl Write for QuicStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.stop.load(Ordering::Relaxed) {
            return Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe));
        }
        if self.stalled.load(Ordering::Relaxed) {
            return Err(std::io::Error::from(std::io::ErrorKind::TimedOut));
        }
        // The lock covers one send each: a flow-control wait must not hold it, or ACKs stop arriving.
        let deadline = Instant::now() + SEND_WAIT;
        let mut sent = 0;
        while sent < buf.len() {
            match self.send_once(&buf[sent..], true) {
                Ok(0) => {
                    if Instant::now() >= deadline {
                        if sent > 0 {
                            self.stalled.store(true, Ordering::Relaxed);
                            return Ok(sent);
                        }
                        return Err(std::io::Error::other("quic stream send timed out"));
                    }
                    std::thread::sleep(SEND_POLL);
                }
                Ok(n) => {
                    sent += n;
                    self.meter.write(n);
                    self.activity.touch();
                }
                Err(error) => {
                    if sent > 0 {
                        return Ok(sent);
                    }
                    return Err(error);
                }
            }
        }
        Ok(buf.len())
    }

    fn write_vectored(&mut self, bufs: &[std::io::IoSlice<'_>]) -> std::io::Result<usize> {
        let total = bufs.iter().map(|buf| buf.len()).sum::<usize>();
        if total == 0 {
            return Ok(0);
        }
        if self.stop.load(Ordering::Relaxed) {
            return Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe));
        }
        if self.stalled.load(Ordering::Relaxed) {
            return Err(std::io::Error::from(std::io::ErrorKind::TimedOut));
        }
        let deadline = Instant::now() + SEND_WAIT;
        let mut sent = 0;
        while sent < total {
            match self.send_vectored_once(bufs, sent) {
                Ok(0) => {
                    if Instant::now() >= deadline {
                        if sent > 0 {
                            self.stalled.store(true, Ordering::Relaxed);
                            return Ok(sent);
                        }
                        return Err(std::io::Error::other("quic stream send timed out"));
                    }
                    std::thread::sleep(SEND_POLL);
                }
                Ok(n) => {
                    sent += n;
                    self.meter.write(n);
                    self.activity.touch();
                }
                Err(error) => {
                    if sent > 0 {
                        return Ok(sent);
                    }
                    return Err(error);
                }
            }
        }
        Ok(total)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        let Ok(mut conn) = self.conn.lock() else {
            return Err(std::io::Error::other("quic connection lock poisoned"));
        };
        flush_egress(&mut conn, &self.sock);
        Ok(())
    }
}

impl crate::proxy::LaneWrite for QuicStream {
    fn push(&mut self, data: &[u8]) -> crate::proxy::Push {
        if !data.is_empty() && self.stalled.load(Ordering::Relaxed) {
            return crate::proxy::Push::Lost;
        }
        match self.try_write(data) {
            Ok(0) => crate::proxy::Push::Parked,
            Ok(n) => crate::proxy::Push::Took(n),
            Err(error) if crate::proxy::is_timeout(&error) => crate::proxy::Push::Parked,
            Err(_) => crate::proxy::Push::Lost,
        }
    }

    fn wait_room(&mut self, turn: Duration) {
        std::thread::sleep(turn.min(self.window_poll));
    }
}

impl crate::proxy::Duplicate for QuicStream {
    /// Two handles of one stream: the clone shares the connection and the id and costs no
    /// syscall, and neither half holds a lock across the wait the other direction wants.
    fn duplicate(&self) -> Option<Self> {
        Some(self.clone())
    }
}

impl QuicStream {
    /// The descriptor a relay step's empty read waits on. A stream's own readiness is invisible to
    /// the kernel, so a lane parked on the clock re-reads it once a poll grain and caps a flow at
    /// `window / grain`; the lane parked on the lane's datagram socket is woken by the batch that
    /// filled the stream, and a wake meant for another stream costs one `stream_recv` that says done.
    fn note_datagram_wait(&self) {
        if let Some(sock) = self.sock.waits_here() {
            if self.drained_wait {
                crate::proxy::note_drained_wait(crate::proxy::wait_key(sock));
            } else {
                crate::proxy::note_wait_fd(crate::proxy::wait_key(sock));
            }
        }
    }

    /// A stream handle built by a carrier that owns its own ids: the caller opens the stream first
    /// and keeps it live until both directions end.
    pub(crate) fn new(
        conn: Arc<Mutex<QuicheConnection>>,
        sock: Arc<Datagram>,
        id: u64,
        meter: crate::stats::Meter,
    ) -> Self {
        Self {
            conn,
            sock,
            id,
            meter,
            peer_fin: Arc::new(AtomicBool::new(false)),
            fin_sent: Arc::new(AtomicBool::new(false)),
            prefaced: Arc::new(Mutex::new(true)),
            activity: Arc::new(Activity::new()),
            stop: Arc::new(AtomicBool::new(false)),
            stalled: Arc::new(AtomicBool::new(false)),
            blocking_send: false,
            flush_on_read: true,
            drained_wait: false,
            read_unflushed: 0,
            window_poll: crate::budgets::RELAY_POLL,
            waiter: None,
            owner: None,
        }
    }

    /// Drive this handle's reads and writes from the caller's stop, so a worker leaves with the loop
    /// that owns the connection instead of holding the socket past it.
    pub(crate) fn with_stop(mut self, stop: Arc<AtomicBool>) -> Self {
        self.stop = stop;
        self
    }

    /// A client lane waits for the connection lock its driver holds for one batch instead of
    /// treating the contention as a full window and sleeping a relay poll.
    pub(crate) fn with_blocking_send(mut self) -> Self {
        self.blocking_send = true;
        self
    }

    /// Let the connection driver flush read-side updates with the ACKs it coalesces.
    pub(crate) fn with_deferred_read_flush(mut self) -> Self {
        self.flush_on_read = false;
        self
    }

    /// Wake this stream's blocking reads when the connection driver sees it readable.
    pub(crate) fn with_registry(mut self, registry: &Arc<StreamRegistry>) -> Self {
        self.waiter = Some(registry.waiter(self.id));
        self
    }

    /// A relayed read parks on the driver's drained wait instead of a per-stream condvar.
    pub(crate) fn detach_waiter(&mut self) {
        self.waiter = None;
        self.drained_wait = true;
    }

    /// A lone client lane has no other lane to yield to, so it waits the send quantum; a pooled
    /// lane keeps the relay's turn, where the other lanes and workers are already contending.
    pub(crate) fn with_lone_lane(mut self, lone: bool) -> Self {
        if lone {
            self.window_poll = SEND_POLL;
        }
        self
    }

    /// The request clock this stream's two directions share.
    pub(crate) fn activity(&self) -> Arc<Activity> {
        Arc::clone(&self.activity)
    }

    /// The serving connection this stream arrived on, which a session binds to.
    pub(crate) fn owner(&self) -> Option<Arc<ConnectionToken>> {
        self.owner.clone()
    }

    /// Move this stream's connection to `new_local`, as a pooled lease can: spare SCIDs are issued
    /// first, so a fresh path has IDs to walk on, and the packet the next drive flushes leaves from
    /// the new source while the stream id survives.
    #[allow(dead_code)]
    pub(crate) fn migrate_source(&self, new_local: SocketAddr) -> std::io::Result<u64> {
        let Ok(mut conn) = self.conn.lock() else {
            return Err(std::io::Error::other("quic connection lock poisoned"));
        };
        issue_two_scids(&mut conn, quiche::MAX_CONN_ID_LEN)?;
        let at = conn
            .migrate_source(new_local)
            .map_err(|error| std::io::Error::other(format!("quic migrate: {error:?}")))?;
        flush_egress(&mut conn, &self.sock);
        Ok(at)
    }

    /// Counts both directions against the caller's meters, keeping any an earlier layer already set.
    /// Adds counters to the stream while keeping the ones it already carries.
    pub(crate) fn with_meter(mut self, meter: crate::stats::Meter) -> Self {
        self.meter = self.meter.merged(meter);
        self
    }

    /// One non-blocking send flight: no room answers zero, so a relay lane parks instead of a worker.
    pub(crate) fn try_write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.stop.load(Ordering::Relaxed) {
            return Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe));
        }
        if self.stalled.load(Ordering::Relaxed) {
            return Err(std::io::Error::from(std::io::ErrorKind::TimedOut));
        }
        let n = self.send_once(buf, self.blocking_send)?;
        if n > 0 {
            self.meter.write(n);
            self.activity.touch();
        }
        Ok(n)
    }

    fn send_vectored_once(
        &mut self,
        bufs: &[std::io::IoSlice<'_>],
        mut skip: usize,
    ) -> std::io::Result<usize> {
        let Ok(mut conn) = self.conn.lock() else {
            return Err(std::io::Error::other("quic connection lock poisoned"));
        };
        if conn.is_closed() || conn.is_draining() {
            return Err(std::io::Error::from(std::io::ErrorKind::ConnectionReset));
        }
        let mut written = 0usize;
        'parts: for buf in bufs {
            let mut data: &[u8] = buf;
            if skip >= data.len() {
                skip -= data.len();
                continue;
            }
            data = &data[skip..];
            skip = 0;
            while !data.is_empty() {
                match conn.stream_send(self.id, data, false) {
                    Ok(0) => break 'parts,
                    Ok(n) => {
                        written += n;
                        data = &data[n..];
                    }
                    Err(quiche::Error::Done) if conn.is_closed() || conn.is_draining() => {
                        if written > 0 {
                            flush_egress(&mut conn, &self.sock);
                            return Ok(written);
                        }
                        return Err(std::io::Error::from(std::io::ErrorKind::ConnectionReset));
                    }
                    Err(quiche::Error::Done) => break 'parts,
                    Err(error) => {
                        if written > 0 {
                            flush_egress(&mut conn, &self.sock);
                            return Ok(written);
                        }
                        return Err(std::io::Error::other(format!(
                            "quic stream send: {error:?}"
                        )));
                    }
                }
            }
        }
        if written > 0 {
            flush_egress(&mut conn, &self.sock);
        }
        Ok(written)
    }

    /// One send flight without holding the lock across the wait behind it.
    fn send_once(&mut self, buf: &[u8], wait: bool) -> std::io::Result<usize> {
        let mut conn = if wait {
            match self.conn.lock() {
                Ok(conn) => conn,
                Err(_) => {
                    return Err(std::io::Error::other("quic connection lock poisoned"));
                }
            }
        } else {
            match self.conn.try_lock() {
                Ok(conn) => conn,
                Err(std::sync::TryLockError::WouldBlock) => return Ok(0),
                Err(std::sync::TryLockError::Poisoned(_)) => {
                    return Err(std::io::Error::other("quic connection lock poisoned"));
                }
            }
        };
        // A closed or draining connection cannot progress: fail the write instead of parking it for SEND_WAIT.
        if conn.is_closed() || conn.is_draining() {
            return Err(std::io::Error::from(std::io::ErrorKind::ConnectionReset));
        }
        match conn.stream_send(self.id, buf, false) {
            Ok(n) => {
                flush_egress(&mut conn, &self.sock);
                Ok(n)
            }
            Err(quiche::Error::Done) if conn.is_closed() || conn.is_draining() => {
                Err(std::io::Error::from(std::io::ErrorKind::ConnectionReset))
            }
            Err(quiche::Error::Done) => Ok(0),
            Err(error) => Err(std::io::Error::other(format!(
                "quic stream send: {error:?}"
            ))),
        }
    }

    /// Half-close our direction: the peer reads everything sent, then EOF. A stream the peer already
    /// reset is finished, not a send to wait ten seconds for; and the wait itself takes the lock one
    /// poll at a time, so a lane finishing never parks every other stream behind it. `stream_finished`
    /// is the peer's FIN, not ours, so it cannot stand in for the FIN this call exists to send.
    pub(crate) fn fin(&self) -> bool {
        let deadline = Instant::now() + SEND_WAIT;
        loop {
            let outcome = {
                let Ok(mut conn) = self.conn.lock() else {
                    return false;
                };
                if conn.is_closed() || conn.is_draining() {
                    Some(false)
                } else {
                    match conn.stream_send(self.id, &[], true) {
                        Ok(_) => {
                            flush_egress(&mut conn, &self.sock);
                            Some(true)
                        }
                        Err(quiche::Error::Done) if conn.stream_finished(self.id) => Some(true),
                        Err(quiche::Error::Done) => None,
                        Err(_) => Some(false),
                    }
                }
            };
            match outcome {
                Some(done) => {
                    if done {
                        self.fin_sent.store(true, Ordering::Relaxed);
                    }
                    return done;
                }
                None if Instant::now() >= deadline => return false,
                None => std::thread::sleep(STREAM_POLL),
            }
        }
    }

    pub(crate) fn fin_sent(&self) -> bool {
        self.fin_sent.load(Ordering::Relaxed)
    }

    /// Stop the stream in both directions; the connection itself is untouched.
    pub(crate) fn close(&self) {
        stop_stream(&self.conn, &self.sock, self.id);
    }
    /// Close the whole connection with an HTTP/3 application error: a frame a request stream may not carry is a connection error, not a stream reset.
    pub(crate) fn close_connection(&self, code: u64) {
        if let Ok(mut conn) = self.conn.lock() {
            let _ = conn.close(true, code, b"");
            flush_egress(&mut conn, &self.sock);
        }
    }

    /// Stop reading while keeping the send direction, so a FIN already sent is not reset.
    pub(crate) fn shutdown_read(&self) {
        if let Ok(mut conn) = self.conn.lock() {
            let _ = conn.stream_shutdown(self.id, quiche::Shutdown::Read, 0);
            flush_egress(&mut conn, &self.sock);
        }
    }

    /// Stop reading with H3's no-error code after a complete response.
    pub(crate) fn shutdown_read_h3(&self) {
        if let Ok(mut conn) = self.conn.lock() {
            let _ = conn.stream_shutdown(self.id, quiche::Shutdown::Read, 0x0100);
            flush_egress(&mut conn, &self.sock);
        }
    }

    /// The H3 server preface, once per connection: SETTINGS and the QPACK hellos ride the server's
    /// unidirectional ids, and a second control stream would be a connection error.
    pub(crate) fn preface_h3(&self) -> bool {
        let Ok(mut done) = self.prefaced.lock() else {
            return false;
        };
        if *done {
            return true;
        }
        let Ok(mut conn) = self.conn.lock() else {
            return false;
        };
        if send_h3_server_opening(&mut conn, &self.sock) {
            *done = true;
            return true;
        }
        let _ = conn.close(false, 0x0102, b"preface");
        flush_egress(&mut conn, &self.sock);
        false
    }
}

/// One serving session: the QUIC connection behind one lock, the stream ids already handed out.
struct ServerConn {
    conn: Arc<Mutex<QuicheConnection>>,
    seen: Mutex<HashSet<u64>>,
    visit: AtomicU64,
    established: AtomicBool,
    gone: AtomicBool,
    prefaced: Arc<Mutex<bool>>,
    /// The serving loop's stop, so every stream on this connection leaves with the driver.
    stop: Arc<AtomicBool>,
    /// One per connection, cloned into every stream: what a session binds its lifetime to.
    owner: Arc<ConnectionToken>,
}

/// One serving connection's identity: a session bound to it ends when the last stream drops it.
#[derive(Default)]
pub(crate) struct ConnectionToken {
    closes: Mutex<ConnectionCloses>,
    closed: AtomicBool,
}

/// What ends with one serving connection, run once when its token closes or drops.
type ConnectionCloses = Vec<Box<dyn FnOnce() + Send>>;

impl ConnectionToken {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Records what ends with this connection: a session id's record cannot outlive its transport.
    pub(crate) fn on_close(&self, close: Box<dyn FnOnce() + Send>) {
        let mut closes = self
            .closes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.closed.load(Ordering::Acquire) {
            drop(closes);
            close();
            return;
        }
        closes.push(close);
    }

    /// Ends the sessions a shutdown must not wait for, before the last stream drops the token.
    pub(crate) fn close(&self) {
        let closes = {
            let mut closes = self
                .closes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            self.closed.store(true, Ordering::Release);
            std::mem::take(&mut *closes)
        };
        for close in closes {
            close();
        }
    }
}

impl Drop for ConnectionToken {
    fn drop(&mut self) {
        self.close();
    }
}

/// The per-stream entry point a VLESS inbound serves: one stream, one session, no shared state.
pub(crate) type Serve = Arc<dyn Fn(QuicStream) + Send + Sync>;

/// One stream a reap hands to a new worker: the connection, the stream id, the preface flag and the driver's stop.
type FreshStream = (
    Arc<Mutex<QuicheConnection>>,
    u64,
    Arc<Mutex<bool>>,
    Arc<AtomicBool>,
    Arc<ConnectionToken>,
);

/// One worker's claim on the driver's socket, returned even when the session panics so the stop drain cannot wait on a thread that already ended.
struct LiveGuard(Arc<AtomicUsize>);

impl Drop for LiveGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// The driver's two datagram scratch buffers and the tables one reap fills, passed as one so routing stays within the argument budget and a batch reuses its slots instead of allocating.
struct Scratch {
    buf: [u8; MAX_DATAGRAM],
    out: [u8; MAX_DATAGRAM],
    fresh: Vec<FreshStream>,
    learned: Vec<(Vec<u8>, Arc<ServerConn>)>,
    closed: Vec<Vec<u8>>,
    retired_owners: Vec<Arc<ConnectionToken>>,
    /// The stamp one reap writes on every state it visits, so a second key for that state is a load, not a scan.
    epoch: u64,
    /// The earliest timer a live connection wants, carried from the reap that read it to the wait it gates.
    deadline: Option<Instant>,
}

/// The driver: one UDP socket is read by this loop alone, so no packet is fed to the wrong connection.
pub(crate) fn serve_loop(
    sock: Datagram,
    config: &Arc<Mutex<quiche::Config>>,
    serve: &Serve,
    stop: &Arc<AtomicBool>,
) {
    let Ok(local) = sock.local_addr() else {
        return;
    };
    let sock = Arc::new(sock);
    let live = Arc::new(AtomicUsize::new(0));
    let mut routes = Routing::new();
    let mut scratch = Scratch {
        buf: [0u8; MAX_DATAGRAM],
        out: [0u8; MAX_DATAGRAM],
        fresh: Vec::new(),
        learned: Vec::new(),
        closed: Vec::new(),
        retired_owners: Vec::new(),
        epoch: 0,
        deadline: None,
    };
    #[cfg(target_os = "linux")]
    let mut batch = Batch::new();
    while !stop.load(Ordering::Relaxed) {
        let start = Instant::now();
        // The deadline the last reap read: the same lock pass that answers the readable streams answers when the connection next needs a timer, so no visit pays a second walk of the table.
        let wait = scratch
            .deadline
            .map_or(Duration::from_millis(100), |deadline| {
                deadline
                    .saturating_duration_since(start)
                    .min(Duration::from_millis(100))
            })
            .max(Duration::from_millis(1));
        if !sock.refresh_read_timeout(wait) {
            break;
        }
        // A serving lane takes the queue in a batch where the platform has one: a burst of a dozen packets is one read, one lock per lane and one reap, not one of each per packet.
        #[cfg(target_os = "linux")]
        match recv_batch(&sock, &mut batch) {
            Drain::Read => {
                route_batch(
                    &sock,
                    local,
                    config,
                    &mut routes,
                    &mut batch,
                    &mut scratch.out,
                );
                reap(serve, &sock, &mut routes, &mut scratch, &live);
                continue;
            }
            Drain::Empty => {
                reap(serve, &sock, &mut routes, &mut scratch, &live);
                continue;
            }
            Drain::Unbatchable => {}
            // A socket that coalesces must not be read one segment wide.
            Drain::Unreadable => break,
        }
        match sock.recv_from(&mut scratch.buf) {
            Ok((n, from)) => {
                let Scratch { buf, out, .. } = &mut scratch;
                route(&sock, local, config, &mut routes, &mut buf[..n], out, from);
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) => {}
            Err(_) => break,
        }
        reap(serve, &sock, &mut routes, &mut scratch, &live);
    }
    for state in routes.conns.values() {
        state.stop.store(true, Ordering::SeqCst);
        if let Ok(mut conn) = state.conn.lock() {
            let _ = conn.close(false, 0, b"");
            flush_egress(&mut conn, sock.as_ref());
        }
        state.owner.close();
    }
    let drain_deadline = Instant::now() + Duration::from_secs(5);
    while live.load(Ordering::SeqCst) != 0 && Instant::now() < drain_deadline {
        std::thread::sleep(Duration::from_millis(1));
    }
    let left = live.load(Ordering::SeqCst);
    if left != 0 {
        eprintln!("quic: {left} stream handlers still running at shutdown");
    }
    // A stream handler holds a socket clone; wait a bounded time for the last one to drop it.
    let release_deadline = Instant::now() + Duration::from_secs(5);
    while Arc::strong_count(&sock) > 1 && Instant::now() < release_deadline {
        std::thread::sleep(Duration::from_millis(1));
    }
    let held = Arc::strong_count(&sock).saturating_sub(1);
    if held != 0 {
        eprintln!("quic: {held} socket references still held at shutdown");
    }
}

/// Source IDs quiche issues mid-connection: any packet may carry one, so every new one routes.
fn learn_ids(
    conns: &mut HashMap<Vec<u8>, Arc<ServerConn>>,
    state: &Arc<ServerConn>,
    conn: &QuicheConnection,
) {
    for id in conn.source_ids() {
        if !conns.contains_key(id.as_ref()) {
            conns.insert(id.as_ref().to_vec(), Arc::clone(state));
        }
    }
}

/// The routing key a packet carries, read without building a header: a short-header DCID is the fixed-width server id at a known offset, and that is every packet on an established lane, so the lookup copies nothing and allocates nothing. A long header names its DCID length at byte five.
fn packet_key(buf: &[u8]) -> Option<&[u8]> {
    let first = *buf.first()?;
    if first & 0x80 == 0 {
        return buf.get(1..1 + quiche::MAX_CONN_ID_LEN);
    }
    let dcid_len = usize::from(*buf.get(5)?);
    if dcid_len > quiche::MAX_CONN_ID_LEN {
        return None;
    }
    buf.get(6..6 + dcid_len)
}

/// The routing table plus the one count per admitted connection, so an Initial does not scan its aliases.
struct Routing {
    conns: HashMap<Vec<u8>, Arc<ServerConn>>,
    lanes: usize,
    unverified: usize,
}

impl Routing {
    fn new() -> Self {
        Self {
            conns: HashMap::new(),
            lanes: 0,
            unverified: 0,
        }
    }

    fn retire(&mut self, retired: &Retired) {
        self.lanes = self.lanes.saturating_sub(retired.lanes);
        self.unverified = self
            .unverified
            .saturating_sub(retired.unverified)
            .saturating_sub(retired.verified);
    }
}

#[derive(Default)]
struct Retired {
    lanes: usize,
    unverified: usize,
    verified: usize,
}

/// One connection's close is counted once, while every key it owns leaves the table with it.
fn note_closed(state: &ServerConn, key: &[u8], scratch: &mut Scratch, retired: &mut Retired) {
    if !state.gone.swap(true, Ordering::Relaxed) {
        retired.lanes += 1;
        if !state.established.load(Ordering::Relaxed) {
            retired.unverified += 1;
        }
        scratch.retired_owners.push(Arc::clone(&state.owner));
    }
    scratch.closed.push(key.to_vec());
}

/// One packet to its connection, or to a new connection when it knocks with an Initial.
fn route(
    sock: &Datagram,
    local: SocketAddr,
    config: &Arc<Mutex<quiche::Config>>,
    routes: &mut Routing,
    buf: &mut [u8],
    out: &mut [u8],
    from: SocketAddr,
) {
    let Some(key) = packet_key(buf) else {
        return;
    };
    if let Some(state) = routes.conns.get(key).cloned() {
        let Ok(mut conn) = state.conn.lock() else {
            return;
        };
        let info = quiche::RecvInfo { from, to: local };
        let _ = conn.recv(buf, info);
        flush_egress(&mut conn, sock);
        learn_ids(&mut routes.conns, &state, &conn);
        if conn.is_established() && !state.established.swap(true, Ordering::Relaxed) {
            routes.unverified = routes.unverified.saturating_sub(1);
        }
        return;
    }
    // A short header names an established lane or nothing: only a long header can open one.
    if buf.first().is_none_or(|first| first & 0x80 == 0) {
        return;
    }
    let Ok(header) = quiche::Header::from_slice(buf, quiche::MAX_CONN_ID_LEN) else {
        return;
    };
    if header.ty != quiche::Type::Initial {
        return;
    }
    if !quiche::version_is_supported(header.version) {
        if let Ok(len) = quiche::negotiate_version(&header.scid, &header.dcid, out) {
            let _ = sock.send_to(&out[..len], from);
        }
        return;
    }
    // A verified handshake keeps a reserved share of the table: unverified Initials cannot take every slot.
    if routes.lanes >= MAX_SERVER_CONNECTIONS || routes.unverified >= MAX_UNVERIFIED_CONNECTIONS {
        return;
    }
    // Server SCIDs are the parse length, so short-header DCIDs read exactly, not into payload.
    let mut scid = [0u8; quiche::MAX_CONN_ID_LEN];
    if crate::entropy::fill(&mut scid).is_none() {
        return;
    }
    let cid = quiche::ConnectionId::from_ref(&scid);
    let Ok(mut guard) = config.lock() else {
        return;
    };
    let Ok(mut conn) = quiche::accept_with_buf_factory::<crate::quic::BytesBufFactory>(
        &cid, None, local, from, &mut guard,
    ) else {
        return;
    };
    drop(guard);
    let info = quiche::RecvInfo { from, to: local };
    if conn.recv(buf, info).is_err() {
        return;
    }
    issue_spare_scids_len(&mut conn, sock, out, quiche::MAX_CONN_ID_LEN);
    flush_egress(&mut conn, sock);
    let established = conn.is_established();
    let state = Arc::new(ServerConn {
        conn: Arc::new(Mutex::new(conn)),
        seen: Mutex::new(HashSet::new()),
        visit: AtomicU64::new(0),
        established: AtomicBool::new(established),
        gone: AtomicBool::new(false),
        prefaced: Arc::new(Mutex::new(false)),
        stop: Arc::new(AtomicBool::new(false)),
        owner: ConnectionToken::new(),
    });
    if let Ok(guard) = state.conn.lock() {
        learn_ids(&mut routes.conns, &state, &guard);
    }
    routes.conns.insert(scid.to_vec(), Arc::clone(&state));
    routes.conns.insert(header.dcid.as_ref().to_vec(), state);
    routes.lanes += 1;
    if !established {
        routes.unverified += 1;
    }
}

/// A whole receive batch, one lock per run of datagrams for the same lane. A burst for one lane is what a data frame is, so the common batch pays one lock, one `learn_ids` pass per run and one egress sweep for the run, not one of each per packet. A lane's run keeps the kernel's order; a run for another lane starts its own.
#[cfg(target_os = "linux")]
fn route_batch(
    sock: &Datagram,
    local: SocketAddr,
    config: &Arc<Mutex<quiche::Config>>,
    routes: &mut Routing,
    batch: &mut Batch,
    out: &mut [u8],
) {
    let mut at = 0;
    while at < batch.len() {
        let Some(key) = batch.key(at) else {
            at += 1;
            continue;
        };
        let Some(state) = routes.conns.get(key).cloned() else {
            // A lane the table does not hold: one datagram through the path that may accept or negotiate.
            let Some((bytes, from)) = batch.at(at) else {
                at += 1;
                continue;
            };
            route(sock, local, config, routes, bytes, out, from);
            at += 1;
            continue;
        };
        let mut end = at + 1;
        while end < batch.len() {
            if batch.key(end) != Some(key) {
                break;
            }
            end += 1;
        }
        if let Ok(mut conn) = state.conn.lock() {
            const ACK_BATCH: usize = 16;
            let mut acked = 0usize;
            for index in at..end {
                let Some((bytes, from)) = batch.at(index) else {
                    continue;
                };
                let info = quiche::RecvInfo { from, to: local };
                let _ = conn.recv(bytes, info);
                acked += 1;
                // Flush every `ACK_BATCH` packets so a coalesced burst does not hold the peer's ACK clock.
                if acked == ACK_BATCH {
                    learn_ids(&mut routes.conns, &state, &conn);
                    flush_egress(&mut conn, sock);
                    acked = 0;
                }
            }
            if acked > 0 {
                learn_ids(&mut routes.conns, &state, &conn);
                flush_egress(&mut conn, sock);
            }
            if conn.is_established() && !state.established.swap(true, Ordering::Relaxed) {
                routes.unverified = routes.unverified.saturating_sub(1);
            }
        }
        at = end;
    }
}

/// New peer streams to sessions, finished ones out of the table, dead connections dropped. One lock per connection covers the closed, timer, source-id and readable questions, and the tables live across calls so a busy connection does not pay for them again on every visit.
#[allow(clippy::too_many_lines)]
fn reap(
    serve: &Serve,
    sock: &Arc<Datagram>,
    routes: &mut Routing,
    scratch: &mut Scratch,
    live: &Arc<AtomicUsize>,
) {
    scratch.fresh.clear();
    scratch.learned.clear();
    scratch.closed.clear();
    scratch.retired_owners.clear();
    scratch.epoch = scratch.epoch.wrapping_add(1);
    let epoch = scratch.epoch;
    let mut deadline = None;
    let mut retired = Retired::default();
    // A state is keyed once per connection id, so the stamp keeps one connection's questions asked once.
    for (key, state) in &routes.conns {
        if state.visit.load(Ordering::Relaxed) == epoch {
            // A closed connection still owes every key it routes: they leave together.
            if state.gone.load(Ordering::Relaxed) {
                scratch.closed.push(key.clone());
            }
            continue;
        }
        state.visit.store(epoch, Ordering::Relaxed);
        let Ok(mut conn) = state.conn.lock() else {
            continue;
        };
        if conn.is_closed() {
            note_closed(state, key, scratch, &mut retired);
            continue;
        }
        if conn.timeout().is_some_and(|left| left.is_zero()) {
            conn.on_timeout();
            flush_egress(&mut conn, sock);
            if conn.is_closed() {
                note_closed(state, key, scratch, &mut retired);
                continue;
            }
        }
        if let Some(at) = conn.timeout_instant() {
            deadline = Some(deadline.map_or(at, |soonest: Instant| soonest.min(at)));
        }
        // New source IDs first: a packet carrying one must route on the next datagram.
        for id in conn.source_ids() {
            if !routes.conns.contains_key(id.as_ref()) {
                scratch
                    .learned
                    .push((id.as_ref().to_vec(), Arc::clone(state)));
            }
        }
        if conn.is_established() && !state.established.swap(true, Ordering::Relaxed) {
            retired.verified += 1;
        }
        if !conn.is_established() {
            continue;
        }
        if let Ok(mut seen) = state.seen.lock() {
            let mut spawned = false;
            for stream in conn.readable() {
                // Client bidirectional streams only: the H3 opening rides unidirectional ones.
                if stream % 4 != 0 || !seen.insert(stream) {
                    continue;
                }
                scratch.fresh.push((
                    Arc::clone(&state.conn),
                    stream,
                    Arc::clone(&state.prefaced),
                    Arc::clone(&state.stop),
                    Arc::clone(&state.owner),
                ));
                spawned = true;
            }
            // A peer FIN ends only its own direction, so a stream leaves the set once both are closed: else the next readable pass serves it again and resets the half-finished answer.
            if spawned {
                seen.retain(|stream| !conn.stream_closed(*stream));
            }
        }
    }
    scratch.deadline = deadline;
    routes.retire(&retired);
    for (key, state) in scratch.learned.drain(..) {
        routes.conns.entry(key).or_insert(state);
    }
    for key in scratch.closed.drain(..) {
        routes.conns.remove(&key);
    }
    for owner in scratch.retired_owners.drain(..) {
        owner.close();
    }
    for (conn, stream, prefaced, stop, owner) in scratch.fresh.drain(..) {
        let session = QuicStream {
            conn,
            sock: Arc::clone(sock),
            id: stream,
            meter: crate::stats::Meter::default(),
            peer_fin: Arc::new(AtomicBool::new(false)),
            fin_sent: Arc::new(AtomicBool::new(false)),
            prefaced: Arc::clone(&prefaced),
            activity: Arc::new(Activity::new()),
            stop,
            stalled: Arc::new(AtomicBool::new(false)),
            blocking_send: false,
            flush_on_read: true,
            drained_wait: false,
            read_unflushed: 0,
            window_poll: crate::budgets::RELAY_POLL,
            waiter: None,
            owner: Some(owner),
        };
        let serve = Arc::clone(serve);
        live.fetch_add(1, Ordering::SeqCst);
        let guard = LiveGuard(Arc::clone(live));
        std::thread::spawn(move || {
            let _guard = guard;
            serve(session);
        });
    }
}

/// One connection, one stream, no pool thread: which reader owns a shared connection must not decide the proof.
#[cfg(test)]
pub(crate) fn direct_stream(
    host: &str,
    address: &str,
    port: u16,
    roots: &[Vec<u8>],
) -> Option<PooledStream> {
    let (sock, peer, local) = udp_to_server(address, port)?;
    direct_stream_on(Datagram::plain(sock), peer, local, host, roots)
}

/// The same stream over a caller-framed socket: how a loopback proves a relayed dial.
#[cfg(test)]
pub(crate) fn direct_stream_on(
    sock: Datagram,
    peer: SocketAddr,
    local: SocketAddr,
    host: &str,
    roots: &[Vec<u8>],
) -> Option<PooledStream> {
    let (conn, _early) = handshake_within(
        &sock,
        peer,
        local,
        host,
        roots,
        None,
        None,
        HANDSHAKE_TIMEOUT,
        None,
    )?;
    Some(PooledStream {
        conn: std::sync::Arc::new(std::sync::Mutex::new(conn)),
        sock: std::sync::Arc::new(sock),
        local,
        id: 4,
        activity: Arc::new(Activity::new()),
        // Built outside the pool: nothing to hand back when the lane ends.
        entry: None,
    })
}

/// One datagram off a loopback edge's socket, or nothing when none arrived.
#[cfg(test)]
pub(crate) fn server_poll(sock: &Datagram, buf: &mut [u8]) -> Option<(usize, SocketAddr)> {
    sock.set_read_timeout(Some(SERVER_POLL)).ok()?;
    match sock.recv_from(buf) {
        Ok(found) => Some(found),
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ) =>
        {
            None
        }
        Err(e) => panic!("loopback edge socket died: {e:?}"),
    }
}

/// Lets a waiting connection run its own timers and answer what it queued between packets.
#[cfg(test)]
pub(crate) fn server_idle(conn: &mut QuicheConnection, sock: &Datagram, out: &mut [u8]) {
    conn.on_timeout();
    while let Ok((written, info)) = conn.send(out) {
        let _ = sock.send_to(&out[..written], info.to);
    }
}

/// The loopback edge's half: its first Initial goes to quiche and the handshake is driven to completion.
#[cfg(test)]
pub(crate) fn server_accept(
    sock: &Datagram,
    local: SocketAddr,
    config: &mut quiche::Config,
) -> QuicheConnection {
    let mut buf = [0u8; MAX_DATAGRAM];
    let mut out = [0u8; MAX_DATAGRAM];
    let mut conn = loop {
        let Some((n, from)) = server_poll(sock, &mut buf) else {
            continue;
        };
        let Ok(header) = quiche::Header::from_slice(&mut buf[..n], 20) else {
            continue;
        };
        if header.ty != quiche::Type::Initial || header.version != quiche::PROTOCOL_VERSION {
            continue;
        }
        let mut scid = [0u8; 16];
        getrandom::fill(&mut scid).expect("random");
        let cid = quiche::ConnectionId::from_ref(&scid);
        let mut fresh = quiche::accept_with_buf_factory::<crate::quic::BytesBufFactory>(
            &cid, None, local, from, config,
        )
        .expect("accepts");
        let info = quiche::RecvInfo { from, to: local };
        fresh.recv(&mut buf[..n], info).expect("handshakes");
        while let Ok((written, info)) = fresh.send(&mut out) {
            let _ = sock.send_to(&out[..written], info.to);
        }
        break fresh;
    };
    while !conn.is_established() {
        if let Some((n, from)) = server_poll(sock, &mut buf) {
            let info = quiche::RecvInfo { from, to: local };
            conn.recv(&mut buf[..n], info).expect("drives");
            while let Ok((written, info)) = conn.send(&mut out) {
                let _ = sock.send_to(&out[..written], info.to);
            }
        } else {
            server_idle(&mut conn, sock, &mut out);
        }
    }
    conn
}

/// Mint two spare source IDs for a client to walk onto a migrated path with. Each ID gets an
/// independent reset token; the router SCID length is named by the caller.
fn issue_two_scids(conn: &mut QuicheConnection, len: usize) -> std::io::Result<()> {
    for _ in 0..2 {
        if conn.active_scids() >= 2 {
            break;
        }
        let mut scid = [0u8; quiche::MAX_CONN_ID_LEN];
        crate::entropy::fill(&mut scid[..len])
            .ok_or_else(|| std::io::Error::other("quic scid: no entropy"))?;
        let mut token = [0u8; 16];
        crate::entropy::fill(&mut token)
            .ok_or_else(|| std::io::Error::other("quic token: no entropy"))?;
        conn.new_scid(
            &quiche::ConnectionId::from_ref(&scid[..len]),
            u128::from_le_bytes(token),
            true,
        )
        .map_err(|error| std::io::Error::other(format!("quic scid: {error:?}")))?;
    }
    Ok(())
}

/// Issue spare source IDs a client can walk onto a migrated path with: without them a fresh path
/// has no destination ID to name it. Two per established connection is the number the migration
/// tests and the references walk; the transport limit `4` keeps a third spare if one retires.
pub(crate) fn issue_spare_scids(conn: &mut QuicheConnection, sock: &Datagram, out: &mut [u8]) {
    issue_spare_scids_len(conn, sock, out, SCID_LEN);
}

pub(crate) fn issue_spare_scids_len(
    conn: &mut QuicheConnection,
    sock: &Datagram,
    _out: &mut [u8],
    len: usize,
) {
    let _ = issue_two_scids(conn, len);
    flush_egress(conn, sock);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quic_dial_entropy_rides_the_shared_pool() {
        crate::entropy::drain_to_boundary();
        let start = crate::entropy::fills();
        for _ in 0..256 {
            let _ = entropy();
            let _ = gecko_seed();
        }
        assert_eq!(
            crate::entropy::fills() - start,
            2,
            "4096 dial bytes ride two fills"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn control_slots_are_aligned_for_cmsghdr() {
        let batch = BatchData::new(RECV_SLOTS);
        assert!(
            std::mem::align_of_val(&batch.controls[0]) >= std::mem::align_of::<libc::cmsghdr>(),
            "the kernel writes a cmsghdr through this storage"
        );
        assert_eq!(std::mem::size_of_val(&batch.controls[0]), CONTROL_ROOM);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_sized_batch_allocates_and_reuses_matching_slots() {
        let _ = BATCH_POOL.try_with(|pool| pool.borrow_mut().clear());
        assert_eq!(Batch::with_slots(0).slots, 1);
        assert_eq!(Batch::with_slots(usize::MAX).slots, RECV_SLOTS);
        let mut four = Batch::with_slots(4);
        let ptr = {
            let data = four.data_mut();
            assert_eq!(data.slots.len(), 4);
            data.slots.as_ptr()
        };
        drop(four);
        let mut sixteen = Batch::with_slots(RECV_SLOTS);
        let data = sixteen.data_mut();
        assert_eq!(data.slots.len(), RECV_SLOTS);
        assert_ne!(
            data.slots.as_ptr(),
            ptr,
            "a full batch never reuses a four-slot allocation"
        );
        drop(sixteen);
        let mut reused = Batch::with_slots(4);
        assert_eq!(reused.data_mut().slots.as_ptr(), ptr);
        drop(reused);
        let _ = BATCH_POOL.try_with(|pool| pool.borrow_mut().clear());
    }

    #[test]
    fn a_worker_group_falls_back_to_one_socket_for_an_ephemeral_port() {
        let socks = bind_datagram_workers("127.0.0.1:0", 4).expect("binds a worker group");
        assert_eq!(
            socks.len(),
            1,
            "an ephemeral port cannot be shared by count"
        );
        assert_ne!(
            socks[0].local_addr().expect("the bound port").port(),
            0,
            "the kernel assigned a real port"
        );
    }

    #[cfg(unix)]
    #[test]
    fn worker_sockets_counts_only_a_fixed_port() {
        assert_eq!(worker_sockets("127.0.0.1:443", 4), 4);
        assert_eq!(worker_sockets("[::1]:443", 2), 2);
        assert_eq!(worker_sockets("localhost:443", 3), 3);
        assert_eq!(worker_sockets("127.0.0.1:0", 4), 1);
        assert_eq!(worker_sockets("127.0.0.1:443", 1), 1);
    }

    #[cfg(unix)]
    #[test]
    fn a_worker_group_shares_one_fixed_port() {
        let probe = crate::sockopt::bind_datagram_sharing(None, "127.0.0.1:0")
            .expect("binds a reusable probe");
        let port = probe.local_addr().expect("the probe's port").port();
        let socks = bind_datagram_workers(&format!("127.0.0.1:{port}"), 4)
            .expect("binds the shared worker group");
        assert_eq!(socks.len(), 4, "every worker binds the shared port");
        for sock in &socks {
            assert_eq!(
                sock.local_addr().expect("a worker's address").port(),
                port,
                "a worker shares the one port"
            );
        }
    }

    #[test]
    fn a_plain_v6only_lane_sets_the_option_before_the_bind() {
        let sock = bind_datagram_plain_v6_only("[::]:0").expect("binds a v6-only plain lane");
        assert!(
            socket2::SockRef::from(&sock)
                .only_v6()
                .expect("reads the option")
        );
    }

    /// A flow-bound lane is a connected socket: BSD refuses `sendto` with its destination (EISCONN),
    /// so the one datagram must leave by `send`. This is the macOS H3 loopback handshake that stalled.
    #[test]
    fn a_connected_lane_sends_without_addressing_its_peer() {
        let receiver = UdpSocket::bind("127.0.0.1:0").expect("binds the receiver");
        let peer = receiver.local_addr().expect("the receiver's address");
        receiver
            .set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .expect("arms the receiver");
        let sender = UdpSocket::bind("127.0.0.1:0").expect("binds the sender");
        sender
            .connect(peer)
            .expect("connects, as flow_datagram does");
        let source = sender.local_addr().expect("the sender's address");
        let payload = b"one datagram over a connected lane";
        let sent = sendto_ready(&sender, payload, peer).expect("a connected lane still sends");
        assert_eq!(sent, payload.len());
        let mut room = [0u8; 64];
        let (found, from) = receiver.recv_from(&mut room).expect("the datagram arrives");
        assert_eq!(&room[..found], payload);
        assert_eq!(from, source);
    }

    /// The masked reader hands back only plaintext: a header stage decodes to a subslice inside the
    /// caller's buffer, so the bytes must move to offset zero whichever room the read landed in.
    #[test]
    fn a_masked_read_returns_plaintext_at_offset_zero() {
        let mask = ferrox_core::kcp::Mask::from_spec(&[ferrox_core::kcp::Spec::Header(
            ferrox_core::kcp::HeaderKind::Srtp,
        )])
        .expect("mask builds");
        let mut encoder = ferrox_core::kcp::Encoder::new(&mask);
        let plain = b"one masked datagram";
        let wire = encoder.encode(plain).expect("encodes").to_vec();
        let reader = UdpMask::new(mask, Vec::new(), None);
        let source: SocketAddr = "192.0.2.1:443".parse().expect("source");
        for room in [MAX_DATAGRAM + reader.overhead(), 64] {
            let mut buf = vec![0u8; room];
            let (len, from) = reader
                .recv(
                    |out| {
                        out[..wire.len()].copy_from_slice(&wire);
                        Ok((wire.len(), source))
                    },
                    &mut buf,
                )
                .expect("masked read");
            assert_eq!(&buf[..len], plain, "room {room} must land at offset zero");
            assert_eq!(from, source);
        }
    }

    /// The resumption table keeps the newest edges and updates one in place, so many distinct
    /// dials cannot grow it without bound.
    #[test]
    fn the_resumption_cache_evicts_the_oldest_edge() {
        let key = |port: u16| QuicServer {
            address: std::sync::Arc::from("127.0.0.1"),
            port,
            host: std::sync::Arc::from("quic.test"),
            upstream: None,
            roots: None,
            ech_config_list: None,
            default_cc: None,
            interface: None,
        };
        let mut entries = ResumptionCache::new();
        for port in 0..=RESUMPTION_CAP as u16 {
            remember(&mut entries, &key(port), vec![port as u8]);
        }
        assert_eq!(entries.len(), RESUMPTION_CAP);
        assert!(!entries.iter().any(|(k, _)| k == &key(0)));
        assert!(
            entries
                .iter()
                .any(|(k, _)| k == &key(RESUMPTION_CAP as u16))
        );
        remember(&mut entries, &key(1), vec![0xAA]);
        assert_eq!(entries.len(), RESUMPTION_CAP);
        let updated = entries
            .iter()
            .find(|(k, _)| k == &key(1))
            .map(|(_, v)| v.as_slice());
        assert_eq!(updated, Some([0xAA].as_slice()));
        remember(&mut entries, &key(RESUMPTION_CAP as u16 + 1), vec![0]);
        assert!(!entries.iter().any(|(k, _)| k == &key(1)));
        assert!(entries.iter().any(|(k, _)| k == &key(2)));
    }

    /// A connected shim answers for one peer, so a batched send addressed to the tunnel's peer would
    /// miss the shim and a batched read would relabel nothing.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_proxied_lane_is_never_batched() {
        let sock = bind_datagram("127.0.0.1:0").expect("binds");
        let lane = Datagram::proxied(
            sock,
            "127.0.0.1:9".parse().expect("a peer"),
            Arc::new(AtomicBool::new(false)),
        );
        assert!(!lane.batchable());
    }

    /// A returned buffer is the next one handed out, so the pool never zeroes a datagram twice.
    #[test]
    fn a_returned_datagram_buffer_is_reused_without_an_allocation() {
        let mut first = Unfilled::<256>::new();
        first.as_mut()[0] = 0xa5;
        drop(first);
        let (seen, counts) = ferrox_core::alloc_count::measure(|| {
            let mut second = Unfilled::<256>::new();
            second.as_mut()[0]
        });
        assert_eq!(counts.allocs, 0, "a returned buffer is reused");
        assert_eq!(
            seen, 0xa5,
            "the reused buffer keeps the bytes it already had"
        );
    }

    /// The pool holds two size classes, so finding a buffer is bounded by the classes rather than by every
    /// buffer a burst returned.
    #[test]
    fn a_pool_finds_a_buffer_by_size_without_walking_the_pool() {
        let mut pool = BufferPool::new();
        for _ in 0..4096 {
            pool.put(vec![0u8; 16]);
            pool.put(vec![0u8; 64]);
        }
        pool.probes = 0;
        assert_eq!(pool.take(16).map(|bytes| bytes.len()), Some(16));
        assert!(
            pool.probes <= 2,
            "one comparison per size class, not per returned buffer"
        );
        for _ in 0..4095 {
            assert_eq!(pool.take(16).map(|bytes| bytes.len()), Some(16));
        }
        for _ in 0..4096 {
            assert_eq!(pool.take(64).map(|bytes| bytes.len()), Some(64));
        }
        assert!(pool.take(16).is_none());
        assert_eq!(pool.cached, 0);
    }

    /// A sweep of send slots is as many empty `Vec`s as quiche may want, and only the slots it writes borrow a
    /// buffer: a flush carrying one datagram takes one from the pool where the old array took sixty-four up front.
    #[test]
    #[cfg(target_os = "linux")]
    fn a_sweep_borrows_a_buffer_only_where_quiche_writes() {
        BORROWS.with(|borrows| borrows.set(0));
        let mut slots: [Unfilled<MAX_DATAGRAM>; SEND_SLOTS] =
            std::array::from_fn(|_| Unfilled::<MAX_DATAGRAM>::new());
        assert_eq!(
            BORROWS.with(std::cell::Cell::get),
            0,
            "construction borrows nothing"
        );
        slots[0].as_mut()[0] = 1;
        assert_eq!(
            BORROWS.with(std::cell::Cell::get),
            1,
            "a written slot borrows one"
        );
        slots[0].as_mut()[1] = 2;
        assert_eq!(
            BORROWS.with(std::cell::Cell::get),
            1,
            "a second write to the same slot borrows nothing"
        );
        slots[SEND_SLOTS - 1].as_mut()[0] = 3;
        assert_eq!(
            BORROWS.with(std::cell::Cell::get),
            2,
            "each slot borrows once"
        );
        drop(slots);
    }

    /// Only a refusal that clears is retried: a held datagram is a second chance, and a
    /// path that has ended has no next sweep to take it.
    #[test]
    fn a_refusal_that_clears_is_the_only_one_held() {
        for clears in [
            std::io::Error::from(std::io::ErrorKind::WouldBlock),
            std::io::Error::from(std::io::ErrorKind::Interrupted),
            std::io::Error::from_raw_os_error(NO_BUFFER),
        ] {
            assert!(refused(&clears), "{clears} clears");
        }
        for ended in [
            std::io::Error::from_raw_os_error(libc::ECONNREFUSED),
            std::io::Error::from_raw_os_error(libc::ENETUNREACH),
            std::io::Error::from(std::io::ErrorKind::InvalidInput),
        ] {
            assert!(!refused(&ended), "{ended} does not clear");
        }
    }

    /// A halted sweep leaves datagrams held, and the next one retries them in the
    /// order quiche wrote. Loopback drops a datagram a full queue cannot take rather
    /// than refusing the write, so a live refusal cannot be staged here: what this
    /// holds is the queue's order and the flag that makes the retry free, and the
    /// masque matrix cell is where a kernel refusal meets the hold for real.
    #[test]
    fn a_held_datagram_is_retried_in_order() {
        let receiver = UdpSocket::bind("127.0.0.1:0").expect("bind the receiver");
        let to = receiver.local_addr().expect("the receiver's address");
        let sender = Datagram::plain(UdpSocket::bind("127.0.0.1:0").expect("bind the sender"));
        let held: Vec<Vec<u8>> = (0..8u8).map(|index| vec![index; 64]).collect();
        for bytes in &held {
            sender.hold(bytes, to);
        }
        assert!(
            sender.held.holding.load(Ordering::Relaxed),
            "a hold is what a sweep retries"
        );
        sender.retry_held();
        assert!(
            !sender.held.holding.load(Ordering::Relaxed),
            "an empty queue arms no retry"
        );

        receiver.set_nonblocking(true).expect("a reading queue");
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut got = Vec::new();
        let mut buf = [0u8; 128];
        while got.len() < held.len() && Instant::now() < deadline {
            match receiver.recv_from(&mut buf) {
                Ok((n, _)) => got.push(buf[..n].to_vec()),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(error) => panic!("recv: {error}"),
            }
        }
        assert_eq!(
            got, held,
            "every held datagram arrives once, in the order it was held"
        );
    }

    /// A retry that cannot drain must stop the sweep before new datagrams overtake it.
    #[test]
    fn a_blocked_retry_stops_the_sweep() {
        let peer = UdpSocket::bind("127.0.0.1:0").expect("bind the peer");
        peer.set_nonblocking(true).expect("nonblocking");
        let to = peer.local_addr().expect("the peer's address");
        let socket = bind_datagram("127.0.0.1:0").expect("bind the sender");
        let local = socket.local_addr().expect("the sender's address");
        let sock = Datagram::plain(socket);

        sock.hold(b"older", to);
        let poisoned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = sock.held.queue.lock().expect("lock the queue");
            panic!("poison the held queue");
        }));
        assert!(poisoned.is_err(), "the queue is left holding");
        assert!(sock.held.holding.load(Ordering::Relaxed));

        let mut scid = [0u8; SCID_LEN];
        getrandom::fill(&mut scid).expect("random");
        let cid = quiche::ConnectionId::from_ref(&scid);
        let mut config = quiche::Config::new(quiche::PROTOCOL_VERSION).expect("config");
        config.set_application_protos(&[ALPN]).expect("alpn");
        let mut conn = quiche::connect_with_buffer_factory::<crate::quic::BytesBufFactory>(
            Some("held.test"),
            &cid,
            local,
            to,
            &mut config,
        )
        .expect("connects");

        flush_egress(&mut conn, &sock);
        let mut buf = [0u8; 2048];
        let mut received = false;
        for _ in 0..50 {
            match peer.recv_from(&mut buf) {
                Ok(_) => {
                    received = true;
                    break;
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(_) => break,
            }
        }
        assert!(
            !received,
            "a blocked retry must stop the sweep before new datagrams"
        );
    }

    /// The store is read once, not once per dial: two calls name the same allocation rather than the same bytes.
    #[test]
    fn the_platform_anchors_are_read_once() {
        assert!(
            Arc::ptr_eq(&system_roots(), &system_roots()),
            "one allocation answers for every caller"
        );
    }

    /// Trust anchors come from the platform bundle, so a publicly trusted host is not trusted by nothing.
    #[test]
    fn the_platform_bundle_is_read_into_trust_anchors() {
        let roots = system_roots();
        if cfg!(any(target_os = "macos", target_os = "linux")) {
            assert!(roots.len() > 50, "a bundle with {} anchors", roots.len());
        }
        assert_eq!(parse_ca_pem(b"not a pem at all"), Vec::<Vec<u8>>::new());
    }

    /// A path that drops QUIC is silence, not a budget: the handshake is abandoned at its silence floor rather than waited out.
    #[test]
    fn a_silent_quic_path_is_abandoned_before_the_handshake_budget() {
        let peer = UdpSocket::bind("127.0.0.1:0").expect("binds");
        let sock = bind_datagram("127.0.0.1:0").expect("binds");
        let local = sock.local_addr().expect("local");
        let sock = Datagram::plain(sock);
        let mut scid = [0u8; SCID_LEN];
        getrandom::fill(&mut scid).expect("random");
        let cid = quiche::ConnectionId::from_ref(&scid);
        let mut config = quiche::Config::new(quiche::PROTOCOL_VERSION).expect("config");
        config.set_application_protos(&[ALPN]).expect("alpn");
        let mut conn = quiche::connect_with_buffer_factory::<crate::quic::BytesBufFactory>(
            Some("silent.test"),
            &cid,
            local,
            peer.local_addr().expect("peer"),
            &mut config,
        )
        .expect("connects");
        let started = Instant::now();
        let answer = drive_handshake_watching(
            &mut conn,
            &sock,
            local,
            HANDSHAKE_TIMEOUT,
            Duration::from_millis(50),
        );
        assert!(answer.is_none(), "a silent path never establishes");
        assert_eq!(conn.stats().recv, 0, "nothing answered");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "abandoned in {:?}, not at the {} s budget",
            started.elapsed(),
            HANDSHAKE_TIMEOUT.as_secs()
        );
    }

    /// The read option is why a GSO burst is one syscall on the receive side, so it is read back rather than assumed.
    #[test]
    #[cfg(target_os = "linux")]
    fn a_quic_socket_is_bound_with_datagram_coalescing_on() {
        fn gro(sock: &UdpSocket) -> Option<bool> {
            use std::os::fd::AsRawFd as _;
            let mut on: libc::c_int = -1;
            let mut len = libc::socklen_t::try_from(std::mem::size_of::<libc::c_int>())
                .expect("size fits a socklen");
            // SAFETY: `on` and `len` describe the buffer the kernel writes into.
            let got = unsafe {
                libc::getsockopt(
                    sock.as_raw_fd(),
                    libc::SOL_UDP,
                    libc::UDP_GRO,
                    std::ptr::addr_of_mut!(on).cast(),
                    std::ptr::addr_of_mut!(len),
                )
            };
            (got == 0).then_some(on == 1)
        }
        let probe = bind_datagram("127.0.0.1:0").expect("binds");
        if gro(&probe) != Some(true) {
            return;
        }
        let sock = bind_datagram("127.0.0.1:0").expect("binds");
        assert_eq!(gro(&sock), Some(true), "a GSO burst is coalesced");
        let obfs = || ferrox_core::hysteria::Salamander::new("hy2!").expect("four-byte key");
        let masked = Datagram::obfuscated(bind_datagram("127.0.0.1:0").expect("binds"), obfs());
        assert_eq!(
            gro(&masked.sock),
            Some(false),
            "a masked lane reads one datagram at a time"
        );
        assert!(udp_to_server("127.0.0.1", 443).is_some(), "still dials");
        let plain = bind_datagram("127.0.0.1:0").expect("binds");
        clear_gro(&plain);
        assert_eq!(
            gro(&plain),
            Some(false),
            "a lane that reads one datagram at a time never coalesces"
        );
    }

    /// A GSO burst is one `sendmsg` on the wire and the same packets on the read side: the segment size the kernel
    /// reports is what `recv_batch` cuts, so a coalesced slot hands quiche the packets `sendmmsg` would have handed it.
    #[test]
    #[cfg(target_os = "linux")]
    fn a_gso_burst_arrives_as_its_segments() {
        let receiver = Datagram::plain(bind_datagram("127.0.0.1:0").expect("receiver binds"));
        let peer = receiver.local_addr().expect("receiver address");
        let sender = Datagram::plain(bind_datagram("127.0.0.1:0").expect("sender binds"));
        let mut slots: [Unfilled<WIRE_DATAGRAM>; SEND_SLOTS] =
            std::array::from_fn(|_| Unfilled::<WIRE_DATAGRAM>::new());
        for (at, slot) in slots.iter_mut().enumerate().take(2) {
            slot.as_mut()
                .fill(u8::try_from(at + 1).expect("two slots fit a byte"));
        }
        let mut lens = [0usize; SEND_SLOTS];
        lens[0] = MAX_DATAGRAM;
        lens[1] = MAX_DATAGRAM;
        match send_gso(&sender, &slots, &lens, 0, 2, Some(peer)) {
            Gso::Sent => {}
            Gso::Unsupported => return,
            Gso::Refused => panic!("the loopback queue refused a two-segment GSO datagram"),
        }
        let mut batch = Batch::new();
        assert_eq!(recv_batch(&receiver, &mut batch), Drain::Read);
        assert_eq!(batch.len(), 2, "the coalesced datagram is cut in two");
        for at in 0..2 {
            let (bytes, _) = batch.at(at).expect("segment");
            assert_eq!(bytes.len(), MAX_DATAGRAM);
            assert!(
                bytes
                    .iter()
                    .all(|byte| *byte == u8::try_from(at + 1).unwrap()),
                "segment {at} keeps its own bytes"
            );
        }
    }

    /// The lane asks for a receive buffer before a first datagram can land on it, and the ask is read back rather than assumed: a parked lane holds whatever the edge sent while no pump owned the socket, and a default buffer would drop it. The send side is the same ask: a burst quiche has already accounted for is lost if the kernel's queue is a macOS default.
    #[test]
    fn a_quic_socket_arms_both_of_its_buffers() {
        let sock = bind_datagram("127.0.0.1:0").expect("binds");
        assert!(
            receive_buffer(&sock) >= DATAGRAM_RECV_BUF_FLOOR,
            "the lane asked for {} and holds {}",
            DATAGRAM_BUFFER,
            receive_buffer(&sock)
        );
        assert!(
            send_buffer(&sock) >= DATAGRAM_RECV_BUF_FLOOR,
            "the lane asked for {} and holds {}",
            DATAGRAM_BUFFER,
            send_buffer(&sock)
        );
    }

    /// The datagram the lane builds is the datagram its own receive buffer holds: quiche's 1200-byte default
    /// leaves a 1350-byte packet unbuilt and costs a datagram for every 1200 bytes, and a real connection is
    /// where that is read — the size quiche's packet builder takes is the one the peer's transport parameters
    /// and this config agree on, and the lane's own advertisement is the buffer it can actually read into.
    #[test]
    fn the_lane_sends_the_datagram_its_buffer_holds() {
        let (client, mut server) = lane_pair();
        assert_eq!(
            client.conn.max_send_udp_payload_size(),
            MAX_DATAGRAM,
            "the size quiche's packet builder is handed"
        );
        let pattern: Vec<u8> = (0..16 * 1024).map(|i| (i % 251) as u8).collect();
        let wrote = server.conn.stream_send(1, &pattern, false).expect("writes");
        flush_egress(&mut server.conn, &server.sock);
        let _ = client
            .sock
            .set_read_timeout(Some(Duration::from_millis(20)));
        let packets = drain_packets(&client.sock);
        let datagrams = packets.len();
        let widest = packets
            .iter()
            .map(|(bytes, _)| bytes.len())
            .max()
            .unwrap_or(0);
        assert!(
            datagrams > 1,
            "the frame leaves as a burst, saw {datagrams}"
        );
        assert_eq!(
            widest, MAX_DATAGRAM,
            "every full packet carries {MAX_DATAGRAM} bytes of the {wrote} written"
        );
    }

    /// The ceiling leaves the receiver's autotuner room to double: quiche grows a window by two each time it is
    /// drained twice inside two round trips, up to `max_window`. A ceiling equal to the initial window turns
    /// every one of those doublings into a no-op, and the flow is then paced by `window / rtt` for its whole life.
    /// The product is the arithmetic: 1 Gbit/s holds 64 ms of bytes in flight in 8 MB and 256 ms in 32 MB.
    #[test]
    fn the_window_ceiling_leaves_the_autotuner_room() {
        let stream = std::hint::black_box(MAX_STREAM_WINDOW);
        let connect = std::hint::black_box(MAX_CONNECTION_WINDOW);
        assert!(stream > MAX_STREAM_DATA, "a stream ceiling above its floor");
        assert!(connect > MAX_DATA, "a connection ceiling above its floor");
        assert_eq!(stream, in_flight(std::hint::black_box(WINDOW_RATE), 64));
        assert_eq!(connect, in_flight(std::hint::black_box(WINDOW_RATE), 256));
        assert!(
            connect >= stream,
            "one stream cannot outgrow the connection that carries it"
        );
    }

    /// The knobs a profile overrides, read against quiche's own defaults: the count is the row the page publishes.
    fn moved_knobs(params: &quiche::BbrParams) -> Vec<&'static str> {
        let d = quiche::BbrParams::default();
        [
            (
                "startup_cwnd_gain",
                params.startup_cwnd_gain == d.startup_cwnd_gain,
            ),
            (
                "startup_pacing_gain",
                params.startup_pacing_gain == d.startup_pacing_gain,
            ),
            (
                "full_bw_threshold",
                params.full_bw_threshold == d.full_bw_threshold,
            ),
            (
                "startup_full_bw_rounds",
                params.startup_full_bw_rounds == d.startup_full_bw_rounds,
            ),
            (
                "startup_full_loss_count",
                params.startup_full_loss_count == d.startup_full_loss_count,
            ),
            (
                "drain_cwnd_gain",
                params.drain_cwnd_gain == d.drain_cwnd_gain,
            ),
            (
                "drain_pacing_gain",
                params.drain_pacing_gain == d.drain_pacing_gain,
            ),
            (
                "enable_reno_coexistence",
                params.enable_reno_coexistence == d.enable_reno_coexistence,
            ),
            (
                "enable_overestimate_avoidance",
                params.enable_overestimate_avoidance == d.enable_overestimate_avoidance,
            ),
            (
                "probe_bw_probe_up_pacing_gain",
                params.probe_bw_probe_up_pacing_gain == d.probe_bw_probe_up_pacing_gain,
            ),
            (
                "probe_bw_probe_down_pacing_gain",
                params.probe_bw_probe_down_pacing_gain == d.probe_bw_probe_down_pacing_gain,
            ),
            (
                "probe_bw_cwnd_gain",
                params.probe_bw_cwnd_gain == d.probe_bw_cwnd_gain,
            ),
            (
                "probe_bw_up_cwnd_gain",
                params.probe_bw_up_cwnd_gain == d.probe_bw_up_cwnd_gain,
            ),
            (
                "probe_rtt_pacing_gain",
                params.probe_rtt_pacing_gain == d.probe_rtt_pacing_gain,
            ),
            (
                "probe_rtt_cwnd_gain",
                params.probe_rtt_cwnd_gain == d.probe_rtt_cwnd_gain,
            ),
            (
                "max_probe_up_queue_rounds",
                params.max_probe_up_queue_rounds == d.max_probe_up_queue_rounds,
            ),
            ("loss_threshold", params.loss_threshold == d.loss_threshold),
            (
                "initial_pacing_rate_bytes_per_second",
                params.initial_pacing_rate_bytes_per_second
                    == d.initial_pacing_rate_bytes_per_second,
            ),
            (
                "min_cwnd_packets",
                params.min_cwnd_packets == d.min_cwnd_packets,
            ),
        ]
        .into_iter()
        .filter_map(|(name, same)| (!same).then_some(name))
        .collect()
    }

    #[test]
    fn the_three_profiles_move_the_gains_and_nothing_else() {
        use ferrox_core::hysteria::BbrProfile;
        let conservative = bbr_params(BbrProfile::Conservative);
        let aggressive = bbr_params(BbrProfile::Aggressive);
        assert_eq!(
            bbr_params(BbrProfile::Standard),
            quiche::BbrParams::default(),
            "the standard profile is quiche's own gains, never a silent second set"
        );
        assert_eq!(
            moved_knobs(&conservative),
            [
                "startup_cwnd_gain",
                "startup_pacing_gain",
                "startup_full_bw_rounds",
                "drain_cwnd_gain",
                "drain_pacing_gain",
                "enable_overestimate_avoidance",
                "probe_bw_cwnd_gain",
                "probe_bw_up_cwnd_gain",
            ],
            "eight knobs, and the same eight the reference's conservative profile names"
        );
        assert_eq!(
            moved_knobs(&aggressive),
            [
                "startup_cwnd_gain",
                "startup_pacing_gain",
                "startup_full_bw_rounds",
                "drain_cwnd_gain",
                "drain_pacing_gain",
                "probe_bw_cwnd_gain",
                "probe_bw_up_cwnd_gain",
            ],
            "aggressive leaves the overestimate guard on quiche's default"
        );
        assert_eq!(
            (
                conservative.startup_pacing_gain,
                conservative.startup_cwnd_gain,
                conservative.startup_full_bw_rounds,
                conservative.drain_pacing_gain,
                conservative.probe_bw_up_cwnd_gain,
            ),
            (
                Some(2.25),
                Some(1.75),
                Some(2),
                Some(1.0 / 2.25),
                Some(1.75)
            )
        );
        assert_eq!(
            (
                aggressive.startup_pacing_gain,
                aggressive.startup_cwnd_gain,
                aggressive.startup_full_bw_rounds,
                aggressive.drain_pacing_gain,
                aggressive.probe_bw_up_cwnd_gain,
            ),
            (Some(3.0), Some(2.25), Some(4), Some(1.0 / 3.0), Some(2.25))
        );
        assert_eq!(conservative.enable_overestimate_avoidance, Some(true));
    }

    #[test]
    fn a_lane_defaults_to_the_references_controller_only_when_it_asks() {
        use ferrox_core::hysteria::Congestion;
        assert_eq!(
            lane_controller(None, false),
            None,
            "no block, no choice: quiche's CUBIC"
        );
        assert_eq!(
            lane_controller(None, true),
            Some(Congestion::Bbr),
            "an h3 lane is the reference's BBR"
        );
        assert_eq!(
            lane_controller(Some(Congestion::Cubic), true),
            Some(Congestion::Cubic)
        );
        assert_eq!(
            lane_controller(Some(Congestion::Reno), false),
            Some(Congestion::Reno)
        );
        assert_eq!(
            lane_controller(Some(Congestion::Brutal), true),
            Some(Congestion::Brutal)
        );
    }

    #[test]
    fn a_named_controller_reaches_the_lane() {
        use ferrox_core::hysteria::{BbrProfile, Congestion};
        for (cc, name) in [
            (Congestion::Cubic, "cubic"),
            (Congestion::Reno, "reno"),
            (Congestion::Bbr, "bbr"),
            (Congestion::Brutal, "bbr"),
        ] {
            let mut config = quiche::Config::new(quiche::PROTOCOL_VERSION).expect("configures");
            assert_eq!(cc.quiche_name(), name);
            assert!(apply_congestion(&mut config, Some(cc), BbrProfile::Standard).is_some());
        }
        let mut config = quiche::Config::new(quiche::PROTOCOL_VERSION).expect("configures");
        assert!(
            apply_congestion(&mut config, None, BbrProfile::Standard).is_some(),
            "no choice leaves quiche's CUBIC default"
        );
    }

    #[test]
    fn every_controller_carries_the_same_bytes() {
        use ferrox_core::hysteria::Congestion;
        let identity = minted_identity_for("first.test");
        let payload: Vec<u8> = (0..64 * 1024).map(|i| (i * 7) as u8).collect();
        for cc in [
            Congestion::Cubic,
            Congestion::Reno,
            Congestion::Bbr,
            Congestion::Brutal,
        ] {
            let (mut client, mut server) = lane_pair_raw(
                &identity,
                Some("first.test"),
                &identity.certs[0].cert_chain,
                None,
                true,
                Some(cc),
            );
            let mut sent = 0;
            let mut got = Vec::new();
            let mut buf = vec![0u8; 8192];
            for _ in 0..600 {
                if sent < payload.len() {
                    match client.conn.stream_send(0, &payload[sent..], false) {
                        Ok(n) => sent += n,
                        Err(quiche::Error::Done) => {}
                        Err(error) => panic!("{cc:?} sends: {error:?}"),
                    }
                    if sent == payload.len() {
                        client.conn.stream_send(0, b"", true).expect("finishes");
                    }
                }
                pass(
                    &mut client.conn,
                    &client.sock,
                    &mut server.conn,
                    &server.sock,
                    server.addr,
                );
                pass(
                    &mut server.conn,
                    &server.sock,
                    &mut client.conn,
                    &client.sock,
                    client.addr,
                );
                loop {
                    match server.conn.stream_recv(0, &mut buf) {
                        Ok((n, fin)) => {
                            got.extend_from_slice(&buf[..n]);
                            if fin {
                                break;
                            }
                        }
                        Err(quiche::Error::Done) => break,
                        Err(error) => panic!("{cc:?} reads: {error:?}"),
                    }
                }
                if got.len() == payload.len() {
                    break;
                }
            }
            assert_eq!(got.len(), payload.len(), "{cc:?} delivers every byte");
            assert!(got == payload, "{cc:?} carries the payload byte for byte");
        }
    }

    #[test]
    fn a_brutal_rate_becomes_a_pacing_ceiling_in_megabits() {
        use ferrox_core::hysteria::Congestion;
        assert_eq!(brutal_pacing_mbps(None, 1_310_720), None);
        assert_eq!(brutal_pacing_mbps(Some(Congestion::Bbr), 1_310_720), None);
        assert_eq!(brutal_pacing_mbps(Some(Congestion::Reno), 1_310_720), None);
        assert_eq!(brutal_pacing_mbps(Some(Congestion::Brutal), 0), None);
        assert_eq!(
            brutal_pacing_mbps(Some(Congestion::Brutal), 65_536),
            Some(1),
            "the reference's floor is under the smallest ceiling quiche can name"
        );
        assert_eq!(
            brutal_pacing_mbps(Some(Congestion::Brutal), 10 * 1024 * 1024 / 8),
            Some(10),
            "the reference spells 10 mbps as 10 MiB/s of bytes"
        );
        assert_eq!(
            brutal_pacing_mbps(Some(Congestion::Brutal), 100_000_000),
            Some(800)
        );
    }

    #[test]
    fn a_relayed_datagram_frames_its_target_ahead_of_its_payload() {
        use crate::conn::Connection;
        let association = crate::conn::test_bind("127.0.0.1:0").expect("binds");
        let control = Connection::connect(association.local_addr().expect("addr")).expect("dials");
        let _ = association.accept().expect("accepts");
        let hop = bind_datagram("127.0.0.1:0").expect("binds");
        let target = bind_datagram("127.0.0.1:0").expect("binds");
        let lane = Datagram::relayed(
            bind_datagram("127.0.0.1:0").expect("binds"),
            hop.local_addr().expect("addr"),
            std::sync::Arc::new(control),
        );
        assert!(
            !lane.rebindable(),
            "a relay's association does not survive a source move"
        );
        let SocketAddr::V4(target) = target.local_addr().expect("addr") else {
            panic!("a v4 target");
        };
        lane.send_to(b"ping", target.into())
            .expect("frames and sends");
        hop.set_read_timeout(Some(Duration::from_secs(5)))
            .expect("times out");
        let mut got = [0u8; 32];
        let (n, _) = hop.recv_from(&mut got).expect("the hop reads it");
        let mut want = vec![0, 0, 0, 1];
        want.extend_from_slice(&target.ip().octets());
        want.extend_from_slice(&target.port().to_be_bytes());
        want.extend_from_slice(b"ping");
        assert_eq!(
            &got[..n],
            &want[..],
            "reserved, fragment, family, address, port, payload"
        );

        let lane_addr = lane.local_addr().expect("addr");
        lane.set_read_timeout(Some(Duration::from_secs(5)))
            .expect("times out");
        let peer: SocketAddr = "[2001:db8::1]:443".parse().expect("v6 peer");
        let payload = [0x5au8; 64];
        let mut wire = [0u8; RELAY_HEADER + 64];
        let framed = relay_frame(&payload, peer, &mut wire).expect("fits the relay header");
        hop.send_to(framed, lane_addr).expect("sends to the lane");
        let mut inbound = [0u8; 64];
        let (n, from) = lane
            .recv_from(&mut inbound)
            .expect("reads the relayed reply");
        assert_eq!(
            n,
            payload.len(),
            "the whole payload survived the relay header"
        );
        assert_eq!(from, peer);
        assert_eq!(&inbound[..n], &payload[..]);
    }

    #[test]
    fn an_obfuscated_read_unmasks_where_the_wire_bytes_landed() {
        let key = "hy2!";
        let server = Datagram::obfuscated(
            bind_datagram("127.0.0.1:0").expect("binds"),
            ferrox_core::hysteria::Salamander::new(key).expect("four-byte key"),
        );
        let peer = server.local_addr().expect("addr");
        server
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("times out");
        let sender = UdpSocket::bind("127.0.0.1:0").expect("binds");
        let salt = [7u8; ferrox_core::hysteria::SALAMANDER_SALT];
        let plain = [0x33u8; 200];
        let mut wire = Vec::new();
        ferrox_core::hysteria::Salamander::new(key)
            .expect("four-byte key")
            .obfuscate_with_salt(&salt, &plain, &mut wire);
        sender.send_to(&wire, peer).expect("sends");
        let mut got = [0x5au8; RECV_ROOM];
        let (n, _) = server.recv_from(&mut got).expect("reads a salted frame");
        assert_eq!(n, plain.len(), "the salt never reaches the caller");
        assert_eq!(&got[..n], &plain[..], "unmasked to the bytes that went in");
        // The unmask shifted the payload to the front of this buffer, so the salt-wide tail it never reaches still holds the frame's masked end; a copy out of a scratch would have left the caller's own bytes there.
        let tail = ferrox_core::hysteria::SALAMANDER_SALT;
        assert_eq!(
            &got[n..n + tail],
            &wire[n..n + tail],
            "the read did not unmask in the caller's own buffer"
        );
    }

    #[test]
    fn an_obfuscated_lane_round_trips_a_full_datagram_over_loopback() {
        let obfs = || ferrox_core::hysteria::Salamander::new("hy2!").expect("four-byte key");
        let server = Datagram::obfuscated(bind_datagram("127.0.0.1:0").expect("binds"), obfs());
        let client = Datagram::obfuscated(bind_datagram("127.0.0.1:0").expect("binds"), obfs());
        let peer = server.local_addr().expect("addr");
        server
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("times out");
        // A full-sized plain datagram is salt wider on the wire, so the send frame is one the caller buffer was never sized for.
        let plain = [0x5au8; MAX_DATAGRAM];
        client.send_to(&plain, peer).expect("seals and sends");
        let mut got = [0u8; MAX_DATAGRAM];
        let (n, from) = server.recv_from(&mut got).expect("reads a salted frame");
        assert_eq!(n, plain.len(), "the salt never reaches the caller");
        assert_eq!(&got[..n], &plain[..], "unmasked to the bytes that went in");
        assert_eq!(
            from,
            client.local_addr().expect("addr"),
            "the peer survives the hop"
        );
    }

    #[test]
    fn base64_matches_the_rfc_vectors() {
        let mut block = [0u8; 64];
        for (raw, text) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foobar", "Zm9vYmFy"),
        ] {
            let n = base64_encode_block(&mut block, raw.as_bytes());
            assert_eq!(&block[..n], text.as_bytes());
            let mut back = Vec::new();
            assert!(base64_decode(&block[..n], &mut back));
            assert_eq!(back, raw.as_bytes());
        }
        let mut garbage = Vec::new();
        assert!(!base64_decode(b"!!!", &mut garbage));
        assert!(!base64_decode(b"Zg=", &mut garbage));
        let long = vec![0xabu8; 50];
        let mut wrapped = Vec::new();
        for chunk in long.chunks(48) {
            let n = base64_encode_block(&mut block, chunk);
            wrapped.extend_from_slice(&block[..n]);
        }
        wrapped.insert(64, b'\n');
        let mut unwrapped = Vec::new();
        assert!(base64_decode(&wrapped, &mut unwrapped));
        assert_eq!(unwrapped, long);
    }

    #[test]
    fn pem_wraps_at_sixty_four_columns() {
        let pem = der_to_pem(&[0xabu8; 48], "CERTIFICATE");
        let text = std::str::from_utf8(&pem).expect("ascii");
        assert!(text.starts_with("-----BEGIN CERTIFICATE-----\n"));
        assert!(text.ends_with("-----END CERTIFICATE-----\n"));
        for line in text.lines().skip(1) {
            if line.starts_with("-----END") {
                break;
            }
            assert_eq!(line.len(), 64);
        }
        assert_eq!(parse_ca_pem(&pem), vec![vec![0xabu8; 48]]);
    }

    /// The allocation claim, gated: a PEM buffer reserved to `pem_capacity` lands at exactly its length, so filling it never reallocates and copies what was already written.
    #[test]
    fn a_pem_buffer_is_reserved_to_its_exact_length() {
        for len in [0usize, 1, 2, 3, 46, 47, 48, 49, 96, 97, 143, 300] {
            let pem = der_to_pem(&vec![0x5au8; len], "CERTIFICATE");
            assert_eq!(
                pem.len(),
                pem.capacity(),
                "len {len}: a slack capacity means a reallocation copied the prefix"
            );
        }
    }

    /// Pointer identity witnesses the removed double buffer: appending a second block into a buffer reserved for both leaves the first block's address unmoved, and the bytes are the concatenation the old `extend_from_slice(&der_to_pem(..))` produced.
    #[test]
    fn appending_into_a_reserved_buffer_does_not_move_it() {
        let first = der_to_pem(&[7u8; 30], "CERTIFICATE");
        let second = der_to_pem(&[9u8; 50], "CERTIFICATE");
        let mut chain = Vec::with_capacity(first.len() + second.len());
        append_pem(&mut chain, &[7u8; 30], "CERTIFICATE");
        let base = chain.as_ptr();
        append_pem(&mut chain, &[9u8; 50], "CERTIFICATE");
        assert_eq!(
            base,
            chain.as_ptr(),
            "the second append reallocated away the first — a copy the reservation was meant to avoid"
        );
        let mut want = first;
        want.extend_from_slice(&second);
        assert_eq!(
            chain, want,
            "the appended bytes match the old double-buffer output"
        );
    }

    /// Bit-identity across the wrap and pad boundaries: the reservation changed where bytes land, never which bytes.
    #[test]
    fn pem_survives_the_pad_and_wrap_boundaries() {
        for len in [1usize, 2, 3, 4, 46, 47, 48, 49, 50, 51, 95, 96, 97] {
            let der: Vec<u8> = (0..len)
                .map(|i| u8::try_from(i).expect("len < 256"))
                .collect();
            let pem = der_to_pem(&der, "CERTIFICATE");
            assert_eq!(parse_ca_pem(&pem), vec![der], "len {len}");
        }
    }

    #[test]
    fn corrupt_bundle_parses_to_nothing() {
        assert_eq!(parse_ca_pem(b"no blocks here"), Vec::<Vec<u8>>::new());
        let mut pem = der_to_pem(&[1u8; 32], "CERTIFICATE");
        pem.extend_from_slice(b"-----BEGIN CERTIFICATE-----\n!!\n-----END CERTIFICATE-----\n");
        assert_eq!(parse_ca_pem(&pem), Vec::<Vec<u8>>::new());
    }

    #[test]
    fn the_base64_table_agrees_with_the_alphabet() {
        for byte in 0..=u8::MAX {
            let scanned = B64
                .iter()
                .position(|digit| *digit == byte)
                .map_or(u8::MAX, |slot| slot as u8);
            assert_eq!(B64_TABLE[usize::from(byte)], scanned, "byte {byte:#04x}");
        }
        for (slot, digit) in B64.iter().enumerate() {
            assert_eq!(base64_value(*digit), Some(slot as u8));
        }
        for byte in [b'=', b' ', b'\n', b'!', 0, 0xff] {
            assert_eq!(base64_value(byte), None);
        }
    }

    fn owned_staging_path(tag: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("ferrox-quic-test-{}-{tag}.pem", std::process::id()))
    }

    #[test]
    fn staging_refuses_a_name_something_else_already_holds() {
        let path = owned_staging_path("taken");
        std::fs::write(&path, b"planted").expect("plants");
        assert!(stage_at(&path, b"mine").is_none());
        assert_eq!(std::fs::read(&path).expect("reads"), b"planted");
        std::fs::remove_file(&path).expect("removes");
        let (back, text) = stage_at(&path, b"mine").expect("stages");
        assert_eq!(back, path);
        assert_eq!(text, path.to_string_lossy());
        assert_eq!(std::fs::read(&path).expect("reads"), b"mine");
        std::fs::remove_file(&path).expect("removes");
    }

    #[test]
    fn staging_returns_the_name_it_wrote_so_the_caller_can_remove_it() {
        let path = owned_staging_path("removable");
        let (back, text) = stage_at(&path, b"bundle").expect("stages");
        assert_eq!(back, path);
        assert_eq!(text, path.to_string_lossy());
        assert_eq!(std::fs::read(&path).expect("reads"), b"bundle");
        std::fs::remove_file(&path).expect("removes");
        assert!(!path.exists());
    }

    #[test]
    fn one_trust_bundle_shares_its_built_config() {
        let minted = rcgen::generate_simple_self_signed(vec!["shared-config.test".to_owned()])
            .expect("mints");
        let roots = parse_ca_pem(minted.cert.pem().as_bytes());
        let other = rcgen::generate_simple_self_signed(vec!["other-config.test".to_owned()])
            .expect("mints");
        let built = |roots: &[Vec<u8>]| {
            with_config(roots, None, |config| Some(std::ptr::from_ref(config))).expect("builds")
        };
        let (first, again) = (built(&roots), built(&roots));
        assert!(
            std::ptr::eq(first, again),
            "a second dial staged a second bundle"
        );
        assert!(
            !std::ptr::eq(first, built(&parse_ca_pem(other.cert.pem().as_bytes()))),
            "a second bundle rode the first one's config"
        );
        assert!(
            !std::ptr::eq(
                first,
                with_config(
                    &roots,
                    Some(ferrox_core::hysteria::Congestion::Bbr),
                    |config| Some(std::ptr::from_ref(config))
                )
                .expect("builds")
            ),
            "a second controller rode the first one's config"
        );
        assert!(
            with_config(&[], None, |_| Some(())).is_none(),
            "a bundle that would not build was cached as one that did"
        );
    }

    #[test]
    fn a_controller_choice_is_part_of_the_lane_identity() {
        let dial = |default_cc| QuicDial {
            id: [0; 16],
            host: std::sync::Arc::from("edge.test"),
            address: std::sync::Arc::from("127.0.0.1"),
            port: 443,
            upstream: None,
            roots: None,
            ech_config_list: None,
            default_cc,
            quic_v2: false,
            interface: None,
        };
        let bbr = Some(ferrox_core::hysteria::Congestion::Bbr);
        assert_eq!(
            QuicServer::of(&dial(bbr)),
            QuicServer::of(&dial(bbr)),
            "the same choice shares its lane"
        );
        assert_ne!(
            QuicServer::of(&dial(bbr)),
            QuicServer::of(&dial(None)),
            "and a lane that chose no controller is not that lane"
        );
    }

    /// A dial that names v2 sends the bait on its own socket before the first v1 packet: a v1-only server answers the bait with a version negotiation and the handshake then fails on its own terms.
    #[test]
    fn a_quic_v2_dial_sends_the_bait_before_the_handshake() {
        let server = UdpSocket::bind("127.0.0.1:0").expect("the server");
        let address = server.local_addr().expect("the address");
        let recorder = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&recorder);
        let responder = std::thread::spawn(move || {
            let _ = server.set_read_timeout(Some(Duration::from_secs(2)));
            let mut bait = [0u8; 2048];
            let Ok((read, from)) = server.recv_from(&mut bait) else {
                return;
            };
            seen.lock()
                .expect("the record")
                .extend_from_slice(&bait[..read]);
            let dcid = bait[6..14].to_vec();
            let scid = bait[15..23].to_vec();
            let mut negotiation = vec![0xc0, 0, 0, 0, 0];
            negotiation.push(scid.len() as u8);
            negotiation.extend_from_slice(&scid);
            negotiation.push(dcid.len() as u8);
            negotiation.extend_from_slice(&dcid);
            negotiation.extend_from_slice(&1u32.to_be_bytes());
            let _ = server.send_to(&negotiation, from);
        });
        let dial = QuicDial {
            id: [0; 16],
            host: std::sync::Arc::from("localhost"),
            address: std::sync::Arc::from("127.0.0.1"),
            port: address.port(),
            upstream: None,
            roots: None,
            ech_config_list: None,
            default_cc: None,
            quic_v2: true,
            interface: None,
        };
        assert!(build_pooled_within(&dial, Duration::from_millis(300)).is_none());
        responder.join().expect("the responder");
        let seen = recorder.lock().expect("the record");
        assert_eq!(seen.len(), QUIC_V2_BAIT_LEN);
        assert_eq!(
            u32::from_be_bytes([seen[1], seen[2], seen[3], seen[4]]),
            QUIC_V2_VERSION
        );
    }

    #[test]
    fn a_hysteria_dial_presents_the_parrots_zero_length_source_id() {
        let parrot = ferrox_core::hysteria::QuicParams::default();
        let masked = ferrox_core::hysteria::QuicParams {
            disable_chrome_parrot: true,
            ..parrot
        };
        assert!(
            hysteria_client_cid(None).expect("no block").is_empty(),
            "a stream with no quicParams block parrots too"
        );
        assert!(
            hysteria_client_cid(Some(&parrot))
                .expect("parrot")
                .is_empty()
        );
        assert_eq!(
            hysteria_client_cid(Some(&masked)).expect("masked").len(),
            SCID_LEN
        );
        let local: SocketAddr = "127.0.0.1:40110".parse().expect("local");
        let peer: SocketAddr = "127.0.0.1:443".parse().expect("peer");
        let roots = system_roots();
        for (params, want) in [(parrot, 0usize), (masked, SCID_LEN)] {
            let cid = hysteria_client_cid(Some(&params)).expect("cid");
            let mut conn = with_config(&roots, None, |config| {
                quiche::connect_with_buffer_factory::<crate::quic::BytesBufFactory>(
                    Some("held.test"),
                    &cid,
                    local,
                    peer,
                    config,
                )
                .ok()
            })
            .expect("connects");
            let mut out = [0u8; MAX_DATAGRAM];
            let (written, _) = conn.send(&mut out).expect("sends");
            let header = quiche::Header::from_slice(&mut out[..written], quiche::MAX_CONN_ID_LEN)
                .expect("header");
            assert_eq!(
                header.scid.len(),
                want,
                "the first Initial's source connection ID length"
            );
            assert_eq!(
                conn.source_id().len(),
                want,
                "the connection's own source identifier"
            );
        }
    }

    #[test]
    fn the_parrot_identifier_costs_no_allocation() {
        let parrot = ferrox_core::hysteria::QuicParams::default();
        let ((), counts) = ferrox_core::alloc_count::measure(|| {
            for _ in 0..4096 {
                let _ = hysteria_client_cid(Some(&parrot)).expect("parrot");
            }
        });
        assert_eq!(
            (counts.allocs, counts.bytes),
            (0, 0),
            "the empty identifier was built on the heap"
        );
        let masked = ferrox_core::hysteria::QuicParams {
            disable_chrome_parrot: true,
            ..parrot
        };
        let ((), counts) = ferrox_core::alloc_count::measure(|| {
            for _ in 0..4096 {
                let _ = hysteria_client_cid(Some(&masked)).expect("masked");
            }
        });
        assert_eq!(
            counts.allocs, 4096,
            "the random identifier is one owned buffer per dial, which is what the parrot retires"
        );
    }

    #[test]
    fn a_warm_config_lookup_allocates_nothing() {
        let roots = system_roots();
        with_config(&roots, None, |_| Some(())).expect("builds");
        let ((), counts) = ferrox_core::alloc_count::measure(|| {
            for _ in 0..4096 {
                with_config(&roots, None, |_| Some(())).expect("warms");
            }
        });
        assert_eq!(
            counts.allocs, 0,
            "a warm dial asks the cache with the caller's own anchors"
        );
    }

    #[test]
    fn config_refuses_without_trust() {
        assert!(quiche_config(&[], None).is_none());
        assert!(quiche_config(&[vec![0u8; 16]], None).is_none());
    }

    fn minted_identity() -> ferrox_core::tls::TlsServerConfig {
        minted_identity_for("quic.test")
    }

    fn minted_identity_for(name: &str) -> ferrox_core::tls::TlsServerConfig {
        let minted = rcgen::generate_simple_self_signed(vec![name.to_owned()]).expect("mints");
        let roots = parse_ca_pem(minted.cert.pem().as_bytes());
        assert_ne!(roots, Vec::<Vec<u8>>::new());
        ferrox_core::tls::TlsServerConfig {
            certs: vec![ferrox_core::tls::CertEntry {
                cert_chain: roots,
                key_der: minted.signing_key.serialize_der(),
                key_kind: ferrox_core::tls::ServerKeyKind::Pkcs8,
                reload: None,
                ocsp: None,
            }],
            alpn: Vec::new(),
            min_version: None,
            max_version: None,
            cipher_suites: Vec::new(),
            curves: Vec::new(),
            send_tickets: true,
            reject_unknown_sni: false,
            server_config_cache: std::sync::Arc::default(),
            issuer: None,
            ech_server_keys: None,
            master_key_log: None,
            kernel_tx: false,
            kernel_rx: false,
        }
    }

    /// The X25519 key behind `ECH_CONFIG`'s public half, shared with the TLS ECH test.
    const ECH_PRIVATE_KEY: [u8; 32] = [
        0x78, 0xb5, 0xc8, 0x5f, 0x0f, 0x03, 0x50, 0x06, 0x9b, 0x97, 0x32, 0x9f, 0x44, 0x8e, 0xbe,
        0x95, 0x8e, 0x4b, 0x34, 0x77, 0x71, 0x3d, 0x5a, 0xc6, 0x51, 0x0c, 0x69, 0x51, 0x98, 0xd1,
        0xe8, 0x78,
    ];

    /// An `ECHConfig` for `public.test` whose X25519 public half matches `ECH_PRIVATE_KEY`.
    const ECH_CONFIG: &[u8] = &[
        0xfe, 0x0d, 0x00, 0x3a, 0x07, 0x00, 0x20, 0x00, 0x20, 0x2a, 0xb0, 0xe0, 0x4c, 0x48, 0x44,
        0x9d, 0xa1, 0x19, 0x81, 0x50, 0xc8, 0xf0, 0x45, 0xf0, 0x35, 0xd0, 0xb8, 0xb1, 0xca, 0xc4,
        0x0c, 0x29, 0xcd, 0x46, 0x0b, 0xbf, 0xae, 0x95, 0xb8, 0xd7, 0x03, 0x00, 0x04, 0x00, 0x01,
        0x00, 0x01, 0x00, 0x0b, 0x70, 0x75, 0x62, 0x6c, 0x69, 0x63, 0x2e, 0x74, 0x65, 0x73, 0x74,
        0x00, 0x00,
    ];

    fn ech_server_key_tlv() -> Vec<u8> {
        let mut keys = Vec::with_capacity(4 + ECH_PRIVATE_KEY.len() + ECH_CONFIG.len());
        keys.extend_from_slice(&(ECH_PRIVATE_KEY.len() as u16).to_be_bytes());
        keys.extend_from_slice(&ECH_PRIVATE_KEY);
        keys.extend_from_slice(&(ECH_CONFIG.len() as u16).to_be_bytes());
        keys.extend_from_slice(ECH_CONFIG);
        keys
    }

    fn ech_identity() -> ferrox_core::tls::TlsServerConfig {
        let mut identity = minted_identity();
        identity.ech_server_keys = Some(ech_server_key_tlv().into());
        identity
    }

    fn ech_client_list() -> Vec<u8> {
        let mut list = Vec::with_capacity(2 + ECH_CONFIG.len());
        list.extend_from_slice(&(ECH_CONFIG.len() as u16).to_be_bytes());
        list.extend_from_slice(ECH_CONFIG);
        list
    }

    #[test]
    fn a_two_entry_identity_builds_every_context() {
        let mut identity = minted_identity_for("first.test");
        identity
            .certs
            .push(minted_identity_for("second.test").certs.remove(0));
        assert!(
            tls_config(&identity).is_some(),
            "both entries build on the serving context"
        );
    }

    #[test]
    fn serve_config_loads_a_minted_identity() {
        assert!(serve_config(&minted_identity()).is_some());
        let mut rejecting = minted_identity();
        rejecting.reject_unknown_sni = true;
        assert!(
            serve_config(&rejecting).is_some(),
            "the SNI rule builds on the QUIC context"
        );
    }

    #[test]
    fn the_certificate_the_sni_names_is_the_one_served() {
        let mut identity = minted_identity_for("first.test");
        identity
            .certs
            .push(minted_identity_for("second.test").certs.remove(0));
        let (client, server) = lane_pair_of_name(
            &identity,
            Some("second.test"),
            &identity.certs[1].cert_chain,
            None,
        );
        assert!(client.conn.is_established() && server.conn.is_established());
    }

    #[test]
    fn a_hello_without_a_name_answers_the_first_certificate() {
        let mut identity = minted_identity_for("first.test");
        identity
            .certs
            .push(minted_identity_for("second.test").certs.remove(0));
        let (client, server) =
            lane_pair_of_name(&identity, None, &identity.certs[0].cert_chain, None);
        assert!(client.conn.is_established() && server.conn.is_established());
    }

    #[test]
    fn a_hello_without_a_name_is_refused_when_the_list_rejects_it() {
        let mut identity = minted_identity_for("first.test");
        identity
            .certs
            .push(minted_identity_for("second.test").certs.remove(0));
        identity.reject_unknown_sni = true;
        let (client, server) = lane_pair_raw(
            &identity,
            None,
            &identity.certs[0].cert_chain,
            None,
            false,
            None,
        );
        assert!(
            !client.conn.is_established() && !server.conn.is_established(),
            "an unnamed hello is refused when the list rejects unknown names"
        );
    }

    #[test]
    fn an_unknown_name_is_refused_when_the_list_rejects_it() {
        let mut identity = minted_identity_for("first.test");
        identity
            .certs
            .push(minted_identity_for("second.test").certs.remove(0));
        identity.reject_unknown_sni = true;
        let (client, server) = lane_pair_raw(
            &identity,
            Some("other.test"),
            &identity.certs[0].cert_chain,
            None,
            false,
            None,
        );
        assert!(
            !client.conn.is_established() && !server.conn.is_established(),
            "the unmatched hello is refused before a certificate"
        );
    }

    #[test]
    fn serve_config_builds_the_ech_context() {
        assert!(serve_config(&ech_identity()).is_some());
        let mut broken = ech_identity();
        broken.ech_server_keys = Some(vec![0, 1, 2].into());
        assert!(serve_config(&broken).is_none());
    }

    #[test]
    fn serve_config_refuses_without_a_chain_or_key() {
        let empty = ferrox_core::tls::TlsServerConfig {
            certs: Vec::new(),
            alpn: Vec::new(),
            min_version: None,
            max_version: None,
            cipher_suites: Vec::new(),
            curves: Vec::new(),
            send_tickets: true,
            reject_unknown_sni: false,
            server_config_cache: std::sync::Arc::default(),
            issuer: None,
            ech_server_keys: None,
            master_key_log: None,
            kernel_tx: false,
            kernel_rx: false,
        };
        assert!(serve_config(&empty).is_none());
        let mut no_key = minted_identity();
        no_key.certs[0].key_der = vec![0u8; 16];
        assert!(serve_config(&no_key).is_none());
    }

    #[test]
    fn config_loads_a_minted_anchor() {
        let minted =
            rcgen::generate_simple_self_signed(vec!["quic.test".to_owned()]).expect("mints");
        let roots = parse_ca_pem(minted.cert.pem().as_bytes());
        assert_ne!(roots, Vec::<Vec<u8>>::new());
        assert!(quiche_config(&roots, None).is_some());
        assert!(quiche_config(&roots, Some("bbr")).is_some());
        assert!(quiche_config(&roots, Some("no-such-cc")).is_none());
    }

    /// A source attached after construction must still reach the hop's re-bind settings.
    #[test]
    fn a_hopped_dial_keeps_the_flows_source_after_with_source() {
        let server: SocketAddr = "127.0.0.1:443".parse().expect("server");
        let first = UdpSocket::bind("127.0.0.1:0").expect("binds");
        let source: SocketAddr = "127.0.0.2:0".parse().expect("source");
        let hop = Datagram::hopped(server, vec![443, 8443], (0, 0), "0.0.0.0:0", &first, None)
            .expect("hops")
            .with_source(Some(source));
        let settings = hop
            .hop
            .as_ref()
            .expect("a hop")
            .settings
            .lock()
            .expect("lock");
        assert_eq!(settings.0, Some(source));
    }

    /// A handful of listeners stand in for the ports a firewall forwards to one
    /// server. A zero-millisecond stay forces the schedule to move on every send, so
    /// a burst aimed at the nominal address must spread over more than one port and
    /// every datagram must land on exactly one — a witness that the egress port is
    /// really rewritten and that the move opens a real, delivering socket.
    #[test]
    fn a_hopped_dial_spreads_its_datagrams_over_more_than_one_server_port() {
        const MAGIC: &[u8] = b"hop-spread";
        let mut ports = Vec::new();
        let mut listeners = Vec::new();
        for _ in 0..4 {
            let sock = UdpSocket::bind("127.0.0.1:0").expect("binds");
            ports.push(sock.local_addr().expect("addr").port());
            sock.set_read_timeout(Some(Duration::from_millis(20))).ok();
            listeners.push(sock);
        }
        let server: SocketAddr = format!("127.0.0.1:{}", ports[0]).parse().expect("addr");
        let first = UdpSocket::bind("0.0.0.0:0").expect("binds");
        let hop = Datagram::hopped(server, ports.clone(), (0, 0), "0.0.0.0:0", &first, None)
            .expect("hops");
        let sends = 200;
        for _ in 0..sends {
            hop.send_to(MAGIC, server).expect("sends");
        }
        let mut received = 0usize;
        let mut touched = std::collections::HashSet::new();
        for listener in &listeners {
            let mut buf = [0u8; 64];
            while let Ok((n, _)) = listener.recv_from(&mut buf) {
                if n != MAGIC.len() || &buf[..n] != MAGIC {
                    continue;
                }
                received += 1;
                touched.insert(listener.local_addr().expect("addr").port());
            }
        }
        assert_eq!(received, sends, "every datagram reached exactly one port");
        assert!(
            touched.len() > 1,
            "the plan moved off the single dialed port"
        );
    }

    /// A long stay holds the schedule still, so one socket carries the flow. The
    /// opening pick is some port other than the nominal one; whichever listener
    /// receives the burst is the current port, and its reply must read back with the
    /// nominal server port so QUIC above, which named the peer by one address, still
    /// accepts it — the witness that a hopped reply source is turned back.
    #[test]
    fn a_reply_from_a_hopped_port_reads_back_as_the_nominal_server() {
        let mut ports = Vec::new();
        let mut listeners = Vec::new();
        for _ in 0..4 {
            let sock = UdpSocket::bind("127.0.0.1:0").expect("binds");
            ports.push(sock.local_addr().expect("addr").port());
            sock.set_read_timeout(Some(Duration::from_millis(50))).ok();
            listeners.push(sock);
        }
        let server: SocketAddr = format!("127.0.0.1:{}", ports[0]).parse().expect("addr");
        let first = UdpSocket::bind("0.0.0.0:0").expect("binds");
        let first_port = first.local_addr().expect("addr").port();
        let still = u64::MAX / 4;
        let hop = Datagram::hopped(
            server,
            ports.clone(),
            (still, still),
            "0.0.0.0:0",
            &first,
            None,
        )
        .expect("hops");
        hop.send_to(b"ping", server).expect("sends");
        let mut landed = None;
        for listener in &listeners {
            let mut buf = [0u8; 64];
            while let Ok((n, src)) = listener.recv_from(&mut buf) {
                if n > 0 && src.port() == first_port {
                    listener.send_to(b"pong", src).expect("replies");
                    landed = Some(listener.local_addr().expect("addr").port());
                    break;
                }
            }
            if landed.is_some() {
                break;
            }
        }
        let hop_port = landed.expect("the burst landed on a hopped port");
        assert_ne!(
            hop_port,
            server.port(),
            "the current port is not the nominal"
        );
        let mut buf = [0u8; 64];
        hop.set_read_timeout(Some(Duration::from_millis(100)))
            .expect("timeout");
        let deadline = Instant::now() + Duration::from_secs(5);
        let (n, from) = loop {
            match hop.recv_from(&mut buf) {
                Ok((n, from)) if from.ip() == server.ip() && from.port() == server.port() => {
                    break (n, from);
                }
                Ok(_) => {}
                Err(error)
                    if error.kind() == std::io::ErrorKind::WouldBlock
                        || error.kind() == std::io::ErrorKind::TimedOut => {}
                Err(error) => panic!("reads the reply: {error}"),
            }
            assert!(
                Instant::now() < deadline,
                "the nominal server did not reply"
            );
        };
        assert_eq!(&buf[..n], b"pong");
        assert_eq!(from.ip(), server.ip());
        assert_eq!(
            from.port(),
            server.port(),
            "the hopped source became the nominal"
        );
    }

    /// A zero stay moves the schedule on every read, so the socket that carried the
    /// first datagram lingers when the second is sent. Reading its reply sweeps the
    /// stored sockets in place: a hop costs no allocation per datagram.
    #[test]
    fn a_reply_from_a_lingering_socket_is_read_without_an_allocation() {
        let mut ports = Vec::new();
        let mut listeners = Vec::new();
        for _ in 0..4 {
            let sock = UdpSocket::bind("127.0.0.1:0").expect("binds");
            ports.push(sock.local_addr().expect("addr").port());
            sock.set_read_timeout(Some(Duration::from_millis(50))).ok();
            listeners.push(sock);
        }
        let server: SocketAddr = format!("127.0.0.1:{}", ports[0]).parse().expect("addr");
        let first = UdpSocket::bind("0.0.0.0:0").expect("binds");
        let hop = Datagram::hopped(server, ports.clone(), (0, 0), "0.0.0.0:0", &first, None)
            .expect("hops");
        hop.send_to(b"one", server).expect("sends");
        let mut room = [0u8; 16];
        let (listener, src) = listeners
            .iter()
            .find_map(|listener| match listener.recv_from(&mut room) {
                Ok((n, src)) if &room[..n] == b"one" => Some((listener, src)),
                _ => None,
            })
            .expect("the first send landed");
        hop.send_to(b"two", server).expect("sends");
        hop.hop
            .as_ref()
            .expect("a hop")
            .state
            .lock()
            .expect("state")
            .until = Instant::now() + Duration::from_secs(3600);
        hop.set_read_timeout(Some(Duration::from_millis(1)))
            .expect("timeout");
        listener.send_to(b"pong", src).expect("replies");
        let mut buf = [0u8; 16];
        let ((n, from), counts) =
            ferrox_core::alloc_count::measure(|| hop.recv_from(&mut buf).expect("reads"));
        assert_eq!(&buf[..n], b"pong");
        assert_eq!(
            from.port(),
            server.port(),
            "the hopped source became the nominal"
        );
        assert_eq!(
            counts.allocs, 0,
            "the lingering sweep allocates nothing: {counts:?}"
        );
    }

    #[test]
    fn a_finalmask_hop_spreads_its_datagrams_over_more_than_one_server_port() {
        let mut ports = Vec::new();
        let mut listeners = Vec::new();
        for _ in 0..4 {
            let sock = UdpSocket::bind("127.0.0.1:0").expect("binds");
            ports.push(sock.local_addr().expect("addr").port());
            sock.set_read_timeout(Some(Duration::from_millis(20))).ok();
            listeners.push(sock);
        }
        let server: SocketAddr = format!("127.0.0.1:{}", ports[0]).parse().expect("addr");
        let spec = ferrox_core::kcp::HopSpec {
            local: false,
            remote: true,
            remote_once: false,
            interval: (0, 0),
            remote_ips: Vec::new(),
            remote_ports: ports.clone(),
        };
        let hop = Datagram::plain(UdpSocket::bind("127.0.0.1:0").expect("client"))
            .with_udp_hop(&spec, server)
            .expect("hops");
        let sends = 200;
        for _ in 0..sends {
            hop.send_to(b"x", server).expect("sends");
        }
        let mut received = 0usize;
        let mut touched = std::collections::HashSet::new();
        for listener in &listeners {
            let mut buf = [0u8; 8];
            while let Ok((n, _)) = listener.recv_from(&mut buf) {
                if n == 1 && buf[0] == b'x' {
                    received += 1;
                    touched.insert(listener.local_addr().expect("addr").port());
                }
            }
        }
        assert_eq!(received, sends, "every datagram reached exactly one port");
        assert!(touched.len() > 1, "the plan moved off the dialed port");
    }

    fn gecko_salamander() -> ferrox_core::hysteria::Salamander {
        ferrox_core::hysteria::Salamander::new("gecko-key").expect("a usable key")
    }

    fn gecko_window() -> ferrox_core::hysteria::Gecko {
        ferrox_core::hysteria::Gecko::new(512, 1200).expect("a valid window")
    }

    /// Two gecko dials face each other over loopback. A long-header packet written by
    /// one arrives at the other split across several datagrams and reassembles to the
    /// exact bytes, and a short-header packet passes through as one — the witness that
    /// the fragmenter, the salamander mask and the reassembly agree end to end.
    #[test]
    fn a_gecko_dial_reassembles_its_split_long_header() {
        let a = UdpSocket::bind("0.0.0.0:0").expect("binds");
        let writer_port = a.local_addr().expect("addr").port();
        let b = UdpSocket::bind("127.0.0.1:0").expect("binds");
        let b_addr = b.local_addr().expect("addr");
        b.set_read_timeout(Some(Duration::from_millis(400)))
            .expect("timeout");
        let writer = Datagram::gecked(a, gecko_salamander(), gecko_window()).expect("geckos");
        let reader = Datagram::gecked(b, gecko_salamander(), gecko_window()).expect("geckos");
        // A QUIC long header (byte 0 high bit set), at a length no chunk count divides so the last chunk carries a real remainder.
        let mut packet: Vec<u8> = (0u16..900).map(|i| (i % 251) as u8).collect();
        packet[0] |= ferrox_core::hysteria::GECKO_FLAG;
        writer.send_to(&packet, b_addr).expect("sends");
        let mut buf = [0u8; 2048];
        let (n, _from) = loop {
            let (n, from) = reader.recv_from(&mut buf).expect("reassembles");
            if from.port() == writer_port {
                break (n, from);
            }
        };
        assert_eq!(&buf[..n], &packet[..], "the split packet rebuilt exactly");
        assert_eq!(n, packet.len());
        // A short-header packet is masked whole and comes back as a single pass-through.
        let short = vec![0x40u8; 40];
        writer.send_to(&short, b_addr).expect("sends short");
        let (m, _) = loop {
            let (m, from) = reader.recv_from(&mut buf).expect("reads short");
            if from.port() == writer_port {
                break (m, from);
            }
        };
        assert_eq!(&buf[..m], &short[..], "a short header is not fragmented");
    }

    /// A second message reuses the spare the first handed back and the table's own
    /// bucket, and costs one copy into the arena plus one into the caller's buffer —
    /// where the per-chunk `Vec` and the second assembly buffer used to be.
    #[test]
    fn a_gecko_message_reassembles_without_a_fresh_allocation() {
        let a = UdpSocket::bind("0.0.0.0:0").expect("binds");
        let b = UdpSocket::bind("127.0.0.1:0").expect("binds");
        let b_addr = b.local_addr().expect("addr");
        b.set_read_timeout(Some(Duration::from_millis(400)))
            .expect("timeout");
        let writer = Datagram::gecked(a, gecko_salamander(), gecko_window()).expect("geckos");
        let reader = Datagram::gecked(b, gecko_salamander(), gecko_window()).expect("geckos");
        let mut packet: Vec<u8> = (0u16..900).map(|i| (i % 251) as u8).collect();
        packet[0] |= ferrox_core::hysteria::GECKO_FLAG;
        let mut buf = [0u8; 2048];
        writer.send_to(&packet, b_addr).expect("sends");
        let (n, _) = reader.recv_from(&mut buf).expect("reassembles");
        assert_eq!(&buf[..n], &packet[..]);
        writer.send_to(&packet, b_addr).expect("sends");
        let ((n, _), counts) =
            ferrox_core::alloc_count::measure(|| reader.recv_from(&mut buf).expect("reassembles"));
        assert_eq!(&buf[..n], &packet[..]);
        assert_eq!(
            counts.allocs, 0,
            "the spare message, its arena and the table's bucket are reused: {counts:?}"
        );
        let reassembly = reader
            .gecko
            .as_ref()
            .expect("a gecko lane")
            .reassembly
            .lock()
            .expect("lock");
        assert_eq!(
            reassembly.copies,
            4 * packet.len(),
            "each message costs one copy into the arena and one into the caller's buffer"
        );
    }

    /// A datagram that lands on a table whose earliest expiry is still ahead is not a
    /// reason to walk it: the sweep only runs when some message can actually expire.
    /// Two Gecko counters whose seeds agree in the low byte produced identical sequential ids (the old `fetch_add(1) as u8`): behind one NAT that is a guaranteed 256-message lockstep collision inside the reassembly TTL. The finalized ids decorrelate immediately.
    #[test]
    fn gecko_message_ids_decorrelate_seeds_that_share_a_low_byte() {
        let a = std::sync::atomic::AtomicU64::new(0x0000_0000_0000_12AB);
        let b = std::sync::atomic::AtomicU64::new(0x59C8_1355_0000_12AB);
        let mut same = 0usize;
        for _ in 0..64 {
            if gecko_msg_id(&a) == gecko_msg_id(&b) {
                same += 1;
            }
        }
        assert!(
            same <= 16,
            "the id sequences decorrelate across seeds ({same}/64 collide; sequential ids collided 64/64)"
        );
    }

    #[test]
    fn a_gecko_table_is_walked_only_when_a_message_can_expire() {
        let now = Instant::now();
        let mut table = Reassembly {
            messages: HashMap::from([(
                (IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 0, 1),
                GeckoMessage {
                    slots: Vec::new(),
                    arena: Vec::new(),
                    total: 1,
                    received: 1,
                    until: now + Duration::from_secs(60),
                },
            )]),
            per_source: HashMap::from([(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 1)]),
            ..Reassembly::default()
        };
        table.sweep(now);
        assert_eq!(table.walked, 1, "the first sweep finds the earliest expiry");
        table.sweep(now);
        table.sweep(now + Duration::from_secs(1));
        assert_eq!(table.walked, 1, "an unexpired table is not walked again");
        table.sweep(now + Duration::from_secs(61));
        assert_eq!(
            table.walked, 2,
            "the expiry the sweep recorded opens it once"
        );
        assert_eq!(table.messages.len(), 0, "the expired message is gone");
        assert!(
            table.per_source.is_empty(),
            "the sweep returns the source's count with the message"
        );
        assert!(
            table.next_expiry.is_none(),
            "an empty table has no next expiry"
        );
    }

    /// One source's partial messages are capped against a count kept beside the table:
    /// filling the cap, completing one and dropping a ninth all leave the count and
    /// the table agreeing, so the cap is one lookup rather than a walk of every key.
    #[test]
    fn a_gecko_source_cap_counts_partial_messages_instead_of_walking_them() {
        let sock = UdpSocket::bind("127.0.0.1:0").expect("binds");
        let gecko = Gecko::new(sock, gecko_salamander(), gecko_window());
        let from: SocketAddr = "127.0.0.1:9000".parse().expect("addr");
        let frame = |msg_id: u8| ferrox_core::hysteria::GeckoFrame {
            msg_id,
            chunk_idx: 0,
            total_chunks: 2,
            pad_len: 0,
        };
        let mut out = [0u8; 64];
        for id in 0..u8::try_from(GECKO_MAX_PER_SOURCE).expect("fits") {
            assert_eq!(
                gecko
                    .accept(from, frame(id), b"one", &mut out)
                    .expect("accepts"),
                None
            );
        }
        {
            let table = gecko.reassembly.lock().expect("lock");
            assert_eq!(table.messages.len(), GECKO_MAX_PER_SOURCE);
            assert_eq!(
                table.per_source.get(&from.ip()),
                Some(&GECKO_MAX_PER_SOURCE)
            );
        }
        assert_eq!(
            gecko
                .accept(from, frame(200), b"one", &mut out)
                .expect("accepts"),
            None
        );
        {
            let table = gecko.reassembly.lock().expect("lock");
            assert_eq!(table.messages.len(), GECKO_MAX_PER_SOURCE, "the cap holds");
            assert_eq!(
                table.per_source.get(&from.ip()),
                Some(&GECKO_MAX_PER_SOURCE)
            );
        }
        let second = ferrox_core::hysteria::GeckoFrame {
            msg_id: 0,
            chunk_idx: 1,
            total_chunks: 2,
            pad_len: 0,
        };
        assert!(
            gecko
                .accept(from, second, b"two", &mut out)
                .expect("accepts")
                .is_some(),
            "the message assembles"
        );
        {
            let table = gecko.reassembly.lock().expect("lock");
            assert_eq!(
                table.per_source.get(&from.ip()),
                Some(&(GECKO_MAX_PER_SOURCE - 1)),
                "the completed message returned its slot"
            );
        }
        assert_eq!(
            gecko
                .accept(from, frame(200), b"one", &mut out)
                .expect("accepts"),
            None
        );
        let table = gecko.reassembly.lock().expect("lock");
        assert_eq!(
            table.messages.len(),
            GECKO_MAX_PER_SOURCE,
            "the completed slot took the ninth message"
        );
        assert_eq!(
            table.per_source.get(&from.ip()),
            Some(&GECKO_MAX_PER_SOURCE)
        );
    }

    #[inline(never)]
    fn gecko_source_walk(table: &Reassembly, source: IpAddr) -> usize {
        table
            .messages
            .keys()
            .filter(|(at, _, _)| *at == source)
            .count()
    }

    #[inline(never)]
    fn gecko_source_map(table: &Reassembly, source: IpAddr) -> usize {
        table.per_source.get(&source).copied().unwrap_or(0)
    }

    /// The per-source cap reads one entry; the walk it replaced read every key.
    #[test]
    fn the_gecko_source_count_reads_one_entry_instead_of_walking_the_table() {
        let source = IpAddr::V4(std::net::Ipv4Addr::from(1u32));
        let now = Instant::now();
        let mut table = Reassembly::default();
        for id in 1..=u32::try_from(GECKO_MAX_MESSAGES).expect("fits") {
            let at = IpAddr::V4(std::net::Ipv4Addr::from(id));
            table.messages.insert(
                (at, 0, 0),
                GeckoMessage {
                    slots: Vec::new(),
                    arena: Vec::new(),
                    total: 1,
                    received: 0,
                    until: now + GECKO_TTL,
                },
            );
            *table.per_source.entry(at).or_insert(0) += 1;
        }
        assert_eq!(gecko_source_walk(&table, source), 1);
        assert_eq!(gecko_source_map(&table, source), 1);
    }

    /// A peer that never fragments still reads back whole: a long-header packet sent
    /// by a gecko dial is split on the wire, so more than one datagram must reach the
    /// listening socket — the witness that the fragmentation really happens, not that
    /// the writer merely happened to send one packet.
    #[test]
    fn a_gecko_long_header_leaves_the_socket_as_more_than_one_datagram() {
        let server = UdpSocket::bind("127.0.0.1:0").expect("binds");
        let server_addr = server.local_addr().expect("addr");
        server
            .set_read_timeout(Some(Duration::from_millis(200)))
            .expect("timeout");
        let client = UdpSocket::bind("0.0.0.0:0").expect("binds");
        let client_port = client.local_addr().expect("addr").port();
        let writer = Datagram::gecked(client, gecko_salamander(), gecko_window()).expect("geckos");
        let mut packet: Vec<u8> = (0..900).map(|at| (at % 251) as u8).collect();
        packet[0] = ferrox_core::hysteria::GECKO_FLAG;
        writer.send_to(&packet, server_addr).expect("sends");
        let mut datagrams = 0usize;
        let mut buf = [0u8; 2048];
        while let Ok((n, from)) = server.recv_from(&mut buf) {
            if from.port() != client_port {
                continue;
            }
            if n == 0 {
                break;
            }
            datagrams += 1;
            // Each fragment sits inside the padded window the plan named.
            assert!(
                (512..=1200).contains(&n),
                "a fragment is padded into its window, saw {n}"
            );
        }
        assert!(
            datagrams >= 2,
            "a long header really split across datagrams, saw {datagrams}"
        );
    }

    /// A gecko dial that also hops: every fragment is a separate masked datagram,
    /// the schedule moves between them (a zero stay), and the padded window survives
    /// the hop — the witness that the fragmenter writes through the hop's socket
    /// rather than a fixed one.
    #[test]
    fn a_hopped_gecko_dial_sends_its_fragments_over_more_than_one_port() {
        let mut ports = Vec::new();
        let mut listeners = Vec::new();
        for _ in 0..4 {
            let sock = UdpSocket::bind("127.0.0.1:0").expect("binds");
            ports.push(sock.local_addr().expect("addr").port());
            sock.set_read_timeout(Some(Duration::from_millis(50))).ok();
            listeners.push(sock);
        }
        let server: SocketAddr = format!("127.0.0.1:{}", ports[0]).parse().expect("addr");
        let first = UdpSocket::bind("0.0.0.0:0").expect("binds");
        let mask = gecko_salamander();
        let writer = Datagram::gecked_hopped(
            server,
            ports.clone(),
            (0, 0),
            "0.0.0.0:0",
            &first,
            mask.clone(),
            gecko_window(),
        )
        .expect("geckos over a hop");
        let mut packet: Vec<u8> = vec![0xab; 900];
        packet[0] = ferrox_core::hysteria::GECKO_FLAG;
        writer.send_to(&packet, server).expect("sends");
        let mut datagrams = 0usize;
        let mut touched = std::collections::HashSet::new();
        let mut chunks = std::collections::HashSet::new();
        let mut total: Option<u8> = None;
        let mut expected_id: Option<u8> = None;
        for listener in &listeners {
            let mut buf = [0u8; 2048];
            while let Ok((n, _)) = listener.recv_from(&mut buf) {
                if n == 0 {
                    break;
                }
                let plain = n.min(packet.len());
                assert_ne!(
                    buf[..plain],
                    packet[..plain],
                    "a fragment left the socket inside its salamander mask"
                );
                let Some(unmasked) = mask.deobfuscate_in_place(&mut buf[..n]) else {
                    continue;
                };
                // A datagram another test's port probe left here carries no gecko flag once unmasked.
                let ours = buf[0] & ferrox_core::hysteria::GECKO_FLAG != 0;
                let Some((frame, _)) = ferrox_core::hysteria::decode_gecko_frame(&buf[..unmasked])
                else {
                    assert!(!ours, "this lane's fragment of {n} bytes did not decode");
                    continue;
                };
                let expected_id = *expected_id.get_or_insert(frame.msg_id);
                if frame.msg_id != expected_id {
                    continue;
                }
                total.get_or_insert(frame.total_chunks);
                chunks.insert(frame.chunk_idx);
                datagrams += 1;
                touched.insert(listener.local_addr().expect("addr").port());
                assert!(
                    (512..=1200).contains(&n),
                    "a fragment is padded into its window, saw {n}"
                );
            }
        }
        assert!(
            datagrams >= 2,
            "a long header really split across datagrams, saw {datagrams}"
        );
        assert!(
            touched.len() > 1,
            "the fragments moved off the single dialed port"
        );
        let total = total.expect("a fragment of the dialed message arrived");
        assert_eq!(
            chunks.len(),
            usize::from(total),
            "every chunk of the message arrived"
        );
        assert!(
            (0..total).all(|idx| chunks.contains(&idx)),
            "chunks {chunks:?} cover 0..{total}"
        );
    }

    /// A hopped gecko writer and a plain gecko reader agree on the bytes: every
    /// fragment travels through the hop's send path, the reader reassembles, and the
    /// packet comes back exactly — the witness that composing the two lanes did not
    /// change a frame.
    #[test]
    fn a_hopped_gecko_dial_reassembles_at_a_plain_gecko_peer() {
        let reader_sock = UdpSocket::bind("127.0.0.1:0").expect("binds");
        let reader_addr = reader_sock.local_addr().expect("addr");
        reader_sock
            .set_read_timeout(Some(Duration::from_millis(400)))
            .expect("timeout");
        let reader =
            Datagram::gecked(reader_sock, gecko_salamander(), gecko_window()).expect("geckos");
        let first = UdpSocket::bind("0.0.0.0:0").expect("binds");
        let writer = Datagram::gecked_hopped(
            reader_addr,
            vec![reader_addr.port()],
            (0, 0),
            "0.0.0.0:0",
            &first,
            gecko_salamander(),
            gecko_window(),
        )
        .expect("geckos over a hop");
        let mut packet: Vec<u8> = (0u16..900).map(|i| (i % 251) as u8).collect();
        packet[0] |= ferrox_core::hysteria::GECKO_FLAG;
        writer.send_to(&packet, reader_addr).expect("sends");
        let mut buf = [0u8; 2048];
        let (n, _) = reader.recv_from(&mut buf).expect("reassembles");
        assert_eq!(&buf[..n], &packet[..], "the split packet rebuilt exactly");
    }

    /// A reply split across datagrams still reassembles when the hopped dial moves every
    /// stay: the socket the fragments landed on stays readable while the plan rotates past
    /// it, so the reply is drained instead of stranded.
    #[test]
    fn a_hopped_gecko_dial_reassembles_a_split_reply() {
        let server_sock = UdpSocket::bind("127.0.0.1:0").expect("binds");
        let server_addr = server_sock.local_addr().expect("addr");
        server_sock
            .set_read_timeout(Some(Duration::from_millis(400)))
            .expect("timeout");
        let server =
            Datagram::gecked(server_sock, gecko_salamander(), gecko_window()).expect("geckos");
        let first = UdpSocket::bind("0.0.0.0:0").expect("binds");
        let client = Datagram::gecked_hopped(
            server_addr,
            vec![server_addr.port()],
            (0, 0),
            "0.0.0.0:0",
            &first,
            gecko_salamander(),
            gecko_window(),
        )
        .expect("geckos over a hop");
        client
            .set_read_timeout(Some(Duration::from_millis(10)))
            .expect("timeout");

        // A short-header packet tells the server which hopped socket to answer on.
        client.send_to(b"hello", server_addr).expect("sends");
        let mut room = [0u8; 64];
        let (_, from) = server
            .recv_from(&mut room)
            .expect("the server reads the dial");
        // The answer is a long header, so the server splits it across several datagrams.
        let mut reply: Vec<u8> = (0u16..900).map(|i| (i % 251) as u8).collect();
        reply[0] |= ferrox_core::hysteria::GECKO_FLAG;
        server.send_to(&reply, from).expect("sends the reply");

        let mut buf = [0u8; 2048];
        let (n, _) = client.recv_from(&mut buf).expect("reassembles the reply");
        assert_eq!(&buf[..n], &reply[..], "the split reply rebuilt exactly");
    }

    /// A socket, its address and a connection that answers nothing: the pump's queue is what these witnesses read, so no peer and no handshake is needed to fill it.
    fn deaf_lane() -> (Datagram, SocketAddr, QuicheConnection) {
        let sock = Datagram::plain(bind_datagram("127.0.0.1:0").expect("binds"));
        let local = sock.local_addr().expect("addr");
        let mut config = serve_config(&minted_identity()).expect("serves");
        let mut cid = [0u8; 16];
        getrandom::fill(&mut cid).expect("random");
        let cid = quiche::ConnectionId::from_ref(&cid);
        let peer: SocketAddr = "127.0.0.1:53099".parse().expect("addr");
        let conn = quiche::accept_with_buf_factory::<crate::quic::BytesBufFactory>(
            &cid,
            None,
            local,
            peer,
            &mut config,
        )
        .expect("accepts");
        (sock, local, conn)
    }

    /// Every packet a lane's socket holds, with a coalesced GSO burst cut back into the packets it carried.
    fn drain_packets(lane: &Datagram) -> Vec<(Vec<u8>, SocketAddr)> {
        let mut out = Vec::new();
        #[cfg(target_os = "linux")]
        {
            let mut batch = Batch::new();
            loop {
                match recv_batch(lane, &mut batch) {
                    Drain::Read => {
                        for at in 0..batch.len() {
                            if let Some((bytes, from)) = batch.at(at) {
                                out.push((bytes.to_vec(), from));
                            }
                        }
                    }
                    Drain::Empty | Drain::Unreadable => return out,
                    Drain::Unbatchable => break,
                }
            }
        }
        let mut room = [0u8; MAX_DATAGRAM];
        while let Ok((n, peer)) = lane.recv_from(&mut room) {
            out.push((room[..n].to_vec(), peer));
        }
        out
    }

    /// One side's sweep, then everything its peer's socket holds delivered into that peer: the handshake and the gate both ride the batched path rather than a ferry of their own.
    fn pass(
        from: &mut QuicheConnection,
        from_sock: &Datagram,
        to: &mut QuicheConnection,
        to_lane: &Datagram,
        to_addr: SocketAddr,
    ) {
        flush_egress(from, from_sock);
        let _ = to_lane.set_read_timeout(Some(Duration::from_millis(20)));
        for (mut bytes, peer) in drain_packets(to_lane) {
            let info = quiche::RecvInfo {
                from: peer,
                to: to_addr,
            };
            let _ = to.recv(&mut bytes, info);
        }
    }

    /// A lane: its socket, the address it holds, and the connection riding it.
    struct Lane {
        sock: Datagram,
        addr: SocketAddr,
        conn: QuicheConnection,
    }

    /// Client and server handshaked over two real loopback sockets, because a batched sweep is only readable from the peer's side of the wire.
    fn lane_pair() -> (Lane, Lane) {
        lane_pair_of(&minted_identity())
    }

    fn lane_pair_of(identity: &ferrox_core::tls::TlsServerConfig) -> (Lane, Lane) {
        lane_pair_of_offer(identity, None)
    }

    fn lane_pair_of_offer(
        identity: &ferrox_core::tls::TlsServerConfig,
        offer: Option<&[u8]>,
    ) -> (Lane, Lane) {
        lane_pair_of_name(
            identity,
            Some("quic.test"),
            &identity.certs[0].cert_chain,
            offer,
        )
    }

    fn lane_pair_of_name(
        identity: &ferrox_core::tls::TlsServerConfig,
        name: Option<&str>,
        roots: &[Vec<u8>],
        offer: Option<&[u8]>,
    ) -> (Lane, Lane) {
        let (client, server) = lane_pair_raw(identity, name, roots, offer, true, None);
        assert!(
            client.conn.is_established() && server.conn.is_established(),
            "the lane handshook over the very sweep under test"
        );
        (client, server)
    }

    fn lane_pair_raw(
        identity: &ferrox_core::tls::TlsServerConfig,
        name: Option<&str>,
        roots: &[Vec<u8>],
        offer: Option<&[u8]>,
        verify: bool,
        cc: Option<ferrox_core::hysteria::Congestion>,
    ) -> (Lane, Lane) {
        let mut server_config = serve_config(identity).expect("serves");
        apply_lane_congestion(&mut server_config, cc, None)
            .expect("the test lane takes its controller");
        server_config.set_active_connection_id_limit(4);
        let mut client_config = if verify {
            quiche_config(roots, None).expect("trusts")
        } else {
            let mut config = quiche::Config::new(quiche::PROTOCOL_VERSION).expect("configures");
            config.verify_peer(false);
            config.set_application_protos(&[ALPN]).expect("negotiates");
            config
        };
        apply_lane_congestion(&mut client_config, cc, None)
            .expect("the test lane takes its controller");
        client_config.set_active_connection_id_limit(4);
        let server_sock = Datagram::plain(bind_datagram("127.0.0.1:0").expect("binds"));
        let server_addr = server_sock.local_addr().expect("addr");
        let client_sock = Datagram::plain(bind_datagram("127.0.0.1:0").expect("binds"));
        let client_addr = client_sock.local_addr().expect("addr");
        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes).expect("random");
        let server_id = quiche::ConnectionId::from_ref(&bytes);
        let server = quiche::accept_with_buf_factory::<crate::quic::BytesBufFactory>(
            &server_id,
            None,
            server_addr,
            client_addr,
            &mut server_config,
        )
        .expect("accepts");
        getrandom::fill(&mut bytes).expect("random");
        let client_id = quiche::ConnectionId::from_ref(&bytes);
        let mut client = quiche::connect_with_buffer_factory::<crate::quic::BytesBufFactory>(
            name,
            &client_id,
            client_addr,
            server_addr,
            &mut client_config,
        )
        .expect("connects");
        if let Some(offer) = offer {
            client
                .as_mut()
                .set_ech_config_list(offer)
                .expect("offers ech");
        }
        let mut client = Lane {
            sock: client_sock,
            addr: client_addr,
            conn: client,
        };
        let mut server = Lane {
            sock: server_sock,
            addr: server_addr,
            conn: server,
        };
        for _ in 0..64 {
            pass(
                &mut client.conn,
                &client.sock,
                &mut server.conn,
                &server.sock,
                server.addr,
            );
            pass(
                &mut server.conn,
                &server.sock,
                &mut client.conn,
                &client.sock,
                client.addr,
            );
            if client.conn.is_established() && server.conn.is_established() {
                break;
            }
        }
        let mut spare = [0u8; MAX_DATAGRAM];
        issue_spare_scids(&mut server.conn, &server.sock, &mut spare);
        for _ in 0..4 {
            pass(
                &mut server.conn,
                &server.sock,
                &mut client.conn,
                &client.sock,
                client.addr,
            );
            pass(
                &mut client.conn,
                &client.sock,
                &mut server.conn,
                &server.sock,
                server.addr,
            );
        }
        (client, server)
    }

    /// An ECH-serving lane still completes a QUIC handshake from a client that offers no ECH:
    /// the keys change the hello a server can open, never the fallback it answers.
    #[test]
    fn an_ech_serving_lane_answers_a_client_without_an_offer() {
        let (mut client, mut server) = lane_pair_of(&ech_identity());
        assert!(client.conn.is_established() && server.conn.is_established());
        assert!(!client.conn.as_mut().ech_accepted());
        assert!(!server.conn.as_mut().ech_accepted());
    }

    /// An ECH-serving lane opens the inner hello and both ends confirm it: the client knows
    /// the offer was taken, and the server read the name from the sealed half.
    #[test]
    fn an_ech_serving_lane_accepts_an_offer() {
        let list = ech_client_list();
        let (mut client, mut server) = lane_pair_of_offer(&ech_identity(), Some(&list));
        assert!(client.conn.is_established() && server.conn.is_established());
        assert!(
            client.conn.as_mut().ech_accepted(),
            "the client saw acceptance"
        );
        assert!(
            server.conn.as_mut().ech_accepted(),
            "the server opened the inner hello"
        );
    }

    /// A peer that rebinds its address keeps the lane: quiche validates the new path and the
    /// stream id is still the one both ends opened before the move.
    #[test]
    fn a_peer_rebind_keeps_the_quic_lane() {
        let (mut client, mut server) = lane_pair();
        let id = 0;
        let sent = client
            .conn
            .stream_send(id, b"before", false)
            .expect("opens");
        assert_eq!(sent, b"before".len());
        let mut buf = [0u8; 32];
        let mut got = 0;
        for _ in 0..64 {
            pass(
                &mut client.conn,
                &client.sock,
                &mut server.conn,
                &server.sock,
                server.addr,
            );
            match server.conn.stream_recv(id, &mut buf) {
                Ok((n, _)) => {
                    got = n;
                    break;
                }
                Err(quiche::Error::Done) => {}
                Err(error) => panic!("reads before the move: {error:?}"),
            }
        }
        assert_eq!(&buf[..got], b"before");

        for _ in 0..2 {
            let mut scid = [0u8; 16];
            getrandom::fill(&mut scid).expect("random");
            client
                .conn
                .new_scid(&quiche::ConnectionId::from_ref(&scid), 0, true)
                .expect("adds a client source id");
            getrandom::fill(&mut scid).expect("random");
            server
                .conn
                .new_scid(&quiche::ConnectionId::from_ref(&scid), 0, true)
                .expect("adds a server source id");
        }
        for _ in 0..4 {
            pass(
                &mut client.conn,
                &client.sock,
                &mut server.conn,
                &server.sock,
                server.addr,
            );
            pass(
                &mut server.conn,
                &server.sock,
                &mut client.conn,
                &client.sock,
                client.addr,
            );
        }

        let moved = Datagram::plain(bind_datagram("127.0.0.1:0").expect("binds"));
        let moved_addr = moved.local_addr().expect("addr");
        client
            .conn
            .migrate(moved_addr, server.addr)
            .expect("migrates");
        client.sock = moved;
        client.addr = moved_addr;
        client.conn.stream_send(id, b"after", false).expect("sends");

        let mut after = [0u8; 32];
        let mut got = 0;
        for _ in 0..64 {
            pass(
                &mut client.conn,
                &client.sock,
                &mut server.conn,
                &server.sock,
                server.addr,
            );
            pass(
                &mut server.conn,
                &server.sock,
                &mut client.conn,
                &client.sock,
                client.addr,
            );
            match server.conn.stream_recv(id, &mut after) {
                Ok((n, _)) => {
                    got = n;
                    break;
                }
                Err(quiche::Error::Done) => {}
                Err(error) => panic!("reads after the move: {error:?}"),
            }
        }
        assert_eq!(&after[..got], b"after");
    }

    /// A peer's `RESET_STREAM` ends this direction as an error, not a clean fin: the caller must not
    /// read the reset request as a completed one.
    #[test]
    fn a_reset_stream_reads_as_connection_reset() {
        let (mut client, mut server) = lane_pair();
        client.conn.stream_send(0, b"q", false).expect("opens");
        pass(
            &mut client.conn,
            &client.sock,
            &mut server.conn,
            &server.sock,
            server.addr,
        );
        let mut room = [0u8; 8];
        let (n, _) = server.conn.stream_recv(0, &mut room).expect("reads");
        assert_eq!(&room[..n], b"q");
        server
            .conn
            .stream_shutdown(0, quiche::Shutdown::Write, 42)
            .expect("resets");
        pass(
            &mut server.conn,
            &server.sock,
            &mut client.conn,
            &client.sock,
            client.addr,
        );
        let mut stream = QuicStream {
            conn: std::sync::Arc::new(std::sync::Mutex::new(client.conn)),
            sock: std::sync::Arc::new(client.sock),
            id: 0,
            meter: crate::stats::Meter::default(),
            peer_fin: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            fin_sent: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            prefaced: std::sync::Arc::new(std::sync::Mutex::new(true)),
            activity: std::sync::Arc::new(Activity::new()),
            stop: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            stalled: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            blocking_send: false,
            flush_on_read: true,
            drained_wait: false,
            read_unflushed: 0,
            window_poll: crate::budgets::RELAY_POLL,
            waiter: None,
            owner: None,
        };
        let error = stream
            .read(&mut [0u8; 8])
            .expect_err("a reset is not a clean end");
        assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset);
    }

    /// A stream write sends the caller's slice itself: no allocation or copy of the buffer
    /// the relay handed it, which one 8 KiB write used to pay before quiche copied it again.
    #[test]
    fn a_stream_write_copies_no_buffer_of_its_own() {
        let (mut client, _server) = lane_pair();
        client.conn.stream_send(0, b"", false).expect("opens");
        let mut stream = QuicStream {
            conn: std::sync::Arc::new(std::sync::Mutex::new(client.conn)),
            sock: std::sync::Arc::new(client.sock),
            id: 0,
            meter: crate::stats::Meter::default(),
            peer_fin: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            fin_sent: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            prefaced: std::sync::Arc::new(std::sync::Mutex::new(true)),
            activity: std::sync::Arc::new(Activity::new()),
            stop: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            stalled: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            blocking_send: false,
            flush_on_read: true,
            drained_wait: false,
            read_unflushed: 0,
            window_poll: crate::budgets::RELAY_POLL,
            waiter: None,
            owner: None,
        };
        let payload = [0x5au8; 8192];
        // Fill the window: shut-window attempts allocate nothing inside quiche.
        while stream.try_write(&payload).expect("fills") > 0 {}
        let ((), counts) = ferrox_core::alloc_count::measure(|| {
            for _ in 0..32 {
                assert_eq!(stream.try_write(&payload).expect("attempts"), 0);
            }
        });
        assert_eq!(
            (counts.allocs, counts.bytes),
            (0, 0),
            "a write copied the caller's buffer into its own: {counts:?}"
        );
    }

    /// An empty read inside a relay step parks the lane on the connection's datagram socket. The
    /// stream's own readiness is invisible to the kernel, so a lane parked on the clock re-reads it
    /// once a poll grain — a flow capped at `window / grain`; the socket wakes the lane with the
    /// batch that filled the stream.
    #[test]
    fn an_empty_relay_read_waits_on_the_lane_socket() {
        let (mut client, _server) = lane_pair();
        client.conn.stream_send(0, b"", false).expect("opens");
        let sock = std::sync::Arc::new(client.sock);
        let waited = crate::proxy::wait_key(&*sock);
        let mut stream = QuicStream {
            conn: std::sync::Arc::new(std::sync::Mutex::new(client.conn)),
            sock,
            id: 0,
            meter: crate::stats::Meter::default(),
            peer_fin: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            fin_sent: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            prefaced: std::sync::Arc::new(std::sync::Mutex::new(true)),
            activity: std::sync::Arc::new(Activity::new()),
            stop: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            stalled: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            blocking_send: false,
            flush_on_read: true,
            drained_wait: true,
            read_unflushed: 0,
            window_poll: crate::budgets::RELAY_POLL,
            waiter: None,
            owner: None,
        };
        let _step = crate::proxy::RelayStep::enter();
        let error = stream.read(&mut [0u8; 64]).expect_err("nothing arrived");
        assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
        assert_eq!(
            crate::proxy::take_wait_fd(),
            Some(waited),
            "the empty read left the lane on the clock instead of the socket"
        );
        assert!(
            crate::proxy::take_wait_drained(),
            "a stream read waited on socket readability instead of the driver drain"
        );
    }

    /// A write on a connection the peer closed returns at once; waiting `SEND_WAIT` for a
    /// stream that can never make progress is the stall, not the close.
    #[test]
    fn a_write_on_a_closed_connection_fails_before_the_send_wait() {
        let peer = UdpSocket::bind("127.0.0.1:0").expect("binds");
        let sock = bind_datagram("127.0.0.1:0").expect("binds");
        let local = sock.local_addr().expect("local");
        let mut scid = [0u8; SCID_LEN];
        getrandom::fill(&mut scid).expect("random");
        let cid = quiche::ConnectionId::from_ref(&scid);
        let mut config = quiche::Config::new(quiche::PROTOCOL_VERSION).expect("config");
        config.set_application_protos(&[ALPN]).expect("alpn");
        let mut conn = quiche::connect_with_buffer_factory::<crate::quic::BytesBufFactory>(
            Some("closed.test"),
            &cid,
            local,
            peer.local_addr().expect("peer"),
            &mut config,
        )
        .expect("connects");
        conn.close(false, 0, b"done").expect("closes");
        assert!(conn.is_closed(), "quiche marks a connection closed at once");
        let conn = std::sync::Arc::new(std::sync::Mutex::new(conn));
        let mut stream = QuicStream {
            conn,
            sock: std::sync::Arc::new(Datagram::plain(sock)),
            id: 0,
            meter: crate::stats::Meter::default(),
            peer_fin: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            fin_sent: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            prefaced: std::sync::Arc::new(std::sync::Mutex::new(true)),
            activity: std::sync::Arc::new(Activity::new()),
            stop: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            stalled: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            blocking_send: false,
            flush_on_read: true,
            drained_wait: false,
            read_unflushed: 0,
            window_poll: crate::budgets::RELAY_POLL,
            waiter: None,
            owner: None,
        };
        let started = Instant::now();
        let error = stream
            .write(b"x")
            .expect_err("a closed connection refuses the write");
        assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset);
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "the close is answered at once, not after SEND_WAIT"
        );
    }

    /// A peer's `CONNECTION_CLOSE` parks the connection in draining before the timer retires it;
    /// a write must not wait out `SEND_WAIT` for a stream the peer can no longer read.
    #[test]
    fn a_write_on_a_draining_connection_fails_before_the_send_wait() {
        let (mut client, mut server) = lane_pair();
        server.conn.close(false, 0, b"bye").expect("closes");
        for _ in 0..4 {
            pass(
                &mut server.conn,
                &server.sock,
                &mut client.conn,
                &client.sock,
                client.addr,
            );
            if client.conn.is_draining() {
                break;
            }
        }
        assert!(
            client.conn.is_draining(),
            "the peer close starts the draining timer"
        );
        assert!(
            !client.conn.is_closed(),
            "draining is not yet the closed state"
        );
        let mut stream = QuicStream {
            conn: std::sync::Arc::new(std::sync::Mutex::new(client.conn)),
            sock: std::sync::Arc::new(client.sock),
            id: 0,
            meter: crate::stats::Meter::default(),
            peer_fin: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            fin_sent: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            prefaced: std::sync::Arc::new(std::sync::Mutex::new(true)),
            activity: std::sync::Arc::new(Activity::new()),
            stop: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            stalled: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            blocking_send: false,
            flush_on_read: true,
            drained_wait: false,
            read_unflushed: 0,
            window_poll: crate::budgets::RELAY_POLL,
            waiter: None,
            owner: None,
        };
        let started = Instant::now();
        let error = stream
            .write(b"x")
            .expect_err("a draining connection refuses the write");
        assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset);
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "draining is answered at once, not after SEND_WAIT"
        );
    }

    /// The client side of a move is callable as part of the lane, not only by hand: it issues its
    /// spare IDs, migrates the connection it carries to the new local address, and the server reads
    /// the same stream on the new path.
    #[test]
    fn a_stream_migrates_its_connection_to_a_new_local() {
        let (client, mut server) = lane_pair();
        let conn = std::sync::Arc::new(std::sync::Mutex::new(client.conn));
        let stream = QuicStream {
            conn: std::sync::Arc::clone(&conn),
            sock: std::sync::Arc::new(client.sock),
            id: 0,
            meter: crate::stats::Meter::default(),
            peer_fin: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            fin_sent: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            prefaced: std::sync::Arc::new(std::sync::Mutex::new(true)),
            activity: std::sync::Arc::new(Activity::new()),
            stop: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            stalled: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            blocking_send: false,
            flush_on_read: true,
            drained_wait: false,
            read_unflushed: 0,
            window_poll: crate::budgets::RELAY_POLL,
            waiter: None,
            owner: None,
        };
        let moved = Datagram::plain(bind_datagram("127.0.0.1:0").expect("binds"));
        let moved_addr = moved.local_addr().expect("addr");
        stream.migrate_source(moved_addr).expect("migrates");
        let widths: Vec<_> = conn
            .lock()
            .expect("lock")
            .source_ids()
            .map(|id| id.len())
            .collect();
        assert!(
            widths.contains(&quiche::MAX_CONN_ID_LEN),
            "the migration's spare IDs must be router-width: {widths:?}"
        );
        let moved_sock = std::sync::Arc::new(moved);
        {
            let mut guard = conn.lock().expect("lock");
            guard.stream_send(0, b"after", false).expect("sends");
            flush_egress(&mut guard, &moved_sock);
        }
        let mut after = [0u8; 32];
        let mut got = 0;
        for _ in 0..64 {
            let mut guard = conn.lock().expect("lock");
            pass(
                &mut guard,
                &moved_sock,
                &mut server.conn,
                &server.sock,
                server.addr,
            );
            drop(guard);
            pass(
                &mut server.conn,
                &server.sock,
                &mut conn.lock().expect("lock"),
                &moved_sock,
                moved_addr,
            );
            match server.conn.stream_recv(0, &mut after) {
                Ok((n, _)) => {
                    got = n;
                    break;
                }
                Err(quiche::Error::Done) => {}
                Err(error) => panic!("reads after the move: {error:?}"),
            }
        }
        assert_eq!(&after[..got], b"after");
    }

    /// A route change moves a live client to a fresh socket on the source the
    /// kernel now picks, and the same stream still carries bytes after the move.
    #[test]
    fn a_network_change_moves_a_live_stream_to_a_new_socket() {
        let (mut client, mut server) = lane_pair();
        let before = client.sock.local_addr().expect("addr");
        client.conn.stream_send(0, b"before", false).expect("sends");
        let mut buf = [0u8; 32];
        let mut got = 0;
        for _ in 0..64 {
            pass(
                &mut client.conn,
                &client.sock,
                &mut server.conn,
                &server.sock,
                server.addr,
            );
            match server.conn.stream_recv(0, &mut buf) {
                Ok((n, _)) => {
                    got = n;
                    break;
                }
                Err(quiche::Error::Done) => {}
                Err(error) => panic!("reads before the move: {error:?}"),
            }
        }
        assert_eq!(&buf[..got], b"before");

        let (fresh, _) = datagram_to(server.addr).expect("binds");
        let moved = match move_socket(&mut client.conn, &client.sock, fresh) {
            Rebind::Moved(addr) => addr,
            Rebind::Same | Rebind::Retry => panic!("a fresh socket is a new source"),
            Rebind::Unsupported => panic!("a plain lane must be movable"),
            Rebind::Failed => panic!("the fresh socket did not swap"),
        };
        assert_ne!(moved, before, "the new source is a fresh socket");
        assert_eq!(client.sock.local_addr().expect("addr"), moved);
        client.conn.stream_send(0, b"after", false).expect("sends");

        let mut after = [0u8; 32];
        let mut got = 0;
        for _ in 0..64 {
            pass(
                &mut client.conn,
                &client.sock,
                &mut server.conn,
                &server.sock,
                server.addr,
            );
            pass(
                &mut server.conn,
                &server.sock,
                &mut client.conn,
                &client.sock,
                moved,
            );
            match server.conn.stream_recv(0, &mut after) {
                Ok((n, _)) => {
                    got = n;
                    break;
                }
                Err(quiche::Error::Done) => {}
                Err(error) => panic!("reads after the move: {error:?}"),
            }
        }
        assert_eq!(&after[..got], b"after");
    }

    /// A move that cannot swap the socket ends the connection instead of leaving
    /// it writing into a path the caller no longer owns: the carrier then dials
    /// afresh rather than waiting for a timeout.
    #[test]
    fn a_rebind_that_cannot_swap_the_socket_closes_instead_of_hanging() {
        let (mut client, _server) = lane_pair();
        let poisoned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = client.sock.rebound.lock().expect("lock");
            panic!("poison the rebound lock");
        }));
        assert!(poisoned.is_err());
        let fresh = UdpSocket::bind("127.0.0.1:0").expect("binds");
        let started = std::time::Instant::now();
        assert!(matches!(
            move_socket(&mut client.conn, &client.sock, fresh),
            Rebind::Failed
        ));
        assert!(
            started.elapsed() < std::time::Duration::from_secs(1),
            "a failed move must not wait on the old path"
        );
        assert!(
            client.conn.close(false, 0, b"again").is_err(),
            "the failed move already closed the lane"
        );
    }

    /// The route generation is the pump's rebind trigger: a bump is taken once by whichever pump
    /// sees it, and the pumps that follow a parked one do not probe a route that has not moved again.
    #[test]
    fn a_route_generation_is_followed_once_per_change() {
        let net = std::sync::atomic::AtomicU64::new(7);
        assert!(!route_changed(&net, 7), "the same generation is no move");
        assert!(route_changed(&net, 8), "a bump is taken once");
        assert!(!route_changed(&net, 8), "a second pump does not re-probe");
    }

    /// A pump that cannot read the lane's generation is one that cannot rebind: the turn ends so
    /// the next lease redials instead of the lane carrying a path nobody follows.
    #[test]
    fn a_rebind_that_cannot_lock_the_connection_ends_the_turn() {
        let (client, _server) = lane_pair();
        let shared = std::sync::Arc::new(std::sync::Mutex::new(client.conn));
        let poisoned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = shared.lock().expect("lock");
            panic!("poison the connection lock");
        }));
        assert!(poisoned.is_err());
        let mut local = client.addr;
        assert!(
            !rebind_if_moved(
                &shared,
                &client.sock,
                SocketAddr::from(([127, 0, 0, 1], 9)),
                &std::sync::atomic::AtomicU64::new(0),
                &mut local,
            ),
            "an unreadable connection cannot move"
        );
    }

    /// A route change that still picks the source this lane already holds must not churn the
    /// socket: the probe answers `Same` and the connection keeps the descriptor it dialled.
    #[test]
    fn a_route_change_that_keeps_the_source_leaves_the_socket_alone() {
        let (mut client, server) = lane_pair();
        let before = client.sock.local_addr().expect("addr");
        assert!(matches!(
            rebind_path(&mut client.conn, &client.sock, server.addr),
            Rebind::Same
        ));
        assert_eq!(client.sock.local_addr().expect("addr"), before);
    }

    /// A wildcard lane already sends from whatever the kernel picks: the poll records that
    /// source instead of migrating the connection on its first tick.
    #[test]
    fn a_wildcard_lane_records_the_kernel_source_without_migrating() {
        let (mut client, server) = lane_pair();
        let wildcard = Datagram::plain(bind_datagram("0.0.0.0:0").expect("binds"));
        let before = wildcard.local_addr().expect("addr");
        assert!(
            before.ip().is_unspecified(),
            "the lane starts on the wildcard"
        );
        assert!(matches!(
            rebind_path(&mut client.conn, &wildcard, server.addr),
            Rebind::Same
        ));
        assert_eq!(
            wildcard.local_addr().expect("addr"),
            before,
            "an unchanged route keeps the descriptor"
        );
        let recorded = wildcard.source.lock().expect("lock");
        assert!(
            recorded.is_some_and(|source| !source.ip().is_unspecified()),
            "the source the kernel picks is recorded for the next poll"
        );
    }

    /// A dial binds the source the kernel picks for the edge, not the wildcard, so a later
    /// route event can tell an unchanged path from a moved one.
    #[test]
    fn a_dial_binds_the_source_the_kernel_picks() {
        let server = UdpSocket::bind("127.0.0.1:0").expect("binds");
        let (sock, local) = datagram_to(server.local_addr().expect("addr")).expect("binds");
        assert!(!local.ip().is_unspecified(), "the dial source is concrete");
        assert_eq!(sock.local_addr().expect("addr"), local);
    }

    /// A first dial leaves a session the store keeps: the second dial to the same edge offers it,
    /// opens the h3 opening with 0-RTT, and the server reads those bytes of the same stream id.
    #[test]
    fn a_second_dial_to_an_edge_leaves_with_early_data() {
        let identity = minted_identity();
        let server_sock = Datagram::plain(bind_datagram("127.0.0.1:0").expect("binds"));
        let server_addr = server_sock.local_addr().expect("addr");
        let mut server_config = serve_config(&identity).expect("serves");
        let server = std::thread::spawn(move || {
            let server_once = |server_sock: &Datagram, server_config: &mut quiche::Config| {
                let mut conn = server_accept(
                    server_sock,
                    server_sock.local_addr().expect("addr"),
                    server_config,
                );
                let resumed = conn.is_resumed();
                let mut opened = Vec::new();
                let mut chunk = [0u8; 1024];
                for _ in 0..40 {
                    let mut buf = [0u8; MAX_DATAGRAM];
                    if let Some((n, from)) = server_poll(server_sock, &mut buf) {
                        let info = quiche::RecvInfo {
                            from,
                            to: server_sock.local_addr().expect("addr"),
                        };
                        let _ = conn.recv(&mut buf[..n], info);
                    }
                    server_idle(&mut conn, server_sock, &mut [0u8; MAX_DATAGRAM]);
                    while let Ok((n, _)) = conn.stream_recv(2, &mut chunk) {
                        opened.extend_from_slice(&chunk[..n]);
                    }
                    if !opened.is_empty() {
                        break;
                    }
                }
                (resumed, opened)
            };
            let first = server_once(&server_sock, &mut server_config);
            let second = server_once(&server_sock, &mut server_config);
            (first, second)
        });
        let key = QuicServer {
            address: std::sync::Arc::from("127.0.0.1"),
            port: server_addr.port(),
            host: std::sync::Arc::from("quic.test"),
            upstream: None,
            roots: None,
            ech_config_list: None,
            default_cc: None,
            interface: None,
        };
        let roots = identity.certs[0].cert_chain.clone();
        let client_one = Datagram::plain(bind_datagram("127.0.0.1:0").expect("binds"));
        let local_one = client_one.local_addr().expect("addr");
        let (client_one_conn, early_one) = handshake_within(
            &client_one,
            server_addr,
            local_one,
            "quic.test",
            &roots,
            None,
            None,
            Duration::from_secs(5),
            Some(&key),
        )
        .expect("first handshakes");
        assert!(!early_one, "the first dial has no session to offer");
        drop(client_one_conn);
        let client_two = Datagram::plain(bind_datagram("127.0.0.1:0").expect("binds"));
        let local_two = client_two.local_addr().expect("addr");
        let (client_two_conn, early_two) = handshake_within(
            &client_two,
            server_addr,
            local_two,
            "quic.test",
            &roots,
            None,
            None,
            Duration::from_secs(5),
            Some(&key),
        )
        .expect("second handshakes");
        assert!(early_two, "the second dial left with 0-RTT");
        assert!(client_two_conn.is_resumed(), "the second dial resumed");
        let (first, second) = server.join().expect("joins");
        assert!(!first.0, "the first peer did not resume");
        assert!(second.0, "the server saw the resumption");
        let want = crate::foxy::H3::h3_opening()[0].1;
        assert_eq!(
            second.1.as_slice(),
            want,
            "the early bytes are the opening itself"
        );
    }

    /// The production dial hands the offer to the connection before its first packet, not only the
    /// test helper: a config that names ECH is what makes both ends report acceptance.
    #[test]
    fn a_client_dial_offers_the_configured_ech_list() {
        let identity = ech_identity();
        let server_sock = Datagram::plain(bind_datagram("127.0.0.1:0").expect("binds"));
        let server_addr = server_sock.local_addr().expect("addr");
        let mut server_config = serve_config(&identity).expect("serves");
        let server = std::thread::spawn(move || {
            let mut conn = server_accept(&server_sock, server_addr, &mut server_config);
            conn.as_mut().ech_accepted()
        });
        let client_sock = Datagram::plain(bind_datagram("127.0.0.1:0").expect("binds"));
        let local = client_sock.local_addr().expect("addr");
        let list = ech_client_list();
        let (mut client, _early) = handshake_within(
            &client_sock,
            server_addr,
            local,
            "quic.test",
            &identity.certs[0].cert_chain,
            Some(&list),
            None,
            Duration::from_secs(5),
            None,
        )
        .expect("handshakes");
        assert!(
            client.as_mut().ech_accepted(),
            "the dial offered and the server accepted"
        );
        assert!(server.join().expect("joins"), "the server opened it");
    }

    /// A sweep hands the socket every datagram quiche offered rather than one batch of slots, and the peer reads the same bytes in the same order: the connection is asked, right after the call, whether it still has a packet ready.
    #[test]
    fn an_egress_sweep_drains_its_whole_queue() {
        let (mut client, mut server) = lane_pair();
        let pattern: Vec<u8> = (0..64 * 1024).map(|i| (i % 251) as u8).collect();
        let wrote = server.conn.stream_send(1, &pattern, false).expect("writes");
        assert!(
            wrote >= 4 * MAX_DATAGRAM,
            "the write queued a frame several batches wide, saw {wrote}"
        );
        flush_egress(&mut server.conn, &server.sock);
        let mut left = [0u8; MAX_DATAGRAM];
        assert!(
            server.conn.send(&mut left).is_err(),
            "the sweep took every datagram quiche was ready to hand over"
        );
        let _ = client
            .sock
            .set_read_timeout(Some(Duration::from_millis(20)));
        let mut got = 0usize;
        for (mut bytes, peer) in drain_packets(&client.sock) {
            got += 1;
            let info = quiche::RecvInfo {
                from: peer,
                to: client.addr,
            };
            let _ = client.conn.recv(&mut bytes, info);
        }
        assert!(
            got >= 2,
            "one sweep moved a burst rather than a single datagram, saw {got}"
        );
        let mut buf = vec![0u8; wrote + 1];
        let (read, _) = client.conn.stream_recv(1, &mut buf).expect("reads");
        assert!(
            read > 0,
            "the burst carried stream bytes the peer could read"
        );
        assert_eq!(
            buf[..read],
            pattern[..read],
            "the batch delivered the frame in order, whole"
        );
    }

    /// A finishing send puts the FIN on the wire after the last byte, not just the bytes: the peer reads the payload and the end in the same recv.
    #[test]
    fn a_finishing_send_marks_the_peer_stream_finished() {
        let (mut client, mut server) = lane_pair();
        let deadline = Instant::now() + Duration::from_secs(1);
        assert!(stream_send_all(
            &mut server.conn,
            &server.sock,
            1,
            b"fin",
            true,
            deadline
        ));
        let mut buf = [0u8; 8];
        let mut seen = None;
        for _ in 0..32 {
            pass(
                &mut server.conn,
                &server.sock,
                &mut client.conn,
                &client.sock,
                client.addr,
            );
            match client.conn.stream_recv(1, &mut buf) {
                Ok((n, fin)) => {
                    seen = Some((n, fin));
                    if fin {
                        break;
                    }
                }
                Err(quiche::Error::Done) => {}
                Err(error) => panic!("reads the finishing stream: {error:?}"),
            }
        }
        assert_eq!(seen, Some((3, true)), "the last byte and the FIN arrived");
    }

    /// A waiter beside a pump must leave the pump's datagram on the socket: the queue is the witness, since a waiter that read it would empty the queue before the pump saw it.
    #[test]
    fn a_parked_receive_leaves_the_socket_to_its_pump() {
        let (sock, local, conn) = deaf_lane();
        sock.send_to(&[0xc0, 0x00, 0x00, 0x01, 7], local)
            .expect("queues");
        let shared = Mutex::new(conn);
        let deadline = Instant::now() + Duration::from_millis(20);
        assert!(stream_recv_exact_parked(&shared, 0, 2, deadline).is_none());
        let mut buf = [0u8; 64];
        assert!(
            sock.recv_from(&mut buf).is_ok(),
            "the parked waiter read the pump's datagram"
        );
    }

    /// One visit to the socket absorbs the whole burst waiting on it, and the witness is the queue itself: one armed wait and a fourth read that must find nothing says whether three datagrams were taken in one visit or one at a time.
    #[test]
    fn one_pump_absorbs_the_whole_datagram_burst_on_the_socket() {
        let (sock, local, mut conn) = deaf_lane();
        for salt in 0..3u8 {
            sock.send_to(&[0xc0, 0x00, 0x00, 0x01, salt], local)
                .expect("queues");
        }
        // Loopback delivery is asynchronous, so let the burst land before the pump arms its floor.
        std::thread::sleep(Duration::from_millis(100));
        // The first wait is long enough for the burst; the one-millisecond tail expires once the queue is dry: the read after it is the first nothing arrived on, which is only true if the three before it were taken in the same visit.
        assert!(pump_once(
            &mut conn,
            &sock,
            local,
            Duration::from_millis(100)
        ));
        assert!(
            sock.recv_from(&mut [0u8; 64]).is_err(),
            "the queue was drained"
        );
    }

    /// Absorbing the burst must not cost the caller the wait it armed: `stream_recv_exact` hands this function its whole remaining budget, so the drain is bounded by the queue, not by the budget.
    #[test]
    fn a_pump_that_absorbs_its_burst_does_not_hold_the_wait_it_armed() {
        let (sock, local, mut conn) = deaf_lane();
        for salt in 0..3u8 {
            sock.send_to(&[0xc0, 0x00, 0x00, 0x01, salt], local)
                .expect("queues");
        }
        // Loopback delivery is asynchronous, so let the burst land before the pump arms its floor.
        std::thread::sleep(Duration::from_millis(100));
        let started = Instant::now();
        assert!(pump_once(&mut conn, &sock, local, Duration::from_secs(1)));
        assert!(
            started.elapsed() < Duration::from_millis(250),
            "the visit ended with the queue, not with the arm"
        );
    }

    /// The record of the armed wait belongs to the file description, not the handle: `SO_RCVTIMEO` is shared by a socket and every clone of it, so a clone that kept its own record would arm nothing.
    #[test]
    fn a_clone_carries_the_socket_it_was_cloned_from_one_arm_record() {
        let sock = Datagram::plain(bind_datagram("127.0.0.1:0").expect("binds"));
        let clone = sock.try_clone().expect("clones");
        assert!(
            Arc::ptr_eq(&sock.armed, &clone.armed),
            "the second handle kept a record of a wait the socket does not carry"
        );
    }

    /// Two handles over one lane socket, each polling on its own budget — the shape of a pooled `pump` beside a flow's `pump_once`, or a hysteria reader beside its TCP pump. The read that asks for the long wait has to get it even though the other handle armed the socket short in between; a per-handle record skips that arm and the reader returns in the other's milliseconds.
    #[test]
    fn a_wait_undone_by_another_handle_is_armed_again_before_the_read() {
        let sock = Datagram::plain(bind_datagram("127.0.0.1:0").expect("binds"));
        assert!(sock.refresh_read_timeout(Duration::from_millis(400)));
        let other = sock.try_clone().expect("clones");
        assert!(other.refresh_read_timeout(Duration::from_millis(4)));
        assert!(sock.refresh_read_timeout(Duration::from_millis(400)));
        let started = Instant::now();
        let quiet = sock.recv_from(&mut [0u8; MAX_DATAGRAM]);
        let waited = started.elapsed();
        assert!(quiet.is_err(), "an empty socket does not answer");
        assert!(
            waited >= Duration::from_millis(100),
            "the read waited {waited:?}, not the arm it asked for"
        );
    }

    /// The routing key is a window into the packet the kernel wrote: its base is the DCID inside the caller's buffer, so the lookup costs no copy of its own.
    #[test]
    fn a_route_key_is_a_window_into_the_packet() {
        let mut short = [0u8; 64];
        short[0] = 0x40;
        short[1..=quiche::MAX_CONN_ID_LEN].fill(7);
        let key = packet_key(&short).expect("a short header names its DCID");
        assert_eq!(key, &short[1..=quiche::MAX_CONN_ID_LEN]);
        assert_eq!(
            key.as_ptr(),
            short[1..].as_ptr(),
            "the key was copied out of the packet"
        );

        let mut long = [0u8; 64];
        long[0] = 0xc0;
        long[1..5].copy_from_slice(&1u32.to_be_bytes());
        long[5] = 8;
        long[6..14].fill(9);
        let key = packet_key(&long).expect("a long header names its DCID length");
        assert_eq!(key, &long[6..14]);
        assert_eq!(
            key.as_ptr(),
            long[6..].as_ptr(),
            "the key was copied out of the packet"
        );
    }

    /// The header the route used to build allocated its DCID out of the packet on every datagram; the key borrows it, so the established lane's lookup allocates nothing. The two halves are measured side by side, so the removed allocation is the witness rather than a reading of the code.
    #[test]
    fn the_route_key_replaces_the_allocating_header_parse() {
        let mut packet = [0u8; 64];
        packet[0] = 0x40;
        packet[1..=quiche::MAX_CONN_ID_LEN].fill(7);
        let (header, parsed) = ferrox_core::alloc_count::measure(|| {
            let mut copy = packet;
            quiche::Header::from_slice(&mut copy, quiche::MAX_CONN_ID_LEN).ok()
        });
        assert!(header.is_some(), "the header parses");
        assert!(
            parsed.allocs > 0,
            "the parse this replaces copied the DCID out of the packet"
        );
        let (key, routed) = ferrox_core::alloc_count::measure(|| packet_key(&packet));
        assert!(key.is_some(), "the key reads");
        assert_eq!(
            routed.allocs, 0,
            "the routing key copied the DCID out of the packet"
        );
    }

    fn test_dial(port: u16) -> QuicDial {
        QuicDial {
            id: [0u8; 16],
            host: std::sync::Arc::from("localhost"),
            address: std::sync::Arc::from("127.0.0.1"),
            port,
            upstream: None,
            roots: None,
            ech_config_list: None,
            default_cc: None,
            quic_v2: false,
            interface: None,
        }
    }

    fn test_key(dial: &QuicDial) -> Arc<PoolKey> {
        Arc::new(PoolKey {
            server: QuicServer::of(dial),
            source: None,
            options: None,
        })
    }

    fn test_pooled(dial: &QuicDial, next_id: u64) -> PooledConn {
        let (sock, peer, conn) = deaf_lane();
        let local = sock.local_addr().expect("addr");
        PooledConn {
            conn: Arc::new(Mutex::new(conn)),
            table: Arc::new(Mutex::new(PooledState {
                sessions: HashMap::new(),
                opening: HashSet::new(),
                upload_done: HashSet::new(),
                reply_done: HashSet::new(),
                next_id,
                pump: 0,
                next_pump: 0,
                parked: None,
                net: Arc::default(),
                local,
            })),
            sock: Arc::new(sock),
            peer,
            key: test_key(dial),
        }
    }

    fn tcp_up() -> Arc<Connection> {
        let listener = crate::conn::test_bind("127.0.0.1:0").expect("binds");
        let addr = listener.local_addr().expect("addr");
        let client = Connection::connect(addr).expect("connects");
        let (server, _) = listener.accept().expect("accepts");
        drop(client);
        Arc::new(server)
    }

    fn tcp_pair() -> (Connection, Connection) {
        let listener = crate::conn::test_bind("127.0.0.1:0").expect("binds");
        let addr = listener.local_addr().expect("addr");
        let client = Connection::connect(addr).expect("connects");
        let (server, _) = listener.accept().expect("accepts");
        (client, server)
    }

    fn saturate_sessions(dial: &QuicDial) -> bool {
        let Some(lane) = peek(dial) else {
            return false;
        };
        let Ok(mut table) = lane.table.lock() else {
            return false;
        };
        let up = tcp_up();
        table.sessions.clear();
        table.opening.clear();
        for slot in 0..MAX_STREAMS {
            table.sessions.insert(slot * 4, Arc::clone(&up));
        }
        true
    }

    /// Two lookups that both pass the pool's lifetime check must still leave one flow without an
    /// id, because the cap is checked under the lock that advances `next_id`.
    #[test]
    fn a_lane_lends_no_more_than_its_lifetime_grant_under_concurrency() {
        let dial = test_dial(1);
        let pooled = test_pooled(&dial, 4 * (MAX_FLOWS_ON_LANE - 1));
        let table = Arc::clone(&pooled.table);
        let barrier = Arc::new(std::sync::Barrier::new(3));
        let mut workers = Vec::new();
        for _ in 0..2 {
            let pooled = pooled.clone();
            let barrier = Arc::clone(&barrier);
            workers.push(std::thread::spawn(move || {
                barrier.wait();
                let id = lend(&pooled, None, false);
                barrier.wait();
                id
            }));
        }
        barrier.wait();
        barrier.wait();
        let ids: Vec<Option<u64>> = workers
            .into_iter()
            .map(|worker| worker.join().expect("joins"))
            .collect();
        assert_eq!(
            ids.iter().filter(|id| id.is_some()).count(),
            1,
            "the cap admits one id, not two"
        );
        assert_eq!(
            table.lock().expect("table").next_id,
            4 * MAX_FLOWS_ON_LANE,
            "the second lease did not advance past the cap"
        );
    }

    /// A pump may only clear the state it was started for: an older generation that exits after a
    /// newer lease has armed the lane must leave the newer pump's sessions alone.
    #[test]
    fn a_pump_clears_only_the_generation_it_owns() {
        let up = tcp_up();
        let table = Arc::new(Mutex::new(PooledState {
            sessions: HashMap::from([(0, Arc::clone(&up))]),
            opening: HashSet::new(),
            upload_done: HashSet::new(),
            reply_done: HashSet::new(),
            next_id: 4,
            pump: 2,
            next_pump: 2,
            parked: None,
            net: Arc::default(),
            local: "127.0.0.1:9".parse().expect("addr"),
        }));
        {
            let _exit = PumpExit {
                table: &table,
                generation: 1,
                armed: true,
            };
        }
        {
            let state = table.lock().expect("table");
            assert_eq!(state.pump, 2, "the newer pump still owns the lane");
            assert!(state.sessions.contains_key(&0), "its session was not ended");
            assert!(state.parked.is_none(), "the newer pump was not parked");
        }
        {
            let _exit = PumpExit {
                table: &table,
                generation: 2,
                armed: true,
            };
        }
        let state = table.lock().expect("table");
        assert_eq!(state.pump, 0, "the owner handed the lane back");
        assert!(state.sessions.is_empty(), "its own sessions were ended");
        assert!(
            state.parked.is_some(),
            "the lane is parked for the next lease"
        );
    }

    /// A rejected arm must not be recorded, or a later refresh with the same duration would skip
    /// the syscall and report a wait the socket does not carry.
    #[test]
    fn a_refused_read_timeout_is_not_cached() {
        let sock = Datagram::plain(bind_datagram("127.0.0.1:0").expect("binds"));
        assert!(
            sock.set_read_timeout(Some(Duration::ZERO)).is_err(),
            "std refuses a zero timeout"
        );
        assert!(
            !sock.refresh_read_timeout(Duration::ZERO),
            "the refused duration was not recorded"
        );
    }

    /// The new socket must carry the wait the old one carried: a rebind that loses the arm leaves
    /// a reader blocking past its budget.
    #[cfg(unix)]
    #[test]
    fn a_rebound_socket_carries_the_armed_wait() {
        use std::os::fd::AsRawFd as _;
        let lane = Datagram::plain(bind_datagram("127.0.0.1:0").expect("binds"));
        lane.set_read_timeout(Some(Duration::from_millis(37)))
            .expect("arms");
        let next = bind_datagram("127.0.0.1:0").expect("binds");
        let probe = next.try_clone().expect("clones");
        lane.rebind(next).expect("rebinds");
        let mut wait = libc::timeval {
            tv_sec: 0,
            tv_usec: 0,
        };
        let mut len = std::mem::size_of::<libc::timeval>() as libc::socklen_t;
        // SAFETY: the descriptor is the probe's, and the option writes one timeval into `wait`.
        let result = unsafe {
            libc::getsockopt(
                probe.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&raw mut wait).cast(),
                &raw mut len,
            )
        };
        assert_eq!(result, 0, "the new socket answers its timeout");
        assert_eq!(wait.tv_sec, 0);
        assert_eq!(wait.tv_usec, 37_000, "the 37ms arm moved with the socket");
    }

    /// A rebind must hold the armed lock until the new socket is published: a timeout armed mid-move lands on the new socket.
    #[cfg(unix)]
    #[test]
    fn a_rebind_holds_the_arm_until_the_move_is_published() {
        use std::os::fd::AsRawFd as _;
        let lane = Arc::new(Datagram::plain(
            bind_datagram("127.0.0.1:0").expect("binds"),
        ));
        lane.set_read_timeout(Some(Duration::from_millis(37)))
            .expect("arms");
        let next = bind_datagram("127.0.0.1:0").expect("binds");
        let probe = next.try_clone().expect("clones");
        let pause = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
        let rebind = {
            let lane = Arc::clone(&lane);
            let pause = Arc::clone(&pause);
            std::thread::spawn(move || {
                REBIND_PAUSE.with(|slot| *slot.borrow_mut() = Some(pause));
                let result = lane.rebind(next);
                REBIND_PAUSE.with(|slot| *slot.borrow_mut() = None);
                result
            })
        };
        let (lock, cvar) = &*pause;
        let mut paused = lock.lock().expect("pause");
        while !*paused {
            paused = cvar.wait(paused).expect("pause");
        }
        drop(paused);
        let (armed_tx, armed_rx) = std::sync::mpsc::channel();
        let arm = {
            let lane = Arc::clone(&lane);
            std::thread::spawn(move || {
                let result = lane.set_read_timeout(Some(Duration::from_millis(99)));
                let _ = armed_tx.send(());
                result
            })
        };
        // The fixed code holds the arm here, so this wait times out; the old code finishes it during the pause.
        let _ = armed_rx.recv_timeout(Duration::from_secs(1));
        let (lock, cvar) = &*pause;
        *lock.lock().expect("pause") = false;
        cvar.notify_all();
        rebind.join().expect("rebind joins").expect("rebinds");
        arm.join().expect("arm joins").expect("arms");
        let mut wait = libc::timeval {
            tv_sec: 0,
            tv_usec: 0,
        };
        let mut len = std::mem::size_of::<libc::timeval>() as libc::socklen_t;
        // SAFETY: the descriptor is the probe's, and the option writes one timeval into `wait`.
        let result = unsafe {
            libc::getsockopt(
                probe.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&raw mut wait).cast(),
                &raw mut len,
            )
        };
        assert_eq!(result, 0, "the new socket answers its timeout");
        assert_eq!(wait.tv_sec, 0);
        assert_eq!(
            wait.tv_usec, 99_000,
            "the arm made during the move landed on the old socket"
        );
    }

    /// A v2 bait and the handshake after it spend one dial budget: a path that ignores the bait
    /// must not add its own 600ms wait on top of the caller's budget.
    #[test]
    fn a_v2_bait_spends_the_shared_dial_budget() {
        let sink = std::net::UdpSocket::bind("127.0.0.1:0").expect("binds");
        let mut dial = test_dial(sink.local_addr().expect("addr").port());
        dial.quic_v2 = true;
        let started = Instant::now();
        assert!(build_pooled_within(&dial, Duration::from_millis(50)).is_none());
        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_millis(45),
            "the dial did not wait out its budget: {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_millis(300),
            "the bait waited past the shared budget: {elapsed:?}"
        );
    }

    /// A second resolved peer must not get a fresh handshake budget: one dial has one deadline.
    #[test]
    fn a_second_peer_does_not_get_a_fresh_handshake_budget() {
        let sinks: Vec<std::net::UdpSocket> = (0..8)
            .map(|_| std::net::UdpSocket::bind("127.0.0.1:0").expect("binds"))
            .collect();
        let peers = sinks
            .iter()
            .map(|sink| sink.local_addr().expect("addr"))
            .collect();
        let mut dial = test_dial(0);
        dial.quic_v2 = true;
        let started = Instant::now();
        assert!(
            build_pooled_peers_within(&dial, Duration::from_millis(50), peers, None, None)
                .is_none()
        );
        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_millis(45),
            "the dial did not wait out its budget: {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_millis(300),
            "a second peer got a fresh handshake budget: {elapsed:?}"
        );
    }

    /// A failed opening must reset its stream before the id is handed back: the lane keeps
    /// carrying other flows, and an unreset stream would keep charging the account.
    #[test]
    fn a_failed_opening_stops_its_stream() {
        let identity = minted_identity();
        let server = Datagram::plain(bind_datagram("127.0.0.1:0").expect("binds"));
        let port = server.local_addr().expect("addr").port();
        let server_identity = identity.clone();
        let (replied_tx, replied_rx) = std::sync::mpsc::channel();
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        let edge = std::thread::spawn(move || {
            let local = server.local_addr().expect("addr");
            let mut config = serve_config(&server_identity).expect("serves");
            let mut conn = server_accept(&server, local, &mut config);
            let mut buf = [0u8; MAX_DATAGRAM];
            let mut out = [0u8; MAX_DATAGRAM];
            let started = Instant::now();
            while started.elapsed() < Duration::from_secs(5) {
                if conn.stream_readable(0) {
                    let _ = conn.stream_recv(0, &mut buf);
                    let _ = conn.stream_send(0, b"no", false);
                    flush_egress(&mut conn, &server);
                    let _ = replied_tx.send(());
                    let _ = done_rx.recv_timeout(Duration::from_secs(5));
                    return;
                }
                if let Some((n, from)) = server_poll(&server, &mut buf) {
                    let info = quiche::RecvInfo { from, to: local };
                    let _ = conn.recv(&mut buf[..n], info);
                }
                conn.on_timeout();
                while let Ok((written, info)) = conn.send(&mut out) {
                    let _ = server.send_to(&out[..written], info.to);
                }
            }
        });
        let mut dial = test_dial(port);
        dial.host = std::sync::Arc::from("quic.test");
        dial.roots = Some(std::sync::Arc::from(identity.certs[0].cert_chain.clone()));
        let (client, peer) = tcp_pair();
        drop(peer);
        dial_pooled_with(&client, &dial, b"opening", true);
        replied_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("the edge replied");
        let lane = peek(&dial).expect("the lane stays pooled");
        let mut conn = lane.conn.lock().expect("conn");
        assert!(
            conn.stream_send(0, b"x", false).is_err(),
            "the failed opening left its stream open"
        );
        drop(conn);
        drop(client);
        let _ = done_tx.send(());
        edge.join().expect("the edge joins");
    }

    /// A freshly dialled lane must not replace one a concurrent lookup already published: the
    /// lookup's lane is live and still has credit, so the late dial is closed instead.
    #[test]
    fn installing_a_lane_keeps_the_live_one_already_in_the_pool() {
        let dial = test_dial(2);
        let first = test_pooled(&dial, 0);
        let second = test_pooled(&dial, 0);
        let key = first.key.as_ref().clone();
        pool()
            .inner
            .lock()
            .expect("pool")
            .insert(key.clone(), first.clone());
        let installed = install_lane(second);
        assert!(
            Arc::ptr_eq(&installed.conn, &first.conn),
            "the live lane was kept"
        );
        pool().inner.lock().expect("pool").remove(&key);
    }

    /// A lane that has spent its lifetime grant cannot be ridden, so the fresh dial replaces it.
    #[test]
    fn installing_a_lane_replaces_a_spent_one() {
        let dial = test_dial(3);
        let spent = test_pooled(&dial, 4 * MAX_FLOWS_ON_LANE);
        let key = spent.key.as_ref().clone();
        pool()
            .inner
            .lock()
            .expect("pool")
            .insert(key.clone(), spent);
        let fresh = test_pooled(&dial, 0);
        let installed = install_lane(fresh.clone());
        assert!(
            Arc::ptr_eq(&installed.conn, &fresh.conn),
            "a spent lane is replaced by the fresh dial"
        );
        pool().inner.lock().expect("pool").remove(&key);
    }

    /// A lane the edge has already closed cannot be ridden, so the fresh dial replaces it.
    #[test]
    fn installing_a_lane_replaces_a_closed_one() {
        let dial = test_dial(4);
        let closed = test_pooled(&dial, 0);
        closed
            .conn
            .lock()
            .expect("conn")
            .close(false, 0, b"gone")
            .expect("closes");
        let key = closed.key.as_ref().clone();
        pool()
            .inner
            .lock()
            .expect("pool")
            .insert(key.clone(), closed);
        let fresh = test_pooled(&dial, 0);
        let installed = install_lane(fresh.clone());
        assert!(
            Arc::ptr_eq(&installed.conn, &fresh.conn),
            "a closed lane is replaced by the fresh dial"
        );
        pool().inner.lock().expect("pool").remove(&key);
    }

    /// A peer close leaves quiche draining before it is closed: that lane has no readable stream
    /// left, so a fresh dial must replace it.
    #[test]
    fn installing_a_lane_replaces_a_draining_one() {
        let (mut client, mut server) = lane_pair();
        server.conn.close(false, 0, b"bye").expect("closes");
        for _ in 0..4 {
            pass(
                &mut server.conn,
                &server.sock,
                &mut client.conn,
                &client.sock,
                client.addr,
            );
            if client.conn.is_draining() {
                break;
            }
        }
        assert!(
            client.conn.is_draining() && !client.conn.is_closed(),
            "the peer close starts draining, not closing"
        );
        let dial = test_dial(5);
        let draining = test_pooled(&dial, 0);
        *draining.conn.lock().expect("conn") = client.conn;
        let key = draining.key.as_ref().clone();
        pool()
            .inner
            .lock()
            .expect("pool")
            .insert(key.clone(), draining);
        let fresh = test_pooled(&dial, 0);
        let installed = install_lane(fresh.clone());
        assert!(
            Arc::ptr_eq(&installed.conn, &fresh.conn),
            "a draining lane is replaced by the fresh dial"
        );
        pool().inner.lock().expect("pool").remove(&key);
    }

    /// A poisoned connection lock cannot send the preface, so every call must report failure;
    /// claiming it succeeded would leave later streams waiting on SETTINGS that never left.
    #[test]
    fn a_poisoned_connection_never_reports_a_sent_preface() {
        let (sock, _peer, conn) = deaf_lane();
        let conn = std::sync::Arc::new(std::sync::Mutex::new(conn));
        let poison = std::sync::Arc::clone(&conn);
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _held = poison.lock().expect("conn");
            panic!("poison the connection lock");
        }));
        let stream = QuicStream {
            conn,
            sock: std::sync::Arc::new(sock),
            id: 0,
            meter: crate::stats::Meter::default(),
            peer_fin: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            fin_sent: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            prefaced: std::sync::Arc::new(std::sync::Mutex::new(false)),
            activity: std::sync::Arc::new(Activity::new()),
            stop: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            stalled: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            blocking_send: false,
            flush_on_read: true,
            drained_wait: false,
            read_unflushed: 0,
            window_poll: crate::budgets::RELAY_POLL,
            waiter: None,
            owner: None,
        };
        assert!(!stream.preface_h3(), "the first call found no lock");
        assert!(
            !stream.preface_h3(),
            "a failed preface was remembered as sent"
        );
    }

    /// A lane whose stream table is full cannot lend, so the lease must build a second lane instead
    /// of refusing the flow the way the pool's stale credit judgement would.
    #[test]
    fn a_full_lane_is_replaced_by_a_fresh_dial() {
        let identity = minted_identity();
        let server = Datagram::plain(bind_datagram("127.0.0.1:0").expect("binds"));
        let port = server.local_addr().expect("addr").port();
        let server_identity = identity.clone();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let (second_tx, second_rx) = std::sync::mpsc::channel();
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        let edge = std::thread::spawn(move || {
            let local = server.local_addr().expect("addr");
            let mut config = serve_config(&server_identity).expect("serves");
            let _first = server_accept(&server, local, &mut config);
            let _ = ready_tx.send(());
            let _second = server_accept(&server, local, &mut config);
            let _ = second_tx.send(());
            let _ = done_rx.recv_timeout(Duration::from_secs(10));
        });
        let mut dial = test_dial(port);
        dial.host = std::sync::Arc::from("quic.test");
        dial.roots = Some(std::sync::Arc::from(identity.certs[0].cert_chain.clone()));
        let first = pooled_stream_within(&dial, Duration::from_secs(10)).expect("the first lease");
        ready_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("the first handshake");
        assert!(saturate_sessions(&dial), "the lane holds every stream");
        let second =
            pooled_stream_within(&dial, Duration::from_secs(10)).expect("a fresh lane leases");
        second_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("the second handshake");
        assert!(
            !Arc::ptr_eq(&first.conn, &second.conn),
            "the full lane was replaced by a fresh dial"
        );
        drop(second);
        drop(first);
        let _ = done_tx.send(());
        edge.join().expect("the edge joins");
    }

    /// The opening path makes the same judgement as a bare lease: a lane whose table is full is
    /// handed back and a fresh dial carries the stream rather than the flow being dropped.
    #[test]
    fn an_open_on_a_full_lane_gets_a_fresh_dial() {
        let identity = minted_identity();
        let server = Datagram::plain(bind_datagram("127.0.0.1:0").expect("binds"));
        let port = server.local_addr().expect("addr").port();
        let server_identity = identity.clone();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let (second_tx, second_rx) = std::sync::mpsc::channel();
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        let edge = std::thread::spawn(move || {
            let local = server.local_addr().expect("addr");
            let mut config = serve_config(&server_identity).expect("serves");
            let _first = server_accept(&server, local, &mut config);
            let _ = ready_tx.send(());
            let _second = server_accept(&server, local, &mut config);
            let _ = second_tx.send(());
            let _ = done_rx.recv_timeout(Duration::from_secs(10));
        });
        let mut dial = test_dial(port);
        dial.host = std::sync::Arc::from("quic.test");
        dial.roots = Some(std::sync::Arc::from(identity.certs[0].cert_chain.clone()));
        let first = pooled_stream_within(&dial, Duration::from_secs(10)).expect("the first lease");
        ready_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("the first handshake");
        assert!(saturate_sessions(&dial), "the lane holds every stream");
        let (client, server) = tcp_pair();
        drop(server);
        client.shutdown(Shutdown::Write).expect("half-closes");
        dial_pooled_with(&client, &dial, b"opening", false);
        second_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("the second handshake");
        let lane = peek(&dial).expect("the fresh lane is pooled");
        assert!(
            !Arc::ptr_eq(&lane.conn, &first.conn),
            "the opening rode a fresh dial"
        );
        drop(first);
        let _ = done_tx.send(());
        edge.join().expect("the edge joins");
    }

    #[cfg(unix)]
    #[test]
    fn staging_a_non_utf8_name_leaves_no_partial_file() {
        use std::os::unix::ffi::OsStringExt as _;
        let mut name = format!("ferrox-quic-test-{}-raw-", std::process::id()).into_bytes();
        name.push(0xff);
        name.extend_from_slice(b".pem");
        let path = std::env::temp_dir().join(std::ffi::OsString::from_vec(name));
        let _ = std::fs::remove_file(&path);
        assert!(stage_at(&path, b"bundle").is_none());
        assert!(
            !path.exists(),
            "a refused name did not leave its file behind"
        );
    }

    /// A stage that fails after creating its file must remove the partial file, with the handle dropped first on Windows.
    #[test]
    fn a_failed_stage_removes_the_partial_file() {
        let path = std::env::temp_dir().join(format!(
            "ferrox-quic-test-{}-stage-fail.pem",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        STAGE_FAIL_AFTER_OPEN.with(|fail| fail.set(true));
        assert!(stage_at(&path, b"bundle").is_none());
        assert!(
            !path.exists(),
            "a failed stage left its partial file behind"
        );
    }
}

#[cfg(test)]
mod math_order6_addr_cost {
    use super::push_socket_addr;
    use std::net::SocketAddr;

    #[inline(never)]
    fn addr_old(to: SocketAddr, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(std::hint::black_box(to).to_string().len());
        }
        total
    }

    #[inline(never)]
    fn addr_fast(to: SocketAddr, rounds: usize) -> usize {
        let mut addr = String::with_capacity(48);
        let mut total = 0usize;
        for _ in 0..rounds {
            push_socket_addr(&mut addr, std::hint::black_box(to));
            total = total.wrapping_add(addr.len());
        }
        total
    }

    #[test]
    fn the_noise_address_costs_no_string() {
        for to in [
            "192.0.2.10:1234".parse().expect("address"),
            "[2001:db8::1]:443".parse().expect("address"),
        ] {
            let mut fast = String::new();
            push_socket_addr(&mut fast, to);
            assert_eq!(fast, to.to_string());
            assert_eq!(addr_fast(to, 64), addr_old(to, 64));
        }
    }
}

#[cfg(test)]
mod math_order10_addr_cost {
    use super::push_socket_addr;
    use std::net::SocketAddr;

    fn old_push(out: &mut String, to: SocketAddr) {
        out.clear();
        let _ = std::fmt::write(out, format_args!("{to}"));
    }

    #[inline(never)]
    fn format_probe(to: SocketAddr, rounds: usize) -> usize {
        let mut out = String::with_capacity(48);
        let mut total = 0usize;
        for _ in 0..rounds {
            old_push(&mut out, std::hint::black_box(to));
            total = total.wrapping_add(out.len());
        }
        total
    }

    #[inline(never)]
    fn manual_probe(to: SocketAddr, rounds: usize) -> usize {
        let mut out = String::with_capacity(48);
        let mut total = 0usize;
        for _ in 0..rounds {
            push_socket_addr(&mut out, std::hint::black_box(to));
            total = total.wrapping_add(out.len());
        }
        total
    }

    #[test]
    fn the_manual_address_matches_the_display() {
        let manual = std::hint::black_box(manual_probe as fn(SocketAddr, usize) -> usize);
        let format = std::hint::black_box(format_probe as fn(SocketAddr, usize) -> usize);
        for to in [
            "0.0.0.0:0".parse().expect("address"),
            "192.0.2.10:1234".parse().expect("address"),
            "255.255.255.255:65535".parse().expect("address"),
            "[2001:db8::1]:443".parse().expect("address"),
            "[::1]:1".parse().expect("address"),
        ] {
            let mut rendered = String::new();
            push_socket_addr(&mut rendered, to);
            assert_eq!(rendered, to.to_string(), "{to}");
            assert_eq!(manual(to, 64), format(to, 64), "{to}");
        }
    }
}
