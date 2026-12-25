use bytes::BufMut as _;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv6Addr, Shutdown, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

use ferrox_core::foxy::frames;
use ferrox_core::hysteria::{self, Defrag, Masquerade, UdpMessage};

use crate::conn::Connection;
use crate::proxy::lane_pool::Next;
use crate::quic::{QuicheConnection, RECV_ROOM, Unfilled};

const AUTH_STREAM: u64 = 0;

const FIRST_FLOW_STREAM: u64 = 4;

const HEAD_CAP: usize = 16 * 1024;

const ROUTE_POLL: Duration = Duration::from_millis(100);

const STREAM_POLL: Duration = Duration::from_millis(5);

const SCID_LEN: usize = 16;
const MAX_ROUTES: usize = 1024;

/// The reader's socket poll, matching the reference's one-second cleanup tick: it bounds how long a reaped association's thread lives, since a UDP socket has no shutdown to wake a blocked read.
const UDP_POLL: Duration = Duration::from_secs(1);

/// A target reply is a whole UDP datagram, so one buffer of the wire's UDP ceiling holds any single response the association reads.
const UDP_TARGET_BUF: usize = hysteria::MAX_UDP_PAYLOAD;

const MAX_UDP_ASSOCIATIONS: usize = 256;

pub(crate) struct Dial {
    pub(crate) host: String,
    pub(crate) address: String,
    pub(crate) port: u16,
    pub(crate) config: hysteria::Config,
    pub(crate) roots: Option<crate::config::HysteriaTls>,
    /// The ECH config list for the QUIC `ClientHello`, when the outbound's TLS settings carry one; applied fail-closed at connect.
    pub(crate) ech: Option<Arc<[u8]>>,
    /// `verifyPeerCertByName` entries checked against the leaf after the handshake, before any auth frame.
    pub(crate) verify_names: Arc<[String]>,
}

#[derive(Clone)]
pub(crate) struct Session {
    pub(crate) shared: Arc<Mutex<QuicheConnection>>,
    pub(crate) sock: Arc<crate::quic::Datagram>,
    pub(crate) local: SocketAddr,
    /// The source the next packet must name, shared by every clone of the session:
    /// a rebind moves it under the connection rather than in one clone's copy.
    pub(crate) local_now: Arc<Mutex<SocketAddr>>,
    /// The edge a client dial names, or none on a served session: only a dial moves.
    pub(crate) peer: Option<SocketAddr>,
    /// The route generation this session last acted on.
    pub(crate) net: Arc<AtomicU64>,
    /// Set once a move hands the lane a new socket, so a later failed validation
    /// ends the carrier instead of waiting for the idle timer.
    pub(crate) migrated: Arc<AtomicBool>,
    // Written once by `connect` from the auth response and read by the UDP dial that follows: a server that skips the lane header still carries TCP flows, so the flag gates datagrams only, never the connection.
    pub(crate) udp_supported: bool,
    pub(crate) cc_rx: u64,
    /// The session's one receive-rate bucket at `cc_rx`, shared by its flows and its datagram lane so the aggregate honours the advertised rate.
    pub(crate) rx_pacer: Option<Arc<Mutex<Pacer>>>,
    /// The session's send-rate bucket (the negotiated upload cap), shared likewise; `None` when no upload rate was negotiated.
    pub(crate) tx_pacer: Option<Arc<Mutex<Pacer>>>,
    /// The pooled connection's one socket reader; `None` on a dial that drives the socket itself.
    pub(crate) driver: Option<Arc<Driver>>,
    /// Wakes a writer whose stream filled its window when the reader has taken a datagram: an ACK frees send capacity, and a 5 ms poll on a loopback ACK is fifty times too coarse.
    pub(crate) send_wake: Option<Arc<StreamWake>>,
    /// The reference's `keepAlivePeriod`: an idle lane sends an ack-eliciting packet this often so a middlebox or the peer's idle timer cannot retire it.
    pub(crate) keep_alive: Option<Duration>,
}

impl Drop for Session {
    fn drop(&mut self) {
        if let Some(driver) = &self.driver
            && Arc::strong_count(driver) == 1
        {
            driver.stop();
        }
    }
}

/// One stream's latch: the pump bumps it when a datagram filled the stream, and the flow reading it parks until then instead of waiting on the shared socket with the others.
pub(crate) struct StreamWake {
    generation: Mutex<u64>,
    cv: Condvar,
    /// The listener's relay count, carried from the served set to the flow so its lanes can be waited on without the handler thread.
    drain: Option<Arc<RelayDrain>>,
}

impl StreamWake {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            generation: Mutex::new(0),
            cv: Condvar::new(),
            drain: None,
        })
    }

    fn with_drain(drain: Arc<RelayDrain>) -> Arc<Self> {
        Arc::new(Self {
            generation: Mutex::new(0),
            cv: Condvar::new(),
            drain: Some(drain),
        })
    }
}

impl StreamWake {
    fn seen(&self) -> u64 {
        self.generation.lock().map_or(0, |generation| *generation)
    }

    pub(crate) fn bump(&self) {
        if let Ok(mut generation) = self.generation.lock() {
            *generation = generation.wrapping_add(1);
        }
        self.cv.notify_all();
    }

    fn wait(&self, seen: u64, timeout: Duration) {
        let Ok(generation) = self.generation.lock() else {
            return;
        };
        if *generation == seen {
            let _ = self.cv.wait_timeout(generation, timeout);
        }
    }
}

/// The session's one socket reader. A pooled connection carries every flow the client multiplexes, so a thread per flow waiting on its socket wakes all of them for every datagram; the pump takes each datagram once and wakes only the stream it filled.
pub(crate) struct Driver {
    alive: AtomicBool,
    stop: AtomicBool,
    streams: Mutex<HashMap<u64, Arc<StreamWake>>>,
    send: Arc<StreamWake>,
    drain: Option<Arc<RelayDrain>>,
}

impl Driver {
    pub(crate) fn new() -> Arc<Self> {
        Self::make(None)
    }

    fn with_drain(drain: Arc<RelayDrain>) -> Arc<Self> {
        Self::make(Some(drain))
    }

    fn make(drain: Option<Arc<RelayDrain>>) -> Arc<Self> {
        Arc::new(Self {
            alive: AtomicBool::new(false),
            stop: AtomicBool::new(false),
            streams: Mutex::new(HashMap::new()),
            send: StreamWake::new(),
            drain,
        })
    }

    fn stream_wake(&self) -> Arc<StreamWake> {
        match &self.drain {
            Some(drain) => StreamWake::with_drain(Arc::clone(drain)),
            None => StreamWake::new(),
        }
    }

    pub(crate) fn running(&self) -> bool {
        self.alive.load(Ordering::Relaxed)
    }

    pub(crate) fn stop(&self) {
        self.stop.store(true, Ordering::Relaxed);
    }

    pub(crate) fn register(&self, stream: u64) -> Arc<StreamWake> {
        if let Ok(mut streams) = self.streams.lock() {
            if streams.len() > 1024 {
                streams.retain(|_, wake| Arc::strong_count(wake) > 1);
            }
            if let Some(wake) = streams.get(&stream) {
                return Arc::clone(wake);
            }
            let wake = self.stream_wake();
            streams.insert(stream, Arc::clone(&wake));
            return wake;
        }
        self.stream_wake()
    }

    /// The wake of a stream this driver has not seen, or `None` when one is already registered: the served side uses the map itself as its served set, so a packet that names an already-running stream costs one probe, not a separate set's probe and then this map's.
    pub(crate) fn claim(&self, stream: u64) -> Option<Arc<StreamWake>> {
        let Ok(mut streams) = self.streams.lock() else {
            return None;
        };
        if streams.len() > 1024 {
            streams.retain(|_, wake| Arc::strong_count(wake) > 1);
        }
        match streams.entry(stream) {
            std::collections::hash_map::Entry::Occupied(_) => None,
            std::collections::hash_map::Entry::Vacant(slot) => {
                let wake = self.stream_wake();
                slot.insert(Arc::clone(&wake));
                Some(wake)
            }
        }
    }

    /// Binds this reader to a session and starts it: the session, its flows and its writers all hold one driver.
    pub(crate) fn attach(self: &Arc<Self>, session: &mut Session) {
        session.driver = Some(Arc::clone(self));
        session.send_wake = Some(Arc::clone(&self.send));
        self.spawn(session);
    }

    fn wake(&self, stream: u64) {
        if let Ok(streams) = self.streams.lock()
            && let Some(wake) = streams.get(&stream)
        {
            wake.bump();
        }
    }

    fn spawn(self: &Arc<Self>, session: &Session) {
        let shared = Arc::clone(&session.shared);
        let sock = Arc::clone(&session.sock);
        let local = session.local;
        let local_now = Arc::clone(&session.local_now);
        let peer = session.peer;
        let net = Arc::clone(&session.net);
        let migrated = Arc::clone(&session.migrated);
        let keep_alive = session.keep_alive;
        let pump = Arc::downgrade(self);
        self.alive.store(true, Ordering::Relaxed);
        std::thread::spawn(move || {
            let session = Session {
                shared,
                sock,
                local,
                local_now,
                peer,
                net,
                migrated,
                udp_supported: false,
                cc_rx: 0,
                rx_pacer: None,
                tx_pacer: None,
                driver: None,
                send_wake: None,
                keep_alive,
            };
            let mut ready = Vec::with_capacity(16);
            let mut last_sent = 0usize;
            let mut last_at = Instant::now();
            while let Some(pump) = pump.upgrade() {
                if pump.stop.load(Ordering::Relaxed) {
                    break;
                }
                if !drive_once(&session, STREAM_POLL) {
                    let closed = match session.shared.lock() {
                        Ok(conn) => conn.is_closed(),
                        Err(_) => true,
                    };
                    if closed {
                        break;
                    }
                    std::thread::sleep(STREAM_POLL);
                    continue;
                }
                if let Some(period) = keep_alive {
                    let sent = match session.shared.lock() {
                        Ok(conn) => {
                            if conn.is_closed() {
                                break;
                            }
                            conn.stats().sent
                        }
                        Err(_) => break,
                    };
                    if sent != last_sent {
                        last_sent = sent;
                        last_at = Instant::now();
                    } else if last_at.elapsed() >= period {
                        if let Ok(mut conn) = session.shared.lock() {
                            let _ = conn.send_ack_eliciting();
                            crate::quic::flush_egress(&mut conn, &session.sock);
                            last_sent = conn.stats().sent;
                        }
                        last_at = Instant::now();
                    }
                }
                pump.send.bump();
                ready.clear();
                if let Ok(conn) = session.shared.lock() {
                    ready.extend(conn.readable());
                }
                if ready.is_empty() {
                    continue;
                }
                let Ok(streams) = pump.streams.lock() else {
                    break;
                };
                for stream in &ready {
                    if let Some(wake) = streams.get(stream) {
                        wake.bump();
                    }
                }
            }
            if let Some(pump) = pump.upgrade() {
                pump.alive.store(false, Ordering::Relaxed);
            }
        });
    }
}

/// Write a stream's whole buffer under the send budget, releasing the pacer before it parks so a reader can answer.
pub(crate) fn send_all(session: &Session, stream: u64, buf: &[u8], fin: bool) -> bool {
    send_all_metered(session, stream, buf, fin, None).0
}

/// Sends under the budget and counts each slice the connection accepts as it leaves.
fn send_all_metered(
    session: &Session,
    stream: u64,
    buf: &[u8],
    fin: bool,
    meter: Option<&crate::stats::Meter>,
) -> (bool, usize) {
    let mut buf = bytes::Bytes::copy_from_slice(buf);
    let deadline = Instant::now() + crate::quic::SEND_WAIT;
    let mut paced = false;
    let mut accepted = 0usize;
    loop {
        let before = session.send_wake.as_ref().map_or(0, |wake| wake.seen());
        let last = buf.is_empty();
        if last && !fin {
            return (true, accepted);
        }
        let Ok(mut conn) = session.shared.lock() else {
            return (false, accepted);
        };
        match conn.stream_send_zc(stream, buf.clone(), fin && last) {
            Ok((written, remainder)) => {
                if let Some(meter) = meter {
                    meter.write(written);
                }
                accepted += written;
                buf = remainder.unwrap_or_default();
                crate::quic::flush_egress(&mut conn, &session.sock);
                if buf.is_empty() && (!fin || last) {
                    return (true, accepted);
                }
                if written > 0 {
                    paced = false;
                    continue;
                }
            }
            Err(quiche::Error::Done) => {}
            Err(_) => return (false, accepted),
        }
        if Instant::now() >= deadline {
            return (false, accepted);
        }
        if !paced {
            // A pacer holding the next packet is released by the wheel's timer, not by another `send`.
            conn.on_timeout();
            crate::quic::flush_egress(&mut conn, &session.sock);
            paced = true;
            continue;
        }
        drop(conn);
        paced = false;
        if let Some(wake) = session.send_wake.as_ref() {
            wake.wait(before, STREAM_POLL);
        } else {
            std::thread::sleep(STREAM_POLL);
        }
    }
}

/// Move this session when the route generation changed: a moved source updates the shared
/// local for every clone, and a failed move ends the turn so the carrier redials.
fn rebind_if_moved(session: &Session) -> bool {
    let Some(peer) = session.peer else {
        return true;
    };
    let now = crate::quic::network_generation();
    let seen = session.net.load(Ordering::Relaxed);
    if now == seen
        || session
            .net
            .compare_exchange(seen, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_err()
    {
        return true;
    }
    let Ok(mut conn) = session.shared.lock() else {
        return false;
    };
    match crate::quic::rebind_path(&mut conn, &session.sock, peer) {
        crate::quic::Rebind::Moved(moved) => {
            if let Ok(mut local) = session.local_now.lock() {
                *local = moved;
            }
            session.migrated.store(true, Ordering::Release);
        }
        crate::quic::Rebind::Retry => {
            // A route that is not ready yet must be retried next turn rather than recorded as moved.
            let _ = session
                .net
                .compare_exchange(now, seen, Ordering::Relaxed, Ordering::Relaxed);
        }
        crate::quic::Rebind::Same | crate::quic::Rebind::Unsupported => {}
        crate::quic::Rebind::Failed => {
            let _ = conn.close(false, 0, b"rebind");
            return false;
        }
    }
    true
}

#[cfg(test)]
thread_local! {
    static TAIL_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// One turn of the quiche wheel with the lock held for quiche calls only, never for the socket wait between them — the shape the pool's pump takes, so a writer's one `send_all` is never starved by a reader's polling. A full batch earns a tail read because the queue may still be loaded; a short one does not, because the kernel drained it.
#[allow(clippy::too_many_lines)]
pub(crate) fn drive_once(session: &Session, wait: Duration) -> bool {
    if !rebind_if_moved(session) {
        return false;
    }
    let timeout = {
        let Ok(conn) = session.shared.lock() else {
            return false;
        };
        if conn.is_closed() {
            return false;
        }
        conn.timeout()
            .map_or(wait, |left| left.min(wait))
            .max(Duration::from_millis(1))
    };
    if !session.sock.refresh_read_timeout(timeout) {
        return false;
    }
    let mut room = Unfilled::<RECV_ROOM>::new();
    #[cfg(target_os = "linux")]
    let mut batch = crate::quic::Batch::new();
    #[cfg(target_os = "linux")]
    let mut batched = false;
    let incoming = {
        #[cfg(target_os = "linux")]
        match crate::quic::recv_batch(&session.sock, &mut batch) {
            crate::quic::Drain::Read => {
                batched = true;
                Some((0, session.local))
            }
            crate::quic::Drain::Empty => None,
            crate::quic::Drain::Unbatchable => match session.sock.recv_from(room.as_mut()) {
                Ok(found) => Some(found),
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock
                            | std::io::ErrorKind::TimedOut
                            | std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::ConnectionAborted
                    ) =>
                {
                    None
                }
                Err(_) => {
                    std::thread::sleep(wait);
                    return false;
                }
            },
            // A socket that coalesces must not be read one segment wide.
            crate::quic::Drain::Unreadable => {
                std::thread::sleep(wait);
                return false;
            }
        }
        #[cfg(not(target_os = "linux"))]
        match session.sock.recv_from(room.as_mut()) {
            Ok(found) => Some(found),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::ConnectionAborted
                ) =>
            {
                None
            }
            Err(_) => {
                std::thread::sleep(wait);
                return false;
            }
        }
    };
    let Ok(mut conn) = session.shared.lock() else {
        return false;
    };
    if conn.is_closed() {
        return false;
    }
    let local = session
        .local_now
        .lock()
        .map_or(session.local, |local| *local);
    #[cfg(target_os = "linux")]
    if batched {
        for at in 0..batch.len() {
            let Some((bytes, from)) = batch.at(at) else {
                continue;
            };
            let info = quiche::RecvInfo { from, to: local };
            let _ = conn.recv(bytes, info);
        }
        if batch.slots() == crate::quic::RECV_SLOTS {
            #[cfg(test)]
            TAIL_READS.with(|reads| reads.set(reads.get() + 1));
            take_queued(&mut conn, session);
        }
        crate::quic::flush_egress(&mut conn, &session.sock);
        if session.migrated.load(Ordering::Acquire) && crate::quic::path_failed(&mut conn, local) {
            let _ = conn.close(false, 0, b"rebind");
            return false;
        }
        return true;
    }
    match incoming {
        Some((n, from)) => {
            let info = quiche::RecvInfo { from, to: local };
            let _ = conn.recv(&mut room.as_mut()[..n], info);
            take_queued(&mut conn, session);
        }
        None => conn.on_timeout(),
    }
    crate::quic::flush_egress(&mut conn, &session.sock);
    if session.migrated.load(Ordering::Acquire) && crate::quic::path_failed(&mut conn, local) {
        let _ = conn.close(false, 0, b"rebind");
        return false;
    }
    true
}

/// The datagrams already queued behind the one the turn took, never waiting for one that has not arrived: a lane whose read is the wire's own hands over a batch in one call, and a masked one reads what is there behind a tail short enough that a writer is not held behind it.
fn take_queued(conn: &mut QuicheConnection, session: &Session) {
    let local = session
        .local_now
        .lock()
        .map_or(session.local, |local| *local);
    if !session.sock.refresh_read_timeout(crate::quic::PUMP_TAIL) {
        return;
    }
    #[cfg(target_os = "linux")]
    {
        let mut batch = crate::quic::Batch::new();
        match crate::quic::recv_batch(&session.sock, &mut batch) {
            crate::quic::Drain::Read => {
                for at in 0..batch.len() {
                    let Some((bytes, from)) = batch.at(at) else {
                        continue;
                    };
                    let info = quiche::RecvInfo { from, to: local };
                    let _ = conn.recv(bytes, info);
                }
                return;
            }
            crate::quic::Drain::Empty | crate::quic::Drain::Unreadable => return,
            crate::quic::Drain::Unbatchable => {}
        }
    }
    let mut room = Unfilled::<RECV_ROOM>::new();
    for _ in 0..crate::quic::RECV_SLOTS {
        let Ok((n, from)) = session.sock.recv_from(room.as_mut()) else {
            return;
        };
        let info = quiche::RecvInfo { from, to: local };
        let _ = conn.recv(&mut room.as_mut()[..n], info);
    }
}

fn read_headers_block(session: &Session, stream: u64, deadline: Instant) -> Option<Vec<u8>> {
    let mut head = Vec::with_capacity(128);
    let mut fin = false;
    loop {
        let mut at = 0usize;
        if let Some(frame) = frames::h3_frame(&head, &mut at) {
            if frame.kind != frames::H3_HEADERS {
                return None;
            }
            let len = frame.length as usize;
            if head.len() >= at + len {
                head.drain(..at);
                head.truncate(len);
                return Some(head);
            }
        }
        if fin || head.len() >= HEAD_CAP || Instant::now() >= deadline {
            return None;
        }
        let (progressed, ended) = {
            let Ok(mut conn) = session.shared.lock() else {
                return None;
            };
            let room = HEAD_CAP - head.len();
            match conn.stream_recv_buf(stream, (&mut head).limit(room)) {
                Ok((0, ended)) => (false, ended),
                Ok((_, ended)) => (true, ended),
                Err(quiche::Error::Done) => (false, false),
                Err(_) => return None,
            }
        };
        fin = ended;
        if !progressed && !fin {
            let _ = drive_once(session, STREAM_POLL);
        }
    }
}

fn control_settings_frame() -> Vec<u8> {
    let mut settings = Vec::new();
    frames::quic_varint(&mut settings, 0);
    frames::quic_varint(&mut settings, 0x04);
    frames::quic_varint(&mut settings, 0);
    settings
}

fn control_settings(session: &Session) -> bool {
    send_all(session, 2, &control_settings_frame(), false)
}

const PADDING_CHARS: &[u8; 62] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

const AUTH_REQUEST_ROOM: usize = 160;
const AUTH_RESPONSE_ROOM: usize = 96;

/// The cover value the reference's auth headers carry: a random alphanumeric run whose length is drawn over `min..max`, from one getrandom fill into the caller's stack room, refilled only when rejected bytes exhaust it.
pub(crate) fn hysteria_padding(min: usize, max: usize, raw: &mut [u8; 2050]) -> &str {
    if getrandom::fill(raw).is_err() {
        raw[3..3 + min].fill(b'a');
        return std::str::from_utf8(&raw[3..3 + min]).expect("alphanumeric");
    }
    let span = max.saturating_sub(min).max(1);
    let draw = u32::from_le_bytes([raw[0], raw[1], raw[2], 0]);
    let length = min + (draw as usize % span);
    let end = 3 + length;
    let mut at = 3;
    let mut out = 3;
    while out < end {
        if at == raw.len() {
            if getrandom::fill(&mut raw[out..]).is_err() {
                raw[out..end].fill(b'a');
                break;
            }
            at = out;
        }
        let byte = raw[at];
        at += 1;
        if usize::from(byte) < PADDING_CHARS.len() * 4 {
            raw[out] = PADDING_CHARS[usize::from(byte) % PADDING_CHARS.len()];
            out += 1;
        }
    }
    std::str::from_utf8(&raw[3..end]).expect("alphanumeric")
}

fn post_auth(session: &Session, auth: &str, cc_rx: u64) -> Option<(bool, u64)> {
    let mut raw = [0u8; 2050];
    let padding = hysteria_padding(256, 2048, &mut raw);
    let mut block = Vec::with_capacity(AUTH_REQUEST_ROOM + auth.len() + padding.len());
    hysteria::build_auth_request(auth, cc_rx, padding, &mut block);
    let mut frame = Vec::with_capacity(16 + block.len());
    frames::quic_varint(&mut frame, frames::H3_HEADERS);
    frames::quic_varint(&mut frame, block.len() as u64);
    frame.extend_from_slice(&block);
    if !send_all(session, AUTH_STREAM, &frame, true) {
        return None;
    }
    let deadline = Instant::now() + crate::quic::HANDSHAKE_TIMEOUT;
    let body = read_headers_block(session, AUTH_STREAM, deadline)?;
    hysteria::read_auth_response_full(&body)
}

/// The handshakes this process has paid; a test watches a reused connection leave it untouched.
#[cfg(test)]
pub(crate) static HANDSHAKES: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

fn gso(sock: crate::quic::Datagram, quic: Option<&hysteria::QuicParams>) -> crate::quic::Datagram {
    sock.with_gso(quic.is_none_or(|params| !params.disable_gso))
}

fn client_config(dial: &Dial) -> Option<quiche::Config> {
    let tls = dial.roots.as_ref();
    let pinned = tls.is_some_and(|tls| !tls.cert_pins.is_empty());
    let roots = tls.and_then(|tls| tls.roots.as_deref()).unwrap_or(&[]);
    let mut config = if pinned {
        let tls = tls?;
        crate::quic::quiche_config_pinned(
            Arc::clone(&tls.cert_pins),
            dial.host.clone(),
            Arc::clone(&dial.verify_names),
            &[crate::quic::ALPN],
        )
    } else if dial.config.insecure {
        crate::quic::quiche_config_insecure(None)
    } else {
        crate::quic::quiche_config(roots, None)
    }?;
    if dial.config.quic.is_none() {
        crate::quic::apply_path_mtu(&mut config, false);
    }
    Some(config)
}

/// A pinned handshake already checked its chain, so only a name-only lane reads the peer certificate here before any auth frame leaves.
pub(crate) fn verify_peer(dial: &Dial, conn: &QuicheConnection) -> bool {
    if dial
        .roots
        .as_ref()
        .is_some_and(|tls| !tls.cert_pins.is_empty())
    {
        return true;
    }
    dial.verify_names.is_empty()
        || conn
            .peer_cert()
            .is_some_and(|cert| ferrox_core::tls::cert_matches_names(cert, &dial.verify_names))
}

/// Dial the configured lane, wrap its socket in the mask or hop it names, and finish the QUIC handshake and auth.
#[allow(clippy::too_many_lines)]
pub(crate) fn connect(dial: &Dial) -> Option<Session> {
    #[cfg(test)]
    HANDSHAKES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let (flow_source, flow_sockopts) = crate::proxy::flow_bind_settings();
    let (sock, mut peer, local) = crate::quic::udp_to_server_with_source(
        &dial.address,
        dial.port,
        flow_sockopts.as_deref(),
        flow_source,
    )?;
    if let Some(realm) = dial.config.realm.as_deref() {
        peer = crate::hysteria_realm::dial_peer(&sock, realm)?;
    }
    let cid = crate::quic::hysteria_client_cid(dial.config.quic.as_ref())?;
    let mut config = client_config(dial)?;
    crate::quic::apply_lane_congestion(
        &mut config,
        Some(dial.config.cc),
        dial.config.quic.as_ref(),
    )?;
    if let Some(params) = &dial.config.quic {
        crate::quic::apply_hysteria_quic(&mut config, params, false);
        crate::quic::apply_hysteria_pacing(&mut config, params);
    }
    // A bulk upload starts at 400 packets: quiche's ten leaves the first window smaller than the server's first read, and BBR then paces every ACK.
    config.set_initial_congestion_window_packets(400);
    // The client enables the datagram lane exactly as the served connection does: advertising it changes no stream byte of a TCP-only flow, and it is what lets `dgram_max_writable_len` answer for a UDP dial on this connection.
    config.enable_dgram(true, 1024, 1024);
    let Ok(mut conn) = quiche::connect_with_buffer_factory::<crate::quic::BytesBufFactory>(
        Some(&dial.host),
        &cid,
        local,
        peer,
        &mut config,
    ) else {
        return None;
    };
    if let Some(list) = dial.ech.as_deref() {
        conn.as_mut().set_ech_config_list(list).ok()?;
    }
    let obfs = hysteria::Salamander::new(&dial.config.obfs_password);
    // A hop plan rotates the server port over a fresh socket per stay; salamander still seals each datagram, so only the destination and socket move, never a frame above. A gecko plan fragments and pads before the hop writes, so both ride one dial.
    let sock = match dial
        .config
        .hop
        .as_ref()
        .filter(|hop| !hop.ranges.is_empty())
    {
        Some(hop) => {
            let bind = if peer.is_ipv6() {
                "[::]:0"
            } else {
                "0.0.0.0:0"
            };
            match (obfs, dial.config.gecko) {
                (Some(obfs), Some(window)) => crate::quic::Datagram::gecked_hopped(
                    peer,
                    hop.ports(),
                    hop.interval_ms,
                    bind,
                    &sock,
                    obfs,
                    window,
                )
                .ok()?,
                (obfs, None) => crate::quic::Datagram::hopped(
                    peer,
                    hop.ports(),
                    hop.interval_ms,
                    bind,
                    &sock,
                    obfs.map(crate::quic::Mask::Salamander),
                )
                .ok()?,
                // Gecko is parsed only with a salamander password it can mask with, so this arm is unreachable from a config.
                (None, Some(_)) => return None,
            }
        }
        None => match (obfs, dial.config.gecko) {
            // A gecko dial fragments and pads its long-header packets, salamander still sealing each frame; a password too short to mask with is refused at parse, never here.
            (Some(obfs), Some(window)) => crate::quic::Datagram::gecked(sock, obfs, window).ok()?,
            (Some(obfs), None) => crate::quic::Datagram::obfuscated(sock, obfs),
            (None, _) => crate::quic::Datagram::plain(sock),
        },
    };
    let sock = gso(sock, dial.config.quic.as_ref())
        .with_options(flow_sockopts.clone())
        .with_source(flow_source);
    let net = crate::quic::network_generation();
    crate::quic::drive_handshake(&mut conn, &sock, local)?;
    // Pins checked in the handshake; a name-only lane checks here before `post_auth` sends any credential.
    if !verify_peer(dial, &conn) {
        return None;
    }
    let keep_alive = dial
        .config
        .quic
        .as_ref()
        .map(|params| params.keep_alive)
        .filter(|seconds| *seconds != 0)
        .map(Duration::from_secs);
    let mut session = Session {
        shared: Arc::new(Mutex::new(conn)),
        sock: Arc::new(sock),
        local,
        local_now: Arc::new(Mutex::new(local)),
        peer: Some(peer),
        net: Arc::new(AtomicU64::new(net)),
        migrated: Arc::default(),
        udp_supported: false,
        cc_rx: 0,
        rx_pacer: None,
        tx_pacer: None,
        driver: None,
        send_wake: None,
        keep_alive,
    };
    if !control_settings(&session) {
        return None;
    }
    let cc_rx = dial
        .config
        .quic
        .as_ref()
        .map_or(0, |params| params.brutal_down);
    let (udp, advertised_cc_rx) = post_auth(&session, &dial.config.auth, cc_rx)?;
    session.udp_supported = udp;
    let effective_cc_rx = effective_cc_rx(cc_rx, advertised_cc_rx);
    session.cc_rx = effective_cc_rx;
    session.rx_pacer =
        (effective_cc_rx > 0).then(|| Arc::new(Mutex::new(Pacer::new(effective_cc_rx))));
    let brutal_up = dial.config.quic.as_ref().map_or(0, |params| {
        if params.cc == Some(ferrox_core::hysteria::Congestion::Brutal) {
            params.brutal_up
        } else {
            0
        }
    });
    session.tx_pacer = (brutal_up > 0).then(|| Arc::new(Mutex::new(Pacer::new(brutal_up))));
    Some(session)
}

/// The relays a listener's flows handed to the lane pool: shutdown waits on this count after it
/// closes every connection, so the lanes that still hold the listener's socket have left it.
struct RelayDrain {
    active: Mutex<usize>,
    drained: Condvar,
}

impl RelayDrain {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            active: Mutex::new(0),
            drained: Condvar::new(),
        })
    }

    fn enter(&self) {
        if let Ok(mut active) = self.active.lock() {
            *active += 1;
        }
    }

    fn leave(&self) {
        if let Ok(mut active) = self.active.lock() {
            *active -= 1;
            if *active == 0 {
                self.drained.notify_all();
            }
        }
    }

    fn wait_empty(&self) {
        let Ok(mut active) = self.active.lock() else {
            return;
        };
        while *active > 0 {
            let Ok(next) = self
                .drained
                .wait_timeout(active, Duration::from_millis(100))
            else {
                return;
            };
            active = next.0;
        }
    }
}

/// A token bucket for one flow's read side: the advertised `ccRx` byte rate, so the server's send rate is honoured by backpressure rather than by overrun.
pub(crate) struct Pacer {
    rate: f64,
    tokens: f64,
    last: Instant,
}

impl Pacer {
    #[allow(clippy::cast_precision_loss)]
    pub(crate) fn new(rate_bps: u64) -> Self {
        debug_assert!(
            rate_bps > 0,
            "a zero-rate pacer is never attached in production"
        );
        Self {
            rate: rate_bps as f64,
            tokens: (262_144.0f64).min(rate_bps as f64),
            last: Instant::now(),
        }
    }

    /// The burst this bucket may accrue while idle: one second of its rate (floor one small burst), not an absolute cap — an absolute 262144 ceiling throttled a 100 MB/s negotiated lane to ~52 MB/s through the 5 ms pacing cycle and let an 8 kB/s bucket idle-accrue a 32 s burst.
    fn burst_cap(&self) -> f64 {
        if self.rate <= 0.0 {
            262_144.0
        } else {
            self.rate.max(8192.0)
        }
    }

    #[allow(clippy::cast_precision_loss)]
    fn refill(&mut self, now: Instant) {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.last = now;
        self.tokens = (self.tokens + elapsed * self.rate).min(self.burst_cap());
    }

    /// How long a read of `n` bytes must wait for tokens; peeking deducts nothing, so a retry after waiting charges once. `Some` is the deficit. Test-only since reads reserve atomically.
    #[cfg(test)]
    #[allow(clippy::cast_precision_loss)]
    fn wait_for(&mut self, now: Instant, n: usize) -> Option<Duration> {
        self.refill(now);
        if self.rate <= 0.0 {
            return None;
        }
        (self.tokens < n as f64)
            .then(|| Duration::from_secs_f64((n as f64 - self.tokens) / self.rate))
    }

    /// Deduct the bytes a completed read actually delivered. Test-only since reads reserve atomically.
    #[cfg(test)]
    #[allow(clippy::cast_precision_loss)]
    fn commit(&mut self, n: usize) {
        self.tokens -= n as f64;
    }

    /// Return bytes a reserved send did not accept.
    #[allow(clippy::cast_precision_loss)]
    pub(crate) fn refund(&mut self, n: usize) {
        self.tokens = (self.tokens + n as f64).min(self.burst_cap());
    }

    /// Reserve up to `n` bytes, returning how many were actually taken (all of them when the bucket covers `n`): a writer at a tiny rate still makes progress token-by-token instead of waiting for a whole quantum to accrue.
    #[allow(
        clippy::cast_precision_loss,
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss
    )]
    pub(crate) fn try_reserve_partial(&mut self, n: usize) -> usize {
        self.refill(Instant::now());
        if self.rate <= 0.0 {
            return n;
        }
        let take = (n as f64).min(self.tokens.max(0.0)).floor() as usize;
        self.tokens -= take as f64;
        take
    }

    /// Admit one whole datagram against the bucket: affordable charges reserve atomically; a charge larger than one burst can never be afforded whole, so it is admitted once carrying the deficit (tokens go negative) instead of being shed forever. Unaffordable ordinary charges refund and refuse.
    #[allow(clippy::cast_precision_loss)]
    pub(crate) fn admit_charged(&mut self, charged: usize) -> bool {
        self.refill(Instant::now());
        let solvent = self.tokens >= 0.0;
        let taken = self.try_reserve_partial(charged);
        if taken >= charged {
            return true;
        }
        // Oversize admits only from a solvent balance: once carries the deficit, but a second oversize while in deficit sheds like any unaffordable charge (otherwise jumbo datagrams bypass admission at line rate).
        if (charged as f64) > self.burst_cap() && solvent {
            self.tokens -= (charged - taken) as f64;
            return true;
        }
        self.refund(taken);
        false
    }

    /// Deduct bytes immediately, carrying any shortfall as deficit (tokens may go negative; later paced sends wait for refill). For small per-fragment overhead charged under the connection lock, where sleeping to pace would stall the driver.
    #[allow(clippy::cast_precision_loss)]
    pub(crate) fn charge_deficit(&mut self, n: usize) {
        self.tokens -= n as f64;
    }

    /// A write quantum sized to the rate (~0.1 s of tokens, clamped), so a low advertised rate still makes progress per slice instead of gating a whole 64 KiB chunk for hours.
    fn quantum(&self) -> usize {
        if self.rate <= 0.0 {
            return 65_536;
        }
        let tenth = (self.rate / 10.0).clamp(1.0, 65_536.0);
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let quantum = tenth as usize;
        quantum.max(1)
    }
}

#[derive(Clone)]
pub(crate) struct Flow {
    session: Session,
    stream: u64,
    pub(crate) backlog: Vec<u8>,
    pub(crate) at: usize,
    /// Bytes at `backlog[at..]` a paced read already charged (header reads that restored their payload remainder): backlog delivery charges only the unpaid remainder, so a coalesced header+payload costs its wire bytes once, not twice.
    pub(crate) backlog_paid: usize,
    /// Whether `read` may drive the socket itself: a flow on the server's routed socket must not, because `serve_loop` reads every datagram and routes it, and a second reader steals packets the router must see.
    drive: bool,
    /// The latch the session's pump bumps when this stream has data; `None` when this flow drives.
    wake: Option<Arc<StreamWake>>,
    /// The `[0, 0]` acknowledgement still owed to the stream's first read: two on a client-opened flow, none on the server's, because the server reads the request the client already sent.
    reply: usize,
    /// The peer's FIN arrived, possibly with the last bytes: the next read after the backlog ends reports EOF instead of waiting for a connection close.
    peer_fin: bool,
    meter: crate::stats::Meter,
    /// The listener's in-flight relay count; `None` on a dial's flow, whose caller owns the wait.
    drain: Option<Arc<RelayDrain>>,
    /// The advertised receive-rate bucket on a client dial's flow; `None` (unpaced) on server flows.
    pacer: Option<Arc<Mutex<Pacer>>>,
    /// The peer-advertised send-rate bucket on a server flow; `None` (unpaced) on client flows.
    write_pacer: Option<Arc<Mutex<Pacer>>>,
}

impl Flow {
    /// Adds counters to the flow while keeping the ones it already carries.
    pub(crate) fn with_meter(mut self, meter: crate::stats::Meter) -> Self {
        self.meter = self.meter.merged(meter);
        self
    }

    pub(crate) fn with_wake(mut self, wake: Option<Arc<StreamWake>>) -> Self {
        self.wake = wake;
        self
    }

    pub(crate) fn with_write_pacer(mut self, pacer: Option<Arc<Mutex<Pacer>>>) -> Self {
        self.write_pacer = pacer;
        self
    }

    pub(crate) fn with_read_pacer(mut self, pacer: Option<Arc<Mutex<Pacer>>>) -> Self {
        self.pacer = pacer;
        self
    }

    pub(crate) fn with_send_wake(mut self, wake: Arc<StreamWake>) -> Self {
        self.session.send_wake = Some(wake);
        self
    }

    fn with_drain(mut self, drain: Arc<RelayDrain>) -> Self {
        self.drain = Some(drain);
        self
    }

    /// Carries the dial's reader and send wake onto the flow, so a pooled flow's writer waits on the ACK the driver takes instead of a 5 ms poll.
    pub(crate) fn with_session(mut self, session: &Session) -> Self {
        self.session.driver.clone_from(&session.driver);
        self.session.send_wake.clone_from(&session.send_wake);
        self.session.local_now = Arc::clone(&session.local_now);
        self.session.peer = session.peer;
        self.session.net = Arc::clone(&session.net);
        self.session.migrated = Arc::clone(&session.migrated);
        self.session.cc_rx = session.cc_rx;
        self.session.rx_pacer.clone_from(&session.rx_pacer);
        self.session.tx_pacer.clone_from(&session.tx_pacer);
        self.write_pacer.clone_from(&session.tx_pacer);
        // The session's one shared bucket, never a per-flow mint: a flow-local bucket at the same rate would aggregate to N×ccRx across N flows. (`connect` arms the pair atomically, so a missing bucket stays missing.)
        self.pacer.clone_from(&session.rx_pacer);
        self
    }

    pub(crate) fn from_parts(
        shared: Arc<Mutex<QuicheConnection>>,
        sock: Arc<crate::quic::Datagram>,
        local: SocketAddr,
        stream: u64,
        backlog: Vec<u8>,
        drive: bool,
        peer_fin: bool,
    ) -> Self {
        // The handed-over backlog was read raw by the serving loop before this flow existed: nothing charged it (the header charge happens in `read_request`/`read_tcp_response`, the payload charge in `read_step`).
        let backlog_paid = 0;
        Self {
            session: Session {
                shared,
                sock,
                local,
                local_now: Arc::new(Mutex::new(local)),
                peer: None,
                net: Arc::new(AtomicU64::new(crate::quic::network_generation())),
                migrated: Arc::default(),
                udp_supported: false,
                cc_rx: 0,
                rx_pacer: None,
                tx_pacer: None,
                driver: None,
                send_wake: None,
                keep_alive: None,
            },
            stream,
            backlog,
            at: 0,
            backlog_paid,
            drive,
            wake: None,
            reply: 0,
            peer_fin,
            meter: crate::stats::Meter::default(),
            drain: None,
            pacer: None,
            write_pacer: None,
        }
    }

    pub(crate) fn close(&self) {
        crate::proxy::echo_trace("hysteria close");
        if let Ok(mut conn) = self.session.shared.lock() {
            let _ = conn.stream_send(self.stream, &[], true);
            crate::quic::flush_egress(&mut conn, &self.session.sock);
        }
    }
}

fn broken() -> std::io::Error {
    std::io::Error::from(std::io::ErrorKind::BrokenPipe)
}

impl Flow {
    /// Consumes the reply before the stream's payload: a server that buffers `[0, 0]` until its first downlink byte cannot hold an upload-only flow open, so the opening write returns before the reply and the first read pays it.
    fn drain_reply(&mut self) -> std::io::Result<()> {
        let deadline = Instant::now() + crate::quic::HANDSHAKE_TIMEOUT;
        while self.reply > 0 {
            let before = self.wake.as_ref().map_or(0, |wake| wake.seen());
            let mut room = Unfilled::<2>::new();
            let want = self.reply.min(room.as_mut().len());
            let read = {
                let Ok(mut conn) = self.session.shared.lock() else {
                    return Err(broken());
                };
                if conn.is_closed() {
                    return Ok(());
                }
                match conn.stream_recv(self.stream, &mut room.as_mut()[..want]) {
                    Ok((0, true)) => return Err(broken()),
                    Ok((n, fin)) => {
                        if fin && self.reply > n {
                            return Err(broken());
                        }
                        self.peer_fin |= fin;
                        crate::quic::flush_egress(&mut conn, &self.session.sock);
                        Some(n)
                    }
                    Err(quiche::Error::Done) => None,
                    Err(_) => return Err(broken()),
                }
            };
            if let Some(n) = read {
                if room.as_mut()[..n].iter().any(|byte| *byte != 0) {
                    return Err(broken());
                }
                self.reply -= n;
                continue;
            }
            if Instant::now() >= deadline {
                return Err(broken());
            }
            if self.drive {
                let _ = drive_once(&self.session, STREAM_POLL);
                continue;
            }
            let pumped = self.wake.is_some()
                && self
                    .session
                    .driver
                    .as_ref()
                    .is_none_or(|driver| driver.running());
            if let Some(wake) = self.wake.as_ref().filter(|_| pumped) {
                wake.wait(before, STREAM_POLL);
                continue;
            }
            {
                let Ok(conn) = self.session.shared.lock() else {
                    return Err(broken());
                };
                if conn.is_closed() {
                    return Ok(());
                }
            }
            std::thread::sleep(STREAM_POLL);
        }
        Ok(())
    }

    /// Reserve up to `want` paced bytes atomically (0 when the bucket is empty): concurrent flows cannot peek-spend the same tokens.
    fn reserve_paced(&self, want: usize) -> usize {
        match &self.pacer {
            Some(pacer) => pacer
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .try_reserve_partial(want),
            None => want,
        }
    }

    /// Return an unused reservation.
    fn refund_paced(&self, n: usize) {
        if n > 0
            && let Some(pacer) = &self.pacer
        {
            pacer
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .refund(n);
        }
    }

    /// One turn of the read loop: bytes when the stream has them, `None` when this turn waited
    /// and found nothing. The relay's fixed lane re-queues on `None`, so a quiet flow hands its
    /// worker back instead of parking it for the life of the stream; `Read` loops over the same
    /// step, which is what a caller that asked for a blocking read still gets.
    pub(crate) fn read_step(&mut self, buf: &mut [u8]) -> std::io::Result<Option<usize>> {
        if buf.is_empty() {
            return Ok(Some(0));
        }
        self.drain_reply()?;
        if self.at < self.backlog.len() {
            let avail = (self.backlog.len() - self.at).min(buf.len());
            // Prepaid backlog bytes (charged by the header reads that restored them) deliver without new tokens; only the unpaid remainder reserves.
            let free = self.backlog_paid.min(avail);
            let want = avail - free;
            let paid_take = if want == 0 {
                0
            } else {
                self.reserve_paced(want)
            };
            let n = free + paid_take;
            if n == 0 {
                std::thread::sleep(STREAM_POLL.min(Duration::from_millis(5)));
                return Ok(None);
            }
            buf[..n].copy_from_slice(&self.backlog[self.at..self.at + n]);
            self.at += n;
            self.backlog_paid -= free;
            self.meter.read(n);
            return Ok(Some(n));
        }
        if self.peer_fin {
            return Ok(Some(0));
        }
        loop {
            let before = self.wake.as_ref().map_or(0, |wake| wake.seen());
            let cap = self.reserve_paced(buf.len());
            if cap == 0 {
                std::thread::sleep(STREAM_POLL.min(Duration::from_millis(5)));
                return Ok(None);
            }
            let read = {
                let Ok(mut conn) = self.session.shared.lock() else {
                    self.refund_paced(cap);
                    return Err(broken());
                };
                if conn.is_closed() {
                    self.refund_paced(cap);
                    return Ok(Some(0));
                }
                match conn.stream_recv(self.stream, &mut buf[..cap]) {
                    Ok((n, fin)) => {
                        if fin && !self.peer_fin {
                            crate::proxy::echo_trace("hysteria stream fin");
                        }
                        self.peer_fin |= fin;
                        crate::quic::flush_egress(&mut conn, &self.session.sock);
                        self.refund_paced(cap - n);
                        Some(n)
                    }
                    Err(quiche::Error::Done) => {
                        self.refund_paced(cap);
                        None
                    }
                    Err(_) => {
                        self.refund_paced(cap);
                        return Err(broken());
                    }
                }
            };
            if let Some(n) = read {
                self.meter.read(n);
                if n == 0 && self.peer_fin {
                    return Ok(Some(0));
                }
                return Ok(Some(n));
            }
            if self.drive {
                let _ = drive_once(&self.session, STREAM_POLL);
                return Ok(None);
            }
            let pumped = self.wake.is_some()
                && self
                    .session
                    .driver
                    .as_ref()
                    .is_none_or(|driver| driver.running());
            if let Some(wake) = self.wake.as_ref().filter(|_| pumped) {
                wake.wait(before, STREAM_POLL);
                if wake.seen() != before {
                    continue;
                }
                return Ok(None);
            }
            {
                let Ok(conn) = self.session.shared.lock() else {
                    return Err(broken());
                };
                if conn.is_closed() {
                    return Ok(Some(0));
                }
            }
            std::thread::sleep(STREAM_POLL);
            return Ok(None);
        }
    }
}

impl Read for Flow {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        loop {
            if let Some(n) = self.read_step(buf)? {
                return Ok(n);
            }
        }
    }
}

impl Write for Flow {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if let Some(pacer) = self.write_pacer.clone() {
            // Reserve tokens atomically per quantum (shared bucket: peek/commit lets every concurrent writer spend the same tokens), refunding what the stream did not accept; a partial accept returns what landed so the caller's write_all resumes the rest.
            let quantum = pacer
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .quantum();
            let mut total = 0usize;
            while total < buf.len() {
                let end = (total + quantum).min(buf.len());
                let reserved = loop {
                    let taken = {
                        let mut bucket = pacer
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        bucket.try_reserve_partial(end - total)
                    };
                    if taken > 0 {
                        break taken;
                    }
                    let closed = self
                        .session
                        .shared
                        .lock()
                        .map_or(true, |conn| conn.is_closed());
                    if closed {
                        return if total > 0 { Ok(total) } else { Err(broken()) };
                    }
                    std::thread::sleep(STREAM_POLL.min(Duration::from_millis(5)));
                };
                let chunk = &buf[total..total + reserved];
                let (_, written) =
                    send_all_metered(&self.session, self.stream, chunk, false, Some(&self.meter));
                if written < chunk.len() {
                    pacer
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .refund(chunk.len() - written);
                }
                total += written;
                if written < chunk.len() {
                    break;
                }
            }
            return if total > 0 { Ok(total) } else { Err(broken()) };
        }
        let (_, written) =
            send_all_metered(&self.session, self.stream, buf, false, Some(&self.meter));
        if written > 0 {
            Ok(written)
        } else {
            Err(broken())
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
pub(crate) fn open_flow(session: &Session, stream: u64, header: &[u8]) -> Option<Flow> {
    open_flow_with_reply(session, stream, header, 2)
}

fn open_flow_with_reply(
    session: &Session,
    stream: u64,
    header: &[u8],
    reply: usize,
) -> Option<Flow> {
    let mut prefix = Vec::with_capacity(2 + header.len());
    hysteria::tcp_prefix(&mut prefix);
    prefix.extend_from_slice(header);
    let (drive, wake) = match &session.driver {
        Some(driver) if driver.running() => (false, Some(driver.register(stream))),
        _ => (true, None),
    };
    if !send_all(session, stream, &prefix, false) {
        return None;
    }
    Some(Flow {
        session: session.clone(),
        stream,
        backlog: Vec::new(),
        at: 0,
        backlog_paid: 0,
        drive,
        wake,
        reply,
        peer_fin: false,
        meter: crate::stats::Meter::default(),
        drain: None,
        pacer: session.rx_pacer.clone(),
        write_pacer: session.tx_pacer.clone(),
    })
}

/// Reads a Hysteria v2 TCP request body whose `0x401` frame type is already in the backlog behind `at`, leaving every byte where it arrived.
pub(crate) fn read_request(flow: &mut Flow, deadline: Instant) -> Option<String> {
    let prefix = flow.at;
    let paid_at_take = flow.backlog_paid;
    let mut appended_paid = 0usize;
    let mut head = std::mem::take(&mut flow.backlog);
    let mut room = Unfilled::<4096>::new();
    loop {
        match hysteria::decode_tcp_request_body(head.get(prefix..)?) {
            Ok((address, used)) => {
                let address = address.to_owned();
                flow.backlog = head;
                flow.at = prefix + used;
                // Charge the header portion the initial raw read never paid for (appended bytes were already reserved by `read_step`).
                let uncharged = (prefix + used).saturating_sub(appended_paid);
                flow.reserve_paced(uncharged);
                // The restored remainder's prepaid bytes: what the header reads charged for the payload now sitting behind `at`, minus what the request itself consumed.
                flow.backlog_paid = (paid_at_take + appended_paid).saturating_sub(used);
                flow.backlog_paid = flow.backlog_paid.min(flow.backlog.len() - flow.at);
                return Some(address);
            }
            Err(hysteria::RequestError::Invalid) => return None,
            Err(hysteria::RequestError::Incomplete) => {
                if head.len().saturating_sub(prefix) >= HEAD_CAP || Instant::now() >= deadline {
                    return None;
                }
                let n = match flow.read_step(room.as_mut()) {
                    Ok(Some(n)) => n,
                    Ok(None) => continue,
                    Err(_) => return None,
                };
                if n == 0 {
                    return None;
                }
                appended_paid += n;
                head.extend_from_slice(&room.as_mut()[..n]);
            }
        }
    }
}

/// Reads the standalone server's answer before its payload, leaving any bytes after the status, message and padding in the backlog for the relay.
pub(crate) fn read_tcp_response(flow: &mut Flow, deadline: Instant) -> Option<(bool, String)> {
    let paid_at_take = flow.backlog_paid;
    let mut appended_paid = 0usize;
    let mut head = std::mem::take(&mut flow.backlog);
    let mut room = Unfilled::<4096>::new();
    loop {
        match hysteria::decode_tcp_response(&head) {
            Ok((ok, message, used)) => {
                let message = message.to_owned();
                flow.backlog = head;
                flow.at = used;
                let uncharged = used.saturating_sub(appended_paid);
                flow.reserve_paced(uncharged);
                flow.backlog_paid = (paid_at_take + appended_paid).saturating_sub(used);
                flow.backlog_paid = flow.backlog_paid.min(flow.backlog.len() - flow.at);
                return Some((ok, message));
            }
            Err(hysteria::RequestError::Invalid) => return None,
            Err(hysteria::RequestError::Incomplete) => {
                if head.len() >= HEAD_CAP || Instant::now() >= deadline {
                    return None;
                }
                let n = match flow.read_step(room.as_mut()) {
                    Ok(Some(n)) => n,
                    Ok(None) => continue,
                    Err(_) => return None,
                };
                if n == 0 {
                    return None;
                }
                appended_paid += n;
                head.extend_from_slice(&room.as_mut()[..n]);
            }
        }
    }
}

/// One authenticated connection and the next flow stream it can open: the pinned client multiplexes every TCP flow this way, and the server already serves them.
struct Pooled {
    session: Session,
    next_stream: u64,
    used: Instant,
}

/// What a pooled connection is a connection to, keyed the way the quic carrier keys its pool: a different credential or CA set is a different connection.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Server {
    host: String,
    address: String,
    port: u16,
    cc: &'static str,
    auth: String,
    /// A hop plan is its own connection: a hopped dial never reuses a plain one to the
    /// same address, nor the reverse, since the two move the server port differently.
    hop: Option<hysteria::Hop>,
    /// A tuned QUIC lane is its own connection: its windows and idle bound were negotiated, so a plain dial may not ride it.
    quic: Option<hysteria::QuicParams>,
    /// A realm rendezvous is its own connection: its punch peer was negotiated through that
    /// rendezvous, so a dial through another may not ride it.
    realm: Option<Box<ferrox_core::realm::Config>>,
    /// The mask and gecko window move the wire, so a different pair is a different connection.
    obfs: String,
    gecko: Option<(u16, u16)>,
    roots: Option<crate::config::HysteriaTls>,
    verify_names: Arc<[String]>,
    insecure: bool,
}

/// How long an unused connection may sit before a dial pays a fresh handshake: half of quiche's idle timeout, so a reuse always lands before either side closes it.
const REUSE_WINDOW: Duration = Duration::from_millis(crate::quic::IDLE_TIMEOUT_MS / 2);

static POOL: std::sync::OnceLock<Mutex<HashMap<Server, Vec<Pooled>>>> = std::sync::OnceLock::new();

fn pool() -> &'static Mutex<HashMap<Server, Vec<Pooled>>> {
    POOL.get_or_init(|| Mutex::new(HashMap::new()))
}

fn server_of(dial: &Dial) -> Server {
    Server {
        host: dial.host.clone(),
        address: dial.address.clone(),
        port: dial.port,
        cc: dial.config.cc.quiche_name(),
        auth: dial.config.auth.clone(),
        hop: dial.config.hop.clone(),
        quic: dial.config.quic,
        realm: dial.config.realm.clone(),
        obfs: dial.config.obfs_password.clone(),
        gecko: dial
            .config
            .gecko
            .map(|gecko| (gecko.min_pkt, gecko.max_pkt)),
        roots: dial.roots.clone(),
        verify_names: dial.verify_names.clone(),
        insecure: dial.config.insecure,
    }
}

/// Whether a pooled connection can still open a flow: quiche takes no new application data once a connection is closed, draining, or carrying a close in either direction.
fn usable(conn: &QuicheConnection) -> bool {
    !conn.is_closed()
        && !conn.is_draining()
        && conn.local_error().is_none()
        && conn.peer_error().is_none()
}

/// The connections a flow may ride, each with the stream id reserved to it; closed or stale entries are dropped here, so a dead handle never blocks a dial.
fn candidates(dial: &Dial) -> Vec<(Session, u64)> {
    let Ok(mut pool) = pool().lock() else {
        return Vec::new();
    };
    let key = server_of(dial);
    let now = Instant::now();
    let mut found = Vec::new();
    pool.retain(|server, entries| {
        entries.retain(|entry| {
            let live = entry.next_stream / 4 < crate::quic::MAX_STREAMS
                && now.saturating_duration_since(entry.used) < REUSE_WINDOW
                && entry.session.shared.lock().is_ok_and(|conn| usable(&conn));
            // A stale entry only leaves reuse eligibility: stopping its pump would strand a live flow.
            live
        });
        if *server == key {
            found = entries
                .iter_mut()
                .map(|entry| {
                    let stream = entry.next_stream;
                    entry.next_stream += 4;
                    entry.used = now;
                    (entry.session.clone(), stream)
                })
                .collect();
        }
        !entries.is_empty()
    });
    found
}

fn evict(dial: &Dial, session: &Session) {
    if let Some(driver) = &session.driver {
        driver.stop();
    }
    let Ok(mut pool) = pool().lock() else {
        return;
    };
    let Some(entries) = pool.get_mut(&server_of(dial)) else {
        return;
    };
    entries.retain(|entry| !Arc::ptr_eq(&entry.session.shared, &session.shared));
}

fn keep(dial: &Dial, session: Session, next_stream: u64) {
    let Ok(mut pool) = pool().lock() else {
        return;
    };
    pool.entry(server_of(dial)).or_default().push(Pooled {
        session,
        next_stream,
        used: Instant::now(),
    });
}

#[cfg(test)]
pub(crate) fn handshake_count() -> usize {
    HANDSHAKES.load(std::sync::atomic::Ordering::Relaxed)
}

/// Closes every pooled connection so a test can watch the next dial pay a fresh handshake.
#[cfg(test)]
pub(crate) fn close_pooled() {
    let Ok(pool) = pool().lock() else {
        return;
    };
    for entry in pool.values().flatten() {
        if let Some(driver) = &entry.session.driver {
            driver.stop();
        }
        if let Ok(mut conn) = entry.session.shared.lock() {
            let _ = conn.close(false, 0, b"pool closed by test");
        }
    }
}

pub(crate) fn open(dial: &Dial, header: &[u8], reply: usize) -> Option<Flow> {
    open_pooled(dial, header, reply)
}

/// A flow's read in a lane's shape: one turn, `WouldBlock` when it waited, so the relay hands its
/// worker back rather than parking inside `Read`.
pub(crate) struct FlowRead(Flow);

impl FlowRead {
    #[must_use]
    pub(crate) fn new(flow: Flow) -> Self {
        Self(flow)
    }
}

impl Read for FlowRead {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self.0.read_step(buf)? {
            Some(n) => Ok(n),
            None => Err(std::io::Error::from(std::io::ErrorKind::WouldBlock)),
        }
    }
}

/// A flow over the outbound's live connection when a stream opens on it, a fresh handshake otherwise; a pooled connection that stopped opening is dropped where it is found.
fn open_pooled(dial: &Dial, header: &[u8], reply: usize) -> Option<Flow> {
    for (session, stream) in candidates(dial) {
        if let Some(flow) = open_flow_with_reply(&session, stream, header, reply) {
            return Some(flow);
        }
        if session.shared.lock().is_ok_and(|conn| !usable(&conn)) {
            evict(dial, &session);
        }
    }
    let mut session = connect(dial)?;
    let driver = Driver::new();
    driver.attach(&mut session);
    let Some(flow) = open_flow_with_reply(&session, FIRST_FLOW_STREAM, header, reply) else {
        driver.stop();
        return None;
    };
    keep(dial, session, FIRST_FLOW_STREAM + 4);
    Some(flow)
}

pub(crate) fn dial_vless(
    client: &Connection,
    dial: &Dial,
    id: &[u8; 16],
    target: &crate::proxy::Destination,
) {
    let header = crate::proxy::vless_header(id, 1, target);
    dial_header(client, dial, &header, 2);
}

pub(crate) fn dial_header(client: &Connection, dial: &Dial, header: &[u8], reply: usize) {
    let Some(flow) = open_pooled(dial, header, reply) else {
        return;
    };
    relay(client, &flow);
}

/// The close a relay runs when both lanes end, and the listener count it leaves so shutdown stops
/// waiting only once the lanes that still hold its socket are gone.
fn relay_finish(flow: &Flow) -> Box<dyn FnOnce() + Send> {
    let closer = flow.clone();
    match flow.drain.clone() {
        Some(drain) => {
            drain.enter();
            Box::new(move || {
                closer.close();
                drain.leave();
            })
        }
        None => Box::new(move || closer.close()),
    }
}

pub(crate) fn relay(tcp: &Connection, flow: &Flow) {
    let Ok(mut tcp_read) = tcp.try_clone() else {
        return;
    };
    let Ok(mut tcp_write) = tcp.try_clone() else {
        return;
    };
    // A read nobody bounded cannot hand its lane back: an unarmed caller takes the poll grain.
    if tcp_read.read_timeout().ok().flatten().is_none() {
        let _ = tcp_read.set_read_timeout(Some(crate::budgets::RELAY_POLL));
    }
    let done = crate::proxy::RelayFinish::new(false, Arc::new(|| {}), Some(relay_finish(flow)));
    if flow.drain.is_none() {
        crate::proxy::track_relay(&done);
    }

    let mut up = flow.clone();
    let forward = Arc::clone(&done);
    let mut buffer = crate::proxy::RelayBuf::new();
    crate::proxy::lane_pool::submit(
        Box::new(move || {
            let next = match tcp_read.read(buffer.as_mut()) {
                Ok(0) => Next::Done,
                Ok(n) => {
                    if up.write_all(buffer.filled(n)).is_ok() {
                        Next::More
                    } else {
                        Next::Done
                    }
                }
                Err(error) if crate::proxy::is_timeout(&error) => {
                    if forward.ended_and_idle(crate::budgets::RELAY_RESPONSE_IDLE) {
                        Next::Done
                    } else {
                        buffer.release();
                        Next::Idle
                    }
                }
                Err(_) => Next::Done,
            };
            if next == Next::Idle {
                crate::proxy::note_wait_finish(&forward);
            }
            if next == Next::Done {
                up.close();
            }
            next
        }),
        Box::new({
            let done = Arc::clone(&done);
            move || {
                done.mark_ended();
                done.lane_done();
            }
        }),
    );

    let mut back = flow.clone();
    let backward = Arc::clone(&done);
    let mut buffer = crate::proxy::RelayBuf::new();
    crate::proxy::lane_pool::submit(
        Box::new(move || {
            let next = match back.read_step(buffer.as_mut()) {
                Ok(Some(0)) | Err(_) => Next::Done,
                Ok(Some(n)) => {
                    if tcp_write.write_all(buffer.filled(n)).is_ok() {
                        Next::More
                    } else {
                        Next::Done
                    }
                }
                Ok(None) => {
                    if backward.ended_and_idle(crate::budgets::RELAY_RESPONSE_IDLE) {
                        Next::Done
                    } else {
                        buffer.release();
                        Next::Idle
                    }
                }
            };
            if next == Next::Done {
                let _ = tcp_write.shutdown(Shutdown::Write);
            }
            next
        }),
        Box::new({
            let done = Arc::clone(&done);
            move || {
                done.mark_ended();
                done.lane_done();
            }
        }),
    );
}

/// A serving identity's QUIC config: the lane's transport tuning, its certificate list, and its congestion controller.
pub(crate) fn server_config(
    identity: &ferrox_core::tls::TlsServerConfig,
    cc: hysteria::Congestion,
    quic: Option<&hysteria::QuicParams>,
) -> Option<quiche::Config> {
    let mut config = crate::quic::tls_config(identity)?;
    config.set_application_protos(&[crate::quic::ALPN]).ok()?;
    crate::quic::apply_lane_congestion(&mut config, Some(cc), quic)?;
    // A bulk download starts at 400 packets: quiche's ten leaves the first window smaller than one flow's first read, and BBR then paces every ACK.
    config.set_initial_congestion_window_packets(400);
    // A served connection always carries an auth validator, and the reference enables the datagram lane exactly when one is present, so the lane is on unconditionally here; the depths are the peer's unsent-datagram queue, matching `udpMessageChanSize`.
    config.enable_dgram(true, 1024, 1024);
    if let Some(params) = quic {
        crate::quic::apply_hysteria_quic(&mut config, params, true);
        crate::quic::apply_hysteria_pacing(&mut config, params);
        config.set_max_send_udp_payload_size(crate::quic::MAX_DATAGRAM);
        config.set_max_recv_udp_payload_size(crate::quic::MAX_DATAGRAM);
    } else {
        // The served side carries the same ceilings as the dial: without them quiche's autotuner has no room above the initial window, and a peer's upload is paced by `window / rtt` for its whole life.
        crate::quic::tune_transport(&mut config);
        crate::quic::apply_path_mtu(&mut config, false);
    }
    Some(config)
}

pub(crate) type Serve = Arc<dyn Fn(Flow) + Send + Sync>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Standing {
    Pending,
    Authed,
    Cover,
}

/// One association's datagrams waiting on a background name resolution: raw wire datagrams in arrival order (already charged at drain), replayed through the same feed path once `target_peer` has the answer cached.
struct PendingUdp {
    address: String,
    queued: std::collections::VecDeque<bytes::Bytes>,
    bytes: usize,
    deadline: Instant,
}

/// Global cap on queued-behind-resolution wire bytes per inbound.
const MAX_PENDING_BYTES: usize = 256 * 1024;

struct Inbound {
    conn: Arc<Mutex<QuicheConnection>>,
    client_cid: Vec<u8>,
    initial_dcid: Vec<u8>,
    source_ids: Vec<Vec<u8>>,
    standing: Standing,
    settings_sent: bool,
    settings_done: bool,
    auth_buf: Vec<u8>,
    auth_fin: bool,
    wakes: Arc<Driver>,
    udp: HashMap<u32, UdpFlow>,
    /// Datagrams queued behind a name resolution that has not landed yet: the sweep never blocks on a lookup for them.
    pending: HashMap<u32, PendingUdp>,
    pending_bytes: usize,
    /// The listener's `brutalDown`, answered as this client's `hysteria-cc-rx` hint.
    cc_rx: u64,
    /// This client's uplink cap, the listener's `brutalUp`; zero leaves its uplink bucket unpaced.
    brutal_up: u64,
    /// The receive-rate bucket for this client's datagram downlink, at the lesser of the listener's hint and the client's advertised receive rate; `None` until auth (or when neither side advertised one).
    peer_pacer: Option<Arc<Mutex<Pacer>>>,
    /// The uplink bucket for this client's datagrams and TCP reads, at the listener's `brutalUp`; kept separate from the downlink bucket so directions cannot starve each other.
    rx_pacer: Option<Arc<Mutex<Pacer>>>,
    plan: Option<Arc<crate::proxy::RoutePlan>>,
}

/// One datagram association: the target socket the router relays through, the reassembly its inbound fragments run through, the last activity the idle reap watches, and the flag that tells its reader thread to end. A UDP socket cannot be shut down to wake a blocked read, so the reader polls on the timeout and watches the flag the reap sets.
struct UdpFlow {
    target: Arc<UdpSocket>,
    /// The target is dual-stack, so an IPv4 destination must be sent as its mapped IPv6 form.
    mapped: bool,
    defrag: Defrag,
    last: Instant,
    /// The last reply the reader thread took off the target: outbound-only activity must not reap a flow the peer is still answering on.
    heard: Arc<Mutex<Instant>>,
    stop: Arc<AtomicBool>,
    reader: Option<std::thread::JoinHandle<()>>,
}

fn answer_auth(
    conn: &mut QuicheConnection,
    sock: &crate::quic::Datagram,
    ok: bool,
    cc_rx: u64,
) -> bool {
    let mut raw = [0u8; 2050];
    let padding = ok.then(|| hysteria_padding(256, 2048, &mut raw));
    let mut block = Vec::with_capacity(AUTH_RESPONSE_ROOM + padding.map_or(0, str::len));
    if let Some(padding) = padding {
        hysteria::build_auth_response(true, cc_rx, padding, &mut block);
    } else {
        ferrox_core::foxy::hpack::qpack_literal_many(&[(":status", "404")], &mut block);
    }
    let mut frame = Vec::with_capacity(16 + block.len());
    frames::quic_varint(&mut frame, frames::H3_HEADERS);
    frames::quic_varint(&mut frame, block.len() as u64);
    frame.extend_from_slice(&block);
    crate::quic::stream_send_all(conn, sock, AUTH_STREAM, &frame, true, Instant::now())
}

/// Drains the client's HTTP/3 SETTINGS so the unread bytes never hold flow control, and reports the stream's FIN so the caller stops paying the call per packet.
fn drain_settings(conn: &mut QuicheConnection) -> bool {
    let mut room = Unfilled::<128>::new();
    loop {
        match conn.stream_recv(2, room.as_mut()) {
            Ok((0, _)) => return true,
            Ok(_) => {}
            Err(_) => return false,
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn serve_stream(
    shared: &Arc<Mutex<QuicheConnection>>,
    sock: &Arc<crate::quic::Datagram>,
    local: SocketAddr,
    stream: u64,
    serve: Option<&Serve>,
    peer: SocketAddr,
    masq: &Masquerade,
    wake: Arc<StreamWake>,
    send_wake: Arc<StreamWake>,
    pacer: Option<Arc<Mutex<Pacer>>>,
    rx_pacer: Option<Arc<Mutex<Pacer>>>,
) {
    let mut head = Vec::with_capacity(8);
    let mut room = Unfilled::<64>::new();
    let mut peer_fin = false;
    let deadline = Instant::now() + ORIGIN_TIMEOUT;
    let prefix = loop {
        if Instant::now() >= deadline || head.len() >= 8 {
            return;
        }
        let before = wake.seen();
        let read = {
            let Ok(mut conn) = shared.lock() else {
                return;
            };
            match conn.stream_recv(stream, room.as_mut()) {
                Ok((0, true)) => return,
                Ok((0, _)) | Err(quiche::Error::Done) => None,
                Ok((n, fin)) => {
                    peer_fin |= fin;
                    Some(n)
                }
                Err(_) => return,
            }
        };
        if let Some(n) = read {
            head.extend_from_slice(&room.as_mut()[..n]);
        } else {
            {
                let Ok(conn) = shared.lock() else {
                    return;
                };
                if conn.is_closed() {
                    return;
                }
            }
            wake.wait(before, STREAM_POLL);
            continue;
        }
        if head.is_empty() {
            continue;
        }
        let want = 1usize << usize::from(head[0] >> 6);
        if head.len() >= want {
            let Some(consumed) = hysteria::read_tcp_prefix(&head) else {
                // Not a hysteria flow prefix. A stream opening with an HTTP/3 frame type is a browser asking for a page in a flow's slot: answer it as the cover site. Any other prefix is dropped, exactly as an unreadable flow was.
                if matches!(
                    frames::quic_read(&head, &mut 0usize),
                    Some(kind) if kind == frames::H3_HEADERS || kind == frames::H3_DATA
                ) {
                    serve_masquerade_stream(shared, sock, stream, head, peer_fin, peer, masq);
                }
                return;
            };
            break consumed;
        }
    };
    let Some(serve) = serve else {
        return;
    };
    let mut flow = Flow::from_parts(
        Arc::clone(shared),
        Arc::clone(sock),
        local,
        stream,
        head,
        false,
        peer_fin,
    );
    if let Some(drain) = wake.drain.clone() {
        flow = flow.with_drain(drain);
    }
    flow = flow.with_write_pacer(pacer).with_read_pacer(rx_pacer);
    flow.wake = Some(wake);
    flow = flow.with_send_wake(send_wake);
    // The prefix stays in the buffer and the cursor steps over it, so no payload byte is moved.
    flow.at = prefix;
    serve(flow);
}

/// How long a masquerade origin may take to answer before the cover gives up and answers the bad-gateway line.
const ORIGIN_TIMEOUT: Duration = Duration::from_secs(5);

/// The most bytes a masquerade origin's reply may grow to before the reader stops, so a cover page never buffers without bound; the wire's own single-datagram ceiling is the natural cap.
const MASQ_BODY_CAP: usize = hysteria::MAX_UDP_PAYLOAD;

/// Answers a browser request that arrived on a flow slot: read the whole request off the stream, build the cover response, and finish the stream with it so the browser sees a complete reply while the connection stays up for its next request.
#[allow(clippy::too_many_arguments)]
fn serve_masquerade_stream(
    shared: &Arc<Mutex<QuicheConnection>>,
    sock: &Arc<crate::quic::Datagram>,
    stream: u64,
    seed: Vec<u8>,
    fin: bool,
    peer: SocketAddr,
    masq: &Masquerade,
) {
    let Some(request) = read_h3_request(shared, stream, seed, fin) else {
        let Ok(mut conn) = shared.lock() else {
            return;
        };
        let _ = conn.stream_shutdown(stream, quiche::Shutdown::Read, 0);
        let _ = conn.stream_shutdown(stream, quiche::Shutdown::Write, 0);
        crate::quic::flush_egress(&mut conn, sock);
        return;
    };
    let peer = peer.to_string();
    let mut reply = Vec::new();
    masq_bytes(masq, &request, Some(&peer), &mut reply);
    let deadline = Instant::now() + crate::quic::SEND_WAIT;
    if !crate::quic::stream_send_all_parked(shared, sock, stream, &reply, true, deadline) {
        let Ok(mut conn) = shared.lock() else {
            return;
        };
        let _ = conn.stream_shutdown(stream, quiche::Shutdown::Write, 0);
        crate::quic::flush_egress(&mut conn, sock);
    }
}

/// Reads a browser's HTTP/3 request off a stream the router has already begun: the bytes in `buf` first, then whatever still arrives. A request whose headers are whole and which declares no body returns at once, so a keep-alive stream the browser leaves open never blocks the cover; a body is drained only until its declared length or the stream's finish.
fn read_h3_request(
    shared: &Arc<Mutex<QuicheConnection>>,
    stream: u64,
    mut buf: Vec<u8>,
    mut fin: bool,
) -> Option<hysteria::H3Request> {
    let mut room = Unfilled::<4096>::new();
    let deadline = Instant::now() + ORIGIN_TIMEOUT;
    loop {
        if Instant::now() >= deadline {
            return assemble_request(&buf).filter(|request| request_complete(request, fin));
        }
        if let Some(request) = assemble_request(&buf)
            && request_complete(&request, fin)
        {
            return Some(request);
        }
        if buf.len() >= HEAD_CAP {
            return assemble_request(&buf).filter(|request| request_complete(request, fin));
        }
        let read_fin = {
            let Ok(mut conn) = shared.lock() else {
                return None;
            };
            if conn.is_closed() {
                return assemble_request(&buf).filter(|request| request_complete(request, fin));
            }
            match conn.stream_recv(stream, room.as_mut()) {
                Ok((0, fin)) => fin,
                Ok((n, fin)) => {
                    buf.extend_from_slice(&room.as_mut()[..n]);
                    fin
                }
                Err(quiche::Error::Done) => false,
                Err(_) => return None,
            }
        };
        fin |= read_fin;
        if fin {
            return assemble_request(&buf).filter(|request| request_complete(request, true));
        }
        std::thread::sleep(STREAM_POLL);
    }
}

fn request_complete(request: &hysteria::H3Request, fin: bool) -> bool {
    let mut declared = None;
    for (name, value) in &request.headers {
        if !name.eq_ignore_ascii_case("content-length") {
            continue;
        }
        let Ok(length) = value.trim().parse::<usize>() else {
            return false;
        };
        if declared.is_some_and(|declared| declared != length) {
            return false;
        }
        declared = Some(length);
    }
    declared.map_or(fin, |length| request.body.len() == length)
}

/// Walks a request stream's HTTP/3 frames once: the first `HEADERS` block becomes the request line and fields, and every `DATA` payload that follows becomes the body. `None` while any frame is still incomplete, so the reader keeps waiting rather than answering a half request.
fn assemble_request(bytes: &[u8]) -> Option<hysteria::H3Request> {
    let mut at = 0usize;
    let mut request: Option<hysteria::H3Request> = None;
    while let Some(frame) = frames::h3_frame(bytes, &mut at) {
        let end = at + frame.length as usize;
        let payload = bytes.get(at..end)?;
        match frame.kind {
            frames::H3_HEADERS if request.is_none() => {
                request = hysteria::parse_h3_request(payload);
            }
            frames::H3_DATA => {
                if let Some(request) = request.as_mut() {
                    request.body.extend_from_slice(payload);
                }
            }
            _ => {}
        }
        at = end;
    }
    request
}

/// Builds the HTTP/3 cover response for one request, dispatching on the configured masquerade type: a not-found, a canned line, a static file, or a reverse-proxied origin. The caller finishes the stream with these bytes.
fn masq_bytes(
    masq: &Masquerade,
    request: &hysteria::H3Request,
    peer: Option<&str>,
    out: &mut Vec<u8>,
) {
    match masq {
        Masquerade::NotFound => not_found(out),
        Masquerade::Response {
            status,
            headers,
            body,
        } => {
            let fields: Vec<(&str, &str)> = headers
                .iter()
                .map(|(name, value)| (name.as_str(), value.as_str()))
                .collect();
            hysteria::encode_h3_response(*status, &fields, body, out);
        }
        Masquerade::File { dir } => serve_file(dir, request, out),
        Masquerade::Proxy {
            url,
            rewrite_host,
            x_forwarded,
            insecure,
        } => serve_proxy(
            url,
            *rewrite_host,
            *x_forwarded,
            *insecure,
            request,
            peer,
            out,
        ),
    }
}

/// The plain not-found line the reference cover answers with, reused as the miss for a static file and the default type.
fn not_found(out: &mut Vec<u8>) {
    hysteria::encode_h3_response(
        404,
        &[("content-type", "text/plain; charset=utf-8")],
        b"404 page not found\n",
        out,
    );
}

/// Serves one static file under `dir` to a browser request, refusing any path that steps out of the root. A directory yields its `index.html`, else a minimal listing; an escaping, missing, or unreadable path yields the not-found.
fn serve_file(dir: &str, request: &hysteria::H3Request, out: &mut Vec<u8>) {
    let Some(root) = std::fs::canonicalize(dir).ok() else {
        return not_found(out);
    };
    let Some(path) = safe_path(dir, &request.path).and_then(|path| contained(&root, &path)) else {
        return not_found(out);
    };
    if path.is_dir() {
        let index = path.join("index.html");
        if let Some(index) = contained(&root, &index)
            && let Ok(bytes) = read_cover(&index)
        {
            let kind = hysteria::content_type(&index.to_string_lossy());
            return hysteria::encode_h3_response(200, &[("content-type", kind)], &bytes, out);
        }
        let listing = directory_listing(&path);
        return hysteria::encode_h3_response(
            200,
            &[("content-type", "text/html; charset=utf-8")],
            listing.as_bytes(),
            out,
        );
    }
    let kind = hysteria::content_type(&path.to_string_lossy());
    match read_cover(&path) {
        Ok(bytes) => hysteria::encode_h3_response(200, &[("content-type", kind)], &bytes, out),
        Err(_) => not_found(out),
    }
}

const MAX_COVER_FILE: u64 = 16 * 1024 * 1024;

fn read_cover(path: &std::path::Path) -> std::io::Result<Vec<u8>> {
    use std::io::Read as _;
    let mut file = std::fs::File::open(path)?;
    if file.metadata()?.len() > MAX_COVER_FILE {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "cover file too large",
        ));
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// Resolves a real path and keeps it only when it still lies under `root`, so a symlink inside the cover directory cannot name a file outside it.
fn contained(root: &std::path::Path, path: &std::path::Path) -> Option<std::path::PathBuf> {
    let real = path.canonicalize().ok()?;
    real.starts_with(root).then_some(real)
}

/// Resolves a browser `:path` to a file under `root`, percent-decoding it and rejecting any `..` step, so the served path never climbs above the masquerade directory. A leading slash names the directory's own root, not the filesystem's.
fn safe_path(root: &str, path: &str) -> Option<std::path::PathBuf> {
    let trimmed = path.split(['?', '#']).next().unwrap_or(path);
    let decoded = percent_decode(trimmed)?;
    let mut joined = std::path::PathBuf::from(root);
    for segment in decoded.split('/') {
        match segment {
            "" | "." => {}
            ".." => return None,
            other => {
                if other.contains('\\') || other.contains('\0') {
                    return None;
                }
                joined.push(other);
            }
        }
    }
    Some(joined)
}

/// A minimal HTML directory listing, used only when a masquerade directory has no `index.html`: enough of a page to pass as a static site's index.
fn directory_listing(dir: &std::path::Path) -> String {
    let name = dir.to_string_lossy();
    let mut html = format!(
        "<!doctype html><html><head><title>Index of {name}</title></head><body><h1>Index of {name}</h1><ul>"
    );
    let Ok(entries) = std::fs::read_dir(dir) else {
        html.push_str("</ul></body></html>");
        return html;
    };
    let mut names: Vec<String> = entries
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    for entry in names {
        let esc = html_escape(&entry);
        let href = href_escape(&entry);
        html.push_str("<li><a href=\"");
        html.push_str(&href);
        html.push_str("\">");
        html.push_str(&esc);
        html.push_str("</a></li>");
    }
    html.push_str("</ul></body></html>");
    html
}

/// The characters that must not leak raw into a listing's HTML, so a crafted filename cannot inject markup into the cover page.
fn html_escape(text: &str) -> String {
    if !text
        .bytes()
        .any(|byte| matches!(byte, b'&' | b'<' | b'>' | b'"'))
    {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len());
    let mut start = 0;
    for (at, &byte) in text.as_bytes().iter().enumerate() {
        let escaped = match byte {
            b'&' => "&amp;",
            b'<' => "&lt;",
            b'>' => "&gt;",
            b'"' => "&quot;",
            _ => continue,
        };
        if start < at {
            out.push_str(&text[start..at]);
        }
        out.push_str(escaped);
        start = at + 1;
    }
    if start < text.len() {
        out.push_str(&text[start..]);
    }
    out
}

/// Percent-encodes one path segment for a listing's href, so a name with `#`, `?` or a space names the file rather than changing the URL.
fn href_escape(text: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(text.len());
    let mut start = 0;
    for (at, &byte) in text.as_bytes().iter().enumerate() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            continue;
        }
        if start < at {
            out.push_str(&text[start..at]);
        }
        out.push('%');
        out.push(HEX[usize::from(byte >> 4)] as char);
        out.push(HEX[usize::from(byte & 0x0f)] as char);
        start = at + 1;
    }
    if start < text.len() {
        out.push_str(&text[start..]);
    }
    out
}

/// Percent-decodes a URL path; a `%` not followed by two hex digits is not valid and rejects the whole path, so a half-decoded traversal never slips through. A path with no escape is already the text it decodes to, so it is lent back rather than copied into a buffer the copy would leave unchanged — the browser's own request line almost never escapes anything.
fn percent_decode(input: &str) -> Option<std::borrow::Cow<'_, str>> {
    if !input.as_bytes().contains(&b'%') {
        return Some(std::borrow::Cow::Borrowed(input));
    }
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0usize;
    while at < bytes.len() {
        let Some(hit) = ferrox_core::foxy::octet_in(bytes, at, b'%') else {
            out.extend_from_slice(&bytes[at..]);
            break;
        };
        out.extend_from_slice(&bytes[at..hit]);
        let hi = hex_val(*bytes.get(hit + 1)?)?;
        let lo = hex_val(*bytes.get(hit + 2)?)?;
        out.push(hi << 4 | lo);
        at = hit + 3;
    }
    String::from_utf8(out).ok().map(std::borrow::Cow::Owned)
}

fn hex_val(byte: u8) -> Option<u8> {
    ferrox_core::hex::digit(byte)
}

/// The origin fields an HTTP/3 answer may carry: the fixed hop-by-hop set plus every name the
/// origin's own `Connection` field lists, with the connection tokens read once instead of once per
/// field.
fn response_fields(headers: &[(String, String)]) -> Vec<(&str, &str)> {
    let connection: Vec<&str> = headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("connection"))
        .flat_map(|(_, value)| value.split(',').map(str::trim))
        .collect();
    headers
        .iter()
        .filter(|(name, _)| {
            !is_hop_by_hop(name)
                && !connection
                    .iter()
                    .any(|token| name.eq_ignore_ascii_case(token))
        })
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect()
}

/// Forwards a browser request to a masquerade origin over a hand-written HTTP/1.1 exchange and re-emits the reply as HTTP/3, dropping the origin's hop-by-hop headers. One connection per request, closed on the origin's `connection: close`; any failure to reach or parse the origin answers the bad-gateway line.
fn serve_proxy(
    url: &str,
    rewrite_host: bool,
    x_forwarded: bool,
    insecure: bool,
    request: &hysteria::H3Request,
    peer: Option<&str>,
    out: &mut Vec<u8>,
) {
    match fetch_origin(url, request, rewrite_host, x_forwarded, insecure, peer) {
        Some(origin) => {
            let fields = response_fields(&origin.headers);
            hysteria::encode_h3_response(origin.status, &fields, &origin.body, out);
        }
        None => hysteria::encode_h3_response(
            502,
            &[("content-type", "text/plain; charset=utf-8")],
            b"502 Bad Gateway\n",
            out,
        ),
    }
}

/// Dials the origin `url` names and runs one HTTP/1.1 exchange: `unix` connects a socket at the path, `http` resolves host and port, and `https` wraps that TCP dial in the client TLS the relay already speaks — verifying against the platform roots, or accepting the chain as presented when the cover names `insecure`. Any scheme this build cannot reach answers bad-gateway rather than a silent downgrade.
fn fetch_origin(
    url: &str,
    request: &hysteria::H3Request,
    rewrite_host: bool,
    x_forwarded: bool,
    insecure: bool,
    peer: Option<&str>,
) -> Option<hysteria::OriginResponse> {
    let (scheme, rest) = url.split_once("://")?;
    let authority = if scheme == "unix" {
        rest
    } else {
        rest.split(['/', '?', '#']).next().unwrap_or(rest)
    };
    let head = origin_request(
        request,
        authority,
        rewrite_host,
        x_forwarded,
        peer,
        scheme == "http",
    );
    match scheme {
        "unix" | "http" => exchange_plain(scheme, rest, &head),
        "https" => exchange_tls(rest, &head, insecure),
        _ => None,
    }
}

/// The trust a cover origin's TLS dial carries: `insecure` names no roots because the verifier accepts the chain as presented, while a verified dial reaches the platform anchors the rest of the build trusts. The server name is the authority host, so SNI and the name check share one view of it.
fn origin_tls_config(host: &str, insecure: bool) -> ferrox_core::tls::TlsConfig {
    ferrox_core::tls::TlsConfig {
        server_name: host.to_owned(),
        roots: if insecure {
            ferrox_core::tls::Anchors::default()
        } else {
            crate::quic::system_roots()
        },
        insecure,
        resumption: true,
        ..Default::default()
    }
}

/// Where an origin scheme dials, and the host an `https` cover carries as SNI: the authority's port defaults to the scheme's own, and one split feeds both the dial and the name check, so they cannot disagree about which host was reached. A scheme this build cannot dial, and an authority whose port is not a port, yield `None` — bad-gateway, never a silent downgrade.
fn origin_dial<'a>(scheme: &str, rest: &'a str) -> Option<(crate::conn::Target, &'a str)> {
    let host = rest.split('/').next().unwrap_or(rest);
    if scheme == "unix" {
        #[cfg(any(unix, windows))]
        {
            if rest.is_empty() {
                return None;
            }
            let target = crate::conn::Target::Unix(std::path::PathBuf::from(rest));
            return Some((target, host));
        }
        #[cfg(not(any(unix, windows)))]
        return None;
    }
    let port = match scheme {
        "http" => 80,
        "https" => 443,
        _ => return None,
    };
    let (host_only, port) = match host.rsplit_once(':') {
        Some((h, p)) => (h, p.parse().ok()?),
        None => (host, port),
    };
    let target = crate::conn::target_from_host_port(host_only, port).ok()?;
    Some((target, host_only))
}

/// The seam's dial for an origin target, every leg of the exchange inside the budget: the connect gets the bound the reads already had, so an origin a firewall pins answers bad-gateway in five seconds instead of parking the stream handler for the kernel's own retransmission — and the request write gets one, so an origin that accepts but never reads cannot hold the cover open either.
fn dial_origin(target: &crate::conn::Target) -> Option<Connection> {
    let stream = crate::conn::connect(target, ORIGIN_TIMEOUT).ok()?;
    let _ = stream.set_read_timeout(Some(ORIGIN_TIMEOUT));
    let _ = stream.set_write_timeout(Some(ORIGIN_TIMEOUT));
    Some(stream)
}

/// Runs one closed exchange over plain TCP, or over the socket an origin path names, since the seam dials either family the same bounded way.
fn exchange_plain(scheme: &str, rest: &str, head: &[u8]) -> Option<hysteria::OriginResponse> {
    let (target, _) = origin_dial(scheme, rest)?;
    let mut stream = dial_origin(&target)?;
    stream.write_all(head).ok()?;
    stream.flush().ok()?;
    read_origin(&mut stream, head)
}

/// Runs one closed exchange over the client TLS session the relay already speaks: the same authority split and default port as the plain dial, then the request written and the reply read through the encrypted stream, so a cover that dials a real site carries its bytes no further than any other origin answer.
fn exchange_tls(rest: &str, head: &[u8], insecure: bool) -> Option<hysteria::OriginResponse> {
    let (target, host) = origin_dial("https", rest)?;
    let stream = dial_origin(&target)?;
    let mut tls = ferrox_core::tls::connect(&origin_tls_config(host, insecure), stream).ok()?;
    tls.write_all(head).ok()?;
    tls.flush().ok()?;
    read_origin(&mut tls, head)
}

/// Rebuilds the browser request as an HTTP/1.1 exchange line: the method and path, a `Host` from the origin or the request's own authority, the request's ordinary headers minus the hop-by-hop ones, and the forwarded headers when asked. The body follows its copied `content-length`.
fn origin_request(
    request: &hysteria::H3Request,
    authority: &str,
    rewrite_host: bool,
    x_forwarded: bool,
    peer: Option<&str>,
    withhold_credentials: bool,
) -> Vec<u8> {
    let host = if rewrite_host || request.authority.is_empty() {
        authority
    } else {
        &request.authority
    };
    let target = if request.path.is_empty() {
        "/"
    } else {
        request.path.as_str()
    };
    let method = if request.method.is_empty() {
        "GET"
    } else {
        request.method.as_str()
    };
    let mut head = Vec::with_capacity(256 + request.body.len());
    head.extend_from_slice(method.as_bytes());
    head.push(b' ');
    head.extend_from_slice(target.as_bytes());
    head.extend_from_slice(b" HTTP/1.1\r\nHost: ");
    head.extend_from_slice(host.as_bytes());
    head.extend_from_slice(b"\r\n");
    let mut has_content_length = false;
    for (name, value) in &request.headers {
        if is_hop_by_hop(name) || (withhold_credentials && is_credential_header(name)) {
            continue;
        }
        has_content_length |= name.eq_ignore_ascii_case("content-length");
        head.extend_from_slice(name.as_bytes());
        head.extend_from_slice(b": ");
        head.extend_from_slice(value.as_bytes());
        head.extend_from_slice(b"\r\n");
    }
    if !has_content_length && !request.body.is_empty() {
        let _ = write!(&mut head, "Content-Length: {}\r\n", request.body.len());
    }
    if x_forwarded {
        if let Some(for_ip) = peer {
            let _ = write!(&mut head, "X-Forwarded-For: {for_ip}\r\n");
        }
        let _ = write!(&mut head, "X-Forwarded-Proto: https\r\n");
    }
    let _ = write!(&mut head, "Connection: close\r\n");
    head.extend_from_slice(b"\r\n");
    head.extend_from_slice(&request.body);
    head
}

/// Browser credentials a plaintext origin must not receive, since the cover hop is not encrypted.
fn is_credential_header(name: &str) -> bool {
    match name.len() {
        6 => name.eq_ignore_ascii_case("cookie"),
        13 => name.eq_ignore_ascii_case("authorization"),
        _ => false,
    }
}

/// A header that belongs to one hop only and must not be copied onto an origin request or back to the browser.
fn is_hop_by_hop(name: &str) -> bool {
    match name.len() {
        2 => name.eq_ignore_ascii_case("te"),
        7 => name.eq_ignore_ascii_case("trailer") || name.eq_ignore_ascii_case("upgrade"),
        10 => name.eq_ignore_ascii_case("connection") || name.eq_ignore_ascii_case("keep-alive"),
        16 => name.eq_ignore_ascii_case("proxy-connection"),
        17 => name.eq_ignore_ascii_case("transfer-encoding"),
        18 => name.eq_ignore_ascii_case("proxy-authenticate"),
        19 => name.eq_ignore_ascii_case("proxy-authorization"),
        _ => false,
    }
}

/// Reads an origin's whole HTTP/1.1 reply to its close, then reduces it to status, headers, and body; the buffered bytes stop at the cover's cap so a runaway origin never exhausts memory.
/// Whether the final response head names its own body length, so a probe timeout cannot mean the body continues past the cap.
fn origin_frames_its_body(raw: &[u8]) -> bool {
    let mut rest = raw;
    loop {
        let Some(end) = ferrox_core::foxy::head_end(rest) else {
            return false;
        };
        let head = &rest[..end];
        if informational_head(head) {
            rest = &rest[end + 4..];
            continue;
        }
        return head.split(|byte| *byte == b'\n').any(|line| {
            let Some(colon) = ferrox_core::foxy::octet_in(line, 0, b':') else {
                return false;
            };
            let name = &line[..colon];
            let value = &line[colon + 1..];
            name.eq_ignore_ascii_case(b"content-length")
                || (name.eq_ignore_ascii_case(b"transfer-encoding")
                    && value
                        .windows(7)
                        .any(|window| window.eq_ignore_ascii_case(b"chunked")))
        });
    }
}

/// A `1xx` head carries no body, so the next block is the final response.
fn informational_head(head: &[u8]) -> bool {
    let Some(line) = head.split(|byte| *byte == b'\n').next() else {
        return false;
    };
    line.split(u8::is_ascii_whitespace)
        .nth(1)
        .and_then(|code| std::str::from_utf8(code).ok())
        .and_then(|code| code.parse::<u16>().ok())
        .is_some_and(|code| (100..200).contains(&code))
}

fn read_origin<R: Read>(stream: &mut R, head: &[u8]) -> Option<hysteria::OriginResponse> {
    let mut raw = Vec::new();
    let mut chunk = [0u8; 8 * 1024];
    let mut clipped = false;
    let mut probe_failed = false;
    let mut read_error = false;
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => {
                read_error = true;
                break;
            }
            Ok(n) => {
                if raw.len() + n > MASQ_BODY_CAP {
                    clipped = true;
                    break;
                }
                raw.extend_from_slice(&chunk[..n]);
                if raw.len() == MASQ_BODY_CAP {
                    let mut extra = [0u8; 1];
                    (clipped, probe_failed) = loop {
                        match stream.read(&mut extra) {
                            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                            Ok(0) => break (false, false),
                            Ok(_) => break (true, false),
                            Err(_) => break (false, true),
                        }
                    };
                    break;
                }
            }
        }
    }
    let method = head
        .split(|&byte| byte == b' ')
        .next()
        .and_then(|method| std::str::from_utf8(method).ok())
        .unwrap_or("");
    let parsed = hysteria::parse_origin_response(&raw, method);
    if read_error && !origin_frames_its_body(&raw) {
        return None;
    }
    let indeterminate_close = probe_failed && !origin_frames_its_body(&raw);
    if clipped || indeterminate_close || (parsed.is_none() && raw.len() >= MASQ_BODY_CAP) {
        return Some(hysteria::OriginResponse {
            status: 502,
            headers: vec![(
                "content-type".to_owned(),
                "text/plain; charset=utf-8".to_owned(),
            )],
            body: b"502 origin response too large\n".to_vec(),
        });
    }
    parsed
}

/// A target socket of either family: a dual-stack socket reaches both, and a platform without one falls back to the family the first destination named.
fn bind_target(peer: SocketAddr) -> Option<UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    // A configured source or socket option pins this lane's egress: a dual-stack wildcard socket would ignore both and let either family leave from a native address.
    if let Ok(Some(source)) = crate::proxy::flow_source() {
        return crate::proxy::flow_udp_socket(source.is_ipv6());
    }
    if crate::proxy::flow_sockopts().is_some() {
        return crate::proxy::flow_udp_socket(peer.is_ipv6());
    }
    let dual = (|| {
        let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP)).ok()?;
        socket.set_only_v6(false).ok()?;
        let address = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0);
        socket.bind(&address.into()).ok()?;
        Some(UdpSocket::from(socket))
    })();
    dual.or_else(|| {
        UdpSocket::bind(if peer.is_ipv6() {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        })
        .ok()
    })
}

/// The longest text a socket address takes: a mixed IPv6 with a port is 48 bytes.
const ADDR_ROOM: usize = 64;

/// The address as the wire spells it, formatted into the caller's room so a reply's source costs no heap.
fn address_of(addr: SocketAddr, room: &mut [u8; ADDR_ROOM]) -> Option<&str> {
    let mut cursor = &mut room[..];
    write!(cursor, "{addr}").ok()?;
    let len = ADDR_ROOM - cursor.len();
    std::str::from_utf8(&room[..len]).ok()
}

/// A dual-stack target spells an IPv4 peer as a mapped IPv6 address; send it back as IPv4 so the reply carries the destination the client named.
fn target_addr(mapped: bool, peer: SocketAddr) -> SocketAddr {
    if mapped && let SocketAddr::V4(v4) = peer {
        return SocketAddr::new(IpAddr::V6(v4.ip().to_ipv6_mapped()), v4.port());
    }
    peer
}

/// The reply's source with a dual-stack mapped IPv4 normalized back to IPv4.
fn wire_addr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => v6
            .ip()
            .to_ipv4_mapped()
            .map_or(addr, |ip| SocketAddr::new(IpAddr::V4(ip), v6.port())),
        SocketAddr::V4(_) => addr,
    }
}

/// Names whose background resolution is already running, so a datagram flood to one fresh name spawns one resolver thread, not one per packet.
static RESOLVING: std::sync::OnceLock<Mutex<std::collections::HashSet<String>>> =
    std::sync::OnceLock::new();

/// Clears a name's in-flight marker when its background resolution ends, however it ends.
struct ResolvingGuard(String);

impl Drop for ResolvingGuard {
    fn drop(&mut self) {
        resolving().remove(&self.0);
    }
}

/// Cap on concurrent background resolutions: distinct fresh names from one authenticated client must not accumulate one live resolver thread per name (the installed-resolver branch bypasses the bounded system pool).
const RESOLVING_CAP: usize = 512;

fn resolving() -> std::sync::MutexGuard<'static, std::collections::HashSet<String>> {
    RESOLVING
        .get_or_init(|| Mutex::new(std::collections::HashSet::new()))
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// A datagram address as the wire spells it: a literal needs no resolver, and a hostname rides the installed resolver (bounded and cached), never a fresh system lookup per datagram. A cache miss never resolves on the caller's thread (the router sweep): it drops this datagram and resolves in the background, so the client's retry lands on the populated cache.
fn target_peer(address: &str) -> Option<SocketAddr> {
    if let Ok(addr) = address.parse::<SocketAddr>() {
        return Some(addr);
    }
    let (host, port) = address.rsplit_once(':')?;
    let host = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    let port: u16 = port.parse().ok()?;
    if let Some(addrs) = crate::proxy::cached_lookup(host, port) {
        return addrs.first().copied();
    }
    let key = format!("{host}:{port}");
    if resolving().len() < RESOLVING_CAP && resolving().insert(key.clone()) {
        let host = host.to_owned();
        let guard_key = key.clone();
        let spawned = std::thread::Builder::new()
            .name("ferrox-resolve-peer".to_owned())
            .spawn(move || {
                let _guard = ResolvingGuard(guard_key);
                // Installed-resolver-first (hosts, filters, bootstrap-global preference), remembered whole: a system-only answer here would bypass the operator's DNS and poison the cache for every later dialer.
                if let Some(addrs) =
                    crate::proxy::resolve_name_all_watching(&host, port, true, None)
                    && !addrs.is_empty()
                {
                    crate::proxy::remember_lookup(&host, port, &addrs);
                }
            });
        if spawned.is_err() {
            resolving().remove(&key);
        }
    }
    None
}

/// Resolve a new association's name before opening it, so the client's first datagram is not spent teaching the cache its answer.
#[cfg(test)]
fn target_peer_blocking(address: &str) -> Option<SocketAddr> {
    if let Ok(addr) = address.parse::<SocketAddr>() {
        return Some(addr);
    }
    let (host, port) = address.rsplit_once(':')?;
    let host = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    let port: u16 = port.parse().ok()?;
    if let Some(addrs) = crate::proxy::cached_lookup(host, port) {
        return addrs.first().copied();
    }
    let addrs = crate::proxy::resolve_name_all_watching(host, port, true, None)?;
    if addrs.is_empty() {
        return None;
    }
    crate::proxy::remember_lookup(host, port, &addrs);
    addrs.first().copied()
}

/// Bring one datagram association up over a target socket of either family, and hand a reader thread the same socket so its replies return over the lane. `None` when no socket can be raised, and the datagram is then dropped.
fn open_udp(
    shared: &Arc<Mutex<QuicheConnection>>,
    sock: &Arc<crate::quic::Datagram>,
    session: u32,
    peer: SocketAddr,
    pacer: Option<Arc<Mutex<Pacer>>>,
) -> Option<UdpFlow> {
    let target = bind_target(peer)?;
    target.set_read_timeout(Some(UDP_POLL)).ok()?;
    let mapped = target.local_addr().is_ok_and(|local| local.is_ipv6());
    let target = Arc::new(target);
    let stop = Arc::new(AtomicBool::new(false));
    let heard = Arc::new(Mutex::new(Instant::now()));
    let reader = std::thread::spawn({
        let shared = Arc::clone(shared);
        let sock = Arc::clone(sock);
        let target = Arc::clone(&target);
        let stop = Arc::clone(&stop);
        let heard = Arc::clone(&heard);
        move || udp_reader(&shared, &sock, &target, &stop, &heard, pacer, session)
    });
    Some(UdpFlow {
        target,
        mapped,
        defrag: Defrag::new(),
        last: Instant::now(),
        heard,
        stop,
        reader: Some(reader),
    })
}

/// Read the target socket and put every reply back on the lane, fragmenting to the peer's writable datagram size so a large response still arrives: one packet id per reply, its fragments sharing it, exactly as the client sends to us. A read that only timed out checks whether the reap or the closed connection told it to stop, so the thread lives no longer than one poll past its association.
#[allow(clippy::too_many_arguments, clippy::needless_pass_by_value)]
fn udp_reader(
    shared: &Arc<Mutex<QuicheConnection>>,
    sock: &Arc<crate::quic::Datagram>,
    target: &Arc<UdpSocket>,
    stop: &AtomicBool,
    heard: &Arc<Mutex<Instant>>,
    pacer: Option<Arc<Mutex<Pacer>>>,
    session: u32,
) {
    // One buffer for a whole target reply and one for the wire, both kept at capacity across the association's life so a steady relay never reallocates; the fragments view `buf`, so they are rebuilt each read rather than carried.
    let mut buf = crate::proxy::udp_buffer();
    let mut wire = Vec::new();
    let mut packet = 0u16;
    let mut address_room = [0u8; ADDR_ROOM];
    loop {
        let (n, from) = match target.recv_from(&mut buf) {
            Ok(found) => found,
            Err(ref error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                let closed = shared.lock().map_or(true, |conn| conn.is_closed());
                if closed || stop.load(Ordering::Relaxed) {
                    break;
                }
                continue;
            }
            Err(_) => {
                stop.store(true, Ordering::Relaxed);
                break;
            }
        };
        *heard
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Instant::now();
        // Pace the downlink at the rate this client advertised, off the connection lock. An empty reply still costs one token, or a target answering empty datagrams loops recv→lock→send at line rate unpaced.
        let charged = n.max(1);
        if let Some(pacer) = &pacer
            && !pace_with(pacer, charged, stop)
        {
            break;
        }
        // Every exit below drops this reply undelivered: its charge is refunded like the send failures further down, or exits between pacing and sending leak tokens for traffic that never left.
        let refund_charged = |pacer: &Option<Arc<Mutex<Pacer>>>| {
            if let Some(pacer) = pacer {
                pacer
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .refund(charged);
            }
        };
        if stop.load(Ordering::Relaxed) {
            refund_charged(&pacer);
            break;
        }
        let Ok(mut conn) = shared.lock() else {
            refund_charged(&pacer);
            break;
        };
        if !reply_allowed(stop, &conn) {
            refund_charged(&pacer);
            break;
        }
        let Some(max) = conn.dgram_max_writable_len() else {
            refund_charged(&pacer);
            break;
        };
        let Some(address) = address_of(wire_addr(from), &mut address_room) else {
            refund_charged(&pacer);
            continue;
        };
        packet = packet.wrapping_add(1);
        let message = UdpMessage {
            session,
            packet,
            frag: 0,
            frags: 1,
            address,
            payload: &buf[..n],
        };
        let Ok(fragments) = hysteria::fragments_udp_allow_empty(&message, max) else {
            if let Some(pacer) = &pacer {
                pacer
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .refund(charged);
            }
            break;
        };
        // Attempted sends keep their charge even when some fragments fail (see the client writer): refunding failed sends makes failure-mode floods free. Fragment headers are charged by deficit here (immediate deduction, no sleep under the connection lock).
        for frag in fragments {
            wire.clear();
            hysteria::encode_udp_unchecked(&frag, &mut wire);
            if let Some(pacer) = &pacer {
                pacer
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .charge_deficit(wire.len() - frag.payload.len());
            }
            let _ = conn.dgram_send(&wire);
        }
        crate::quic::flush_egress(&mut conn, sock);
    }
}

/// The one datagram flow a client association currently relays: the session id its datagrams carry and the destination the socks front asked for, which is what a reply is re-wrapped with and checked against so a late packet for a retired destination cannot land on the new one.
struct Association {
    session_id: u32,
    destination: SocketAddr,
    address: String,
}

/// What the writer and the reader of one client association share: the flow now relayed, the reassembly its fragments feed, and the client address the lane is pinned to, stored once so neither path takes a lock to read it. Only the writer rotates a flow, and only after the connection lock is held, so the reader never relays against a half-applied change and a retired flow's late datagrams land on the floor rather than on the new association.
struct Lane {
    state: Mutex<LaneState>,
    source: OnceLock<SocketAddr>,
}

/// The association and the reassembly retired and raised together: one lock, so a reader that gets the flow also gets the reassembly that flow's fragments feed.
#[derive(Default)]
struct LaneState {
    flow: Option<Association>,
    defrag: Defrag,
}

/// Rotate the lane under the writer's state guard: the pinned source is stored with the association, the retired reassembly is dropped, and a reply cannot pair a retired flow with a new source.
fn rotate(lane: &Lane, state: &mut LaneState, association: Association, source: SocketAddr) {
    state.flow = Some(association);
    state.defrag = Defrag::new();
    let _ = lane.source.set(source);
}

/// The effective receive cap: the tighter of the configured request and the server's advertisement, with 0 meaning "that side named none" (mirroring the server's own negotiation). A missing, malformed, or overflowing advertisement must not silently unpace the lane the operator capped.
fn effective_cc_rx(requested: u64, advertised: u64) -> u64 {
    match (requested, advertised) {
        (0, advertised) => advertised,
        (requested, 0) => requested,
        (requested, advertised) => requested.min(advertised),
    }
}

/// The client's UDP uplink over the hysteria carrier: read the relay socket, put every datagram on the connection's datagram lane, and let a companion thread drive the connection and carry replies back. One destination at a time — a change rotates the association's destination and address under the same session id: the server routes by the address field, and a reply is matched against both, so a late packet for the retired destination is dropped rather than relabelled. The relay's read timeout, `budgets::udp_idle()`, is already armed where the front was raised, so silence ends the loop and retires the association with its reader; a server that refused the lane in auth is answered in silence, as the references do. Salamander obfuscation, when the outbound names it, is already wrapped at the `quic::Datagram` seam by `connect`, so no byte of this path changes when the password is set.
#[allow(clippy::too_many_lines)]
pub(crate) fn serve_udp(
    relay: &UdpSocket,
    dial: &Dial,
    peer: Option<std::net::IpAddr>,
    cancel: Option<&AtomicBool>,
) {
    if cancel.is_some_and(|cancel| cancel.load(Ordering::Relaxed)) {
        return;
    }
    // A cancellable lane polls the relay socket so the flag is seen within one poll, not after the idle deadline (the freedom lane's shape).
    if cancel.is_some() {
        let _ = relay.set_read_timeout(Some(UDP_POLL));
    }
    let Some(session) = connect(dial) else {
        return;
    };
    if !session.udp_supported {
        return;
    }
    // The reader answers through its own handle on the same relay socket; a clone that fails means the front is already gone.
    let Ok(reply) = relay.try_clone() else {
        return;
    };
    let lane = Arc::new(Lane {
        state: Mutex::new(LaneState::default()),
        source: OnceLock::new(),
    });
    let stop = Arc::new(AtomicBool::new(false));
    let last_reply = Arc::new(Mutex::new(Instant::now()));
    let reader = std::thread::spawn({
        let session = session.clone();
        let lane = Arc::clone(&lane);
        let stop = Arc::clone(&stop);
        let last_reply = Arc::clone(&last_reply);
        move || client_reader(&session, &lane, &stop, &reply, &last_reply)
    });
    let mut buf = crate::proxy::udp_buffer();
    // One wire buffer and one packet buffer, kept at capacity across the association's life so a steady relay never reallocates. The fragment list is born in the loop because its messages borrow the message's own bytes.
    let mut wire = Vec::with_capacity(UDP_TARGET_BUF + 64);
    let mut packet = 0u16;
    // One session id for the lane: the address names the destination, so a stale reply is dropped by the match in `take_reply`.
    let session_id = 1u32;
    // The flow now relayed, cached off the rotation: the id it stamps, the destination compared per packet, and the string the wire's address field borrows — so no steady packet re-formats the address or takes the flow lock.
    let mut relayed: Option<(u32, SocketAddr, String)> = None;
    // A quiet uplink window is not a dead association while replies still arrive on the reader; only stop, a finished reader, or a full idle budget with neither uplink nor downlink progress ends the loop.
    let mut last_uplink = Instant::now();
    let idle_budget = crate::budgets::udp_idle();
    loop {
        if cancel.is_some_and(|cancel| cancel.load(Ordering::Relaxed)) {
            break;
        }
        let (n, src) = match relay.recv_from(&mut buf) {
            Ok(found) => found,
            Err(ref error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                if stop.load(Ordering::Relaxed) || reader.is_finished() {
                    break;
                }
                let reply_quiet = last_reply
                    .lock()
                    .map_or(true, |stamp| stamp.elapsed() >= idle_budget);
                if last_uplink.elapsed() >= idle_budget && reply_quiet {
                    break;
                }
                continue;
            }
            Err(_) => break,
        };
        if !crate::proxy::source_ip_ok(peer, src) {
            continue;
        }
        let pinned = lane.source.get().copied();
        if pinned.is_some_and(|held| held != src) {
            continue;
        }
        // Pace before parsing, on the received frame size: garbage from the pinned source must cost tokens too, or a parse-failure flood loops recv→filter→parse at line rate unpaced. An empty frame still costs one token.
        let charged = n.max(1);
        if let Some(tx_pacer) = &session.tx_pacer
            && !pace_with(tx_pacer, charged, &stop)
        {
            break;
        }
        let Some((dest, payload)) = crate::proxy::parse_socks_udp(&buf[..n]) else {
            continue;
        };
        last_uplink = Instant::now();
        let Ok(mut conn) = session.shared.lock() else {
            break;
        };
        if conn.is_closed() {
            break;
        }
        // A connection that takes no datagrams cannot carry the lane.
        let Some(max) = conn.dgram_max_writable_len() else {
            break;
        };
        if relayed.as_ref().is_none_or(|(_, held, _)| *held != dest) {
            let address = dest.to_string();
            let Ok(mut state) = lane.state.lock() else {
                break;
            };
            rotate(
                &lane,
                &mut state,
                Association {
                    session_id,
                    destination: dest,
                    address: address.clone(),
                },
                src,
            );
            relayed = Some((session_id, dest, address));
        }
        let Some((session_id, _, address)) = &relayed else {
            continue;
        };
        let session_id = *session_id;
        packet = packet.wrapping_add(1);
        let message = UdpMessage {
            session: session_id,
            packet,
            frag: 0,
            frags: 1,
            address,
            payload,
        };
        let Ok(fragments) = hysteria::fragments_udp_allow_empty(&message, max) else {
            if let Some(tx_pacer) = &session.tx_pacer {
                tx_pacer
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .refund(charged);
            }
            continue;
        };
        // Attempted sends keep their charge even when some fragments fail: refunding failed sends makes failure-mode floods free (the fragment-build failure above refunds, as no send was attempted). Fragment headers charge by deficit at encode time.
        for frag in fragments {
            wire.clear();
            hysteria::encode_udp_unchecked(&frag, &mut wire);
            if let Some(tx_pacer) = &session.tx_pacer {
                tx_pacer
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .charge_deficit(wire.len() - frag.payload.len());
            }
            let _ = conn.dgram_send(&wire);
        }
        crate::quic::flush_egress(&mut conn, &session.sock);
    }
    stop.store(true, Ordering::Relaxed);
    let _ = reader.join();
}

/// Take one queued datagram under the connection lock and release it before the caller relays, so the driver never waits behind a socket send.
pub(crate) fn recv_one<T, B>(
    shared: &Mutex<T>,
    next: impl FnOnce(&mut T) -> Option<B>,
) -> Option<B> {
    let mut guard = shared.lock().ok()?;
    next(&mut guard)
}

/// Take the whole datagram `message` completes for the association it names, under the flow lock, so a rotation cannot move an old reply onto a new source; the caller sends after the lock is released.
/// Why a reply did not reach the relay: still fragmenting (its charge stands, so a fragment flood paces), or stale/named nowhere (a local routing miss whose charge the caller refunds).
enum Reply<'a> {
    Ready(SocketAddr, SocketAddr, &'a [u8]),
    Incomplete,
    Stale,
}

#[cfg(test)]
fn take_reply<'a>(
    lane: &Lane,
    message: &UdpMessage<'a>,
    assembled: &'a mut Vec<u8>,
    before_source: impl FnOnce(),
) -> Option<(SocketAddr, SocketAddr, &'a [u8])> {
    match take_reply_classified(lane, message, assembled, before_source) {
        Reply::Ready(destination, src, payload) => Some((destination, src, payload)),
        Reply::Incomplete | Reply::Stale => None,
    }
}

fn take_reply_classified<'a>(
    lane: &Lane,
    message: &UdpMessage<'a>,
    assembled: &'a mut Vec<u8>,
    before_source: impl FnOnce(),
) -> Reply<'a> {
    let Ok(mut state) = lane.state.lock() else {
        return Reply::Stale;
    };
    let Some(association) = state.flow.as_ref() else {
        return Reply::Stale;
    };
    if message.session != association.session_id || message.address != association.address {
        return Reply::Stale;
    }
    let destination = association.destination;
    let complete = state.defrag.feed_allow_empty(message, assembled);
    // Still fragmenting, or forged: the charge stands either way.
    let Ok(Some((_address, payload))) = complete else {
        return Reply::Incomplete;
    };
    before_source();
    let Some(src) = lane.source.get().copied() else {
        return Reply::Stale;
    };
    Reply::Ready(destination, src, payload)
}

/// Pace one completed datagram at the session's advertised `ccRx`: sleep in slices off every lock, `false` when the association stopped mid-wait (the datagram is dropped with the lane).
pub(crate) fn pace_datagram(session: &Session, n: usize, stop: &AtomicBool) -> bool {
    match &session.rx_pacer {
        // An empty datagram still costs one token: a zero-cost packet flood must not spin the reader unpaced.
        Some(pacer) => pace_with(pacer, n.max(1), stop),
        None => true,
    }
}

/// Pace one completed datagram against an explicit bucket (a server pacing one client's downlink at the rate that client advertised).
pub(crate) fn pace_with(pacer: &Arc<Mutex<Pacer>>, n: usize, stop: &AtomicBool) -> bool {
    // Charge in partial reservations: a datagram larger than one burst still completes (the old whole-buffer peek could never be satisfied), and concurrent chargers cannot peek-spend the same tokens.
    let mut remaining = n;
    while remaining > 0 {
        if stop.load(Ordering::Relaxed) {
            if remaining < n {
                pacer
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .refund(n - remaining);
            }
            return false;
        }
        let taken = {
            let mut bucket = pacer
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            bucket.try_reserve_partial(remaining)
        };
        if taken > 0 {
            remaining -= taken;
            continue;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    true
}

/// Drive the connection and hand every whole datagram of the flow being relayed back to the relay socket, re-wrapped in the socks5 UDP frame the client sent its first packet in. The drive stays `drive_once`'s, shared with the TCP pump, so writer and reader take the connection lock in the same one-turn shape and neither holds it across a socket wait; the `UDP_POLL` bound is how long a stop flag outlives the reader, since a UDP socket has no shutdown to wake a blocked read.
fn client_reader(
    session: &Session,
    lane: &Lane,
    stop: &AtomicBool,
    relay: &UdpSocket,
    last_reply: &Arc<Mutex<Instant>>,
) {
    let mut reply_head = Vec::with_capacity(22);
    let mut assembled = Vec::new();
    loop {
        if stop.load(Ordering::Relaxed) || !drive_once(session, UDP_POLL) {
            break;
        }
        while let Some(data) = recv_one(session.shared.as_ref(), |conn| conn.dgram_recv_buf().ok())
        {
            let Ok(message) = hysteria::decode_udp_allow_empty(&data) else {
                // Undecodable garbage is charged its wire size before the drop: an uncharged flood must pace the loop that discards it, not run at line rate.
                let _ = pace_datagram(session, data.len(), stop);
                continue;
            };
            // Charge per fragment at decode by wire size (header/address included, like the garbage arm and the server relay): incomplete-fragment floods are paced too, not only completed messages, and a long-address 1-byte fragment no longer underpays by ~2 KiB of header work.
            if !pace_datagram(session, data.len(), stop) {
                continue;
            }
            let Some((destination, src, payload)) =
                (match take_reply_classified(lane, &message, &mut assembled, || {}) {
                    Reply::Ready(destination, src, payload) => Some((destination, src, payload)),
                    Reply::Incomplete => None,
                    Reply::Stale => {
                        // No refund: a wrong-session/wrong-address datagram is indistinguishable from a flood of them, and refunding makes the flood free (charge, refund, repeat at line rate). Legitimate late replies after a rotation cost their received bytes, like every other received datagram.
                        None
                    }
                })
            else {
                continue;
            };
            let (front, tail) =
                crate::proxy::socks_udp_parts(&mut reply_head, &destination, payload);
            if crate::proxy::send_to_two(relay, front, tail, src).is_ok()
                && let Ok(mut stamp) = last_reply.lock()
            {
                *stamp = Instant::now();
            }
            // A failed local relay send keeps its charge: the receive/decode work was performed, and refunding attempted sends makes failure-mode floods free.
        }
    }
}

/// An association is reusable only while its reader is still there and no retirement flag has been set.
fn association_live(flow: &UdpFlow) -> bool {
    !flow.stop.load(Ordering::Relaxed)
        && !flow
            .reader
            .as_ref()
            .is_some_and(std::thread::JoinHandle::is_finished)
}

/// A reply may leave only while the association is still wanted and its connection is open.
fn reply_allowed(stop: &AtomicBool, conn: &QuicheConnection) -> bool {
    !stop.load(Ordering::Relaxed) && !conn.is_closed()
}

/// Fold every datagram that arrived on this connection into its session's reassembly and relay the whole messages to their target sockets, raising an association on a session's first datagram. A datagram before auth is not for the lane yet, and a reassembly that rejects a forged fragment retires its session.
fn asked_of(address: &str) -> Option<crate::proxy::Destination> {
    let (host, port_text) = address.rsplit_once(':')?;
    let host = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    let port: u16 = port_text.parse().ok()?;
    Some(match host.parse::<std::net::IpAddr>() {
        Ok(ip) => crate::proxy::Destination::Address(std::net::SocketAddr::new(ip, port)),
        Err(_) => crate::proxy::Destination::Name(host.to_owned(), port),
    })
}

#[allow(clippy::too_many_lines)]
fn relay_datagrams(
    inbound: &mut Inbound,
    sock: &Arc<crate::quic::Datagram>,
    shared: &Arc<Mutex<QuicheConnection>>,
    conn: &mut QuicheConnection,
    retired: &mut Vec<std::thread::JoinHandle<()>>,
) {
    if !matches!(inbound.standing, Standing::Authed) {
        return;
    }
    let now = Instant::now();
    poll_pending(inbound, sock, shared, retired);
    let mut assembled = Vec::new();
    while let Ok(data) = conn.dgram_recv_buf() {
        process_wire_datagram(
            inbound,
            sock,
            shared,
            data,
            false,
            now,
            &mut assembled,
            retired,
        );
    }
}

/// Queue one datagram behind its name resolution: bounded sessions and bytes, deadline from first queueing. The datagram was already charged at drain; replay never recharges.
fn queue_pending(inbound: &mut Inbound, session: u32, address: &str, data: bytes::Bytes) {
    if inbound.udp.len() + inbound.pending.len() >= MAX_UDP_ASSOCIATIONS
        && !inbound.pending.contains_key(&session)
    {
        return;
    }
    if inbound.pending_bytes + data.len() > MAX_PENDING_BYTES {
        return;
    }
    let entry = inbound
        .pending
        .entry(session)
        .or_insert_with(|| PendingUdp {
            address: address.to_owned(),
            queued: std::collections::VecDeque::new(),
            bytes: 0,
            deadline: Instant::now() + crate::budgets::dial(),
        });
    entry.bytes += data.len();
    inbound.pending_bytes += data.len();
    entry.queued.push_back(data);
}

/// Expire stale queues, then open associations whose names resolved in the background and replay their datagrams in order through the normal feed path. Never blocks: `target_peer` is literal/cache/background-only.
fn poll_pending(
    inbound: &mut Inbound,
    sock: &Arc<crate::quic::Datagram>,
    shared: &Arc<Mutex<QuicheConnection>>,
    retired: &mut Vec<std::thread::JoinHandle<()>>,
) {
    let now = Instant::now();
    let mut expired_bytes = 0usize;
    inbound.pending.retain(|_, pend| {
        if now >= pend.deadline {
            expired_bytes += pend.bytes;
            false
        } else {
            true
        }
    });
    inbound.pending_bytes -= expired_bytes;
    let ready: Vec<u32> = inbound
        .pending
        .keys()
        .filter(|session| target_peer(&inbound.pending[*session].address).is_some())
        .copied()
        .collect();
    for session in ready {
        let Some(pend) = inbound.pending.remove(&session) else {
            continue;
        };
        inbound.pending_bytes -= pend.bytes;
        let Some(peer) = target_peer(&pend.address) else {
            continue;
        };
        let Some(flow) = open_udp(shared, sock, session, peer, inbound.peer_pacer.clone()) else {
            continue;
        };
        inbound.udp.insert(session, flow);
        let mut assembled = Vec::new();
        for raw in pend.queued {
            process_wire_datagram(
                inbound,
                sock,
                shared,
                raw,
                true,
                now,
                &mut assembled,
                retired,
            );
        }
    }
}

/// One received wire datagram: charge (unless a pending replay already paid at drain), decode, route to its association — opening it on a cache/literal hit, queueing behind a background resolution on a miss — then feed and deliver. Never blocks on resolution.
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "one datagram's full route: charge, decode, open-or-queue, feed, deliver"
)]
fn process_wire_datagram(
    inbound: &mut Inbound,
    sock: &Arc<crate::quic::Datagram>,
    shared: &Arc<Mutex<QuicheConnection>>,
    data: bytes::Bytes,
    already_charged: bool,
    now: Instant,
    assembled: &mut Vec<u8>,
    retired: &mut Vec<std::thread::JoinHandle<()>>,
) {
    // Charge the negotiated peer rate per wire datagram before decoding, without sleeping under the connection lock: an unaffordable datagram is shed whole, garbage keeps its charge like the client reader's, and header bytes count — a fragment's address field is peer-chosen work the payload-only charge never priced.
    let charged = data.len().max(1);
    if !already_charged
        && let Some(pacer) = &inbound.rx_pacer
        && !pacer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .admit_charged(charged)
    {
        return;
    }
    let Ok(message) = hysteria::decode_udp_allow_empty(&data) else {
        return;
    };
    let session = message.session;
    let stopped = inbound
        .udp
        .get(&session)
        .is_some_and(|flow| !association_live(flow));
    if stopped && let Some(mut old) = inbound.udp.remove(&session) {
        old.stop.store(true, Ordering::Relaxed);
        if let Some(reader) = old.reader.take() {
            retired.push(reader);
        }
    }
    let full = inbound.udp.len() + inbound.pending.len() >= MAX_UDP_ASSOCIATIONS;
    let flow = match inbound.udp.entry(session) {
        std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
        std::collections::hash_map::Entry::Vacant(vacant) => {
            if full {
                // No refund: a vacant-session flood (fresh ids past the association cap) must pace, not charge-then-refund back to a full bucket.
                return;
            }
            if inbound.plan.as_ref().is_some_and(|plan| {
                asked_of(message.address)
                    .is_some_and(|asked| plan.tier2_blocked(&asked, crate::router::Network::Udp))
            }) {
                return;
            }
            // Never resolve synchronously here: this runs on the listener sweep thread under the connection lock, so a fresh-name lookup would stall every route's accept/routing for its full duration, repeatable per datagram. Queue behind the background resolution `target_peer` already dedups instead; the next sweep or idle pass replays in order.
            let Some(peer) = target_peer(message.address) else {
                let address = message.address.to_owned();
                queue_pending(inbound, session, &address, data);
                return;
            };
            let Some(opened) = open_udp(shared, sock, session, peer, inbound.peer_pacer.clone())
            else {
                if !already_charged && let Some(pacer) = &inbound.rx_pacer {
                    pacer
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .refund(charged);
                }
                return;
            };
            vacant.insert(opened)
        }
    };
    let whole = flow.defrag.feed_allow_empty(&message, assembled);
    let forged = whole.is_err();
    let mut retire = false;
    let mut reopen: Option<(SocketAddr, Vec<u8>)> = None;
    match whole {
        Ok(Some((address, payload))) => {
            let blocked = inbound.plan.as_ref().is_some_and(|plan| {
                asked_of(address)
                    .is_some_and(|asked| plan.tier2_blocked(&asked, crate::router::Network::Udp))
            });
            // Completed drops keep their wire charge: blocked, unresolvable, and undeliverable destinations are all peer-chosen, and refunding them makes dropped-datagram floods free exactly like vacant-session floods.
            if !blocked && let Some(peer) = target_peer(address) {
                if !flow.mapped && peer.is_ipv6() {
                    // The flow's socket is IPv4-only (single-family fallback): retire it and reopen at the destination's family, delivering this datagram on the new socket instead of dropping it.
                    retire = true;
                    reopen = Some((peer, payload.to_vec()));
                } else if flow
                    .target
                    .send_to(payload, target_addr(flow.mapped, peer))
                    .is_ok()
                {
                    flow.last = now;
                }
            }
        }
        Ok(None) => {}
        Err(_) => flow.stop.store(true, Ordering::Relaxed),
    }
    if retire && let Some(mut old) = inbound.udp.remove(&session) {
        old.stop.store(true, Ordering::Relaxed);
        if let Some(reader) = old.reader.take() {
            retired.push(reader);
        }
        if let Some((peer, payload)) = reopen
            && let Some(opened) = open_udp(shared, sock, session, peer, inbound.peer_pacer.clone())
        {
            let mut opened = opened;
            if opened
                .target
                .send_to(&payload, target_addr(opened.mapped, peer))
                .is_ok()
            {
                opened.last = now;
            }
            inbound.udp.insert(session, opened);
        }
    }
    if forged
        && let Some(mut flow) = inbound.udp.remove(&session)
        && let Some(reader) = flow.reader.take()
    {
        retired.push(reader);
    }
}

struct Router<'a> {
    sock: Arc<crate::quic::Datagram>,
    local: SocketAddr,
    auths: &'a [String],
    serve: &'a Serve,
    masq: Arc<Masquerade>,
    realm_state: Option<Arc<crate::hysteria_realm::RealmState>>,
    /// The reference's `udpIdleTimeout`: how long a datagram association may stay quiet.
    udp_idle: Duration,
    /// The listener's `brutalDown`, answered as this client's `hysteria-cc-rx` hint.
    cc_rx: u64,
    /// This server's `brutalUp`: the upload cap each client's uplink bucket paces at.
    brutal_up: u64,
    /// The route plan a block lane is refused through per flow, when this inbound consults one.
    plan: Option<Arc<crate::proxy::RoutePlan>>,
    /// Whether an accepted connection advertises the token a peer resets it with; the reference's default, off only when `disableStatelessReset` names it.
    stateless_reset: bool,
    /// The relays this listener's flows handed to the lane pool; shutdown waits for it before the socket is released.
    drain: Arc<RelayDrain>,
    routes: HashMap<Vec<u8>, Inbound>,
    /// The route each client CID and initial DCID names, so an Initial's retransmit finds its lane in one probe instead of walking every route.
    by_client_cid: HashMap<Vec<u8>, Vec<u8>>,
    by_initial_dcid: HashMap<Vec<u8>, Vec<u8>>,
    /// Readers whose association was reaped, kept so shutdown can join them before the listener closes.
    retired: Vec<std::thread::JoinHandle<()>>,
    /// Accepted stream workers, kept so shutdown can join them before the listener socket is released.
    streams: Vec<std::thread::JoinHandle<()>>,
}

/// A stateless reset token belongs to one connection, so the shared template is minted afresh before each accept; a failed mint refuses the connection rather than sharing one.
pub(crate) fn mint_reset_token(template: &mut quiche::Config, enabled: bool) -> bool {
    if !enabled {
        template.set_stateless_reset_token(None);
        return true;
    }
    let mut token = [0u8; 16];
    if crate::entropy::fill(&mut token).is_none() {
        return false;
    }
    template.set_stateless_reset_token(Some(u128::from_le_bytes(token)));
    true
}

enum Auth {
    Ok,
    Cover,
    Refused,
}

/// Cover replies read a file, so a flood of unauthenticated requests gets a bounded worker set instead of a thread each.
const COVER_WORKERS_MAX: usize = 64;

static COVER_WORKERS: AtomicUsize = AtomicUsize::new(0);

struct CoverSlot;

impl CoverSlot {
    fn acquire() -> Option<Self> {
        COVER_WORKERS
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |workers| {
                (workers < COVER_WORKERS_MAX).then_some(workers + 1)
            })
            .ok()
            .map(|_| Self)
    }
}

impl Drop for CoverSlot {
    fn drop(&mut self) {
        COVER_WORKERS.fetch_sub(1, Ordering::Relaxed);
    }
}

#[allow(clippy::too_many_arguments)]
fn auth_exchange(
    sock: &Arc<crate::quic::Datagram>,
    conn: &mut QuicheConnection,
    background: Option<&Arc<Mutex<QuicheConnection>>>,
    auths: &[String],
    inbound: &mut Inbound,
    peer: SocketAddr,
    masq: &Masquerade,
    streams: &mut Vec<std::thread::JoinHandle<()>>,
) -> Option<Auth> {
    let mut room = Unfilled::<4096>::new();
    loop {
        match conn.stream_recv(AUTH_STREAM, room.as_mut()) {
            Ok((0, fin)) => {
                inbound.auth_fin |= fin;
                break;
            }
            Ok((n, fin)) => {
                inbound.auth_fin |= fin;
                inbound.auth_buf.extend_from_slice(&room.as_mut()[..n]);
                if inbound.auth_buf.len() >= HEAD_CAP {
                    inbound.auth_buf.clear();
                    inbound.auth_fin = false;
                    return Some(Auth::Refused);
                }
            }
            Err(_) => break,
        }
    }
    let mut at = 0usize;
    let Some(body) = frames::h3_frame(&inbound.auth_buf, &mut at)
        .filter(|frame| frame.kind == frames::H3_HEADERS)
        .and_then(|frame| inbound.auth_buf.get(at..at + frame.length as usize))
    else {
        return inbound.auth_fin.then_some(Auth::Refused);
    };
    // A request that is not the hysteria handshake shape is a browser: it is answered as the cover site on this very stream — the plain not-found when no richer cover is configured — and the connection is kept for its later requests. A right-shape, wrong-password handshake still falls through below and refuses exactly as a plain hysteria server would.
    if !hysteria::is_hysteria_auth_shape(body) {
        let Some(request) = assemble_request(&inbound.auth_buf) else {
            return inbound.auth_fin.then_some(Auth::Refused);
        };
        if !request_complete(&request, inbound.auth_fin) {
            return inbound.auth_fin.then_some(Auth::Refused);
        }
        inbound.auth_buf.clear();
        inbound.auth_fin = false;
        let peer = peer.to_string();
        if let Some(shared) = background {
            let Some(slot) = CoverSlot::acquire() else {
                return Some(Auth::Refused);
            };
            let shared = Arc::clone(shared);
            let sock = Arc::clone(sock);
            let masq = masq.clone();
            streams.push(std::thread::spawn(move || {
                let _slot = slot;
                let mut reply = Vec::new();
                masq_bytes(&masq, &request, Some(&peer), &mut reply);
                if let Ok(mut conn) = shared.lock() {
                    let _ = crate::quic::stream_send_all(
                        &mut conn,
                        &sock,
                        AUTH_STREAM,
                        &reply,
                        true,
                        Instant::now(),
                    );
                }
            }));
        } else {
            let mut reply = Vec::new();
            masq_bytes(masq, &request, Some(&peer), &mut reply);
            if !crate::quic::stream_send_all(conn, sock, AUTH_STREAM, &reply, true, Instant::now())
            {
                return Some(Auth::Refused);
            }
        }
        return Some(Auth::Cover);
    }
    let peer_cc_rx = hysteria::verify_auth_request_full(
        body,
        &auths.iter().map(String::as_str).collect::<Vec<_>>(),
    );
    let ok = peer_cc_rx.is_some();
    if !answer_auth(conn, sock, ok, inbound.cc_rx) {
        inbound.auth_buf.clear();
        inbound.auth_fin = false;
        return Some(Auth::Refused);
    }
    inbound.auth_buf.clear();
    inbound.auth_fin = false;
    if ok {
        inbound.standing = Standing::Authed;
        // Pace this client's downlink at the lesser advertised receive rate (either side advertising none leaves the other's rate, or no cap).
        let effective = match (inbound.cc_rx, peer_cc_rx.unwrap_or(0)) {
            (0, peer) => peer,
            (own, 0) => own,
            (own, peer) => own.min(peer),
        };
        inbound.peer_pacer = (effective > 0).then(|| Arc::new(Mutex::new(Pacer::new(effective))));
        inbound.rx_pacer =
            (inbound.brutal_up > 0).then(|| Arc::new(Mutex::new(Pacer::new(inbound.brutal_up))));
        Some(Auth::Ok)
    } else {
        Some(Auth::Refused)
    }
}

impl Router<'_> {
    fn accept(
        &mut self,
        packet: &mut [u8],
        from: SocketAddr,
        template: &mut quiche::Config,
        client_cid: &[u8],
        initial_dcid: &[u8],
    ) {
        if self.routes.len() >= MAX_ROUTES {
            return;
        }
        let mut scid = [0u8; SCID_LEN];
        if crate::entropy::fill(&mut scid).is_none()
            || !mint_reset_token(template, self.stateless_reset)
        {
            return;
        }
        let cid = quiche::ConnectionId::from_ref(&scid);
        let Ok(mut conn) = quiche::accept_with_buf_factory::<crate::quic::BytesBufFactory>(
            &cid, None, self.local, from, template,
        ) else {
            return;
        };
        let info = quiche::RecvInfo {
            from,
            to: self.local,
        };
        if conn.recv(packet, info).is_err() {
            return;
        }
        let mut out = [0u8; crate::quic::MAX_DATAGRAM];
        crate::quic::issue_spare_scids(&mut conn, &self.sock, &mut out);
        crate::quic::flush_egress(&mut conn, &self.sock);
        let key = scid.to_vec();
        let inbound = Inbound {
            conn: Arc::new(Mutex::new(conn)),
            client_cid: client_cid.to_vec(),
            initial_dcid: initial_dcid.to_vec(),
            source_ids: Vec::new(),
            standing: Standing::Pending,
            settings_sent: false,
            settings_done: false,
            auth_buf: Vec::new(),
            auth_fin: false,
            wakes: Driver::with_drain(Arc::clone(&self.drain)),
            udp: HashMap::new(),
            pending: HashMap::new(),
            pending_bytes: 0,
            cc_rx: self.cc_rx,
            brutal_up: self.brutal_up,
            peer_pacer: None,
            rx_pacer: None,
            plan: self.plan.clone(),
        };
        if let Some(old) = self.routes.insert(key.clone(), inbound) {
            self.forget(&key, &old);
        }
        if !client_cid.is_empty() {
            self.by_client_cid.insert(client_cid.to_vec(), key.clone());
        }
        if !initial_dcid.is_empty() {
            self.by_initial_dcid
                .insert(initial_dcid.to_vec(), key.clone());
        }
        if let Some(inbound) = self.routes.get_mut(&key)
            && let Ok(guard) = inbound.conn.lock()
        {
            let ids: Vec<_> = guard.source_ids().collect();
            for id in ids {
                let raw = id.as_ref().to_vec();
                self.by_initial_dcid.insert(raw.clone(), key.clone());
                inbound.source_ids.push(raw);
            }
        }
    }

    /// Drop the reverse names a replaced route held, so a later Initial cannot be sent to a lane the table no longer carries.
    fn forget(&mut self, key: &[u8], inbound: &Inbound) {
        forget_route(
            &mut self.by_client_cid,
            &mut self.by_initial_dcid,
            key,
            &inbound.client_cid,
            &inbound.initial_dcid,
            &inbound.source_ids,
        );
    }

    /// The lane an Initial names, if one already carries it: its DCID is the key a retransmit arrives under, and a client CID matches the first flight's source id.
    fn initial_route(&self, dcid: &[u8], peer_cid: &[u8]) -> Option<Vec<u8>> {
        let live = |key: &Vec<u8>| self.routes.contains_key(key.as_slice());
        if let Some(key) = self.by_initial_dcid.get(dcid).filter(|key| live(key)) {
            return Some(key.clone());
        }
        if peer_cid.is_empty() {
            return None;
        }
        self.by_client_cid
            .get(peer_cid)
            .filter(|key| live(key))
            .cloned()
    }

    /// Hand one received packet to the route it names, then let every route that took it send once. Returns whether a route carried the packet, so the caller probes the table once rather than checking and driving.
    #[allow(clippy::too_many_lines)]
    fn drive(&mut self, dcid: &[u8], packet: &mut [u8], from: SocketAddr) -> bool {
        let Self {
            routes,
            sock,
            auths,
            serve,
            masq,
            local,
            retired,
            streams,
            ..
        } = self;
        let Some(inbound) = routes.get_mut(dcid) else {
            return false;
        };
        let shared = Arc::clone(&inbound.conn);
        let info = quiche::RecvInfo { from, to: *local };
        {
            let Ok(mut conn) = shared.lock() else {
                return true;
            };
            if conn.recv(packet, info).is_err() {
                return true;
            }
            // An established lane's acknowledgements leave with the batch that carried the packet, in `wake`, not one send per datagram.
            if !conn.is_established() || conn.is_closed() {
                crate::quic::flush_egress(&mut conn, sock);
                return true;
            }
            if !inbound.settings_done {
                inbound.settings_done = drain_settings(&mut conn);
            }
            // The server's SETTINGS go out before its auth answer: a client whose H3 stack waits for them, as the pinned one does, posts its auth only after they arrive.
            if !inbound.settings_sent {
                let _ = conn.stream_send(3, &control_settings_frame(), false);
                crate::quic::flush_egress(&mut conn, sock);
                inbound.settings_sent = true;
            }
            if inbound.standing == Standing::Pending {
                match auth_exchange(
                    sock,
                    &mut conn,
                    Some(&shared),
                    auths,
                    inbound,
                    from,
                    masq,
                    streams,
                ) {
                    None => return true,
                    Some(Auth::Refused) => {
                        let _ = conn.close(false, 0, b"refused");
                        crate::quic::flush_egress(&mut conn, sock);
                        return true;
                    }
                    Some(Auth::Cover) => inbound.standing = Standing::Cover,
                    Some(Auth::Ok) => {}
                }
            }
            for id in conn.readable() {
                if id < FIRST_FLOW_STREAM || id % 4 != 0 {
                    continue;
                }
                let Some(wake) = inbound.wakes.claim(id) else {
                    continue;
                };
                let (thread_shared, thread_sock) = (Arc::clone(&shared), Arc::clone(sock));
                let cover = inbound.standing == Standing::Cover;
                let thread_serve = (!cover).then(|| Arc::clone(serve));
                let slot = if cover {
                    let Some(slot) = CoverSlot::acquire() else {
                        let _ = conn.close(false, 0, b"refused");
                        crate::quic::flush_egress(&mut conn, sock);
                        return true;
                    };
                    Some(slot)
                } else {
                    None
                };
                let thread_masq = Arc::clone(masq);
                let thread_send = Arc::clone(&inbound.wakes.send);
                let thread_pacer = inbound.peer_pacer.clone();
                let thread_rx = inbound.rx_pacer.clone();
                let local = *local;
                streams.push(std::thread::spawn(move || {
                    let _slot = slot;
                    serve_stream(
                        &thread_shared,
                        &thread_sock,
                        local,
                        id,
                        thread_serve.as_ref(),
                        from,
                        &thread_masq,
                        wake,
                        thread_send,
                        thread_pacer,
                        thread_rx,
                    );
                }));
            }
            relay_datagrams(inbound, sock, &shared, &mut conn, retired);
        }
        true
    }

    fn wake(&mut self) {
        let Self {
            routes,
            sock,
            streams,
            ..
        } = self;
        streams.retain(|stream| !stream.is_finished());
        for inbound in routes.values() {
            let Ok(mut conn) = inbound.conn.lock() else {
                continue;
            };
            for id in conn.readable() {
                if id >= FIRST_FLOW_STREAM && id % 4 == 0 {
                    inbound.wakes.wake(id);
                }
            }
            inbound.wakes.send.bump();
            crate::quic::flush_egress(&mut conn, sock);
        }
    }

    fn idle(&mut self) {
        let Self {
            routes,
            by_client_cid,
            by_initial_dcid,
            sock,
            udp_idle,
            retired,
            streams,
            ..
        } = self;
        let now = Instant::now();
        retired.retain(|reader| !reader.is_finished());
        streams.retain(|stream| !stream.is_finished());
        // One pass, one lock per route: the dead are dropped where they are found, the living take their turn of the wheel, and a datagram association idle past the timeout is told to stop so its reader ends within one poll.
        routes.retain(|key, inbound| {
            // Replay resolutions that landed since the last datagram pass, before taking the connection lock: queued datagrams must not wait for the client's next packet to be delivered.
            let shared = Arc::clone(&inbound.conn);
            poll_pending(inbound, sock, &shared, retired);
            let Ok(mut conn) = inbound.conn.lock() else {
                return true;
            };
            if conn.is_closed() {
                forget_route(
                    by_client_cid,
                    by_initial_dcid,
                    key,
                    &inbound.client_cid,
                    &inbound.initial_dcid,
                    &inbound.source_ids,
                );
                for (_, mut flow) in inbound.udp.drain() {
                    flow.stop.store(true, Ordering::Relaxed);
                    if let Some(reader) = flow.reader.take() {
                        retired.push(reader);
                    }
                }
                return false;
            }
            conn.on_timeout();
            crate::quic::flush_egress(&mut conn, sock);
            inbound.udp.retain(|_, flow| {
                let heard = *flow
                    .heard
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                // A reader that already ended (fragmentation failure, socket error) leaves a non-replying association until idle expiry: reap it now.
                let reader_dead = flow
                    .reader
                    .as_ref()
                    .is_some_and(std::thread::JoinHandle::is_finished);
                if reader_dead || now.duration_since(flow.last.max(heard)) > *udp_idle {
                    flow.stop.store(true, Ordering::Relaxed);
                    if let Some(reader) = flow.reader.take() {
                        retired.push(reader);
                    }
                    false
                } else {
                    true
                }
            });
            true
        });
    }
}

/// Drop a route's reverse names when they still point at it, so a replaced or reaped lane leaves no stale lookup.
fn forget_route(
    by_client_cid: &mut HashMap<Vec<u8>, Vec<u8>>,
    by_initial_dcid: &mut HashMap<Vec<u8>, Vec<u8>>,
    key: &[u8],
    client_cid: &[u8],
    initial_dcid: &[u8],
    source_ids: &[Vec<u8>],
) {
    if !client_cid.is_empty()
        && by_client_cid
            .get(client_cid)
            .is_some_and(|held| held.as_slice() == key)
    {
        by_client_cid.remove(client_cid);
    }
    if !initial_dcid.is_empty()
        && by_initial_dcid
            .get(initial_dcid)
            .is_some_and(|held| held.as_slice() == key)
    {
        by_initial_dcid.remove(initial_dcid);
    }
    for alias in source_ids {
        if by_initial_dcid
            .get(alias)
            .is_some_and(|held| held.as_slice() == key)
        {
            by_initial_dcid.remove(alias);
        }
    }
}

fn route_packet(
    router: &mut Router<'_>,
    template: &mut quiche::Config,
    packet: &mut [u8],
    from: SocketAddr,
) {
    let Ok(header) = quiche::Header::from_slice(packet, SCID_LEN) else {
        return;
    };
    if header.ty != quiche::Type::Short && header.version != quiche::PROTOCOL_VERSION {
        return;
    }
    let initial = header.ty == quiche::Type::Initial;
    let dcid = header.dcid.as_ref();
    let peer_cid = header.scid.as_ref();
    if dcid.len() > 20 || peer_cid.len() > 20 {
        return;
    }
    let mut dcid_buf = [0u8; 20];
    dcid_buf[..dcid.len()].copy_from_slice(dcid);
    let mut peer_buf = [0u8; 20];
    peer_buf[..peer_cid.len()].copy_from_slice(peer_cid);
    let dcid = &dcid_buf[..dcid.len()];
    let peer_cid = &peer_buf[..peer_cid.len()];
    // A client that sends a zero-length source CID, as the pinned client does, has no peer CID to look up: matching the empty slice against every route sends a new connection's Initial to whichever stale route came first, and the handshake never completes. Its initial DCID is the key a retransmit carries; a new connection's random DCID matches nothing and is accepted.
    if router.drive(dcid, packet, from) {
        return;
    }
    if let Some(key) = router.initial_route(dcid, peer_cid) {
        router.drive(&key, packet, from);
    } else if initial {
        router.accept(packet, from, template, peer_cid, dcid);
    }
}

/// The socket and validated server configuration a served hysteria loop needs, built where a bind
/// failure can still be reported instead of inside the detached thread.
pub(crate) struct Prepared {
    sock: crate::quic::Datagram,
    local: std::net::SocketAddr,
    template: quiche::Config,
}

impl Prepared {
    #[cfg(test)]
    pub(crate) fn local_addr(&self) -> std::net::SocketAddr {
        self.local
    }
}

pub(crate) fn prepare(
    address: &str,
    identity: &ferrox_core::tls::TlsServerConfig,
    cc: hysteria::Congestion,
    obfs_password: &str,
    quic: Option<&hysteria::QuicParams>,
    v6_only: bool,
) -> Option<Prepared> {
    let sock = if v6_only {
        crate::quic::bind_datagram_v6_only(address)
    } else {
        crate::quic::bind_datagram(address)
    }
    .ok()?;
    let local = sock.local_addr().ok()?;
    let template = server_config(identity, cc, quic)?;
    let sock = match hysteria::Salamander::new(obfs_password) {
        Some(obfs) => crate::quic::Datagram::obfuscated(sock, obfs),
        None => crate::quic::Datagram::plain(sock),
    };
    let sock = gso(sock, quic);
    Some(Prepared {
        sock,
        local,
        template,
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn serve_loop(
    address: &str,
    auths: &[String],
    identity: &ferrox_core::tls::TlsServerConfig,
    cc: hysteria::Congestion,
    obfs_password: &str,
    masq: &Masquerade,
    serve: &Serve,
    udp_idle: Duration,
    quic: Option<&hysteria::QuicParams>,
    realm: Option<&ferrox_core::realm::Config>,
    v6_only: bool,
    plan: Option<Arc<crate::proxy::RoutePlan>>,
) {
    let Some(prepared) = prepare(address, identity, cc, obfs_password, quic, v6_only) else {
        return;
    };
    serve_prepared(
        prepared, auths, masq, serve, udp_idle, quic, realm, None, plan,
    );
}

struct RealmStop<'a> {
    stop: &'a AtomicBool,
    state: Option<&'a crate::hysteria_realm::RealmState>,
}

impl RealmStop<'_> {
    fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(state) = self.state {
            state.interrupt_events();
            state.interrupt_requests();
        }
    }
}

impl Drop for RealmStop<'_> {
    fn drop(&mut self) {
        self.stop();
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(crate) fn serve_prepared(
    prepared: Prepared,
    auths: &[String],
    masq: &Masquerade,
    serve: &Serve,
    udp_idle: Duration,
    quic: Option<&hysteria::QuicParams>,
    realm: Option<&ferrox_core::realm::Config>,
    stop: Option<&Arc<AtomicBool>>,
    plan: Option<Arc<crate::proxy::RoutePlan>>,
) {
    let Prepared {
        sock,
        local,
        mut template,
    } = prepared;
    let sock = Arc::new(sock);
    let realm_state = realm.map(|_| crate::hysteria_realm::RealmState::new());
    let realm_guard_state = realm_state.clone();
    let realm_stop = Arc::new(AtomicBool::new(false));
    let realm_guard = RealmStop {
        stop: &realm_stop,
        state: realm_guard_state.as_deref(),
    };
    let mut realm_worker = None;
    if let Some((cfg, state)) = realm.cloned().zip(realm_state.clone()) {
        let stop = Arc::clone(&realm_stop);
        let sock_for_realm = Arc::clone(&sock);
        realm_worker = Some(std::thread::spawn(move || {
            crate::hysteria_realm::serve_registration(sock_for_realm, &cfg, state, stop);
        }));
    }
    let mut router = Router {
        sock: Arc::clone(&sock),
        local,
        auths,
        serve,
        masq: Arc::from(masq.clone()),
        realm_state,
        udp_idle,
        cc_rx: quic.map_or(0, |params| params.brutal_down),
        brutal_up: quic.map_or(0, |params| params.brutal_up),
        plan,
        stateless_reset: quic.is_none_or(|params| !params.disable_stateless_reset),
        drain: RelayDrain::new(),
        routes: HashMap::new(),
        by_client_cid: HashMap::new(),
        by_initial_dcid: HashMap::new(),
        retired: Vec::new(),
        streams: Vec::new(),
    };
    let mut buf = Unfilled::<RECV_ROOM>::new();
    if router.sock.set_read_timeout(Some(ROUTE_POLL)).is_err() {
        realm_guard.stop();
        if let Some(worker) = realm_worker.take() {
            let _ = worker.join();
        }
        return;
    }
    #[cfg(target_os = "linux")]
    let mut batch = crate::quic::Batch::new();
    let mut idle_at = Instant::now();
    loop {
        if stop.is_some_and(|stop| stop.load(Ordering::SeqCst)) {
            break;
        }
        #[cfg(target_os = "linux")]
        match crate::quic::recv_batch(&router.sock, &mut batch) {
            crate::quic::Drain::Read => {
                for at in 0..batch.len() {
                    let Some((packet, from)) = batch.at(at) else {
                        continue;
                    };
                    if router.realm_state.as_ref().is_some_and(|state| {
                        crate::hysteria_realm::demux(state, &router.sock, packet, from)
                    }) {
                        continue;
                    }
                    route_packet(&mut router, &mut template, packet, from);
                }
                router.wake();
                if idle_at.elapsed() >= ROUTE_POLL {
                    router.idle();
                    idle_at = Instant::now();
                }
                continue;
            }
            crate::quic::Drain::Empty => {
                router.idle();
                continue;
            }
            crate::quic::Drain::Unbatchable => {}
            // A socket that coalesces must not be read one segment wide.
            crate::quic::Drain::Unreadable => break,
        }
        match router.sock.recv_from(buf.as_mut()) {
            Ok((n, from)) => {
                if router.realm_state.as_ref().is_some_and(|state| {
                    crate::hysteria_realm::demux(state, &router.sock, &buf.as_mut()[..n], from)
                }) {
                    router.wake();
                    continue;
                }
                route_packet(&mut router, &mut template, &mut buf.as_mut()[..n], from);
                router.wake();
                if idle_at.elapsed() >= ROUTE_POLL {
                    router.idle();
                    idle_at = Instant::now();
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                router.idle();
            }
            Err(_) => break,
        }
    }
    realm_guard.stop();
    let mut readers = Vec::new();
    for inbound in router.routes.values_mut() {
        for (_, mut flow) in inbound.udp.drain() {
            flow.stop.store(true, Ordering::Relaxed);
            if let Some(reader) = flow.reader.take() {
                readers.push(reader);
            }
        }
        if let Ok(mut conn) = inbound.conn.lock() {
            let _ = conn.close(true, 0, b"");
        }
    }
    readers.append(&mut router.retired);
    for reader in readers {
        let _ = reader.join();
    }
    for stream in router.streams.drain(..) {
        let _ = stream.join();
    }
    router.drain.wait_empty();
    if let Some(worker) = realm_worker {
        let _ = worker.join();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::quic::MAX_DATAGRAM;

    /// The bucket's burst is free, a peek deducts nothing, and a retry after waiting is charged once for the bytes delivered.
    #[test]
    fn a_pacer_peek_is_free_and_a_completed_read_charges_once() {
        let start = Instant::now();
        let mut bucket = Pacer::new(1_000_000);
        assert_eq!(bucket.wait_for(start, 262_144), None, "the burst is free");
        bucket.commit(262_144);
        let deficit = bucket.wait_for(start, 65_536).expect("a deficit");
        assert_eq!(
            bucket.wait_for(start, 65_536),
            Some(deficit),
            "peeking again deducts nothing"
        );
        let later = start + deficit;
        assert_eq!(
            bucket.wait_for(later, 65_536),
            None,
            "the refill covers one read"
        );
        bucket.commit(65_536);
        assert_eq!(
            bucket.wait_for(later, 65_536),
            Some(deficit),
            "the delivered read was charged exactly once"
        );
    }

    /// A low negotiated rate still arms a bucket whose burst scales to the rate: the second chunk waits about a second at 8 kB/s instead of sailing unpaced.
    #[test]
    fn a_low_rate_bucket_scales_its_burst_to_the_rate() {
        let start = Instant::now();
        let mut bucket = Pacer::new(8_000);
        assert_eq!(
            bucket.wait_for(start, 8_000),
            None,
            "one second of burst is free"
        );
        bucket.commit(8_000);
        assert_eq!(
            bucket.wait_for(start, 8_000),
            Some(Duration::from_secs(1)),
            "the next second-sized chunk waits a second"
        );
    }

    /// The idle burst accrues to one second of the bucket's own rate, not an absolute 262144: a slow bucket cannot idle-accrue a 32-second burst, and a fast bucket is not ceilinged at ~52 MB/s by the refill cap.
    #[test]
    fn a_bucket_refills_to_one_second_of_its_own_rate() {
        let start = Instant::now();
        let mut slow = Pacer::new(8_000);
        slow.commit(8_000);
        let wait = slow
            .wait_for(start + Duration::from_secs(60), 262_144)
            .expect("a 262144-byte chunk still waits at 8 kB/s");
        assert!(
            wait > Duration::from_secs(30) && wait < Duration::from_secs(33),
            "after 60 idle seconds the burst is ~1 s of tokens, not 262144: {wait:?}"
        );
        let mut fast = Pacer::new(100_000_000);
        fast.commit(262_144);
        // Elapsed measured from the bucket's own construction instant, so the refill lands a hair under 10 MB; the old absolute cap waited ~97 ms here.
        let wait = fast.wait_for(start + Duration::from_millis(100), 10_000_000);
        assert!(
            wait.is_none_or(|wait| wait < Duration::from_millis(1)),
            "100 ms at 100 MB/s refills ~10 MB of tokens, past any absolute cap: {wait:?}"
        );
    }

    /// A literal target peer passes through; a fresh name misses the cache and resolves in the background instead of stalling the sweep.
    #[test]
    fn a_cache_miss_target_peer_never_resolves_inline() {
        assert_eq!(
            target_peer("192.0.2.9:443"),
            Some("192.0.2.9:443".parse().expect("addr"))
        );
        assert_eq!(target_peer("nonexistent.invalid:443"), None);
        assert_eq!(
            target_peer("nonexistent.invalid:443"),
            None,
            "an in-flight name stays a miss, spawned once"
        );
    }

    #[test]
    fn a_new_association_uses_a_remembered_answer() {
        let host = "first-datagram.ferrox.invalid";
        let addr: SocketAddr = "192.0.2.44:443".parse().expect("addr");
        crate::proxy::remember_lookup(host, 443, &[addr]);
        assert_eq!(
            target_peer_blocking(&format!("{host}:443")),
            Some(addr),
            "the first datagram spends the cache, not a miss"
        );
    }

    /// The effective client receive cap never exceeds the configured request and never vanishes when the advertisement is absent or malformed (0): the operator's `brutal_down` stands unless the server advertises tighter.
    #[test]
    fn the_effective_cc_rx_never_exceeds_the_request() {
        assert_eq!(effective_cc_rx(0, 0), 0);
        assert_eq!(effective_cc_rx(0, 500), 500);
        assert_eq!(effective_cc_rx(1_000_000, 0), 1_000_000);
        assert_eq!(effective_cc_rx(1_000_000, 250_000), 250_000);
        assert_eq!(effective_cc_rx(250_000, 1_000_000), 250_000);
        assert_eq!(effective_cc_rx(1_000_000, u64::MAX), 1_000_000);
    }

    /// An oversize datagram larger than one burst is admitted once carrying the deficit instead of being shed forever; ordinary unaffordable charges still refuse.
    #[test]
    fn an_oversize_datagram_is_admitted_once_carrying_the_deficit() {
        let mut bucket = Pacer::new(65_536);
        assert!(
            bucket.admit_charged(70_000),
            "larger than the 65,536 burst: admitted once with deficit"
        );
        assert!(
            bucket.tokens < 0.0,
            "the deficit is carried: {}",
            bucket.tokens
        );
        assert!(
            !bucket.admit_charged(1_000),
            "ordinary datagrams wait for refill while in deficit"
        );
        assert!(
            !bucket.admit_charged(70_000),
            "a second oversize datagram sheds while the deficit stands"
        );
        bucket.refill(std::time::Instant::now() + Duration::from_secs(2));
        assert!(
            bucket.admit_charged(70_000),
            "oversize admits again once the bucket refills to non-negative"
        );
    }

    /// Reserves are atomic: a second writer cannot spend tokens the first already took, and a refund returns unaccepted bytes.
    #[test]
    fn pacer_reserve_is_atomic_and_refundable() {
        let mut bucket = Pacer::new(1_000_000);
        assert_eq!(bucket.try_reserve_partial(200_000), 200_000);
        let remainder = bucket.try_reserve_partial(200_000);
        assert!(
            (62_144..200_000).contains(&remainder),
            "the same burst cannot be spent twice: only the remainder (~62k) is taken, got {remainder}"
        );
        bucket.refund(150_000);
        assert!(
            bucket.try_reserve_partial(200_000) >= 150_000,
            "refunded tokens are spendable again (the bucket was drained to zero first)"
        );
        assert_eq!(
            bucket.quantum(),
            65_536,
            "a 1 MB/s rate clamps the quantum at 64 KiB"
        );
        assert_eq!(
            Pacer::new(8_000).quantum(),
            800,
            "the quantum is a tenth of a second of rate"
        );
        let mut tiny = Pacer::new(10);
        assert_eq!(
            tiny.try_reserve_partial(100),
            10,
            "a tiny burst drains partially, not all-or-nothing"
        );
        assert_eq!(
            tiny.try_reserve_partial(1),
            0,
            "an empty bucket reserves nothing yet"
        );
    }

    /// A peek-sleep-peek loop at a small rate makes progress in virtual time instead of diverging: each retry waits only for the refill since the last peek.
    #[test]
    #[allow(clippy::cast_precision_loss)]
    fn a_pacer_retry_loop_makes_progress_at_a_small_rate() {
        let start = Instant::now();
        let mut bucket = Pacer::new(1_000_000);
        let chunk = 65_536usize;
        let total = 262_144 + 4 * chunk;
        let mut now = start;
        let mut delivered = 0usize;
        while delivered < total {
            match bucket.wait_for(now, chunk) {
                None => {
                    bucket.commit(chunk);
                    delivered += chunk;
                }
                Some(deficit) => now += deficit,
            }
        }
        let waited = now.saturating_duration_since(start);
        assert!(
            waited >= Duration::from_secs_f64(4.0 * chunk as f64 / 1_000_000.0 - 0.001)
                && waited <= Duration::from_secs_f64(4.0 * chunk as f64 / 1_000_000.0 + 0.001),
            "the loop waits for the refill and no more: {waited:?}"
        );
    }

    #[test]
    fn a_plain_http_origin_is_not_handed_browser_credentials() {
        let request = hysteria::H3Request {
            method: "GET".to_owned(),
            path: "/".to_owned(),
            authority: "origin.test".to_owned(),
            headers: vec![
                ("Cookie".to_owned(), "session=1".to_owned()),
                ("Authorization".to_owned(), "Bearer secret".to_owned()),
                ("X-Keep".to_owned(), "yes".to_owned()),
            ],
            body: Vec::new(),
        };
        let plain = origin_request(&request, "origin.test", false, false, None, true);
        let plain = String::from_utf8(plain).expect("head");
        assert!(!plain.contains("Cookie:"), "{plain}");
        assert!(!plain.contains("Authorization:"), "{plain}");
        assert!(plain.contains("X-Keep: yes"), "{plain}");

        let tls = origin_request(&request, "origin.test", false, false, None, false);
        let tls = String::from_utf8(tls).expect("head");
        assert!(tls.contains("Cookie: session=1"), "{tls}");
        assert!(tls.contains("Authorization: Bearer secret"), "{tls}");
    }

    #[test]
    fn a_head_reply_keeps_its_client_method() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n";
        let response = read_origin(&mut std::io::Cursor::new(raw), b"HEAD / HTTP/1.1\r\n")
            .expect("a head reply");
        assert_eq!(response.status, 200);
        assert_eq!(response.body, Vec::<u8>::new());
    }

    #[test]
    fn a_listing_href_escapes_url_syntax() {
        let dir = std::env::temp_dir().join(format!("ferrox-listing-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("the listing directory");
        std::fs::write(dir.join("a#b c.txt"), b"x").expect("the listed file");
        let html = directory_listing(&dir);
        assert!(html.contains("href=\"a%23b%20c.txt\""), "{html}");
        assert!(html.contains(">a#b c.txt</a>"), "{html}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_read_error_below_the_cap_is_not_a_complete_response() {
        struct FailsAfter {
            raw: Vec<u8>,
            at: usize,
        }
        impl Read for FailsAfter {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.at == self.raw.len() {
                    return Err(std::io::Error::other("origin reset"));
                }
                let len = buf.len().min(self.raw.len() - self.at);
                buf[..len].copy_from_slice(&self.raw[self.at..self.at + len]);
                self.at += len;
                Ok(len)
            }
        }
        let raw = b"HTTP/1.1 200 OK\r\n\r\npartial".to_vec();
        let mut stream = FailsAfter { raw, at: 0 };
        assert!(
            read_origin(&mut stream, b"GET / HTTP/1.1\r\n").is_none(),
            "an error on a close-delimited body is not a clean close"
        );
    }

    #[test]
    fn a_response_clipped_at_the_cap_reports_the_size_limit() {
        let mut raw = b"HTTP/1.1 200 OK\r\nContent-Length: 70000\r\n\r\n".to_vec();
        raw.resize(MASQ_BODY_CAP, b'x');
        let response = read_origin(&mut std::io::Cursor::new(raw), b"GET / HTTP/1.1\r\n")
            .expect("a size-limit answer");
        assert_eq!(response.status, 502);
        assert_eq!(response.body, b"502 origin response too large\n");
    }

    #[test]
    fn a_close_delimited_response_past_the_cap_is_not_accepted_as_complete() {
        let mut raw = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
        raw.resize(MASQ_BODY_CAP + 1, b'x');
        let response = read_origin(&mut std::io::Cursor::new(raw), b"GET / HTTP/1.1\r\n")
            .expect("a size-limit answer");
        assert_eq!(response.status, 502);
        assert_eq!(response.body, b"502 origin response too large\n");
    }

    #[test]
    fn an_informational_head_does_not_hide_the_final_framing() {
        let raw = b"HTTP/1.1 103 Early Hints\r\nLink: </x>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
        assert!(origin_frames_its_body(raw));
        let close = b"HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 200 OK\r\n\r\n";
        assert!(!origin_frames_its_body(close));
    }

    #[test]
    fn a_complete_close_delimited_response_at_the_cap_is_accepted() {
        let mut raw = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
        raw.resize(MASQ_BODY_CAP, b'x');
        let response = read_origin(&mut std::io::Cursor::new(raw), b"GET / HTTP/1.1\r\n")
            .expect("a complete response");
        assert_eq!(response.status, 200);
        assert_eq!(response.body.len(), MASQ_BODY_CAP - 19);
    }

    #[test]
    fn an_indeterminate_probe_on_a_close_delimited_response_reports_the_size_limit() {
        struct StallsAtCap {
            raw: Vec<u8>,
            at: usize,
        }
        impl Read for StallsAtCap {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.at == self.raw.len() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::WouldBlock,
                        "probe timed out",
                    ));
                }
                let len = buf.len().min(self.raw.len() - self.at);
                buf[..len].copy_from_slice(&self.raw[self.at..self.at + len]);
                self.at += len;
                Ok(len)
            }
        }
        let mut raw = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
        raw.resize(MASQ_BODY_CAP, b'x');
        let mut stream = StallsAtCap { raw, at: 0 };
        let response =
            read_origin(&mut stream, b"GET / HTTP/1.1\r\n").expect("a size-limit answer");
        assert_eq!(response.status, 502);
        assert_eq!(response.body, b"502 origin response too large\n");
    }

    #[test]
    fn a_padded_auth_block_fits_the_handshakes_buffer() {
        let padding = "a".repeat(2048);
        let mut block = Vec::with_capacity(AUTH_REQUEST_ROOM + 6 + padding.len());
        let counts = ferrox_core::alloc_count::measure(|| {
            hysteria::build_auth_request("s3cret", 1_310_720, &padding, &mut block);
        })
        .1;
        assert_eq!((counts.allocs, counts.bytes, counts.zeroed), (0, 0, 0));
        let mut response = Vec::with_capacity(AUTH_RESPONSE_ROOM + padding.len());
        let counts = ferrox_core::alloc_count::measure(|| {
            hysteria::build_auth_response(true, 65_536, &padding, &mut response);
        })
        .1;
        assert_eq!((counts.allocs, counts.bytes, counts.zeroed), (0, 0, 0));
    }

    #[test]
    fn an_auth_padding_is_alphanumeric_inside_the_reference_range() {
        let mut raw = [0u8; 2050];
        for _ in 0..512 {
            let padding = hysteria_padding(256, 2048, &mut raw);
            assert!((256..2048).contains(&padding.len()), "{}", padding.len());
            assert!(padding.bytes().all(|byte| PADDING_CHARS.contains(&byte)));
        }
    }

    /// The buffer form the decode had, kept as the bytes every path has to still reach.
    fn the_buffer_decode(input: &str) -> Option<String> {
        let bytes = input.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0usize;
        while i < bytes.len() {
            match bytes[i] {
                b'%' => {
                    let hi = hex_val(*bytes.get(i + 1)?)?;
                    let lo = hex_val(*bytes.get(i + 2)?)?;
                    out.push(hi << 4 | lo);
                    i += 3;
                }
                other => {
                    out.push(other);
                    i += 1;
                }
            }
        }
        String::from_utf8(out).ok()
    }

    /// The escapes a browser sends, the multi-byte and literal-percent ones, and the half-escapes that reject the whole path.
    const DECODED_PATHS: &[&str] = &[
        "",
        "/",
        "/index.html",
        "/static/css/site.css?v=2",
        "/a%20b/c.txt",
        "/%2E%2E/escape",
        "/%2e%2e%2f",
        "/caf%C3%A9/menu.json",
        "/100%25",
        "/a%2",
        "/a%zz",
        "/%",
        "/%FF",
        "/sp ace/../x",
    ];

    /// Every path decodes to the bytes the buffer form produced and rejects exactly the paths it rejected, so lending a percent-free path back changes no answer.
    #[test]
    fn every_path_decodes_to_the_bytes_the_buffer_form_decoded() {
        for path in DECODED_PATHS {
            assert_eq!(
                percent_decode(path).as_deref(),
                the_buffer_decode(path).as_deref(),
                "path {path:?}"
            );
        }
    }

    /// A path with no escape opens nothing: 4096 static requests are lent the request's own text, and the one buffer is opened only when a `%` can change a byte.
    #[test]
    fn a_path_with_no_escape_is_lent_back_undecoded() {
        let ((), counts) = ferrox_core::alloc_count::measure(|| {
            for _ in 0..4096 {
                std::hint::black_box(percent_decode(std::hint::black_box("/static/css/site.css")));
            }
        });
        assert_eq!(counts.allocs, 0, "no escape, no buffer");
        assert!(
            matches!(
                percent_decode("/static/css/site.css"),
                Some(std::borrow::Cow::Borrowed(_))
            ),
            "the answer is the caller's own text"
        );
        let (_, escaped) = ferrox_core::alloc_count::measure(|| percent_decode("/a%20b"));
        assert_eq!(escaped.allocs, 1, "an escape opens the one buffer it needs");
    }

    /// The whole static answer over a real file adds only the path it builds and the one growth that path takes to the platform's own read, measured in the same process so an allocator that opens more for a file is a floor and not a budget.
    #[test]
    fn a_static_file_answer_opens_only_the_path_and_the_file() {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "ferrox-static-answer-{}-{stamp}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("stages dir");
        std::fs::write(dir.join("hello.txt"), b"static bytes").expect("stages file");
        let request = hysteria::H3Request {
            method: "GET".to_owned(),
            path: "/hello.txt".to_owned(),
            authority: "cover.test".to_owned(),
            headers: Vec::new(),
            body: Vec::new(),
        };
        let root = dir.to_str().expect("ascii").to_owned();
        // The floor is the platform's own file work on the path `serve_file` resolves, so the difference is this tree's buffers and nothing the standard library opens.
        let file = dir.join("hello.txt");
        let ((), floor) = ferrox_core::alloc_count::measure(|| {
            let _ = std::hint::black_box(&file).is_dir();
            std::hint::black_box(std::fs::read(std::hint::black_box(&file)).expect("reads"));
        });
        let mut out = Vec::with_capacity(256);
        serve_file(&root, &request, &mut out);
        assert!(
            out.windows(12).any(|window| window == b"static bytes"),
            "the file's bytes are in the answer"
        );
        let ((), counts) = ferrox_core::alloc_count::measure(|| {
            out.clear();
            serve_file(std::hint::black_box(&root), &request, &mut out);
        });
        // Windows' canonicalize opens two more for its verbatim prefix; the rest is this tree's.
        assert_eq!(
            counts.allocs,
            floor.allocs + if cfg!(windows) { 6 } else { 4 },
            "the root's resolution, the request's resolution and their joins are all the answer adds to the platform's own read"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The client's UDP reply leaves the head and the arrived payload as two parts, so the payload
    /// is handed to the socket where it landed rather than gathered into a reply buffer.
    #[test]
    fn a_client_reply_hands_the_payload_over_by_pointer() {
        let destination: SocketAddr = "198.51.100.7:5353".parse().expect("addr");
        let payload: Vec<u8> = (0..512).map(|i| (i as u8) ^ 0x0f).collect();
        let mut head = Vec::with_capacity(22);
        let (front, tail) = crate::proxy::socks_udp_parts(&mut head, &destination, &payload);
        assert_eq!(
            tail.as_ptr(),
            payload.as_ptr(),
            "the payload must be the sendmsg part itself, not a copy of it"
        );
        assert_eq!(tail.len(), payload.len());
        assert_eq!(
            front,
            &[0u8, 0, 0, 1, 198, 51, 100, 7, 0x14, 0xe9][..],
            "the head is the reserved pair, the ipv4 family, its body and a port"
        );
        let ((), counts) = ferrox_core::alloc_count::measure(|| {
            for _ in 0..4096 {
                let (front, tail) =
                    crate::proxy::socks_udp_parts(&mut head, &destination, &payload);
                std::hint::black_box((front.as_ptr(), tail.as_ptr()));
            }
        });
        assert_eq!(counts.allocs, 0, "the head is reused, the payload is lent");
    }

    #[test]
    fn server_config_refuses_without_a_chain_it_can_read() {
        let cc = hysteria::Congestion::Bbr;
        let empty = ferrox_core::tls::TlsServerConfig {
            certs: Vec::new(),
            ..minted_identity()
        };
        assert!(server_config(&empty, cc, None).is_none());
        let mut double = minted_identity();
        double.certs[0].key_der = vec![0u8; 16];
        assert!(server_config(&double, cc, None).is_none());
    }

    #[test]
    fn a_served_lane_starts_with_a_window_wider_than_ten_packets() {
        let identity = minted_identity();
        let roots = identity.certs[0].cert_chain.clone();
        let client_addr = "127.0.0.1:50000".parse().expect("addr");
        let server_addr = "127.0.0.1:443".parse().expect("addr");
        let client_cid = [1u8; SCID_LEN];
        let server_cid = [2u8; SCID_LEN];
        let mut client_config =
            crate::quic::quiche_config(&roots, Some("reno")).expect("trusts the lane");
        let mut server_config =
            server_config(&identity, hysteria::Congestion::Reno, None).expect("serves");
        let mut client = quiche::connect_with_buffer_factory::<crate::quic::BytesBufFactory>(
            None,
            &quiche::ConnectionId::from_ref(&client_cid),
            client_addr,
            server_addr,
            &mut client_config,
        )
        .expect("connects");
        let mut server = quiche::accept_with_buf_factory::<crate::quic::BytesBufFactory>(
            &quiche::ConnectionId::from_ref(&server_cid),
            None,
            server_addr,
            client_addr,
            &mut server_config,
        )
        .expect("accepts");
        let mut up = Unfilled::<MAX_DATAGRAM>::new();
        let mut down = Unfilled::<MAX_DATAGRAM>::new();
        for _ in 0..8 {
            while let Ok((n, _)) = client.send(up.as_mut()) {
                server
                    .recv(
                        &mut up.as_mut()[..n],
                        quiche::RecvInfo {
                            from: client_addr,
                            to: server_addr,
                        },
                    )
                    .expect("drives the server");
            }
            while let Ok((n, _)) = server.send(down.as_mut()) {
                client
                    .recv(
                        &mut down.as_mut()[..n],
                        quiche::RecvInfo {
                            from: server_addr,
                            to: client_addr,
                        },
                    )
                    .expect("drives the client");
            }
            if client.is_established() && server.is_established() {
                break;
            }
        }
        assert!(server.is_established(), "the lane handshook");
        let payload = vec![0u8; 1 << 20];
        let mut off = 0;
        while off < payload.len() {
            match server.stream_send(1, &payload[off..], true) {
                Ok(n) => off += n,
                Err(quiche::Error::Done) => break,
                Err(e) => panic!("stream_send: {e:?}"),
            }
        }
        let mut sent = 0usize;
        while let Ok((n, _)) = server.send(down.as_mut()) {
            sent += n;
        }
        assert!(
            sent > 100_000,
            "the first flight is {sent} bytes; a ten-packet window stops near 12 KiB"
        );
    }

    #[test]
    fn a_stateless_reset_token_is_minted_afresh_per_accept() {
        let config = hysteria::Config {
            quic: Some(hysteria::QuicParams::default()),
            ..hysteria::Config::default()
        };
        let mut server = server_template(&config);
        let first = peer_params_with(&mut server, true);
        let second = peer_params_with(&mut server, true);
        assert!(
            first.stateless_reset_token.is_some(),
            "an enabled reset sends a token"
        );
        assert_ne!(
            first.stateless_reset_token, second.stateless_reset_token,
            "two connections never share one token"
        );
    }

    #[test]
    fn a_disabled_stateless_reset_sends_no_token() {
        let config = hysteria::Config::default();
        let mut server = server_template(&config);
        let params = peer_params_with(&mut server, false);
        assert!(
            params.stateless_reset_token.is_none(),
            "a disabled reset advertises nothing"
        );
    }

    #[test]
    fn a_v6only_prepare_binds_the_quic_socket_v6_only() {
        let prepared = prepare(
            "[::]:0",
            &minted_identity(),
            hysteria::Congestion::Bbr,
            "",
            None,
            true,
        )
        .expect("prepares");
        assert!(
            socket2::SockRef::from(prepared.sock.socket())
                .only_v6()
                .expect("reads the option")
        );
    }

    fn minted_identity() -> ferrox_core::tls::TlsServerConfig {
        let minted = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
            .expect("mints a certificate");
        ferrox_core::tls::TlsServerConfig {
            certs: vec![ferrox_core::tls::CertEntry {
                cert_chain: crate::quic::parse_ca_pem(minted.cert.pem().as_bytes()),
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

    /// A server template over a freshly minted certificate.
    fn server_template(config: &hysteria::Config) -> quiche::Config {
        server_config(&minted_identity(), config.cc, config.quic.as_ref()).expect("a server config")
    }

    /// One accept off the shared template, then a client handshake to read what it sent.
    fn peer_params_with(server: &mut quiche::Config, reset: bool) -> quiche::TransportParams {
        assert!(mint_reset_token(server, reset));
        let mut client_config = quiche::Config::new(quiche::PROTOCOL_VERSION).expect("configures");
        client_config.verify_peer(false);
        client_config
            .set_application_protos(&[crate::quic::ALPN])
            .expect("negotiates");
        let client_addr = "127.0.0.1:50000".parse().expect("addr");
        let server_addr = "127.0.0.1:443".parse().expect("addr");
        let client_cid = [1u8; SCID_LEN];
        let server_cid = [2u8; SCID_LEN];
        let mut client = quiche::connect_with_buffer_factory::<crate::quic::BytesBufFactory>(
            None,
            &quiche::ConnectionId::from_ref(&client_cid),
            client_addr,
            server_addr,
            &mut client_config,
        )
        .expect("connects");
        let mut server = quiche::accept_with_buf_factory::<crate::quic::BytesBufFactory>(
            &quiche::ConnectionId::from_ref(&server_cid),
            None,
            server_addr,
            client_addr,
            server,
        )
        .expect("accepts");
        let mut up = Unfilled::<MAX_DATAGRAM>::new();
        let mut down = Unfilled::<MAX_DATAGRAM>::new();
        for _ in 0..4 {
            while let Ok((n, _)) = client.send(up.as_mut()) {
                server
                    .recv(
                        &mut up.as_mut()[..n],
                        quiche::RecvInfo {
                            from: client_addr,
                            to: server_addr,
                        },
                    )
                    .expect("drives the server");
            }
            while let Ok((n, _)) = server.send(down.as_mut()) {
                client
                    .recv(
                        &mut down.as_mut()[..n],
                        quiche::RecvInfo {
                            from: server_addr,
                            to: client_addr,
                        },
                    )
                    .expect("drives the client");
            }
            if client.is_established() {
                break;
            }
        }
        client
            .peer_transport_params()
            .cloned()
            .expect("the server's shape arrived")
    }

    /// A live QUIC handshake between a tuned client and the server template.
    fn cover_pair() -> (QuicheConnection, QuicheConnection, SocketAddr, SocketAddr) {
        let mut server_config = server_template(&hysteria::Config::default());
        let mut client_config = quiche::Config::new(quiche::PROTOCOL_VERSION).expect("configures");
        crate::quic::tune_transport(&mut client_config);
        client_config.verify_peer(false);
        client_config
            .set_application_protos(&[crate::quic::ALPN])
            .expect("negotiates");
        let client_addr = "127.0.0.1:50001".parse().expect("addr");
        let server_addr = "127.0.0.1:443".parse().expect("addr");
        let client_cid = [1u8; SCID_LEN];
        let server_cid = [2u8; SCID_LEN];
        let mut client = quiche::connect_with_buffer_factory::<crate::quic::BytesBufFactory>(
            None,
            &quiche::ConnectionId::from_ref(&client_cid),
            client_addr,
            server_addr,
            &mut client_config,
        )
        .expect("connects");
        let mut server = quiche::accept_with_buf_factory::<crate::quic::BytesBufFactory>(
            &quiche::ConnectionId::from_ref(&server_cid),
            None,
            server_addr,
            client_addr,
            &mut server_config,
        )
        .expect("accepts");
        let mut up = Unfilled::<MAX_DATAGRAM>::new();
        let mut down = Unfilled::<MAX_DATAGRAM>::new();
        for _ in 0..8 {
            while let Ok((n, _)) = client.send(up.as_mut()) {
                server
                    .recv(
                        &mut up.as_mut()[..n],
                        quiche::RecvInfo {
                            from: client_addr,
                            to: server_addr,
                        },
                    )
                    .expect("drives the server");
            }
            while let Ok((n, _)) = server.send(down.as_mut()) {
                client
                    .recv(
                        &mut down.as_mut()[..n],
                        quiche::RecvInfo {
                            from: server_addr,
                            to: client_addr,
                        },
                    )
                    .expect("drives the client");
            }
            if client.is_established() && server.is_established() {
                break;
            }
        }
        assert!(client.is_established() && server.is_established());
        (client, server, client_addr, server_addr)
    }

    struct SocketLane {
        sock: crate::quic::Datagram,
        addr: SocketAddr,
        conn: QuicheConnection,
    }

    /// One lane's sweep: flush what it wrote, then hand every queued packet to its peer.
    fn sweep(
        from: &mut QuicheConnection,
        from_sock: &crate::quic::Datagram,
        to: &mut QuicheConnection,
        to_sock: &crate::quic::Datagram,
        to_addr: SocketAddr,
    ) {
        crate::quic::flush_egress(from, from_sock);
        let _ = to_sock.set_read_timeout(Some(Duration::from_millis(10)));
        let mut room = [0u8; MAX_DATAGRAM];
        while let Ok((n, peer)) = to_sock.recv_from(&mut room) {
            let _ = to.recv(
                &mut room[..n],
                quiche::RecvInfo {
                    from: peer,
                    to: to_addr,
                },
            );
        }
    }

    /// A datagram lane over real loopback sockets, so a relay's own `flush_egress` lands where the
    /// other end can read it rather than in a socket no test owns.
    fn socket_pair(tweak: impl FnOnce(&mut quiche::Config)) -> (SocketLane, SocketLane) {
        let mut server_config = server_template(&hysteria::Config::default());
        let mut client_config = quiche::Config::new(quiche::PROTOCOL_VERSION).expect("configures");
        crate::quic::tune_transport(&mut client_config);
        client_config.verify_peer(false);
        client_config
            .set_application_protos(&[crate::quic::ALPN])
            .expect("negotiates");
        client_config.enable_dgram(true, 1024, 1024);
        tweak(&mut client_config);
        let server_sock =
            crate::quic::Datagram::plain(std::net::UdpSocket::bind("127.0.0.1:0").expect("binds"));
        let server_addr = server_sock.local_addr().expect("addr");
        let client_sock =
            crate::quic::Datagram::plain(std::net::UdpSocket::bind("127.0.0.1:0").expect("binds"));
        let client_addr = client_sock.local_addr().expect("addr");
        let client_cid = [3u8; SCID_LEN];
        let server_cid = [4u8; SCID_LEN];
        let client = quiche::connect_with_buffer_factory::<crate::quic::BytesBufFactory>(
            None,
            &quiche::ConnectionId::from_ref(&client_cid),
            client_addr,
            server_addr,
            &mut client_config,
        )
        .expect("connects");
        let server = quiche::accept_with_buf_factory::<crate::quic::BytesBufFactory>(
            &quiche::ConnectionId::from_ref(&server_cid),
            None,
            server_addr,
            client_addr,
            &mut server_config,
        )
        .expect("accepts");
        let mut client = SocketLane {
            sock: client_sock,
            addr: client_addr,
            conn: client,
        };
        let mut server = SocketLane {
            sock: server_sock,
            addr: server_addr,
            conn: server,
        };
        for _ in 0..64 {
            sweep(
                &mut client.conn,
                &client.sock,
                &mut server.conn,
                &server.sock,
                server.addr,
            );
            sweep(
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
        assert!(client.conn.is_established() && server.conn.is_established());
        (client, server)
    }

    fn inbound(shared: &Arc<Mutex<QuicheConnection>>) -> Inbound {
        Inbound {
            conn: Arc::clone(shared),
            client_cid: vec![5u8; 8],
            initial_dcid: vec![6u8; 8],
            source_ids: Vec::new(),
            standing: Standing::Authed,
            settings_sent: true,
            settings_done: true,
            auth_buf: Vec::new(),
            auth_fin: false,
            wakes: Driver::new(),
            udp: HashMap::new(),
            pending: HashMap::new(),
            pending_bytes: 0,
            cc_rx: 0,
            brutal_up: 0,
            peer_pacer: None,
            rx_pacer: None,
            plan: None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn relay_one(
        client: &mut SocketLane,
        shared: &Arc<Mutex<QuicheConnection>>,
        sock: &Arc<crate::quic::Datagram>,
        server_addr: SocketAddr,
        inbound: &mut Inbound,
        retired: &mut Vec<std::thread::JoinHandle<()>>,
        session: u32,
        destination: &str,
        payload: &[u8],
    ) {
        let mut wire = Vec::new();
        hysteria::encode_udp(
            &UdpMessage {
                session,
                packet: 0,
                frag: 0,
                frags: 1,
                address: destination,
                payload,
            },
            &mut wire,
        )
        .expect("encodes");
        client.conn.dgram_send(&wire).expect("queues");
        {
            let mut conn = shared.lock().expect("locks");
            sweep(&mut client.conn, &client.sock, &mut conn, sock, server_addr);
            relay_datagrams(inbound, sock, shared, &mut conn, retired);
        }
    }

    fn stop_flows(inbound: &mut Inbound, retired: Vec<std::thread::JoinHandle<()>>) {
        for (_, mut flow) in inbound.udp.drain() {
            flow.stop.store(true, Ordering::Relaxed);
            if let Some(reader) = flow.reader.take() {
                let _ = reader.join();
            }
        }
        for reader in retired {
            let _ = reader.join();
        }
    }

    #[test]
    fn a_datagram_goes_to_the_address_in_its_own_header() {
        // One association may name two destinations; the second must not reuse the first's connected socket.
        let (mut client, server) = socket_pair(|_| {});
        let server_addr = server.addr;
        let shared = Arc::new(Mutex::new(server.conn));
        let sock = Arc::new(server.sock);
        let mut inbound = inbound(&shared);
        let mut retired = Vec::new();
        let first = UdpSocket::bind("127.0.0.1:0").expect("binds");
        let second = UdpSocket::bind("127.0.0.1:0").expect("binds");
        first
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("arms");
        second
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("arms");
        let first_addr = first.local_addr().expect("addr").to_string();
        let second_addr = second.local_addr().expect("addr").to_string();
        relay_one(
            &mut client,
            &shared,
            &sock,
            server_addr,
            &mut inbound,
            &mut retired,
            7,
            &first_addr,
            b"first",
        );
        let mut room = [0u8; 64];
        let (n, _) = first.recv_from(&mut room).expect("the first destination");
        assert_eq!(&room[..n], b"first");
        relay_one(
            &mut client,
            &shared,
            &sock,
            server_addr,
            &mut inbound,
            &mut retired,
            7,
            &second_addr,
            b"second",
        );
        let (n, _) = second
            .recv_from(&mut room)
            .expect("the second destination, not the first");
        assert_eq!(&room[..n], b"second");
        first
            .set_read_timeout(Some(Duration::from_millis(100)))
            .expect("arms");
        assert!(
            first.recv_from(&mut room).is_err(),
            "the first destination receives no copy of the second message"
        );
        stop_flows(&mut inbound, retired);
    }

    /// A first datagram naming an uncached hostname never blocks the sweep on resolution: it queues behind the background lookup and replays in order once the answer lands in the cache.
    #[test]
    fn a_datagram_behind_an_unresolved_name_queues_and_replays() {
        let (mut client, server) = socket_pair(|_| {});
        let server_addr = server.addr;
        let shared = Arc::new(Mutex::new(server.conn));
        let sock = Arc::new(server.sock);
        let mut inbound = inbound(&shared);
        let mut retired = Vec::new();
        let target = UdpSocket::bind("127.0.0.1:0").expect("binds");
        let target_addr = target.local_addr().expect("addr");
        target
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("arms");
        let host = format!("pending-replay-{}.invalid", std::process::id());
        relay_one(
            &mut client,
            &shared,
            &sock,
            server_addr,
            &mut inbound,
            &mut retired,
            42,
            &format!("{host}:443"),
            b"queued",
        );
        assert!(
            inbound.pending.contains_key(&42),
            "the datagram waits behind resolution instead of blocking on it"
        );
        assert!(
            !inbound.udp.contains_key(&42),
            "no association is opened yet"
        );
        crate::proxy::remember_lookup(&host, 443, &[target_addr]);
        // The next sweep pass opens the association and replays before the fresh datagram.
        let target_text = target_addr.to_string();
        relay_one(
            &mut client,
            &shared,
            &sock,
            server_addr,
            &mut inbound,
            &mut retired,
            43,
            &target_text,
            b"second",
        );
        let mut room = [0u8; 64];
        let (n, _) = target
            .recv_from(&mut room)
            .expect("the queued payload replays");
        assert_eq!(&room[..n], b"queued");
        let (n, _) = target
            .recv_from(&mut room)
            .expect("the fresh payload follows");
        assert_eq!(&room[..n], b"second");
        assert!(inbound.pending.is_empty(), "the queue drained on replay");
        stop_flows(&mut inbound, retired);
    }

    /// Background resolutions are capped: a flood of distinct fresh names cannot accumulate one live resolver thread per name.
    #[test]
    fn background_resolutions_are_capped() {
        const CAP: usize = 512;
        {
            let mut resolving = resolving();
            for i in 0..CAP {
                resolving.insert(format!("cap-seed-{i}.invalid:443"));
            }
        }
        let result = target_peer("cap-fresh-name.invalid:443");
        let seeded = {
            let resolving = resolving();
            let still = resolving
                .iter()
                .filter(|key| key.starts_with("cap-seed-"))
                .count();
            let fresh_present = resolving.contains("cap-fresh-name.invalid:443");
            (still, fresh_present)
        };
        {
            let mut resolving = resolving();
            resolving.retain(|key| !key.starts_with("cap-seed-"));
        }
        assert!(result.is_none(), "over the cap no resolution is started");
        assert_eq!(seeded.0, CAP, "the seeded entries are untouched");
        assert!(!seeded.1, "the fresh name was not admitted");
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn a_finished_reader_retires_its_association() {
        // A reader that saw its stop flag leaves a dead association; the next datagram must raise a new socket, not reuse the stopped one.
        let (mut client, server) = socket_pair(|_| {});
        let server_addr = server.addr;
        let shared = Arc::new(Mutex::new(server.conn));
        let sock = Arc::new(server.sock);
        let mut inbound = inbound(&shared);
        let mut retired = Vec::new();
        let first = UdpSocket::bind("127.0.0.1:0").expect("binds");
        let second = UdpSocket::bind("127.0.0.1:0").expect("binds");
        first
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("arms");
        second
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("arms");
        let first_addr = first.local_addr().expect("addr").to_string();
        let second_addr = second.local_addr().expect("addr").to_string();
        relay_one(
            &mut client,
            &shared,
            &sock,
            server_addr,
            &mut inbound,
            &mut retired,
            9,
            &first_addr,
            b"first",
        );
        let mut room = [0u8; 64];
        first.recv_from(&mut room).expect("the first destination");
        inbound
            .udp
            .get(&9)
            .expect("an association")
            .stop
            .store(true, Ordering::Relaxed);
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline
            && !inbound
                .udp
                .get(&9)
                .and_then(|flow| flow.reader.as_ref())
                .is_some_and(std::thread::JoinHandle::is_finished)
        {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            inbound
                .udp
                .get(&9)
                .and_then(|flow| flow.reader.as_ref())
                .is_some_and(std::thread::JoinHandle::is_finished),
            "the stopped reader ended"
        );
        relay_one(
            &mut client,
            &shared,
            &sock,
            server_addr,
            &mut inbound,
            &mut retired,
            9,
            &second_addr,
            b"second",
        );
        assert!(
            inbound
                .udp
                .get(&9)
                .is_some_and(|flow| !flow.stop.load(Ordering::Relaxed)),
            "the stopped association was replaced"
        );
        second
            .recv_from(&mut room)
            .expect("the replacement association reached the new destination");
        stop_flows(&mut inbound, retired);
    }

    #[test]
    fn a_reply_cannot_leave_after_the_association_stops() {
        // The stop flag can turn while the reader waits for the connection lock; the reply must not be sent after it does.
        let (mut client, server) = socket_pair(|_| {});
        let shared = Arc::new(Mutex::new(server.conn));
        let sock = Arc::new(server.sock);
        let target = Arc::new(UdpSocket::bind("127.0.0.1:0").expect("binds"));
        target
            .set_read_timeout(Some(Duration::from_millis(50)))
            .expect("arms");
        let sender = UdpSocket::bind("127.0.0.1:0").expect("binds");
        let target_addr = target.local_addr().expect("addr");
        let stop = Arc::new(AtomicBool::new(false));
        let guard = shared.lock().expect("locks");
        sender.send_to(b"late", target_addr).expect("sends");
        let reader = std::thread::spawn({
            let shared = Arc::clone(&shared);
            let sock = Arc::clone(&sock);
            let target = Arc::clone(&target);
            let stop = Arc::clone(&stop);
            move || {
                udp_reader(
                    &shared,
                    &sock,
                    &target,
                    &stop,
                    &Arc::new(Mutex::new(Instant::now())),
                    None,
                    11,
                );
            }
        });
        std::thread::sleep(Duration::from_millis(100));
        stop.store(true, Ordering::Relaxed);
        drop(guard);
        reader.join().expect("the reader ends");
        {
            let mut conn = shared.lock().expect("locks");
            sweep(
                &mut conn,
                &sock,
                &mut client.conn,
                &client.sock,
                client.addr,
            );
        }
        assert!(
            client.conn.dgram_recv_buf().is_err(),
            "the reply queued behind the lock was dropped"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn a_cover_response_resumes_after_a_short_write() {
        // A body larger than the peer's stream window must park and resume, not stop at the first short send.
        let (mut client, server) = socket_pair(|config| {
            config.set_initial_max_stream_data_bidi_local(128);
            config.set_initial_max_stream_data_bidi_remote(128);
        });
        let shared = Arc::new(Mutex::new(server.conn));
        let sock = Arc::new(server.sock);
        let server_addr = server.addr;
        let client_addr = client.addr;
        let mut block = Vec::new();
        ferrox_core::foxy::hpack::qpack_literal_many(
            &[
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "cover.test"),
                (":path", "/"),
            ],
            &mut block,
        );
        let mut seed = Vec::new();
        frames::quic_varint(&mut seed, frames::H3_HEADERS);
        frames::quic_varint(&mut seed, block.len() as u64);
        seed.extend_from_slice(&block);
        let request = assemble_request(&seed).expect("the request");
        let masq = Masquerade::Response {
            status: 200,
            headers: Vec::new(),
            body: vec![b'x'; 4096],
        };
        let mut expected = Vec::new();
        masq_bytes(
            &masq,
            &request,
            Some(&client_addr.to_string()),
            &mut expected,
        );
        client
            .conn
            .stream_send(AUTH_STREAM, b"x", false)
            .expect("opens the stream");
        {
            let mut conn = shared.lock().expect("locks");
            sweep(
                &mut client.conn,
                &client.sock,
                &mut conn,
                &sock,
                server_addr,
            );
        }
        let serve = std::thread::spawn({
            let shared = Arc::clone(&shared);
            let sock = Arc::clone(&sock);
            let masq = masq.clone();
            move || {
                serve_masquerade_stream(
                    &shared,
                    &sock,
                    AUTH_STREAM,
                    seed,
                    true,
                    client_addr,
                    &masq,
                );
            }
        });
        let mut got = Vec::new();
        let mut room = [0u8; 4096];
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            {
                let mut conn = shared.lock().expect("locks");
                sweep(
                    &mut conn,
                    &sock,
                    &mut client.conn,
                    &client.sock,
                    client_addr,
                );
            }
            loop {
                match client.conn.stream_recv(AUTH_STREAM, &mut room) {
                    Ok((n, _)) => got.extend_from_slice(&room[..n]),
                    Err(quiche::Error::Done) => break,
                    Err(error) => panic!("reads the cover reply: {error:?}"),
                }
            }
            if got.len() >= expected.len() {
                break;
            }
            {
                let mut conn = shared.lock().expect("locks");
                sweep(
                    &mut client.conn,
                    &client.sock,
                    &mut conn,
                    &sock,
                    server_addr,
                );
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        serve.join().expect("the cover worker ends");
        assert_eq!(got, expected, "the whole response crossed the short window");
    }

    /// A hop-by-hop name is matched where it sits, in any spelling: the lowercase copy it replaced
    /// allocated a `String` per header line. The counting allocator's `allocs` is the witness.
    #[test]
    fn a_hop_by_hop_name_is_matched_without_a_lowercase_copy() {
        let name = "Transfer-Encoding";
        let (hit, after) = ferrox_core::alloc_count::measure(|| is_hop_by_hop(name));
        let (lower, before) = ferrox_core::alloc_count::measure(|| name.to_ascii_lowercase());
        assert!(hit, "a mixed-case hop-by-hop name is recognised");
        assert_eq!(lower, "transfer-encoding");
        assert_eq!(before.allocs, 1, "the lowercase copy: {before:?}");
        assert_eq!(after.allocs, 0, "no lowercase copy: {after:?}");
        assert!(is_hop_by_hop("connection"));
        assert!(!is_hop_by_hop("Transfer-Encodings"), "a near miss is kept");
    }

    #[test]
    fn a_cover_request_never_authenticates_the_connection() {
        // A browser request is answered on stream 0 without touching `auths`; the flow gate must stay shut even though the cover exchange succeeded.
        let (mut client, mut server, client_addr, server_addr) = cover_pair();
        let mut up = Unfilled::<MAX_DATAGRAM>::new();

        let mut block = Vec::new();
        ferrox_core::foxy::hpack::qpack_literal_many(
            &[
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "cover.test"),
                (":path", "/"),
            ],
            &mut block,
        );
        let mut request = Vec::new();
        frames::quic_varint(&mut request, frames::H3_HEADERS);
        frames::quic_varint(&mut request, block.len() as u64);
        request.extend_from_slice(&block);
        client
            .stream_send(AUTH_STREAM, &request, true)
            .expect("sends the cover request");
        while let Ok((n, _)) = client.send(up.as_mut()) {
            server
                .recv(
                    &mut up.as_mut()[..n],
                    quiche::RecvInfo {
                        from: client_addr,
                        to: server_addr,
                    },
                )
                .expect("drives the server");
        }

        let shared = Arc::new(Mutex::new(server));
        let sock = Arc::new(crate::quic::Datagram::plain(
            std::net::UdpSocket::bind("127.0.0.1:0").expect("binds"),
        ));
        let mut inbound = Inbound {
            conn: Arc::clone(&shared),
            client_cid: vec![3u8; 8],
            initial_dcid: vec![4u8; 8],
            source_ids: Vec::new(),
            standing: Standing::Pending,
            settings_sent: true,
            settings_done: true,
            auth_buf: Vec::new(),
            auth_fin: false,
            wakes: Driver::new(),
            udp: HashMap::new(),
            pending: HashMap::new(),
            pending_bytes: 0,
            cc_rx: 0,
            brutal_up: 0,
            peer_pacer: None,
            rx_pacer: None,
            plan: None,
        };
        let auths: Vec<String> = Vec::new();
        let masq = Masquerade::NotFound;
        let outcome = {
            let mut conn = shared.lock().expect("locks");
            auth_exchange(
                &sock,
                &mut conn,
                None,
                &auths,
                &mut inbound,
                client_addr,
                &masq,
                &mut Vec::new(),
            )
        };
        assert!(matches!(outcome, Some(Auth::Cover)));
        assert!(
            matches!(inbound.standing, Standing::Pending),
            "the cover exchange grants no flow access and leaves the drive to mark it"
        );
    }

    /// The server's uplink bucket paces at its own `brutalUp`, never at the downlink hint it answers (`cc_rx`): with only `brutalUp` set the bucket exists, and with both set the directions keep their own rates.
    #[test]
    fn the_uplink_bucket_paces_at_brutal_up_not_the_downlink_hint() {
        // A zero peer advertisement leaves the server's own downlink cap standing (never an unpaced direction).
        for advertised in [10_000_000u64, 0] {
            let (mut client, mut server, client_addr, server_addr) = cover_pair();
            let mut block = Vec::new();
            hysteria::build_auth_request("secret", advertised, "", &mut block);
            let mut frame = Vec::new();
            frames::quic_varint(&mut frame, frames::H3_HEADERS);
            frames::quic_varint(&mut frame, block.len() as u64);
            frame.extend_from_slice(&block);
            client
                .stream_send(AUTH_STREAM, &frame, true)
                .expect("sends the auth request");
            let mut up = Unfilled::<MAX_DATAGRAM>::new();
            while let Ok((n, _)) = client.send(up.as_mut()) {
                server
                    .recv(
                        &mut up.as_mut()[..n],
                        quiche::RecvInfo {
                            from: client_addr,
                            to: server_addr,
                        },
                    )
                    .expect("drives the server");
            }
            let shared = Arc::new(Mutex::new(server));
            let sock = Arc::new(crate::quic::Datagram::plain(
                std::net::UdpSocket::bind("127.0.0.1:0").expect("binds"),
            ));
            let mut inbound = Inbound {
                conn: Arc::clone(&shared),
                client_cid: vec![3u8; 8],
                initial_dcid: vec![4u8; 8],
                source_ids: Vec::new(),
                standing: Standing::Pending,
                settings_sent: false,
                settings_done: false,
                auth_buf: Vec::new(),
                auth_fin: false,
                wakes: Driver::new(),
                udp: HashMap::new(),
                pending: HashMap::new(),
                pending_bytes: 0,
                cc_rx: 10_000_000,
                brutal_up: 65_536,
                peer_pacer: None,
                rx_pacer: None,
                plan: None,
            };
            let auths = vec!["secret".to_owned()];
            let masq = Masquerade::NotFound;
            let outcome = {
                let mut conn = shared.lock().expect("locks");
                auth_exchange(
                    &sock,
                    &mut conn,
                    None,
                    &auths,
                    &mut inbound,
                    client_addr,
                    &masq,
                    &mut Vec::new(),
                )
            };
            assert!(
                matches!(outcome, Some(Auth::Ok)),
                "the auth exchange succeeds"
            );
            let uplink = inbound.rx_pacer.as_ref().expect("uplink bucket armed");
            assert_eq!(
                uplink.lock().expect("bucket").rate,
                65_536.0,
                "the uplink bucket paces at brutalUp"
            );
            let downlink = inbound.peer_pacer.as_ref().expect("downlink bucket armed");
            assert_eq!(
                downlink.lock().expect("bucket").rate,
                10_000_000.0,
                "the downlink bucket keeps the negotiated hint rate (advertised {advertised})"
            );
        }
    }

    #[test]
    fn a_hop_plan_is_its_own_pool_key() {
        // The same address dialed with and without a hop plan is two connections: a hopped flow moves its server port and a plain one does not, so neither may ride the other's pooled socket.
        let dial = |hop: Option<hysteria::Hop>| Dial {
            host: "localhost".to_owned(),
            address: "127.0.0.1".to_owned(),
            port: 443,
            config: hysteria::Config {
                version: 2,
                auth: "a".to_owned(),
                cc: hysteria::Congestion::Bbr,
                obfs_password: String::new(),
                hop,
                gecko: None,
                ..hysteria::Config::default()
            },
            roots: None,
            ech: None,
            verify_names: std::sync::Arc::default(),
        };
        let plan = hysteria::Hop {
            ranges: vec![hysteria::PortRange {
                start: 443,
                end: 444,
            }],
            interval_ms: (5_000, 5_000),
        };
        assert_eq!(
            server_of(&dial(None)),
            server_of(&dial(None)),
            "plain reuses plain"
        );
        assert_eq!(
            server_of(&dial(Some(plan.clone()))),
            server_of(&dial(Some(plan.clone()))),
            "a plan reuses itself"
        );
        assert_ne!(
            server_of(&dial(None)),
            server_of(&dial(Some(plan))),
            "a hop never rides a plain connection"
        );
    }

    #[test]
    fn a_verify_name_requirement_is_its_own_pool_key() {
        // A pooled lane proves its leaf against the dial's names, so a dial naming another peer must not ride it.
        let dial = |names: Arc<[String]>| Dial {
            host: "localhost".to_owned(),
            address: "127.0.0.1".to_owned(),
            port: 443,
            config: hysteria::Config {
                version: 2,
                auth: "a".to_owned(),
                cc: hysteria::Congestion::Bbr,
                obfs_password: String::new(),
                ..hysteria::Config::default()
            },
            roots: None,
            ech: None,
            verify_names: names,
        };
        assert_eq!(
            server_of(&dial(Arc::default())),
            server_of(&dial(Arc::default())),
            "plain reuses plain"
        );
        assert_eq!(
            server_of(&dial(Arc::from(["tls.test".to_owned()]))),
            server_of(&dial(Arc::from(["tls.test".to_owned()]))),
            "the same name reuses itself"
        );
        assert_ne!(
            server_of(&dial(Arc::default())),
            server_of(&dial(Arc::from(["tls.test".to_owned()]))),
            "a name requirement never rides an unchecked connection"
        );
    }

    #[test]
    fn a_quic_tuned_plan_is_its_own_pool_key() {
        // A tuned lane negotiated its windows and idle bound on its handshake, so a plain dial may not ride it, nor it a plain one.
        let dial = |quic: Option<hysteria::QuicParams>| Dial {
            host: "localhost".to_owned(),
            address: "127.0.0.1".to_owned(),
            port: 443,
            config: hysteria::Config {
                version: 2,
                auth: "a".to_owned(),
                cc: hysteria::Congestion::Bbr,
                obfs_password: String::new(),
                quic,
                ..hysteria::Config::default()
            },
            roots: None,
            ech: None,
            verify_names: std::sync::Arc::default(),
        };
        let tuned = hysteria::QuicParams {
            max_idle: 10,
            ..hysteria::QuicParams::default()
        };
        assert_eq!(
            server_of(&dial(None)),
            server_of(&dial(None)),
            "plain reuses plain"
        );
        assert_eq!(
            server_of(&dial(Some(tuned))),
            server_of(&dial(Some(tuned))),
            "a tuned lane reuses itself"
        );
        assert_ne!(
            server_of(&dial(None)),
            server_of(&dial(Some(tuned))),
            "a tuned lane never rides a plain connection"
        );
    }

    #[test]
    fn a_datagram_association_reaps_on_the_configured_idle() {
        // The reaper's bound is the stream's `udpIdleTimeout`, not the fixed default: a six-second-old association dies at five seconds and lives at sixty.
        let reaps = |udp_idle: Duration| {
            let auths: Vec<String> = Vec::new();
            let handler: Serve = Arc::new(|_| {});
            let session = idle_session();
            let stop = Arc::new(AtomicBool::new(false));
            let target = std::net::UdpSocket::bind("127.0.0.1:0").expect("binds");
            let mut udp = HashMap::new();
            udp.insert(
                1,
                UdpFlow {
                    target: Arc::new(target),
                    mapped: false,
                    defrag: Defrag::new(),
                    last: Instant::now()
                        .checked_sub(Duration::from_secs(6))
                        .expect("six seconds ago"),
                    heard: Arc::new(Mutex::new(
                        Instant::now()
                            .checked_sub(Duration::from_secs(6))
                            .expect("six seconds ago"),
                    )),
                    stop: Arc::clone(&stop),
                    reader: None,
                },
            );
            let mut by_scid = HashMap::new();
            by_scid.insert(
                vec![1u8; SCID_LEN],
                Inbound {
                    conn: Arc::clone(&session.shared),
                    client_cid: vec![2u8; 8],
                    initial_dcid: vec![3u8; 8],
                    source_ids: Vec::new(),
                    standing: Standing::Authed,
                    settings_sent: true,
                    settings_done: true,
                    auth_buf: Vec::new(),
                    auth_fin: false,
                    wakes: Driver::new(),
                    udp,
                    pending: HashMap::new(),
                    pending_bytes: 0,
                    cc_rx: 0,
                    brutal_up: 0,
                    peer_pacer: None,
                    rx_pacer: None,
                    plan: None,
                },
            );
            let mut router = Router {
                sock: Arc::clone(&session.sock),
                local: session.local,
                auths: &auths,
                serve: &handler,
                masq: Arc::new(Masquerade::NotFound),
                realm_state: None,
                udp_idle,
                cc_rx: 0,
                brutal_up: 0,
                plan: None,
                stateless_reset: false,
                drain: RelayDrain::new(),
                routes: by_scid,
                by_client_cid: HashMap::new(),
                by_initial_dcid: HashMap::new(),
                retired: Vec::new(),
                streams: Vec::new(),
            };
            router.idle();
            stop.load(Ordering::Relaxed)
        };
        assert!(
            reaps(Duration::from_secs(5)),
            "five seconds reaps a six-second-old association"
        );
        assert!(!reaps(Duration::from_secs(60)), "sixty seconds keeps it");
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn a_retransmitted_initial_reuses_its_lane_without_a_second_route() {
        // A retransmit names the first flight's DCID and source CID; route_packet must drive it on the lane accept already made rather than add a second route. The client's next flight is the observable that `drive` reaches that lane.
        let server_sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("binds");
        let local = server_sock.local_addr().expect("addr");
        let client_sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("binds");
        client_sock.connect(local).expect("connects");
        client_sock
            .set_read_timeout(Some(Duration::from_secs(1)))
            .expect("arms");
        let client_addr = client_sock.local_addr().expect("addr");
        let auths: Vec<String> = Vec::new();
        let handler: Serve = Arc::new(|_| {});
        let mut router = Router {
            sock: Arc::new(crate::quic::Datagram::plain(server_sock)),
            local,
            auths: &auths,
            serve: &handler,
            masq: Arc::new(Masquerade::NotFound),
            realm_state: None,
            udp_idle: Duration::from_secs(60),
            cc_rx: 0,
            brutal_up: 0,
            plan: None,
            stateless_reset: false,
            drain: RelayDrain::new(),
            routes: HashMap::new(),
            by_client_cid: HashMap::new(),
            by_initial_dcid: HashMap::new(),
            retired: Vec::new(),
            streams: Vec::new(),
        };
        let mut template = server_template(&hysteria::Config::default());
        let mut client_config = quiche::Config::new(quiche::PROTOCOL_VERSION).expect("configures");
        client_config.verify_peer(false);
        client_config
            .set_application_protos(&[crate::quic::ALPN])
            .expect("negotiates");
        let client_cid = [0x42u8; SCID_LEN];
        let mut client = quiche::connect_with_buffer_factory::<crate::quic::BytesBufFactory>(
            None,
            &quiche::ConnectionId::from_ref(&client_cid),
            client_addr,
            local,
            &mut client_config,
        )
        .expect("connects");
        let mut room = Unfilled::<MAX_DATAGRAM>::new();
        let (n, _) = client.send(room.as_mut()).expect("an Initial");
        let initial = room.as_mut()[..n].to_vec();
        let mut head = initial.clone();
        let header = quiche::Header::from_slice(&mut head, SCID_LEN).expect("an Initial header");
        let initial_dcid = header.dcid.as_ref().to_vec();
        let peer_cid = header.scid.as_ref().to_vec();
        let mut wire = initial.clone();
        route_packet(&mut router, &mut template, &mut wire, client_addr);
        assert_eq!(router.routes.len(), 1, "the first Initial makes one route");
        let key = router.routes.keys().next().expect("a route").clone();
        assert_eq!(
            router.by_initial_dcid.get(initial_dcid.as_slice()),
            Some(&key)
        );
        assert_eq!(router.by_client_cid.get(peer_cid.as_slice()), Some(&key));
        assert_eq!(
            router.initial_route(&[0x99u8; 8], &peer_cid),
            Some(key.clone()),
            "a source CID alone names its lane"
        );
        let received = |router: &Router<'_>| {
            router
                .routes
                .get(key.as_slice())
                .expect("the route")
                .conn
                .lock()
                .expect("locks")
                .stats()
                .recv
        };
        let mut down = [0u8; 2048];
        loop {
            match client_sock.recv_from(&mut down) {
                Ok((n, from)) => {
                    client
                        .recv(
                            &mut down[..n],
                            quiche::RecvInfo {
                                from,
                                to: client_addr,
                            },
                        )
                        .expect("the client reads the server");
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    break;
                }
                Err(error) => panic!("the server's answer: {error}"),
            }
        }
        let (n, _) = client
            .send(room.as_mut())
            .expect("the client's next flight");
        let next = room.as_mut()[..n].to_vec();
        let before = received(&router);
        let mut wire = next;
        route_packet(&mut router, &mut template, &mut wire, client_addr);
        assert!(
            received(&router) > before,
            "the next flight reached the existing connection"
        );
        assert_eq!(router.routes.len(), 1, "the next flight adds no route");
        // The replayed Initial is a duplicate quiche drops before its counters, so it is checked for the route table alone.
        let mut wire = initial;
        route_packet(&mut router, &mut template, &mut wire, client_addr);
        assert_eq!(router.routes.len(), 1, "a retransmit adds no route");
        assert!(!router.by_initial_dcid.is_empty());
        assert_eq!(router.by_client_cid.len(), 1);
    }

    #[test]
    fn an_idle_reap_drops_a_closed_routes_reverse_names() {
        let session = idle_session();
        {
            let mut conn = session.shared.lock().expect("locks");
            let _ = conn.close(false, 0, b"done");
        }
        let client = vec![2u8; 8];
        let initial = vec![3u8; 8];
        let key = vec![1u8; SCID_LEN];
        let auths: Vec<String> = Vec::new();
        let handler: Serve = Arc::new(|_| {});
        let mut router = Router {
            sock: Arc::clone(&session.sock),
            local: session.local,
            auths: &auths,
            serve: &handler,
            masq: Arc::new(Masquerade::NotFound),
            realm_state: None,
            udp_idle: Duration::from_secs(60),
            cc_rx: 0,
            brutal_up: 0,
            plan: None,
            stateless_reset: false,
            drain: RelayDrain::new(),
            routes: HashMap::from([(
                key.clone(),
                Inbound {
                    conn: Arc::clone(&session.shared),
                    client_cid: client.clone(),
                    initial_dcid: initial.clone(),
                    source_ids: Vec::new(),
                    standing: Standing::Pending,
                    settings_sent: false,
                    settings_done: false,
                    auth_buf: Vec::new(),
                    auth_fin: false,
                    wakes: Driver::new(),
                    udp: HashMap::new(),
                    pending: HashMap::new(),
                    pending_bytes: 0,
                    cc_rx: 0,
                    brutal_up: 0,
                    peer_pacer: None,
                    rx_pacer: None,
                    plan: None,
                },
            )]),
            by_client_cid: HashMap::from([(client, key.clone())]),
            by_initial_dcid: HashMap::from([(initial, key)]),
            retired: Vec::new(),
            streams: Vec::new(),
        };
        router.idle();
        assert!(router.routes.is_empty());
        assert!(router.by_client_cid.is_empty());
        assert!(router.by_initial_dcid.is_empty());
    }

    /// Forgetting a route drops its source-id aliases and leaves another route's aliases alone.
    #[test]
    fn forgetting_a_route_removes_only_its_source_id_aliases() {
        let key = vec![1u8; 4];
        let other = vec![2u8; 4];
        let client = b"client".to_vec();
        let initial = b"initial".to_vec();
        let alias = b"alias".to_vec();
        let alias2 = b"alias2".to_vec();
        let foreign = b"foreign".to_vec();
        let mut by_client_cid = HashMap::from([
            (client.clone(), key.clone()),
            (foreign.clone(), other.clone()),
        ]);
        let mut by_initial_dcid = HashMap::from([
            (initial.clone(), key.clone()),
            (alias.clone(), key.clone()),
            (alias2.clone(), key.clone()),
            (foreign.clone(), other.clone()),
        ]);
        forget_route(
            &mut by_client_cid,
            &mut by_initial_dcid,
            &key,
            &client,
            &initial,
            &[alias, alias2, foreign.clone()],
        );
        assert_eq!(by_client_cid.len(), 1);
        assert_eq!(by_client_cid.get(&foreign), Some(&other));
        assert_eq!(by_initial_dcid.len(), 1);
        assert_eq!(by_initial_dcid.get(&foreign), Some(&other));
    }

    fn idle_session() -> Session {
        let mut config = quiche::Config::new(quiche::PROTOCOL_VERSION).expect("configures");
        config
            .set_application_protos(&[crate::quic::ALPN])
            .expect("negotiates");
        let scid = [7u8; SCID_LEN];
        let cid = quiche::ConnectionId::from_ref(&scid);
        let local = "127.0.0.1:0".parse().expect("addr");
        let peer = "127.0.0.1:1".parse().expect("addr");
        let conn = quiche::connect_with_buffer_factory::<crate::quic::BytesBufFactory>(
            None,
            &cid,
            local,
            peer,
            &mut config,
        )
        .expect("connects");
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("binds");
        Session {
            shared: Arc::new(Mutex::new(conn)),
            sock: Arc::new(crate::quic::Datagram::plain(sock)),
            local,
            local_now: Arc::new(Mutex::new(local)),
            peer: None,
            net: Arc::new(AtomicU64::new(crate::quic::network_generation())),
            migrated: Arc::default(),
            udp_supported: false,
            cc_rx: 0,
            rx_pacer: None,
            tx_pacer: None,
            driver: None,
            send_wake: None,
            keep_alive: None,
        }
    }

    #[test]
    fn a_retry_keeps_the_route_generation_pending() {
        // A retry names a route that is not ready; recording it as moved would skip the next attempt.
        let mut session = idle_session();
        session.peer = Some("0.0.0.0:0".parse().expect("addr"));
        let now = crate::quic::network_generation();
        let seen = now.wrapping_sub(1);
        session.net.store(seen, Ordering::Relaxed);
        crate::quic::retry_next_rebind();
        assert!(rebind_if_moved(&session));
        assert_eq!(
            session.net.load(Ordering::Relaxed),
            seen,
            "a retry keeps the generation pending for the next turn"
        );
    }

    #[test]
    fn a_dial_sweeps_idle_entries_under_every_pool_key() {
        // A client that moves to a new endpoint must not leave the old bucket alive forever.
        let dial = |port| Dial {
            host: "sweep.invalid".to_owned(),
            address: "127.0.0.1".to_owned(),
            port,
            config: hysteria::Config {
                version: 2,
                auth: "a".to_owned(),
                ..hysteria::Config::default()
            },
            roots: None,
            ech: None,
            verify_names: std::sync::Arc::default(),
        };
        let stale = server_of(&dial(65001));
        let target = server_of(&dial(65002));
        {
            let mut pool = pool().lock().expect("pool");
            pool.entry(stale.clone()).or_default().push(Pooled {
                session: idle_session(),
                next_stream: 4,
                used: Instant::now()
                    .checked_sub(REUSE_WINDOW + Duration::from_secs(1))
                    .expect("stale"),
            });
        }
        let _ = candidates(&dial(65002));
        let pool = pool().lock().expect("pool");
        assert!(
            !pool.contains_key(&stale),
            "a dial under another key reaped the stale entry"
        );
        assert!(
            !pool.contains_key(&target),
            "the dial's own empty bucket was removed"
        );
    }

    #[test]
    fn one_target_socket_reaches_each_datagram_destination() {
        let first = UdpSocket::bind("127.0.0.1:0").expect("binds the first target");
        let second = UdpSocket::bind("127.0.0.1:0").expect("binds the second target");
        let target = bind_target(first.local_addr().expect("addr")).expect("binds one lane socket");
        let mapped = target.local_addr().is_ok_and(|local| local.is_ipv6());
        for (peer, payload) in [
            (first.local_addr().expect("addr"), b"first".as_slice()),
            (second.local_addr().expect("addr"), b"second".as_slice()),
        ] {
            target
                .send_to(payload, target_addr(mapped, peer))
                .expect("sends to the message's own destination");
        }
        for (socket, payload) in [(first, b"first".as_slice()), (second, b"second".as_slice())] {
            socket
                .set_read_timeout(Some(Duration::from_secs(1)))
                .expect("timeout");
            let mut room = [0u8; 16];
            let (n, from) = socket
                .recv_from(&mut room)
                .expect("receives its own datagram");
            assert_eq!(&room[..n], payload);
            assert_eq!(
                wire_addr(from).ip(),
                socket.local_addr().expect("addr").ip()
            );
        }
    }

    #[test]
    fn a_stopped_or_finished_association_is_not_live() {
        let target = Arc::new(UdpSocket::bind("127.0.0.1:0").expect("binds"));
        let stop = Arc::new(AtomicBool::new(true));
        let stopped = UdpFlow {
            target: Arc::clone(&target),
            mapped: false,
            defrag: Defrag::new(),
            last: Instant::now(),
            heard: Arc::new(Mutex::new(Instant::now())),
            stop,
            reader: None,
        };
        assert!(
            !association_live(&stopped),
            "a stopped association is replaced"
        );
        let reader = std::thread::spawn(|| {});
        while !reader.is_finished() {
            std::thread::yield_now();
        }
        let finished = UdpFlow {
            target: Arc::clone(&target),
            mapped: false,
            defrag: Defrag::new(),
            last: Instant::now(),
            heard: Arc::new(Mutex::new(Instant::now())),
            stop: Arc::new(AtomicBool::new(false)),
            reader: Some(reader),
        };
        assert!(
            !association_live(&finished),
            "a reader that exited is replaced"
        );
        let fresh = UdpFlow {
            target,
            mapped: false,
            defrag: Defrag::new(),
            last: Instant::now(),
            heard: Arc::new(Mutex::new(Instant::now())),
            stop: Arc::new(AtomicBool::new(false)),
            reader: None,
        };
        assert!(association_live(&fresh), "an open association stays");
    }

    #[test]
    fn a_reply_needs_both_a_live_stop_flag_and_an_open_connection() {
        let session = idle_session();
        let conn = session.shared.lock().expect("conn");
        let open = AtomicBool::new(false);
        assert!(reply_allowed(&open, &conn), "an open connection may reply");
        let stopped = AtomicBool::new(true);
        assert!(
            !reply_allowed(&stopped, &conn),
            "a stop read after the lock is still a stop"
        );
    }

    #[test]
    fn a_parsed_request_leaves_its_payload_where_it_landed() {
        let session = idle_session();
        let payload = b"vless-bytes-behind-the-request";
        let mut head = Vec::new();
        hysteria::encode_tcp_request("127.0.0.1:8080", &[9, 9], &mut head);
        let payload_at = head.len();
        head.extend_from_slice(payload);
        let payload_base = head[payload_at..].as_ptr();
        let mut flow = Flow::from_parts(
            Arc::clone(&session.shared),
            Arc::clone(&session.sock),
            session.local,
            FIRST_FLOW_STREAM,
            head,
            true,
            false,
        );
        // The state serve_stream hands over: the frame type stepped over, nothing moved.
        flow.at = hysteria::read_tcp_prefix(&flow.backlog).expect("prefix");
        let base = flow.backlog.as_ptr();
        let room = flow.backlog.capacity();
        let deadline = Instant::now() + Duration::from_secs(1);
        let address = read_request(&mut flow, deadline).expect("parses");
        assert_eq!(address, "127.0.0.1:8080");
        assert_eq!(flow.backlog.as_ptr(), base, "the buffer never moved");
        assert_eq!(flow.backlog.capacity(), room, "no reallocation");
        assert_eq!(
            &flow.backlog[..2],
            &[0x44, 0x01],
            "the frame type stayed where it arrived"
        );
        assert_eq!(
            &flow.backlog[3..17],
            b"127.0.0.1:8080",
            "the request body stayed where it arrived"
        );
        assert_eq!(
            flow.backlog[flow.at..].as_ptr(),
            payload_base,
            "the payload stayed where it arrived"
        );
        assert_eq!(&flow.backlog[flow.at..], payload);
    }

    /// A response header and its payload arriving coalesced are charged once: the header reads that restored the payload prepaid it, so backlog delivery must not charge it again.
    #[test]
    #[allow(clippy::cast_precision_loss)]
    fn a_coalesced_header_and_payload_are_charged_once() {
        let session = idle_session();
        let pacer = Arc::new(Mutex::new(Pacer::new(1_000_000)));
        pacer.lock().expect("bucket").tokens = 1_000.0;
        let mut head = Vec::new();
        hysteria::encode_tcp_response(true, b"", &[], &mut head);
        let header_len = head.len();
        head.extend_from_slice(b"hello-payload");
        let mut flow = Flow::from_parts(
            Arc::clone(&session.shared),
            Arc::clone(&session.sock),
            session.local,
            FIRST_FLOW_STREAM,
            head,
            true,
            false,
        );
        flow.pacer = Some(Arc::clone(&pacer));
        // Freeze refill so the token arithmetic below is exact.
        pacer.lock().expect("bucket").rate = 1.0;
        let deadline = Instant::now() + Duration::from_secs(1);
        let (ok, _message) = read_tcp_response(&mut flow, deadline).expect("response parses");
        assert!(ok);
        assert_eq!(flow.at, header_len);
        let after_header = pacer.lock().expect("bucket").tokens;
        assert!(
            (after_header - (1000.0 - header_len as f64)).abs() < 1.0,
            "the header bytes are charged exactly once (tokens {after_header} after header of {header_len})"
        );
        let mut buf = [0u8; 64];
        let n = flow
            .read_step(&mut buf)
            .expect("reads")
            .expect("payload lands");
        assert_eq!(&buf[..n], b"hello-payload");
        let tokens = pacer.lock().expect("bucket").tokens;
        assert!(
            (after_header - tokens - 13.0).abs() < 1.0,
            "the payload is charged exactly once at delivery (header {after_header} -> {tokens})"
        );
        assert_eq!(flow.backlog_paid, 0, "the prepaid credit is spent");
    }

    /// A stream is served by the turn that first claims it, and a second claim leaves the pump's wake alone.
    #[test]
    fn a_stream_is_claimed_by_the_turn_that_serves_it() {
        let driver = Driver::new();
        let wake = driver.claim(4).expect("the first claim serves the stream");
        assert!(
            driver.claim(4).is_none(),
            "a served stream is not served twice"
        );
        assert!(
            Arc::ptr_eq(&wake, &driver.register(4)),
            "the claim left the wake the pump bumps"
        );
        assert!(driver.claim(8).is_some(), "another stream is its own claim");
    }

    #[test]
    fn a_finished_stream_leaves_the_wake_map() {
        let driver = Driver::new();
        let live = driver.register(4);
        for id in 8..8 + 1100 {
            drop(driver.register(id));
        }
        let _trigger = driver.register(999_999);
        let streams = driver.streams.lock().expect("locks");
        assert!(streams.contains_key(&4), "a held wake stays registered");
        assert!(
            !streams.contains_key(&8),
            "finished streams are pruned once the map passes its bound"
        );
        assert!(
            streams.len() < 1100,
            "churn past the bound was pruned, {} entries left",
            streams.len()
        );
        drop(streams);
        assert!(
            Arc::ptr_eq(&live, &driver.register(4)),
            "the live stream kept its wake"
        );
    }

    #[test]
    fn a_turn_takes_the_datagrams_queued_behind_its_first() {
        let session = idle_session();
        let to = session.sock.local_addr().expect("addr");
        let peer = std::net::UdpSocket::bind("127.0.0.1:0").expect("binds");
        // Loopback delivers into the receive queue before the send returns, so the whole queue is there when the turn starts.
        for _ in 0..crate::quic::RECV_SLOTS {
            peer.send_to(&[0u8; 64], to).expect("sends");
        }
        assert!(drive_once(&session, Duration::from_millis(50)));
        let probe = session.sock.try_clone().expect("clones");
        probe
            .set_read_timeout(Some(Duration::from_millis(20)))
            .expect("arms");
        let mut room = Unfilled::<MAX_DATAGRAM>::new();
        let mut left = 0usize;
        while probe.recv_from(room.as_mut()).is_ok() {
            left += 1;
        }
        assert_eq!(left, 0, "a turn left {left} queued datagrams unread");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_short_batch_skips_the_tail_and_a_full_one_takes_it() {
        let session = idle_session();
        let to = session.sock.local_addr().expect("addr");
        let peer = std::net::UdpSocket::bind("127.0.0.1:0").expect("binds");
        peer.send_to(&[0u8; 64], to).expect("sends");
        TAIL_READS.with(|reads| reads.set(0));
        assert!(drive_once(&session, Duration::from_millis(50)));
        assert_eq!(
            TAIL_READS.with(std::cell::Cell::get),
            0,
            "a short batch is already drained"
        );
        for _ in 0..crate::quic::RECV_SLOTS {
            peer.send_to(&[0u8; 64], to).expect("sends");
        }
        TAIL_READS.with(|reads| reads.set(0));
        assert!(drive_once(&session, Duration::from_millis(50)));
        assert_eq!(
            TAIL_READS.with(std::cell::Cell::get),
            1,
            "a full batch takes the tail"
        );
    }

    fn lane_with(association: Association, source: SocketAddr) -> Lane {
        let lane = Lane {
            state: Mutex::new(LaneState {
                flow: Some(association),
                defrag: Defrag::new(),
            }),
            source: OnceLock::new(),
        };
        let _ = lane.source.set(source);
        lane
    }

    fn message(session: u32, packet: u16, frag: u8, payload: &[u8]) -> UdpMessage<'_> {
        UdpMessage {
            session,
            packet,
            frag,
            frags: 2,
            address: "a",
            payload,
        }
    }

    /// The same single-fragment reply taken 512 times, so one ops job reports the reply frame
    /// rather than the lane-and-assertions cost around it.
    #[test]
    fn a_reply_costs_one_lock_and_the_body() {
        let lane = lane_with(
            Association {
                session_id: 7,
                destination: "127.0.0.1:7001".parse().expect("addr"),
                address: "a".to_owned(),
            },
            "127.0.0.1:5001".parse().expect("addr"),
        );
        let first = UdpMessage {
            session: 7,
            packet: 0,
            frag: 0,
            frags: 1,
            address: "a",
            payload: b"one",
        };
        let mut assembled = Vec::new();
        let mut fold = 0usize;
        for _ in 0..512 {
            let (_, _, payload) =
                take_reply(&lane, std::hint::black_box(&first), &mut assembled, || {})
                    .expect("reply");
            fold = fold.wrapping_add(payload.len());
        }
        assert_eq!(fold, 512 * 3);
    }

    #[test]
    fn a_reply_keeps_the_association_it_selected() {
        let old = Association {
            session_id: 7,
            destination: "127.0.0.1:7001".parse().expect("addr"),
            address: "a".to_owned(),
        };
        let source = "127.0.0.1:5001".parse().expect("addr");
        let lane = lane_with(
            Association {
                session_id: 7,
                destination: old.destination,
                address: old.address.clone(),
            },
            source,
        );
        let mut assembled = Vec::new();
        let first = UdpMessage {
            session: 7,
            packet: 0,
            frag: 0,
            frags: 1,
            address: "a",
            payload: b"one",
        };
        let (destination, src, payload) =
            take_reply(&lane, &first, &mut assembled, || {}).expect("old reply");
        assert_eq!(destination, old.destination);
        assert_eq!(src, source);
        assert_eq!(payload, b"one".as_slice());
        {
            let mut state = lane.state.lock().expect("lane");
            state.flow = Some(Association {
                session_id: 8,
                destination: "127.0.0.1:7002".parse().expect("addr"),
                address: "a".to_owned(),
            });
            state.defrag = Defrag::new();
        }
        assert!(
            take_reply(&lane, &first, &mut assembled, || {}).is_none(),
            "a retired session's reply is dropped"
        );
    }

    #[test]
    fn a_late_reply_for_a_retired_destination_is_dropped() {
        let lane = lane_with(
            Association {
                session_id: 7,
                destination: "127.0.0.1:7001".parse().expect("addr"),
                address: "127.0.0.1:7001".to_owned(),
            },
            "127.0.0.1:5001".parse().expect("addr"),
        );
        let mut assembled = Vec::new();
        let stale = UdpMessage {
            session: 7,
            packet: 0,
            frag: 0,
            frags: 1,
            address: "127.0.0.1:7002",
            payload: b"late",
        };
        assert!(
            take_reply(&lane, &stale, &mut assembled, || {}).is_none(),
            "the same session id must not carry another destination's reply"
        );
    }

    #[test]
    fn a_reader_holds_the_flow_until_it_has_the_source() {
        let old = Association {
            session_id: 7,
            destination: "127.0.0.1:7001".parse().expect("addr"),
            address: "a".to_owned(),
        };
        let source = "127.0.0.1:5001".parse().expect("addr");
        let lane = Arc::new(lane_with(
            Association {
                session_id: 7,
                destination: old.destination,
                address: old.address.clone(),
            },
            source,
        ));
        let first = UdpMessage {
            session: 7,
            packet: 0,
            frag: 0,
            frags: 1,
            address: "a",
            payload: b"one",
        };
        let (reached, reached_rx) = std::sync::mpsc::channel();
        let (release, release_rx) = std::sync::mpsc::channel();
        let reader = {
            let lane = Arc::clone(&lane);
            std::thread::spawn(move || {
                let mut assembled = Vec::new();
                take_reply(&lane, &first, &mut assembled, || {
                    reached.send(()).expect("reached");
                    release_rx.recv().expect("release");
                })
                .map(|(destination, src, payload)| (destination, src, payload.to_vec()))
            })
        };
        reached_rx
            .recv()
            .expect("the reader reached the source read");
        assert!(
            lane.state.try_lock().is_err(),
            "the reader holds the lane at the source read, so no rotation can start"
        );
        release.send(()).expect("release");
        let (destination, src, payload) = reader.join().expect("reader").expect("reply");
        assert_eq!(destination, old.destination);
        assert_eq!(src, source);
        assert_eq!(payload.as_slice(), b"one");
    }

    #[test]
    fn a_writer_that_rotates_first_retires_the_session() {
        let destination = "127.0.0.1:7002".parse().expect("addr");
        let source = "127.0.0.1:5002".parse().expect("addr");
        let lane = Arc::new(lane_with(
            Association {
                session_id: 7,
                destination: "127.0.0.1:7001".parse().expect("addr"),
                address: "a".to_owned(),
            },
            source,
        ));
        let retired = UdpMessage {
            session: 7,
            packet: 0,
            frag: 0,
            frags: 1,
            address: "a",
            payload: b"old",
        };
        let mut state = lane.state.lock().expect("lane");
        let reader = {
            let lane = Arc::clone(&lane);
            std::thread::spawn(move || {
                let mut assembled = Vec::new();
                take_reply(&lane, &retired, &mut assembled, || {})
                    .map(|(destination, src, payload)| (destination, src, payload.to_vec()))
            })
        };
        rotate(
            &lane,
            &mut state,
            Association {
                session_id: 8,
                destination,
                address: "a".to_owned(),
            },
            source,
        );
        drop(state);
        assert!(
            reader.join().expect("reader").is_none(),
            "the retired session is dropped"
        );
        let fresh = UdpMessage {
            session: 8,
            packet: 0,
            frag: 0,
            frags: 1,
            address: "a",
            payload: b"new",
        };
        let mut assembled = Vec::new();
        let (seen, src, payload) =
            take_reply(&lane, &fresh, &mut assembled, || {}).expect("new reply");
        assert_eq!(seen, destination);
        assert_eq!(src, source);
        assert_eq!(payload, b"new".as_slice());
    }

    #[test]
    fn a_retired_session_cannot_feed_the_new_reassembly() {
        let lane = lane_with(
            Association {
                session_id: 7,
                destination: "127.0.0.1:7001".parse().expect("addr"),
                address: "a".to_owned(),
            },
            "127.0.0.1:5001".parse().expect("addr"),
        );
        let mut assembled = Vec::new();
        let old_head = message(7, 1, 0, b"old");
        assert!(
            take_reply(&lane, &old_head, &mut assembled, || {}).is_none(),
            "the old partial stays pending"
        );
        {
            let mut state = lane.state.lock().expect("lane");
            rotate(
                &lane,
                &mut state,
                Association {
                    session_id: 8,
                    destination: "127.0.0.1:7002".parse().expect("addr"),
                    address: "a".to_owned(),
                },
                "127.0.0.1:5002".parse().expect("addr"),
            );
        }
        let old_tail = message(7, 1, 1, b"tail");
        assert!(
            take_reply(&lane, &old_tail, &mut assembled, || {}).is_none(),
            "a retired fragment is refused"
        );
        let new_tail = message(8, 1, 1, b"tail");
        assert!(take_reply(&lane, &new_tail, &mut assembled, || {}).is_none());
        let new_head = message(8, 1, 0, b"head");
        let (_, _, payload) =
            take_reply(&lane, &new_head, &mut assembled, || {}).expect("new whole");
        assert_eq!(payload, b"headtail".as_slice(), "no retired bytes entered");
    }

    #[test]
    fn the_connection_lock_is_free_before_the_datagram_is_relayed() {
        let shared = Mutex::new(vec![vec![1u8, 2, 3]]);
        let data = recv_one(&shared, Vec::pop).expect("one datagram");
        assert_eq!(data, vec![1, 2, 3]);
        assert!(
            shared.try_lock().is_ok(),
            "the relay holds no connection lock"
        );
    }

    #[test]
    fn the_control_stream_names_its_type_before_settings() {
        assert_eq!(
            control_settings_frame(),
            [0x00, 0x04, 0x00],
            "HTTP/3 control stream type 0 precedes the SETTINGS frame"
        );
    }

    fn h3_varint(bytes: &[u8]) -> Option<(u64, usize)> {
        let first = *bytes.first()?;
        let len = 1usize << (first >> 6);
        let mut value = u64::from(first & 0x3f);
        for &byte in bytes.get(1..len)? {
            value = (value << 8) | u64::from(byte);
        }
        Some((value, len))
    }

    fn h3_response_fields(out: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
        let (kind, at) = h3_varint(out).expect("frame type");
        assert_eq!(kind, ferrox_core::foxy::frames::H3_HEADERS);
        let (len, used) = h3_varint(&out[at..]).expect("frame length");
        let start = at + used;
        let block = &out[start..start + len as usize];
        ferrox_core::foxy::hpack::qpack_fields(block).expect("fields")
    }

    #[test]
    fn an_origin_path_does_not_enter_the_host_header() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let (tx, rx) = std::sync::mpsc::channel();
        let origin = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut buf = [0u8; 1024];
            let n = std::io::Read::read(&mut stream, &mut buf).expect("read");
            tx.send(String::from_utf8_lossy(&buf[..n]).into_owned())
                .expect("send");
            std::io::Write::write_all(&mut stream, b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .expect("write");
        });
        let request = hysteria::H3Request {
            method: "GET".to_owned(),
            path: "/x".to_owned(),
            authority: String::new(),
            headers: Vec::new(),
            body: Vec::new(),
        };
        let response = fetch_origin(
            &format!("http://{addr}/cover"),
            &request,
            true,
            false,
            false,
            None,
        );
        assert!(response.is_some());
        let head = rx.recv().expect("request");
        origin.join().expect("origin");
        assert!(head.contains(&format!("Host: {addr}\r\n")), "{head}");
        assert!(!head.contains("/cover"), "{head}");
    }

    #[test]
    fn an_origin_connection_token_is_dropped_like_the_hop_it_names() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let origin = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut buf = [0u8; 1024];
            let _ = std::io::Read::read(&mut stream, &mut buf).expect("read");
            std::io::Write::write_all(
                &mut stream,
                b"HTTP/1.1 200 OK\r\nConnection: X-Private\r\nX-Private: secret\r\nContent-Length: 2\r\n\r\nok",
            )
            .expect("write");
        });
        let request = hysteria::H3Request {
            method: "GET".to_owned(),
            path: "/".to_owned(),
            authority: String::new(),
            headers: Vec::new(),
            body: Vec::new(),
        };
        let mut out = Vec::new();
        serve_proxy(
            &format!("http://{addr}/"),
            false,
            false,
            false,
            &request,
            None,
            &mut out,
        );
        origin.join().expect("origin");
        let fields = h3_response_fields(&out);
        assert!(
            !fields
                .iter()
                .any(|(name, _)| name.eq_ignore_ascii_case(b"x-private")),
            "{fields:?}"
        );
    }
}

#[cfg(test)]
mod escape_cost {
    #[inline(never)]
    fn escape_fast(text: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(super::html_escape(std::hint::black_box(text)).len());
        }
        total
    }

    #[inline(never)]
    fn escape_old(text: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let text = std::hint::black_box(text);
            let mut out = String::with_capacity(text.len());
            for ch in text.chars() {
                match ch {
                    '&' => out.push_str("&amp;"),
                    '<' => out.push_str("&lt;"),
                    '>' => out.push_str("&gt;"),
                    '"' => out.push_str("&quot;"),
                    other => out.push(other),
                }
            }
            total = total.wrapping_add(out.len());
        }
        total
    }

    #[test]
    fn the_plain_listing_name_costs_the_copy() {
        let plain = "a plain directory entry with no markup ".repeat(8);
        assert_eq!(escape_fast(&plain, 4), escape_old(&plain, 4));
        let escaped = "<a href=\"x\">&</a>".repeat(8);
        assert_eq!(escape_fast(&escaped, 4), escape_old(&escaped, 4));
    }
}

#[cfg(test)]
mod href_cost {
    fn old_href_escape(text: &str) -> String {
        const HEX: &[u8; 16] = b"0123456789ABCDEF";
        let mut out = String::with_capacity(text.len());
        for &byte in text.as_bytes() {
            if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
                out.push(byte as char);
            } else {
                out.push('%');
                out.push(HEX[usize::from(byte >> 4)] as char);
                out.push(HEX[usize::from(byte & 0x0f)] as char);
            }
        }
        out
    }

    #[inline(never)]
    fn href_fast(text: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(super::href_escape(std::hint::black_box(text)).len());
        }
        total
    }

    #[inline(never)]
    fn href_old(text: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(old_href_escape(std::hint::black_box(text)).len());
        }
        total
    }

    #[test]
    fn the_safe_run_costs_the_byte_walk() {
        let name = "a-very-long-safe-file-name_1234567890.txt";
        assert_eq!(href_fast(name, 4), href_old(name, 4));
        for text in [
            name,
            "",
            "a b",
            "a#b?c",
            "é/中",
            "a%2Fb",
            "-----BEGIN CERTIFICATE-----",
        ] {
            assert_eq!(super::href_escape(text), old_href_escape(text), "{text:?}");
        }
    }
}

#[cfg(test)]
mod markup_cost {
    #[inline(never)]
    fn markup_fast(text: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(super::html_escape(std::hint::black_box(text)).len());
        }
        total
    }

    #[inline(never)]
    fn markup_old(text: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let text = std::hint::black_box(text);
            let mut out = String::with_capacity(text.len());
            for ch in text.chars() {
                match ch {
                    '&' => out.push_str("&amp;"),
                    '<' => out.push_str("&lt;"),
                    '>' => out.push_str("&gt;"),
                    '"' => out.push_str("&quot;"),
                    other => out.push(other),
                }
            }
            total = total.wrapping_add(out.len());
        }
        total
    }

    #[test]
    fn the_markup_run_costs_the_byte_walk() {
        let mut escaped = "safe text ".repeat(256);
        escaped.push('&');
        escaped.push_str(&"middle text ".repeat(128));
        escaped.push('<');
        escaped.push_str(&"after text ".repeat(128));
        escaped.push('>');
        escaped.push_str(&"tail text ".repeat(128));
        escaped.push('"');
        escaped.push_str(&"done text ".repeat(128));
        assert_eq!(markup_fast(&escaped, 4), markup_old(&escaped, 4));
        assert_eq!(super::html_escape(&escaped), {
            let mut out = String::new();
            for ch in escaped.chars() {
                match ch {
                    '&' => out.push_str("&amp;"),
                    '<' => out.push_str("&lt;"),
                    '>' => out.push_str("&gt;"),
                    '"' => out.push_str("&quot;"),
                    other => out.push(other),
                }
            }
            out
        });
    }
}

#[cfg(test)]
mod fields_cost {
    fn old_fields(headers: &[(String, String)]) -> Vec<(&str, &str)> {
        headers
            .iter()
            .filter(|(name, _)| {
                !super::is_hop_by_hop(name)
                    && !headers.iter().any(|(header, value)| {
                        header.eq_ignore_ascii_case("connection")
                            && value
                                .split(',')
                                .any(|token| name.eq_ignore_ascii_case(token.trim()))
                    })
            })
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect()
    }

    fn headers(count: usize) -> Vec<(String, String)> {
        let mut headers = vec![
            ("Connection".to_owned(), "X-Private, Keep-Alive".to_owned()),
            ("Keep-Alive".to_owned(), "timeout=5".to_owned()),
            ("X-Private".to_owned(), "secret".to_owned()),
        ];
        for at in 0..count {
            headers.push((format!("X-Cover-{at}"), format!("value-{at}")));
        }
        headers
    }

    #[inline(never)]
    fn fields_fast(headers: &[(String, String)], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(super::response_fields(std::hint::black_box(headers)).len());
        }
        total
    }

    #[inline(never)]
    fn fields_old(headers: &[(String, String)], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(old_fields(std::hint::black_box(headers)).len());
        }
        total
    }

    #[test]
    fn the_connection_token_scan_costs_one_walk() {
        let headers = headers(512);
        assert_eq!(super::response_fields(&headers), old_fields(&headers));
        assert_eq!(fields_fast(&headers, 4), fields_old(&headers, 4));
    }
}

#[cfg(test)]
mod request_cost {
    use super::hysteria;

    fn old_origin_request(
        request: &hysteria::H3Request,
        authority: &str,
        rewrite_host: bool,
        x_forwarded: bool,
        peer: Option<&str>,
        withhold_credentials: bool,
    ) -> Vec<u8> {
        use std::io::Write as _;
        let host = if rewrite_host || request.authority.is_empty() {
            authority
        } else {
            &request.authority
        };
        let target = if request.path.is_empty() {
            "/"
        } else {
            request.path.as_str()
        };
        let method = if request.method.is_empty() {
            "GET"
        } else {
            request.method.as_str()
        };
        let mut head = Vec::with_capacity(256 + request.body.len());
        let _ = write!(&mut head, "{method} {target} HTTP/1.1\r\n");
        let _ = write!(&mut head, "Host: {host}\r\n");
        let mut has_content_length = false;
        for (name, value) in &request.headers {
            if super::is_hop_by_hop(name)
                || (withhold_credentials && super::is_credential_header(name))
            {
                continue;
            }
            has_content_length |= name.eq_ignore_ascii_case("content-length");
            let _ = write!(&mut head, "{name}: {value}\r\n");
        }
        if !has_content_length && !request.body.is_empty() {
            let _ = write!(&mut head, "Content-Length: {}\r\n", request.body.len());
        }
        if x_forwarded {
            if let Some(for_ip) = peer {
                let _ = write!(&mut head, "X-Forwarded-For: {for_ip}\r\n");
            }
            let _ = write!(&mut head, "X-Forwarded-Proto: https\r\n");
        }
        let _ = write!(&mut head, "Connection: close\r\n");
        head.extend_from_slice(b"\r\n");
        head.extend_from_slice(&request.body);
        head
    }

    fn request(count: usize) -> hysteria::H3Request {
        hysteria::H3Request {
            method: "GET".to_owned(),
            path: "/cover".to_owned(),
            authority: "origin.example".to_owned(),
            headers: (0..count)
                .map(|at| (format!("X-Cover-{at}"), format!("value-{at}")))
                .collect(),
            body: b"body".to_vec(),
        }
    }

    #[inline(never)]
    fn request_fast(request: &hysteria::H3Request, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(
                super::origin_request(
                    std::hint::black_box(request),
                    "origin.example",
                    true,
                    true,
                    Some("127.0.0.1"),
                    true,
                )
                .len(),
            );
        }
        total
    }

    #[inline(never)]
    fn request_old(request: &hysteria::H3Request, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(
                old_origin_request(
                    std::hint::black_box(request),
                    "origin.example",
                    true,
                    true,
                    Some("127.0.0.1"),
                    true,
                )
                .len(),
            );
        }
        total
    }

    #[test]
    fn the_header_append_costs_the_format() {
        let request = request(128);
        assert_eq!(
            super::origin_request(
                &request,
                "origin.example",
                true,
                true,
                Some("127.0.0.1"),
                true
            ),
            old_origin_request(
                &request,
                "origin.example",
                true,
                true,
                Some("127.0.0.1"),
                true
            )
        );
        assert_eq!(request_fast(&request, 4), request_old(&request, 4));
    }
}

#[cfg(test)]
mod origin_dial_cost {
    fn old_origin_dial<'a>(scheme: &str, rest: &'a str) -> Option<(crate::conn::Target, &'a str)> {
        let host = rest.split('/').next().unwrap_or(rest);
        if scheme == "unix" {
            let target = crate::conn::parse_target(&format!("unix:{rest}")).ok()?;
            return Some((target, host));
        }
        let port = match scheme {
            "http" => 80,
            "https" => 443,
            _ => return None,
        };
        let (host_only, port) = match host.rsplit_once(':') {
            Some((host, port)) => (host, port.parse().ok()?),
            None => (host, port),
        };
        let target = crate::conn::parse_target(&format!("{host_only}:{port}")).ok()?;
        Some((target, host_only))
    }

    #[inline(never)]
    fn fast(rest: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(
                super::origin_dial("https", std::hint::black_box(rest))
                    .map_or(0, |(_, host)| host.len()),
            );
        }
        total
    }

    #[inline(never)]
    fn old(rest: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(
                old_origin_dial("https", std::hint::black_box(rest))
                    .map_or(0, |(_, host)| host.len()),
            );
        }
        total
    }

    #[test]
    fn the_origin_dial_costs_no_host_string() {
        for rest in ["127.0.0.1:8443", "[2001:db8::1]:443", "127.0.0.1"] {
            assert_eq!(
                super::origin_dial("https", rest),
                old_origin_dial("https", rest),
                "{rest}"
            );
            assert_eq!(fast(rest, 4), old(rest, 4), "{rest}");
        }
    }
}
