//! CONNECT-IP over HTTP/2, the TCP carrier RFC 9484 §3 names: the same
//! `connect-ip` request and capsule stream as the QUIC listener, sharing its
//! port, users, address pools and forwarding table.

use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use ferrox_core::foxy::pin::Pins;
use ferrox_core::foxy::{connectip, frames};
use ferrox_core::tls::{CertEntry, ServerKeyKind, TlsConfig, TlsProvider as _, TlsServerConfig};
use sha2::{Digest as _, Sha256};

use crate::conn::Connection;
use crate::h2::{self, Decoder};
use crate::masque::{
    self, AUTH_REALM, Granted, ListenerDone, ServerSpec, Shared, deliver, deliver_owned, withdrawn,
};
use crate::wg_stack::{Packet, UdpRoutes};

const HANDSHAKE: Duration = Duration::from_secs(10);
const EDGE_RETRY: Duration = Duration::from_secs(1);
const READ_WAIT: Duration = Duration::from_millis(10);
/// The HTTP/1.1 server session's read grain: that carrier has no wake pipe, so a datagram reply landing in its lane channel waits out at most one fill; the h2 carriers park on their wake instead.
const SERVER_READ_WAIT: Duration = Duration::from_millis(1);
/// The read a burst takes: shorter than the idle wait, so egress the stack produces right after data lands leaves without it, the same re-arm the QUIC pump takes.
const READ_TAIL: Duration = Duration::from_micros(250);
const CLOSE_WAIT: Duration = Duration::from_millis(100);
const UDP_DRAIN: Duration = Duration::from_secs(1);
const WARP_ASSIGN_WAIT: Duration = Duration::from_millis(250);
const PING_TIMEOUT: Duration = Duration::from_secs(15);
const READ_ROOM: usize = 16 * 1024;
const PREFACE: usize = 24;
const SETTINGS_INITIAL_WINDOW: u16 = 0x4;
const SETTINGS_ENABLE_CONNECT: u16 = 0x8;
/// h2's default maximum frame size: neither side advertises `SETTINGS_MAX_FRAME_SIZE`, so the 16 KiB default binds every peer frame — accepting 1 MiB here would let an unauthenticated peer pin ~1 MiB per connection (×256 slots) by dripping one endless frame body.
const FRAME_CAP: usize = 16 * 1024;
const FRAME_HEAD: usize = 9;
/// The largest body written head-and-body in one call, control or small DATA; a larger one keeps two writes.
const INLINE_ROOM: usize = 512;
const QUEUED_CAP: usize = 64;
/// How many packets one turn pulls from the origin before yielding to the read side.
/// The peer's flow-control window is the real bound; a per-turn cap of `QUEUED_CAP`
/// throttled a download to one 86 KiB burst per wake no matter how open the window was.
const PULL_CAP: usize = masque::QUEUE;
/// h2's default `SETTINGS_MAX_FRAME_SIZE`: a DATA body past it is a connection error for a peer that keeps the default.
const MAX_FRAME_BODY: usize = 16 * 1024;
/// The capsules one downlink DATA frame carries, half the frame limit so one capsule's overshoot still fits.
const BATCH_BODY: usize = MAX_FRAME_BODY / 2;
const CREDIT_BATCH: usize = 64 * 1024;
const DEFAULT_WINDOW: i64 = 65_535;
const WINDOW_CEILING: i64 = (1 << 31) - 1;

fn window_add(window: &mut i64, increment: i64) {
    *window = window.saturating_add(increment).min(WINDOW_CEILING);
}
const H2_CONNECTIONS: usize = 256;

#[derive(Clone, Debug, Default)]
pub(crate) struct Deadline(Arc<AtomicU64>);

fn monotonic_nanos() -> u64 {
    static BASE: OnceLock<Instant> = OnceLock::new();
    u64::try_from(BASE.get_or_init(Instant::now).elapsed().as_nanos()).unwrap_or(u64::MAX)
}

impl Deadline {
    pub(crate) fn arm(&self, at: Instant) {
        let left = u64::try_from(at.saturating_duration_since(Instant::now()).as_nanos())
            .unwrap_or(u64::MAX);
        self.0.store(
            monotonic_nanos().saturating_add(left).max(1),
            Ordering::Relaxed,
        );
    }

    /// Disarm the handshake clock.
    pub(crate) fn clear(&self) {
        self.0.store(0, Ordering::Relaxed);
    }

    fn remaining(&self) -> Option<Duration> {
        let at = self.0.load(Ordering::Relaxed);
        (at != 0).then(|| Duration::from_nanos(at.saturating_sub(monotonic_nanos())))
    }

    /// The instant the handshake clock names, while it is armed.
    fn at(&self) -> Option<Instant> {
        self.remaining().map(|left| Instant::now() + left)
    }
}

impl ferrox_core::finalmask::Deadline for Deadline {
    fn wait(&self, wait: Duration) -> std::io::Result<()> {
        let Some(left) = self.remaining() else {
            std::thread::sleep(wait);
            return Ok(());
        };
        if left.is_zero() {
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        let sleep = wait.min(left);
        if !sleep.is_zero() {
            std::thread::sleep(sleep);
        }
        if self.remaining().is_some_and(|left| left.is_zero()) {
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        Ok(())
    }
}

/// Posts a wake to a parked h2 reader when the stack or dispatcher queues egress. One post per
/// idle-to-busy edge keeps a burst to one descriptor write.
pub(crate) struct Wake {
    pipe: crate::proxy::lane_pool::WakePipe,
    pending: AtomicBool,
}

impl std::fmt::Debug for Wake {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Wake")
            .field("pending", &self.pending.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl Wake {
    pub(crate) fn new() -> Option<Arc<Self>> {
        Some(Arc::new(Self {
            pipe: crate::proxy::lane_pool::WakePipe::new()?,
            pending: AtomicBool::new(false),
        }))
    }

    pub(crate) fn post(&self) {
        if !self.pending.swap(true, Ordering::AcqRel) {
            self.pipe.post();
        }
    }

    pub(crate) fn take(&self) {
        self.pending.store(false, Ordering::Release);
        self.pipe.drain();
        if self.pending.load(Ordering::Acquire) {
            self.pipe.post();
        }
    }

    #[cfg(unix)]
    pub(crate) fn key(&self) -> crate::proxy::WaitFd {
        self.pipe.key()
    }

    #[cfg(any(unix, windows))]
    pub(crate) fn wait_socket(
        &self,
        fd: crate::proxy::WaitFd,
        timeout: Duration,
    ) -> std::io::Result<Readiness> {
        wait_fd(fd, self, timeout)
    }

    pub(crate) fn wait_connection(
        &self,
        io: &Connection,
        timeout: Duration,
    ) -> std::io::Result<Readiness> {
        wait_ready(io, self, timeout)
    }

    pub(crate) fn wait(&self, timeout: Duration) -> std::io::Result<Readiness> {
        wait_wake(self, timeout)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Readiness {
    Socket,
    Wake,
    Timeout,
}

fn poll_millis(timeout: Duration) -> i32 {
    if timeout.is_zero() {
        return 0;
    }
    i32::try_from(timeout.as_micros().div_ceil(1000).max(1)).unwrap_or(i32::MAX)
}

#[cfg(unix)]
fn wait_ready(io: &Connection, wake: &Wake, timeout: Duration) -> std::io::Result<Readiness> {
    use std::os::fd::AsRawFd;
    wait_fd(io.as_raw_fd(), wake, timeout)
}

#[cfg(unix)]
fn wait_fd(fd: crate::proxy::WaitFd, wake: &Wake, timeout: Duration) -> std::io::Result<Readiness> {
    let mut rows = [
        libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: wake.pipe.key(),
            events: libc::POLLIN,
            revents: 0,
        },
    ];
    let millis = poll_millis(timeout);
    loop {
        // SAFETY: two live descriptors this connection and wake hold; poll writes only `revents`.
        let ready = unsafe { libc::poll(rows.as_mut_ptr(), 2, millis) };
        if ready > 0 {
            if rows[0].revents != 0 {
                return Ok(Readiness::Socket);
            }
            if rows[1].revents != 0 {
                wake.take();
                return Ok(Readiness::Wake);
            }
            return Ok(Readiness::Timeout);
        }
        if ready == 0 {
            return Ok(Readiness::Timeout);
        }
        let error = std::io::Error::last_os_error();
        if error.kind() != std::io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

#[cfg(windows)]
fn wait_ready(io: &Connection, wake: &Wake, timeout: Duration) -> std::io::Result<Readiness> {
    use std::os::windows::io::AsRawSocket;
    wait_fd(io.as_raw_socket(), wake, timeout)
}

#[cfg(windows)]
fn wait_fd(fd: crate::proxy::WaitFd, wake: &Wake, timeout: Duration) -> std::io::Result<Readiness> {
    use windows_sys::Win32::Networking::WinSock::{
        POLLERR, POLLHUP, POLLIN, POLLNVAL, POLLRDNORM, SOCKET, WSAGetLastError, WSAPOLLFD, WSAPoll,
    };
    let mut rows = [
        WSAPOLLFD {
            fd: fd as SOCKET,
            events: POLLIN | POLLRDNORM,
            revents: 0,
        },
        WSAPOLLFD {
            fd: wake.pipe.key() as SOCKET,
            events: POLLIN | POLLRDNORM,
            revents: 0,
        },
    ];
    let millis = poll_millis(timeout);
    // SAFETY: two live sockets this connection and wake hold; WSAPoll writes only `revents`.
    let ready = unsafe { WSAPoll(rows.as_mut_ptr(), 2, millis) };
    if ready < 0 {
        let error = std::io::Error::from_raw_os_error(unsafe { WSAGetLastError() });
        if error.kind() == std::io::ErrorKind::Interrupted {
            return wait_fd(fd, wake, timeout);
        }
        return Err(error);
    }
    if ready == 0 {
        return Ok(Readiness::Timeout);
    }
    let readable = POLLIN | POLLRDNORM | POLLHUP | POLLERR | POLLNVAL;
    if rows[0].revents & readable != 0 {
        return Ok(Readiness::Socket);
    }
    if rows[1].revents & readable != 0 {
        wake.take();
        return Ok(Readiness::Wake);
    }
    Ok(Readiness::Timeout)
}

#[cfg(unix)]
fn wait_wake(wake: &Wake, timeout: Duration) -> std::io::Result<Readiness> {
    let mut row = libc::pollfd {
        fd: wake.pipe.key(),
        events: libc::POLLIN,
        revents: 0,
    };
    let millis = poll_millis(timeout);
    loop {
        // SAFETY: one live descriptor this wake holds; poll writes only its `revents`.
        let ready = unsafe { libc::poll(&raw mut row, 1, millis) };
        if ready > 0 {
            wake.take();
            return Ok(Readiness::Wake);
        }
        if ready == 0 {
            return Ok(Readiness::Timeout);
        }
        let error = std::io::Error::last_os_error();
        if error.kind() != std::io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

#[cfg(windows)]
fn wait_wake(wake: &Wake, timeout: Duration) -> std::io::Result<Readiness> {
    use windows_sys::Win32::Networking::WinSock::{
        POLLERR, POLLHUP, POLLIN, POLLNVAL, POLLRDNORM, SOCKET, WSAGetLastError, WSAPOLLFD, WSAPoll,
    };
    let mut row = WSAPOLLFD {
        fd: wake.pipe.key() as SOCKET,
        events: POLLIN | POLLRDNORM,
        revents: 0,
    };
    let millis = poll_millis(timeout);
    // SAFETY: one live socket this wake holds; WSAPoll writes only `revents`.
    let ready = unsafe { WSAPoll(std::ptr::from_mut(&mut row), 1, millis) };
    if ready < 0 {
        let error = std::io::Error::from_raw_os_error(unsafe { WSAGetLastError() });
        if error.kind() == std::io::ErrorKind::Interrupted {
            return wait_wake(wake, timeout);
        }
        return Err(error);
    }
    if ready == 0 {
        return Ok(Readiness::Timeout);
    }
    let readable = POLLIN | POLLRDNORM | POLLHUP | POLLERR | POLLNVAL;
    if row.revents & readable != 0 {
        wake.take();
        return Ok(Readiness::Wake);
    }
    Ok(Readiness::Timeout)
}

#[cfg(not(any(unix, windows)))]
fn wait_wake(_wake: &Wake, timeout: Duration) -> std::io::Result<Readiness> {
    std::thread::sleep(timeout);
    Ok(Readiness::Timeout)
}

#[cfg(not(any(unix, windows)))]
fn wait_ready(_io: &Connection, _wake: &Wake, _timeout: Duration) -> std::io::Result<Readiness> {
    Ok(Readiness::Socket)
}

pub(crate) struct DeadlineStream {
    io: Connection,
    deadline: Deadline,
    read_wait: std::cell::Cell<Duration>,
    armed: std::cell::Cell<Duration>,
    landed: std::cell::Cell<bool>,
    wrote: std::cell::Cell<bool>,
    read_tight: std::cell::Cell<bool>,
    write_tight: std::cell::Cell<bool>,
    wake: Option<Arc<Wake>>,
}

impl DeadlineStream {
    fn new(io: Connection, deadline: Deadline) -> Self {
        Self {
            io,
            deadline,
            read_wait: std::cell::Cell::new(HANDSHAKE),
            armed: std::cell::Cell::new(HANDSHAKE),
            landed: std::cell::Cell::new(false),
            wrote: std::cell::Cell::new(false),
            read_tight: std::cell::Cell::new(false),
            write_tight: std::cell::Cell::new(false),
            wake: None,
        }
    }

    /// Park the reader on both the socket and the egress wake, so the stack's reply leaves immediately.
    fn with_wake(mut self, wake: Option<Arc<Wake>>) -> Self {
        self.wake = wake;
        self
    }

    /// Set the steady-state read wait unless the handshake clock is tight.
    pub(crate) fn set_read_timeout(&self, wait: Option<Duration>) {
        let wait = wait.unwrap_or(HANDSHAKE);
        self.read_wait.set(wait);
        if !self.read_tight.get() {
            let _ = self.arm(wait);
        }
    }

    /// Arm the socket description only when the value it carries moves, so a steady state pays no syscall.
    fn arm(&self, want: Duration) -> std::io::Result<()> {
        if self.armed.get() != want {
            self.io.set_read_timeout(Some(want))?;
            self.armed.set(want);
        }
        Ok(())
    }

    /// What the last read armed: the tail after a burst, the idle wait otherwise.
    #[cfg(test)]
    pub(crate) fn armed(&self) -> Duration {
        self.armed.get()
    }

    fn prepare_read(&self) -> std::io::Result<()> {
        match self.deadline.remaining() {
            None => {
                if self.read_tight.replace(false) {
                    self.io.set_read_until(None);
                }
                // A read that landed bytes is a burst, and a write burst is egress still draining: either way the next read waits the tail rather than the idle wait.
                let want = if self.landed.get() || self.wrote.get() {
                    self.read_wait.get().min(READ_TAIL)
                } else {
                    self.read_wait.get()
                };
                self.arm(want)
            }
            Some(left) if left.is_zero() => Err(std::io::ErrorKind::TimedOut.into()),
            Some(left) => {
                self.io.set_read_until(Some(Instant::now() + left));
                self.arm(left.min(self.read_wait.get()))?;
                self.read_tight.set(true);
                Ok(())
            }
        }
    }

    fn prepare_write(&self) -> std::io::Result<()> {
        match self.deadline.remaining() {
            None => {
                if self.write_tight.replace(false) {
                    let _ = self.io.set_write_timeout(Some(HANDSHAKE));
                }
                Ok(())
            }
            Some(left) if left.is_zero() => Err(std::io::ErrorKind::TimedOut.into()),
            Some(left) => {
                self.io.set_write_timeout(Some(left.min(HANDSHAKE)))?;
                self.write_tight.set(true);
                Ok(())
            }
        }
    }
}

/// Hold the outer clock while a masked handshake opens its own: the mask reads the
/// thread-local cap once, so it must see the deadline this handler was given, not its
/// two-minute default.
pub(crate) fn handshake_cap(deadline: &Deadline) -> crate::budgets::HandshakeCap {
    crate::budgets::cap_handshake(deadline.remaining().unwrap_or(HANDSHAKE))
}

/// Wrap a TCP stream in the handshake clock and disable Nagle.
pub(crate) fn handshake_stream(tcp: Connection) -> (DeadlineStream, Deadline) {
    let deadline = Deadline::default();
    deadline.arm(Instant::now() + HANDSHAKE);
    (handshake_stream_at(tcp, deadline.clone()), deadline)
}

fn handshake_stream_at(tcp: Connection, deadline: Deadline) -> DeadlineStream {
    let _ = tcp.set_nodelay(true);
    DeadlineStream::new(tcp, deadline)
}

impl Read for DeadlineStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.prepare_read()?;
        if let Some(wake) = &self.wake {
            if wake.pending.load(Ordering::Acquire) {
                wake.take();
                return Err(std::io::ErrorKind::WouldBlock.into());
            }
            let mut wait = if self.landed.get() {
                self.read_wait.get().min(READ_TAIL)
            } else {
                self.read_wait.get()
            };
            if let Some(left) = self.deadline.remaining() {
                wait = wait.min(left);
            }
            match wait_ready(&self.io, wake, wait)? {
                Readiness::Wake => return Err(std::io::ErrorKind::WouldBlock.into()),
                // A timeout still reads: the TLS layer may hold plaintext the poll cannot see.
                Readiness::Socket => {}
                Readiness::Timeout => {
                    if wake.pending.load(Ordering::Acquire) {
                        wake.take();
                        return Err(std::io::ErrorKind::WouldBlock.into());
                    }
                }
            }
        }
        let read = self.io.read(buf);
        let landed = matches!(&read, Ok(n) if *n > 0);
        self.landed.set(landed);
        if !landed {
            self.wrote.set(false);
        }
        read
    }
}

impl Write for DeadlineStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.prepare_write()?;
        let written = self.io.write(buf);
        self.wrote.set(matches!(&written, Ok(n) if *n > 0));
        written
    }

    fn write_vectored(&mut self, bufs: &[std::io::IoSlice<'_>]) -> std::io::Result<usize> {
        self.prepare_write()?;
        self.io.write_vectored(bufs)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.prepare_write()?;
        self.io.flush()
    }
}

impl ferrox_core::tls::RecordAlignment for DeadlineStream {}

trait ReadWrite: Read + Write {}
impl<T: Read + Write> ReadWrite for T {}

/// The h2 listener's live-connection table: a thread per admitted connection, and a
/// refused accept once the table is full so an unauthenticated peer cannot grow it without bound.
struct H2Slots {
    live: AtomicUsize,
    cap: usize,
}

struct H2Slot(Arc<H2Slots>);

impl H2Slots {
    fn new(cap: usize) -> Arc<Self> {
        Arc::new(Self {
            live: AtomicUsize::new(0),
            cap,
        })
    }

    fn acquire(self: &Arc<Self>) -> Option<H2Slot> {
        self.live
            .try_update(Ordering::AcqRel, Ordering::Relaxed, |live| {
                (live < self.cap).then_some(live + 1)
            })
            .ok()?;
        Some(H2Slot(Arc::clone(self)))
    }
}

impl Drop for H2Slot {
    fn drop(&mut self) {
        self.0.live.fetch_sub(1, Ordering::Relaxed);
    }
}

/// The TCP half of a MASQUE inbound: one thread per HTTP/2 connection on the
/// listener the inbound bound beside its QUIC socket.
pub(crate) fn serve(
    identity: Arc<TlsServerConfig>,
    shared: Arc<Shared>,
    spec: Arc<ServerSpec>,
    listener: TcpListener,
    stop: Option<Arc<std::sync::atomic::AtomicBool>>,
    done: ListenerDone,
) {
    let slots = H2Slots::new(H2_CONNECTIONS);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            if stop
                .as_ref()
                .is_some_and(|stop| stop.load(std::sync::atomic::Ordering::Relaxed))
            {
                break;
            }
            let Ok(stream) = stream else {
                continue;
            };
            if spec.rejects_tcp(stream.peer_addr().ok()) {
                continue;
            }
            let Some(slot) = slots.acquire() else {
                continue;
            };
            let _ = stream.set_nodelay(true);
            handshake_timeouts(&stream);
            let shared = Arc::clone(&shared);
            let spec = Arc::clone(&spec);
            let identity = Arc::clone(&identity);
            let handler_stop = stop.clone();
            if let Err(error) = std::thread::Builder::new()
                .name("ferrox-masque-h2".into())
                .spawn(move || {
                    let _slot = slot;
                    connection(stream, &identity, shared, spec, handler_stop);
                })
            {
                eprintln!("masque: cannot spawn HTTP/2 connection handler: {error}");
            }
        }
        drop(listener);
        done.finish();
    });
}

/// Bound both directions until the TLS handshake finishes.
fn handshake_timeouts(stream: &TcpStream) {
    let _ = stream.set_read_timeout(Some(HANDSHAKE));
    let _ = stream.set_write_timeout(Some(HANDSHAKE));
}

/// Serve one TLS connection over h2 or h1, chosen by ALPN.
fn connection(
    stream: TcpStream,
    identity: &TlsServerConfig,
    shared: Arc<Shared>,
    spec: Arc<ServerSpec>,
    stop: Option<Arc<AtomicBool>>,
) {
    let deadline = Deadline::default();
    deadline.arm(Instant::now() + HANDSHAKE);
    // The mask's fragment stages wait against this handshake clock on the server side too.
    let mask_deadline: Arc<dyn ferrox_core::finalmask::Deadline> = Arc::new(deadline.clone());
    let mask = spec
        .tcp_mask
        .as_ref()
        .map(|chain| chain.clone().with_deadline(&mask_deadline));
    let io = Connection::from(stream)
        .with_mask_role(mask.as_ref(), ferrox_core::finalmask::MaskRole::Server);
    let wake = Wake::new();
    let io = DeadlineStream::new(io, deadline.clone()).with_wake(wake.clone());
    let cap = handshake_cap(&deadline);
    let Ok(mut tls) = ferrox_core::tls::accept(identity, io) else {
        return;
    };
    if tls.handshake().is_err() {
        return;
    }
    drop(cap);
    deadline.arm(Instant::now() + HANDSHAKE);
    if tls.alpn() == Some(b"http/1.1") {
        tls.get_ref()
            .get_ref()
            .set_read_timeout(Some(SERVER_READ_WAIT));
        crate::masque_h1::serve(tls, shared, spec, stop, deadline, wake);
        return;
    }
    if tls.alpn() != Some(b"h2") {
        return;
    }
    tls.get_ref().get_ref().set_read_timeout(Some(READ_WAIT));
    let mut wire = Wire {
        stream: Box::new(tls),
        pending: Vec::new(),
        init: 0,
        at: 0,
        closed: false,
        deadline,
    };
    if wire.preface() {
        Session::new(shared, spec, stop)
            .with_wake(wake)
            .run(&mut wire);
        wire.quiet();
    }
}

/// The cleartext half of a MASQUE inbound: prior-knowledge HTTP/2 over a bare
/// TCP socket, for a config that explicitly names `security: none`.
pub(crate) fn serve_cleartext(
    shared: Arc<Shared>,
    spec: Arc<ServerSpec>,
    listener: TcpListener,
    stop: Option<Arc<std::sync::atomic::AtomicBool>>,
    done: ListenerDone,
) {
    let slots = H2Slots::new(H2_CONNECTIONS);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            if stop
                .as_ref()
                .is_some_and(|stop| stop.load(std::sync::atomic::Ordering::Relaxed))
            {
                break;
            }
            let Ok(stream) = stream else {
                continue;
            };
            if spec.rejects_tcp(stream.peer_addr().ok()) {
                continue;
            }
            let Some(slot) = slots.acquire() else {
                continue;
            };
            let _ = stream.set_nodelay(true);
            let _ = stream.set_read_timeout(Some(READ_WAIT));
            let _ = stream.set_write_timeout(Some(HANDSHAKE));
            let shared = Arc::clone(&shared);
            let spec = Arc::clone(&spec);
            let handler_stop = stop.clone();
            if let Err(error) = std::thread::Builder::new()
                .name("ferrox-masque-h2c".into())
                .spawn(move || {
                    let _slot = slot;
                    connection_cleartext(stream, shared, spec, handler_stop);
                })
            {
                eprintln!("masque: cannot spawn HTTP/2 cleartext handler: {error}");
            }
        }
        drop(listener);
        done.finish();
    });
}

/// Serve one prior-knowledge h2c connection over bare TCP.
fn connection_cleartext(
    stream: TcpStream,
    shared: Arc<Shared>,
    spec: Arc<ServerSpec>,
    stop: Option<Arc<AtomicBool>>,
) {
    let stream = Connection::from(stream).with_mask_role(
        spec.tcp_mask.as_ref(),
        ferrox_core::finalmask::MaskRole::Server,
    );
    let wake = Wake::new();
    let mut wire = cleartext_wire(stream, wake.as_ref());
    let cap = handshake_cap(&wire.deadline);
    let ready = wire.preface();
    drop(cap);
    if ready {
        Session::new(shared, spec, stop)
            .with_wake(wake)
            .run(&mut wire);
        wire.quiet();
    }
}

/// Wrap a cleartext TCP stream in the same clock the TLS carrier uses.
fn cleartext_wire(stream: Connection, wake: Option<&Arc<Wake>>) -> Wire {
    let (io, deadline) = handshake_stream(stream);
    let io = io.with_wake(wake.cloned());
    io.set_read_timeout(Some(READ_WAIT));
    Wire {
        stream: Box::new(io),
        pending: Vec::new(),
        init: 0,
        at: 0,
        closed: false,
        deadline,
    }
}

fn status_block(code: u16, proxy: bool) -> Vec<u8> {
    let mut digits = [0u8; 5];
    let mut at = digits.len();
    let mut value = code;
    loop {
        at -= 1;
        digits[at] = b'0' + (value % 10) as u8;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    let status = std::str::from_utf8(&digits[at..]).expect("decimal digits are ascii");
    let challenge = if proxy {
        "proxy-authenticate"
    } else {
        "www-authenticate"
    };
    let fields = [(":status", status), (challenge, AUTH_REALM)];
    let count = if code == 401 || code == 407 { 2 } else { 1 };
    h2::block_encode(&fields[..count])
}

struct Wire {
    stream: Box<dyn ReadWrite + Send>,
    pending: Vec<u8>,
    at: usize,
    init: usize,
    closed: bool,
    deadline: Deadline,
}

impl Wire {
    /// Read the h2c preface inside the handshake clock, refusing a late or malformed one.
    fn preface(&mut self) -> bool {
        let deadline = self
            .deadline
            .at()
            .unwrap_or_else(|| Instant::now() + HANDSHAKE);
        while self.pending.len() < PREFACE {
            if Instant::now() > deadline || !self.fill() || self.closed {
                return false;
            }
        }
        if Instant::now() > deadline || !self.pending.starts_with(h2::MAGIC) {
            return false;
        }
        self.at = PREFACE;
        self.deadline.clear();
        true
    }

    /// One read: the caller's wait is the socket's timeout, so a quiet peer
    /// parks here rather than spinning.
    fn fill(&mut self) -> bool {
        // SAFETY: `init` is the first byte no earlier read initialised, and every byte below it is zeroed or was written by a read that kept its length.
        match unsafe {
            crate::proxy::read_into_tail_room(
                &mut self.stream,
                &mut self.pending,
                &mut self.init,
                READ_ROOM,
            )
        } {
            Ok(0) => {
                self.closed = true;
                false
            }
            Ok(_) => {
                if self.deadline.remaining().is_some() {
                    self.deadline
                        .arm(Instant::now() + Duration::from_millis(crate::quic::IDLE_TIMEOUT_MS));
                }
                true
            }
            Err(error) if ferrox_core::tls::TlsError::is_timeout(&error) => {
                if self.deadline.remaining().is_some_and(|left| left.is_zero()) {
                    self.closed = true;
                    false
                } else {
                    true
                }
            }
            Err(_) => {
                self.closed = true;
                false
            }
        }
    }

    fn send(&mut self, kind: u8, flags: u8, id: u32, body: &[u8]) -> bool {
        let head = h2::frame_head(body.len(), kind, flags, id);
        // A body of at most 512 octets rides the head in one TLS record; a larger one keeps the two writes.
        let sent = if body.len() <= INLINE_ROOM {
            let mut frame = [0u8; FRAME_HEAD + INLINE_ROOM];
            frame[..FRAME_HEAD].copy_from_slice(&head);
            frame[FRAME_HEAD..FRAME_HEAD + body.len()].copy_from_slice(body);
            self.stream.write_all(&frame[..FRAME_HEAD + body.len()])
        } else {
            self.stream
                .write_all(&head)
                .and_then(|()| self.stream.write_all(body))
        };
        if sent.is_err() {
            self.closed = true;
            return false;
        }
        true
    }

    /// Send one field block, keeping HEADERS and its CONTINUATIONs contiguous and
    /// ending the block only on the last fragment.
    fn send_headers(&mut self, id: u32, block: &[u8]) -> bool {
        let first = block.len().min(MAX_FRAME_BODY);
        let (head, mut rest) = block.split_at(first);
        if !self.send(
            h2::T_HEADERS,
            if rest.is_empty() {
                h2::F_END_HEADERS
            } else {
                0
            },
            id,
            head,
        ) {
            return false;
        }
        while !rest.is_empty() {
            let take = rest.len().min(MAX_FRAME_BODY);
            let (chunk, tail) = rest.split_at(take);
            if !self.send(
                h2::T_CONT,
                if tail.is_empty() {
                    h2::F_END_HEADERS
                } else {
                    0
                },
                id,
                chunk,
            ) {
                return false;
            }
            rest = tail;
        }
        true
    }

    /// Read out whatever the peer sent behind our last frame, so a close does not reset the reply away.
    fn quiet(&mut self) {
        self.quiet_until(Instant::now() + CLOSE_WAIT);
    }

    fn quiet_until(&mut self, until: Instant) {
        self.deadline.arm(until);
        let mut room = [0u8; READ_ROOM];
        loop {
            if Instant::now() >= until {
                return;
            }
            match self.stream.read(&mut room) {
                Ok(0) => return,
                Ok(_) => {}
                Err(error) if ferrox_core::tls::TlsError::is_timeout(&error) => {
                    if Instant::now() >= until {
                        return;
                    }
                }
                Err(_) => return,
            }
        }
    }

    /// One write for a frame whose head and body are already one buffer.
    fn send_frame(&mut self, frame: &[u8]) -> bool {
        if self.stream.write_all(frame).is_err() {
            self.closed = true;
            return false;
        }
        true
    }
}

/// Builds one DATA frame in `buffer`: its head, then whatever `body` appends.
fn data_frame(buffer: &mut Vec<u8>, id: u32, body: impl FnOnce(&mut Vec<u8>)) -> usize {
    buffer.clear();
    buffer.resize(FRAME_HEAD, 0);
    body(buffer);
    let length = buffer.len() - FRAME_HEAD;
    buffer[..FRAME_HEAD].copy_from_slice(&h2::frame_head(length, h2::T_DATA, 0, id));
    length
}

struct Frame {
    kind: u8,
    flags: u8,
    id: u32,
    start: usize,
    end: usize,
}

/// One whole frame in a pending buffer, as its body's range: the caller reads the body where it landed instead of copying it out. `Err` is a frame past the cap, which closes the wire.
fn frame_at(pending: &[u8], at: usize) -> Result<Option<Frame>, ()> {
    let Some(head) = pending.get(at..at.saturating_add(9)) else {
        return Ok(None);
    };
    let len = usize::from(head[0]) << 16 | usize::from(head[1]) << 8 | usize::from(head[2]);
    if len > FRAME_CAP {
        return Err(());
    }
    let end = at.saturating_add(9).saturating_add(len);
    if pending.len() < end {
        return Ok(None);
    }
    let id = u32::from_be_bytes(head[5..9].try_into().expect("four bytes")) & 0x7fff_ffff;
    Ok(Some(Frame {
        kind: head[3],
        flags: head[4],
        id,
        start: at.saturating_add(9),
        end,
    }))
}

/// The dialer's half of the same wire: the request rides stream one, capsules
/// go out as DATA, and the peer's assignment names the addresses the stack may
/// source. Windows are tracked per stream and per connection, as the reference
/// transport does, so a peer that grants only one cannot be overrun.
pub(crate) struct Client {
    wire: Wire,
    decoder: Decoder,
    stream: u32,
    status: Option<u16>,
    continuation: Option<(u32, Vec<u8>)>,
    send_window: i64,
    peer_window: i64,
    connection_window: i64,
    recv_conn: i64,
    queued: VecDeque<Vec<u8>>,
    queued_at: usize,
    credit: usize,
    frame: Vec<u8>,
    capsules: Vec<u8>,
    capsule_at: usize,
    pub(crate) addresses: Vec<IpAddr>,
    pub(crate) mtu: usize,
    pub(crate) packets: Vec<bytes::Bytes>,
    early_bytes: usize,
    to_stack: Option<SyncSender<Packet>>,
    routes: Option<UdpRoutes>,
    warp: bool,
    end: bool,
    last_frame: Instant,
    wake: Option<Arc<Wake>>,
}

/// An edge still binding refuses the first dial the way a QUIC handshake loses it, so a refused dial is retried for a second.
fn dial_until_bound(
    edge: SocketAddr,
    mut dial: impl FnMut(SocketAddr) -> std::io::Result<TcpStream>,
) -> Result<TcpStream, String> {
    let deadline = Instant::now() + EDGE_RETRY;
    loop {
        match dial(edge) {
            Ok(stream) => return Ok(stream),
            Err(error)
                if error.kind() == std::io::ErrorKind::ConnectionRefused
                    && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(error) => return Err(format!("cannot reach {edge}: {error}")),
        }
    }
}

fn connect_edge(
    edge: SocketAddr,
    sockopt: Option<&crate::sockopt::SocketOptions>,
) -> Result<TcpStream, String> {
    dial_until_bound(edge, |edge| match sockopt {
        Some(options) => options.connect_edge(edge, HANDSHAKE),
        None => {
            // Fail closed under live capture when the edge's host-route pin was refused (see masque_h1).
            if crate::tun_route::live_capture()
                && matches!(
                    crate::tun_route::pin_dialled_outcome(edge.ip()),
                    crate::tun_route::PinOutcome::Refused
                )
            {
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "masque edge route pin refused",
                ))
            } else {
                ferrox_core::tcp::connect_timeout(&edge, HANDSHAKE)
            }
        }
    })
}

/// Build the CONNECT fields for WARP or RFC 9484 plus the configured headers.
fn request_fields<'a>(
    authority: &'a str,
    path: &'a str,
    headers: &'a [(String, String)],
    warp: bool,
    scheme: &'a str,
) -> Vec<(&'a str, &'a str)> {
    let mut fields = Vec::with_capacity(6 + headers.len());
    fields.push((":method", "CONNECT"));
    fields.push((":scheme", scheme));
    fields.push((":path", path));
    fields.push((":authority", authority));
    if warp {
        fields.push(("cf-connect-proto", "cf-connect-ip"));
        fields.push(("pq-enabled", "false"));
    } else {
        fields.push((":protocol", "connect-ip"));
        fields.push(("capsule-protocol", "?1"));
    }
    fields.extend(
        headers
            .iter()
            .filter(|(name, _)| {
                !(warp && matches!(name.as_str(), "cf-connect-proto" | "pq-enabled"))
            })
            .map(|(name, value)| (name.as_str(), value.as_str())),
    );
    fields
}

/// Write settings and CONNECT, wait for 2xx, then bind or request addresses.
#[allow(clippy::too_many_arguments)]
fn handshake(
    stream: Box<dyn ReadWrite + Send>,
    deadline: Deadline,
    wake: Option<Arc<Wake>>,
    warp: Option<&masque::Warp>,
    authority: &str,
    path: &str,
    headers: &[(String, String)],
    scheme: &str,
) -> Result<Client, String> {
    let mut client = Client {
        wire: Wire {
            stream,
            pending: Vec::new(),
            init: 0,
            at: 0,
            closed: false,
            deadline,
        },
        decoder: Decoder::default(),
        stream: 1,
        status: None,
        continuation: None,
        send_window: DEFAULT_WINDOW,
        peer_window: DEFAULT_WINDOW,
        connection_window: DEFAULT_WINDOW,
        recv_conn: i64::from(h2::WINDOW),
        queued: VecDeque::new(),
        queued_at: 0,
        credit: 0,
        frame: Vec::new(),
        capsules: Vec::new(),
        capsule_at: 0,
        addresses: Vec::new(),
        mtu: masque::DEFAULT_MTU,
        packets: Vec::new(),
        early_bytes: 0,
        to_stack: None,
        routes: None,
        warp: warp.is_some(),
        end: false,
        last_frame: Instant::now(),
        wake,
    };
    let mut settings = Vec::with_capacity(12);
    settings.extend_from_slice(&SETTINGS_ENABLE_CONNECT.to_be_bytes());
    settings.extend_from_slice(&1u32.to_be_bytes());
    settings.extend_from_slice(&SETTINGS_INITIAL_WINDOW.to_be_bytes());
    settings.extend_from_slice(&h2::WINDOW.to_be_bytes());
    let raised = h2::WINDOW - u32::try_from(DEFAULT_WINDOW).expect("a positive window");
    if !client.wire.send(h2::T_SETTINGS, 0, 0, &settings)
        || !client.wire.send(h2::T_WINDOW, 0, 0, &raised.to_be_bytes())
    {
        return Err("the edge closed while settings were written".to_owned());
    }
    let block = h2::block_encode(&request_fields(
        authority,
        path,
        headers,
        warp.is_some(),
        scheme,
    ));
    if !client.wire.send_headers(client.stream, &block) {
        return Err("the edge closed while the request was written".to_owned());
    }
    let deadline = client
        .wire
        .deadline
        .at()
        .unwrap_or_else(|| Instant::now() + HANDSHAKE);
    while client.status.is_none() {
        if Instant::now() > deadline {
            return Err("the edge sent no response head".to_owned());
        }
        client.pump();
        if client.wire.closed || client.end {
            return Err("the edge closed before the response head".to_owned());
        }
        client.wire.fill();
    }
    let status = client.status.unwrap_or(0);
    if !(200..300).contains(&status) {
        return Err(format!("the edge answered {status}"));
    }
    if let Some(warp) = warp {
        let deadline = Instant::now() + WARP_ASSIGN_WAIT;
        while client.addresses.is_empty() && Instant::now() < deadline {
            client.wire.fill();
            client.pump();
            if client.wire.closed || client.end {
                break;
            }
        }
        if client.addresses.is_empty() {
            client.addresses = warp.local_addresses();
        }
    } else {
        client.request_addresses()?;
    }
    if client.wire.closed || client.end {
        return Err("the edge closed before the handshake completed".to_owned());
    }
    client.wire.deadline.clear();
    Ok(client)
}

fn apply_settings_window(
    body: &[u8],
    send_window: &mut i64,
    peer_window: &mut i64,
) -> Result<(), ()> {
    if !body.len().is_multiple_of(6) {
        return Err(());
    }
    let mut at = 0;
    while at + 6 <= body.len() {
        let setting = u16::from_be_bytes([body[at], body[at + 1]]);
        let value = u32::from_be_bytes([body[at + 2], body[at + 3], body[at + 4], body[at + 5]]);
        if setting == SETTINGS_INITIAL_WINDOW {
            if u64::from(value) > h2::WINDOW_MAX {
                return Err(());
            }
            let next = i64::from(value);
            *send_window = (*send_window + next - *peer_window).min(WINDOW_CEILING);
            *peer_window = next;
        }
        at += 6;
    }
    Ok(())
}

impl Client {
    pub(crate) fn wake(&self) -> Option<Arc<Wake>> {
        self.wake.clone()
    }

    /// Dial the edge over TLS, negotiate h2, and handshake.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn dial(
        tls_config: &TlsConfig,
        insecure: bool,
        warp: Option<&masque::Warp>,
        edge: SocketAddr,
        authority: &str,
        path: &str,
        headers: &[(String, String)],
        mask: Option<&ferrox_core::finalmask::Chain>,
        sockopt: Option<&crate::sockopt::SocketOptions>,
    ) -> Result<Self, String> {
        let tcp = connect_edge(edge, sockopt)?;
        let _ = tcp.set_read_timeout(Some(HANDSHAKE));
        let _ = tcp.set_write_timeout(Some(HANDSHAKE));
        let deadline = Deadline::default();
        deadline.arm(Instant::now() + HANDSHAKE);
        // The mask's own fragment stages wait against the handshake clock too, not only the TLS cut in front of them.
        let mask_deadline: Arc<dyn ferrox_core::finalmask::Deadline> = Arc::new(deadline.clone());
        let mask = mask.map(|chain| chain.clone().with_deadline(&mask_deadline));
        let cut = tls_config.fragment.as_ref().map(|fragment| {
            let fragment = fragment.clone().with_deadline(Arc::new(deadline.clone()));
            mask.as_ref().map_or_else(
                || ferrox_core::finalmask::Chain::default().with_front(&fragment),
                |chain| chain.with_front(&fragment),
            )
        });
        let mask = cut.as_ref().or(mask.as_ref());
        let tcp =
            Connection::from(tcp).with_mask_role(mask, ferrox_core::finalmask::MaskRole::Client);
        let wake = Wake::new();
        let tcp = handshake_stream_at(tcp, deadline.clone()).with_wake(wake.clone());
        let cap = handshake_cap(&deadline);
        let owned = warp_tls(tls_config, warp);
        let mut tls = ferrox_core::tls::connect(owned.as_ref().unwrap_or(tls_config), tcp)
            .map_err(|error| format!("tls: {error}"))?;
        tls.handshake()
            .map_err(|error| format!("tls handshake: {error}"))?;
        drop(cap);
        if tls.alpn() != Some(b"h2".as_slice()) {
            return Err("the edge did not negotiate h2".to_owned());
        }
        verify_warp(&tls, insecure, warp)?;
        tls.get_ref().set_read_timeout(Some(READ_WAIT));
        tls.write_all(h2::MAGIC)
            .map_err(|error| format!("preface: {error}"))?;
        handshake(
            Box::new(tls),
            deadline,
            wake,
            warp,
            authority,
            path,
            headers,
            "https",
        )
    }

    /// Dial the edge over bare TCP and handshake prior-knowledge h2c.
    pub(crate) fn dial_cleartext(
        edge: SocketAddr,
        authority: &str,
        path: &str,
        headers: &[(String, String)],
        mask: Option<&ferrox_core::finalmask::Chain>,
        sockopt: Option<&crate::sockopt::SocketOptions>,
    ) -> Result<Self, String> {
        let tcp = connect_edge(edge, sockopt)?;
        let _ = tcp.set_read_timeout(Some(READ_WAIT));
        let _ = tcp.set_write_timeout(Some(HANDSHAKE));
        let tcp =
            Connection::from(tcp).with_mask_role(mask, ferrox_core::finalmask::MaskRole::Client);
        let wake = Wake::new();
        let (tcp, deadline) = handshake_stream(tcp);
        let mut tcp = tcp.with_wake(wake.clone());
        tcp.set_read_timeout(Some(READ_WAIT));
        let cap = handshake_cap(&deadline);
        tcp.write_all(h2::MAGIC)
            .map_err(|error| format!("preface: {error}"))?;
        let answer = handshake(
            Box::new(tcp),
            deadline,
            wake,
            None,
            authority,
            path,
            headers,
            "http",
        );
        drop(cap);
        answer
    }

    /// Ask for both families and wait for the assignment inside the handshake clock.
    fn request_addresses(&mut self) -> Result<(), String> {
        let v4 = [0u8; 4];
        let v6 = [0u8; 16];
        let mut requests = Vec::with_capacity(40);
        connectip::address_requests(&[(1, 4, &v4), (2, 6, &v6)], &mut requests);
        self.capsule(&requests);
        let deadline = self
            .wire
            .deadline
            .at()
            .unwrap_or_else(|| Instant::now() + HANDSHAKE);
        while self.addresses.is_empty() {
            if Instant::now() > deadline {
                return Err("no address assigned".to_owned());
            }
            self.flush();
            self.pump();
            if self.wire.closed || self.end {
                return Err("the edge closed before assigning an address".to_owned());
            }
            if self.addresses.is_empty() {
                self.wire.fill();
            }
        }
        Ok(())
    }

    /// Delivers queued packets and pumps bounded tunnel batches until the session or wire ends.
    pub(crate) fn run(
        &mut self,
        from_tunnel: &Receiver<Vec<u8>>,
        to_stack: &SyncSender<Packet>,
        routes: &UdpRoutes,
        keepalive: Option<Duration>,
        alive: &AtomicBool,
    ) {
        self.to_stack = Some(to_stack.clone());
        self.routes = Some(routes.clone());
        for packet in self.packets.drain(..) {
            deliver_owned(to_stack, routes, packet, 0);
        }
        self.early_bytes = 0;
        let mut capsule = Vec::new();
        let mut ping_at = None;
        while !self.wire.closed && !self.end && alive.load(Ordering::Relaxed) {
            self.pump();
            if self.wire.closed || self.end {
                break;
            }
            if let Some(period) = keepalive {
                let now = Instant::now();
                if let Some(at) = ping_at {
                    if self.last_frame >= at {
                        ping_at = None;
                    } else if now.duration_since(at) >= PING_TIMEOUT {
                        self.end = true;
                        break;
                    }
                }
                if ping_at.is_none() && now.duration_since(self.last_frame) >= period {
                    if !self.wire.send(h2::T_PING, 0, 0, &[0u8; 8]) {
                        break;
                    }
                    ping_at = Some(now);
                }
            }
            self.flush();
            if self.wire.closed || self.end {
                break;
            }
            for _ in 0..QUEUED_CAP {
                if self.end || self.wire.closed || self.queued.len() >= QUEUED_CAP {
                    break;
                }
                let Ok(packet) = from_tunnel.try_recv() else {
                    break;
                };
                data_frame(&mut capsule, self.stream, |out| {
                    if self.warp {
                        connectip::packet_encode_bare(&packet, out);
                    } else {
                        datagram(&packet, out);
                    }
                });
                self.send(&capsule);
            }
            self.flush();
            if self.wire.closed || self.end {
                break;
            }
            if !self.wire.fill() {
                break;
            }
        }
    }

    fn pump(&mut self) {
        let mut pending = std::mem::take(&mut self.wire.pending);
        let mut at = self.wire.at;
        loop {
            match frame_at(&pending, at) {
                Ok(Some(frame)) => {
                    self.on(
                        frame.kind,
                        frame.flags,
                        frame.id,
                        &pending[frame.start..frame.end],
                    );
                    at = frame.end;
                    if self.end || self.wire.closed {
                        break;
                    }
                }
                Ok(None) => break,
                Err(()) => {
                    self.wire.closed = true;
                    break;
                }
            }
        }
        if at > 0 {
            self.last_frame = Instant::now();
            if at == pending.len() {
                pending.clear();
                at = 0;
            } else if at >= READ_ROOM {
                pending.drain(..at);
                self.wire.init = self.wire.init.saturating_sub(at);
                at = 0;
            }
        }
        self.wire.at = at;
        self.wire.pending = pending;
    }

    fn on(&mut self, kind: u8, flags: u8, id: u32, body: &[u8]) {
        if let Some((stream, _)) = &self.continuation
            && (kind != h2::T_CONT || id != *stream)
        {
            self.end = true;
            return;
        }
        match kind {
            h2::T_SETTINGS if flags & h2::F_ACK == 0 => {
                if id != 0
                    || apply_settings_window(body, &mut self.send_window, &mut self.peer_window)
                        .is_err()
                {
                    self.end = true;
                    return;
                }
                self.wire.send(h2::T_SETTINGS, h2::F_ACK, 0, &[]);
            }
            h2::T_WINDOW if body.len() == 4 => {
                let increment =
                    u32::from_be_bytes(body.try_into().expect("four bytes")) & 0x7fff_ffff;
                if id == 0 {
                    window_add(&mut self.connection_window, i64::from(increment));
                } else if id == self.stream {
                    window_add(&mut self.send_window, i64::from(increment));
                }
            }
            h2::T_PING => {
                if body.len() != 8 || id != 0 {
                    self.end = true;
                } else if flags & h2::F_ACK == 0 {
                    self.wire.send(h2::T_PING, h2::F_ACK, 0, body);
                }
            }
            h2::T_HEADERS if id == self.stream => {
                let block = strip_padding(flags, body, true);
                if flags & h2::F_END_HEADERS != 0 {
                    self.head(block);
                } else if block.len() > h2::HEAD_CAP {
                    self.end = true;
                } else {
                    self.continuation = Some((id, block.to_vec()));
                }
                if flags & h2::F_END != 0 {
                    self.end = true;
                }
            }
            h2::T_CONT => {
                if let Some((stream, mut block)) = self.continuation.take() {
                    if stream != id {
                        self.end = true;
                        return;
                    }
                    if block.len() + body.len() > h2::HEAD_CAP {
                        self.end = true;
                        return;
                    }
                    block.extend_from_slice(body);
                    if flags & h2::F_END_HEADERS != 0 {
                        self.head(&block);
                    } else {
                        self.continuation = Some((id, block));
                    }
                } else {
                    self.end = true;
                }
            }
            h2::T_DATA => {
                let length = body.len();
                if id != self.stream || i64::try_from(length).unwrap_or(i64::MAX) > self.recv_conn {
                    self.end = true;
                    return;
                }
                self.recv_conn -= i64::try_from(length).unwrap_or(i64::MAX);
                let data = strip_padding(flags, body, false);
                self.credit += length;
                if self.credit >= CREDIT_BATCH {
                    self.window(self.credit);
                    self.credit = 0;
                }
                self.capsules(data);
                if flags & h2::F_END != 0 {
                    self.end = true;
                }
            }
            h2::T_RST if id == self.stream => self.end = true,
            h2::T_GOAWAY => {
                let last = body.get(..4).map_or(0, |last| {
                    u32::from_be_bytes(last.try_into().expect("four bytes"))
                });
                if last & 0x7fff_ffff < self.stream {
                    self.end = true;
                }
            }
            _ => {}
        }
    }

    fn head(&mut self, block: &[u8]) {
        if block.len() > h2::HEAD_CAP {
            self.end = true;
            return;
        }
        if self.status.is_some() {
            return;
        }
        let mut status = None;
        let decoded = self
            .decoder
            .decode(block, &mut |name, value| {
                if name == b":status" {
                    status = std::str::from_utf8(value)
                        .ok()
                        .and_then(|value| value.parse().ok());
                }
            })
            .is_some();
        if decoded {
            if status.is_none_or(|code| code >= 200) {
                self.status = status;
            }
        } else {
            self.end = true;
        }
    }

    fn window(&mut self, length: usize) {
        if length == 0 {
            return;
        }
        self.recv_conn = self
            .recv_conn
            .saturating_add(i64::try_from(length).unwrap_or(i64::MAX));
        let inc = u32::try_from(length).unwrap_or(u32::MAX).to_be_bytes();
        let mut pair = [0u8; 26];
        pair[..FRAME_HEAD].copy_from_slice(&h2::frame_head(4, h2::T_WINDOW, 0, 0));
        pair[FRAME_HEAD..FRAME_HEAD + 4].copy_from_slice(&inc);
        pair[FRAME_HEAD + 4..2 * FRAME_HEAD + 4].copy_from_slice(&h2::frame_head(
            4,
            h2::T_WINDOW,
            0,
            self.stream,
        ));
        pair[2 * FRAME_HEAD + 4..].copy_from_slice(&inc);
        self.wire.send_frame(&pair);
    }

    fn capsules(&mut self, bytes: &[u8]) {
        let mut capsules = std::mem::take(&mut self.capsules);
        let mut at = 0;
        let mut answers = Vec::new();
        if capsules.is_empty() {
            let mut used = 0;
            let split: fn(&[u8]) -> Option<(usize, connectip::Capsule<'_>)> = if self.warp {
                connectip::capsule_split_bare
            } else {
                connectip::capsule_split
            };
            while let Some((n, capsule)) = split(&bytes[used..]) {
                used += n;
                if let Some(answer) = self.handle(capsule) {
                    answers.push(answer);
                }
            }
            if used < bytes.len() {
                capsules.extend_from_slice(&bytes[used..]);
            }
        } else {
            at = self.capsule_at;
            capsules.extend_from_slice(bytes);
            let split: fn(&[u8]) -> Option<(usize, connectip::Capsule<'_>)> = if self.warp {
                connectip::capsule_split_bare
            } else {
                connectip::capsule_split
            };
            while let Some((n, capsule)) = split(&capsules[at..]) {
                at += n;
                if let Some(answer) = self.handle(capsule) {
                    answers.push(answer);
                }
            }
            if at > 0 {
                capsules.drain(..at);
                at = 0;
            }
        }
        self.capsules = capsules;
        self.capsule_at = at;
        if self.capsules.len() > FRAME_CAP {
            self.end = true;
        }
        for answer in answers {
            self.capsule(&answer);
        }
    }

    /// Apply one capsule, holding a pre-stack datagram within the early-buffer caps.
    fn handle(&mut self, capsule: connectip::Capsule<'_>) -> Option<Vec<u8>> {
        match capsule {
            connectip::Capsule::AddressAssign(body) => {
                if self.addresses.is_empty() {
                    let mut assigned = Vec::new();
                    if connectip::address_assign(body, &mut assigned).is_some() {
                        self.addresses.extend(assigned.iter().filter_map(|grant| {
                            (!grant.refused())
                                .then(|| masque::address_of(grant))
                                .flatten()
                        }));
                    }
                } else if let Some(address) = withdrawn(body, &self.addresses) {
                    eprintln!("masque: the proxy withdrew {address}");
                    self.end = true;
                }
                None
            }
            connectip::Capsule::Datagram(packet) => {
                if let (Some(to_stack), Some(routes)) = (&self.to_stack, &self.routes) {
                    deliver(to_stack, routes, packet);
                } else if self.packets.len() >= masque::EARLY_PACKETS
                    || self.early_bytes.saturating_add(packet.len()) > masque::EARLY_BYTES
                {
                    self.end = true;
                } else {
                    self.early_bytes += packet.len();
                    self.packets.push(bytes::Bytes::copy_from_slice(packet));
                }
                None
            }
            connectip::Capsule::AddressRequest(body) => {
                let granted = masque::respond(body, &self.addresses);
                if granted.is_empty() {
                    return None;
                }
                let mut out = Vec::new();
                connectip::address_assign_encode(&granted, &mut out);
                Some(out)
            }
            _ => None,
        }
    }

    /// Sends a built DATA frame within peer credit in one write, or queues its body up to the cap.
    fn send(&mut self, frame: &[u8]) {
        if self.end || self.wire.closed {
            return;
        }
        let body = &frame[FRAME_HEAD..];
        let length = i64::try_from(body.len()).unwrap_or(i64::MAX);
        if self.queued.is_empty() && length <= self.send_window.min(self.connection_window) {
            if self.wire.send_frame(frame) {
                self.send_window -= length;
                self.connection_window -= length;
            }
            return;
        }
        self.capsule(body);
    }

    /// Sends a control capsule within peer credit or queues it up to the cap; terminated sessions accept nothing.
    fn capsule(&mut self, capsule: &[u8]) {
        if self.end || self.wire.closed {
            return;
        }
        let length = i64::try_from(capsule.len()).unwrap_or(i64::MAX);
        if self.queued.is_empty()
            && capsule.len() <= MAX_FRAME_BODY
            && length <= self.send_window.min(self.connection_window)
        {
            if self.wire.send(h2::T_DATA, 0, self.stream, capsule) {
                self.send_window -= length;
                self.connection_window -= length;
            }
        } else if self.queued.len() < QUEUED_CAP {
            self.queued.push_back(capsule.to_vec());
        } else {
            self.end = true;
        }
    }

    /// Drains queued capsule bytes within peer credit while preserving a partial front capsule.
    fn flush(&mut self) {
        if self.end || self.wire.closed {
            return;
        }
        let mut frame = std::mem::take(&mut self.frame);
        while let Some(answer) = self.queued.pop_front() {
            let start = self.queued_at;
            let room = self.send_window.min(self.connection_window);
            if room <= 0 {
                self.queued.push_front(answer);
                self.frame = frame;
                return;
            }
            let take = (answer.len() - start)
                .min(usize::try_from(room).unwrap_or(usize::MAX))
                .min(MAX_FRAME_BODY);
            // A queued body leaves in one write: its head and the credited slice share a frame.
            frame.clear();
            frame.resize(FRAME_HEAD, 0);
            frame.extend_from_slice(&answer[start..start + take]);
            frame[..FRAME_HEAD].copy_from_slice(&h2::frame_head(take, h2::T_DATA, 0, self.stream));
            if !self.wire.send_frame(&frame) {
                self.frame = frame;
                return;
            }
            self.send_window -= i64::try_from(take).unwrap_or(i64::MAX);
            self.connection_window -= i64::try_from(take).unwrap_or(i64::MAX);
            self.queued_at = start + take;
            if self.queued_at < answer.len() {
                self.queued.push_front(answer);
            } else {
                self.queued_at = 0;
            }
        }
        self.frame = frame;
    }
}

struct Session {
    shared: Arc<Shared>,
    spec: Arc<ServerSpec>,
    stop: Option<Arc<AtomicBool>>,
    decoder: Decoder,
    capsules: Vec<u8>,
    capsule_at: usize,
    frame: Vec<u8>,
    request: Option<u32>,
    last_stream: u32,
    continuation: Option<(u32, Vec<u8>, u8, bool)>,
    outgoing: Option<Receiver<Vec<u8>>>,
    queued: VecDeque<Vec<u8>>,
    queued_at: usize,
    send_window: i64,
    connection_window: i64,
    peer_window: i64,
    recv_conn: i64,
    recv_stream: i64,
    granted: Option<Granted>,
    addrs: Vec<IpAddr>,
    udp: Option<masque::UdpLane>,
    warp: bool,
    half_closed: bool,
    udp_quiet: Option<Instant>,
    teardown: Option<Instant>,
    end: bool,
    wake: Option<Arc<Wake>>,
}

impl Session {
    fn new(shared: Arc<Shared>, spec: Arc<ServerSpec>, stop: Option<Arc<AtomicBool>>) -> Self {
        Self {
            shared,
            spec,
            stop,
            decoder: Decoder::default(),
            capsules: Vec::new(),
            capsule_at: 0,
            frame: Vec::new(),
            request: None,
            last_stream: 0,
            continuation: None,
            outgoing: None,
            queued: VecDeque::new(),
            queued_at: 0,
            send_window: DEFAULT_WINDOW,
            connection_window: DEFAULT_WINDOW,
            peer_window: DEFAULT_WINDOW,
            recv_conn: i64::from(h2::WINDOW),
            recv_stream: i64::from(h2::WINDOW),
            granted: None,
            addrs: Vec::new(),
            udp: None,
            warp: false,
            half_closed: false,
            udp_quiet: None,
            teardown: None,
            end: false,
            wake: None,
        }
    }

    fn with_wake(mut self, wake: Option<Arc<Wake>>) -> Self {
        self.wake = wake;
        self
    }

    /// A trailer block ends the request body; decoding it keeps the HPACK table the next field block reads.
    fn trailers(&mut self, block: &[u8]) {
        if block.len() > h2::HEAD_CAP {
            self.end = true;
            return;
        }
        if self.decoder.decode(block, &mut |_, _| {}).is_none() {
            self.end = true;
        }
    }

    /// The request half is done: no new packets, so a datagram lane starts (or restarts) its quiet interval now.
    fn half_close(&mut self) {
        self.half_closed = true;
        if self.warp || self.udp.is_some() {
            self.udp_quiet = Some(Instant::now());
        }
        self.teardown = Some(Instant::now() + UDP_DRAIN);
    }

    /// Serve one connection from the handshake clock onward.
    fn run(&mut self, wire: &mut Wire) {
        self.run_until(
            wire,
            wire.deadline
                .at()
                .unwrap_or_else(|| Instant::now() + HANDSHAKE),
        );
    }

    /// Serve buffered frames until the wire closes or the deadline passes before a request.
    fn run_until(&mut self, wire: &mut Wire, deadline: Instant) {
        let mut settings = Vec::new();
        settings.extend_from_slice(&h2::S_MAX_CONCURRENT.to_be_bytes());
        settings.extend_from_slice(&1u32.to_be_bytes());
        settings.extend_from_slice(&SETTINGS_ENABLE_CONNECT.to_be_bytes());
        settings.extend_from_slice(&1u32.to_be_bytes());
        settings.extend_from_slice(&h2::S_WINDOW.to_be_bytes());
        settings.extend_from_slice(&h2::WINDOW.to_be_bytes());
        wire.send(h2::T_SETTINGS, 0, 0, &settings);
        let raised = h2::WINDOW - u32::try_from(DEFAULT_WINDOW).expect("a positive window");
        wire.send(h2::T_WINDOW, 0, 0, &raised.to_be_bytes());
        while !wire.closed && !self.end {
            if self
                .stop
                .as_ref()
                .is_some_and(|stop| stop.load(Ordering::Relaxed))
            {
                self.end = true;
                break;
            }
            let mut pending = std::mem::take(&mut wire.pending);
            let mut at = wire.at;
            loop {
                match frame_at(&pending, at) {
                    Ok(Some(frame)) => {
                        if self.request.is_none() && Instant::now() >= deadline {
                            self.end = true;
                            break;
                        }
                        self.on(
                            wire,
                            frame.kind,
                            frame.flags,
                            frame.id,
                            &pending[frame.start..frame.end],
                        );
                        at = frame.end;
                        if self.end || wire.closed {
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(()) => {
                        wire.closed = true;
                        break;
                    }
                }
            }
            if at == pending.len() {
                pending.clear();
                at = 0;
            } else if at >= READ_ROOM {
                pending.drain(..at);
                wire.init = wire.init.saturating_sub(at);
                at = 0;
            }
            wire.at = at;
            wire.pending = pending;
            if self.request.is_none() && Instant::now() >= deadline {
                self.end = true;
                break;
            }
            self.flush(wire);
            if wire.closed || self.end {
                break;
            }
            if !wire.fill() {
                break;
            }
        }
    }

    fn on(&mut self, wire: &mut Wire, kind: u8, flags: u8, id: u32, body: &[u8]) {
        if let Some((stream, _, _, _)) = &self.continuation
            && (kind != h2::T_CONT || id != *stream)
        {
            self.protocol_error(wire);
            return;
        }
        match kind {
            h2::T_SETTINGS if flags & h2::F_ACK == 0 => {
                if id != 0
                    || apply_settings_window(body, &mut self.send_window, &mut self.peer_window)
                        .is_err()
                {
                    self.protocol_error(wire);
                    return;
                }
                wire.send(h2::T_SETTINGS, h2::F_ACK, 0, &[]);
            }
            h2::T_WINDOW if body.len() == 4 => {
                let increment =
                    u32::from_be_bytes(body.try_into().expect("four bytes")) & 0x7fff_ffff;
                if id == 0 {
                    window_add(&mut self.connection_window, i64::from(increment));
                } else if Some(id) == self.request {
                    window_add(&mut self.send_window, i64::from(increment));
                }
            }
            h2::T_PING => {
                if body.len() != 8 || id != 0 {
                    self.protocol_error(wire);
                    return;
                }
                if flags & h2::F_ACK == 0 {
                    wire.send(h2::T_PING, h2::F_ACK, 0, body);
                }
            }
            h2::T_HEADERS => self.headers(wire, flags, id, body),
            h2::T_CONT => {
                if let Some((stream, mut block, head_flags, trailers)) = self.continuation.take() {
                    if stream != id {
                        self.end = true;
                        return;
                    }
                    if block.len() + body.len() > h2::HEAD_CAP {
                        self.end = true;
                        return;
                    }
                    block.extend_from_slice(body);
                    if flags & h2::F_END_HEADERS != 0 {
                        if trailers {
                            self.trailers(&block);
                        } else {
                            self.request(wire, id, &block);
                        }
                        if Some(stream) == self.request && head_flags & h2::F_END != 0 {
                            self.half_close();
                        }
                    } else {
                        self.continuation = Some((id, block, head_flags, trailers));
                    }
                } else {
                    self.end = true;
                }
            }
            h2::T_DATA => self.on_data(wire, flags, id, body),
            h2::T_RST if Some(id) == self.request => self.end = true,
            h2::T_GOAWAY => {
                let last = body.get(..4).map_or(0, |last| {
                    u32::from_be_bytes(last.try_into().expect("four bytes"))
                });
                if self.request.is_none_or(|id| last & 0x7fff_ffff < id) {
                    self.end = true;
                }
            }
            _ => {}
        }
    }

    fn on_data(&mut self, wire: &mut Wire, flags: u8, id: u32, body: &[u8]) {
        if id == 0 {
            self.protocol_error(wire);
            return;
        }
        if Some(id) != self.request {
            if let Ok(length) = u32::try_from(body.len())
                && length != 0
            {
                wire.send(h2::T_WINDOW, 0, 0, &length.to_be_bytes());
            }
            return;
        }
        let length = body.len();
        if self.half_closed {
            self.reject_data(wire, id, length);
            return;
        }
        let granted = i64::try_from(length).unwrap_or(i64::MAX);
        if granted > self.recv_conn || granted > self.recv_stream {
            self.protocol_error(wire);
            return;
        }
        self.recv_conn -= granted;
        self.recv_stream -= granted;
        let data = strip_padding(flags, body, false);
        self.window(wire, length);
        self.capsules(wire, data);
        if flags & h2::F_END != 0 {
            self.half_close();
        }
    }

    /// A field block after the request head is a trailer: decode it to keep HPACK state, and end the request when it closes.
    fn headers(&mut self, wire: &mut Wire, flags: u8, id: u32, body: &[u8]) {
        if id == 0 || id.is_multiple_of(2) {
            self.protocol_error(wire);
            return;
        }
        if self.request.is_none() && id <= self.last_stream {
            // A new stream at or below the highest seen id reuses a refused or closed one.
            self.protocol_error(wire);
            return;
        }
        self.last_stream = self.last_stream.max(id);
        if let Some(active) = self.request {
            if id != active {
                let block = strip_padding(flags, body, true);
                if flags & h2::F_END_HEADERS != 0 {
                    self.trailers(block);
                } else if block.len() > h2::HEAD_CAP {
                    self.end = true;
                } else {
                    self.continuation = Some((id, block.to_vec(), flags, true));
                }
                wire.send(h2::T_RST, 0, id, &7u32.to_be_bytes());
                return;
            }
            let block = strip_padding(flags, body, true);
            if flags & h2::F_END_HEADERS != 0 {
                self.trailers(block);
                if flags & h2::F_END != 0 {
                    self.half_close();
                }
            } else if block.len() > h2::HEAD_CAP {
                self.end = true;
            } else {
                self.continuation = Some((id, block.to_vec(), flags, true));
            }
            return;
        }
        let block = strip_padding(flags, body, true);
        if flags & h2::F_END_HEADERS != 0 {
            self.request(wire, id, block);
            if flags & h2::F_END != 0 {
                self.half_close();
            }
        } else if block.len() > h2::HEAD_CAP {
            self.end = true;
        } else {
            self.continuation = Some((id, block.to_vec(), flags, false));
        }
    }

    /// A stream's request half is already closed: account the bytes at connection scope, then reset the stream without forwarding them.
    fn reject_data(&mut self, wire: &mut Wire, id: u32, length: usize) {
        if let Ok(length) = u32::try_from(length)
            && length != 0
        {
            wire.send(h2::T_WINDOW, 0, 0, &length.to_be_bytes());
        }
        wire.send(h2::T_RST, 0, id, &5u32.to_be_bytes());
        self.end = true;
    }

    #[allow(clippy::too_many_lines)]
    fn request(&mut self, wire: &mut Wire, id: u32, block: &[u8]) {
        self.last_stream = self.last_stream.max(id);
        let mut fields = Vec::new();
        let mut expanded = 0usize;
        let mut overflow = false;
        let decoded = self
            .decoder
            .decode(block, &mut |name, value| {
                expanded = expanded.saturating_add(name.len() + value.len());
                if overflow || fields.len() >= 128 || expanded > h2::HEAD_CAP {
                    overflow = true;
                    return;
                }
                fields.push((name.to_vec(), value.to_vec()));
            })
            .is_some();
        let field = |name: &[u8]| {
            fields
                .iter()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value.as_slice())
        };
        let warp = self.spec.warp && field(b"cf-connect-proto") == Some(masque::WARP_PROTOCOL);
        let protocol = if warp {
            masque::WARP_PROTOCOL
        } else {
            field(b":protocol").unwrap_or_default()
        };
        let udp = protocol == b"connect-udp";
        let target = udp
            .then(|| field(b":path"))
            .flatten()
            .and_then(masque::udp_target);
        let path_ok = if udp {
            target.is_some()
        } else {
            field(b":path").is_some_and(|path| self.spec.path_matches(path, protocol))
        };
        let method_ok = field(b":method") == Some(b"CONNECT");
        let protocol_ok = udp || self.spec.accepts_protocol(protocol);
        let content_ok = !fields.iter().any(|(name, _)| {
            [
                b"content-length".as_slice(),
                b"content-type",
                b"transfer-encoding",
            ]
            .iter()
            .any(|known| name.eq_ignore_ascii_case(known))
        });
        if !decoded || overflow {
            self.reply(wire, id, 400, false);
            return;
        }
        // Authenticate before path/method verdicts: an unauthenticated peer gets one uniform refusal and cannot enumerate valid paths or protocols from the distinction.
        let authenticated = if udp {
            self.spec
                .udp_authenticated(field(b"proxy-authorization"), field(b"authorization"))
        } else {
            self.spec
                .request_authenticated(protocol, field(b"authorization"))
        };
        if !authenticated {
            self.reply(wire, id, if udp { 407 } else { 401 }, udp);
            return;
        }
        if !path_ok {
            self.reply(wire, id, if udp { 400 } else { 404 }, udp);
            return;
        }
        if !method_ok || !protocol_ok || !content_ok {
            self.reply(wire, id, 400, udp);
            return;
        }
        if udp {
            self.accept_udp(wire, id, target);
            return;
        }
        self.warp = warp;
        let Some(addrs) = masque::assign(&self.shared) else {
            self.reply(wire, id, 503, false);
            return;
        };
        let (sender, outgoing) = mpsc::sync_channel::<Vec<u8>>(masque::H2_INBOX);
        let queue = match &self.wake {
            Some(wake) => masque::TunnelQueue::new_woken(sender, Arc::clone(wake)),
            None => masque::TunnelQueue::new(sender, None),
        };
        let Some(granted) = masque::register(&self.shared, &addrs, &queue) else {
            masque::release(&self.shared, &addrs);
            self.reply(wire, id, 503, false);
            return;
        };
        self.addrs = addrs;
        self.granted = Some(granted);
        self.outgoing = Some(outgoing);
        self.request = Some(id);
        let block = h2::block_encode(&[(":status", "200"), ("capsule-protocol", "?1")]);
        wire.send(h2::T_HEADERS, h2::F_END_HEADERS, id, &block);
        let mut control = Vec::new();
        connectip::address_assign_encode(&masque::grants(&self.addrs, 0), &mut control);
        self.capsule(wire, &control);
        control.clear();
        connectip::route_advert_encode(&masque::routes(&self.addrs), &mut control);
        self.capsule(wire, &control);
        if !wire.closed && self.queued.is_empty() {
            wire.deadline
                .arm(Instant::now() + Duration::from_millis(crate::quic::IDLE_TIMEOUT_MS));
        }
    }

    fn accept_udp(&mut self, wire: &mut Wire, id: u32, target: Option<(String, u16)>) {
        let Some((host, port)) = target else {
            self.reply(wire, id, 400, true);
            return;
        };
        let lane = match &self.wake {
            Some(wake) => masque::UdpLane::open_woken(&host, port, wake),
            None => masque::UdpLane::open(&host, port),
        };
        let Ok(lane) = lane else {
            self.reply(wire, id, 503, true);
            return;
        };
        self.udp = Some(lane);
        self.request = Some(id);
        let block = h2::block_encode(&[(":status", "200"), ("capsule-protocol", "?1")]);
        wire.send(h2::T_HEADERS, h2::F_END_HEADERS, id, &block);
        if !wire.closed {
            wire.deadline.clear();
        }
    }

    fn reply(&mut self, wire: &mut Wire, id: u32, status: u16, proxy: bool) {
        let block = status_block(status, proxy);
        wire.send(h2::T_HEADERS, h2::F_END_HEADERS | h2::F_END, id, &block);
        self.end = true;
    }

    fn protocol_error(&mut self, wire: &mut Wire) {
        let mut goaway = [0u8; 8];
        goaway[..4].copy_from_slice(&self.last_stream.to_be_bytes());
        goaway[4..].copy_from_slice(&1u32.to_be_bytes());
        wire.send(h2::T_GOAWAY, 0, 0, &goaway);
        self.end = true;
    }

    fn window(&mut self, wire: &mut Wire, length: usize) {
        let Some(request) = self.request else {
            return;
        };
        if length == 0 {
            return;
        }
        let length = u32::try_from(length).expect("a frame fits four bytes");
        self.recv_conn = self.recv_conn.saturating_add(i64::from(length));
        self.recv_stream = self.recv_stream.saturating_add(i64::from(length));
        wire.send(h2::T_WINDOW, 0, 0, &length.to_be_bytes());
        wire.send(h2::T_WINDOW, 0, request, &length.to_be_bytes());
    }

    fn capsules(&mut self, wire: &mut Wire, bytes: &[u8]) {
        let mut capsules = std::mem::take(&mut self.capsules);
        let mut at = 0;
        let mut answers = Vec::new();
        let split: fn(&[u8]) -> Option<(usize, connectip::Capsule<'_>)> = if self.warp {
            connectip::capsule_split_bare
        } else {
            connectip::capsule_split
        };
        if capsules.is_empty() {
            let mut used = 0;
            while let Some((n, capsule)) = split(&bytes[used..]) {
                used += n;
                self.consume(capsule, &mut answers);
            }
            if used < bytes.len() {
                capsules.extend_from_slice(&bytes[used..]);
            }
        } else {
            at = self.capsule_at;
            capsules.extend_from_slice(bytes);
            while let Some((n, capsule)) = split(&capsules[at..]) {
                at += n;
                self.consume(capsule, &mut answers);
            }
            if at > 0 {
                capsules.drain(..at);
                at = 0;
            }
        }
        self.capsules = capsules;
        self.capsule_at = at;
        if self.capsules.len() > FRAME_CAP {
            self.end = true;
        }
        for answer in answers {
            self.capsule(wire, &answer);
        }
    }

    /// Apply one inbound capsule: a datagram goes to its lane, and an address request is answered.
    fn consume(&self, capsule: connectip::Capsule<'_>, answers: &mut Vec<Vec<u8>>) {
        match capsule {
            connectip::Capsule::Datagram(packet) => {
                if let Some(udp) = &self.udp {
                    udp.send(packet);
                } else {
                    masque::forward(&self.shared, &self.spec, &self.addrs, packet);
                }
            }
            connectip::Capsule::AddressRequest(body) if self.udp.is_none() => {
                let granted = masque::respond(body, &self.addrs);
                if !granted.is_empty() {
                    let mut out = Vec::new();
                    connectip::address_assign_encode(&granted, &mut out);
                    answers.push(out);
                }
            }
            _ => {}
        }
    }

    /// Sends as much of the queued capsules as the peer's credit and frame limit allow.
    fn drain_queued(&mut self, wire: &mut Wire, frame: &mut Vec<u8>) {
        while let Some(answer) = self.queued.pop_front() {
            let Some(id) = self.request else {
                self.queued.push_front(answer);
                return;
            };
            let start = self.queued_at;
            let room = self.send_window.min(self.connection_window);
            if room <= 0 {
                self.queued.push_front(answer);
                break;
            }
            let take = (answer.len() - start)
                .min(usize::try_from(room).unwrap_or(usize::MAX))
                .min(MAX_FRAME_BODY);
            // A queued body leaves in one write: its head and the credited slice share a frame.
            frame.clear();
            frame.resize(FRAME_HEAD, 0);
            frame.extend_from_slice(&answer[start..start + take]);
            frame[..FRAME_HEAD].copy_from_slice(&h2::frame_head(take, h2::T_DATA, 0, id));
            if !wire.send_frame(frame) {
                return;
            }
            let sent = i64::try_from(take).unwrap_or(i64::MAX);
            self.send_window -= sent;
            self.connection_window -= sent;
            self.queued_at = start + take;
            if self.queued_at < answer.len() {
                self.queued.push_front(answer);
            } else {
                self.queued_at = 0;
            }
        }
    }

    /// Gathers the queued packets into DATA frames, one per batch and never past the peer's frame limit.
    fn gather(&mut self, wire: &mut Wire, frame: &mut Vec<u8>) -> bool {
        let mut origin_closed = false;
        let mut pulled = 0;
        let Some(id) = self.request else {
            return false;
        };
        frame.clear();
        frame.resize(FRAME_HEAD, 0);
        let mut blocked = false;
        while pulled < PULL_CAP {
            // One slot stays free for the final partial frame, so a full queue stops the pull instead of ending the session; the origin then blocks on its channel.
            if wire.closed || self.end || self.queued.len() + 1 >= QUEUED_CAP {
                break;
            }
            let (packet, from_stack) = if let Some(udp) = &self.udp {
                match udp.try_recv() {
                    Ok(packet) => (Some(packet), false),
                    Err(std::sync::mpsc::TryRecvError::Empty) => (None, false),
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                        let _ = wire.send(h2::T_DATA, h2::F_END, id, &[]);
                        self.end = true;
                        origin_closed = true;
                        break;
                    }
                }
            } else if let Some(rx) = self.outgoing.as_ref() {
                match rx.try_recv() {
                    Ok(packet) => (Some(packet), true),
                    Err(std::sync::mpsc::TryRecvError::Empty) => (None, false),
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                        origin_closed = true;
                        (None, false)
                    }
                }
            } else {
                (None, false)
            };
            let Some(packet) = packet else {
                break;
            };
            // The stack left `DATAGRAM_PREFIX_MAX` bytes of headroom before the inner packet so the h3 worker can write the stream prefix without copying; here it is not needed, so the packet is framed from its start in the same buffer.
            let packet = if from_stack {
                packet
                    .get(connectip::DATAGRAM_PREFIX_MAX..)
                    .unwrap_or_default()
            } else {
                &packet[..]
            };
            if self.warp {
                bare_datagram(packet, frame);
            } else {
                datagram(packet, frame);
            }
            pulled += 1;
            if frame.len() - FRAME_HEAD >= BATCH_BODY {
                if !self.frame_body(wire, frame, id) {
                    blocked = true;
                    break;
                }
                frame.clear();
                frame.resize(FRAME_HEAD, 0);
            }
        }
        if !blocked && frame.len() > FRAME_HEAD {
            let _ = self.frame_body(wire, frame, id);
        }
        if pulled > 0 {
            self.udp_quiet = Some(Instant::now());
        }
        origin_closed
    }

    /// Heads a built body with its length and hands it to `send`.
    fn frame_body(&mut self, wire: &mut Wire, frame: &mut [u8], id: u32) -> bool {
        let body = frame.len() - FRAME_HEAD;
        frame[..FRAME_HEAD].copy_from_slice(&h2::frame_head(body, h2::T_DATA, 0, id));
        self.send(wire, frame)
    }

    /// Sends a built DATA frame in one write when it fits the window and the frame limit, otherwise queues its body.
    fn send(&mut self, wire: &mut Wire, frame: &[u8]) -> bool {
        if self.end || wire.closed || self.request.is_none() {
            return false;
        }
        let body = &frame[FRAME_HEAD..];
        let length = i64::try_from(body.len()).unwrap_or(i64::MAX);
        if self.queued.is_empty()
            && body.len() <= MAX_FRAME_BODY
            && length <= self.send_window.min(self.connection_window)
        {
            if wire.send_frame(frame) {
                self.send_window -= length;
                self.connection_window -= length;
                return true;
            }
            return false;
        }
        // A full reply queue parks the gather instead of closing the tunnel: the body stays in the caller's frame and the next window update resumes it.
        if self.queued.len() < QUEUED_CAP {
            self.queued.push_back(body.to_vec());
            return true;
        }
        false
    }

    /// Sends or bounds queued reply capsules only while the request and wire remain live.
    fn capsule(&mut self, wire: &mut Wire, capsule: &[u8]) {
        if self.end || wire.closed {
            return;
        }
        let Some(id) = self.request else {
            return;
        };
        let length = i64::try_from(capsule.len()).unwrap_or(i64::MAX);
        if self.queued.is_empty()
            && capsule.len() <= MAX_FRAME_BODY
            && length <= self.send_window.min(self.connection_window)
        {
            if wire.send(h2::T_DATA, 0, id, capsule) {
                self.send_window -= length;
                self.connection_window -= length;
            }
        } else if self.queued.len() < QUEUED_CAP {
            self.queued.push_back(capsule.to_vec());
        } else {
            self.end = true;
        }
    }

    /// Drains live reply capsules in order, preserving any suffix blocked by peer credit.
    fn flush(&mut self, wire: &mut Wire) {
        if self.end || wire.closed {
            return;
        }
        let mut frame = std::mem::take(&mut self.frame);
        self.drain_queued(wire, &mut frame);
        // CONNECT-IP keeps its grant and sender alive, so waiting for `outgoing` to disconnect is a wait it never reaches; both datagram modes drain on a quiet window instead.
        let drainable = self.warp || self.udp.is_some();
        if self.half_closed && drainable && self.udp_quiet.is_none() {
            self.udp_quiet = Some(Instant::now());
        }
        let origin_closed = self.gather(wire, &mut frame);
        if !self.end && !wire.closed {
            self.drain_queued(wire, &mut frame);
        }
        self.frame = frame;
        if self.half_closed
            && !self.queued.is_empty()
            && self
                .teardown
                .is_some_and(|deadline| Instant::now() >= deadline)
            && let Some(id) = self.request
        {
            wire.send(h2::T_RST, 0, id, &8u32.to_be_bytes());
            self.granted = None;
            self.outgoing = None;
            self.udp = None;
            self.end = true;
        }
        let udp_drained = self.half_closed
            && drainable
            && self
                .udp_quiet
                .is_some_and(|quiet| quiet.elapsed() >= UDP_DRAIN);
        if self.half_closed
            && (origin_closed || udp_drained)
            && self.queued.is_empty()
            && !wire.closed
            && let Some(id) = self.request
        {
            self.granted = None;
            self.outgoing = None;
            self.udp = None;
            wire.send(h2::T_DATA, h2::F_END, id, &[]);
            self.end = true;
        }
        if self.request.is_some() && !wire.closed && self.queued.is_empty() {
            wire.deadline.clear();
        }
    }
}

fn strip_padding(flags: u8, body: &[u8], headers: bool) -> &[u8] {
    if flags & h2::F_PADDED != 0 {
        let Some((&padding, rest)) = body.split_first() else {
            return body;
        };
        let rest = if headers && flags & h2::F_PRIORITY != 0 {
            rest.get(5..).unwrap_or_default()
        } else {
            rest
        };
        return rest
            .get(..rest.len().saturating_sub(usize::from(padding)))
            .unwrap_or_default();
    }
    if headers && flags & h2::F_PRIORITY != 0 {
        return body.get(5..).unwrap_or_default();
    }
    body
}

fn datagram(packet: &[u8], out: &mut Vec<u8>) {
    let mut head = [0u8; 10];
    let mut at = frames::quic_varint_into(&mut head, 0);
    at += frames::quic_varint_into(&mut head[at..], (packet.len() + 1) as u64);
    head[at] = 0;
    out.extend_from_slice(&head[..=at]);
    out.extend_from_slice(packet);
}

/// The WARP HTTP/2 body carries a bare packet with no context byte.
fn bare_datagram(packet: &[u8], out: &mut Vec<u8>) {
    let mut head = [0u8; 9];
    let mut at = frames::quic_varint_into(&mut head, 0);
    at += frames::quic_varint_into(&mut head[at..], packet.len() as u64);
    out.extend_from_slice(&head[..at]);
    out.extend_from_slice(packet);
}

fn warp_tls(tls_config: &TlsConfig, warp: Option<&masque::Warp>) -> Option<TlsConfig> {
    let warp = warp?;
    let mut config = tls_config.clone();
    config.insecure = true;
    let pin = ferrox_core::b64::encode(&Sha256::digest(warp.public_key()));
    config.spki_pins = Pins::parse([format!("sha256/{pin}")]);
    config.client_cert = Some(Arc::new(CertEntry {
        cert_chain: vec![warp.certificate().to_vec()],
        key_der: warp.key().to_vec(),
        key_kind: ServerKeyKind::Pkcs8,
        reload: None,
        ocsp: None,
    }));
    Some(config)
}

fn verify_warp(
    tls: &impl ferrox_core::tls::TlsProvider,
    insecure: bool,
    warp: Option<&masque::Warp>,
) -> Result<(), String> {
    let Some(warp) = warp else {
        return Ok(());
    };
    if insecure {
        return Ok(());
    }
    let leaf = tls
        .peer_leaf()
        .ok_or("warp: the edge sent no certificate")?;
    let spki = masque::warp_spki(leaf).ok_or("warp: the edge certificate is malformed")?;
    if spki == warp.public_key() {
        Ok(())
    } else {
        Err("warp: the edge public key does not match".to_owned())
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::UdpSocket;
    use std::sync::Mutex;

    use ferrox_core::foxy::connectip::{self, UdpDatagram};
    use ferrox_core::tls::TlsConfig;

    use super::*;
    use crate::json::Json;

    #[test]
    fn a_warp_request_names_its_protocol_in_a_header() {
        let fields = request_fields("cloudflareaccess.com:443", "/", &[], true, "https");
        assert_eq!(
            fields,
            vec![
                (":method", "CONNECT"),
                (":scheme", "https"),
                (":path", "/"),
                (":authority", "cloudflareaccess.com:443"),
                ("cf-connect-proto", "cf-connect-ip"),
                ("pq-enabled", "false"),
            ]
        );
        assert!(
            !fields
                .iter()
                .any(|(name, _)| *name == ":protocol" || *name == "capsule-protocol")
        );
    }

    #[test]
    fn a_stopped_h2_session_stops_relaying_before_its_next_read() {
        let stop = Arc::new(AtomicBool::new(true));
        let mut session = Session::new(
            masque::test_shared(),
            Arc::new(masque::test_spec()),
            Some(stop),
        );
        let mut wire = Wire {
            stream: Box::new(std::io::Cursor::new(Vec::new())),
            pending: Vec::new(),
            init: 0,
            at: 0,
            closed: false,
            deadline: Deadline::default(),
        };
        session.run(&mut wire);
        assert!(session.end, "a stopped session keeps serving");
    }

    #[test]
    fn an_rfc_request_names_its_protocol_in_a_pseudo_header() {
        let fields = request_fields("edge", "/.well-known/masque/ip/*/*/", &[], false, "https");
        assert!(fields.contains(&(":protocol", "connect-ip")));
        assert!(fields.contains(&("capsule-protocol", "?1")));
        assert!(!fields.iter().any(|(name, _)| *name == "cf-connect-proto"));
    }

    #[test]
    fn a_full_h2_slot_table_refuses_another_connection() {
        let slots = H2Slots::new(2);
        let first = slots.acquire().expect("the first slot");
        let second = slots.acquire().expect("the second slot");
        assert!(
            slots.acquire().is_none(),
            "a full table admitted another connection"
        );
        drop(first);
        assert!(
            slots.acquire().is_some(),
            "a released slot was not reusable"
        );
        drop(second);
    }

    fn bare_client() -> Client {
        Client {
            wire: Wire {
                stream: Box::new(std::io::Cursor::new(Vec::new())),
                pending: Vec::new(),
                init: 0,
                at: 0,
                closed: false,
                deadline: Deadline::default(),
            },
            decoder: Decoder::default(),
            stream: 1,
            status: None,
            continuation: None,
            send_window: DEFAULT_WINDOW,
            peer_window: DEFAULT_WINDOW,
            connection_window: DEFAULT_WINDOW,
            recv_conn: i64::from(h2::WINDOW),
            queued: std::collections::VecDeque::new(),
            queued_at: 0,
            credit: 0,
            frame: Vec::new(),
            capsules: Vec::new(),
            capsule_at: 0,
            addresses: Vec::new(),
            mtu: masque::DEFAULT_MTU,
            packets: Vec::new(),
            early_bytes: 0,
            to_stack: None,
            routes: None,
            warp: false,
            end: false,
            last_frame: Instant::now(),
            wake: None,
        }
    }

    #[test]
    fn an_accepted_stream_bounds_both_handshake_directions() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a listener");
        let address = listener.local_addr().expect("an address");
        let _client = TcpStream::connect(address).expect("a client");
        let (server, _) = listener.accept().expect("an accepted stream");
        handshake_timeouts(&server);
        assert_eq!(
            server.read_timeout().expect("a read timeout"),
            Some(HANDSHAKE)
        );
        assert_eq!(
            server.write_timeout().expect("a write timeout"),
            Some(HANDSHAKE)
        );
    }

    fn udp_packet(destination_port: u16) -> Vec<u8> {
        let mut packet = vec![0u8; 28];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&28u16.to_be_bytes());
        packet[8] = 64;
        packet[9] = 17;
        packet[12..16].copy_from_slice(&[10, 14, 0, 2]);
        packet[16..20].copy_from_slice(&[192, 0, 2, 1]);
        packet[20..22].copy_from_slice(&1234u16.to_be_bytes());
        packet[22..24].copy_from_slice(&destination_port.to_be_bytes());
        packet[24..26].copy_from_slice(&8u16.to_be_bytes());
        packet
    }

    #[test]
    fn a_frame_body_is_read_where_it_landed() {
        let body = [0x00, 0x02, 0x00, 0xde, 0xad];
        let mut pending = Vec::new();
        pending.extend_from_slice(&h2::frame_head(body.len(), h2::T_DATA, 0, 1));
        pending.extend_from_slice(&body);
        let ((), counts) = ferrox_core::alloc_count::measure(|| {
            let frame = frame_at(&pending, 0)
                .expect("a frame")
                .expect("a whole frame");
            assert_eq!((frame.kind, frame.flags, frame.id), (h2::T_DATA, 0, 1));
            assert_eq!(&pending[frame.start..frame.end], &body);
        });
        assert_eq!(
            counts.allocs, 0,
            "the frame body is read where it landed: {counts:?}"
        );
    }

    #[test]
    fn a_whole_capsule_is_read_where_it_landed() {
        let mut capsule = Vec::new();
        frames::quic_varint(&mut capsule, 0x1234);
        frames::quic_varint(&mut capsule, 0);
        let mut client = bare_client();
        let ((), counts) = ferrox_core::alloc_count::measure(|| client.capsules(&capsule));
        assert_eq!(
            counts.allocs, 0,
            "a whole capsule is parsed without staging: {counts:?}"
        );
        assert_eq!(
            client.capsules.capacity(),
            0,
            "a whole capsule is never staged"
        );
        assert_eq!(client.packets.len(), 0);
    }

    /// The count cap ends the session on the datagram after the last one held.
    #[test]
    fn a_pre_stack_datagram_flood_is_bounded() {
        let mut capsule = Vec::new();
        datagram(&udp_packet(53), &mut capsule);
        let mut client = bare_client();
        for _ in 0..masque::EARLY_PACKETS {
            client.capsules(&capsule);
        }
        assert!(!client.end, "the count cap itself is accepted");
        assert_eq!(client.packets.len(), masque::EARLY_PACKETS);
        client.capsules(&capsule);
        assert!(client.end, "the next datagram ends the session");
        assert_eq!(client.packets.len(), masque::EARLY_PACKETS);
    }

    /// The byte cap ends the session before the count cap is reached.
    #[test]
    fn a_pre_stack_datagram_byte_flood_is_bounded() {
        let packet = vec![0u8; masque::EARLY_BYTES / masque::EARLY_PACKETS + 1];
        let mut capsule = Vec::new();
        datagram(&packet, &mut capsule);
        let mut client = bare_client();
        for _ in 0..masque::EARLY_PACKETS {
            client.capsules(&capsule);
            if client.end {
                break;
            }
        }
        assert!(client.end, "the byte cap ends the session");
        assert!(client.packets.len() < masque::EARLY_PACKETS);
        assert!(client.early_bytes <= masque::EARLY_BYTES);
    }

    /// Each exhausted window independently enforces the documented 64-capsule limit, and only a control answer arriving past it ends the session.
    #[test]
    fn a_stalled_client_window_bounds_its_answers() {
        for (stream, connection) in [(0, 0), (0, DEFAULT_WINDOW), (DEFAULT_WINDOW, 0)] {
            let mut client = bare_client();
            client.send_window = stream;
            client.connection_window = connection;
            for _ in 0..64 {
                client.capsule(&[0, 2, 0, 42]);
            }
            assert_eq!(client.queued.len(), 64);
            assert!(!client.end, "the cap itself is accepted");
            for _ in 0..64 {
                client.capsule(&[0, 2, 0, 42]);
            }
            assert_eq!(client.queued.len(), 64);
            assert!(client.end, "the next capsule ends the session");
        }
    }

    #[test]
    fn a_stalled_send_window_bounds_the_queued_capsules() {
        let mut session = Session::new(masque::test_shared(), Arc::new(masque::test_spec()), None);
        session.request = Some(1);
        session.send_window = 0;
        session.connection_window = 0;
        let (sender, outgoing) = mpsc::sync_channel(masque::QUEUE);
        session.outgoing = Some(outgoing);
        for _ in 0..QUEUED_CAP {
            sender.send(udp_packet(53)).expect("a packet");
        }
        let mut wire = Wire {
            stream: Box::new(std::io::Cursor::new(Vec::new())),
            pending: Vec::new(),
            init: 0,
            at: 0,
            closed: false,
            deadline: Deadline::default(),
        };
        session.flush(&mut wire);
        assert_eq!(
            session.queued.len(),
            1,
            "a stalled window queues the burst as one frame"
        );
        let queued: usize = session.queued.iter().map(Vec::len).sum();
        assert!(
            session.queued.len() <= QUEUED_CAP && queued <= QUEUED_CAP * BATCH_BODY,
            "a stalled window keeps at most {QUEUED_CAP} frames of {BATCH_BODY} bytes"
        );
        assert!(
            session
                .outgoing
                .as_ref()
                .expect("receiver")
                .try_recv()
                .is_err(),
            "the whole burst left the channel"
        );
        assert!(
            !session.end,
            "a stalled window parks the tunnel instead of ending it"
        );
        for _ in 1..QUEUED_CAP {
            session.capsule(&mut wire, &[0, 2, 0, 42]);
        }
        assert_eq!(
            session.queued.len(),
            QUEUED_CAP,
            "the cap itself is accepted"
        );
        session.capsule(&mut wire, &[0, 2, 0, 42]);
        assert!(session.end, "the next capsule ends the session");
    }

    /// One DATA frame leaves in one write, and the server reuses one frame buffer instead of allocating per packet.
    #[test]
    fn a_data_frame_leaves_the_wire_in_one_write() {
        struct Counting(Arc<Mutex<Vec<u8>>>, Arc<AtomicUsize>);
        impl Read for Counting {
            fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
                Ok(0)
            }
        }
        impl Write for Counting {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.1.fetch_add(1, Ordering::Relaxed);
                self.0.lock().expect("a wire").extend_from_slice(buf);
                Ok(buf.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let mut session = Session::new(masque::test_shared(), Arc::new(masque::test_spec()), None);
        session.request = Some(1);
        let (sender, outgoing) = mpsc::sync_channel(masque::QUEUE);
        session.outgoing = Some(outgoing);
        sender.send(udp_packet(53)).expect("a packet");
        let out = Arc::new(Mutex::new(Vec::new()));
        let writes = Arc::new(AtomicUsize::new(0));
        let mut wire = Wire {
            stream: Box::new(Counting(Arc::clone(&out), Arc::clone(&writes))),
            pending: Vec::new(),
            init: 0,
            at: 0,
            closed: false,
            deadline: Deadline::default(),
        };
        session.flush(&mut wire);
        assert_eq!(
            writes.load(Ordering::Relaxed),
            1,
            "the head and its capsule are one write"
        );
        let bytes = out.lock().expect("a wire");
        assert_eq!(
            &bytes[..FRAME_HEAD],
            &h2::frame_head(bytes.len() - FRAME_HEAD, h2::T_DATA, 0, 1)
        );
        assert_eq!(bytes[FRAME_HEAD], 0, "the capsule leads with its type");
    }

    /// A burst leaves as one DATA frame: the peer reads one head per burst instead of one per datagram.
    #[test]
    fn a_burst_leaves_as_one_data_frame() {
        let mut session = Session::new(masque::test_shared(), Arc::new(masque::test_spec()), None);
        session.request = Some(1);
        let (sender, outgoing) = mpsc::sync_channel(masque::QUEUE);
        session.outgoing = Some(outgoing);
        let mut expected = Vec::new();
        for _ in 0..4 {
            let mut headed = vec![0u8; connectip::DATAGRAM_PREFIX_MAX];
            headed.extend_from_slice(&udp_packet(53));
            sender.send(headed).expect("a packet");
            datagram(&udp_packet(53), &mut expected);
        }
        let out = Arc::new(Mutex::new(Vec::new()));
        let writes = Arc::new(AtomicUsize::new(0));
        let mut wire = Wire {
            stream: Box::new(Recorder {
                out: Arc::clone(&out),
                writes: Arc::clone(&writes),
            }),
            pending: Vec::new(),
            init: 0,
            at: 0,
            closed: false,
            deadline: Deadline::default(),
        };
        session.flush(&mut wire);
        assert_eq!(writes.load(Ordering::Relaxed), 1, "the burst is one write");
        let bytes = out.lock().expect("a recorder");
        assert_eq!(
            &bytes[..FRAME_HEAD],
            &h2::frame_head(expected.len(), h2::T_DATA, 0, 1)
        );
        assert_eq!(
            &bytes[FRAME_HEAD..],
            expected.as_slice(),
            "one frame carries every capsule"
        );
    }

    /// A burst past a batch leaves several frames, and no body passes h2's default frame limit.
    #[test]
    fn a_burst_keeps_every_body_inside_the_frame_limit() {
        let mut session = Session::new(masque::test_shared(), Arc::new(masque::test_spec()), None);
        session.request = Some(1);
        session.send_window = 1 << 20;
        session.connection_window = 1 << 20;
        let (sender, outgoing) = mpsc::sync_channel(masque::QUEUE);
        session.outgoing = Some(outgoing);
        let packet = vec![7u8; 1400];
        let mut headed = vec![0u8; connectip::DATAGRAM_PREFIX_MAX];
        headed.extend_from_slice(&packet);
        for _ in 0..QUEUED_CAP {
            sender.send(headed.clone()).expect("a packet");
        }
        let out = Arc::new(Mutex::new(Vec::new()));
        let writes = Arc::new(AtomicUsize::new(0));
        let mut wire = Wire {
            stream: Box::new(Recorder {
                out: Arc::clone(&out),
                writes: Arc::clone(&writes),
            }),
            pending: Vec::new(),
            init: 0,
            at: 0,
            closed: false,
            deadline: Deadline::default(),
        };
        session.flush(&mut wire);
        let bytes = out.lock().expect("a recorder");
        let mut at = 0;
        let mut frames = 0;
        let mut body = Vec::new();
        while at < bytes.len() {
            let head = &bytes[at..at + FRAME_HEAD];
            let length =
                usize::from(head[0]) << 16 | usize::from(head[1]) << 8 | usize::from(head[2]);
            assert!(
                length <= MAX_FRAME_BODY,
                "a body stays inside the peer's frame limit"
            );
            body.extend_from_slice(&bytes[at + FRAME_HEAD..at + FRAME_HEAD + length]);
            at += FRAME_HEAD + length;
            frames += 1;
        }
        assert!(frames > 1, "a burst past a batch leaves a second frame");
        assert_eq!(body.len(), QUEUED_CAP * (packet.len() + 4));
        assert!(session.queued.is_empty(), "the burst left on the frames");
    }

    #[test]
    fn a_capsule_larger_than_the_window_is_sent_in_parts() {
        let mut client = bare_client();
        client.send_window = 10;
        client.connection_window = 10;
        client.capsule(&[0u8; 25]);
        assert_eq!(client.queued.len(), 1, "the capsule waits for room");
        client.flush();
        assert_eq!(client.queued_at, 10, "the first part used the window");
        assert_eq!(client.queued.len(), 1);
        client.send_window = 10;
        client.connection_window = 10;
        client.flush();
        assert_eq!(client.queued_at, 20, "the second part used the window");
        assert_eq!(client.queued.len(), 1);
        client.send_window = 10;
        client.connection_window = 10;
        client.flush();
        assert!(
            client.queued.is_empty(),
            "the last part finished the capsule"
        );
        assert_eq!(client.queued_at, 0);
    }

    #[test]
    fn connect_keeps_the_peer_initial_window() {
        let mut session = Session::new(masque::test_shared(), Arc::new(masque::test_spec()), None);
        let mut wire = Wire {
            stream: Box::new(std::io::Cursor::new(Vec::new())),
            pending: Vec::new(),
            init: 0,
            at: 0,
            closed: false,
            deadline: Deadline::default(),
        };
        let mut settings = Vec::new();
        settings.extend_from_slice(&SETTINGS_INITIAL_WINDOW.to_be_bytes());
        settings.extend_from_slice(&0u32.to_be_bytes());
        session.on(&mut wire, h2::T_SETTINGS, 0, 0, &settings);
        assert_eq!(session.send_window, 0, "the peer's window is recorded");
        let path = session.spec.path.clone();
        let block = h2::block_encode(&[
            (":method", "CONNECT"),
            (":protocol", "connect-ip"),
            (":scheme", "https"),
            (":path", &path),
            (":authority", "edge"),
            ("capsule-protocol", "?1"),
            ("authorization", "Basic YTpi"),
        ]);
        session.on(&mut wire, h2::T_HEADERS, h2::F_END_HEADERS, 1, &block);
        assert_eq!(session.send_window, 0, "CONNECT keeps the peer's window");
    }

    fn initial_window(value: u32) -> Vec<u8> {
        let mut settings = Vec::new();
        settings.extend_from_slice(&SETTINGS_INITIAL_WINDOW.to_be_bytes());
        settings.extend_from_slice(&value.to_be_bytes());
        settings
    }

    #[test]
    fn a_changed_initial_window_keeps_the_client_credit() {
        let mut client = bare_client();
        client.on(h2::T_SETTINGS, 0, 0, &initial_window(100));
        client.on(h2::T_WINDOW, 0, 1, &1_000u32.to_be_bytes());
        assert_eq!(client.send_window, 1_100, "the update grants credit");
        client.on(h2::T_SETTINGS, 0, 0, &initial_window(50));
        assert_eq!(
            client.send_window, 1_050,
            "the new initial value moves the window by its difference"
        );
    }

    #[test]
    fn a_download_credits_a_batch_of_frames_in_one_write() {
        let out = Arc::new(Mutex::new(Vec::new()));
        let writes = Arc::new(AtomicUsize::new(0));
        let mut client = bare_client();
        client.wire.stream = Box::new(Recorder {
            out: Arc::clone(&out),
            writes: Arc::clone(&writes),
        });
        let stream = client.stream;
        let frame = vec![0u8; 16 * 1024];
        for _ in 0..4 {
            client.on(h2::T_DATA, 0, stream, &frame);
        }
        assert_eq!(
            writes.load(Ordering::Relaxed),
            1,
            "the pair leaves in one write, not two"
        );
        let written = out.lock().expect("a recorder");
        assert_eq!(
            written.len(),
            26,
            "one pair of WINDOW_UPDATE frames per 64 KiB"
        );
        assert_eq!(&written[..9], &[0, 0, 4, h2::T_WINDOW, 0, 0, 0, 0, 0]);
        assert_eq!(&written[9..13], &(64 * 1024u32).to_be_bytes());
        assert_eq!(&written[13..22], &[0, 0, 4, h2::T_WINDOW, 0, 0, 0, 0, 1]);
        assert_eq!(&written[22..], &(64 * 1024u32).to_be_bytes());
    }

    #[test]
    fn a_changed_initial_window_keeps_the_server_credit() {
        let mut session = Session::new(masque::test_shared(), Arc::new(masque::test_spec()), None);
        let mut wire = Wire {
            stream: Box::new(std::io::Cursor::new(Vec::new())),
            pending: Vec::new(),
            init: 0,
            at: 0,
            closed: false,
            deadline: Deadline::default(),
        };
        session.request = Some(1);
        session.on(&mut wire, h2::T_SETTINGS, 0, 0, &initial_window(100));
        session.on(&mut wire, h2::T_WINDOW, 0, 1, &1_000u32.to_be_bytes());
        assert_eq!(session.send_window, 1_100, "the update grants credit");
        session.on(&mut wire, h2::T_WINDOW, 0, 0, &1_000u32.to_be_bytes());
        assert_eq!(
            session.connection_window,
            DEFAULT_WINDOW + 1_000,
            "the connection credit is separate"
        );
        session.on(&mut wire, h2::T_SETTINGS, 0, 0, &initial_window(50));
        assert_eq!(
            session.send_window, 1_050,
            "the new initial value moves the window by its difference"
        );
    }

    struct Quiet {
        reads: usize,
    }

    impl Read for Quiet {
        fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
            if self.reads == 0 {
                return Ok(0);
            }
            self.reads -= 1;
            Err(std::io::Error::from(std::io::ErrorKind::TimedOut))
        }
    }

    impl Write for Quiet {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_deadline_stream_writes_every_vectored_piece() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a listener");
        let address = listener.local_addr().expect("an address");
        let peer = std::thread::spawn(move || {
            let mut stream = TcpStream::connect(address).expect("connects");
            let mut seen = [0u8; 6];
            stream.read_exact(&mut seen).expect("reads every piece");
            assert_eq!(&seen, b"abcdef", "the peer sees every vector piece");
        });
        let (stream, _) = listener.accept().expect("accepts");
        let mut stream = DeadlineStream::new(stream.into(), Deadline::default());
        let pieces = [
            std::io::IoSlice::new(b"ab"),
            std::io::IoSlice::new(b"cd"),
            std::io::IoSlice::new(b"ef"),
        ];
        assert_eq!(
            stream.write_vectored(&pieces).expect("writes"),
            6,
            "a vectored write hands every piece to the socket"
        );
        peer.join().expect("joins");
    }

    #[test]
    fn a_landed_read_arms_the_tail_and_a_timeout_restores_the_idle_wait() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a listener");
        let address = listener.local_addr().expect("an address");
        let peer = std::thread::spawn(move || {
            let mut stream = TcpStream::connect(address).expect("connects");
            stream.write_all(&[7; 4]).expect("writes");
            std::thread::sleep(Duration::from_millis(500));
        });
        let (stream, _) = listener.accept().expect("accepts");
        let mut stream = DeadlineStream::new(stream.into(), Deadline::default());
        stream.set_read_timeout(Some(READ_WAIT));
        let mut burst = [0u8; 4];
        assert_eq!(stream.read(&mut burst).expect("the burst"), 4);
        let mut idle = [0u8; 4];
        assert!(
            stream.read(&mut idle).is_err(),
            "the burst's tail timed out"
        );
        assert_eq!(stream.armed(), READ_TAIL, "a burst parks on the tail");
        assert!(stream.read(&mut idle).is_err(), "the idle read timed out");
        assert_eq!(
            stream.armed(),
            READ_WAIT,
            "a timeout restores the idle wait"
        );
        let _ = peer.join();
    }

    /// The server's downlink is written, not read, so a write burst must arm the tail too: a quiet peer must not put the egress back on the idle wait.
    #[test]
    fn a_write_burst_arms_the_tail_so_egress_keeps_draining() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a listener");
        let address = listener.local_addr().expect("an address");
        let peer = std::thread::spawn(move || {
            let stream = TcpStream::connect(address).expect("connects");
            std::thread::sleep(Duration::from_millis(500));
            drop(stream);
        });
        let (stream, _) = listener.accept().expect("accepts");
        let mut stream = DeadlineStream::new(stream.into(), Deadline::default());
        stream.set_read_timeout(Some(READ_WAIT));
        stream.write_all(&[7; 4]).expect("the burst");
        let mut idle = [0u8; 4];
        assert!(
            stream.read(&mut idle).is_err(),
            "the burst's tail timed out"
        );
        assert_eq!(stream.armed(), READ_TAIL, "a write burst parks on the tail");
        assert!(stream.read(&mut idle).is_err(), "the idle read timed out");
        assert_eq!(
            stream.armed(),
            READ_WAIT,
            "a timeout restores the idle wait"
        );
        let _ = peer.join();
    }

    #[test]
    fn an_expired_handshake_deadline_stops_a_trickled_read() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a listener");
        let address = listener.local_addr().expect("an address");
        let peer = std::thread::spawn(move || {
            let mut stream = TcpStream::connect(address).expect("connects");
            for _ in 0..20 {
                if stream.write_all(&[0]).is_err() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(1));
            }
        });
        let (stream, _) = listener.accept().expect("accepts");
        let deadline = Deadline::default();
        deadline.arm(Instant::now());
        let mut stream = DeadlineStream::new(stream.into(), deadline);
        let start = Instant::now();
        let mut error = None;
        let mut byte = [0u8; 1];
        while start.elapsed() < Duration::from_millis(500) {
            match stream.read(&mut byte) {
                Ok(0) => break,
                Ok(_) => {}
                Err(reason) => {
                    error = Some(reason);
                    break;
                }
            }
        }
        let _ = peer.join();
        assert!(
            error.is_some_and(|reason| reason.kind() == std::io::ErrorKind::TimedOut),
            "the read outlived its absolute deadline"
        );
    }

    struct Behind {
        reads: Arc<AtomicUsize>,
        left: usize,
    }

    impl Read for Behind {
        fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
            self.reads.fetch_add(1, Ordering::Relaxed);
            if self.left > 0 {
                self.left -= 1;
                return Ok(1);
            }
            std::thread::sleep(Duration::from_millis(1));
            Err(std::io::Error::from(std::io::ErrorKind::TimedOut))
        }
    }

    impl Write for Behind {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_finished_wire_reads_what_the_peer_sent_behind_the_reply() {
        let reads = Arc::new(AtomicUsize::new(0));
        let mut wire = Wire {
            stream: Box::new(Behind {
                reads: Arc::clone(&reads),
                left: 2,
            }),
            pending: Vec::new(),
            init: 0,
            at: 0,
            closed: false,
            deadline: Deadline::default(),
        };
        wire.quiet_until(Instant::now() + Duration::from_millis(25));
        let read = reads.load(Ordering::Relaxed);
        assert!(
            read > 2,
            "a byte behind the reply does not end the drain: {read} reads"
        );
    }

    #[test]
    fn a_quiet_wire_puts_the_drain_under_the_shared_clock() {
        let mut wire = Wire {
            stream: Box::new(Behind {
                reads: Arc::new(AtomicUsize::new(0)),
                left: 0,
            }),
            pending: Vec::new(),
            init: 0,
            at: 0,
            closed: false,
            deadline: Deadline::default(),
        };
        let until = Instant::now() + std::time::Duration::from_millis(25);
        wire.quiet_until(until);
        let left = wire.deadline.remaining().expect("the drain clock is armed");
        assert!(
            left <= std::time::Duration::from_millis(25),
            "the TLS reads behind the drain are not bounded: {left:?}"
        );
    }

    #[test]
    fn a_timeout_after_the_deadline_closes_the_wire() {
        let deadline = Deadline::default();
        deadline.arm(Instant::now());
        let mut wire = Wire {
            stream: Box::new(Quiet { reads: 1_000 }),
            pending: Vec::new(),
            init: 0,
            at: 0,
            closed: false,
            deadline,
        };
        assert!(!wire.fill(), "an expired deadline ends the read");
        assert!(wire.closed, "the wire is closed, not retried as idle");
    }

    #[test]
    fn a_silent_peer_is_ended_after_the_handshake() {
        let mut session = Session::new(masque::test_shared(), Arc::new(masque::test_spec()), None);
        let mut wire = Wire {
            stream: Box::new(Quiet { reads: 1_000 }),
            pending: Vec::new(),
            init: 0,
            at: 0,
            closed: false,
            deadline: Deadline::default(),
        };
        let deadline = Instant::now()
            .checked_sub(Duration::from_millis(1))
            .expect("a past deadline");
        session.run_until(&mut wire, deadline);
        assert!(session.end, "a silent peer is ended at the deadline");
    }

    #[test]
    fn a_continuation_block_cannot_grow_past_the_head_cap() {
        let mut session = Session::new(masque::test_shared(), Arc::new(masque::test_spec()), None);
        let mut wire = Wire {
            stream: Box::new(std::io::Cursor::new(Vec::new())),
            pending: Vec::new(),
            init: 0,
            at: 0,
            closed: false,
            deadline: Deadline::default(),
        };
        let half = vec![0u8; h2::HEAD_CAP / 2 + 1];
        session.on(&mut wire, h2::T_HEADERS, 0, 1, &half);
        assert!(session.continuation.is_some(), "the header block is open");
        session.on(&mut wire, h2::T_CONT, 0, 1, &half);
        assert!(session.end, "the accumulated block is capped");
    }

    #[test]
    fn an_informational_head_waits_for_the_final_response() {
        let mut client = bare_client();
        client.head(&h2::block_encode(&[(":status", "103")]));
        assert_eq!(client.status, None, "103 is not the CONNECT answer");
        client.head(&h2::block_encode(&[(":status", "200")]));
        assert_eq!(client.status, Some(200), "200 is the CONNECT answer");
    }

    #[test]
    fn a_large_header_block_is_split_across_continuations() {
        let out = Arc::new(Mutex::new(Vec::new()));
        let mut wire = bare_client().wire;
        wire.stream = Box::new(Recorder {
            out: Arc::clone(&out),
            writes: Arc::new(AtomicUsize::new(0)),
        });
        let block = vec![0x5a; MAX_FRAME_BODY + 1];
        assert!(wire.send_headers(1, &block));
        let written = out.lock().expect("the recorded frames");
        let first = frame_at(&written, 0)
            .expect("a frame")
            .expect("the first frame");
        assert_eq!((first.kind, first.flags, first.id), (h2::T_HEADERS, 0, 1));
        assert_eq!(&written[first.start..first.end], &block[..MAX_FRAME_BODY]);
        let second = frame_at(&written, first.end)
            .expect("a frame")
            .expect("the continuation");
        assert_eq!(
            (second.kind, second.flags, second.id),
            (h2::T_CONT, h2::F_END_HEADERS, 1)
        );
        assert_eq!(&written[second.start..second.end], &block[MAX_FRAME_BODY..]);
    }

    #[test]
    fn an_intervening_frame_refuses_an_open_field_block() {
        let out = Arc::new(Mutex::new(Vec::new()));
        let mut session = Session::new(masque::test_shared(), Arc::new(masque::test_spec()), None);
        session.continuation = Some((1, Vec::new(), 0, false));
        let mut wire = Wire {
            stream: Box::new(Recorder {
                out: Arc::clone(&out),
                writes: Arc::new(AtomicUsize::new(0)),
            }),
            pending: Vec::new(),
            init: 0,
            at: 0,
            closed: false,
            deadline: Deadline::default(),
        };
        session.on(&mut wire, h2::T_PING, 0, 0, &[0u8; 8]);
        assert!(session.end, "a PING cannot interrupt a field block");
        let written = out.lock().expect("the recorded frames");
        let refusal = frame_at(&written, 0)
            .expect("a frame")
            .expect("the refusal");
        assert_eq!(refusal.kind, h2::T_GOAWAY);
    }

    #[test]
    fn a_client_refuses_an_intervening_frame_in_a_field_block() {
        let mut client = bare_client();
        client.continuation = Some((1, Vec::new()));
        client.on(h2::T_PING, 0, 0, &[0u8; 8]);
        assert!(client.end, "only CONTINUATION may follow HEADERS");
    }

    #[test]
    fn continuation_padding_is_not_stripped() {
        let mut session = Session::new(masque::test_shared(), Arc::new(masque::test_spec()), None);
        session.continuation = Some((1, vec![0xaa], 0, false));
        let mut wire = Wire {
            stream: Box::new(std::io::Cursor::new(Vec::new())),
            pending: Vec::new(),
            init: 0,
            at: 0,
            closed: false,
            deadline: Deadline::default(),
        };
        session.on(&mut wire, h2::T_CONT, h2::F_PADDED, 1, &[5, 0xbb, 0xcc]);
        let (_, block, _, _) = session.continuation.expect("the block stays open");
        assert_eq!(block, vec![0xaa, 5, 0xbb, 0xcc]);
    }

    #[test]
    fn a_graceful_goaway_keeps_the_active_stream() {
        let mut client = bare_client();
        let mut body = [0u8; 8];
        body[..4].copy_from_slice(&1u32.to_be_bytes());
        client.on(h2::T_GOAWAY, 0, 0, &body);
        assert!(!client.end, "last stream 1 still covers stream 1");
        body[..4].copy_from_slice(&0u32.to_be_bytes());
        client.on(h2::T_GOAWAY, 0, 0, &body);
        assert!(client.end, "last stream 0 excludes stream 1");
    }

    #[test]
    fn a_blocked_half_close_resets_at_the_teardown_deadline() {
        let out = Arc::new(Mutex::new(Vec::new()));
        let mut session = Session::new(masque::test_shared(), Arc::new(masque::test_spec()), None);
        session.request = Some(1);
        session.half_closed = true;
        session.teardown = Some(Instant::now());
        session.send_window = 0;
        session.connection_window = 0;
        session.queued.push_back(vec![1, 2, 3]);
        let mut wire = Wire {
            stream: Box::new(Recorder {
                out: Arc::clone(&out),
                writes: Arc::new(AtomicUsize::new(0)),
            }),
            pending: Vec::new(),
            init: 0,
            at: 0,
            closed: false,
            deadline: Deadline::default(),
        };
        session.flush(&mut wire);
        assert!(session.end, "a blocked queue cannot hold the lane forever");
        let written = out.lock().expect("the recorded frames");
        let reset = frame_at(&written, 0).expect("a frame").expect("the reset");
        assert_eq!(reset.kind, h2::T_RST);
    }

    #[test]
    fn headers_on_stream_zero_refuse_the_connection() {
        let out = Arc::new(Mutex::new(Vec::new()));
        let writes = Arc::new(AtomicUsize::new(0));
        let mut session = Session::new(masque::test_shared(), Arc::new(masque::test_spec()), None);
        let mut wire = Wire {
            stream: Box::new(Recorder {
                out: Arc::clone(&out),
                writes,
            }),
            pending: Vec::new(),
            init: 0,
            at: 0,
            closed: false,
            deadline: Deadline::default(),
        };
        let block = h2::block_encode(&[(":method", "CONNECT")]);
        session.on(&mut wire, h2::T_HEADERS, h2::F_END_HEADERS, 0, &block);
        assert!(session.end, "stream zero is a connection error");
        assert!(session.request.is_none(), "no request was accepted");
        let written = out.lock().expect("the recorded frames");
        assert_eq!(written[3], h2::T_GOAWAY, "the refusal is a GOAWAY");
        assert_eq!(
            u32::from_be_bytes(written[13..17].try_into().expect("the error code")),
            1,
            "PROTOCOL_ERROR"
        );
    }

    #[test]
    fn headers_on_an_even_stream_refuse_the_connection() {
        let out = Arc::new(Mutex::new(Vec::new()));
        let writes = Arc::new(AtomicUsize::new(0));
        let mut session = Session::new(masque::test_shared(), Arc::new(masque::test_spec()), None);
        let mut wire = Wire {
            stream: Box::new(Recorder {
                out: Arc::clone(&out),
                writes,
            }),
            pending: Vec::new(),
            init: 0,
            at: 0,
            closed: false,
            deadline: Deadline::default(),
        };
        let path = session.spec.path.clone();
        let block = h2::block_encode(&[
            (":method", "CONNECT"),
            (":protocol", "connect-ip"),
            (":scheme", "https"),
            (":path", &path),
            (":authority", "edge"),
            ("capsule-protocol", "?1"),
            ("authorization", "Basic YTpi"),
        ]);
        session.on(&mut wire, h2::T_HEADERS, h2::F_END_HEADERS, 2, &block);
        assert!(session.end, "an even stream id is a connection error");
        assert!(session.request.is_none(), "no request was accepted");
        let written = out.lock().expect("the recorded frames");
        assert_eq!(written[3], h2::T_GOAWAY, "the refusal is a GOAWAY");
    }

    /// An unauthenticated request gets the uniform auth refusal whatever its path: the 404/400 verdicts are reserved for authenticated requests, so the path/protocol space cannot be enumerated pre-auth.
    #[test]
    fn an_unauthenticated_bad_path_gets_the_auth_refusal_not_the_path_verdict() {
        fn status_for(block: &[(&str, &str)]) -> u16 {
            let out = Arc::new(Mutex::new(Vec::new()));
            let writes = Arc::new(AtomicUsize::new(0));
            let mut session =
                Session::new(masque::test_shared(), Arc::new(masque::test_spec()), None);
            let mut wire = Wire {
                stream: Box::new(Recorder {
                    out: Arc::clone(&out),
                    writes,
                }),
                pending: Vec::new(),
                init: 0,
                at: 0,
                closed: false,
                deadline: Deadline::default(),
            };
            let encoded = h2::block_encode(block);
            session.on(&mut wire, h2::T_HEADERS, h2::F_END_HEADERS, 1, &encoded);
            let written = out.lock().expect("the recorded frames");
            // Decode the first HEADERS frame's fields with a fresh decoder to read its :status.
            let mut decoder = h2::Decoder::default();
            let mut status = 0u16;
            let mut at = 0usize;
            while at + 9 <= written.len() {
                let len = usize::from(written[at]) << 16
                    | usize::from(written[at + 1]) << 8
                    | usize::from(written[at + 2]);
                let body = &written[at + 9..(at + 9 + len).min(written.len())];
                if written[at + 3] == h2::T_HEADERS {
                    let mut status_found = 0u16;
                    let mut fields = |name: &[u8], value: &[u8]| {
                        if name == b":status" {
                            status_found = std::str::from_utf8(value)
                                .ok()
                                .and_then(|v| v.parse().ok())
                                .unwrap_or(0);
                        }
                    };
                    let _ = decoder.decode(body, &mut fields);
                    status = status_found;
                    break;
                }
                at += 9 + len;
            }
            status
        }
        let unauthenticated = status_for(&[
            (":method", "CONNECT"),
            (":protocol", "connect-ip"),
            (":scheme", "https"),
            (":path", "/wrong"),
            (":authority", "edge"),
            ("capsule-protocol", "?1"),
        ]);
        assert_eq!(unauthenticated, 401, "no credentials: uniform auth refusal");
        let authenticated = status_for(&[
            (":method", "CONNECT"),
            (":protocol", "connect-ip"),
            (":scheme", "https"),
            (":path", "/wrong"),
            (":authority", "edge"),
            ("capsule-protocol", "?1"),
            ("authorization", "Basic YTpi"),
        ]);
        assert_eq!(
            authenticated, 404,
            "authenticated bad path keeps its verdict"
        );
    }

    /// RFC 9297 §3.4: the Capsule-Protocol field is optional and a non-Boolean, repeated or unknown-parameter value is ignored rather than refused.
    #[test]
    fn a_connect_udp_request_does_not_require_capsule_protocol() {
        for extra in [
            None,
            Some(("capsule-protocol", "?0")),
            Some(("capsule-protocol", "?1")),
            Some(("capsule-protocol", "true")),
            Some(("capsule-protocol", "?1; extension=1")),
        ] {
            let out = Arc::new(Mutex::new(Vec::new()));
            let writes = Arc::new(AtomicUsize::new(0));
            let mut session =
                Session::new(masque::test_shared(), Arc::new(masque::test_spec()), None);
            let mut wire = Wire {
                stream: Box::new(Recorder {
                    out: Arc::clone(&out),
                    writes,
                }),
                pending: Vec::new(),
                init: 0,
                at: 0,
                closed: false,
                deadline: Deadline::default(),
            };
            let mut fields = vec![
                (":method", "CONNECT"),
                (":protocol", "connect-udp"),
                (":scheme", "https"),
                (":path", "/.well-known/masque/udp/127.0.0.1/9/"),
                (":authority", "edge"),
                ("proxy-authorization", "Bearer b"),
            ];
            if let Some(field) = extra {
                fields.push(field);
            }
            let block = h2::block_encode(&fields);
            session.on(&mut wire, h2::T_HEADERS, h2::F_END_HEADERS, 1, &block);
            let written = out.lock().expect("the recorded frames");
            let mut decoder = h2::Decoder::default();
            let mut status = 0u16;
            let mut at = 0usize;
            while at + 9 <= written.len() {
                let len = usize::from(written[at]) << 16
                    | usize::from(written[at + 1]) << 8
                    | usize::from(written[at + 2]);
                let body = &written[at + 9..(at + 9 + len).min(written.len())];
                if written[at + 3] == h2::T_HEADERS {
                    let mut fields = |name: &[u8], value: &[u8]| {
                        if name == b":status" {
                            status = std::str::from_utf8(value)
                                .ok()
                                .and_then(|value| value.parse().ok())
                                .unwrap_or(0);
                        }
                    };
                    let _ = decoder.decode(body, &mut fields);
                    break;
                }
                at += 9 + len;
            }
            assert_eq!(status, 200, "rejected a valid upgrade with {extra:?}");
        }
    }

    /// RFC 9297 §3.2: a capsule stream carries no HTTP content, so Content-Length, Content-Type and Transfer-Encoding are malformed.
    #[test]
    fn a_connect_udp_request_rejects_content_headers() {
        for extra in [
            ("content-length", "0"),
            ("content-type", "text/plain"),
            ("transfer-encoding", "chunked"),
        ] {
            let out = Arc::new(Mutex::new(Vec::new()));
            let writes = Arc::new(AtomicUsize::new(0));
            let mut session =
                Session::new(masque::test_shared(), Arc::new(masque::test_spec()), None);
            let mut wire = Wire {
                stream: Box::new(Recorder {
                    out: Arc::clone(&out),
                    writes,
                }),
                pending: Vec::new(),
                init: 0,
                at: 0,
                closed: false,
                deadline: Deadline::default(),
            };
            let block = h2::block_encode(&[
                (":method", "CONNECT"),
                (":protocol", "connect-udp"),
                (":scheme", "https"),
                (":path", "/.well-known/masque/udp/127.0.0.1/9/"),
                (":authority", "edge"),
                ("proxy-authorization", "Bearer b"),
                ("capsule-protocol", "?1"),
                extra,
            ]);
            session.on(&mut wire, h2::T_HEADERS, h2::F_END_HEADERS, 1, &block);
            assert!(session.end, "a content header was accepted: {extra:?}");
            let written = out.lock().expect("the recorded frames");
            let mut decoder = h2::Decoder::default();
            let mut status = 0u16;
            let mut fields = |name: &[u8], value: &[u8]| {
                if name == b":status" {
                    status = std::str::from_utf8(value)
                        .ok()
                        .and_then(|value| value.parse().ok())
                        .unwrap_or(0);
                }
            };
            let len = usize::from(written[0]) << 16
                | usize::from(written[1]) << 8
                | usize::from(written[2]);
            let _ = decoder.decode(&written[9..9 + len], &mut fields);
            assert_eq!(status, 400, "a content header was not malformed: {extra:?}");
        }
    }

    struct Recorder {
        out: Arc<Mutex<Vec<u8>>>,
        writes: Arc<AtomicUsize>,
    }

    impl Read for Recorder {
        fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
            Ok(0)
        }
    }

    impl Write for Recorder {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.writes.fetch_add(1, Ordering::Relaxed);
            self.out.lock().expect("a recorder").extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// A cleartext connection starts with the handshake clock already armed.
    #[test]
    fn a_cleartext_wire_arms_the_handshake_clock() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a listener");
        let address = listener.local_addr().expect("an address");
        let client = TcpStream::connect(address).expect("a client");
        let (server, _) = listener.accept().expect("a server");
        let wire = cleartext_wire(server.into(), None);
        assert!(
            wire.deadline
                .remaining()
                .is_some_and(|left| left > Duration::ZERO)
        );
        drop(client);
    }

    struct Gate {
        out: Arc<Mutex<Vec<u8>>>,
        deadline: Instant,
    }

    impl Read for Gate {
        /// Nothing is ever read from the gate.
        fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
            Ok(0)
        }
    }

    impl Write for Gate {
        /// Wait out the clock before the ping answer, then record every write.
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if buf.starts_with(&h2::frame_head(8, h2::T_PING, h2::F_ACK, 0)) {
                let wait = self.deadline.saturating_duration_since(Instant::now());
                if !wait.is_zero() {
                    std::thread::sleep(wait + Duration::from_millis(1));
                }
            }
            self.out.lock().expect("a gate").extend_from_slice(buf);
            Ok(buf.len())
        }

        /// Flushes are no-ops on the in-memory gate.
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// An already-due clock ends the session before the first buffered frame is answered.
    #[test]
    fn a_due_handshake_clock_ends_before_any_frame() {
        let out = Arc::new(Mutex::new(Vec::new()));
        let mut pending = Vec::new();
        pending.extend_from_slice(&h2::frame_head(8, h2::T_PING, 0, 0));
        pending.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        let mut wire = Wire {
            stream: Box::new(Recorder {
                out: Arc::clone(&out),
                writes: Arc::new(AtomicUsize::new(0)),
            }),
            pending,
            init: 0,
            at: 0,
            closed: false,
            deadline: Deadline::default(),
        };
        let mut session = Session::new(masque::test_shared(), Arc::new(masque::test_spec()), None);
        let past = Instant::now()
            .checked_sub(Duration::from_millis(1))
            .expect("a past instant");
        session.run_until(&mut wire, past);
        assert!(session.end, "the handshake clock ended the session");
        assert_eq!(
            out.lock().expect("a recorder").len(),
            40,
            "the due clock stopped before the ping was answered"
        );
    }

    #[test]
    fn an_incomplete_frame_tail_stays_where_it_landed() {
        let out = Arc::new(Mutex::new(Vec::new()));
        let mut pending = Vec::new();
        pending.extend_from_slice(&h2::frame_head(8, h2::T_PING, 0, 0));
        pending.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        let tail = [0x12u8, 0x34, 0x56, 0x78, 0x9a];
        pending.extend_from_slice(&tail);
        let mut wire = Wire {
            stream: Box::new(Recorder {
                out: Arc::clone(&out),
                writes: Arc::new(AtomicUsize::new(0)),
            }),
            pending,
            at: 0,
            init: 0,
            closed: false,
            deadline: Deadline::default(),
        };
        let mut session = Session::new(masque::test_shared(), Arc::new(masque::test_spec()), None);
        session.run_until(&mut wire, Instant::now() + Duration::from_secs(5));
        assert_eq!(wire.at, 17, "the answered frame ends where it ended");
        assert_eq!(
            wire.pending.len(),
            22,
            "the consumed prefix stayed where it was"
        );
        assert_eq!(&wire.pending[wire.at..], &tail, "the tail did not move");
    }

    /// A clock that falls due after the first frame stops the second one from being answered.
    #[test]
    fn a_handshake_clock_that_falls_due_between_frames_stops_the_next() {
        let gate = Instant::now() + Duration::from_secs(2);
        let out = Arc::new(Mutex::new(Vec::new()));
        let mut pending = Vec::new();
        for _ in 0..2 {
            pending.extend_from_slice(&h2::frame_head(8, h2::T_PING, 0, 0));
            pending.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        }
        let mut wire = Wire {
            stream: Box::new(Gate {
                out: Arc::clone(&out),
                deadline: gate,
            }),
            pending,
            init: 0,
            at: 0,
            closed: false,
            deadline: Deadline::default(),
        };
        let mut session = Session::new(masque::test_shared(), Arc::new(masque::test_spec()), None);
        session.run_until(&mut wire, gate);
        assert!(session.end, "the handshake clock ended the session");
        assert_eq!(
            out.lock().expect("a gate").len(),
            57,
            "the due clock stopped before the second ping was answered"
        );
    }

    #[test]
    fn priority_bytes_are_stripped_from_headers_alone() {
        let body = [0u8, 0, 0, 0, 0, 0xaa];
        assert_eq!(
            strip_padding(h2::F_PRIORITY, &body, true),
            &[0xaa],
            "the priority fields are not part of the HPACK block"
        );
        assert_eq!(
            strip_padding(h2::F_PRIORITY, &body, false),
            &body,
            "the priority bit has no meaning outside HEADERS"
        );
    }

    #[test]
    fn a_refused_stream_still_advances_the_hpack_table() {
        let mut session = Session::new(masque::test_shared(), Arc::new(masque::test_spec()), None);
        session.request = Some(3);
        let mut wire = Wire {
            stream: Box::new(std::io::Cursor::new(Vec::new())),
            pending: Vec::new(),
            init: 0,
            at: 0,
            closed: false,
            deadline: Deadline::default(),
        };
        let refused = h2::block_encode(&[("x-pad", "a")]);
        session.on(&mut wire, h2::T_HEADERS, h2::F_END_HEADERS, 1, &refused);
        assert_eq!(session.request, Some(3), "the active stream stays active");
        assert!(!session.end);
        session.on(&mut wire, h2::T_HEADERS, h2::F_END_HEADERS, 3, &[0xbe]);
        assert!(
            !session.end,
            "the refused block left the hpack table out of step"
        );
    }

    #[test]
    fn a_near_cap_block_is_rejected_without_growing() {
        let mut session = Session::new(masque::test_shared(), Arc::new(masque::test_spec()), None);
        let half = h2::HEAD_CAP / 2 + 1;
        session.continuation = Some((1, vec![0u8; half], 0, false));
        let body = vec![0u8; half];
        let mut wire = Wire {
            stream: Box::new(std::io::Cursor::new(Vec::new())),
            pending: Vec::new(),
            init: 0,
            at: 0,
            closed: false,
            deadline: Deadline::default(),
        };
        let ((), counts) = ferrox_core::alloc_count::measure(|| {
            session.on(&mut wire, h2::T_CONT, 0, 1, &body);
        });
        assert!(session.end, "the oversized block is rejected");
        assert_eq!(
            counts.allocs, 0,
            "the cap is checked before extending: {counts:?}"
        );
    }

    #[test]
    fn an_empty_data_frame_sends_no_window_update() {
        let mut session = Session::new(masque::test_shared(), Arc::new(masque::test_spec()), None);
        session.request = Some(1);
        let out = Arc::new(Mutex::new(Vec::new()));
        let mut wire = Wire {
            stream: Box::new(Recorder {
                out: Arc::clone(&out),
                writes: Arc::new(AtomicUsize::new(0)),
            }),
            pending: Vec::new(),
            init: 0,
            at: 0,
            closed: false,
            deadline: Deadline::default(),
        };
        session.on(&mut wire, h2::T_DATA, h2::F_END, 1, &[]);
        assert!(
            out.lock().expect("a recorder").is_empty(),
            "an empty DATA frame credits nothing"
        );
        assert!(
            session.half_closed && !session.end,
            "a client half-close leaves the reply direction live"
        );
    }

    /// Restored stream and connection credit drains the accepted capsules in their original order.
    #[test]
    fn queued_capsules_flush_when_the_peer_grants_window() {
        let capsule = [0, 2, 0, 42];
        let mut client = bare_client();
        client.send_window = 0;
        client.connection_window = 0;
        let mut session = Session::new(masque::test_shared(), Arc::new(masque::test_spec()), None);
        session.request = Some(1);
        session.send_window = 0;
        session.connection_window = 0;
        let out = Arc::new(Mutex::new(Vec::new()));
        let writes = Arc::new(AtomicUsize::new(0));
        let mut wire = bare_client().wire;
        wire.stream = Box::new(Recorder {
            out,
            writes: Arc::clone(&writes),
        });
        wire.deadline.arm(Instant::now() + Duration::from_secs(1));
        for _ in 0..QUEUED_CAP {
            client.capsule(&capsule);
            session.capsule(&mut wire, &capsule);
        }
        assert!(
            wire.deadline.remaining().is_some(),
            "a queued capsule must keep the handshake clock armed"
        );
        let window = u32::try_from(QUEUED_CAP * capsule.len())
            .expect("window")
            .to_be_bytes();
        client.on(h2::T_WINDOW, 0, 0, &window);
        client.flush();
        assert_eq!(client.queued.len(), QUEUED_CAP, "stream is still blocked");
        client.on(h2::T_WINDOW, 0, 1, &window);
        session.on(&mut wire, h2::T_WINDOW, 0, 0, &window);
        session.on(&mut wire, h2::T_WINDOW, 0, 1, &window);
        client.flush();
        let before = writes.load(Ordering::Relaxed);
        session.flush(&mut wire);
        assert_eq!(
            writes.load(Ordering::Relaxed) - before,
            QUEUED_CAP,
            "each drained capsule leaves in one write, not a header and a body"
        );
        assert!(client.queued.is_empty());
        assert!(session.queued.is_empty());
        assert!(
            wire.deadline.remaining().is_none(),
            "an empty queue releases the handshake clock"
        );
        assert_eq!(client.send_window, 0);
        assert_eq!(client.connection_window, 0);
        assert_eq!(session.send_window, 0);
        assert_eq!(session.connection_window, 0);
        assert!(!client.end);
        assert!(!session.end);
        assert!(!client.wire.closed);
        assert!(!wire.closed);
    }

    /// A capsule split by partial credit leaves one whole DATA frame per write, and the suffix follows.
    #[test]
    fn a_partially_credited_capsule_leaves_one_write_per_frame() {
        let capsule = [0, 2, 0, 42];
        let mut session = Session::new(masque::test_shared(), Arc::new(masque::test_spec()), None);
        session.request = Some(1);
        session.send_window = 0;
        session.connection_window = 0;
        let out = Arc::new(Mutex::new(Vec::new()));
        let writes = Arc::new(AtomicUsize::new(0));
        let mut wire = bare_client().wire;
        wire.stream = Box::new(Recorder {
            out: Arc::clone(&out),
            writes: Arc::clone(&writes),
        });
        wire.deadline.arm(Instant::now() + Duration::from_secs(1));
        session.capsule(&mut wire, &capsule);
        assert_eq!(
            session.queued.len(),
            1,
            "a closed window queues the capsule"
        );
        let one = 1u32.to_be_bytes();
        session.on(&mut wire, h2::T_WINDOW, 0, 0, &one);
        session.on(&mut wire, h2::T_WINDOW, 0, 1, &one);
        session.flush(&mut wire);
        assert_eq!(
            writes.load(Ordering::Relaxed),
            1,
            "one byte of credit leaves as one whole frame, not a head and a body"
        );
        assert_eq!(session.queued_at, 1, "the suffix stays queued");
        let rest = 3u32.to_be_bytes();
        session.on(&mut wire, h2::T_WINDOW, 0, 0, &rest);
        session.on(&mut wire, h2::T_WINDOW, 0, 1, &rest);
        session.flush(&mut wire);
        assert_eq!(
            writes.load(Ordering::Relaxed),
            2,
            "the suffix is a second frame"
        );
        assert!(session.queued.is_empty());
        let bytes = out.lock().expect("a recorder");
        let mut at = 0;
        let mut frames = 0;
        let mut body = Vec::new();
        while at < bytes.len() {
            let head = &bytes[at..at + FRAME_HEAD];
            let length =
                usize::from(head[0]) << 16 | usize::from(head[1]) << 8 | usize::from(head[2]);
            assert_eq!(head[3], h2::T_DATA);
            assert_eq!(
                u32::from_be_bytes(head[5..9].try_into().expect("an id")) & 0x7fff_ffff,
                1
            );
            body.extend_from_slice(&bytes[at + FRAME_HEAD..at + FRAME_HEAD + length]);
            at += FRAME_HEAD + length;
            frames += 1;
        }
        assert_eq!(
            frames,
            writes.load(Ordering::Relaxed),
            "one frame per write"
        );
        assert_eq!(body, capsule, "the frames reassemble the capsule");
        assert_eq!(at, bytes.len());
    }

    /// A full queue stops the pull without consuming the next tunnel or reply packet, and the session survives it.
    #[test]
    fn an_overflow_stops_draining_the_packet_channels() {
        let (sender, receiver) = mpsc::sync_channel(masque::QUEUE);
        sender.send(vec![42]).expect("a packet");
        sender.send(vec![42]).expect("a packet");
        let mut client = bare_client();
        client.send_window = 0;
        for _ in 0..QUEUED_CAP {
            client.capsule(&[0, 2, 0, 42]);
        }
        let (to_stack, _) = mpsc::sync_channel(QUEUED_CAP);
        let routes = Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));
        client.run(&receiver, &to_stack, &routes, None, &AtomicBool::new(true));
        assert!(
            !client.end,
            "a full queue parks the client instead of ending it"
        );
        assert_eq!(client.queued.len(), QUEUED_CAP);
        assert_eq!(
            receiver.try_iter().count(),
            2,
            "no packet is pulled while the queue is full"
        );

        let mut session = Session::new(masque::test_shared(), Arc::new(masque::test_spec()), None);
        session.request = Some(1);
        session.send_window = 0;
        let (sender, receiver) = mpsc::sync_channel(masque::QUEUE);
        sender.send(vec![42]).expect("a packet");
        sender.send(vec![42]).expect("a packet");
        session.outgoing = Some(receiver);
        let mut wire = bare_client().wire;
        for _ in 0..QUEUED_CAP {
            session.capsule(&mut wire, &[0, 2, 0, 42]);
        }
        session.flush(&mut wire);
        assert!(
            !session.end,
            "a full queue parks the session instead of ending it"
        );
        assert_eq!(session.queued.len(), QUEUED_CAP);
        assert_eq!(
            session
                .outgoing
                .as_ref()
                .expect("receiver")
                .try_iter()
                .count(),
            2,
            "no packet is pulled while the queue is full"
        );
    }

    /// A failed wire write leaves the next tunnel packet available to its receiver.
    #[test]
    fn a_closed_wire_stops_draining_the_packet_channel() {
        let (sender, receiver) = mpsc::sync_channel(masque::QUEUE);
        sender.send(vec![42]).expect("a packet");
        sender.send(vec![43]).expect("a packet");
        let mut client = bare_client();
        client.wire.stream = Box::new(std::io::Cursor::new(Vec::<u8>::new().into_boxed_slice()));
        let (to_stack, _) = mpsc::sync_channel(QUEUED_CAP);
        let routes = Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));
        client.run(&receiver, &to_stack, &routes, None, &AtomicBool::new(true));
        assert!(client.wire.closed);
        assert!(!client.end, "write failure alone closes the wire");
        assert_eq!(
            receiver.try_recv().expect("the next packet stays queued"),
            [43]
        );
        assert!(receiver.try_recv().is_err());
    }

    /// A quiet client sends the reference's PING once the period has passed.
    #[test]
    fn a_quiet_client_pings_at_the_configured_period() {
        let out = Arc::new(Mutex::new(Vec::new()));
        let mut client = bare_client();
        client.wire.stream = Box::new(Recorder {
            out: Arc::clone(&out),
            writes: Arc::new(AtomicUsize::new(0)),
        });
        let (sender, receiver) = mpsc::sync_channel(masque::QUEUE);
        drop(sender);
        let (to_stack, _) = mpsc::sync_channel(QUEUED_CAP);
        let routes = Arc::new(Mutex::new(std::collections::HashMap::new()));
        client.run(
            &receiver,
            &to_stack,
            &routes,
            Some(Duration::ZERO),
            &AtomicBool::new(true),
        );
        let written = out.lock().expect("a recorder");
        assert!(
            written
                .windows(9)
                .any(|head| { head == [0, 0, 8, h2::T_PING, 0, 0, 0, 0, 0].as_slice() }),
            "the quiet client sent the h2 PING: {written:?}"
        );
    }

    /// Terminal calls preserve queue contents, partial offsets, window credit and wire output.
    #[test]
    fn ended_or_closed_sessions_leave_capsules_and_channels_untouched() {
        for (ended, closed) in [(true, false), (false, true)] {
            let mut client = bare_client();
            client.send_window = 0;
            client.capsule(&[0, 2, 0, 42]);
            client.end = ended;
            client.wire.closed = closed;
            client.capsule(&[0, 2, 0, 43]);
            assert_eq!(client.queued.len(), 1, "no enqueue after termination");
            client.send_window = DEFAULT_WINDOW;
            client.flush();
            assert_eq!(client.queued.len(), 1, "no flush after termination");
            assert_eq!(client.send_window, DEFAULT_WINDOW);

            let mut session =
                Session::new(masque::test_shared(), Arc::new(masque::test_spec()), None);
            session.request = Some(1);
            session.send_window = 0;
            let mut wire = bare_client().wire;
            session.capsule(&mut wire, &[0, 2, 0, 42]);
            session.end = ended;
            wire.closed = closed;
            session.capsule(&mut wire, &[0, 2, 0, 43]);
            assert_eq!(session.queued.len(), 1, "no enqueue after termination");
            let (sender, receiver) = mpsc::sync_channel(masque::QUEUE);
            sender.send(vec![42]).expect("a packet");
            session.outgoing = Some(receiver);
            session.send_window = DEFAULT_WINDOW;
            session.flush(&mut wire);
            assert_eq!(session.queued.len(), 1, "no flush after termination");
            assert_eq!(session.send_window, DEFAULT_WINDOW);
            assert_eq!(
                session
                    .outgoing
                    .as_ref()
                    .expect("receiver")
                    .try_iter()
                    .count(),
                1
            );
        }
    }

    #[test]
    fn a_datagram_capsule_goes_straight_to_its_lane() {
        let packet = udp_packet(53);
        let mut capsule = Vec::new();
        datagram(&packet, &mut capsule);
        let (lane, received) = std::sync::mpsc::channel();
        let mut table = std::collections::HashMap::new();
        table.insert(53, Arc::new(lane));
        let routes = Arc::new(std::sync::Mutex::new(table));
        let (to_stack, _stack_rx) = std::sync::mpsc::sync_channel(QUEUED_CAP);
        let mut client = bare_client();
        client.routes = Some(routes);
        client.to_stack = Some(to_stack);
        client.capsules(&capsule);
        assert_eq!(
            client.capsules.capacity(),
            0,
            "a whole capsule is never staged"
        );
        assert_eq!(
            client.packets.len(),
            0,
            "the packet went straight to its lane"
        );
        assert_eq!(received.recv().expect("delivered").packet(), packet);
    }

    #[test]
    fn an_incomplete_capsule_cannot_grow_past_the_frame_cap() {
        let mut client = bare_client();
        let mut partial = Vec::new();
        frames::quic_varint(&mut partial, 0);
        frames::quic_varint(&mut partial, (FRAME_CAP + 2) as u64);
        partial.resize(FRAME_CAP + 1, 0);
        client.capsules(&partial);
        assert!(client.end, "an incomplete capsule grew past the frame cap");
    }

    #[test]
    fn a_dial_refused_until_the_edge_binds_is_retried() {
        let edge = TcpListener::bind("127.0.0.1:0").expect("edge");
        let address = edge.local_addr().expect("addr");
        let mut dials = 0;
        let stream = dial_until_bound(address, |address| {
            dials += 1;
            if dials < 3 {
                return Err(std::io::Error::from(std::io::ErrorKind::ConnectionRefused));
            }
            TcpStream::connect_timeout(&address, Duration::from_secs(1))
        })
        .expect("reached the edge");
        drop(stream);
        assert_eq!(dials, 3);
        drop(edge);
    }

    fn pem_lines(pem: &str) -> String {
        pem.trim_end()
            .lines()
            .map(|line| format!("\"{line}\""))
            .collect::<Vec<_>>()
            .join(", ")
    }

    fn inbound(settings: &str) -> Json {
        let minted =
            rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).expect("mints");
        crate::json::parse(&format!(
            r#"{{"settings":{settings},"streamSettings":{{"security":"tls","tlsSettings":{{"alpn":["h3","h2"],"certificates":[{{"certificate":[{}],"key":[{}]}}]}}}}}}"#,
            pem_lines(&minted.cert.pem()),
            pem_lines(&minted.signing_key.serialize_pem())
        ))
        .expect("a masque inbound")
    }

    fn freedom(redirect: &str) -> crate::proxy::Outbound {
        let root = crate::json::parse(&format!(
            r#"{{"outbounds":[{{"protocol":"freedom","settings":{{"redirect":"{redirect}"}}}}]}}"#
        ))
        .expect("a freedom outbound");
        crate::proxy::Outbound::Freedom(Arc::new(
            crate::proxy::find_freedom_outbound(&root)
                .expect("the outbound reads")
                .expect("a freedom outbound"),
        ))
    }

    fn field(block: &mut Vec<u8>, name: &str, value: &[u8]) {
        block.push(0);
        block.push(name.len() as u8);
        block.extend_from_slice(name.as_bytes());
        block.push(value.len() as u8);
        block.extend_from_slice(value);
    }

    fn read_frame<S: Read + ?Sized>(stream: &mut S) -> (u8, u8, u32, Vec<u8>) {
        let mut head = [0u8; 9];
        stream.read_exact(&mut head).expect("a frame head");
        let len = usize::from(head[0]) << 16 | usize::from(head[1]) << 8 | usize::from(head[2]);
        let mut body = vec![0u8; len];
        stream.read_exact(&mut body).expect("a frame body");
        (
            head[3],
            head[4],
            u32::from_be_bytes(head[5..9].try_into().expect("four bytes")),
            body,
        )
    }

    fn write_frame<S: Write + ?Sized>(stream: &mut S, kind: u8, flags: u8, id: u32, body: &[u8]) {
        let head = h2::frame_head(body.len(), kind, flags, id);
        stream.write_all(&head).expect("a frame head");
        stream.write_all(body).expect("a frame body");
    }

    fn established(echo: SocketAddr) -> (ferrox_core::tls::ClientSession<TcpStream>, IpAddr) {
        established_with(echo, false)
    }

    /// Open a tunnel to the h2 listener, in the WARP dialect when asked.
    fn established_with(
        echo: SocketAddr,
        warp: bool,
    ) -> (ferrox_core::tls::ClientSession<TcpStream>, IpAddr) {
        let settings = if warp {
            r#"{"warp":true,"address":["10.14.0.1/24","fd14::1/64"]}"#
        } else {
            r#"{"users":[{"email":"u@example.com","password":"p"}],"address":["10.14.0.1/24","fd14::1/64"]}"#
        };
        let config = inbound(settings);
        let port =
            crate::masque::serve_inbound(&config, &freedom(&echo.to_string()), "127.0.0.1:0", None)
                .expect("serve");

        let tcp = TcpStream::connect(("127.0.0.1", port)).expect("tcp");
        tcp.set_read_timeout(Some(Duration::from_secs(20)))
            .expect("timeout");
        let config = TlsConfig {
            server_name: "localhost".to_owned(),
            alpn: Arc::from([b"h2".to_vec()]),
            insecure: true,
            ..TlsConfig::default()
        };
        let mut tls = ferrox_core::tls::connect(&config, tcp).expect("tls");
        tls.handshake().expect("handshake");
        assert_eq!(tls.alpn(), Some(b"h2".as_slice()));

        tls.write_all(h2::MAGIC).expect("preface");
        write_frame(&mut tls, h2::T_SETTINGS, 0, 0, &[]);
        let mut block = Vec::new();
        field(&mut block, ":method", b"CONNECT");
        field(&mut block, ":scheme", b"https");
        field(
            &mut block,
            ":path",
            if warp {
                b"/"
            } else {
                b"/.well-known/masque/ip/*/*/"
            },
        );
        field(
            &mut block,
            ":authority",
            format!("localhost:{port}").as_bytes(),
        );
        if warp {
            field(&mut block, "cf-connect-proto", b"cf-connect-ip");
        } else {
            field(&mut block, ":protocol", b"connect-ip");
            field(&mut block, "capsule-protocol", b"?1");
            field(&mut block, "authorization", b"Basic dUBleGFtcGxlLmNvbTpw");
        }
        write_frame(&mut tls, h2::T_HEADERS, h2::F_END_HEADERS, 1, &block);

        let mut status = None;
        let mut assigned = Vec::new();
        while status.is_none() || assigned.is_empty() {
            let (kind, flags, id, body) = read_frame(&mut tls);
            if kind == h2::T_SETTINGS {
                if flags & h2::F_ACK == 0 {
                    write_frame(&mut tls, h2::T_SETTINGS, h2::F_ACK, 0, &[]);
                }
            } else if kind == h2::T_HEADERS && id == 1 {
                let mut fields = Vec::new();
                Decoder::default()
                    .decode(&body, &mut |name, value| {
                        fields.push((name.to_vec(), value.to_vec()));
                    })
                    .expect("a header block");
                status = fields
                    .iter()
                    .find(|(name, _)| name == b":status")
                    .map(|(_, value)| String::from_utf8_lossy(value).into_owned());
            } else if kind == h2::T_DATA && id == 1 {
                let split: fn(&[u8]) -> Option<(usize, connectip::Capsule<'_>)> = if warp {
                    connectip::capsule_split_bare
                } else {
                    connectip::capsule_split
                };
                let mut at = 0;
                while let Some((used, capsule)) = split(&body[at..]) {
                    at += used;
                    if let connectip::Capsule::AddressAssign(body) = capsule {
                        connectip::address_assign(body, &mut assigned).expect("an assignment");
                    }
                }
            }
        }
        assert_eq!(status.as_deref(), Some("200"));
        let client = assigned
            .iter()
            .find(|grant| grant.version == 4)
            .map(|grant| {
                let octets: [u8; 4] = grant.address[..4].try_into().expect("four bytes");
                IpAddr::from(octets)
            })
            .expect("a v4 address");
        (tls, client)
    }

    fn inbound_cleartext(settings: &str) -> Json {
        crate::json::parse(&format!(
            r#"{{"settings":{settings},"streamSettings":{{"network":"masque","security":"none"}}}}"#
        ))
        .expect("a cleartext masque inbound")
    }

    trait ReadWrite: Read + Write {}
    impl<T: Read + Write> ReadWrite for T {}

    type TestStream = Box<dyn ReadWrite>;

    fn open_connect_udp(
        target: &str,
        port: u16,
        bearer: &str,
        cleartext: bool,
    ) -> (TestStream, Vec<(String, String)>) {
        let settings =
            r#"{"users":[{"email":"u@example.com","password":"p"}],"address":["10.14.0.1/24"]}"#;
        let config = if cleartext {
            inbound_cleartext(settings)
        } else {
            inbound(settings)
        };
        let served =
            crate::masque::serve_inbound(&config, &freedom("127.0.0.1:1"), "127.0.0.1:0", None)
                .expect("serve");
        let tcp = TcpStream::connect(("127.0.0.1", served)).expect("tcp");
        tcp.set_read_timeout(Some(Duration::from_secs(20)))
            .expect("timeout");
        let mut stream: TestStream = if cleartext {
            Box::new(tcp)
        } else {
            let config = TlsConfig {
                server_name: "localhost".to_owned(),
                alpn: Arc::from([b"h2".to_vec()]),
                insecure: true,
                ..TlsConfig::default()
            };
            let mut tls = ferrox_core::tls::connect(&config, tcp).expect("tls");
            tls.handshake().expect("handshake");
            assert_eq!(tls.alpn(), Some(b"h2".as_slice()));
            Box::new(tls)
        };
        stream.write_all(h2::MAGIC).expect("preface");
        write_frame(&mut *stream, h2::T_SETTINGS, 0, 0, &[]);
        let mut block = Vec::new();
        field(&mut block, ":method", b"CONNECT");
        field(&mut block, ":protocol", b"connect-udp");
        field(&mut block, ":scheme", b"https");
        field(
            &mut block,
            ":authority",
            format!("localhost:{served}").as_bytes(),
        );
        let path = format!("/.well-known/masque/udp/{target}/{port}/");
        field(&mut block, ":path", path.as_bytes());
        field(&mut block, "capsule-protocol", b"?1");
        let pass = format!("Bearer {bearer}");
        field(&mut block, "proxy-authorization", pass.as_bytes());
        write_frame(&mut *stream, h2::T_HEADERS, h2::F_END_HEADERS, 1, &block);

        let mut fields = Vec::new();
        while fields.is_empty() {
            let (kind, flags, id, body) = read_frame(&mut *stream);
            if kind == h2::T_SETTINGS {
                if flags & h2::F_ACK == 0 {
                    write_frame(&mut *stream, h2::T_SETTINGS, h2::F_ACK, 0, &[]);
                }
            } else if kind == h2::T_HEADERS && id == 1 {
                Decoder::default()
                    .decode(&body, &mut |name, value| {
                        fields.push((
                            String::from_utf8_lossy(name).into_owned(),
                            String::from_utf8_lossy(value).into_owned(),
                        ));
                    })
                    .expect("a header block");
            }
        }
        (stream, fields)
    }

    fn status(fields: &[(String, String)]) -> Option<&str> {
        fields
            .iter()
            .find(|(name, _)| name == ":status")
            .map(|(_, value)| value.as_str())
    }

    fn echo_once() -> SocketAddr {
        let echo = UdpSocket::bind("127.0.0.1:0").expect("echo");
        let address = echo.local_addr().expect("address");
        std::thread::spawn(move || {
            let mut buf = [0u8; 2048];
            if let Ok((n, from)) = echo.recv_from(&mut buf) {
                let _ = echo.send_to(&buf[..n], from);
            }
        });
        address
    }

    fn read_udp_echo(stream: &mut TestStream) -> Vec<u8> {
        let deadline = Instant::now() + Duration::from_secs(20);
        while Instant::now() < deadline {
            let (kind, flags, id, body) = read_frame(&mut *stream);
            if kind == h2::T_SETTINGS {
                if flags & h2::F_ACK == 0 {
                    write_frame(&mut *stream, h2::T_SETTINGS, h2::F_ACK, 0, &[]);
                }
                continue;
            }
            if kind != h2::T_DATA || id != 1 {
                continue;
            }
            let mut at = 0;
            while let Some((used, capsule)) = connectip::capsule_split(&body[at..]) {
                at += used;
                if let connectip::Capsule::Datagram(payload) = capsule {
                    return payload.to_vec();
                }
            }
        }
        panic!("no datagram came back");
    }

    #[test]
    fn an_h2_connect_udp_tunnel_carries_a_datagram_to_its_target() {
        let address = echo_once();
        let (mut stream, fields) = open_connect_udp("127.0.0.1", address.port(), "p", false);
        assert_eq!(status(&fields), Some("200"));
        let mut capsule = Vec::new();
        datagram(b"hello", &mut capsule);
        write_frame(&mut *stream, h2::T_DATA, 0, 1, &capsule);
        assert_eq!(read_udp_echo(&mut stream), b"hello");
    }

    #[test]
    fn a_second_h2_connect_udp_stream_is_refused_rather_than_left_waiting() {
        let address = echo_once();
        let (mut stream, fields) = open_connect_udp("127.0.0.1", address.port(), "p", false);
        assert_eq!(status(&fields), Some("200"));
        write_frame(&mut *stream, h2::T_HEADERS, h2::F_END_HEADERS, 3, &[]);
        loop {
            let (kind, flags, id, body) = read_frame(&mut *stream);
            if kind == h2::T_SETTINGS {
                if flags & h2::F_ACK == 0 {
                    write_frame(&mut *stream, h2::T_SETTINGS, h2::F_ACK, 0, &[]);
                }
                continue;
            }
            if kind == h2::T_RST && id == 3 {
                assert_eq!(body, 7u32.to_be_bytes(), "REFUSED_STREAM");
                return;
            }
        }
    }

    #[test]
    fn an_h2c_connect_udp_tunnel_carries_a_datagram_to_its_target() {
        let address = echo_once();
        let (mut stream, fields) = open_connect_udp("127.0.0.1", address.port(), "p", true);
        assert_eq!(status(&fields), Some("200"));
        let mut capsule = Vec::new();
        datagram(b"h2c", &mut capsule);
        write_frame(&mut *stream, h2::T_DATA, 0, 1, &capsule);
        assert_eq!(read_udp_echo(&mut stream), b"h2c");
    }

    #[test]
    fn a_connect_udp_tunnel_refuses_a_wrong_bearer_with_a_proxy_challenge() {
        let (_, fields) = open_connect_udp("127.0.0.1", 9, "wrong", false);
        assert_eq!(status(&fields), Some("407"));
        assert!(fields.iter().any(|(name, _)| name == "proxy-authenticate"));
    }

    #[test]
    fn an_h2_tunnel_assigns_and_carries_a_datagram() {
        let echo = UdpSocket::bind("127.0.0.1:0").expect("echo");
        let echo_address = echo.local_addr().expect("address");
        std::thread::spawn(move || {
            let mut buf = [0u8; 2048];
            if let Ok((n, from)) = echo.recv_from(&mut buf) {
                let _ = echo.send_to(&buf[..n], from);
            }
        });

        let (mut tls, client) = established(echo_address);

        let mut packet = Vec::new();
        assert!(connectip::udp_datagram(
            &UdpDatagram {
                source: &client
                    .to_string()
                    .parse::<std::net::Ipv4Addr>()
                    .expect("v4")
                    .octets(),
                destination: &[192, 0, 2, 1],
                source_port: 1234,
                destination_port: echo_address.port(),
                payload: b"hello",
            },
            &mut packet
        ));
        let mut capsule = Vec::new();
        datagram(&packet, &mut capsule);
        write_frame(&mut tls, h2::T_DATA, 0, 1, &capsule);

        let deadline = Instant::now() + Duration::from_secs(20);
        let mut answered = None;
        while Instant::now() < deadline && answered.is_none() {
            let (kind, _, id, body) = read_frame(&mut tls);
            if kind != h2::T_DATA || id != 1 {
                continue;
            }
            let mut at = 0;
            while let Some((used, capsule)) = connectip::capsule_split(&body[at..]) {
                at += used;
                if let connectip::Capsule::Datagram(packet) = capsule
                    && let Some(datagram) = connectip::udp_from_packet(packet)
                {
                    answered = Some(datagram.payload.to_vec());
                }
            }
        }
        assert_eq!(
            answered.as_deref(),
            Some(b"hello".as_slice()),
            "{client} → 192.0.2.1:{}",
            echo_address.port()
        );
    }

    #[test]
    fn a_warp_h2_tunnel_assigns_and_carries_a_bare_datagram() {
        let echo = UdpSocket::bind("127.0.0.1:0").expect("echo");
        let echo_address = echo.local_addr().expect("address");
        std::thread::spawn(move || {
            let mut buf = [0u8; 2048];
            if let Ok((n, from)) = echo.recv_from(&mut buf) {
                let _ = echo.send_to(&buf[..n], from);
            }
        });

        let (mut tls, client) = established_with(echo_address, true);
        let mut packet = Vec::new();
        assert!(connectip::udp_datagram(
            &UdpDatagram {
                source: &client
                    .to_string()
                    .parse::<std::net::Ipv4Addr>()
                    .expect("v4")
                    .octets(),
                destination: &[192, 0, 2, 1],
                source_port: 1234,
                destination_port: echo_address.port(),
                payload: b"warp",
            },
            &mut packet
        ));
        let mut capsule = Vec::new();
        bare_datagram(&packet, &mut capsule);
        write_frame(&mut tls, h2::T_DATA, 0, 1, &capsule);

        let deadline = Instant::now() + Duration::from_secs(20);
        let mut answered = None;
        while Instant::now() < deadline && answered.is_none() {
            let (kind, _, id, body) = read_frame(&mut tls);
            if kind != h2::T_DATA || id != 1 {
                continue;
            }
            let mut at = 0;
            while let Some((used, capsule)) = connectip::capsule_split_bare(&body[at..]) {
                at += used;
                if let connectip::Capsule::Datagram(packet) = capsule
                    && let Some(datagram) = connectip::udp_from_packet(packet)
                {
                    answered = Some(datagram.payload.to_vec());
                }
            }
        }
        assert_eq!(
            answered.as_deref(),
            Some(b"warp".as_slice()),
            "{client} → 192.0.2.1:{}",
            echo_address.port()
        );
    }

    /// When the UDP lane's worker exits, the h2 session must send END and stop rather than treat
    /// the closed channel as a quiet lane and relay forever.
    #[test]
    fn a_disconnected_udp_lane_ends_the_h2_session() {
        let mut session = Session::new(masque::test_shared(), Arc::new(masque::test_spec()), None);
        session.request = Some(1);
        session.udp = Some(masque::UdpLane::disconnected());
        let mut wire = Wire {
            stream: Box::new(std::io::Cursor::new(Vec::new())),
            pending: Vec::new(),
            init: 0,
            at: 0,
            closed: false,
            deadline: Deadline::default(),
        };
        let mut frame = Vec::new();
        assert!(session.gather(&mut wire, &mut frame));
        assert!(session.end, "the closed lane left the session running");
    }
}

#[cfg(test)]
mod math_order3_cost {
    fn old_status_block(code: u16, proxy: bool) -> Vec<u8> {
        let status = code.to_string();
        let mut fields = vec![(":status", status.as_str())];
        if status == "401" || status == "407" {
            fields.push((
                if proxy {
                    "proxy-authenticate"
                } else {
                    "www-authenticate"
                },
                super::AUTH_REALM,
            ));
        }
        super::h2::block_encode(&fields)
    }

    #[inline(never)]
    fn status_fast(code: u16, proxy: bool, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(super::status_block(code, proxy).len());
        }
        total
    }

    #[inline(never)]
    fn status_old(code: u16, proxy: bool, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(old_status_block(code, proxy).len());
        }
        total
    }

    #[test]
    fn the_reply_status_costs_the_decimal_string() {
        for code in [200, 401, 407, 500] {
            for proxy in [false, true] {
                assert_eq!(
                    super::status_block(code, proxy),
                    old_status_block(code, proxy)
                );
            }
        }
        assert_eq!(status_fast(401, true, 4), status_old(401, true, 4));
    }
}
