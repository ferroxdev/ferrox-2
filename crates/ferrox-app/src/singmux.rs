//! sing-mux's session layer: one carrier carries smux, yamux or HTTP/2 CONNECT streams.

use std::collections::{HashMap, VecDeque};
use std::io::{self, IoSlice, Read, Write};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::sync::{Arc, Condvar, LazyLock, Mutex, OnceLock, Weak};

use crate::h2;
use crate::muxpool::{Deliver, Uplink};
use crate::proxy::Destination;

pub(crate) const HOST: &str = "sp.mux.sing-box.arpa";
pub(crate) const PORT: u16 = 444;

/// How the session frames its streams after the rendezvous request.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub(crate) enum Protocol {
    Smux,
    Yamux,
    H2Mux,
}

impl Protocol {
    pub(crate) fn parse(name: &str) -> Option<Self> {
        match name {
            "" | "h2mux" => Some(Self::H2Mux),
            "smux" => Some(Self::Smux),
            "yamux" => Some(Self::Yamux),
            _ => None,
        }
    }

    fn code(self) -> u8 {
        match self {
            Self::Smux => 0,
            Self::Yamux => 1,
            Self::H2Mux => 2,
        }
    }

    fn from_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(Self::Smux),
            1 => Some(Self::Yamux),
            2 => Some(Self::H2Mux),
            _ => None,
        }
    }
}

pub(crate) fn is_rendezvous(host: &str, port: u16) -> bool {
    host.eq_ignore_ascii_case(HOST) && port == PORT
}

const VERSION0: u8 = 0;
const VERSION1: u8 = 1;
const FIRST_PADDINGS: usize = 16;

const SMUX_SYN: u8 = 0;
const SMUX_FIN: u8 = 1;
const SMUX_PSH: u8 = 2;
const SMUX_NOP: u8 = 3;
const SMUX_FRAME: usize = 8;
const SMUX_DATA_MAX: usize = 32768;

const YAMUX_DATA: u8 = 0;
const YAMUX_WINDOW: u8 = 1;
const YAMUX_PING: u8 = 2;
const YAMUX_SYN: u16 = 1;
const YAMUX_ACK: u16 = 2;
const YAMUX_FIN: u16 = 4;
const YAMUX_RST: u16 = 8;
const YAMUX_STREAM_WINDOW: i64 = 256 * 1024;

const H2_WINDOW: i64 = 4 * 1024 * 1024;
const H2_MAX_WINDOW: i64 = (1 << 31) - 1;
const H2_DATA_MAX: usize = 16 * 1024;
const H2_FRAME_CAP: usize = 4 * 1024 * 1024;
const H2_SETTINGS_INITIAL: u16 = 4;
const H2_SETTINGS_MAX_CONCURRENT: u16 = 3;
const H2_SETTINGS_MAX_FRAME: u16 = 5;
const H2_MAX_STREAMS: usize = 256;

static CONNECT_HEADERS: LazyLock<Vec<u8>> =
    LazyLock::new(|| h2::block_encode(&[(":method", "CONNECT"), (":authority", "localhost")]));
static STATUS_HEADERS: LazyLock<Vec<u8>> =
    LazyLock::new(|| h2::block_encode(&[(":status", "200")]));
const FLAG_UDP: u16 = 1;
const FLAG_ADDR: u16 = 2;
const MAX_STREAMS: usize = 1024;
/// Aggregate queued payload bytes one session may hold across all streams (per-stream queues multiply past this without it).
const SESSION_QUEUE_CAP: usize = 4 * 1024 * 1024;
const RESET_QUEUE: usize = MAX_STREAMS;
const REFUSAL_QUEUE: usize = 64;

/// One stream's opening request: a TCP destination, or the destination a connected UDP flow
/// speaks to; `packet_addr` marks the full-cone form where every frame names its own address.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Request {
    pub(crate) target: Destination,
    pub(crate) udp: bool,
    pub(crate) packet_addr: bool,
}

fn read_request(read: &mut dyn Read) -> Option<(Protocol, bool)> {
    let mut head = [0u8; 2];
    crate::proxy::read_exact(read, &mut head).ok()?;
    if head[0] > VERSION1 {
        return None;
    }
    let protocol = Protocol::from_code(head[1])?;
    let mut padding = false;
    if head[0] == VERSION1 {
        let mut flag = [0u8; 1];
        crate::proxy::read_exact(read, &mut flag).ok()?;
        padding = flag[0] != 0;
        if padding {
            let mut size = [0u8; 2];
            crate::proxy::read_exact(read, &mut size).ok()?;
            skip(read, usize::from(u16::from_be_bytes(size)))?;
        }
    }
    Some((protocol, padding))
}

fn write_request(write: &mut dyn Write, protocol: Protocol, padding: bool) -> io::Result<()> {
    if !padding {
        return write.write_all(&[VERSION0, protocol.code()]);
    }
    let padding_len = 256 + random_u16()? % 512;
    let mut head = [0u8; 5];
    head[0] = VERSION1;
    head[1] = protocol.code();
    head[2] = 1;
    head[3..].copy_from_slice(&(padding_len as u16).to_be_bytes());
    write.write_all(&head)?;
    let mut left = padding_len;
    let zeros = [0u8; 256];
    while left > 0 {
        let take = left.min(zeros.len());
        write.write_all(&zeros[..take])?;
        left -= take;
    }
    Ok(())
}

fn random_u16() -> io::Result<usize> {
    let mut bytes = [0u8; 2];
    crate::entropy::fill(&mut bytes)
        .ok_or_else(|| io::Error::other("singmux random_u16: no entropy"))?;
    Ok(usize::from(u16::from_be_bytes(bytes)))
}

fn skip(read: &mut dyn Read, mut left: usize) -> Option<()> {
    let mut scratch = [0u8; 256];
    while left > 0 {
        let take = left.min(scratch.len());
        crate::proxy::read_exact(read, &mut scratch[..take]).ok()?;
        left -= take;
    }
    Some(())
}

fn read_some(read: &mut dyn Read, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        match read.read(buf) {
            Err(error) if ferrox_core::tls::TlsError::is_timeout(&error) => {}
            other => return other,
        }
    }
}

struct PaddedReader {
    inner: Box<dyn Read + Send>,
    count: u8,
    data_left: usize,
    padding_left: usize,
    scratch: [u8; 256],
}

impl PaddedReader {
    fn new(inner: Box<dyn Read + Send>) -> Self {
        Self {
            inner,
            count: 0,
            data_left: 0,
            padding_left: 0,
            scratch: [0u8; 256],
        }
    }
}

impl Read for PaddedReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        loop {
            if self.data_left > 0 {
                let take = out.len().min(self.data_left);
                crate::proxy::read_exact(&mut *self.inner, &mut out[..take])?;
                self.data_left -= take;
                return Ok(take);
            }
            if self.padding_left > 0 {
                let take = self.padding_left.min(self.scratch.len());
                crate::proxy::read_exact(&mut *self.inner, &mut self.scratch[..take])?;
                self.padding_left -= take;
                continue;
            }
            if self.count >= FIRST_PADDINGS as u8 {
                return read_some(&mut *self.inner, out);
            }
            let mut head = [0u8; 4];
            crate::proxy::read_exact(&mut *self.inner, &mut head)?;
            self.data_left = usize::from(u16::from_be_bytes([head[0], head[1]]));
            self.padding_left = usize::from(u16::from_be_bytes([head[2], head[3]]));
            self.count += 1;
        }
    }
}

struct PaddedWriter {
    inner: Box<dyn Write + Send>,
    count: u8,
    frame: Vec<u8>,
}

impl PaddedWriter {
    fn new(inner: Box<dyn Write + Send>) -> Self {
        Self {
            inner,
            count: 0,
            frame: Vec::new(),
        }
    }
}

impl Write for PaddedWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.count >= FIRST_PADDINGS as u8 {
            return self.inner.write(data);
        }
        let take = data.len().min(u16::MAX as usize);
        let padding_len = 256 + random_u16()? % 512;
        let cap = 4 + take + 256 + 511;
        self.frame.clear();
        if self.frame.capacity() < cap {
            self.frame.reserve(cap);
        }
        self.frame.extend_from_slice(&(take as u16).to_be_bytes());
        self.frame
            .extend_from_slice(&(padding_len as u16).to_be_bytes());
        self.frame.extend_from_slice(&data[..take]);
        self.frame.resize(4 + take + padding_len, 0);
        self.inner.write_all(&self.frame)?;
        self.count += 1;
        Ok(take)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

struct Window {
    state: Mutex<WindowState>,
    wake: Condvar,
}

struct WindowState {
    value: i64,
    closed: bool,
    #[cfg(test)]
    waiting: usize,
}

#[cfg(test)]
fn note_wait(state: &mut WindowState, waiting: bool) {
    if waiting {
        state.waiting += 1;
    } else {
        state.waiting -= 1;
    }
}

#[cfg(not(test))]
fn note_wait(_state: &mut WindowState, _waiting: bool) {}

impl Window {
    fn new(value: i64) -> Self {
        Self {
            state: Mutex::new(WindowState {
                value,
                closed: false,
                #[cfg(test)]
                waiting: 0,
            }),
            wake: Condvar::new(),
        }
    }

    fn take_up_to(&self, size: usize) -> Option<usize> {
        self.take_up_to_while(size, None)
    }

    fn take_up_to_while(&self, size: usize, closed: Option<&AtomicBool>) -> Option<usize> {
        let limit = i64::try_from(size).unwrap_or(i64::MAX);
        let mut state = match self.state.lock() {
            Ok(state) => state,
            Err(poisoned) => poisoned.into_inner(),
        };
        loop {
            if state.closed || closed.is_some_and(|closed| closed.load(Ordering::Relaxed)) {
                return None;
            }
            if state.value > 0 {
                let taken = state.value.min(limit);
                state.value -= taken;
                return Some(usize::try_from(taken).unwrap_or(usize::MAX));
            }
            note_wait(&mut state, true);
            state = match self.wake.wait(state) {
                Ok(state) => state,
                Err(poisoned) => poisoned.into_inner(),
            };
            note_wait(&mut state, false);
        }
    }

    fn notify_waiters(&self) {
        // Hold the lock across the notification so a waiter cannot miss it between its check and wait.
        match self.state.lock() {
            Ok(state) => drop(state),
            Err(poisoned) => drop(poisoned.into_inner()),
        }
        self.wake.notify_all();
    }

    fn add(&self, size: i64) {
        let _ = self.add_within(size, i64::MAX);
    }

    fn add_within(&self, size: i64, max: i64) -> bool {
        let mut state = match self.state.lock() {
            Ok(state) => state,
            Err(poisoned) => poisoned.into_inner(),
        };
        let next = state.value.saturating_add(size);
        if size > 0 && next > max {
            return false;
        }
        state.value = next;
        drop(state);
        self.wake.notify_all();
        true
    }

    fn take_now(&self, size: usize) -> usize {
        let limit = i64::try_from(size).unwrap_or(i64::MAX);
        let mut state = match self.state.lock() {
            Ok(state) => state,
            Err(poisoned) => poisoned.into_inner(),
        };
        if state.closed {
            return 0;
        }
        let taken = state.value.max(0).min(limit);
        state.value -= taken;
        usize::try_from(taken).unwrap_or(usize::MAX)
    }

    fn close(&self) {
        let mut state = match self.state.lock() {
            Ok(state) => state,
            Err(poisoned) => poisoned.into_inner(),
        };
        state.closed = true;
        drop(state);
        self.wake.notify_all();
    }
}

pub(crate) struct Msg {
    pub(crate) data: Vec<u8>,
    pub(crate) end: bool,
    pub(crate) credit: usize,
}

struct Queue {
    state: Mutex<QueueState>,
    space: Condvar,
    limit: usize,
    /// Session-wide queued-byte charge shared by every queue of one session; `None` for standalone queues.
    session_bytes: Option<Arc<AtomicUsize>>,
}

struct QueueState {
    messages: VecDeque<Msg>,
    queued: usize,
    closed: bool,
}

#[derive(Debug, PartialEq, Eq)]
enum Push {
    Queued,
    Full,
    Closed,
}

impl Drop for Queue {
    fn drop(&mut self) {
        // Bytes still queued die with the queue: hand their charge back so the session budget does not leak upward.
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let remaining = state.queued;
        drop(state);
        self.release(remaining);
    }
}

impl Queue {
    #[allow(
        dead_code,
        reason = "standalone queues in tests; session queues use with_session"
    )]
    fn new(limit: usize) -> Arc<Self> {
        Self::with_session(limit, None)
    }

    fn with_session(limit: usize, session_bytes: Option<Arc<AtomicUsize>>) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(QueueState {
                messages: VecDeque::new(),
                queued: 0,
                closed: false,
            }),
            space: Condvar::new(),
            limit,
            session_bytes,
        })
    }

    fn charge(&self, len: usize) {
        if let Some(counter) = &self.session_bytes {
            counter.fetch_add(len, Ordering::Relaxed);
        }
    }

    fn release(&self, len: usize) {
        if let Some(counter) = &self.session_bytes {
            counter.fetch_sub(len, Ordering::Relaxed);
        }
    }

    fn push(&self, msg: Msg) -> Push {
        let mut state = match self.state.lock() {
            Ok(state) => state,
            Err(poisoned) => poisoned.into_inner(),
        };
        if state.closed {
            return Push::Closed;
        }
        // The demux thread is shared: a stream that overruns its queue is reset, never waited on.
        if state.queued.saturating_add(msg.data.len()) > self.limit {
            return Push::Full;
        }
        state.queued += msg.data.len();
        let charged = msg.data.len();
        state.messages.push_back(msg);
        self.charge(charged);
        drop(state);
        self.space.notify_all();
        Push::Queued
    }

    /// Smux has no per-stream window, so a burst is backpressure rather than a reset: the demux
    /// waits until the reader drains a slot, as the reference's stream does.
    fn push_blocking(&self, msg: Msg) -> Push {
        let mut state = match self.state.lock() {
            Ok(state) => state,
            Err(poisoned) => poisoned.into_inner(),
        };
        // A stalled consumer must not wedge the shared demux forever: after one handshake budget the burst is shed (reset path), never queued past the session budget.
        let deadline = std::time::Instant::now() + crate::budgets::handshake();
        loop {
            if state.closed {
                return Push::Closed;
            }
            if state.queued.saturating_add(msg.data.len()) <= self.limit {
                state.queued += msg.data.len();
                let charged = msg.data.len();
                state.messages.push_back(msg);
                self.charge(charged);
                drop(state);
                self.space.notify_all();
                return Push::Queued;
            }
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                return Push::Full;
            }
            state = match self.space.wait_timeout(state, remaining) {
                Ok((state, _)) => state,
                Err(poisoned) => poisoned.into_inner().0,
            };
        }
    }

    fn pop(&self) -> Option<Msg> {
        let mut state = match self.state.lock() {
            Ok(state) => state,
            Err(poisoned) => poisoned.into_inner(),
        };
        while state.messages.is_empty() && !state.closed {
            state = match self.space.wait(state) {
                Ok(state) => state,
                Err(poisoned) => poisoned.into_inner(),
            };
        }
        let msg = state.messages.pop_front()?;
        state.queued -= msg.data.len();
        let released = msg.data.len();
        self.release(released);
        drop(state);
        self.space.notify_all();
        Some(msg)
    }

    fn try_pop(&self) -> Option<Msg> {
        let mut state = match self.state.lock() {
            Ok(state) => state,
            Err(poisoned) => poisoned.into_inner(),
        };
        let msg = state.messages.pop_front()?;
        state.queued -= msg.data.len();
        let released = msg.data.len();
        self.release(released);
        drop(state);
        self.space.notify_all();
        Some(msg)
    }

    fn is_closed(&self) -> bool {
        match self.state.lock() {
            Ok(state) => state.closed,
            Err(poisoned) => poisoned.into_inner().closed,
        }
    }

    fn close(&self) {
        let mut state = match self.state.lock() {
            Ok(state) => state,
            Err(poisoned) => poisoned.into_inner(),
        };
        state.closed = true;
        drop(state);
        self.space.notify_all();
    }
}

struct Sink {
    queue: Arc<Queue>,
    window: Arc<Window>,
    closed: Arc<AtomicBool>,
    reset: Arc<AtomicBool>,
    awaiting_status: bool,
    remote_end: bool,
    local_end: bool,
}

pub(crate) struct Replies {
    queue: Arc<Queue>,
    inner: Arc<Inner>,
    id: u32,
}

impl Replies {
    /// A reply, blocking until one is queued. The caller settles its window credit once the bytes
    /// are out: a credit write blocks on the carrier's writer and must not hold a collected batch.
    pub(crate) fn recv(&self) -> Result<Msg, std::sync::mpsc::RecvError> {
        self.queue.pop().ok_or(std::sync::mpsc::RecvError)
    }

    /// A reply already queued, for the downlink's drain behind `recv`.
    pub(crate) fn try_recv(&self) -> Option<Msg> {
        self.queue.try_pop()
    }

    /// Hands a served reply's window back to the peer.
    pub(crate) fn settle(&self, credit: usize) {
        self.inner.credit(self.id, credit);
    }

    /// Returns a written reply's frame buffer to the session for the parser's next frame.
    #[cfg(any(test, not(feature = "mux-zero-copy")))]
    pub(crate) fn recycle(&self, data: Vec<u8>) {
        self.inner.return_frame(data);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    Client,
    Server,
}

fn defer_close(close: Arc<dyn Fn() + Send + Sync>) {
    let callback = Arc::clone(&close);
    if std::thread::Builder::new()
        .name("singmux-close".to_owned())
        .spawn(move || close())
        .is_err()
    {
        callback();
    }
}

/// A frame's head and body in one `write_vectored` where the layer below takes a vector, so a
/// carrier write is one syscall instead of two; a layer that takes one slice per call (a TLS
/// wrapper) walks the same bytes through the loop.
fn write_two<W: Write + ?Sized>(write: &mut W, first: &[u8], second: &[u8]) -> io::Result<()> {
    let mut head = first;
    let mut tail = second;
    loop {
        let bufs = [IoSlice::new(head), IoSlice::new(tail)];
        let written = match write.write_vectored(&bufs) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(written) => written,
            Err(ref error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        let head_taken = written.min(head.len());
        head = &head[head_taken..];
        let tail_taken = (written - head_taken).min(tail.len());
        tail = &tail[tail_taken..];
        if head.is_empty() && tail.is_empty() {
            return Ok(());
        }
    }
}

struct Inner {
    protocol: Protocol,
    role: Role,
    write: Mutex<Box<dyn Write + Send>>,
    sinks: Mutex<HashMap<u32, Sink>>,
    resets: Mutex<Option<SyncSender<u32>>>,
    refusals: Mutex<Option<SyncSender<u32>>>,
    credits: Mutex<Option<SyncSender<()>>>,
    pending_credit: AtomicUsize,
    /// Resets queued or draining: admission counts them against the stream cap so churn cannot fill the bounded reset channel and close unrelated streams.
    pending_resets: AtomicUsize,
    /// Queued payload bytes across every stream queue of this session, charged on push and released on pop/drop.
    queued_bytes: Arc<AtomicUsize>,
    accept_tx: Mutex<Option<SyncSender<Stream>>>,
    accept_rx: Mutex<Receiver<Stream>>,
    next_id: AtomicU32,
    initial_window: Mutex<i64>,
    connection_window: Window,
    recv_window: Window,
    peer_max: AtomicUsize,
    dead: AtomicBool,
    finished: AtomicBool,
    close: Arc<dyn Fn() + Send + Sync>,
    decoder: Mutex<h2::Decoder>,
    frame_pool: Mutex<Vec<Vec<u8>>>,
    self_ref: OnceLock<Weak<Inner>>,
}

impl Inner {
    fn start(
        protocol: Protocol,
        role: Role,
        read: Box<dyn Read + Send>,
        write: Box<dyn Write + Send>,
        close: Arc<dyn Fn() + Send + Sync>,
    ) -> Option<Arc<Self>> {
        let cap = if protocol == Protocol::H2Mux {
            H2_MAX_STREAMS
        } else {
            MAX_STREAMS
        };
        let (accept_tx, accept_rx) = sync_channel(cap);
        let inner = Arc::new(Self {
            protocol,
            role,
            write: Mutex::new(write),
            sinks: Mutex::new(HashMap::new()),
            resets: Mutex::new(None),
            refusals: Mutex::new(None),
            credits: Mutex::new(None),
            pending_credit: AtomicUsize::new(0),
            pending_resets: AtomicUsize::new(0),
            queued_bytes: Arc::new(AtomicUsize::new(0)),
            accept_tx: Mutex::new(Some(accept_tx)),
            accept_rx: Mutex::new(accept_rx),
            next_id: AtomicU32::new(if role == Role::Client { 1 } else { 2 }),
            initial_window: Mutex::new(match protocol {
                Protocol::Smux => i64::MAX,
                Protocol::Yamux => YAMUX_STREAM_WINDOW,
                Protocol::H2Mux => 65_535,
            }),
            connection_window: Window::new(if protocol == Protocol::H2Mux {
                65_535
            } else {
                i64::MAX
            }),
            recv_window: Window::new(if protocol == Protocol::H2Mux {
                H2_WINDOW
            } else {
                i64::MAX
            }),
            peer_max: AtomicUsize::new(usize::MAX),
            dead: AtomicBool::new(false),
            finished: AtomicBool::new(false),
            close,
            decoder: Mutex::new(h2::Decoder::default()),
            frame_pool: Mutex::new(Vec::new()),
            self_ref: OnceLock::new(),
        });
        let _ = inner.self_ref.set(Arc::downgrade(&inner));
        if protocol == Protocol::H2Mux {
            if role == Role::Client {
                inner.write_raw(h2::MAGIC).ok()?;
            }
            inner.write_settings().ok()?;
        }
        let reader = Arc::clone(&inner);
        std::thread::spawn(move || reader.read_loop(read));
        Some(inner)
    }

    fn write_raw(&self, bytes: &[u8]) -> io::Result<()> {
        let mut write = match self.write.lock() {
            Ok(write) => write,
            Err(poisoned) => poisoned.into_inner(),
        };
        if self.dead() {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        let result = write.write_all(bytes).and_then(|()| write.flush());
        if result.is_err() {
            self.dead.store(true, Ordering::Relaxed);
        }
        drop(write);
        if result.is_err() {
            self.finish();
        }
        result
    }

    fn write_settings(&self) -> io::Result<()> {
        if self.protocol != Protocol::H2Mux {
            return Ok(());
        }
        let mut settings = Vec::with_capacity(6 * 3);
        settings.extend_from_slice(&H2_SETTINGS_INITIAL.to_be_bytes());
        settings.extend_from_slice(&(H2_WINDOW as u32).to_be_bytes());
        settings.extend_from_slice(&H2_SETTINGS_MAX_CONCURRENT.to_be_bytes());
        settings.extend_from_slice(&(H2_MAX_STREAMS as u32).to_be_bytes());
        settings.extend_from_slice(&H2_SETTINGS_MAX_FRAME.to_be_bytes());
        settings.extend_from_slice(&(H2_FRAME_CAP as u32).to_be_bytes());
        let mut frame = Vec::with_capacity(9 + settings.len() + 13);
        frame.extend_from_slice(&h2::frame_head(settings.len(), h2::T_SETTINGS, 0, 0));
        frame.extend_from_slice(&settings);
        frame.extend_from_slice(&h2::frame_head(4, h2::T_WINDOW, 0, 0));
        frame.extend_from_slice(&((H2_WINDOW - 65_535) as u32).to_be_bytes());
        self.write_raw(&frame)
    }

    fn open(&self, _target: &Destination, expect_status: bool) -> Option<Stream> {
        if self.role != Role::Client || self.dead() {
            return None;
        }
        if self.protocol == Protocol::H2Mux && !self.can_attach() {
            return None;
        }
        let id = match self.protocol {
            Protocol::Smux => self.next_id.fetch_add(2, Ordering::Relaxed) + 2,
            Protocol::Yamux | Protocol::H2Mux => self.next_id.fetch_add(2, Ordering::Relaxed),
        };
        let stream = self.attach(id)?;
        if expect_status {
            self.expect_status(id);
        }
        let opened = match self.protocol {
            Protocol::Smux => self.write_frame(&smux_head(SMUX_SYN, id, 0), &[]),
            Protocol::Yamux => self.write_frame(
                // The receive queue reserves only the implicit 256 KiB, so the SYN grants no increment above it.
                &yamux_head(YAMUX_WINDOW, YAMUX_SYN, id, 0),
                &[],
            ),
            Protocol::H2Mux => self.write_headers(id, true),
        };
        if !opened {
            self.release(id);
            return None;
        }
        Some(stream)
    }

    fn attach(&self, id: u32) -> Option<Stream> {
        // Stream id 0 is the connection id in every mux variant: peer SYNs/HEADERS naming it never attach.
        if id == 0 {
            return None;
        }
        let queue = Queue::with_session(
            match self.protocol {
                Protocol::Smux => 64 * 1024,
                Protocol::Yamux => YAMUX_STREAM_WINDOW as usize,
                Protocol::H2Mux => H2_WINDOW as usize,
            },
            Some(Arc::clone(&self.queued_bytes)),
        );
        let mut sinks = match self.sinks.lock() {
            Ok(sinks) => sinks,
            Err(poisoned) => poisoned.into_inner(),
        };
        if sinks.contains_key(&id) {
            return None;
        }
        let initial = match self.initial_window.lock() {
            Ok(window) => window,
            Err(poisoned) => poisoned.into_inner(),
        };
        let window = Arc::new(Window::new(*initial));
        let closed = Arc::new(AtomicBool::new(false));
        let reset = Arc::new(AtomicBool::new(false));
        sinks.insert(
            id,
            Sink {
                queue: Arc::clone(&queue),
                window: Arc::clone(&window),
                closed: Arc::clone(&closed),
                reset: Arc::clone(&reset),
                awaiting_status: false,
                remote_end: false,
                local_end: false,
            },
        );
        drop(sinks);
        drop(initial);
        Some(Stream {
            inner: self.clone_handle(),
            id,
            replies: Some(queue),
            request: Vec::new(),
            request_sent: AtomicBool::new(false),
            closed,
            reset,
            window,
            buffer: Mutex::new(ReadState::default()),
            read_done: false,
        })
    }

    fn clone_handle(&self) -> Arc<Inner> {
        self.self_ref
            .get()
            .and_then(Weak::upgrade)
            .unwrap_or_else(|| panic!("session handle was not installed"))
    }

    fn accept(&self) -> Option<Stream> {
        match self.accept_rx.lock() {
            Ok(receiver) => receiver.recv().ok(),
            Err(poisoned) => poisoned.into_inner().recv().ok(),
        }
    }

    fn can_attach(&self) -> bool {
        let cap = if self.protocol == Protocol::H2Mux {
            H2_MAX_STREAMS.min(self.peer_max.load(Ordering::Relaxed))
        } else {
            MAX_STREAMS
        };
        let pending = self.pending_resets.load(Ordering::Acquire);
        self.sinks
            .lock()
            .is_ok_and(|sinks| sinks.len().saturating_add(pending) < cap)
    }

    fn expect_status(&self, id: u32) {
        let mut sinks = match self.sinks.lock() {
            Ok(sinks) => sinks,
            Err(poisoned) => poisoned.into_inner(),
        };
        if let Some(sink) = sinks.get_mut(&id) {
            sink.awaiting_status = true;
        }
    }

    #[cfg(test)]
    fn awaiting_status(&self, id: u32) -> bool {
        self.sinks
            .lock()
            .ok()
            .and_then(|sinks| sinks.get(&id).map(|sink| sink.awaiting_status))
            .unwrap_or(false)
    }

    fn offer(&self, stream: Stream) {
        let id = stream.id;
        let sender = match self.accept_tx.lock() {
            Ok(sender) => sender.as_ref().cloned(),
            Err(poisoned) => poisoned.into_inner().as_ref().cloned(),
        };
        if sender.is_none_or(|sender| sender.try_send(stream).is_err()) {
            self.release(id);
        }
    }

    fn dead(&self) -> bool {
        self.dead.load(Ordering::Relaxed)
    }

    fn write_frame(&self, head: &[u8], data: &[u8]) -> bool {
        self.write_frame_while(head, data, None, None)
    }

    fn write_frame_while(
        &self,
        head: &[u8],
        data: &[u8],
        closed: Option<&AtomicBool>,
        reset: Option<&AtomicBool>,
    ) -> bool {
        let mut write = match self.write.lock() {
            Ok(write) => write,
            Err(poisoned) => poisoned.into_inner(),
        };
        if self.dead()
            || closed.is_some_and(|closed| closed.load(Ordering::Relaxed))
            || reset.is_some_and(|reset| reset.load(Ordering::Relaxed))
        {
            return false;
        }
        let ok = write_two(&mut **write, head, data).is_ok() && write.flush().is_ok();
        if !ok {
            self.dead.store(true, Ordering::Relaxed);
        }
        drop(write);
        if !ok {
            self.finish();
        }
        ok
    }

    fn write_headers(&self, id: u32, request: bool) -> bool {
        let block = if request {
            &*CONNECT_HEADERS
        } else {
            &*STATUS_HEADERS
        };
        let mut frame = [0u8; 9 + 128];
        let total = 9 + block.len();
        frame[..9].copy_from_slice(&h2::frame_head(
            block.len(),
            h2::T_HEADERS,
            h2::F_END_HEADERS,
            id,
        ));
        frame[9..total].copy_from_slice(block);
        self.write_raw(&frame[..total]).is_ok()
    }

    fn send_data(
        &self,
        id: u32,
        data: &[u8],
        end: bool,
        closed: &AtomicBool,
        reset: &AtomicBool,
    ) -> bool {
        if data.is_empty() && !end {
            return true;
        }
        match self.protocol {
            Protocol::Smux => {
                let flags = if end { SMUX_FIN } else { SMUX_PSH };
                self.write_frame_while(
                    &smux_head(flags, id, data.len()),
                    data,
                    Some(closed),
                    Some(reset),
                )
            }
            Protocol::Yamux => {
                let flags = if end { YAMUX_FIN } else { 0 };
                self.write_frame_while(
                    &yamux_head(YAMUX_DATA, flags, id, data.len() as u32),
                    data,
                    Some(closed),
                    Some(reset),
                )
            }
            Protocol::H2Mux => {
                let flags = if end { h2::F_END } else { 0 };
                self.write_frame_while(
                    &h2::frame_head(data.len(), h2::T_DATA, flags, id),
                    data,
                    Some(closed),
                    Some(reset),
                )
            }
        }
    }

    fn send_end(&self, id: u32, reset: &AtomicBool) -> bool {
        match self.protocol {
            Protocol::Smux => {
                self.write_frame_while(&smux_head(SMUX_FIN, id, 0), &[], None, Some(reset))
            }
            Protocol::Yamux => self.write_frame_while(
                &yamux_head(YAMUX_WINDOW, YAMUX_FIN, id, 0),
                &[],
                None,
                Some(reset),
            ),
            Protocol::H2Mux => self.write_frame_while(
                &h2::frame_head(0, h2::T_DATA, h2::F_END, id),
                &[],
                None,
                Some(reset),
            ),
        }
    }

    fn send_reset(&self, id: u32) -> bool {
        match self.protocol {
            Protocol::Smux => self.write_frame(&smux_head(SMUX_FIN, id, 0), &[]),
            Protocol::Yamux => self.write_frame(&yamux_head(YAMUX_WINDOW, YAMUX_RST, id, 0), &[]),
            Protocol::H2Mux => {
                self.write_frame(&h2::frame_head(4, h2::T_RST, 0, id), &8u32.to_be_bytes())
            }
        }
    }

    /// The demux cannot wait on the carrier: resets drain on a thread of their own.
    fn defer_reset(&self, id: u32, reset: &AtomicBool) {
        if reset.swap(true, Ordering::Relaxed) {
            return;
        }
        let mut resets = match self.resets.lock() {
            Ok(resets) => resets,
            Err(poisoned) => poisoned.into_inner(),
        };
        if self.dead() {
            return;
        }
        if resets.is_some() {
            self.pending_resets.fetch_add(1, Ordering::AcqRel);
            let failed = resets
                .as_ref()
                .is_some_and(|sender| sender.try_send(id).is_err());
            if failed {
                self.pending_resets.fetch_sub(1, Ordering::AcqRel);
                drop(resets);
                self.finish_deferred();
            }
            return;
        }
        let (sender, pending) = sync_channel(RESET_QUEUE);
        let inner = Arc::downgrade(&self.clone_handle());
        let spawned = std::thread::Builder::new()
            .name("singmux-reset".to_owned())
            .spawn(move || {
                while let Ok(id) = pending.recv() {
                    let Some(inner) = inner.upgrade() else {
                        break;
                    };
                    inner.send_reset(id);
                    inner.pending_resets.fetch_sub(1, Ordering::AcqRel);
                }
            });
        if spawned.is_err() {
            drop(resets);
            self.finish_deferred();
            return;
        }
        *resets = Some(sender.clone());
        drop(resets);
        self.pending_resets.fetch_add(1, Ordering::AcqRel);
        if sender.try_send(id).is_err() {
            self.pending_resets.fetch_sub(1, Ordering::AcqRel);
        }
    }

    /// A refused SYN still owes the peer a reset, but the demux cannot wait on the carrier: a small
    /// separate queue drops refusals under a flood instead of letting them crowd out a stream's own
    /// reset or close a session that still has unrelated active streams.
    fn defer_refusal(&self, id: u32) {
        let mut refusals = match self.refusals.lock() {
            Ok(refusals) => refusals,
            Err(poisoned) => poisoned.into_inner(),
        };
        if self.dead() {
            return;
        }
        if let Some(sender) = refusals.as_ref() {
            let _ = sender.try_send(id);
            return;
        }
        let (sender, pending) = sync_channel(REFUSAL_QUEUE);
        let inner = Arc::downgrade(&self.clone_handle());
        let spawned = std::thread::Builder::new()
            .name("singmux-refuse".to_owned())
            .spawn(move || {
                while let Ok(id) = pending.recv() {
                    let Some(inner) = inner.upgrade() else {
                        break;
                    };
                    inner.send_reset(id);
                }
            });
        if spawned.is_err() {
            return;
        }
        *refusals = Some(sender.clone());
        let _ = sender.try_send(id);
    }

    fn defer_credit(&self, credit: usize) {
        if self.protocol != Protocol::H2Mux || credit == 0 {
            return;
        }
        self.recv_window
            .add(i64::try_from(credit).unwrap_or(i64::MAX));
        self.pending_credit.fetch_add(credit, Ordering::Relaxed);
        let mut credits = match self.credits.lock() {
            Ok(credits) => credits,
            Err(poisoned) => poisoned.into_inner(),
        };
        if self.dead() {
            return;
        }
        if credits.is_none() {
            let (sender, wake) = sync_channel(1);
            let inner = Arc::downgrade(&self.clone_handle());
            let spawned = std::thread::Builder::new()
                .name("singmux-credit".to_owned())
                .spawn(move || {
                    while wake.recv().is_ok() {
                        let Some(inner) = inner.upgrade() else {
                            break;
                        };
                        let credit = inner.pending_credit.swap(0, Ordering::Relaxed);
                        inner.send_connection_credit(credit);
                    }
                });
            if spawned.is_err() {
                drop(credits);
                self.finish();
                return;
            }
            *credits = Some(sender);
        }
        let disconnected = credits.as_ref().is_some_and(|wake| {
            matches!(
                wake.try_send(()),
                Err(std::sync::mpsc::TrySendError::Disconnected(()))
            )
        });
        if disconnected {
            drop(credits);
            self.finish();
        }
    }

    fn send_connection_credit(&self, credit: usize) {
        let mut left = credit;
        while left > 0 && self.protocol == Protocol::H2Mux {
            let amount = left.min(0x7fff_ffff);
            let mut frame = [0u8; 13];
            frame[..9].copy_from_slice(&h2::frame_head(4, h2::T_WINDOW, 0, 0));
            frame[9..].copy_from_slice(&u32::try_from(amount).unwrap().to_be_bytes());
            if self.write_raw(&frame).is_err() {
                self.finish();
                return;
            }
            left -= amount;
        }
    }

    fn release(&self, id: u32) {
        let sink = match self.sinks.lock() {
            Ok(mut sinks) => sinks.remove(&id),
            Err(poisoned) => poisoned.into_inner().remove(&id),
        };
        if let Some(sink) = sink {
            sink.closed.store(true, Ordering::Relaxed);
            sink.window.close();
            sink.queue.close();
            self.connection_window.notify_waiters();
        }
    }

    fn reap(&self, id: u32) {
        let sink = match self.sinks.lock() {
            Ok(mut sinks) => sinks.remove(&id),
            Err(poisoned) => poisoned.into_inner().remove(&id),
        };
        if let Some(sink) = sink {
            sink.closed.store(true, Ordering::Relaxed);
            sink.window.close();
            self.connection_window.notify_waiters();
        }
    }

    fn end_remote(&self, id: u32) {
        let done = {
            let Ok(mut sinks) = self.sinks.lock() else {
                return;
            };
            let Some(sink) = sinks.get_mut(&id) else {
                return;
            };
            sink.remote_end = true;
            sink.local_end
        };
        if done {
            self.reap(id);
        }
    }

    fn end_local(&self, id: u32) {
        let done = {
            let Ok(mut sinks) = self.sinks.lock() else {
                return;
            };
            let Some(sink) = sinks.get_mut(&id) else {
                return;
            };
            sink.local_end = true;
            sink.remote_end
        };
        if done {
            self.reap(id);
        }
    }

    fn deliver(&self, id: u32, data: &[u8], end: bool) {
        let _ = self.deliver_owned(id, data.to_vec(), end, data.len());
    }

    #[cfg(test)]
    fn deliver_credit(&self, id: u32, data: &[u8], end: bool, credit: usize) {
        let _ = self.deliver_owned(id, data.to_vec(), end, credit);
    }

    fn deliver_owned(
        &self,
        id: u32,
        mut data: Vec<u8>,
        end: bool,
        credit: usize,
    ) -> Option<Vec<u8>> {
        if self.protocol == Protocol::H2Mux
            && credit > 0
            && self.recv_window.take_now(credit) != credit
        {
            self.dead.store(true, Ordering::Relaxed);
            return Some(data);
        }
        let (queue, reset_stream, awaiting_status) = {
            let mut sinks = match self.sinks.lock() {
                Ok(sinks) => sinks,
                Err(poisoned) => poisoned.into_inner(),
            };
            let Some(sink) = sinks.get_mut(&id) else {
                drop(sinks);
                self.defer_credit(credit);
                return Some(data);
            };
            let awaiting = sink.awaiting_status;
            if awaiting && (!data.is_empty() || end) {
                sink.awaiting_status = false;
            }
            (Arc::clone(&sink.queue), Arc::clone(&sink.reset), awaiting)
        };
        let mut credit = if self.protocol == Protocol::Smux {
            0
        } else {
            credit
        };
        if awaiting_status {
            match data.first().copied() {
                Some(0) => {
                    self.credit(id, 1);
                    credit = credit.saturating_sub(1);
                    data.drain(..1);
                }
                Some(_) => {
                    self.defer_credit(credit);
                    self.release(id);
                    return Some(data);
                }
                None => {}
            }
        }
        if data.is_empty() && !end {
            if queue.is_closed() {
                self.defer_credit(credit);
                self.defer_reset(id, &reset_stream);
                self.release(id);
                return Some(data);
            }
            self.credit(id, credit);
            return Some(data);
        }
        if self.queued_bytes.load(Ordering::Relaxed) + data.len() > SESSION_QUEUE_CAP {
            self.defer_credit(credit);
            self.defer_reset(id, &reset_stream);
            self.release(id);
            return Some(data);
        }
        let msg = Msg { data, end, credit };
        let pushed = if self.protocol == Protocol::Smux {
            queue.push_blocking(msg)
        } else {
            queue.push(msg)
        };
        match pushed {
            Push::Queued => {
                if end {
                    queue.close();
                    self.end_remote(id);
                }
                None
            }
            Push::Full | Push::Closed => {
                self.defer_credit(credit);
                self.defer_reset(id, &reset_stream);
                self.release(id);
                None
            }
        }
    }

    fn take_window(&self, window: &Window, size: usize, closed: &AtomicBool) -> Option<usize> {
        match self.protocol {
            Protocol::Smux => Some(size),
            Protocol::Yamux => window.take_up_to(size),
            Protocol::H2Mux => {
                let connection = self
                    .connection_window
                    .take_up_to_while(size, Some(closed))?;
                let Some(stream) = window.take_up_to(connection) else {
                    self.connection_window
                        .add(i64::try_from(connection).unwrap_or(i64::MAX));
                    return None;
                };
                if stream < connection {
                    self.connection_window
                        .add(i64::try_from(connection - stream).unwrap_or(i64::MAX));
                }
                Some(stream)
            }
        }
    }

    fn refund_window(&self, window: &Window, size: usize) {
        let size = i64::try_from(size).unwrap_or(i64::MAX);
        if self.protocol != Protocol::Smux {
            window.add(size);
        }
        if self.protocol == Protocol::H2Mux {
            self.connection_window.add(size);
        }
    }

    fn take_frame(&self) -> Vec<u8> {
        match self.frame_pool.lock() {
            Ok(mut pool) => pool.pop().unwrap_or_default(),
            Err(poisoned) => poisoned.into_inner().pop().unwrap_or_default(),
        }
    }

    fn return_frame(&self, mut data: Vec<u8>) {
        data.clear();
        if data.capacity() == 0 || data.capacity() > 64 * 1024 {
            return;
        }
        match self.frame_pool.lock() {
            Ok(mut pool) => {
                if pool.len() < 8 {
                    pool.push(data);
                }
            }
            Err(poisoned) => {
                let mut pool = poisoned.into_inner();
                if pool.len() < 8 {
                    pool.push(data);
                }
            }
        }
    }

    fn credit(&self, id: u32, credit: usize) {
        if credit == 0 {
            return;
        }
        if self.protocol == Protocol::Yamux {
            let _ = self.write_frame(&yamux_head(YAMUX_WINDOW, 0, id, credit as u32), &[]);
        } else if self.protocol == Protocol::H2Mux {
            self.recv_window
                .add(i64::try_from(credit).unwrap_or(i64::MAX));
            let mut frames = [0u8; 26];
            frames[..9].copy_from_slice(&h2::frame_head(4, h2::T_WINDOW, 0, id));
            frames[9..13].copy_from_slice(&(credit as u32).to_be_bytes());
            frames[13..22].copy_from_slice(&h2::frame_head(4, h2::T_WINDOW, 0, 0));
            frames[22..26].copy_from_slice(&(credit as u32).to_be_bytes());
            let _ = self.write_raw(&frames);
        }
    }

    fn read_loop(self: Arc<Self>, read: Box<dyn Read + Send>) {
        match self.protocol {
            Protocol::Smux => self.smux_loop(read),
            Protocol::Yamux => self.yamux_loop(read),
            Protocol::H2Mux => self.h2_loop(read),
        }
        self.finish();
    }

    fn finish(&self) {
        if self.teardown() {
            (self.close)();
        }
    }

    fn finish_deferred(&self) {
        if self.teardown() {
            defer_close(Arc::clone(&self.close));
        }
    }

    fn teardown(&self) -> bool {
        self.dead.store(true, Ordering::Relaxed);
        if self.finished.swap(true, Ordering::Relaxed) {
            return false;
        }
        match self.resets.lock() {
            Ok(mut resets) => drop(resets.take()),
            Err(poisoned) => drop(poisoned.into_inner().take()),
        }
        match self.refusals.lock() {
            Ok(mut refusals) => drop(refusals.take()),
            Err(poisoned) => drop(poisoned.into_inner().take()),
        }
        match self.credits.lock() {
            Ok(mut credits) => drop(credits.take()),
            Err(poisoned) => drop(poisoned.into_inner().take()),
        }
        self.connection_window.close();
        self.recv_window.close();
        match self.accept_tx.lock() {
            Ok(mut sender) => drop(sender.take()),
            Err(poisoned) => drop(poisoned.into_inner().take()),
        }
        let unaccepted = match self.accept_rx.lock() {
            Ok(receiver) => receiver.try_iter().collect::<Vec<_>>(),
            Err(poisoned) => poisoned.into_inner().try_iter().collect(),
        };
        drop(unaccepted);
        let sinks = match self.sinks.lock() {
            Ok(mut sinks) => std::mem::take(&mut *sinks),
            Err(poisoned) => std::mem::take(&mut *poisoned.into_inner()),
        };
        for (_, sink) in sinks {
            sink.closed.store(true, Ordering::Relaxed);
            sink.window.close();
            sink.queue.close();
        }
        true
    }

    /// Read one frame payload in bounded chunks, growing only as bytes arrive: a peer-declared length never pre-sizes (or zero-fills) the whole buffer.
    fn read_payload(read: &mut dyn Read, len: usize, data: &mut Vec<u8>) -> bool {
        data.clear();
        while data.len() < len {
            let base = data.len();
            let want = (len - base).min(16 * 1024);
            data.resize(base + want, 0);
            if crate::proxy::read_exact(read, &mut data[base..]).is_err() {
                return false;
            }
        }
        true
    }

    fn smux_loop(&self, mut read: Box<dyn Read + Send>) {
        let mut head = [0u8; SMUX_FRAME];
        let mut data = Vec::new();
        loop {
            if self.dead() {
                return;
            }
            if crate::proxy::read_exact(&mut *read, &mut head).is_err() {
                return;
            }
            let len = usize::from(u16::from_le_bytes([head[2], head[3]]));
            let id = u32::from_le_bytes([head[4], head[5], head[6], head[7]]);
            if len > 0 && data.capacity() == 0 {
                data = self.take_frame();
            }
            if !Self::read_payload(&mut *read, len, &mut data) {
                return;
            }
            if self.dead() {
                return;
            }
            match head[1] {
                SMUX_SYN => {
                    if self.can_attach()
                        && let Some(stream) = self.attach(id)
                    {
                        self.offer(stream);
                    } else {
                        self.defer_refusal(id);
                    }
                }
                SMUX_PSH => {
                    let owned = std::mem::take(&mut data);
                    if let Some(back) = self.deliver_owned(id, owned, false, len) {
                        data = back;
                    }
                }
                SMUX_FIN => self.deliver(id, &[], true),
                SMUX_NOP => {}
                _ => return,
            }
        }
    }

    fn yamux_loop(&self, mut read: Box<dyn Read + Send>) {
        let mut head = [0u8; 12];
        let mut data = Vec::new();
        loop {
            if self.dead() {
                return;
            }
            if crate::proxy::read_exact(&mut *read, &mut head).is_err() {
                return;
            }
            if head[0] != 0 {
                return;
            }
            let kind = head[1];
            let flags = u16::from_be_bytes([head[2], head[3]]);
            let id = u32::from_be_bytes([head[4], head[5], head[6], head[7]]);
            let len = u32::from_be_bytes([head[8], head[9], head[10], head[11]]) as usize;
            if kind == YAMUX_DATA {
                if len > H2_FRAME_CAP {
                    return;
                }
                if len > 0 && data.capacity() == 0 {
                    data = self.take_frame();
                }
                if !Self::read_payload(&mut *read, len, &mut data) {
                    return;
                }
            }
            if self.dead() {
                return;
            }
            match kind {
                YAMUX_DATA => {
                    if flags & YAMUX_SYN != 0 {
                        if self.can_attach()
                            && let Some(stream) = self.attach(id)
                        {
                            self.offer(stream);
                            // The peer must learn the stream was accepted, the same as a WINDOW+SYN opens it.
                            let _ =
                                self.write_frame(&yamux_head(YAMUX_WINDOW, YAMUX_ACK, id, 0), &[]);
                        } else {
                            self.send_reset(id);
                            continue;
                        }
                    }
                    if flags & YAMUX_RST != 0 {
                        self.release(id);
                    } else {
                        let owned = std::mem::take(&mut data);
                        if let Some(back) =
                            self.deliver_owned(id, owned, flags & YAMUX_FIN != 0, len)
                        {
                            data = back;
                        }
                    }
                }
                YAMUX_WINDOW => {
                    if flags & YAMUX_SYN != 0 {
                        if self.can_attach()
                            && let Some(stream) = self.attach(id)
                        {
                            self.add_window(id, i64::from(len as u32));
                            self.offer(stream);
                            let _ =
                                self.write_frame(&yamux_head(YAMUX_WINDOW, YAMUX_ACK, id, 0), &[]);
                        } else {
                            self.send_reset(id);
                        }
                    } else if flags & YAMUX_RST != 0 {
                        self.release(id);
                    } else {
                        self.add_window(id, i64::from(len as u32));
                        if flags & YAMUX_FIN != 0 {
                            self.deliver(id, &[], true);
                        }
                    }
                }
                YAMUX_PING => {
                    if flags & YAMUX_SYN != 0 {
                        let _ = self
                            .write_frame(&yamux_head(YAMUX_PING, YAMUX_ACK, 0, len as u32), &[]);
                    }
                }
                _ => return,
            }
        }
    }

    fn add_window(&self, id: u32, delta: i64) {
        let _ = self.add_window_within(id, delta, i64::MAX);
    }

    fn add_window_within(&self, id: u32, delta: i64, max: i64) -> bool {
        if let Ok(sinks) = self.sinks.lock()
            && let Some(sink) = sinks.get(&id)
        {
            return sink.window.add_within(delta, max);
        }
        true
    }

    #[allow(clippy::too_many_lines)]
    fn h2_loop(&self, mut read: Box<dyn Read + Send>) {
        if self.role == Role::Server {
            let mut magic = [0u8; 24];
            if crate::proxy::read_exact(&mut *read, &mut magic).is_err() || magic != *h2::MAGIC {
                return;
            }
        }
        let mut continuation: Option<(u32, Vec<u8>, bool)> = None;
        let mut body = Vec::new();
        loop {
            if self.dead() {
                return;
            }
            let Some((len, kind, flags, id)) = h2::read_head(&mut *read) else {
                return;
            };
            if len > H2_FRAME_CAP {
                return;
            }
            if len > 0 && body.capacity() == 0 {
                body = self.take_frame();
            }
            if !Self::read_payload(&mut *read, len, &mut body) {
                return;
            }
            if self.dead() {
                return;
            }
            if continuation
                .as_ref()
                .is_some_and(|(stream, _, _)| kind != h2::T_CONT || id != *stream)
                || (continuation.is_none() && kind == h2::T_CONT)
            {
                self.dead.store(true, Ordering::Relaxed);
                return;
            }
            match kind {
                h2::T_SETTINGS => {
                    if id != 0 {
                        self.dead.store(true, Ordering::Relaxed);
                        return;
                    }
                    if flags & h2::F_ACK == 0 {
                        self.h2_settings(&body[..len]);
                        let _ =
                            self.write_frame(&h2::frame_head(0, h2::T_SETTINGS, h2::F_ACK, 0), &[]);
                    }
                }
                h2::T_WINDOW => {
                    if len != 4 {
                        self.dead.store(true, Ordering::Relaxed);
                        return;
                    }
                    if len == 4 {
                        let delta = i64::from(
                            u32::from_be_bytes(body[..4].try_into().unwrap()) & 0x7fff_ffff,
                        );
                        if !self.h2_window(id, delta) {
                            self.dead.store(true, Ordering::Relaxed);
                            return;
                        }
                    }
                }
                h2::T_DATA => {
                    let end = flags & h2::F_END != 0;
                    if flags & h2::F_PADDED == 0 {
                        let owned = std::mem::take(&mut body);
                        if let Some(back) = self.deliver_owned(id, owned, end, len) {
                            body = back;
                        }
                    } else {
                        let (start, stop) = h2_data_range(flags, &body[..len]);
                        let mut owned = std::mem::take(&mut body);
                        owned.copy_within(start..stop, 0);
                        owned.truncate(stop - start);
                        if let Some(back) = self.deliver_owned(id, owned, end, len) {
                            body = back;
                        }
                    }
                }
                h2::T_HEADERS => {
                    let block = h2_headers(flags, &body[..len]);
                    if block.len() > h2::HEAD_CAP {
                        return;
                    }
                    let end = flags & h2::F_END != 0;
                    if flags & h2::F_END_HEADERS == 0 {
                        continuation = Some((id, block.to_vec(), end));
                    } else {
                        self.h2_headers(id, block, end);
                    }
                }
                h2::T_CONT => {
                    if let Some((stream, mut block, end)) = continuation.take() {
                        let next = h2_headers(flags, &body[..len]);
                        if block.len() + next.len() > h2::HEAD_CAP {
                            return;
                        }
                        block.extend_from_slice(next);
                        if flags & h2::F_END_HEADERS == 0 {
                            continuation = Some((stream, block, end));
                        } else {
                            self.h2_headers(stream, &block, end);
                        }
                    }
                }
                h2::T_RST => self.release(id),
                h2::T_PING => {
                    if len != 8 || id != 0 {
                        self.dead.store(true, Ordering::Relaxed);
                        return;
                    }
                    if flags & h2::F_ACK == 0 {
                        let _ = self.write_frame(
                            &h2::frame_head(len, h2::T_PING, h2::F_ACK, 0),
                            &body[..len],
                        );
                    }
                }
                h2::T_GOAWAY => return,
                _ => {}
            }
        }
    }

    fn h2_window(&self, id: u32, delta: i64) -> bool {
        if delta == 0 {
            return false;
        }
        if id == 0 {
            self.connection_window.add_within(delta, H2_MAX_WINDOW)
        } else {
            self.add_window_within(id, delta, H2_MAX_WINDOW)
        }
    }

    fn h2_settings(&self, body: &[u8]) {
        let mut at = 0;
        let mut initial = None;
        let mut max_concurrent = None;
        while at + 6 <= body.len() {
            let id = u16::from_be_bytes([body[at], body[at + 1]]);
            let value = u32::from_be_bytes(body[at + 2..at + 6].try_into().unwrap());
            if id == H2_SETTINGS_INITIAL {
                if i64::from(value) > H2_MAX_WINDOW {
                    self.dead.store(true, Ordering::Relaxed);
                    return;
                }
                initial = Some(i64::from(value));
            } else if id == H2_SETTINGS_MAX_CONCURRENT {
                max_concurrent = Some(value as usize);
            }
            at += 6;
        }
        if let Some(max) = max_concurrent {
            self.peer_max.store(max, Ordering::Relaxed);
        }
        let Some(initial) = initial else {
            return;
        };
        let sinks = match self.sinks.lock() {
            Ok(sinks) => sinks,
            Err(poisoned) => poisoned.into_inner(),
        };
        let mut window = match self.initial_window.lock() {
            Ok(window) => window,
            Err(poisoned) => poisoned.into_inner(),
        };
        let delta = initial - *window;
        *window = initial;
        if delta == 0 {
            return;
        }
        for sink in sinks.values() {
            if !sink.window.add_within(delta, H2_MAX_WINDOW) {
                self.dead.store(true, Ordering::Relaxed);
                return;
            }
        }
    }

    fn h2_headers(&self, id: u32, block: &[u8], end_stream: bool) {
        let mut status = None;
        let mut method = None;
        let mut decoder = match self.decoder.lock() {
            Ok(decoder) => decoder,
            Err(poisoned) => poisoned.into_inner(),
        };
        let block_ok = decoder.decode(block, &mut |name, value| {
            if name == b":status" {
                status = std::str::from_utf8(value)
                    .ok()
                    .and_then(|text| text.parse::<u16>().ok());
            } else if name == b":method" {
                method = Some(value == b"CONNECT");
            }
        });
        if block_ok.is_none() {
            return;
        }
        match self.role {
            Role::Server => {
                if method != Some(true)
                    || self.sinks.lock().is_ok_and(|sinks| sinks.contains_key(&id))
                    || !self.can_attach()
                    || end_stream
                {
                    self.send_reset(id);
                    return;
                }
                if !self.write_headers(id, false) {
                    return;
                }
                if let Some(stream) = self.attach(id) {
                    self.offer(stream);
                } else {
                    self.send_reset(id);
                }
            }
            Role::Client => {
                if status != Some(200) || end_stream {
                    self.deliver(id, &[], true);
                }
            }
        }
    }
}

fn smux_head(cmd: u8, id: u32, len: usize) -> [u8; SMUX_FRAME] {
    let mut head = [0u8; SMUX_FRAME];
    head[0] = 1;
    head[1] = cmd;
    head[2..4].copy_from_slice(&(len as u16).to_le_bytes());
    head[4..].copy_from_slice(&id.to_le_bytes());
    head
}

fn yamux_head(kind: u8, flags: u16, id: u32, len: u32) -> [u8; 12] {
    let mut head = [0u8; 12];
    head[0] = 0;
    head[1] = kind;
    head[2..4].copy_from_slice(&flags.to_be_bytes());
    head[4..8].copy_from_slice(&id.to_be_bytes());
    head[8..].copy_from_slice(&len.to_be_bytes());
    head
}

fn h2_data_range(flags: u8, body: &[u8]) -> (usize, usize) {
    if flags & h2::F_PADDED == 0 {
        return (0, body.len());
    }
    let Some((&pad, rest)) = body.split_first() else {
        return (0, 0);
    };
    let pad = usize::from(pad);
    if pad > rest.len() {
        return (0, 0);
    }
    (1, 1 + rest.len() - pad)
}

fn h2_headers(flags: u8, body: &[u8]) -> &[u8] {
    let mut rest = body;
    if flags & h2::F_PADDED != 0 && !rest.is_empty() {
        let pad = usize::from(rest[0]);
        rest = &rest[1..];
        if pad > rest.len() {
            return &[];
        }
        rest = &rest[..rest.len() - pad];
    }
    if flags & h2::F_PRIORITY != 0 && rest.len() >= 5 {
        rest = &rest[5..];
    }
    rest
}

#[derive(Default)]
struct ReadState {
    buffer: VecDeque<Msg>,
    at: usize,
}

pub(crate) struct Stream {
    inner: Arc<Inner>,
    id: u32,
    replies: Option<Arc<Queue>>,
    request: Vec<u8>,
    request_sent: AtomicBool,
    closed: Arc<AtomicBool>,
    reset: Arc<AtomicBool>,
    window: Arc<Window>,
    buffer: Mutex<ReadState>,
    read_done: bool,
}

impl Stream {
    pub(crate) fn send(&self, data: &[u8]) -> bool {
        if self.closed.load(Ordering::Relaxed) {
            return false;
        }
        if !self.request_sent.swap(true, Ordering::Relaxed)
            && !self.request.is_empty()
            && !self.write_windowed(&self.request)
        {
            return false;
        }
        self.write_windowed(data)
    }

    fn write_windowed(&self, data: &[u8]) -> bool {
        let mut offset = 0;
        while offset < data.len() {
            let left = data.len() - offset;
            let chunk = match self.inner.protocol {
                Protocol::Smux => left.min(SMUX_DATA_MAX),
                Protocol::Yamux | Protocol::H2Mux => left.min(H2_DATA_MAX),
            };
            let Some(taken) = self.inner.take_window(&self.window, chunk, &self.closed) else {
                return false;
            };
            if self.closed.load(Ordering::Relaxed) {
                self.inner.refund_window(&self.window, taken);
                return false;
            }
            if !self.write_chunk(&data[offset..offset + taken]) {
                self.inner.refund_window(&self.window, taken);
                return false;
            }
            offset += taken;
        }
        true
    }

    fn write_chunk(&self, data: &[u8]) -> bool {
        self.inner
            .send_data(self.id, data, false, &self.closed, &self.reset)
    }

    pub(crate) fn take_replies(&mut self) -> Option<Replies> {
        self.replies.take().map(|queue| Replies {
            queue,
            inner: Arc::clone(&self.inner),
            id: self.id,
        })
    }

    pub(crate) fn writer(&self) -> StreamWriter {
        StreamWriter {
            inner: Arc::clone(&self.inner),
            id: self.id,
            closed: Arc::clone(&self.closed),
            reset: Arc::clone(&self.reset),
            window: Arc::clone(&self.window),
        }
    }

    pub(crate) fn finish(&self) {
        let first = !self.closed.swap(true, Ordering::Relaxed);
        self.window.close();
        self.inner.connection_window.notify_waiters();
        if first {
            self.inner.send_end(self.id, &self.reset);
        }
        self.inner.end_local(self.id);
    }

    pub(crate) fn reset(&self) {
        self.closed.store(true, Ordering::Relaxed);
        if !self.reset.swap(true, Ordering::Relaxed) {
            self.inner.send_reset(self.id);
        }
        self.window.close();
        self.inner.release(self.id);
    }
}

impl Read for Stream {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        let mut state = match self.buffer.lock() {
            Ok(state) => state,
            Err(poisoned) => poisoned.into_inner(),
        };
        loop {
            if state.buffer.front().is_some() {
                if let Some(msg) = state.buffer.pop_front_if(|front| front.data.is_empty()) {
                    if msg.end {
                        self.read_done = true;
                    }
                    self.inner.credit(self.id, msg.credit);
                    self.inner.return_frame(msg.data);
                    if self.read_done && state.buffer.is_empty() {
                        return Ok(0);
                    }
                    continue;
                }
                let (take, done) = {
                    let front = state.buffer.front().expect("front");
                    let take = (front.data.len() - state.at).min(out.len());
                    out[..take].copy_from_slice(&front.data[state.at..state.at + take]);
                    (take, state.at + take == front.data.len())
                };
                state.at += take;
                if done {
                    let msg = state.buffer.pop_front().expect("front");
                    state.at = 0;
                    if msg.end {
                        self.read_done = true;
                    }
                    self.inner.credit(self.id, msg.credit);
                    self.inner.return_frame(msg.data);
                }
                return Ok(take);
            }
            if self.read_done {
                return Ok(0);
            }
            let Some(replies) = self.replies.clone() else {
                return Ok(0);
            };
            drop(state);
            let Some(msg) = replies.pop() else {
                self.read_done = true;
                return Ok(0);
            };
            state = match self.buffer.lock() {
                Ok(state) => state,
                Err(poisoned) => poisoned.into_inner(),
            };
            state.buffer.push_back(msg);
        }
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        if !self.closed.load(Ordering::Relaxed) {
            self.finish();
        }
        self.inner.release(self.id);
        let mut credit = 0;
        {
            let mut state = match self.buffer.lock() {
                Ok(state) => state,
                Err(poisoned) => poisoned.into_inner(),
            };
            for msg in state.buffer.drain(..) {
                credit += msg.credit;
                self.inner.return_frame(msg.data);
            }
            state.at = 0;
        }
        if let Some(replies) = self.replies.take() {
            while let Some(msg) = replies.try_pop() {
                credit += msg.credit;
                self.inner.return_frame(msg.data);
            }
        }
        self.inner.defer_credit(credit);
    }
}

impl Drop for Replies {
    fn drop(&mut self) {
        let mut credit = 0;
        while let Some(msg) = self.queue.try_pop() {
            credit += msg.credit;
            self.inner.return_frame(msg.data);
        }
        self.inner.defer_credit(credit);
    }
}

pub(crate) struct StreamWriter {
    inner: Arc<Inner>,
    id: u32,
    closed: Arc<AtomicBool>,
    reset: Arc<AtomicBool>,
    window: Arc<Window>,
}

impl StreamWriter {
    fn finish(&self) {
        let first = !self.closed.swap(true, Ordering::Relaxed);
        self.window.close();
        self.inner.connection_window.notify_waiters();
        if first {
            self.inner.send_end(self.id, &self.reset);
        }
        self.inner.end_local(self.id);
    }
}

fn short_write(offset: usize) -> io::Result<usize> {
    if offset > 0 {
        Ok(offset)
    } else {
        Err(io::ErrorKind::BrokenPipe.into())
    }
}

impl Write for StreamWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.closed.load(Ordering::Relaxed) {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        let mut offset = 0;
        while offset < data.len() {
            let left = data.len() - offset;
            let chunk = match self.inner.protocol {
                Protocol::Smux => left.min(SMUX_DATA_MAX),
                Protocol::Yamux | Protocol::H2Mux => left.min(H2_DATA_MAX),
            };
            let Some(taken) = self.inner.take_window(&self.window, chunk, &self.closed) else {
                return short_write(offset);
            };
            if self.closed.load(Ordering::Relaxed) {
                self.inner.refund_window(&self.window, taken);
                return short_write(offset);
            }
            if !self.inner.send_data(
                self.id,
                &data[offset..offset + taken],
                false,
                &self.closed,
                &self.reset,
            ) {
                self.inner.refund_window(&self.window, taken);
                return short_write(offset);
            }
            offset += taken;
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for StreamWriter {
    fn drop(&mut self) {
        self.finish();
    }
}

pub(crate) struct Client {
    session: Arc<Inner>,
}

impl Client {
    pub(crate) fn connect(
        protocol: Protocol,
        padding: bool,
        read: Box<dyn Read + Send>,
        write: Box<dyn Write + Send>,
        close: Arc<dyn Fn() + Send + Sync>,
    ) -> Option<Self> {
        let mut write = write;
        write_request(&mut write, protocol, padding).ok()?;
        let (read, write): (Box<dyn Read + Send>, Box<dyn Write + Send>) = if padding {
            (
                Box::new(PaddedReader::new(read)),
                Box::new(PaddedWriter::new(write)),
            )
        } else {
            (read, write)
        };
        let session = Inner::start(protocol, Role::Client, read, write, close)?;
        Some(Self { session })
    }
}

pub(crate) struct Flow {
    stream: Stream,
}

impl Flow {
    pub(crate) fn send(&self, data: &[u8]) -> bool {
        self.stream.send(data)
    }

    pub(crate) fn take_replies(&mut self) -> Option<Replies> {
        self.stream.take_replies()
    }

    pub(crate) fn end_upload(&self) {
        self.stream.finish();
    }

    pub(crate) fn close(self) {
        self.stream.finish();
    }
}

/// A connected datagram stream: every write is one `[u16 len][payload]` frame, and the reader
/// hands each reply to the association that owns the flow.
pub(crate) struct UdpFlow {
    writer: Mutex<StreamWriter>,
    closed: Arc<AtomicBool>,
    stopped: Arc<AtomicBool>,
}

impl UdpFlow {
    pub(crate) fn send(&self, data: &[u8]) -> bool {
        if data.len() > u16::MAX as usize || self.closed.load(Ordering::Relaxed) {
            return false;
        }
        let mut frame = Vec::with_capacity(2 + data.len());
        frame.extend_from_slice(&(data.len() as u16).to_be_bytes());
        frame.extend_from_slice(data);
        let mut writer = match self.writer.lock() {
            Ok(writer) => writer,
            Err(poisoned) => poisoned.into_inner(),
        };
        writer.write_all(&frame).is_ok()
    }

    pub(crate) fn close(self) {
        self.stopped.store(true, Ordering::Relaxed);
        let writer = match self.writer.into_inner() {
            Ok(writer) => writer,
            Err(poisoned) => poisoned.into_inner(),
        };
        writer.finish();
        writer.inner.release(writer.id);
    }
}

pub(crate) struct Server {
    session: Arc<Inner>,
}

impl Server {
    pub(crate) fn accept(
        mut read: Box<dyn Read + Send>,
        write: Box<dyn Write + Send>,
        close: Arc<dyn Fn() + Send + Sync>,
    ) -> Option<Self> {
        let (protocol, padding) = read_request(&mut *read)?;
        let (read, write): (Box<dyn Read + Send>, Box<dyn Write + Send>) = if padding {
            (
                Box::new(PaddedReader::new(read)),
                Box::new(PaddedWriter::new(write)),
            )
        } else {
            (read, write)
        };
        let session = Inner::start(protocol, Role::Server, read, write, close)?;
        Some(Self { session })
    }

    pub(crate) fn next(&self) -> Option<Stream> {
        self.session.accept()
    }
}

pub(crate) struct Pool {
    protocol: Protocol,
    padding: bool,
    cap: usize,
    open: Box<dyn Fn() -> Option<Uplink> + Send + Sync>,
    sessions: Mutex<Vec<Arc<Inner>>>,
}

impl std::fmt::Debug for Pool {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Pool")
            .field("protocol", &self.protocol)
            .field("padding", &self.padding)
            .field("cap", &self.cap)
            .finish_non_exhaustive()
    }
}

impl Pool {
    pub(crate) fn new(
        protocol: Protocol,
        padding: bool,
        cap: usize,
        open: impl Fn() -> Option<Uplink> + Send + Sync + 'static,
    ) -> Arc<Self> {
        Arc::new(Self {
            protocol,
            padding,
            cap: cap.max(1),
            open: Box::new(open),
            sessions: Mutex::new(Vec::new()),
        })
    }

    pub(crate) fn dial(&self, target: &Destination) -> Option<Flow> {
        {
            let mut sessions = match self.sessions.lock() {
                Ok(sessions) => sessions,
                Err(poisoned) => poisoned.into_inner(),
            };
            sessions.retain(|session| !session.dead());
            for session in sessions.iter() {
                if stream_count(session) >= self.cap {
                    continue;
                }
                if let Some(flow) = open_on(session, target) {
                    return Some(flow);
                }
            }
        }
        let uplink = (self.open)()?;
        let session = Client::connect(
            self.protocol,
            self.padding,
            uplink.read,
            uplink.write,
            uplink.close,
        )?;
        let Some(flow) = open_on(&session.session, target) else {
            session.session.finish();
            return None;
        };
        let mut sessions = match self.sessions.lock() {
            Ok(sessions) => sessions,
            Err(poisoned) => poisoned.into_inner(),
        };
        sessions.retain(|session| !session.dead());
        sessions.push(session.session);
        Some(flow)
    }

    pub(crate) fn dial_udp(&self, target: &Destination, deliver: &Deliver) -> Option<UdpFlow> {
        {
            let mut sessions = match self.sessions.lock() {
                Ok(sessions) => sessions,
                Err(poisoned) => poisoned.into_inner(),
            };
            sessions.retain(|session| !session.dead());
            for session in sessions.iter() {
                if stream_count(session) >= self.cap {
                    continue;
                }
                if let Some(flow) = open_udp_on(session, target, deliver) {
                    return Some(flow);
                }
            }
        }
        let uplink = (self.open)()?;
        let session = Client::connect(
            self.protocol,
            self.padding,
            uplink.read,
            uplink.write,
            uplink.close,
        )?;
        let Some(flow) = open_udp_on(&session.session, target, deliver) else {
            session.session.finish();
            return None;
        };
        let mut sessions = match self.sessions.lock() {
            Ok(sessions) => sessions,
            Err(poisoned) => poisoned.into_inner(),
        };
        sessions.retain(|session| !session.dead());
        sessions.push(session.session);
        Some(flow)
    }
}

fn stream_count(session: &Inner) -> usize {
    session.sinks.lock().map_or(0, |sinks| sinks.len())
}

fn open_on(session: &Inner, target: &Destination) -> Option<Flow> {
    let mut stream = session.open(target, true)?;
    stream.request = encode_request(target, false);
    if !stream.send(&[]) {
        stream.reset();
        return None;
    }
    Some(Flow { stream })
}

fn open_udp_on(session: &Inner, target: &Destination, deliver: &Deliver) -> Option<UdpFlow> {
    let mut stream = session.open(target, false)?;
    stream.request = encode_request(target, true);
    if !stream.send(&[]) {
        stream.reset();
        return None;
    }
    let writer = stream.writer();
    let closed = Arc::clone(&stream.closed);
    let stopped = Arc::new(AtomicBool::new(false));
    let reader_stopped = Arc::clone(&stopped);
    let deliver = Arc::clone(deliver);
    std::thread::spawn(move || read_udp_packets(stream, &deliver, &reader_stopped));
    Some(UdpFlow {
        writer: Mutex::new(writer),
        closed,
        stopped,
    })
}

fn read_udp_packets(mut stream: Stream, deliver: &Deliver, stopped: &AtomicBool) {
    let mut status = [0u8; 1];
    if stream.read_exact(&mut status).is_err() || status[0] != 0 {
        return;
    }
    let mut data = Vec::new();
    loop {
        if stopped.load(Ordering::Relaxed) {
            return;
        }
        let mut head = [0u8; 2];
        if stream.read_exact(&mut head).is_err() {
            return;
        }
        let len = usize::from(u16::from_be_bytes(head));
        if data.len() < len {
            data.resize(len, 0);
        }
        if len > 0 && stream.read_exact(&mut data[..len]).is_err() {
            return;
        }
        if stopped.load(Ordering::Relaxed) {
            return;
        }
        deliver(&data[..len], None);
    }
}

fn encode_request(target: &Destination, udp: bool) -> Vec<u8> {
    let flags = if udp { FLAG_UDP } else { 0 };
    let mut out = Vec::with_capacity(3 + target.addr_len());
    out.extend_from_slice(&flags.to_be_bytes());
    target.push_addr(&mut out, 4, 3);
    out.extend_from_slice(&target.port().to_be_bytes());
    out
}

/// Decodes one stream request from a server-side stream without answering it: the caller sends
/// success only after the destination dials. A UDP request writes nothing until its first reply.
pub(crate) fn accept_request(stream: &mut Stream) -> Option<Request> {
    let mut flags = [0u8; 2];
    stream.read_exact(&mut flags).ok()?;
    let flags = u16::from_be_bytes(flags);
    // Validate flags before consuming the destination: a refused request must not swallow bytes the caller may still read.
    if flags & !(FLAG_UDP | FLAG_ADDR) != 0 {
        return None;
    }
    let udp = flags & FLAG_UDP != 0;
    let packet_addr = flags & FLAG_ADDR != 0;
    if !udp && packet_addr {
        return None;
    }
    let target = read_destination(stream)?;
    Some(Request {
        target,
        udp,
        packet_addr,
    })
}

/// Answers a TCP request after its dial succeeded; a failed dial resets the stream instead.
pub(crate) fn confirm_request(stream: &mut Stream) -> bool {
    stream.send(&[0])
}

fn read_destination(stream: &mut Stream) -> Option<Destination> {
    let mut kind = [0u8; 1];
    stream.read_exact(&mut kind).ok()?;
    match kind[0] {
        1 => {
            let mut body = [0u8; 4];
            stream.read_exact(&mut body).ok()?;
            let ip = std::net::Ipv4Addr::from(body);
            let mut port = [0u8; 2];
            stream.read_exact(&mut port).ok()?;
            Some(Destination::Address(std::net::SocketAddr::new(
                ip.into(),
                u16::from_be_bytes(port),
            )))
        }
        3 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).ok()?;
            if len[0] == 0 {
                return None;
            }
            let mut name = vec![0u8; usize::from(len[0])];
            stream.read_exact(&mut name).ok()?;
            let mut port = [0u8; 2];
            stream.read_exact(&mut port).ok()?;
            Some(Destination::Name(
                String::from_utf8(name).ok()?,
                u16::from_be_bytes(port),
            ))
        }
        4 => {
            let mut body = [0u8; 16];
            stream.read_exact(&mut body).ok()?;
            let ip = std::net::Ipv6Addr::from(body);
            let mut port = [0u8; 2];
            stream.read_exact(&mut port).ok()?;
            Some(Destination::Address(std::net::SocketAddr::new(
                ip.into(),
                u16::from_be_bytes(port),
            )))
        }
        _ => None,
    }
}

#[cfg(test)]
mod read_cost {
    use super::Inner;
    use std::io::{Cursor, Read};

    fn old(read: &mut dyn Read, len: usize, data: &mut Vec<u8>) -> bool {
        data.clear();
        let mut scratch = [0u8; 16 * 1024];
        let mut remaining = len;
        while remaining > 0 {
            let want = remaining.min(scratch.len());
            if crate::proxy::read_exact(read, &mut scratch[..want]).is_err() {
                return false;
            }
            data.extend_from_slice(&scratch[..want]);
            remaining -= want;
        }
        true
    }

    #[test]
    fn the_frame_read_costs_the_scratch_and_the_copy() {
        let payload = [7u8; 64];
        let mut data = Vec::new();
        assert!(old(&mut Cursor::new(payload), payload.len(), &mut data));
        assert_eq!(data, payload);
    }

    #[test]
    fn the_frame_read_reads_into_the_owned_buffer() {
        let payload = [7u8; 64];
        let mut data = Vec::new();
        assert!(Inner::read_payload(
            &mut Cursor::new(payload),
            payload.len(),
            &mut data
        ));
        assert_eq!(data, payload);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_u16_rides_the_shared_pool() {
        crate::entropy::drain_to_boundary();
        let start = crate::entropy::fills();
        for _ in 0..1024 {
            random_u16().expect("draws");
        }
        assert_eq!(
            crate::entropy::fills() - start,
            1,
            "2048 id bytes ride one fill"
        );
    }
    use std::io::Read;
    use std::net::{Shutdown, TcpListener, TcpStream};
    use std::sync::mpsc::{Sender, channel};
    use std::time::Duration;

    fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().expect("address");
        let client = TcpStream::connect(address).expect("connect");
        let (server, _) = listener.accept().expect("accept");
        (client, server)
    }

    #[test]
    fn a_duplicate_stream_id_keeps_the_live_flow() {
        let session = idle_session(Protocol::Smux, None);
        let live = session.attach(2).expect("the first SYN opens the flow");
        assert!(
            session.attach(2).is_none(),
            "a second SYN for a live stream is refused"
        );
        assert!(
            session
                .sinks
                .lock()
                .is_ok_and(|sinks| sinks.contains_key(&2))
        );
        drop(live);
    }

    #[test]
    fn a_full_accept_queue_refuses_new_streams_without_retaining_them() {
        let session = idle_session(Protocol::Smux, None);
        for at in 0..MAX_STREAMS {
            let id = u32::try_from(at * 2 + 2).unwrap();
            let stream = session.attach(id).expect("stream");
            session.offer(stream);
        }
        let extra = u32::try_from(MAX_STREAMS * 2 + 2).unwrap();
        let stream = session.attach(extra).expect("stream");
        session.offer(stream);
        assert!(
            session
                .sinks
                .lock()
                .is_ok_and(|sinks| !sinks.contains_key(&extra)),
            "a refused stream releases its sink instead of queueing forever"
        );
    }

    #[test]
    fn teardown_drops_streams_nobody_accepted() {
        let session = idle_session(Protocol::Smux, None);
        let weak = Arc::downgrade(&session);
        let stream = session.attach(2).expect("stream");
        session.offer(stream);
        session.teardown();
        drop(session);
        assert!(
            weak.upgrade().is_none(),
            "a queued stream must not keep the session alive"
        );
    }

    #[test]
    fn an_overdrawn_h2_receive_window_ends_the_session() {
        let session = idle_session(Protocol::H2Mux, None);
        session.attach(2).expect("stream");
        session.deliver_credit(2, b"x", false, H2_WINDOW as usize + 1);
        assert!(
            session.dead(),
            "DATA beyond the advertised connection window closes the carrier"
        );
    }

    #[test]
    fn dropping_an_h2_stream_returns_its_queued_credit() {
        let session = idle_session(Protocol::H2Mux, None);
        let stream = session.attach(2).expect("stream");
        let before = session.recv_window.state.lock().expect("window").value;
        session.deliver_credit(2, b"xy", true, 2);
        drop(stream);
        let after = session.recv_window.state.lock().expect("window").value;
        assert_eq!(
            after, before,
            "credit for a reply nobody read must return to the connection"
        );
    }

    #[test]
    fn dropping_h2_replies_returns_their_queued_credit() {
        let session = idle_session(Protocol::H2Mux, None);
        let mut stream = session.attach(2).expect("stream");
        let replies = stream.take_replies().expect("replies");
        let before = session.recv_window.state.lock().expect("window").value;
        session.deliver_credit(2, b"xy", true, 2);
        drop(stream);
        drop(replies);
        let after = session.recv_window.state.lock().expect("window").value;
        assert_eq!(
            after, before,
            "the owner of a moved reply queue returns its credit when it drops"
        );
    }

    #[test]
    fn a_slow_carrier_open_does_not_hold_the_session_pool() {
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let entered = Arc::new((Mutex::new(false), Condvar::new()));
        let calls = Arc::new(AtomicUsize::new(0));
        let gate_open = Arc::clone(&gate);
        let entered_open = Arc::clone(&entered);
        let calls_open = Arc::clone(&calls);
        let pool = Pool::new(Protocol::Smux, false, 8, move || {
            if calls_open.fetch_add(1, Ordering::SeqCst) == 0 {
                *entered_open.0.lock().expect("entered") = true;
                entered_open.1.notify_all();
                let mut open = gate_open.0.lock().expect("gate");
                while !*open {
                    open = gate_open.1.wait(open).expect("gate");
                }
            }
            let (client, server) = pair();
            let read = server.try_clone().ok()?;
            let write = server.try_clone().ok()?;
            let close: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
                let _ = client.shutdown(Shutdown::Both);
            });
            Some(Uplink {
                read: Box::new(read),
                write: Box::new(write),
                close,
            })
        });
        let target = Destination::Name("example.com".to_owned(), 443);
        let first = {
            let pool = Arc::clone(&pool);
            let target = target.clone();
            std::thread::spawn(move || pool.dial(&target))
        };
        {
            let mut seen = entered.0.lock().expect("entered");
            while !*seen {
                seen = entered.1.wait(seen).expect("entered");
            }
        }
        let (done, waited) = channel();
        let worker = std::thread::spawn({
            let pool = Arc::clone(&pool);
            move || {
                let flow = pool.dial(&target);
                let _ = done.send(flow.is_some());
            }
        });
        let waited = waited.recv_timeout(Duration::from_secs(1));
        {
            let mut open = gate.0.lock().expect("gate");
            *open = true;
            gate.1.notify_all();
        }
        let _ = first.join().expect("first dial");
        worker.join().expect("second dial");
        assert_eq!(
            waited,
            Ok(true),
            "a second dial must not wait behind an unrelated carrier open"
        );
    }

    /// Queued payload across a session is budget-capped: deliveries past the aggregate cap release their sinks instead of multiplying per-stream queues without bound.
    #[test]
    fn a_session_queue_budget_bounds_aggregate_queued_bytes() {
        let session = idle_session(Protocol::Yamux, None);
        let chunk = vec![7u8; 256 * 1024];
        for id in 2..34 {
            let _stream = session.attach(id).expect("stream");
            session.deliver(id, &chunk, false);
        }
        assert!(
            session.queued_bytes.load(Ordering::Relaxed) <= SESSION_QUEUE_CAP,
            "session queued {} bytes past the cap",
            session.queued_bytes.load(Ordering::Relaxed)
        );
        assert!(
            session.sinks.lock().expect("sinks").len() <= SESSION_QUEUE_CAP / chunk.len(),
            "sinks past the budget were not released"
        );
    }

    /// A smux burst against a never-draining consumer sheds after one handshake budget instead of wedging the shared demux thread forever.
    #[test]
    fn a_smux_burst_against_a_stalled_consumer_sheds_after_the_budget() {
        crate::budgets::apply(&crate::config::Budgets {
            handshake: Some(Duration::from_millis(200)),
            ..Default::default()
        });
        let session = idle_session(Protocol::Smux, None);
        let _stream = session.attach(2).expect("stream");
        let chunk = vec![7u8; 32 * 1024];
        session.deliver(2, &chunk, false);
        session.deliver(2, &chunk, false);
        let started = std::time::Instant::now();
        session.deliver(2, &chunk, false);
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "the third burst delivery wedged past its budget: {:?}",
            started.elapsed()
        );
        assert!(
            !session.sinks.lock().expect("sinks").contains_key(&2),
            "the shed stream was released"
        );
        crate::budgets::clear();
    }

    #[test]
    fn a_smux_burst_waits_for_the_stream_instead_of_resetting_it() {
        let session = idle_session(Protocol::Smux, None);
        let mut stream = session.attach(2).expect("stream");
        let reader = std::thread::spawn(move || {
            let mut all = Vec::new();
            let mut buf = vec![0u8; 4096];
            loop {
                match stream.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => all.extend_from_slice(&buf[..n]),
                }
            }
            all
        });
        let chunk = vec![7u8; 32 * 1024];
        for _ in 0..3 {
            session.deliver(2, &chunk, false);
        }
        session.deliver(2, &[], true);
        let got = reader.join().expect("reader");
        assert_eq!(
            got.len(),
            3 * 32 * 1024,
            "a burst larger than the queue must wait for the reader, not reset the stream"
        );
    }

    fn h2_script_delivers(script: Vec<u8>) -> bool {
        let session = idle_session(Protocol::H2Mux, None);
        let mut stream = session.attach(2).expect("stream");
        session.read_loop(Box::new(std::io::Cursor::new(script)));
        let mut body = [0u8; 1];
        matches!(stream.read(&mut body), Ok(1))
    }

    fn h2_frame(kind: u8, flags: u8, id: u32, payload: &[u8]) -> Vec<u8> {
        let mut frame = h2::frame_head(payload.len(), kind, flags, id).to_vec();
        frame.extend_from_slice(payload);
        frame
    }

    fn h2_data_script(prefix: &[u8]) -> Vec<u8> {
        let mut script = prefix.to_vec();
        script.extend_from_slice(&h2_frame(h2::T_DATA, 0, 2, b"x"));
        script
    }

    /// A peer-declared maximum frame length allocates only what actually arrives: header-only scripts measure near zero.
    #[test]
    fn a_peer_declared_frame_length_does_not_preallocate() {
        for protocol in [Protocol::Yamux, Protocol::H2Mux] {
            let session = idle_session(protocol, None);
            let script = match protocol {
                Protocol::Yamux => yamux_head(YAMUX_DATA, 0, 1, 0x003f_ffff).to_vec(),
                _ => h2::frame_head(0x3f_ffff, h2::T_DATA, 0, 1).to_vec(),
            };
            let reader: Box<dyn Read + Send> = Box::new(std::io::Cursor::new(script));
            let ((), counts) = ferrox_core::alloc_count::measure(|| session.read_loop(reader));
            assert!(
                counts.bytes < 64 * 1024,
                "{protocol:?}: header-only frame allocated {} bytes",
                counts.bytes
            );
        }
    }

    /// Malformed h2 control frames (short/long PING, PING or SETTINGS on a stream) close the session before later DATA is delivered.
    #[test]
    fn malformed_h2_control_frames_are_protocol_errors() {
        for prefix in [
            h2_frame(h2::T_PING, 0, 0, b"abc"),
            h2_frame(h2::T_PING, 0, 7, &[0u8; 8]),
            h2_frame(h2::T_SETTINGS, 0, 2, &[0u8; 6]),
            h2_frame(h2::T_WINDOW, 0, 2, &[0u8; 5]),
        ] {
            assert!(
                !h2_script_delivers(h2_data_script(&prefix)),
                "malformed control frame prefix {prefix:02x?} must close the session"
            );
        }
    }

    /// Stream id 0 is the connection id: a SYN naming it never attaches.
    #[test]
    fn a_syn_on_stream_zero_never_attaches() {
        let session = idle_session(Protocol::Yamux, None);
        let mut script = yamux_head(YAMUX_DATA, YAMUX_SYN, 0, 0).to_vec();
        script.extend_from_slice(&yamux_head(YAMUX_DATA, 0, 0, 0));
        let probe = Arc::clone(&session);
        session.read_loop(Box::new(std::io::Cursor::new(script)));
        assert!(
            probe.sinks.lock().expect("sinks").is_empty(),
            "stream 0 attached a sink"
        );
    }

    /// Flag validation precedes destination consumption in `accept_request`, and an empty domain name refuses.
    #[test]
    fn accept_request_validates_flags_before_the_destination() {
        let session = idle_session(Protocol::Smux, None);
        let mut stream = session.attach(1).expect("stream");
        session.deliver(1, &[0xff, 0xff, 3, 3, b'a', b'b', b'c', 0, 80], true);
        assert!(accept_request(&mut stream).is_none());
        let mut rest = [0u8; 6];
        stream
            .read_exact(&mut rest)
            .expect("destination bytes remain");
        assert_eq!(rest, [3, 3, b'a', b'b', b'c', 0]);

        let session = idle_session(Protocol::Smux, None);
        let mut stream = session.attach(1).expect("stream");
        session.deliver(1, &[0, 0, 3, 0, 0, 80], true);
        assert!(
            accept_request(&mut stream).is_none(),
            "empty domain refuses"
        );
    }

    #[test]
    fn a_zero_h2_window_update_is_a_protocol_error() {
        assert!(
            !h2_script_delivers(h2_data_script(&h2_frame(
                h2::T_WINDOW,
                0,
                2,
                &0u32.to_be_bytes()
            ))),
            "a zero increment must close before the next DATA is delivered"
        );
    }

    #[test]
    fn an_h2_window_update_past_the_maximum_is_a_protocol_error() {
        assert!(
            !h2_script_delivers(h2_data_script(&h2_frame(
                h2::T_WINDOW,
                0,
                2,
                &0x7fff_ffffu32.to_be_bytes()
            ))),
            "an increment past the HTTP/2 maximum must close before DATA"
        );
    }

    #[test]
    fn an_h2_settings_initial_window_past_the_maximum_is_a_protocol_error() {
        let mut setting = Vec::new();
        setting.extend_from_slice(&H2_SETTINGS_INITIAL.to_be_bytes());
        setting.extend_from_slice(&0x8000_0000u32.to_be_bytes());
        assert!(
            !h2_script_delivers(h2_data_script(&h2_frame(h2::T_SETTINGS, 0, 0, &setting))),
            "an initial window past the HTTP/2 maximum must close before DATA"
        );
    }

    #[test]
    fn an_h2_interruption_while_continuation_is_pending_is_a_protocol_error() {
        assert!(
            !h2_script_delivers(h2_data_script(&h2_frame(h2::T_HEADERS, 0, 2, &[]))),
            "DATA while a header block is pending must close before delivery"
        );
    }

    #[test]
    fn an_h2_continuation_on_another_stream_is_a_protocol_error() {
        let mut script = h2_frame(h2::T_HEADERS, 0, 2, &[]);
        script.extend_from_slice(&h2_frame(h2::T_CONT, h2::F_END_HEADERS, 4, &[]));
        assert!(
            !h2_script_delivers(script),
            "a mismatched CONTINUATION must close before delivery"
        );
    }

    #[test]
    fn an_unsolicited_h2_continuation_is_a_protocol_error() {
        assert!(
            !h2_script_delivers(h2_data_script(&h2_frame(
                h2::T_CONT,
                h2::F_END_HEADERS,
                2,
                &[]
            ))),
            "a CONTINUATION without a pending block must close before delivery"
        );
    }

    #[test]
    fn a_yamux_syn_grants_only_the_implicit_window() {
        let (client, server) = pair();
        let read = client.try_clone().expect("read");
        let write = client.try_clone().expect("write");
        let stop = client.try_clone().expect("stop");
        let close: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            let _ = stop.shutdown(Shutdown::Both);
        });
        let session = Inner::start(
            Protocol::Yamux,
            Role::Client,
            Box::new(read),
            Box::new(write),
            close,
        )
        .expect("session");
        let target = Destination::Name("example.com".to_owned(), 443);
        let stream = session.open(&target, true).expect("open");
        let mut reader = &server;
        let mut head = [0u8; 12];
        reader.read_exact(&mut head).expect("syn");
        drop(stream);
        assert_eq!(head[1], YAMUX_WINDOW);
        assert_ne!(u16::from_be_bytes([head[2], head[3]]) & YAMUX_SYN, 0);
        assert_eq!(
            u32::from_be_bytes([head[8], head[9], head[10], head[11]]),
            0,
            "the SYN grants no increment above the implicit receive window"
        );
    }

    #[test]
    fn a_data_syn_is_acknowledged_so_the_peer_believes_the_stream_opened() {
        let (client, server) = pair();
        let read = client.try_clone().expect("read");
        let write = client.try_clone().expect("write");
        let stop = client.try_clone().expect("stop");
        let close: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            let _ = stop.shutdown(Shutdown::Both);
        });
        let _session = Inner::start(
            Protocol::Yamux,
            Role::Client,
            Box::new(read),
            Box::new(write),
            close,
        )
        .expect("session");
        server
            .set_read_timeout(Some(std::time::Duration::from_secs(1)))
            .ok();
        let mut writer = &server;
        writer
            .write_all(&yamux_head(YAMUX_DATA, YAMUX_SYN, 2, 0))
            .expect("data syn");
        let mut reader = &server;
        let mut head = [0u8; 12];
        reader.read_exact(&mut head).expect("ack");
        assert_eq!(head[1], YAMUX_WINDOW);
        assert_ne!(u16::from_be_bytes([head[2], head[3]]) & YAMUX_ACK, 0);
        assert_eq!(
            u32::from_be_bytes([head[4], head[5], head[6], head[7]]),
            2,
            "the ACK names the stream the DATA+SYN opened"
        );
    }

    fn round_trip(protocol: Protocol, padding: bool) {
        let (client, server) = pair();
        let server_read = server.try_clone().expect("server read");
        let server_write = server.try_clone().expect("server write");
        let client_read = client.try_clone().expect("client read");
        let client_write = client.try_clone().expect("client write");
        let stop = client.try_clone().expect("client stop");
        let close: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            let _ = stop.shutdown(Shutdown::Both);
        });
        let worker = std::thread::spawn(move || {
            let session = Server::accept(
                Box::new(server_read),
                Box::new(server_write),
                Arc::new(|| {}),
            )
            .expect("server");
            let mut stream = session.next().expect("stream");
            let request = accept_request(&mut stream).expect("request");
            assert!(!request.udp);
            assert_eq!(request.target.authority(), "example.com:443");
            assert!(confirm_request(&mut stream));
            let mut body = [0u8; 4];
            stream.read_exact(&mut body).expect("body");
            assert_eq!(&body, b"ping");
            assert!(stream.send(b"pong"));
            stream.finish();
        });
        let session = Client::connect(
            protocol,
            padding,
            Box::new(client_read),
            Box::new(client_write),
            Arc::clone(&close),
        )
        .expect("client");
        let target = Destination::Name("example.com".to_owned(), 443);
        let mut flow = open_on(&session.session, &target).expect("flow");
        assert!(flow.send(b"ping"));
        let mut body = [0u8; 4];
        flow.stream.read_exact(&mut body).expect("reply");
        assert_eq!(&body, b"pong");
        flow.close();
        close();
        worker.join().expect("worker");
    }

    fn udp_round_trip(protocol: Protocol, padding: bool) {
        let (client, server) = pair();
        let server_read = server.try_clone().expect("server read");
        let server_write = server.try_clone().expect("server write");
        let client_read = client.try_clone().expect("client read");
        let client_write = client.try_clone().expect("client write");
        let stop = client.try_clone().expect("client stop");
        let close: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            let _ = stop.shutdown(Shutdown::Both);
        });
        let worker = std::thread::spawn(move || {
            let session = Server::accept(
                Box::new(server_read),
                Box::new(server_write),
                Arc::new(|| {}),
            )
            .expect("server");
            let mut stream = session.next().expect("stream");
            let request = accept_request(&mut stream).expect("request");
            assert!(request.udp);
            assert!(!request.packet_addr);
            assert_eq!(request.target.authority(), "example.com:443");
            let mut head = [0u8; 2];
            stream.read_exact(&mut head).expect("length");
            let mut body = vec![0u8; usize::from(u16::from_be_bytes(head))];
            stream.read_exact(&mut body).expect("body");
            assert_eq!(&body, b"ping");
            let mut writer = stream.writer();
            let mut reply = Vec::with_capacity(6);
            reply.push(0);
            reply.extend_from_slice(&4u16.to_be_bytes());
            reply.extend_from_slice(b"pong");
            writer.write_all(&reply).expect("reply");
            writer.finish();
        });
        let session = Client::connect(
            protocol,
            padding,
            Box::new(client_read),
            Box::new(client_write),
            Arc::clone(&close),
        )
        .expect("client");
        let target = Destination::Name("example.com".to_owned(), 443);
        let (sender, replies) = std::sync::mpsc::channel();
        let deliver: Deliver = Arc::new(move |data, _| {
            let _ = sender.send(data.to_vec());
        });
        let flow = open_udp_on(&session.session, &target, &deliver).expect("flow");
        assert!(flow.send(b"ping"));
        let reply = replies
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("reply");
        assert_eq!(&reply, b"pong");
        flow.close();
        close();
        worker.join().expect("worker");
    }

    #[test]
    fn a_deferred_close_callback_does_not_block_the_demux() {
        let (client, _server) = pair();
        let client_read = client.try_clone().expect("client read");
        let client_write = client.try_clone().expect("client write");
        let (entered, running) = channel();
        let (release, blocked) = channel();
        let blocked = Arc::new(Mutex::new(blocked));
        let close: Arc<dyn Fn() + Send + Sync> = {
            let blocked = Arc::clone(&blocked);
            Arc::new(move || {
                let _ = entered.send(());
                if let Ok(blocked) = blocked.lock() {
                    let _ = blocked.recv();
                }
            })
        };
        let session = Client::connect(
            Protocol::Yamux,
            false,
            Box::new(client_read),
            Box::new(client_write),
            close,
        )
        .expect("client");
        let (done, returned) = channel();
        let worker = std::thread::spawn(move || {
            session.session.finish_deferred();
            let _ = done.send(());
        });
        running
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("the close worker runs the callback");
        if returned
            .recv_timeout(std::time::Duration::from_secs(5))
            .is_err()
        {
            let _ = release.send(());
            worker.join().expect("the teardown worker");
            panic!("deferred teardown ran the carrier close inline");
        }
        release.send(()).expect("releases the close callback");
        worker.join().expect("the teardown worker returns");
    }

    #[test]
    fn a_dial_returns_before_the_server_status() {
        let (client, server) = pair();
        let server_read = server.try_clone().expect("server read");
        let server_write = server.try_clone().expect("server write");
        let client_read = client.try_clone().expect("client read");
        let client_write = client.try_clone().expect("client write");
        let stop = client.try_clone().expect("client stop");
        let close: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            let _ = stop.shutdown(Shutdown::Both);
        });
        let worker = std::thread::spawn(move || {
            let session = Server::accept(
                Box::new(server_read),
                Box::new(server_write),
                Arc::new(|| {}),
            )
            .expect("server");
            let mut stream = session.next().expect("stream");
            std::thread::sleep(std::time::Duration::from_millis(300));
            let request = accept_request(&mut stream).expect("request");
            assert!(!request.udp);
            assert!(confirm_request(&mut stream));
            let mut body = [0u8; 4];
            stream.read_exact(&mut body).expect("body");
            assert_eq!(&body, b"ping");
            assert!(stream.send(b"pong"));
            stream.finish();
        });
        let session = Client::connect(
            Protocol::Yamux,
            false,
            Box::new(client_read),
            Box::new(client_write),
            Arc::clone(&close),
        )
        .expect("client");
        let target = Destination::Name("example.com".to_owned(), 443);
        let start = std::time::Instant::now();
        let mut flow = open_on(&session.session, &target).expect("flow");
        assert!(start.elapsed() < std::time::Duration::from_millis(200));
        assert!(flow.send(b"ping"));
        let mut body = [0u8; 4];
        flow.stream.read_exact(&mut body).expect("reply");
        assert_eq!(&body, b"pong");
        flow.close();
        close();
        worker.join().expect("worker");
    }

    #[test]
    fn the_server_status_waits_for_the_destination_dial() {
        let (client, server) = pair();
        let server_read = server.try_clone().expect("server read");
        let server_write = server.try_clone().expect("server write");
        let client_read = client.try_clone().expect("client read");
        let client_write = client.try_clone().expect("client write");
        let stop = client.try_clone().expect("client stop");
        let close: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            let _ = stop.shutdown(Shutdown::Both);
        });
        let (accepted, accepted_rx) = channel();
        let (release, release_rx) = channel();
        let worker = std::thread::spawn(move || {
            let session = Server::accept(
                Box::new(server_read),
                Box::new(server_write),
                Arc::new(|| {}),
            )
            .expect("server");
            let mut stream = session.next().expect("stream");
            let request = accept_request(&mut stream).expect("request");
            assert!(!request.udp);
            accepted.send(()).expect("signals the request");
            release_rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .expect("releases the status");
            assert!(confirm_request(&mut stream));
            stream.finish();
        });
        let session = Client::connect(
            Protocol::Yamux,
            false,
            Box::new(client_read),
            Box::new(client_write),
            Arc::clone(&close),
        )
        .expect("client");
        let target = Destination::Name("example.com".to_owned(), 443);
        let flow = open_on(&session.session, &target).expect("flow");
        accepted_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("the server read the request");
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert!(
            session.session.awaiting_status(flow.stream.id),
            "accept_request must not send success before the caller dials"
        );
        release.send(()).expect("sends the status");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while session.session.awaiting_status(flow.stream.id)
            && std::time::Instant::now() < deadline
        {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(
            !session.session.awaiting_status(flow.stream.id),
            "the status arrives after the dial"
        );
        flow.close();
        worker.join().expect("worker");
    }

    #[test]
    fn a_remote_end_keeps_the_window_until_the_local_side_finishes() {
        let (client, server) = pair();
        let client_read = client.try_clone().expect("client read");
        let client_write = client.try_clone().expect("client write");
        let stop = client.try_clone().expect("client stop");
        let close: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            let _ = stop.shutdown(Shutdown::Both);
        });
        let session = Client::connect(
            Protocol::Yamux,
            false,
            Box::new(client_read),
            Box::new(client_write),
            close,
        )
        .expect("client");
        let target = Destination::Name("example.com".to_owned(), 443);
        let flow = open_on(&session.session, &target).expect("flow");
        let id = flow.stream.id;
        session.session.deliver(id, b"", true);
        assert!(
            session
                .session
                .sinks
                .lock()
                .is_ok_and(|sinks| sinks.contains_key(&id)),
            "a remote end does not unmap the window before the local send end"
        );
        flow.close();
        assert!(
            session
                .session
                .sinks
                .lock()
                .is_ok_and(|sinks| !sinks.contains_key(&id)),
            "the local end releases the window after both directions finished"
        );
        drop(server);
    }

    struct PartialFailWriter {
        gate: Arc<(Mutex<(bool, bool)>, Condvar)>,
        calls: Arc<AtomicUsize>,
    }

    impl Write for PartialFailWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
                let (lock, wake) = &*self.gate;
                let mut state = lock.lock().expect("gate");
                state.0 = true;
                wake.notify_all();
                while !state.1 {
                    state = wake.wait(state).expect("gate");
                }
                return Ok(1.min(buf.len()));
            }
            Err(io::ErrorKind::BrokenPipe.into())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn window_waiters(session: &Inner) -> usize {
        let window = &session.connection_window;
        let state = window.state.lock().expect("window");
        state.waiting
    }

    #[test]
    fn a_failed_carrier_write_stops_the_next_writer() {
        let gate = Arc::new((Mutex::new((false, false)), Condvar::new()));
        let calls = Arc::new(AtomicUsize::new(0));
        let (session, held) = held_h2_session(Box::new(std::io::sink()));
        let stream = session.attach(1).expect("stream");
        assert_eq!(
            session.take_window(&stream.window, 65_535, &stream.closed),
            Some(65_535),
            "the test starts with an exhausted connection window"
        );
        let (started, waiting) = channel();
        let (released, done) = channel();
        let waiter = {
            let session = Arc::clone(&session);
            let window = Arc::clone(&stream.window);
            let closed = Arc::clone(&stream.closed);
            std::thread::spawn(move || {
                started.send(()).expect("started");
                released
                    .send(session.take_window(&window, 1, &closed).is_none())
                    .expect("released");
            })
        };
        waiting
            .recv_timeout(std::time::Duration::from_secs(1))
            .expect("waiter started");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
        while window_waiters(&session) == 0 {
            assert!(
                std::time::Instant::now() < deadline,
                "the credit waiter enters the window wait before the negative window"
            );
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        assert!(
            done.recv_timeout(std::time::Duration::from_millis(50))
                .is_err(),
            "a credit waiter blocks while the connection window is exhausted"
        );
        *session.write.lock().expect("write") = Box::new(PartialFailWriter {
            gate: Arc::clone(&gate),
            calls: Arc::clone(&calls),
        });
        let first = {
            let session = Arc::clone(&session);
            std::thread::spawn(move || session.write_frame(&[1, 2, 3], &[4]))
        };
        {
            let (lock, wake) = &*gate;
            let mut state = lock.lock().expect("gate");
            while !state.0 {
                state = wake.wait(state).expect("gate");
            }
        }
        let second = {
            let session = Arc::clone(&session);
            std::thread::spawn(move || session.write_frame(&[5], &[]))
        };
        {
            let (lock, wake) = &*gate;
            let mut state = lock.lock().expect("gate");
            state.1 = true;
            wake.notify_all();
        }
        assert!(
            !first.join().expect("first"),
            "the partially written frame reports failure"
        );
        assert_eq!(
            done.recv_timeout(std::time::Duration::from_secs(1)),
            Ok(true),
            "finish releases a credit waiter after the carrier fails"
        );
        waiter.join().expect("waiter");
        assert!(
            !second.join().expect("second"),
            "a writer waiting on the failed frame must not reach the carrier"
        );
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "only the failing head is written, and the next writer sees the closed session"
        );
        drop(held);
    }

    struct StoppingReader {
        entered: Sender<()>,
        wake: Receiver<()>,
        done: Sender<()>,
    }

    impl Read for StoppingReader {
        fn read(&mut self, _out: &mut [u8]) -> io::Result<usize> {
            let _ = self.entered.send(());
            let _ = self.wake.recv();
            let _ = self.done.send(());
            Ok(0)
        }
    }

    struct BrokenWriter;

    impl Write for BrokenWriter {
        fn write(&mut self, _data: &[u8]) -> io::Result<usize> {
            Err(io::ErrorKind::BrokenPipe.into())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_failed_carrier_write_wakes_the_reader() {
        let (wake, stopped) = channel();
        let (done, reader_done) = channel();
        let (entered, reading) = channel();
        let session = Inner::start(
            Protocol::Smux,
            Role::Client,
            Box::new(StoppingReader {
                entered,
                wake: stopped,
                done,
            }),
            Box::new(BrokenWriter),
            Arc::new(move || {
                let _ = wake.send(());
            }),
        )
        .expect("session");
        assert_eq!(
            reading.recv_timeout(std::time::Duration::from_secs(1)),
            Ok(()),
            "the reader is inside read before the write fails"
        );
        assert!(!session.write_frame(&[1], &[]), "the write reports failure");
        assert_eq!(
            reader_done.recv_timeout(std::time::Duration::from_secs(1)),
            Ok(()),
            "the reader exits without a manual release"
        );
    }

    #[test]
    fn a_window_hands_back_only_the_credit_it_has() {
        let window = Window::new(1_024);
        assert_eq!(window.take_up_to(16_384), Some(1_024));
        window.close();
        assert_eq!(window.take_up_to(1), None);
    }

    #[test]
    fn a_closed_window_refuses_remaining_credit() {
        let window = Window::new(1_024);
        window.close();
        assert_eq!(
            window.take_up_to(1),
            None,
            "a closed window must not hand out credit a writer could still spend"
        );
    }

    #[test]
    fn an_open_stream_keeps_connection_credit() {
        let window = Window::new(2);
        let closed = AtomicBool::new(false);
        assert_eq!(
            window.take_up_to_while(1, Some(&closed)),
            Some(1),
            "the connection window must hand out credit while the stream is open"
        );
        closed.store(true, Ordering::Relaxed);
        assert_eq!(
            window.take_up_to_while(1, Some(&closed)),
            None,
            "a closed stream must stop taking connection credit"
        );
    }

    #[test]
    fn an_oversized_first_message_is_refused() {
        let queue = Queue::new(4);
        assert_eq!(
            queue.push(Msg {
                data: b"12345".to_vec(),
                end: false,
                credit: 0,
            }),
            Push::Full,
            "the queue bound holds even when the oversized frame is the only one"
        );
        assert!(queue.try_pop().is_none());
    }

    #[test]
    fn a_full_queue_refuses_a_message_instead_of_blocking_the_session() {
        let queue = Queue::new(4);
        assert_eq!(
            queue.push(Msg {
                data: b"1234".to_vec(),
                end: false,
                credit: 0,
            }),
            Push::Queued
        );
        let (sender, receiver) = std::sync::mpsc::channel();
        let pushed = Arc::clone(&queue);
        std::thread::spawn(move || {
            let _ = sender.send(pushed.push(Msg {
                data: b"5".to_vec(),
                end: false,
                credit: 0,
            }));
        });
        assert_eq!(
            receiver.recv_timeout(std::time::Duration::from_secs(1)),
            Ok(Push::Full),
            "a full queue must refuse the message instead of blocking the demux thread"
        );
        queue.close();
        assert_eq!(
            queue.push(Msg {
                data: b"6".to_vec(),
                end: false,
                credit: 0,
            }),
            Push::Closed
        );
    }

    struct HeldReader(Receiver<()>);

    impl Read for HeldReader {
        fn read(&mut self, _out: &mut [u8]) -> io::Result<usize> {
            let _ = self.0.recv();
            Ok(0)
        }
    }

    struct GateWriter {
        gate: Arc<(Mutex<bool>, Condvar)>,
        seen: Arc<Mutex<Vec<u8>>>,
    }

    impl Write for GateWriter {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            let (lock, wake) = &*self.gate;
            let mut open = lock.lock().expect("gate");
            while !*open {
                open = wake.wait(open).expect("gate");
            }
            drop(open);
            self.seen.lock().expect("seen").extend_from_slice(data);
            Ok(data.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn held_session(write: Box<dyn Write + Send>) -> (Arc<Inner>, Sender<()>) {
        let (held, reader) = channel();
        let session = Inner::start(
            Protocol::Smux,
            Role::Client,
            Box::new(HeldReader(reader)),
            write,
            Arc::new(|| {}),
        )
        .expect("session");
        (session, held)
    }

    fn held_h2_session(write: Box<dyn Write + Send>) -> (Arc<Inner>, Sender<()>) {
        let (held, reader) = channel();
        let session = Inner::start(
            Protocol::H2Mux,
            Role::Client,
            Box::new(HeldReader(reader)),
            write,
            Arc::new(|| {}),
        )
        .expect("session");
        (session, held)
    }

    #[test]
    fn a_closed_stream_resets_without_waiting_for_the_carrier() {
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (session, held) = held_session(Box::new(GateWriter {
            gate: Arc::clone(&gate),
            seen: Arc::clone(&seen),
        }));
        let stream = session.attach(1).expect("stream");
        let mut writer = stream.writer();
        let deliver = Arc::clone(&session);
        let (done, waited) = channel();
        let worker = std::thread::spawn(move || {
            deliver.deliver(1, b"", true);
            deliver.deliver(1, b"", false);
            let _ = done.send(());
        });
        assert_eq!(
            waited.recv_timeout(std::time::Duration::from_secs(1)),
            Ok(()),
            "the demux returned before the carrier accepted the reset"
        );
        {
            let (lock, wake) = &*gate;
            *lock.lock().expect("gate") = true;
            wake.notify_all();
        }
        worker.join().expect("worker");
        let fin = smux_head(SMUX_FIN, 1, 0);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
        while !seen
            .lock()
            .expect("seen")
            .windows(SMUX_FRAME)
            .any(|frame| frame == fin)
        {
            assert!(
                std::time::Instant::now() < deadline,
                "the closed stream sends its own Smux FIN after the gate opens"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(
            writer.write(b"x").is_err(),
            "the released stream refuses a retained writer"
        );
        drop(held);
    }

    #[test]
    fn data_after_a_remote_end_releases_the_waiting_writer() {
        let (session, held) = held_session(Box::new(std::io::sink()));
        let stream = session.attach(1).expect("stream");
        let mut writer = stream.writer();
        session.deliver(1, b"", true);
        session.deliver(1, b"late", false);
        assert!(
            writer.write(b"x").is_err(),
            "a frame after the remote end must not leave a writer free to send"
        );
        assert!(
            session
                .sinks
                .lock()
                .is_ok_and(|sinks| !sinks.contains_key(&1)),
            "the overflowed stream leaves the carrier's table"
        );
        drop(held);
    }

    #[test]
    fn streams_round_trip_over_each_protocol() {
        for protocol in [Protocol::Smux, Protocol::Yamux, Protocol::H2Mux] {
            round_trip(protocol, false);
        }
    }

    #[test]
    fn datagrams_round_trip_over_each_protocol() {
        for protocol in [Protocol::Smux, Protocol::Yamux, Protocol::H2Mux] {
            udp_round_trip(protocol, false);
        }
    }

    #[test]
    fn padding_round_trips_over_each_protocol() {
        for protocol in [Protocol::Smux, Protocol::Yamux, Protocol::H2Mux] {
            round_trip(protocol, true);
        }
    }

    #[test]
    fn a_padded_write_reuses_its_frame() {
        let mut writer = PaddedWriter::new(Box::new(std::io::sink()));
        let payload = vec![0x5a; 4096];
        writer.write_all(&payload).expect("warmup");
        let ((), counts) = ferrox_core::alloc_count::measure(|| {
            for _ in 0..16 {
                writer.write_all(&payload).expect("padded write");
            }
        });
        assert_eq!(counts.allocs, 0, "the padded frame reallocated: {counts:?}");
        assert_eq!(
            counts.zeroed, 0,
            "the padded frame hit the zeroed allocator: {counts:?}"
        );
    }

    /// The growth asks for the next frame, not the next frame plus the last one still in the vector.
    #[test]
    fn a_padded_write_reserves_only_the_next_frame() {
        let mut writer = PaddedWriter::new(Box::new(std::io::sink()));
        writer.write_all(b"warmup").expect("warmup");
        writer.frame = Vec::with_capacity(32);
        writer.frame.extend_from_slice(&[0u8; 32]);
        let payload = vec![0x5a; 4096];
        let cap = 4 + payload.len() + 256 + 511;
        let ((), counts) = ferrox_core::alloc_count::measure(|| {
            writer.write_all(&payload).expect("padded write");
        });
        assert_eq!(counts.allocs, 1, "the frame should grow once: {counts:?}");
        assert!(
            counts.bytes <= cap,
            "the growth reserved {} bytes for a {cap}-byte frame: {counts:?}",
            counts.bytes
        );
    }

    #[test]
    fn packet_addr_frames_each_datagram_with_its_destination() {
        for protocol in [Protocol::Smux, Protocol::Yamux, Protocol::H2Mux] {
            let (client, server) = pair();
            let server_read = server.try_clone().expect("server read");
            let server_write = server.try_clone().expect("server write");
            let client_read = client.try_clone().expect("client read");
            let client_write = client.try_clone().expect("client write");
            let stop = client.try_clone().expect("client stop");
            let close: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
                let _ = stop.shutdown(Shutdown::Both);
            });
            let worker = std::thread::spawn(move || {
                let session = Server::accept(
                    Box::new(server_read),
                    Box::new(server_write),
                    Arc::new(|| {}),
                )
                .expect("server");
                let mut stream = session.next().expect("stream");
                let request = accept_request(&mut stream).expect("request");
                assert!(request.udp);
                assert!(request.packet_addr);
                let mut atyp = [0u8; 2];
                stream.read_exact(&mut atyp).expect("address");
                assert_eq!(atyp, [3, 9]);
                let mut name = [0u8; 9];
                stream.read_exact(&mut name).expect("address body");
                assert_eq!(&name, b"192.0.2.1");
                let mut port = [0u8; 2];
                stream.read_exact(&mut port).expect("port");
                assert_eq!(u16::from_be_bytes(port), 7);
                let mut head = [0u8; 2];
                stream.read_exact(&mut head).expect("length");
                let mut body = vec![0u8; usize::from(u16::from_be_bytes(head))];
                stream.read_exact(&mut body).expect("body");
                assert_eq!(&body, b"ping");
                let mut writer = stream.writer();
                let mut reply = Vec::new();
                reply.push(0);
                reply.extend_from_slice(b"\x03\x09192.0.2.1");
                reply.extend_from_slice(&7u16.to_be_bytes());
                reply.extend_from_slice(&4u16.to_be_bytes());
                reply.extend_from_slice(b"pong");
                writer.write_all(&reply).expect("reply");
                writer.finish();
            });
            let session = Client::connect(
                protocol,
                false,
                Box::new(client_read),
                Box::new(client_write),
                Arc::clone(&close),
            )
            .expect("client");
            let target = Destination::Name("example.com".to_owned(), 443);
            let mut stream = session.session.open(&target, false).expect("opens");
            let mut request = encode_request(&target, true);
            request[..2].copy_from_slice(&(FLAG_UDP | FLAG_ADDR).to_be_bytes());
            stream.request = request;
            assert!(stream.send(&[]));
            let mut datagram = Vec::new();
            datagram.extend_from_slice(b"\x03\x09192.0.2.1");
            datagram.extend_from_slice(&7u16.to_be_bytes());
            datagram.extend_from_slice(&4u16.to_be_bytes());
            datagram.extend_from_slice(b"ping");
            assert!(stream.send(&datagram));
            let mut status = [0u8; 1];
            stream.read_exact(&mut status).expect("status");
            assert_eq!(status, [0]);
            let mut address = [0u8; 2];
            stream.read_exact(&mut address).expect("reply address");
            assert_eq!(address, [3, 9]);
            let mut name = [0u8; 9];
            stream.read_exact(&mut name).expect("reply name");
            assert_eq!(&name, b"192.0.2.1");
            let mut port = [0u8; 2];
            stream.read_exact(&mut port).expect("reply port");
            assert_eq!(u16::from_be_bytes(port), 7);
            let mut head = [0u8; 2];
            stream.read_exact(&mut head).expect("reply length");
            let mut body = vec![0u8; usize::from(u16::from_be_bytes(head))];
            stream.read_exact(&mut body).expect("reply body");
            assert_eq!(&body, b"pong");
            stream.finish();
            close();
            worker.join().expect("worker");
        }
    }

    /// A session with no sinks: the loop reads its frames, delivers to nobody, and the frame
    /// buffer is the only thing a frame may touch.
    fn idle_session(protocol: Protocol, credits: Option<SyncSender<()>>) -> Arc<Inner> {
        let (accept_tx, accept_rx) = sync_channel(MAX_STREAMS);
        let inner = Arc::new(Inner {
            protocol,
            role: Role::Client,
            write: Mutex::new(Box::new(std::io::sink())),
            sinks: Mutex::new(HashMap::new()),
            resets: Mutex::new(None),
            refusals: Mutex::new(None),
            credits: Mutex::new(credits),
            pending_credit: AtomicUsize::new(0),
            pending_resets: AtomicUsize::new(0),
            queued_bytes: Arc::new(AtomicUsize::new(0)),
            accept_tx: Mutex::new(Some(accept_tx)),
            accept_rx: Mutex::new(accept_rx),
            next_id: AtomicU32::new(1),
            initial_window: Mutex::new(i64::MAX),
            connection_window: Window::new(i64::MAX),
            recv_window: Window::new(if protocol == Protocol::H2Mux {
                H2_WINDOW
            } else {
                i64::MAX
            }),
            peer_max: AtomicUsize::new(usize::MAX),
            dead: AtomicBool::new(false),
            finished: AtomicBool::new(false),
            close: Arc::new(|| {}),
            decoder: Mutex::new(h2::Decoder::default()),
            frame_pool: Mutex::new(Vec::new()),
            self_ref: OnceLock::new(),
        });
        let _ = inner.self_ref.set(Arc::downgrade(&inner));
        inner
    }

    /// Closing a UDP flow retires the reader's sink, so the reader is woken instead of left blocked
    /// on a reply queue nobody will close.
    #[test]
    fn closing_a_udp_flow_wakes_its_reader() {
        let session = idle_session(Protocol::Smux, None);
        let target = Destination::Name("example.com".to_owned(), 443);
        let deliver: Deliver = Arc::new(|_, _| {});
        let flow = open_udp_on(&session, &target, &deliver).expect("flow");
        assert_eq!(
            session.sinks.lock().expect("sinks").len(),
            1,
            "the reader owns one sink"
        );
        flow.close();
        assert!(
            session.sinks.lock().expect("sinks").is_empty(),
            "close must retire the sink so the reader returns"
        );
    }

    /// The two H2 window frames are built on the stack: a repeat credit costs no heap buffer.
    #[test]
    fn an_h2_credit_writes_from_the_stack() {
        let session = idle_session(Protocol::H2Mux, None);
        // The first credit warms the write path; the repeat is what the frame buffer must not allocate.
        session.credit(1, 4096);
        let ((), counts) = ferrox_core::alloc_count::measure(|| session.credit(1, 4096));
        assert_eq!(
            counts.allocs, 0,
            "the window frames were allocated: {counts:?}"
        );
    }

    fn data_frame(protocol: Protocol, len: usize) -> Vec<u8> {
        match protocol {
            Protocol::Smux => smux_head(SMUX_PSH, 1, len).to_vec(),
            Protocol::Yamux => yamux_head(YAMUX_DATA, 0, 1, len as u32).to_vec(),
            Protocol::H2Mux => h2::frame_head(len, h2::T_DATA, 0, 1).to_vec(),
        }
    }

    fn read_frames(protocol: Protocol, frames: usize) -> ((), ferrox_core::alloc_count::Counts) {
        let payload = [7u8; 64];
        let mut script = Vec::new();
        for _ in 0..frames {
            script.extend_from_slice(&data_frame(protocol, payload.len()));
            script.extend_from_slice(&payload);
        }
        let (credits, _wake) = sync_channel(64);
        let session = idle_session(protocol, Some(credits));
        let reader: Box<dyn Read + Send> = Box::new(std::io::Cursor::new(script));
        ferrox_core::alloc_count::measure(|| session.read_loop(reader))
    }

    /// A frame's bytes land in the session's own buffer: doubling the frames leaves the session's
    /// one allocation where it was, where the old shape built a fresh vector for every frame.
    #[test]
    fn a_mux_frame_is_read_into_the_sessions_own_buffer() {
        for protocol in [Protocol::Smux, Protocol::Yamux, Protocol::H2Mux] {
            let ((), few) = read_frames(protocol, 8);
            let ((), many) = read_frames(protocol, 16);
            assert_eq!(
                few.allocs, many.allocs,
                "{protocol:?}: no allocation scales with the frames"
            );
            let ((), before) = ferrox_core::alloc_count::measure(|| {
                let mut olds = Vec::with_capacity(16);
                for _ in 0..16 {
                    olds.push(vec![0u8; 64]);
                }
                assert_eq!(olds.len(), 16);
            });
            assert!(
                before.allocs >= 16 && many.allocs < before.allocs,
                "{protocol:?}: the old shape built one vector per frame, this one none"
            );
        }
    }

    /// A queued frame is the buffer the parser read, byte for byte and address for address.
    #[test]
    fn a_delivered_frame_keeps_the_buffer_the_parser_read() {
        let session = idle_session(Protocol::Smux, None);
        let mut stream = session.attach(1).expect("stream");
        let frame = Vec::with_capacity(64);
        let base = frame.as_ptr();
        let capacity = frame.capacity();
        session.frame_pool.lock().expect("pool").push(frame);
        let mut script = smux_head(SMUX_PSH, 1, 7).to_vec();
        script.extend_from_slice(b"payload");
        Arc::clone(&session).read_loop(Box::new(std::io::Cursor::new(script)));
        {
            let queue = stream.replies.as_ref().expect("replies");
            let state = queue.state.lock().expect("state");
            let front = state.messages.front().expect("queued");
            assert_eq!(front.data.as_ptr(), base, "the frame was copied");
            assert_eq!(front.data.len(), 7);
            assert_eq!(front.data.capacity(), capacity);
            assert_eq!(&front.data[..], b"payload");
        }
        let mut out = [0u8; 7];
        stream.read_exact(&mut out).expect("read");
        assert_eq!(&out, b"payload");
        let reused = session.take_frame();
        assert_eq!(reused.as_ptr(), base, "the drained frame was not returned");
        assert_eq!(reused.capacity(), capacity);
    }

    /// A padded h2mux frame compacts its payload inside the frame buffer it read, with no copy out of the padding.
    #[test]
    fn a_padded_h2_frame_compacts_in_the_sessions_own_buffer() {
        let session = idle_session(Protocol::H2Mux, None);
        let mut stream = session.attach(2).expect("stream");
        let frame = Vec::with_capacity(64);
        let base = frame.as_ptr();
        session.frame_pool.lock().expect("pool").push(frame);
        let script = h2_frame(h2::T_DATA, h2::F_PADDED, 2, &[3, b'a', b'b', b'c', 0, 0, 0]);
        Arc::clone(&session).read_loop(Box::new(std::io::Cursor::new(script)));
        {
            let queue = stream.replies.as_ref().expect("replies");
            let state = queue.state.lock().expect("state");
            let front = state.messages.front().expect("queued");
            assert_eq!(
                front.data.as_ptr(),
                base,
                "the padded frame allocated a copy"
            );
            assert_eq!(&front.data[..], b"abc");
        }
        let mut out = [0u8; 3];
        stream.read_exact(&mut out).expect("read");
        assert_eq!(&out, b"abc");
        let reused = session.take_frame();
        assert_eq!(reused.as_ptr(), base);
        assert!(reused.capacity() >= 64);
    }

    /// Draining a delivered frame returns its allocation to the session, capacity and base intact.
    #[test]
    fn a_drained_frame_returns_its_buffer_to_the_session() {
        let session = idle_session(Protocol::Smux, None);
        let mut stream = session.attach(1).expect("stream");
        let mut frame = Vec::with_capacity(64);
        frame.extend_from_slice(b"payload");
        let base = frame.as_ptr();
        let capacity = frame.capacity();
        assert!(session.deliver_owned(1, frame, false, 7).is_none());
        let mut out = [0u8; 7];
        stream.read_exact(&mut out).expect("read");
        assert_eq!(&out, b"payload");
        let mut reused = session.take_frame();
        assert_eq!(reused.as_ptr(), base, "the frame allocation was not reused");
        assert_eq!(reused.capacity(), capacity);
        reused.clear();
        reused.extend_from_slice(b"another");
        assert_eq!(reused.as_ptr(), base);
        assert_eq!(reused.capacity(), capacity);
        assert!(session.deliver_owned(1, reused, false, 7).is_none());
        stream.read_exact(&mut out).expect("read");
        assert_eq!(&out, b"another");
        let again = session.take_frame();
        assert_eq!(
            again.as_ptr(),
            base,
            "the push/drain cycle moved the buffer"
        );
        assert_eq!(again.capacity(), capacity);
    }

    /// A replies handle dropped with frames still queued gives those buffers back to the session,
    /// including the last one, so the next read does not allocate.
    #[test]
    fn a_dropped_replies_handle_returns_its_frames() {
        let session = idle_session(Protocol::Smux, None);
        let mut stream = session.attach(1).expect("stream");
        let replies = stream.take_replies().expect("replies");
        let mut frame = Vec::with_capacity(64);
        frame.extend_from_slice(b"payload");
        let base = frame.as_ptr();
        let capacity = frame.capacity();
        assert!(session.deliver_owned(1, frame, false, 7).is_none());
        drop(replies);
        let reused = session.take_frame();
        assert_eq!(reused.as_ptr(), base, "the dropped handle leaked its frame");
        assert_eq!(reused.capacity(), capacity);
    }

    /// A reply the downlink wrote returns its frame to the session instead of the allocator.
    #[test]
    fn a_recycled_reply_returns_its_frame_to_the_session() {
        let session = idle_session(Protocol::Smux, None);
        let mut stream = session.attach(1).expect("stream");
        let replies = stream.take_replies().expect("replies");
        let mut frame = Vec::with_capacity(64);
        frame.extend_from_slice(b"payload");
        let base = frame.as_ptr();
        let capacity = frame.capacity();
        assert!(session.deliver_owned(1, frame, false, 7).is_none());
        let msg = replies.recv().expect("reply");
        replies.recycle(msg.data);
        let reused = session.take_frame();
        assert_eq!(reused.as_ptr(), base, "the written frame was not recycled");
        assert_eq!(reused.capacity(), capacity);
    }

    /// The mux UDP reader hands every payload over byte for byte, and its datagram buffer is the
    /// stream's own: sixteen packets cost what eight did.
    #[test]
    fn a_mux_udp_packet_is_read_into_the_sessions_own_buffer() {
        let word = b"pingpong";
        let packets = |count: usize| {
            let session = idle_session(Protocol::Smux, None);
            let stream = session.attach(1).expect("stream");
            let mut script = vec![0u8];
            for _ in 0..count {
                script.extend_from_slice(&(word.len() as u16).to_be_bytes());
                script.extend_from_slice(word);
            }
            session.deliver(1, &script, true);
            let seen = Arc::new(Mutex::new(Vec::<u8>::with_capacity(word.len() * count)));
            let sink = Arc::clone(&seen);
            let deliver: Deliver = Arc::new(move |data, _| {
                if let Ok(mut seen) = sink.lock() {
                    seen.extend_from_slice(data);
                }
            });
            let ((), counts) = ferrox_core::alloc_count::measure(|| {
                read_udp_packets(stream, &deliver, &AtomicBool::new(false));
            });
            let bytes = seen.lock().expect("seen").clone();
            (counts, bytes)
        };
        let (few, bytes) = packets(8);
        assert_eq!(bytes, word.repeat(8), "every payload reaches the callback");
        let (many, bytes) = packets(16);
        assert_eq!(bytes, word.repeat(16), "every payload reaches the callback");
        assert_eq!(
            few.allocs, many.allocs,
            "no allocation scales with the packets"
        );
        let ((), before) = ferrox_core::alloc_count::measure(|| {
            let mut olds = Vec::with_capacity(16);
            for _ in 0..16 {
                olds.push(vec![0u8; word.len()]);
            }
            assert_eq!(olds.len(), 16);
        });
        assert!(
            before.allocs >= 16 && many.allocs < before.allocs,
            "the old shape built one vector per packet, this one none"
        );
    }

    #[test]
    fn request_names_and_padding_round_trip() {
        for (name, protocol) in [
            ("smux", Protocol::Smux),
            ("yamux", Protocol::Yamux),
            ("h2mux", Protocol::H2Mux),
            ("", Protocol::H2Mux),
        ] {
            assert_eq!(Protocol::parse(name), Some(protocol));
        }
        assert_eq!(Protocol::parse("mux.cool"), None);
        let mut encoded = Vec::new();
        write_request(&mut encoded, Protocol::Yamux, true).expect("encode");
        assert_eq!(encoded[..3], [1, 1, 1]);
        let mut input = encoded.as_slice();
        assert_eq!(
            read_request(&mut input).expect("decode"),
            (Protocol::Yamux, true)
        );
    }

    struct TapWrite {
        written: Arc<Mutex<Vec<u8>>>,
        writes: Arc<AtomicUsize>,
        vectors: Arc<AtomicUsize>,
        flushes: Arc<AtomicUsize>,
    }

    impl Write for TapWrite {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.writes.fetch_add(1, Ordering::Relaxed);
            self.written.lock().expect("tap").extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
            self.vectors.fetch_add(1, Ordering::Relaxed);
            let mut written = self.written.lock().expect("tap");
            let mut len = 0;
            for buf in bufs {
                written.extend_from_slice(buf);
                len += buf.len();
            }
            Ok(len)
        }

        fn flush(&mut self) -> io::Result<()> {
            self.flushes.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
    }

    struct SliceWrite {
        written: Arc<Mutex<Vec<u8>>>,
        writes: Arc<AtomicUsize>,
        flushes: Arc<AtomicUsize>,
    }

    impl Write for SliceWrite {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.writes.fetch_add(1, Ordering::Relaxed);
            self.written.lock().expect("tap").extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            self.flushes.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
    }

    struct PartWrite {
        written: Arc<Mutex<Vec<u8>>>,
        calls: Arc<AtomicUsize>,
        budget: usize,
    }

    impl Write for PartWrite {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            let take = bytes.len().min(self.budget);
            self.calls.fetch_add(1, Ordering::Relaxed);
            self.written
                .lock()
                .expect("tap")
                .extend_from_slice(&bytes[..take]);
            Ok(take)
        }

        fn write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            let mut room = self.budget;
            let mut taken = 0;
            let mut written = self.written.lock().expect("tap");
            for buf in bufs {
                let take = buf.len().min(room);
                written.extend_from_slice(&buf[..take]);
                taken += take;
                room -= take;
                if room == 0 {
                    break;
                }
            }
            Ok(taken)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn frame_through(write: Box<dyn Write + Send>) -> bool {
        let (entered, reading) = channel();
        let (release, wake) = channel();
        let (done, reader_done) = channel();
        let session = Inner::start(
            Protocol::Smux,
            Role::Client,
            Box::new(StoppingReader {
                entered,
                wake,
                done,
            }),
            write,
            Arc::new(|| {}),
        )
        .expect("session");
        assert_eq!(
            reading.recv_timeout(std::time::Duration::from_secs(1)),
            Ok(()),
            "the reader is inside read before the frame is written"
        );
        let ok = session.write_frame(&[1, 2, 3], &[4, 5]);
        release.send(()).expect("release");
        assert_eq!(
            reader_done.recv_timeout(std::time::Duration::from_secs(1)),
            Ok(()),
            "the reader thread ends with the test"
        );
        ok
    }

    #[test]
    fn a_frame_reaches_a_vectored_carrier_in_one_call() {
        let written = Arc::new(Mutex::new(Vec::new()));
        let writes = Arc::new(AtomicUsize::new(0));
        let vectors = Arc::new(AtomicUsize::new(0));
        let flushes = Arc::new(AtomicUsize::new(0));
        assert!(frame_through(Box::new(TapWrite {
            written: Arc::clone(&written),
            writes: Arc::clone(&writes),
            vectors: Arc::clone(&vectors),
            flushes: Arc::clone(&flushes),
        })));
        assert_eq!(*written.lock().expect("tap"), [1, 2, 3, 4, 5]);
        assert_eq!(
            vectors.load(Ordering::Relaxed),
            1,
            "the head and body took {} vectors",
            vectors.load(Ordering::Relaxed)
        );
        assert_eq!(
            writes.load(Ordering::Relaxed),
            0,
            "a vector-capable carrier was handed one slice at a time"
        );
        assert_eq!(flushes.load(Ordering::Relaxed), 1);

        let written = Arc::new(Mutex::new(Vec::new()));
        let writes = Arc::new(AtomicUsize::new(0));
        let flushes = Arc::new(AtomicUsize::new(0));
        assert!(frame_through(Box::new(SliceWrite {
            written: Arc::clone(&written),
            writes: Arc::clone(&writes),
            flushes: Arc::clone(&flushes),
        })));
        assert_eq!(
            *written.lock().expect("tap"),
            [1, 2, 3, 4, 5],
            "both slices arrive in order through a writer with the trait's own vector"
        );
        assert_eq!(
            writes.load(Ordering::Relaxed),
            2,
            "a writer that takes only the first slice is handed the head and the body apart"
        );
        assert_eq!(flushes.load(Ordering::Relaxed), 1);

        let written = Arc::new(Mutex::new(Vec::new()));
        let calls = Arc::new(AtomicUsize::new(0));
        assert!(frame_through(Box::new(PartWrite {
            written: Arc::clone(&written),
            calls: Arc::clone(&calls),
            budget: 4,
        })));
        assert_eq!(
            *written.lock().expect("tap"),
            [1, 2, 3, 4, 5],
            "a short accept spanning the head and the body is retried with the remainder"
        );
        assert_eq!(
            calls.load(Ordering::Relaxed),
            2,
            "four bytes across the boundary and one after it is two calls"
        );
    }

    #[test]
    fn a_yamux_window_syn_grants_its_increment() {
        let (client, server) = pair();
        let read = server.try_clone().expect("read");
        let write = server.try_clone().expect("write");
        let stop = server.try_clone().expect("stop");
        let close: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            let _ = stop.shutdown(Shutdown::Both);
        });
        let session = Inner::start(
            Protocol::Yamux,
            Role::Server,
            Box::new(read),
            Box::new(write),
            close,
        )
        .expect("session");
        let mut peer = &client;
        peer.write_all(&yamux_head(YAMUX_WINDOW, YAMUX_SYN, 2, 1024))
            .expect("window syn");
        let stream = session.accept().expect("stream");
        let granted = YAMUX_STREAM_WINDOW + 1024;
        assert_eq!(
            stream.window.take_up_to(granted as usize),
            Some(granted as usize),
            "a SYN's window increment must reach the stream before the application sees it"
        );
    }

    #[test]
    fn h2_end_stream_on_headers_closes_across_continuation() {
        let (client, server) = pair();
        let read = client.try_clone().expect("read");
        let write = client.try_clone().expect("write");
        let stop = client.try_clone().expect("stop");
        let close: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            let _ = stop.shutdown(Shutdown::Both);
        });
        let session = Inner::start(
            Protocol::H2Mux,
            Role::Client,
            Box::new(read),
            Box::new(write),
            close,
        )
        .expect("session");
        let target = Destination::Name("example.com".to_owned(), 443);
        let stream = session.open(&target, true).expect("open");
        let id = stream.id;
        let block = h2::block_encode(&[(":status", "200")]);
        let mut peer = &server;
        let mut frame = Vec::new();
        frame.extend_from_slice(&h2::frame_head(block.len(), h2::T_HEADERS, h2::F_END, id));
        frame.extend_from_slice(&block);
        frame.extend_from_slice(&h2::frame_head(0, h2::T_CONT, h2::F_END_HEADERS, id));
        peer.write_all(&frame).expect("headers");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
        loop {
            let ended = session
                .sinks
                .lock()
                .is_ok_and(|sinks| sinks.get(&id).is_some_and(|sink| sink.remote_end));
            if ended {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "END_STREAM on HEADERS did not close the receive side"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    #[test]
    fn a_connect_that_ends_in_its_headers_is_reset() {
        let (client, server) = pair();
        let read = server.try_clone().expect("read");
        let write = server.try_clone().expect("write");
        let stop = server.try_clone().expect("stop");
        let close: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            let _ = stop.shutdown(Shutdown::Both);
        });
        let _session = Inner::start(
            Protocol::H2Mux,
            Role::Server,
            Box::new(read),
            Box::new(write),
            close,
        )
        .expect("session");
        client
            .set_read_timeout(Some(std::time::Duration::from_secs(1)))
            .ok();
        let mut peer = &client;
        peer.write_all(h2::MAGIC).expect("magic");
        let block = h2::block_encode(&[(":method", "CONNECT"), (":authority", "localhost")]);
        let mut frame = Vec::new();
        frame.extend_from_slice(&h2::frame_head(
            block.len(),
            h2::T_HEADERS,
            h2::F_END | h2::F_END_HEADERS,
            1,
        ));
        frame.extend_from_slice(&block);
        peer.write_all(&frame).expect("headers");
        loop {
            let (len, kind, _flags, id) = h2::read_head(&mut peer).expect("frame");
            let mut body = vec![0u8; len];
            peer.read_exact(&mut body).expect("body");
            if id == 1 {
                assert_eq!(
                    kind,
                    h2::T_RST,
                    "a CONNECT that ends in its headers has no request to read"
                );
                return;
            }
        }
    }

    #[test]
    fn an_h2_peer_limit_blocks_the_second_stream() {
        let (client, server) = pair();
        let read = client.try_clone().expect("read");
        let write = client.try_clone().expect("write");
        let stop = client.try_clone().expect("stop");
        let close: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            let _ = stop.shutdown(Shutdown::Both);
        });
        let session = Inner::start(
            Protocol::H2Mux,
            Role::Client,
            Box::new(read),
            Box::new(write),
            close,
        )
        .expect("session");
        server
            .set_read_timeout(Some(std::time::Duration::from_secs(1)))
            .ok();
        let mut peer = &server;
        let mut magic = [0u8; 24];
        peer.read_exact(&mut magic).expect("magic");
        let mut settings = Vec::new();
        settings.extend_from_slice(&H2_SETTINGS_MAX_CONCURRENT.to_be_bytes());
        settings.extend_from_slice(&1u32.to_be_bytes());
        let mut frame = Vec::new();
        frame.extend_from_slice(&h2::frame_head(settings.len(), h2::T_SETTINGS, 0, 0));
        frame.extend_from_slice(&settings);
        peer.write_all(&frame).expect("settings");
        loop {
            let (len, kind, flags, _) = h2::read_head(&mut peer).expect("frame");
            let mut body = vec![0u8; len];
            peer.read_exact(&mut body).expect("body");
            if kind == h2::T_SETTINGS && flags & h2::F_ACK != 0 {
                break;
            }
        }
        let target = Destination::Name("example.com".to_owned(), 443);
        let first = session.open(&target, true).expect("first stream");
        assert!(
            session.open(&target, true).is_none(),
            "a peer that allows one concurrent stream must block the second open"
        );
        drop(first);
    }

    fn headers_old(request: bool) -> Vec<u8> {
        let block = if request {
            h2::block_encode(&[(":method", "CONNECT"), (":authority", "localhost")])
        } else {
            h2::block_encode(&[(":status", "200")])
        };
        let mut frame = Vec::with_capacity(9 + block.len());
        frame.extend_from_slice(&h2::frame_head(
            block.len(),
            h2::T_HEADERS,
            h2::F_END_HEADERS,
            2,
        ));
        frame.extend_from_slice(&block);
        frame
    }

    #[inline(never)]
    fn headers_old_rounds(request: bool, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(headers_old(request).len());
        }
        total
    }

    #[inline(never)]
    fn headers_fast(
        session: &Inner,
        written: &Mutex<Vec<u8>>,
        request: bool,
        rounds: usize,
    ) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            written.lock().expect("tap").clear();
            assert!(session.write_headers(2, request));
            total = total.wrapping_add(written.lock().expect("tap").len());
        }
        total
    }

    #[test]
    fn the_h2_head_blocks_cost_no_per_open_build() {
        let written = Arc::new(Mutex::new(Vec::new()));
        let session = idle_session(Protocol::H2Mux, None);
        *session.write.lock().expect("write") = Box::new(TapWrite {
            written: Arc::clone(&written),
            writes: Arc::new(AtomicUsize::new(0)),
            vectors: Arc::new(AtomicUsize::new(0)),
            flushes: Arc::new(AtomicUsize::new(0)),
        });
        for request in [true, false] {
            written.lock().expect("tap").clear();
            assert!(session.write_headers(2, request));
            assert_eq!(*written.lock().expect("tap"), headers_old(request));
            assert_eq!(
                headers_fast(&session, &written, request, 8),
                headers_old_rounds(request, 8)
            );
        }
    }
}
