//! `AnyTLS` over TLS or plain TCP: password prologue, frame multiplexing, and session reuse.

use crate::conn::Connection;
use crate::json::Json;
use crate::proxy::{self, Destination};
use ferrox_core::tls::{TlsConfig, TlsProvider as _};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::{IoSlice, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError, Weak};
use std::thread;
use std::time::{Duration, Instant};

const WASTE: u8 = 0;
const SYN: u8 = 1;
const PSH: u8 = 2;
const FIN: u8 = 3;
const SETTINGS: u8 = 4;
const ALERT: u8 = 5;
const UPDATE_PADDING: u8 = 6;
const SYNACK: u8 = 7;
const HEART_REQUEST: u8 = 8;
const HEART_RESPONSE: u8 = 9;
const SERVER_SETTINGS: u8 = 10;

const VERSION: u32 = 2;
const HEADER: usize = 7;
const MAX_FRAME: usize = 0xffff;
const PADDING_LIMIT: usize = 1 << 20;
const WASTE_BATCH: usize = 16;
static ZEROS: [u8; MAX_FRAME] = [0; MAX_FRAME];
const PASSWORD_LEN: usize = 32;
const POLL: Duration = Duration::from_millis(100);
const OPEN_TIMEOUT: Duration = Duration::from_secs(3);
const IDLE_SESSION_TIMEOUT: Duration = Duration::from_secs(60);
const IDLE_SESSION_SWEEP: Duration = Duration::from_secs(30);
const STREAM_QUEUE_LIMIT: usize = 64 * 1024;
const QUEUE_CHUNKS: usize = 16;
const SESSION_QUEUE_LIMIT: usize = 8 * 1024 * 1024;
/// Connection workers one listener admits before any password is checked.
const MAX_SESSIONS: usize = 256;
/// Stream workers one authenticated session admits at once.
const MAX_SESSION_STREAMS: usize = 128;
/// Stream workers every session on one listener admits together.
const MAX_LISTENER_STREAMS: usize = 1024;

const DEFAULT_PADDING: &[u8] = b"stop=8
0=30-30
1=100-400
2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000
3=9-9,500-1000
4=500-1000
5=500-1000
6=500-1000
7=500-1000";

type Reader = Box<dyn Read + Send>;
type Writer = Box<dyn crate::proxy::FrameWrite + Send>;

#[derive(Clone)]
enum PaddingStep {
    Check,
    Range(usize, usize),
}

enum PaddingSize {
    Check,
    Bytes(usize),
}

#[derive(Clone)]
struct Padding {
    raw: Vec<u8>,
    md5: String,
    stop: u32,
    records: BTreeMap<u32, Vec<PaddingStep>>,
}

impl Padding {
    fn new(raw: &[u8]) -> Option<Self> {
        let scheme = parse_settings(raw);
        if scheme.is_empty() {
            return None;
        }
        let stop = scheme.get("stop")?.parse::<u32>().ok()?;
        let md5 = format!("{:x}", md5::compute(raw));
        let mut records = BTreeMap::new();
        for (key, value) in &scheme {
            if !canonical_key(key) {
                continue;
            }
            let Ok(packet) = key.parse::<u32>() else {
                continue;
            };
            let mut steps = Vec::new();
            for item in value.split(',') {
                if item == "c" {
                    steps.push(PaddingStep::Check);
                    continue;
                }
                let Some((low, high)) = item.split_once('-') else {
                    continue;
                };
                let (Ok(low), Ok(high)) = (low.parse::<i64>(), high.parse::<i64>()) else {
                    continue;
                };
                let (low, high) = if low > high { (high, low) } else { (low, high) };
                if low <= 0 || high > (1 << 20) {
                    continue;
                }
                steps.push(PaddingStep::Range(low as usize, high as usize));
            }
            if !steps.is_empty() {
                records.insert(packet, steps);
            }
        }
        Some(Self {
            raw: raw.to_vec(),
            md5,
            stop,
            records,
        })
    }

    fn default_scheme() -> Self {
        Self::new(DEFAULT_PADDING).expect("the default padding scheme parses")
    }

    fn handshake_padding(&self) -> usize {
        match self.records.get(&0).and_then(|steps| steps.first()) {
            Some(PaddingStep::Range(low, high)) => a_size(*low, *high),
            _ => 0,
        }
    }

    /// The record's steps, each length drawn as the packet reaches it: a short packet never draws the ranges it does not consume.
    fn steps(&self, packet: u32) -> impl Iterator<Item = PaddingSize> + '_ {
        self.records.get(&packet).into_iter().flat_map(|steps| {
            steps.iter().map(|step| match step {
                PaddingStep::Check => PaddingSize::Check,
                PaddingStep::Range(low, high) => PaddingSize::Bytes(a_size(*low, *high)),
            })
        })
    }
}

fn a_size(low: usize, high: usize) -> usize {
    if high <= low {
        return low;
    }
    let mut bytes = [0u8; 8];
    if crate::entropy::fill(&mut bytes).is_none() {
        return low;
    }
    low + (u64::from_le_bytes(bytes) % (high - low) as u64) as usize
}

#[cfg(test)]
mod math_order18_padding_entropy {
    use super::*;

    #[test]
    fn the_padding_lengths_ride_one_entropy_fill() {
        crate::entropy::drain_to_boundary();
        let start = crate::entropy::fills();
        for _ in 0..256 {
            let size = a_size(7, 2048);
            assert!(
                (7..2048).contains(&size),
                "a range draw stays in range: {size}"
            );
        }
        assert_eq!(
            crate::entropy::fills() - start,
            1,
            "256 eight-byte draws ride one fill"
        );
    }
}

#[derive(Clone)]
enum Terminal {
    Eof,
    Failed(String),
}

struct QueueUsage {
    bytes: usize,
    closed: bool,
}

struct QueueBudget {
    limit: usize,
    used: Mutex<QueueUsage>,
    wake: Condvar,
}

impl QueueBudget {
    fn new(limit: usize) -> Self {
        Self {
            limit,
            used: Mutex::new(QueueUsage {
                bytes: 0,
                closed: false,
            }),
            wake: Condvar::new(),
        }
    }

    fn reserve(&self, bytes: usize, alive: &AtomicBool) -> bool {
        let mut used = self.used.lock().unwrap_or_else(PoisonError::into_inner);
        while used.bytes.saturating_add(bytes) > self.limit
            && !used.closed
            && alive.load(Ordering::Relaxed)
        {
            used = self
                .wake
                .wait_timeout(used, POLL)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        if used.closed || !alive.load(Ordering::Relaxed) {
            return false;
        }
        used.bytes += bytes;
        true
    }

    fn release(&self, bytes: usize) {
        let mut used = self.used.lock().unwrap_or_else(PoisonError::into_inner);
        used.bytes = used.bytes.saturating_sub(bytes);
        drop(used);
        self.wake.notify_all();
    }

    fn close(&self) {
        let mut used = self.used.lock().unwrap_or_else(PoisonError::into_inner);
        used.closed = true;
        drop(used);
        self.wake.notify_all();
    }
}

enum Payload {
    Owned {
        bytes: Vec<u8>,
        recycled: bool,
    },
    Window {
        window: Arc<PlainWindow>,
        at: usize,
        end: usize,
    },
}

impl Default for Payload {
    fn default() -> Self {
        Self::empty()
    }
}

impl Payload {
    fn empty() -> Self {
        Self::Owned {
            bytes: Vec::new(),
            recycled: false,
        }
    }

    fn owned(bytes: Vec<u8>, recycled: bool) -> Self {
        Self::Owned { bytes, recycled }
    }

    fn len(&self) -> usize {
        match self {
            Self::Owned { bytes, .. } => bytes.len(),
            Self::Window { at, end, .. } => end - at,
        }
    }

    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Owned { bytes, .. } => bytes,
            Self::Window { window, at, end } => &window.data[*at..*end],
        }
    }

    fn extend_with(&mut self, more: &Payload) {
        if more.is_empty() {
            return;
        }
        if let Self::Owned { bytes, .. } = self {
            bytes.extend_from_slice(more.as_slice());
            return;
        }
        let mut joined = Vec::with_capacity(self.len() + more.len());
        joined.extend_from_slice(self.as_slice());
        joined.extend_from_slice(more.as_slice());
        *self = Self::Owned {
            bytes: joined,
            recycled: false,
        };
    }

    #[cfg(test)]
    fn capacity(&self) -> usize {
        match self {
            Self::Owned { bytes, .. } => bytes.capacity(),
            Self::Window { .. } => 0,
        }
    }
}

impl Drop for Payload {
    fn drop(&mut self) {
        if let Self::Owned {
            bytes,
            recycled: true,
        } = self
        {
            give_frame_room(std::mem::take(bytes));
        }
    }
}

struct StreamInner {
    queue: VecDeque<Payload>,
    head: usize,
    queued: usize,
    terminal: Option<Terminal>,
}

struct StreamState {
    inner: Mutex<StreamInner>,
    wake: Condvar,
    parked_wake: Arc<proxy::lane_pool::Wake>,
    armed: AtomicBool,
    attached: AtomicBool,
    budget: Arc<QueueBudget>,
}

impl StreamState {
    fn new(budget: Arc<QueueBudget>) -> Self {
        Self {
            inner: Mutex::new(StreamInner {
                queue: VecDeque::new(),
                head: 0,
                queued: 0,
                terminal: None,
            }),
            wake: Condvar::new(),
            parked_wake: Arc::new(proxy::lane_pool::Wake::new()),
            armed: AtomicBool::new(false),
            attached: AtomicBool::new(false),
            budget,
        }
    }

    #[cfg(test)]
    fn push(&self, data: Vec<u8>, recycled: bool, alive: &AtomicBool) {
        self.push_payload(Payload::owned(data, recycled), alive);
    }

    fn push_payload(&self, data: Payload, alive: &AtomicBool) {
        if data.is_empty() {
            return;
        }
        let len = data.len();
        if !self.budget.reserve(len, alive) {
            return;
        }
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        while inner.terminal.is_none()
            && inner.queued.saturating_add(len) > STREAM_QUEUE_LIMIT
            && alive.load(Ordering::Relaxed)
        {
            inner = self
                .wake
                .wait_timeout(inner, POLL)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        if inner.terminal.is_some() || !alive.load(Ordering::Relaxed) {
            drop(inner);
            self.budget.release(len);
            return;
        }
        let state = &mut *inner;
        state.queued += len;
        // A frame keeps its own buffer until the stream holds QUEUE_CHUNKS of them; past that a small frame rides the tail, so a one-byte-frame peer cannot buy one allocation per byte.
        if state.queue.len() < QUEUE_CHUNKS {
            state.queue.push_back(data);
        } else if let Some(tail) = state.queue.back_mut() {
            tail.extend_with(&data);
        }
        drop(inner);
        self.wake.notify_all();
        self.parked_wake.wake();
    }

    fn end(&self, terminal: Terminal) {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if inner.terminal.is_none() {
            inner.terminal = Some(terminal);
        }
        drop(inner);
        self.wake.notify_all();
        self.parked_wake.wake();
    }

    fn read(
        &self,
        buf: &mut [u8],
        timeout: Option<Duration>,
        alive: &AtomicBool,
    ) -> std::io::Result<usize> {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            if !inner.queue.is_empty() {
                let state = &mut *inner;
                let mut filled = 0;
                while filled < buf.len() {
                    let Some(front) = state.queue.front() else {
                        break;
                    };
                    let bytes = front.as_slice();
                    let take = (bytes.len() - state.head).min(buf.len() - filled);
                    buf[filled..filled + take]
                        .copy_from_slice(&bytes[state.head..state.head + take]);
                    filled += take;
                    state.head += take;
                    let drained = state.head == bytes.len();
                    if drained {
                        state.head = 0;
                        let _ = state.queue.pop_front();
                    }
                }
                state.queued -= filled;
                drop(inner);
                self.budget.release(filled);
                self.wake.notify_all();
                return Ok(filled);
            }
            if let Some(terminal) = &inner.terminal {
                return match terminal {
                    Terminal::Eof => Ok(0),
                    Terminal::Failed(why) => Err(std::io::Error::new(
                        std::io::ErrorKind::ConnectionReset,
                        why.clone(),
                    )),
                };
            }
            if !alive.load(Ordering::Relaxed) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "anytls session closed",
                ));
            }
            let wait = timeout.unwrap_or(POLL);
            let (next, result) = self
                .wake
                .wait_timeout(inner, wait)
                .unwrap_or_else(PoisonError::into_inner);
            inner = next;
            if result.timed_out() && timeout.is_some() && inner.queue.is_empty() {
                return Err(std::io::Error::from(std::io::ErrorKind::WouldBlock));
            }
        }
    }

    /// A relay step's read: drains what is queued or hands the wait to the lane's source park,
    /// with no condvar turn spent holding a worker.
    fn read_ready(&self, buf: &mut [u8], alive: &AtomicBool) -> std::io::Result<usize> {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if !inner.queue.is_empty() {
            let state = &mut *inner;
            let mut filled = 0;
            while filled < buf.len() {
                let Some(front) = state.queue.front() else {
                    break;
                };
                let bytes = front.as_slice();
                let take = (bytes.len() - state.head).min(buf.len() - filled);
                buf[filled..filled + take].copy_from_slice(&bytes[state.head..state.head + take]);
                filled += take;
                state.head += take;
                if state.head == bytes.len() {
                    state.head = 0;
                    let _ = state.queue.pop_front();
                }
            }
            state.queued -= filled;
            drop(inner);
            self.budget.release(filled);
            self.wake.notify_all();
            return Ok(filled);
        }
        if let Some(terminal) = &inner.terminal {
            return match terminal {
                Terminal::Eof => Ok(0),
                Terminal::Failed(why) => Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionReset,
                    why.clone(),
                )),
            };
        }
        if !alive.load(Ordering::Relaxed) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "anytls session closed",
            ));
        }
        let seen = self.parked_wake.generation();
        drop(inner);
        proxy::note_wait_source(&self.parked_wake, seen);
        Err(std::io::Error::from(std::io::ErrorKind::WouldBlock))
    }

    /// A relay step's whole-frame wait: drains one queued frame or names the queue it would park on,
    /// without blocking a worker.
    fn poll_whole(&self, alive: &AtomicBool) -> proxy::FrameWait<AdoptedFrame> {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if !inner.queue.is_empty() {
            if inner.head != 0 {
                return proxy::FrameWait::Unsupported;
            }
            let payload = inner
                .queue
                .pop_front()
                .expect("a nonempty queue has a front");
            inner.queued -= payload.len();
            drop(inner);
            self.budget.release(payload.len());
            self.wake.notify_all();
            return proxy::FrameWait::Frame(AdoptedFrame { payload });
        }
        if let Some(terminal) = &inner.terminal {
            return match terminal {
                Terminal::Eof => proxy::FrameWait::Eof,
                Terminal::Failed(_) => proxy::FrameWait::Lost,
            };
        }
        if !alive.load(Ordering::Relaxed) {
            return proxy::FrameWait::Lost;
        }
        let seen = self.parked_wake.generation();
        drop(inner);
        proxy::note_wait_source(&self.parked_wake, seen);
        proxy::FrameWait::Idle
    }

    /// Blocks up to `turn` for the next whole frame, so a relay lane adopts it instead of reading through a copy.
    fn wait_whole(&self, turn: Duration, alive: &AtomicBool) -> proxy::FrameWait<AdoptedFrame> {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            if !inner.queue.is_empty() {
                if inner.head != 0 {
                    return proxy::FrameWait::Unsupported;
                }
                let payload = inner
                    .queue
                    .pop_front()
                    .expect("a nonempty queue has a front");
                inner.queued -= payload.len();
                drop(inner);
                self.budget.release(payload.len());
                self.wake.notify_all();
                return proxy::FrameWait::Frame(AdoptedFrame { payload });
            }
            if let Some(terminal) = &inner.terminal {
                return match terminal {
                    Terminal::Eof => proxy::FrameWait::Eof,
                    Terminal::Failed(_) => proxy::FrameWait::Lost,
                };
            }
            if !alive.load(Ordering::Relaxed) {
                return proxy::FrameWait::Lost;
            }
            let (next, result) = self
                .wake
                .wait_timeout(inner, turn)
                .unwrap_or_else(PoisonError::into_inner);
            inner = next;
            if result.timed_out() && inner.queue.is_empty() {
                let seen = self.parked_wake.generation();
                drop(inner);
                proxy::note_wait_source(&self.parked_wake, seen);
                return proxy::FrameWait::Idle;
            }
        }
    }

    /// Hands a whole queued frame to the relay: the allocation the session queued leaves as-is, so the payload never crosses a copy into the relay's own buffer. A front the read path already consumed a prefix of stays for that path.
    fn take_whole(&self) -> Option<AdoptedFrame> {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if inner.queue.is_empty() || inner.head != 0 {
            return None;
        }
        let payload = inner.queue.pop_front()?;
        inner.queued -= payload.len();
        drop(inner);
        self.budget.release(payload.len());
        self.wake.notify_all();
        Some(AdoptedFrame { payload })
    }

    /// Delivers a wire frame straight to the waiting lane while the stream is still attached and its queue is empty.
    fn adopt_direct(&self, payload: &mut Payload, alive: &AtomicBool) -> Option<AdoptedFrame> {
        if payload.is_empty() || !alive.load(Ordering::Relaxed) {
            return None;
        }
        let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if inner.terminal.is_some() || !inner.queue.is_empty() {
            return None;
        }
        Some(AdoptedFrame {
            payload: std::mem::take(payload),
        })
    }

    /// A pull-driven session reads its frames on the waiting lane instead of a reader thread, so the wait pumps the wire itself.
    fn wait_whole_pull(
        &self,
        turn: Duration,
        shared: &Shared,
        id: u32,
    ) -> proxy::FrameWait<AdoptedFrame> {
        let deadline = Instant::now() + turn;
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            if !inner.queue.is_empty() {
                if inner.head != 0 {
                    return proxy::FrameWait::Unsupported;
                }
                let payload = inner
                    .queue
                    .pop_front()
                    .expect("a nonempty queue has a front");
                inner.queued -= payload.len();
                drop(inner);
                self.budget.release(payload.len());
                self.wake.notify_all();
                return proxy::FrameWait::Frame(AdoptedFrame { payload });
            }
            if let Some(terminal) = &inner.terminal {
                return match terminal {
                    Terminal::Eof => proxy::FrameWait::Eof,
                    Terminal::Failed(_) => proxy::FrameWait::Lost,
                };
            }
            if !shared.alive() {
                return proxy::FrameWait::Lost;
            }
            let now = Instant::now();
            if now >= deadline {
                drop(inner);
                shared.note_wait();
                return proxy::FrameWait::Idle;
            }
            drop(inner);
            let (step, direct) = shared.pull_once(Some((id, self)));
            if let Some(frame) = direct {
                return proxy::FrameWait::Frame(frame);
            }
            inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            match step {
                PullStep::Progress | PullStep::Closed => {}
                PullStep::Idle => {
                    drop(inner);
                    shared.note_wait();
                    return proxy::FrameWait::Idle;
                }
                PullStep::Busy => {
                    let now = Instant::now();
                    if now >= deadline {
                        drop(inner);
                        shared.note_wait();
                        return proxy::FrameWait::Idle;
                    }
                    let wait = (deadline - now).min(crate::budgets::RELAY_POLL);
                    let (guard, _) = self
                        .wake
                        .wait_timeout(inner, wait)
                        .unwrap_or_else(PoisonError::into_inner);
                    inner = guard;
                }
            }
        }
    }

    fn read_pull(
        &self,
        buf: &mut [u8],
        timeout: Option<Duration>,
        shared: &Shared,
    ) -> std::io::Result<usize> {
        let deadline = timeout.map(|timeout| Instant::now() + timeout);
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            if !inner.queue.is_empty() {
                let state = &mut *inner;
                let mut filled = 0;
                while filled < buf.len() {
                    let Some(front) = state.queue.front() else {
                        break;
                    };
                    let bytes = front.as_slice();
                    let take = (bytes.len() - state.head).min(buf.len() - filled);
                    buf[filled..filled + take]
                        .copy_from_slice(&bytes[state.head..state.head + take]);
                    filled += take;
                    state.head += take;
                    if state.head == bytes.len() {
                        state.head = 0;
                        let _ = state.queue.pop_front();
                    }
                }
                state.queued -= filled;
                drop(inner);
                self.budget.release(filled);
                self.wake.notify_all();
                return Ok(filled);
            }
            if let Some(terminal) = &inner.terminal {
                return match terminal {
                    Terminal::Eof => Ok(0),
                    Terminal::Failed(why) => Err(std::io::Error::new(
                        std::io::ErrorKind::ConnectionReset,
                        why.clone(),
                    )),
                };
            }
            if !shared.alive() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "anytls session closed",
                ));
            }
            if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                drop(inner);
                shared.note_wait();
                return Err(std::io::Error::from(std::io::ErrorKind::WouldBlock));
            }
            drop(inner);
            let (step, _) = shared.pull_once(None);
            inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            match step {
                PullStep::Progress | PullStep::Closed => {}
                PullStep::Idle => {
                    if proxy::relay_step_owns_poll() {
                        drop(inner);
                        shared.note_wait();
                        return Err(std::io::Error::from(std::io::ErrorKind::WouldBlock));
                    }
                    if let Some(deadline) = deadline
                        && Instant::now() >= deadline
                    {
                        drop(inner);
                        shared.note_wait();
                        return Err(std::io::Error::from(std::io::ErrorKind::WouldBlock));
                    }
                }
                PullStep::Busy => {
                    let wait = deadline.map_or(crate::budgets::RELAY_POLL, |deadline| {
                        let now = Instant::now();
                        if now >= deadline {
                            return Duration::ZERO;
                        }
                        (deadline - now).min(crate::budgets::RELAY_POLL)
                    });
                    if wait.is_zero() {
                        drop(inner);
                        shared.note_wait();
                        return Err(std::io::Error::from(std::io::ErrorKind::WouldBlock));
                    }
                    let (guard, _) = self
                        .wake
                        .wait_timeout(inner, wait)
                        .unwrap_or_else(PoisonError::into_inner);
                    inner = guard;
                }
            }
        }
    }
}

/// A whole queued frame the relay adopts: the payload keeps the session's buffer, and that buffer returns to the shared pool once the socket has taken the last byte.
pub(crate) struct AdoptedFrame {
    payload: Payload,
}

impl AdoptedFrame {
    #[cfg(test)]
    fn capacity(&self) -> usize {
        self.payload.capacity()
    }
}

impl crate::proxy::Adopted for AdoptedFrame {
    fn bytes(&self) -> &[u8] {
        self.payload.as_slice()
    }
}

impl Drop for StreamState {
    fn drop(&mut self) {
        let bytes = self
            .inner
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner)
            .queued;
        self.budget.release(bytes);
    }
}

struct Pending {
    bytes: Vec<u8>,
    at: usize,
    done: Option<Arc<AtomicBool>>,
}

struct Shared {
    writer: Mutex<Option<Writer>>,
    streams: Mutex<HashMap<u32, Arc<StreamState>>>,
    alive: AtomicBool,
    next_id: AtomicU32,
    settings_received: AtomicBool,
    /// The last (peer padding-md5, peer version) pair this session already answered: repeated identical SETTINGS frames do not re-elicit the replies.
    settings_answered: Mutex<Option<(String, u32)>>,
    peer_version: AtomicU32,
    padding: Mutex<Arc<Padding>>,
    padding_updated: AtomicBool,
    pending: Mutex<Option<Pending>>,
    pending_set: AtomicBool,
    packet_count: AtomicU32,
    send_padding: AtomicBool,
    queue_budget: Arc<QueueBudget>,
    stream_slots: Arc<AtomicUsize>,
    shutdown: Option<Connection>,
    pull: Option<Mutex<PullReader>>,
}

impl Shared {
    #[cfg(test)]
    fn new(writer: Writer, padding: Padding, server: bool) -> Self {
        Self::with_shutdown(writer, padding, server, None)
    }

    fn with_shutdown(
        writer: Writer,
        padding: Padding,
        server: bool,
        shutdown: Option<Connection>,
    ) -> Self {
        Self {
            writer: Mutex::new(Some(writer)),
            streams: Mutex::new(HashMap::new()),
            alive: AtomicBool::new(true),
            next_id: AtomicU32::new(1),
            settings_received: AtomicBool::new(false),
            settings_answered: Mutex::new(None),
            peer_version: AtomicU32::new(0),
            padding: Mutex::new(Arc::new(padding)),
            padding_updated: AtomicBool::new(false),
            pending: Mutex::new(None),
            pending_set: AtomicBool::new(false),
            packet_count: AtomicU32::new(0),
            send_padding: AtomicBool::new(!server),
            queue_budget: Arc::new(QueueBudget::new(SESSION_QUEUE_LIMIT)),
            stream_slots: Arc::new(AtomicUsize::new(0)),
            shutdown,
            pull: None,
        }
    }

    fn with_pull_reader(
        writer: Writer,
        padding: Padding,
        shutdown: Option<Connection>,
        reader: Reader,
    ) -> Self {
        let mut shared = Self::with_shutdown(writer, padding, false, shutdown);
        shared.pull = Some(Mutex::new(PullReader::new(reader)));
        shared
    }

    fn pulling(&self) -> bool {
        self.pull.is_some()
    }

    fn wait_fd(&self) -> Option<proxy::WaitFd> {
        self.shutdown.as_ref().map(proxy::wait_key)
    }

    fn note_wait(&self) {
        if let Some(fd) = self.wait_fd() {
            proxy::note_wait_fd(fd);
        }
    }

    fn pull_once(&self, target: Option<(u32, &StreamState)>) -> (PullStep, Option<AdoptedFrame>) {
        let Some(pull) = self.pull.as_ref() else {
            return (PullStep::Idle, None);
        };
        if !self.alive() {
            return (PullStep::Closed, None);
        }
        let Ok(mut reader) = pull.try_lock() else {
            return (PullStep::Busy, None);
        };
        let mut progress = false;
        let mut staged = 0usize;
        let mut direct = None;
        loop {
            if !self.alive() {
                return if progress {
                    (PullStep::Progress, direct)
                } else {
                    (PullStep::Closed, direct)
                };
            }
            if let Some((command, length)) = reader.next_frame() {
                let payload = if command == PSH { length } else { 0 };
                if progress && staged.saturating_add(payload) > STREAM_QUEUE_LIMIT {
                    return (PullStep::Progress, direct);
                }
                staged = staged.saturating_add(payload);
                let frame = reader
                    .take_buffered()
                    .expect("a complete frame is in the window");
                self.dispatch_client(frame, target, &mut direct);
                progress = true;
                continue;
            }
            if progress {
                return (PullStep::Progress, direct);
            }
            match reader.pull(&self.alive) {
                OpenFrame::Frame(frame) => {
                    if frame.command == PSH {
                        staged = staged.saturating_add(frame.payload.len());
                    }
                    self.dispatch_client(frame, target, &mut direct);
                    progress = true;
                }
                OpenFrame::Idle => return (PullStep::Idle, direct),
                OpenFrame::Closed => {
                    self.shutdown("anytls session ended");
                    return (PullStep::Closed, direct);
                }
            }
        }
    }

    fn dispatch_client(
        &self,
        mut frame: Frame,
        target: Option<(u32, &StreamState)>,
        direct: &mut Option<AdoptedFrame>,
    ) {
        match frame.command {
            PSH => {
                if let Some((id, state)) = target
                    && direct.is_none()
                    && frame.stream == id
                    && state.attached.load(Ordering::Acquire)
                    && let Some(adopted) = state.adopt_direct(&mut frame.payload, &self.alive)
                {
                    *direct = Some(adopted);
                    return;
                }
                let state = self
                    .streams
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get(&frame.stream)
                    .cloned();
                if let Some(state) = state {
                    state.push_payload(std::mem::take(&mut frame.payload), &self.alive);
                }
            }
            FIN => {
                let state = self
                    .streams
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(&frame.stream);
                if let Some(state) = state {
                    state.end(Terminal::Eof);
                }
            }
            SYNACK => {
                if frame.payload.is_empty() {
                    return;
                }
                let why = String::from_utf8_lossy(frame.payload.as_slice()).into_owned();
                let state = self
                    .streams
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(&frame.stream);
                if let Some(state) = state {
                    state.end(Terminal::Failed(why));
                }
            }
            UPDATE_PADDING => {
                if let Some(padding) = Padding::new(frame.payload.as_slice()) {
                    *self.padding.lock().unwrap_or_else(PoisonError::into_inner) =
                        Arc::new(padding);
                    self.padding_updated.store(true, Ordering::Relaxed);
                }
            }
            ALERT => {
                let why = String::from_utf8_lossy(frame.payload.as_slice()).into_owned();
                self.shutdown(&why);
            }
            HEART_REQUEST => {
                let _ = self.write_frame(HEART_RESPONSE, frame.stream, &[]);
            }
            _ => {}
        }
    }

    fn stream_state(&self) -> StreamState {
        StreamState::new(Arc::clone(&self.queue_budget))
    }

    fn alive(&self) -> bool {
        self.alive.load(Ordering::Relaxed)
    }

    /// Whether this SETTINGS pair still owes its replies: the first sighting (and any change) answers, an identical repeat does not.
    fn settings_due(&self, peer_md5: &str, version: u32) -> bool {
        let mut held = self
            .settings_answered
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let key = (peer_md5.to_owned(), version);
        if held.as_ref() == Some(&key) {
            return false;
        }
        *held = Some(key);
        true
    }

    fn write_frame(&self, command: u8, stream: u32, payload: &[u8]) -> std::io::Result<()> {
        if payload.len() > MAX_FRAME {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "anytls frame too large",
            ));
        }
        self.write_packet(&frame_bytes(command, stream, payload))
    }

    fn queue_pending(&self, packet: Vec<u8>) {
        self.put_pending(Pending {
            bytes: packet,
            at: 0,
            done: None,
        });
    }

    fn put_pending(&self, pending: Pending) {
        let mut held = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        *held = Some(pending);
        self.pending_set.store(true, Ordering::Release);
    }

    fn take_pending(&self) -> Option<Pending> {
        if !self.pending_set.load(Ordering::Acquire) {
            return None;
        }
        let mut held = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        let pending = held.take();
        self.pending_set.store(false, Ordering::Release);
        pending
    }

    fn has_pending(&self) -> bool {
        self.pending_set.load(Ordering::Acquire)
    }

    fn pending_queued(&self) -> bool {
        self.pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some()
    }

    fn pending_len(&self) -> usize {
        if !self.pending_set.load(Ordering::Acquire) {
            return 0;
        }
        self.pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map_or(0, |pending| pending.bytes.len() - pending.at)
    }

    fn write_packet(&self, packet: &[u8]) -> std::io::Result<()> {
        let result = self.write_packet_locked(packet);
        if result.is_err() {
            self.shutdown("anytls session write failed");
        }
        result
    }

    fn encode_packet(&self, packet: Vec<u8>) -> Vec<u8> {
        if !self.send_padding.load(Ordering::Relaxed) {
            return packet;
        }
        let count = self.packet_count.fetch_add(1, Ordering::Relaxed) + 1;
        let padding = {
            let held = self.padding.lock().unwrap_or_else(PoisonError::into_inner);
            Arc::clone(&held)
        };
        if count >= padding.stop {
            self.send_padding.store(false, Ordering::Relaxed);
            return packet;
        }
        let mut steps = padding.steps(count).peekable();
        let mut pending = None;
        if let Some(PaddingSize::Bytes(size)) = steps.peek()
            && packet.len() <= *size
        {
            let size = *size;
            steps.next();
            if steps.peek().is_none() {
                let mut out = packet;
                let mut remaining = size - out.len();
                while remaining > HEADER {
                    let waste = (remaining - HEADER).min(MAX_FRAME);
                    push_waste(&mut out, waste);
                    remaining -= HEADER + waste;
                }
                return out;
            }
            pending = Some(PaddingSize::Bytes(size));
        }
        let mut out = Vec::new();
        let mut data = packet.as_slice();
        for size in pending.into_iter().chain(steps) {
            let size = match size {
                PaddingSize::Check => {
                    if data.is_empty() {
                        break;
                    }
                    continue;
                }
                PaddingSize::Bytes(size) => size,
            };
            if data.len() > size {
                out.extend_from_slice(&data[..size]);
                data = &data[size..];
                continue;
            }
            let payload = data;
            let start = out.len();
            if payload.is_empty() {
                let mut remaining = size;
                while remaining > 0 {
                    let waste = remaining.min(MAX_FRAME);
                    push_waste(&mut out, waste);
                    remaining -= waste;
                }
            } else {
                out.extend_from_slice(payload);
                let mut remaining = size.saturating_sub(out.len() - start);
                while remaining > HEADER {
                    let waste = (remaining - HEADER).min(MAX_FRAME);
                    push_waste(&mut out, waste);
                    remaining -= HEADER + waste;
                }
            }
            // A peer controls the step list, so one packet's retained padding is capped; the payload that follows is never dropped.
            if out.len() > PADDING_LIMIT {
                out.truncate(start);
                out.extend_from_slice(payload);
                data = &[];
                break;
            }
            if !payload.is_empty() {
                data = &[];
            }
        }
        out.extend_from_slice(data);
        out
    }

    fn write_packet_locked(&self, packet: &[u8]) -> std::io::Result<()> {
        let mut writer = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(writer) = writer.as_mut() else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "anytls session closed",
            ));
        };
        let pending = self.take_pending();
        let done = pending
            .as_ref()
            .and_then(|pending| pending.done.as_ref().map(Arc::clone));
        let combined = pending.map(|pending| {
            // The parked write resumes in its own buffer: the consumed prefix is drained in place and the next packet appended, so a resumed write spends no second allocation.
            let mut bytes = pending.bytes;
            bytes.drain(..pending.at);
            bytes.extend_from_slice(packet);
            bytes
        });
        let packet = combined.as_deref().unwrap_or(packet);
        if !self.send_padding.load(Ordering::Relaxed) {
            writer.write_all(packet)?;
            writer.flush()?;
            if let Some(done) = done {
                done.store(true, Ordering::SeqCst);
            }
            return Ok(());
        }
        let count = self.packet_count.fetch_add(1, Ordering::Relaxed) + 1;
        let padding = {
            let held = self.padding.lock().unwrap_or_else(PoisonError::into_inner);
            Arc::clone(&held)
        };
        if count >= padding.stop {
            self.send_padding.store(false, Ordering::Relaxed);
            writer.write_all(packet)?;
            writer.flush()?;
            if let Some(done) = done {
                done.store(true, Ordering::SeqCst);
            }
            return Ok(());
        }
        let mut data = packet;
        // A peer controls the step list, so one packet's emitted padding is capped exactly as in `encode_packet`: past the budget, steps pass payload through with no waste instead of expanding the packet without bound.
        let mut padding_left = PADDING_LIMIT;
        for size in padding.steps(count) {
            let size = match size {
                PaddingSize::Check => {
                    if data.is_empty() {
                        break;
                    }
                    continue;
                }
                PaddingSize::Bytes(size) => size,
            };
            if data.len() > size {
                writer.write_all(&data[..size])?;
                data = &data[size..];
                continue;
            }
            if data.is_empty() {
                let waste = size.min(padding_left);
                write_padded(&mut **writer, &[], waste, true)?;
                padding_left -= waste;
            } else {
                let remaining = size - data.len();
                let waste = remaining.min(padding_left);
                write_padded(&mut **writer, data, waste, false)?;
                padding_left -= waste;
                data = &[];
            }
        }
        if !data.is_empty() {
            writer.write_all(data)?;
        }
        writer.flush()?;
        if let Some(done) = done {
            done.store(true, Ordering::SeqCst);
        }
        Ok(())
    }

    fn insert_stream(&self, id: u32, state: &Arc<StreamState>) {
        state.attached.store(true, Ordering::Release);
        self.streams
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id, Arc::clone(state));
    }

    fn remove_stream(&self, id: u32) {
        if let Some(state) = self
            .streams
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&id)
        {
            state.attached.store(false, Ordering::Release);
            state.end(Terminal::Eof);
        }
    }

    fn shutdown(&self, why: &str) {
        if !self.alive.swap(false, Ordering::SeqCst) {
            return;
        }
        self.queue_budget.close();
        if let Some(raw) = self.shutdown.as_ref() {
            let _ = raw.shutdown(Shutdown::Both);
        }
        if let Some(writer) = self
            .writer
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            drop(writer);
        }
        let states = {
            let mut streams = self.streams.lock().unwrap_or_else(PoisonError::into_inner);
            std::mem::take(&mut *streams)
        };
        for state in states.into_values() {
            state.attached.store(false, Ordering::Release);
            state.end(Terminal::Failed(why.to_owned()));
        }
    }
}

struct Session {
    shared: Arc<Shared>,
    owner: Option<Weak<AnyTlsOut>>,
}

impl Session {
    fn alive(&self) -> bool {
        self.shared.alive()
    }

    fn open_stream(self: &Arc<Self>, destination: &Destination) -> Option<AnyTlsStream> {
        if !self.alive() {
            return None;
        }
        let id = self.shared.next_id.fetch_add(1, Ordering::Relaxed);
        let state = Arc::new(self.shared.stream_state());
        self.shared.insert_stream(id, &state);
        let syn = frame_bytes(SYN, id, &[]);
        let mut address = Vec::new();
        if encode_address(destination, &mut address).is_err() {
            self.shared.remove_stream(id);
            return None;
        }
        let psh = frame_bytes(PSH, id, &address);
        let sent = if self.shared.pending_queued() {
            let mut packet = syn;
            packet.extend_from_slice(&psh);
            self.shared.write_packet(&packet)
        } else {
            self.shared
                .write_packet(&syn)
                .and_then(|()| self.shared.write_packet(&psh))
        };
        if sent.is_err() {
            self.shared.remove_stream(id);
            return None;
        }
        Some(AnyTlsStream {
            session: Arc::clone(self),
            id,
            state,
            fin_sent: Arc::new(AtomicBool::new(false)),
            closed: Arc::new(AtomicBool::new(false)),
            holders: Arc::new(AtomicUsize::new(1)),
            pending: Vec::new(),
            pending_input: 0,
            pending_done: Arc::new(AtomicBool::new(false)),
        })
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        if self.shared.padding_updated.load(Ordering::Relaxed)
            && let Some(owner) = self.owner.as_ref().and_then(Weak::upgrade)
        {
            let padding = self
                .shared
                .padding
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone();
            owner.adopt_padding((*padding).clone());
        }
        self.shared.shutdown("session closed");
    }
}

pub(crate) struct AnyTlsStream {
    session: Arc<Session>,
    id: u32,
    state: Arc<StreamState>,
    fin_sent: Arc<AtomicBool>,
    closed: Arc<AtomicBool>,
    holders: Arc<AtomicUsize>,
    pending: Vec<u8>,
    pending_input: usize,
    pending_done: Arc<AtomicBool>,
}

impl Clone for AnyTlsStream {
    fn clone(&self) -> Self {
        self.holders.fetch_add(1, Ordering::Relaxed);
        Self {
            session: Arc::clone(&self.session),
            id: self.id,
            state: Arc::clone(&self.state),
            fin_sent: Arc::clone(&self.fin_sent),
            closed: Arc::clone(&self.closed),
            holders: Arc::clone(&self.holders),
            pending: Vec::new(),
            pending_input: 0,
            pending_done: Arc::clone(&self.pending_done),
        }
    }
}

impl AnyTlsStream {
    fn finish_write(&self) {
        if self.fin_sent.swap(true, Ordering::SeqCst) {
            return;
        }
        if self.session.shared.alive() {
            let _ = self.session.shared.write_frame(FIN, self.id, &[]);
        }
    }

    pub(crate) fn close(&self) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        self.finish_write();
        self.session.shared.remove_stream(self.id);
        if let Some(owner) = self.session.owner.as_ref().and_then(Weak::upgrade) {
            owner.release(Arc::clone(&self.session));
        }
    }

    pub(crate) fn abort(&self) {
        self.state
            .end(Terminal::Failed("anytls stream aborted".to_owned()));
        self.close();
    }

    fn read_until(&self, buf: &mut [u8], deadline: Instant) -> std::io::Result<usize> {
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(std::io::Error::from(std::io::ErrorKind::TimedOut));
            }
            let timeout = Some(left.min(POLL));
            let result = if self.session.shared.pulling() {
                self.state.read_pull(buf, timeout, &self.session.shared)
            } else {
                self.state.read(buf, timeout, &self.session.shared.alive)
            };
            match result {
                Err(error) if !is_wait(&error) => return Err(error),
                Err(_) => {}
                Ok(n) => return Ok(n),
            }
        }
    }

    fn read_exact(&self, buf: &mut [u8], deadline: Instant) -> std::io::Result<()> {
        let mut at = 0;
        while at < buf.len() {
            match self.read_until(&mut buf[at..], deadline)? {
                0 => return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof)),
                n => at += n,
            }
        }
        Ok(())
    }

    fn synack(&self, payload: &[u8]) {
        if self.session.shared.alive()
            && self.session.shared.peer_version.load(Ordering::Relaxed) >= VERSION
        {
            let _ = self.session.shared.write_frame(SYNACK, self.id, payload);
        }
    }

    /// One whole queued frame, owned by the caller, so the relay hands it on without copying it.
    pub(crate) fn take_frame(&self) -> Option<AdoptedFrame> {
        self.state.take_whole()
    }

    pub(crate) fn wait_frame(&self, turn: Duration) -> proxy::FrameWait<AdoptedFrame> {
        if self.session.shared.pulling() {
            self.state
                .wait_whole_pull(turn, &self.session.shared, self.id)
        } else if proxy::relay_step_owns_poll() {
            self.state.poll_whole(&self.session.shared.alive)
        } else {
            self.state.wait_whole(turn, &self.session.shared.alive)
        }
    }
}

impl Read for AnyTlsStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        // A relay lane reads this stream to learn whether the peer has bytes, so its corpus matches a socket's armed read rather than a frame's wait.
        let armed = self.state.armed.load(Ordering::Relaxed);
        let timeout = armed.then_some(crate::budgets::RELAY_POLL);
        if self.session.shared.pulling() {
            self.state.read_pull(buf, timeout, &self.session.shared)
        } else if armed && proxy::relay_step_owns_poll() {
            self.state.read_ready(buf, &self.session.shared.alive)
        } else {
            self.state.read(buf, timeout, &self.session.shared.alive)
        }
    }
}

impl Write for AnyTlsStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if let Some(outcome) = self.try_fast_write(&[IoSlice::new(buf)], buf.len()) {
            return outcome;
        }
        let packet = self.data_packet(buf);
        self.session.shared.write_packet(&packet)?;
        Ok(buf.len())
    }

    fn write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> std::io::Result<usize> {
        let total: usize = bufs.iter().map(|buf| buf.len()).sum();
        if total == 0 {
            return Ok(0);
        }
        if let Some(outcome) = self.try_fast_write(bufs, total) {
            return outcome;
        }
        let packet = self.data_packet_slices(bufs, total);
        self.session.shared.write_packet(&packet)?;
        Ok(total)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        let result = {
            let mut writer = self
                .session
                .shared
                .writer
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            match writer.as_mut() {
                Some(writer) => writer.flush(),
                None => Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe)),
            }
        };
        if result.is_err() {
            self.session.shared.shutdown("anytls session write failed");
        }
        result
    }
}

impl proxy::LaneWrite for AnyTlsStream {
    fn push(&mut self, data: &[u8]) -> proxy::Push {
        if data.is_empty() {
            return proxy::Push::Took(0);
        }
        if !self.session.shared.alive() {
            return proxy::Push::Lost;
        }
        if self.pending_input > 0 && self.pending_done.swap(false, Ordering::SeqCst) {
            return proxy::Push::Took(std::mem::take(&mut self.pending_input));
        }
        if self.pending.is_empty() && self.pending_input == 0 {
            if self.session.shared.pending_len() > 0 {
                let (push, _) = self.flush_pending(false);
                if matches!(push, proxy::Push::Lost) {
                    return proxy::Push::Lost;
                }
                if self.session.shared.pending_len() > 0 {
                    return proxy::Push::Parked;
                }
            }
            if let Some(push) = self.try_fast_push(data) {
                return push;
            }
            let packet = self.data_packet(data);
            self.pending = self.session.shared.encode_packet(packet);
            self.pending_input = data.len();
            self.pending_done.store(false, Ordering::SeqCst);
        }
        self.flush_pending(false).0
    }

    fn settle(&mut self) -> proxy::Settle {
        if self.pending_input > 0 && self.pending_done.load(Ordering::SeqCst) {
            return proxy::Settle::Clear;
        }
        let (push, moved) = self.flush_pending(true);
        match push {
            proxy::Push::Lost => return proxy::Settle::Lost,
            proxy::Push::Took(_) => return proxy::Settle::Clear,
            proxy::Push::Parked => {}
        }
        if moved {
            return proxy::Settle::Advanced;
        }
        let Ok(mut writer) = self.session.shared.writer.try_lock() else {
            return proxy::Settle::Parked;
        };
        let Some(writer) = writer.as_mut() else {
            return proxy::Settle::Lost;
        };
        match writer.settle() {
            proxy::Settle::Clear
                if self.session.shared.pending_len() > 0
                    || !self.pending.is_empty()
                    || self.pending_input > 0 =>
            {
                proxy::Settle::Parked
            }
            outcome => outcome,
        }
    }
}

impl AnyTlsStream {
    fn try_fast_write(
        &mut self,
        bufs: &[IoSlice<'_>],
        total: usize,
    ) -> Option<std::io::Result<usize>> {
        if total > MAX_FRAME
            || bufs.len() > 3
            || self.session.shared.send_padding.load(Ordering::Relaxed)
            || !self.pending.is_empty()
            || self.pending_input > 0
        {
            return None;
        }
        let mut guard = self.session.shared.writer.try_lock().ok()?;
        let writer = guard.as_mut()?;
        if writer.ready_is_partial() {
            return None;
        }
        if self.session.shared.has_pending()
            || self.session.shared.send_padding.load(Ordering::Relaxed)
        {
            return None;
        }
        let head = frame_header(PSH, self.id, total);
        let mut parts: [&[u8]; 4] = [&[]; 4];
        parts[0] = &head;
        let mut count = 1;
        for buf in bufs {
            if buf.is_empty() {
                continue;
            }
            parts[count] = &buf[..];
            count += 1;
        }
        match writer.offer_slices(&parts[..count]) {
            proxy::Accepted::All => Some(Ok(total)),
            proxy::Accepted::Full => None,
            proxy::Accepted::Lost => {
                drop(guard);
                self.session.shared.shutdown("anytls session write failed");
                Some(Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "anytls session write failed",
                )))
            }
        }
    }

    /// Sends one window straight from the caller's slice when the transport takes it whole:
    /// no staging packet is built. Any partial take parks the unsent remainder as the owned
    /// pending packet the flush path already drains, so ordering is unchanged.
    fn try_fast_push(&mut self, data: &[u8]) -> Option<proxy::Push> {
        if self.session.shared.send_padding.load(Ordering::Relaxed) {
            return None;
        }
        let mut guard = self.session.shared.writer.try_lock().ok()?;
        let writer = guard.as_mut()?;
        if self.session.shared.has_pending()
            || self.session.shared.send_padding.load(Ordering::Relaxed)
        {
            return None;
        }
        // A sealed record reports no partial take, so the whole window goes as slices and the session seals the header with the payload it prefixes, where a write per frame staged a copy.
        if !writer.ready_is_partial() && data.len() <= 2 * MAX_FRAME {
            let mut heads = [[0u8; HEADER]; 2];
            let mut chunks: [&[u8]; 2] = [&[]; 2];
            let mut count = 0;
            for chunk in frame_chunks(data) {
                heads[count] = frame_header(PSH, self.id, chunk.len());
                chunks[count] = chunk;
                count += 1;
            }
            let mut parts: [&[u8]; 4] = [&[]; 4];
            parts[0] = &heads[0];
            parts[1] = chunks[0];
            if count == 2 {
                parts[2] = &heads[1];
                parts[3] = chunks[1];
            }
            match writer.offer_slices(&parts[..2 * count]) {
                proxy::Accepted::All => return Some(proxy::Push::Took(data.len())),
                proxy::Accepted::Full => {}
                proxy::Accepted::Lost => {
                    drop(guard);
                    self.session.shared.shutdown("anytls session write failed");
                    return Some(proxy::Push::Lost);
                }
            }
        }
        let mut offset = 0;
        for chunk in frame_chunks(data) {
            let mut head = [0u8; HEADER];
            head[0] = PSH;
            head[1..5].copy_from_slice(&self.id.to_be_bytes());
            head[5..7].copy_from_slice(&(chunk.len() as u16).to_be_bytes());
            match writer.write_ready(&[&head, chunk]) {
                Some(Ok(n)) if n >= HEADER + chunk.len() => {
                    offset += chunk.len();
                }
                Some(Ok(n)) => {
                    let consumed = n.saturating_sub(HEADER);
                    let mut rest = Vec::new();
                    if n <= HEADER {
                        rest.extend_from_slice(&head[n..]);
                        rest.extend_from_slice(chunk);
                    } else {
                        rest.extend_from_slice(&chunk[consumed..]);
                    }
                    if offset + chunk.len() < data.len() {
                        rest.extend_from_slice(&self.data_packet(&data[offset + chunk.len()..]));
                    }
                    self.pending = rest;
                    self.pending_input = data.len() - offset - consumed;
                    self.pending_done.store(false, Ordering::SeqCst);
                    drop(guard);
                    return Some(self.flush_pending(false).0);
                }
                Some(Err(error)) if crate::proxy::is_timeout(&error) => {
                    if offset == 0 {
                        return None;
                    }
                    self.pending = self.data_packet(&data[offset..]);
                    self.pending_input = data.len() - offset;
                    self.pending_done.store(false, Ordering::SeqCst);
                    drop(guard);
                    return Some(self.flush_pending(false).0);
                }
                Some(Err(_)) => {
                    drop(guard);
                    self.session.shared.shutdown("anytls session write failed");
                    return Some(proxy::Push::Lost);
                }
                None => {
                    if offset == 0 {
                        return None;
                    }
                    self.pending = self.data_packet(&data[offset..]);
                    self.pending_input = data.len() - offset;
                    self.pending_done.store(false, Ordering::SeqCst);
                    drop(guard);
                    return Some(self.flush_pending(false).0);
                }
            }
        }
        Some(proxy::Push::Took(data.len()))
    }

    fn data_packet(&self, buf: &[u8]) -> Vec<u8> {
        let mut packet = Vec::with_capacity(buf.len() + HEADER * buf.len().div_ceil(MAX_FRAME));
        for chunk in frame_chunks(buf) {
            push_frame(&mut packet, PSH, self.id, chunk);
        }
        packet
    }

    fn data_packet_slices(&self, bufs: &[IoSlice<'_>], total: usize) -> Vec<u8> {
        let mut packet = Vec::with_capacity(total + HEADER * total.div_ceil(MAX_FRAME));
        let (mut index, mut offset) = (0, 0);
        let mut left = total;
        while left > 0 {
            let take = if left > MAX_FRAME && left <= 2 * MAX_FRAME {
                left.div_ceil(2)
            } else {
                left.min(MAX_FRAME)
            };
            packet.extend_from_slice(&frame_header(PSH, self.id, take));
            let mut need = take;
            while need > 0 {
                while index < bufs.len() && offset == bufs[index].len() {
                    index += 1;
                    offset = 0;
                }
                let slice = &bufs[index][offset..];
                let chunk = need.min(slice.len());
                packet.extend_from_slice(&slice[..chunk]);
                offset += chunk;
                need -= chunk;
            }
            left -= take;
        }
        packet
    }

    fn flush_pending(&mut self, keep_input: bool) -> (proxy::Push, bool) {
        let Ok(mut guard) = self.session.shared.writer.try_lock() else {
            return (proxy::Push::Parked, false);
        };
        let Some(writer) = guard.as_mut() else {
            return (proxy::Push::Lost, false);
        };
        let mut moved = false;
        if keep_input {
            if self.pending_input > 0 && self.pending_done.load(Ordering::SeqCst) {
                return (proxy::Push::Took(self.pending_input), false);
            }
        } else if self.pending_input > 0 && self.pending_done.swap(false, Ordering::SeqCst) {
            return (
                proxy::Push::Took(std::mem::take(&mut self.pending_input)),
                false,
            );
        }
        let pending = self.session.shared.take_pending();
        if let Some(mut pending) = pending {
            let start = pending.at;
            let (complete, failed) = Self::drain_pending(writer, &pending.bytes, &mut pending.at);
            moved = pending.at > start || (complete && start < pending.bytes.len());
            if failed {
                drop(guard);
                self.session.shared.shutdown("anytls session write failed");
                return (proxy::Push::Lost, moved);
            }
            if !complete {
                self.session.shared.put_pending(pending);
                return (proxy::Push::Parked, moved);
            }
            if let Some(done) = pending.done.as_ref() {
                done.store(true, Ordering::SeqCst);
            }
        }
        if self.pending.is_empty() {
            if self.pending_input == 0 {
                return (proxy::Push::Parked, moved);
            }
            if keep_input {
                self.pending_done.store(true, Ordering::SeqCst);
                return (proxy::Push::Took(self.pending_input), moved);
            }
            self.pending_done.store(false, Ordering::SeqCst);
            return (
                proxy::Push::Took(std::mem::take(&mut self.pending_input)),
                moved,
            );
        }
        let bytes = std::mem::take(&mut self.pending);
        let mut at = 0;
        let (complete, failed) = Self::drain_pending(writer, &bytes, &mut at);
        moved |= at > 0 || (complete && !bytes.is_empty());
        if failed {
            drop(guard);
            self.session.shared.shutdown("anytls session write failed");
            return (proxy::Push::Lost, moved);
        }
        if complete {
            if self.pending_input == 0 {
                return (proxy::Push::Parked, moved);
            }
            if keep_input {
                self.pending_done.store(true, Ordering::SeqCst);
                return (proxy::Push::Took(self.pending_input), moved);
            }
            self.pending_done.store(false, Ordering::SeqCst);
            return (
                proxy::Push::Took(std::mem::take(&mut self.pending_input)),
                moved,
            );
        }
        self.session.shared.put_pending(Pending {
            bytes,
            at,
            done: Some(Arc::clone(&self.pending_done)),
        });
        (proxy::Push::Parked, moved)
    }

    fn drain_pending(writer: &mut Writer, bytes: &[u8], at: &mut usize) -> (bool, bool) {
        let mut complete = *at == bytes.len();
        let mut failed = false;
        if !complete {
            match writer.write_ready(&[&bytes[*at..]]) {
                Some(Ok(n)) if *at + n >= bytes.len() => complete = true,
                Some(Ok(n)) if n > 0 => *at += n,
                Some(Ok(_)) => {}
                Some(Err(error)) if crate::proxy::is_timeout(&error) => {}
                Some(Err(_)) => failed = true,
                None => match writer.offer_slices(&[&bytes[*at..]]) {
                    proxy::Accepted::All => complete = true,
                    proxy::Accepted::Full => {}
                    proxy::Accepted::Lost => failed = true,
                },
            }
        }
        (complete, failed)
    }
}

impl crate::uot::UotStream for AnyTlsStream {
    fn abort(&self) {
        AnyTlsStream::abort(self);
    }

    fn finish(&self) {
        self.finish_write();
    }
}

impl proxy::Duplicate for AnyTlsStream {
    fn duplicate(&self) -> Option<Self> {
        Some(self.clone())
    }

    fn arm_read(&self) {
        self.state.armed.store(true, Ordering::Relaxed);
    }
}

impl proxy::HalfShut for AnyTlsStream {
    // A FIN ends the whole stream, so only drop may send one.
    fn spill(&self) {}
}

impl Drop for AnyTlsStream {
    fn drop(&mut self) {
        if self.holders.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.close();
        }
    }
}

struct Pooled {
    session: Arc<Session>,
    idle: Instant,
}

pub(crate) struct AnyTlsOut {
    address: String,
    port: u16,
    password: [u8; PASSWORD_LEN],
    client: String,
    tls: Arc<TlsConfig>,
    padding: Mutex<Padding>,
    pool: Mutex<Vec<Pooled>>,
    sweeper: AtomicBool,
}

impl std::fmt::Debug for AnyTlsOut {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AnyTlsOut")
            .field("address", &self.address)
            .field("port", &self.port)
            .finish_non_exhaustive()
    }
}

impl AnyTlsOut {
    pub(crate) fn edge(&self) -> Option<SocketAddr> {
        proxy::resolve_outbound(&self.address, self.port)
    }

    pub(crate) fn dial(self: &Arc<Self>, client: &Connection, target: &Destination) {
        let Some(stream) = self.open(target) else {
            return;
        };
        proxy::relay_anytls_stream(client, stream, None);
    }

    pub(crate) fn serve_udp(
        self: &Arc<Self>,
        relay: &UdpSocket,
        associate: Option<&Connection>,
        peer: Option<IpAddr>,
        stop: Option<&AtomicBool>,
    ) {
        let this = Arc::clone(self);
        crate::uot::serve_client(2, relay, associate, peer, stop, move |target| {
            this.open(target)
        });
    }

    fn open(self: &Arc<Self>, target: &Destination) -> Option<AnyTlsStream> {
        for _ in 0..2 {
            let session = self.session()?;
            if let Some(stream) = session.open_stream(target) {
                return Some(stream);
            }
            session.shared.shutdown("session could not open the stream");
        }
        None
    }

    fn session(self: &Arc<Self>) -> Option<Arc<Session>> {
        let now = Instant::now();
        let mut expired = Vec::new();
        let mut found = None;
        let mut keep = Vec::new();
        {
            let mut pool = self.pool.lock().ok()?;
            while let Some(pooled) = pool.pop() {
                if now.duration_since(pooled.idle) >= IDLE_SESSION_TIMEOUT {
                    expired.push(pooled.session);
                } else if pooled.session.alive() {
                    if found.is_none() {
                        found = Some(pooled.session);
                    } else {
                        keep.push(pooled);
                    }
                }
            }
            keep.reverse();
            *pool = keep;
        }
        for session in expired {
            session.shared.shutdown("idle session expired");
        }
        found.or_else(|| self.connect())
    }

    fn padding(&self) -> Padding {
        self.padding
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn adopt_padding(&self, padding: Padding) {
        *self.padding.lock().unwrap_or_else(PoisonError::into_inner) = padding;
    }

    fn connect(self: &Arc<Self>) -> Option<Arc<Session>> {
        let server = proxy::resolve_outbound(&self.address, self.port)?;
        let session = proxy::anytls_dial_session(&server, &self.tls)?;
        let shutdown = session.get_ref().try_clone().ok();
        let (reader, mut writer) = proxy::tls_client_halves(session)?;
        let padding = self.padding();
        let padding_len = padding.handshake_padding().min(u16::MAX as usize);
        let mut prologue = Vec::with_capacity(PASSWORD_LEN + 2 + padding_len);
        prologue.extend_from_slice(&self.password);
        prologue.extend_from_slice(&(padding_len as u16).to_be_bytes());
        prologue.resize(prologue.len() + padding_len, 0);
        write_all_retry(&mut *writer, &prologue).ok()?;
        let shared = Arc::new(Shared::with_pull_reader(
            writer,
            padding.clone(),
            shutdown,
            reader,
        ));
        let settings = settings_bytes(VERSION, Some(&self.client), Some(&padding.md5));
        if settings.len() > MAX_FRAME {
            return None;
        }
        shared.queue_pending(frame_bytes(SETTINGS, 0, &settings));
        let session = Arc::new(Session {
            shared: Arc::clone(&shared),
            owner: Some(Arc::downgrade(self)),
        });
        self.start_sweeper();
        Some(session)
    }

    fn release(&self, session: Arc<Session>) {
        if session.alive()
            && let Ok(mut pool) = self.pool.lock()
            && pool.len() < 8
        {
            pool.push(Pooled {
                session,
                idle: Instant::now(),
            });
        }
    }

    fn start_sweeper(self: &Arc<Self>) {
        if self.sweeper.swap(true, Ordering::Relaxed) {
            return;
        }
        let weak = Arc::downgrade(self);
        thread::spawn(move || {
            loop {
                thread::sleep(IDLE_SESSION_SWEEP);
                let Some(owner) = weak.upgrade() else {
                    break;
                };
                owner.expire_idle();
            }
        });
    }

    fn expire_idle(&self) {
        let now = Instant::now();
        let expired = {
            let Ok(mut pool) = self.pool.lock() else {
                return;
            };
            let mut keep = Vec::with_capacity(pool.len());
            let mut expired = Vec::new();
            for pooled in pool.drain(..) {
                if now.duration_since(pooled.idle) >= IDLE_SESSION_TIMEOUT {
                    expired.push(pooled.session);
                } else {
                    keep.push(pooled);
                }
            }
            *pool = keep;
            expired
        };
        for session in expired {
            session.shared.shutdown("idle session expired");
        }
    }
}

pub(crate) fn outbound(root: &Json) -> Result<Option<AnyTlsOut>, String> {
    let Some(first) = root
        .get("outbounds")
        .and_then(Json::as_arr)
        .and_then(|list| list.first())
    else {
        return Ok(None);
    };
    if first.get("protocol").and_then(Json::as_str) != Some("anytls") {
        return Ok(None);
    }
    let settings = first
        .get("settings")
        .ok_or("anytls outbound has no settings")?;
    let server = settings
        .get("servers")
        .and_then(Json::as_arr)
        .and_then(|servers| servers.first())
        .unwrap_or(settings);
    let field = |name: &str| server.get(name).or_else(|| settings.get(name));
    let address = field("address")
        .or_else(|| field("server"))
        .and_then(Json::as_str)
        .filter(|value| !value.is_empty())
        .ok_or("anytls outbound has no server address")?;
    let port = field("port")
        .or_else(|| field("server_port"))
        .and_then(Json::as_port)
        .ok_or("anytls outbound has no server port")?;
    let password = field("password")
        .and_then(Json::as_str)
        .filter(|value| !value.is_empty())
        .ok_or("anytls outbound has no password")?;
    let tls = crate::config::outbound_tls(first, address)?;
    let client = field("client")
        .or_else(|| field("client_metadata"))
        .and_then(Json::as_str)
        .unwrap_or("")
        .to_owned();
    let padding = field("padding_scheme")
        .or_else(|| field("paddingScheme"))
        .and_then(padding_scheme)
        .and_then(|raw| Padding::new(raw.as_bytes()))
        .unwrap_or_else(Padding::default_scheme);
    Ok(Some(AnyTlsOut {
        address: address.to_owned(),
        port,
        password: password_hash(password),
        client,
        tls,
        padding: Mutex::new(padding),
        pool: Mutex::new(Vec::new()),
        sweeper: AtomicBool::new(false),
    }))
}

#[allow(clippy::too_many_lines)]
pub(crate) fn serve_inbound(
    address: &str,
    inbound: &Json,
    path: &str,
    freedom: bool,
    stop: Option<Arc<proxy::Stop>>,
    plan: Option<Arc<proxy::RoutePlan>>,
) -> bool {
    let settings = inbound.get("settings");
    let mut passwords = Vec::new();
    if let Some(listed) = settings
        .and_then(|node| node.get("users").or_else(|| node.get("clients")))
        .and_then(Json::as_arr)
    {
        for user in listed {
            if let Some(password) = user
                .get("password")
                .and_then(Json::as_str)
                .filter(|value| !value.is_empty())
            {
                passwords.push(password_hash(password));
            }
        }
    }
    if passwords.is_empty()
        && let Some(password) = settings
            .and_then(|node| node.get("password"))
            .and_then(Json::as_str)
            .filter(|value| !value.is_empty())
    {
        passwords.push(password_hash(password));
    }
    if passwords.is_empty() {
        eprintln!("anytls inbound in {path} names no password: serves nothing");
        return false;
    }
    let tls = match inbound_tls(inbound) {
        Ok(tls) => tls,
        Err(why) => {
            eprintln!("anytls inbound in {path} {why}: serves nothing");
            return false;
        }
    };
    let padding = settings
        .and_then(|node| {
            node.get("padding_scheme")
                .or_else(|| node.get("paddingScheme"))
        })
        .and_then(padding_scheme)
        .and_then(|raw| Padding::new(raw.as_bytes()))
        .unwrap_or_else(Padding::default_scheme);
    let target = match crate::conn::parse_target(address) {
        Ok(target) => target,
        Err(error) => {
            eprintln!("anytls inbound in {path} cannot resolve {address}: {error}");
            return false;
        }
    };
    if tls.is_none()
        && match &target {
            crate::conn::Target::Ip(addr) => !addr.ip().is_loopback(),
            #[cfg(any(unix, windows))]
            crate::conn::Target::Unix(_) => false,
        }
    {
        eprintln!(
            "anytls inbound in {path} serves plaintext on {address}; the password digest is visible on the path"
        );
    }
    let listener = match crate::conn::Listener::bind(&target) {
        Ok(listener) => listener,
        Err(error) => {
            eprintln!("anytls inbound in {path} cannot listen on {address}: {error}");
            return false;
        }
    };
    let halted = stop.as_ref().map(|stop| stop.shared());
    let sessions = Arc::new(AtomicUsize::new(0));
    let stream_live = Arc::new(AtomicUsize::new(0));
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            if halted
                .as_ref()
                .is_some_and(|flag| flag.load(Ordering::SeqCst))
            {
                break;
            }
            let Ok(stream) = stream else {
                continue;
            };
            let _ = stream.set_nodelay(true);
            let Some(slot) = admit_slot(&sessions, MAX_SESSIONS) else {
                continue;
            };
            let tls = tls.clone();
            let plan = plan.clone();
            let passwords = passwords.clone();
            let padding = padding.clone();
            let stream_live = Arc::clone(&stream_live);
            proxy::lane_pool::submit_stream_setup(move || {
                serve_connection(
                    stream,
                    tls,
                    &passwords,
                    padding,
                    freedom,
                    plan,
                    &stream_live,
                    slot,
                );
            });
        }
        drop(listener);
        if let Some(stop) = stop {
            stop.mark_closed();
        }
    });
    true
}

struct WorkerSlot(Arc<AtomicUsize>);

impl Drop for WorkerSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Take one worker slot, or nothing when the cap is already held.
fn admit_slot(live: &Arc<AtomicUsize>, cap: usize) -> Option<WorkerSlot> {
    live.try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
        (current < cap).then_some(current + 1)
    })
    .ok()
    .map(|_| WorkerSlot(Arc::clone(live)))
}

/// The transport an `AnyTLS` listener serves: TLS when named, plaintext only when `none` is named.
fn inbound_tls(inbound: &Json) -> Result<Option<ServerIdentity>, String> {
    match crate::config::stream_security(inbound) {
        "tls" => crate::config::inbound_tls_identity(inbound)
            .map(Some)
            .ok_or_else(|| "unreadable tls identity".to_owned()),
        "none" => Ok(None),
        "" => Err("names no `security`: name `tls`, or `none` to opt into plaintext".to_owned()),
        other => Err(format!("asks for `{other}`; name `tls` or `none`")),
    }
}

type ServerIdentity = Arc<ferrox_core::tls::TlsServerConfig>;

#[allow(clippy::too_many_arguments)]
#[allow(clippy::too_many_lines)]
fn serve_connection(
    stream: Connection,
    tls: Option<ServerIdentity>,
    passwords: &[[u8; PASSWORD_LEN]],
    padding: Padding,
    freedom: bool,
    plan: Option<Arc<proxy::RoutePlan>>,
    stream_live: &Arc<AtomicUsize>,
    slot: WorkerSlot,
) {
    let deadline = Instant::now() + crate::budgets::handshake();
    let Ok(raw) = stream.try_clone() else {
        return;
    };
    if raw
        .set_read_timeout(Some(crate::budgets::handshake()))
        .is_err()
    {
        return;
    }
    let (mut reader, writer): (Reader, Writer) = if let Some(identity) = tls {
        let Ok(mut session) = ferrox_core::tls::accept(identity.as_ref(), stream) else {
            return;
        };
        if session.handshake().is_err() {
            return;
        }
        let Some(((reader, writer), _driven)) = proxy::tls_server_halves(session) else {
            return;
        };
        (reader, writer)
    } else {
        let Ok(writer) = stream.try_clone() else {
            return;
        };
        (Box::new(stream), Box::new(writer))
    };
    let left = deadline.saturating_duration_since(Instant::now());
    if raw
        .set_read_timeout(Some(left.max(Duration::from_millis(1))))
        .is_err()
    {
        return;
    }
    let mut prologue = [0u8; PASSWORD_LEN + 2];
    if read_exact_deadline(&mut *reader, &mut prologue, deadline).is_err() {
        return;
    }
    if !passwords.iter().any(|password| {
        let mut diff = 0u8;
        for (left, right) in password.iter().zip(&prologue[..PASSWORD_LEN]) {
            diff |= left ^ right;
        }
        diff == 0
    }) {
        return;
    }
    let padding_len = usize::from(u16::from_be_bytes([
        prologue[PASSWORD_LEN],
        prologue[PASSWORD_LEN + 1],
    ]));
    if padding_len > 0 {
        let mut discard = [0u8; 1024];
        let mut left = padding_len;
        while left > 0 {
            let take = left.min(discard.len());
            if read_exact_deadline(&mut *reader, &mut discard[..take], deadline).is_err() {
                return;
            }
            left -= take;
        }
    }
    if raw
        .set_read_timeout(Some(crate::budgets::RELAY_POLL))
        .is_err()
    {
        return;
    }
    let session = Arc::new(Session {
        shared: Arc::new(Shared::with_shutdown(writer, padding, true, Some(raw))),
        owner: None,
    });
    let context = Arc::new(ServerContext { freedom, plan });
    let shared = Arc::clone(&session.shared);
    let stream_live = Arc::clone(stream_live);
    let mut reader = Some(reader);
    let mut frames = ServerFrames::new();
    let done = Arc::clone(&shared);
    let step = Box::new(move || {
        let reader = reader.as_mut().expect("one server reader");
        if !shared.alive() {
            frames.discard();
            return proxy::lane_pool::Next::Done;
        }
        match frames.next(&mut **reader, &shared.alive) {
            ServerRead::Frame(mut frame) => {
                if !shared.alive() {
                    return proxy::lane_pool::Next::Done;
                }
                if !dispatch_server_frame(&mut frame, &session, &shared, &stream_live, &context) {
                    return proxy::lane_pool::Next::Done;
                }
                proxy::lane_pool::Next::More
            }
            ServerRead::Idle => {
                shared.note_wait();
                proxy::lane_pool::Next::Idle
            }
            ServerRead::Retry => proxy::lane_pool::Next::Retry,
            ServerRead::Closed => proxy::lane_pool::Next::Done,
        }
    });
    if !proxy::lane_pool::start_anytls_server() {
        return;
    }
    let complete = Box::new(move || {
        done.shutdown("anytls session ended");
        drop(slot);
    });
    proxy::lane_pool::submit_anytls_server(step, complete);
}

enum ServerRead {
    Frame(Frame),
    Idle,
    Retry,
    Closed,
}

struct ServerFrames {
    header: [u8; HEADER],
    header_at: usize,
    command: u8,
    stream: u32,
    payload: Vec<u8>,
    payload_at: usize,
    payload_len: usize,
    recycle: bool,
}

impl ServerFrames {
    fn new() -> Self {
        Self {
            header: [0u8; HEADER],
            header_at: 0,
            command: 0,
            stream: 0,
            payload: Vec::new(),
            payload_at: 0,
            payload_len: 0,
            recycle: false,
        }
    }

    fn discard(&mut self) {
        if self.recycle && !self.payload.is_empty() {
            give_frame_room(std::mem::take(&mut self.payload));
        }
        self.payload = Vec::new();
        self.header_at = 0;
        self.payload_at = 0;
        self.payload_len = 0;
        self.recycle = false;
    }

    fn next(&mut self, reader: &mut dyn Read, alive: &AtomicBool) -> ServerRead {
        loop {
            if !alive.load(Ordering::Relaxed) {
                self.discard();
                return ServerRead::Closed;
            }
            if self.header_at < HEADER {
                match reader.read(&mut self.header[self.header_at..]) {
                    Ok(0) => {
                        self.discard();
                        return ServerRead::Closed;
                    }
                    Ok(read) => self.header_at += read,
                    Err(error) if is_wait(&error) => {
                        if error.kind() == std::io::ErrorKind::Interrupted {
                            continue;
                        }
                        if proxy::is_driven_yield(&error) {
                            return ServerRead::Retry;
                        }
                        return ServerRead::Idle;
                    }
                    Err(_) => {
                        self.discard();
                        return ServerRead::Closed;
                    }
                }
                if self.header_at < HEADER {
                    continue;
                }
                let header = &self.header;
                self.command = header[0];
                self.stream = u32::from_be_bytes([header[1], header[2], header[3], header[4]]);
                self.payload_len = usize::from(u16::from_be_bytes([header[5], header[6]]));
                self.payload_at = 0;
                self.recycle = self.payload_len > 0;
                if self.recycle {
                    self.payload = take_frame_room(self.payload_len);
                } else {
                    self.payload = Vec::new();
                    self.header_at = 0;
                    return ServerRead::Frame(Frame {
                        command: self.command,
                        stream: self.stream,
                        payload: Payload::empty(),
                    });
                }
                continue;
            }
            while self.payload_at < self.payload_len {
                match reader.read(&mut self.payload[self.payload_at..]) {
                    Ok(0) => {
                        self.discard();
                        return ServerRead::Closed;
                    }
                    Ok(read) => self.payload_at += read,
                    Err(error) if is_wait(&error) => {
                        if error.kind() == std::io::ErrorKind::Interrupted {
                            continue;
                        }
                        if proxy::is_driven_yield(&error) {
                            return ServerRead::Retry;
                        }
                        return ServerRead::Idle;
                    }
                    Err(_) => {
                        self.discard();
                        return ServerRead::Closed;
                    }
                }
            }
            let payload = std::mem::take(&mut self.payload);
            let recycle = self.recycle;
            let frame = Frame {
                command: self.command,
                stream: self.stream,
                payload: Payload::owned(payload, recycle),
            };
            self.header_at = 0;
            self.payload_at = 0;
            self.payload_len = 0;
            self.recycle = false;
            return ServerRead::Frame(frame);
        }
    }
}

/// Handles one server frame; false ends the session.
fn dispatch_server_frame(
    frame: &mut Frame,
    session: &Arc<Session>,
    shared: &Arc<Shared>,
    stream_live: &Arc<AtomicUsize>,
    context: &Arc<ServerContext>,
) -> bool {
    match frame.command {
        PSH => {
            let state = shared
                .streams
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&frame.stream)
                .cloned();
            if let Some(state) = state {
                state.push_payload(std::mem::take(&mut frame.payload), &shared.alive);
            }
        }
        SYN => {
            if !shared.settings_received.load(Ordering::Relaxed) {
                let _ = shared.write_frame(ALERT, 0, b"anytls: client did not send its settings");
                return false;
            }
            open_stream(session, shared, stream_live, context, frame.stream);
        }
        FIN => remote_fin(shared, frame.stream),
        SETTINGS => {
            if frame.payload.is_empty() {
                return true;
            }
            let settings = parse_settings(frame.payload.as_slice());
            shared.settings_received.store(true, Ordering::Relaxed);
            let peer_md5 = settings.get("padding-md5").map_or("", String::as_str);
            let peer_version = settings
                .get("v")
                .and_then(|text| text.parse::<u32>().ok())
                .unwrap_or(0);
            if !shared.settings_due(peer_md5, peer_version) {
                return true;
            }
            let padding = Arc::clone(
                &shared
                    .padding
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner),
            );
            if settings.get("padding-md5").map(String::as_str) != Some(padding.md5.as_str())
                && padding.raw.len() <= MAX_FRAME
            {
                let _ = shared.write_frame(UPDATE_PADDING, 0, &padding.raw);
            }
            if let Some(version) = settings.get("v").and_then(|text| text.parse::<u32>().ok())
                && version >= VERSION
            {
                shared.peer_version.store(version, Ordering::Relaxed);
                let answer = settings_bytes(VERSION, None, None);
                let _ = shared.write_frame(SERVER_SETTINGS, 0, &answer);
            }
        }
        HEART_REQUEST => {
            let _ = shared.write_frame(HEART_RESPONSE, frame.stream, &[]);
        }
        ALERT => return false,
        _ => {}
    }
    true
}

struct ServerContext {
    freedom: bool,
    plan: Option<Arc<proxy::RoutePlan>>,
}

/// A FIN ends the stream but holds its id until the worker closes, so no replacement starts mid-dial.
fn remote_fin(shared: &Shared, id: u32) {
    let state = shared
        .streams
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(&id)
        .cloned();
    if let Some(state) = state {
        state.end(Terminal::Eof);
    }
}

struct StreamSlots {
    _session: WorkerSlot,
    _global: WorkerSlot,
}

/// Admit one stream into the pooled setup lane: per-session and listener-wide slots bound the
/// flows an authenticated client can open independently of the bytes it queues.
fn open_stream(
    session: &Arc<Session>,
    shared: &Arc<Shared>,
    stream_live: &Arc<AtomicUsize>,
    context: &Arc<ServerContext>,
    id: u32,
) {
    if shared
        .streams
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .contains_key(&id)
    {
        return;
    }
    let Some(session_slot) = admit_slot(&shared.stream_slots, MAX_SESSION_STREAMS) else {
        refuse_stream(shared, id);
        return;
    };
    let Some(global_slot) = admit_slot(stream_live, MAX_LISTENER_STREAMS) else {
        refuse_stream(shared, id);
        return;
    };
    let state = Arc::new(shared.stream_state());
    shared.insert_stream(id, &state);
    let stream = AnyTlsStream {
        session: Arc::clone(session),
        id,
        state,
        fin_sent: Arc::new(AtomicBool::new(false)),
        closed: Arc::new(AtomicBool::new(false)),
        holders: Arc::new(AtomicUsize::new(1)),
        pending: Vec::new(),
        pending_input: 0,
        pending_done: Arc::new(AtomicBool::new(false)),
    };
    let slots = StreamSlots {
        _session: session_slot,
        _global: global_slot,
    };
    let context = Arc::clone(context);
    proxy::lane_pool::submit_stream_setup(move || {
        serve_stream_with(stream, &context, Some(slots));
    });
}

fn refuse_stream(shared: &Shared, id: u32) {
    let _ = shared.write_frame(SYNACK, id, b"anytls: too many streams");
    let _ = shared.write_frame(FIN, id, &[]);
}

#[cfg(test)]
fn serve_stream(stream: AnyTlsStream, context: &ServerContext) {
    serve_stream_with(stream, context, None);
}

fn slots_finish(slots: Option<StreamSlots>) -> Option<Box<dyn FnOnce() + Send>> {
    slots.map(|slots| {
        Box::new(move || {
            drop(slots);
        }) as Box<dyn FnOnce() + Send>
    })
}

fn serve_stream_with(stream: AnyTlsStream, context: &ServerContext, slots: Option<StreamSlots>) {
    let deadline = Instant::now() + OPEN_TIMEOUT;
    let Ok(destination) = read_address_stream(&stream, deadline) else {
        stream.synack(b"anytls: bad destination");
        stream.close();
        return;
    };
    if !context.freedom {
        stream.synack(b"anytls: freedom is disabled");
        stream.close();
        return;
    }
    let asked = match destination {
        Address::Name(host, port) => crate::proxy::Destination::Name(host, port),
        Address::Address(address) => crate::proxy::Destination::Address(address),
    };
    if let Some(version) = crate::uot::uot_magic(&asked) {
        stream.synack(&[]);
        if !proxy::lane_pool::start_anytls_server() {
            crate::uot::serve_server(&stream, version, context.plan.clone());
            drop(slots);
            return;
        }
        crate::uot::serve_server_lanes(
            &stream,
            version,
            context.plan.clone(),
            proxy::lane_pool::submit_anytls_server,
            slots_finish(slots),
        );
        return;
    }
    if context
        .plan
        .as_ref()
        .is_some_and(|plan| plan.tier2_blocked(&asked, crate::router::Network::Tcp))
    {
        stream.synack(b"anytls: blocked");
        stream.close();
        return;
    }
    let resolved = crate::proxy::direct_destination(&asked)
        .filter(|address| !crate::proxy::direct_blocked(crate::router::Network::Tcp, *address));
    let Some(address) = resolved else {
        stream.synack(b"anytls: dial failed");
        stream.close();
        return;
    };
    crate::tun_route::bind_dial(address.ip());
    let Some(upstream) = proxy::dial_or_report(&address) else {
        stream.synack(b"anytls: dial failed");
        stream.close();
        return;
    };
    stream.synack(&[]);
    proxy::relay_anytls_server_stream(&upstream, stream, slots_finish(slots));
}

enum OpenFrame {
    Frame(Frame),
    Idle,
    Closed,
}

/// One plaintext window a pull-driven session decrypts at a time: it holds the largest frame the wire can leave incomplete beside one whole read of ciphertext, so every read lands directly in the session's output buffer.
const PULL_PLAIN: usize = 2 * (MAX_FRAME + HEADER) + 1024;

struct PlainPool {
    buffers: Mutex<Vec<Vec<u8>>>,
}

impl PlainPool {
    fn new() -> Self {
        Self {
            buffers: Mutex::new(Vec::new()),
        }
    }

    fn take(&self) -> Vec<u8> {
        let mut held = self.buffers.lock().unwrap_or_else(PoisonError::into_inner);
        match held.pop() {
            Some(data) if data.len() == PULL_PLAIN => data,
            _ => vec![0u8; PULL_PLAIN],
        }
    }

    fn give(&self, buf: Vec<u8>) {
        if buf.len() != PULL_PLAIN || buf.capacity() > PULL_PLAIN * 2 {
            return;
        }
        if let Ok(mut held) = self.buffers.lock()
            && held.len() < 2
        {
            held.push(buf);
        }
    }
}

struct PlainWindow {
    data: Vec<u8>,
    pool: Arc<PlainPool>,
}

impl Drop for PlainWindow {
    fn drop(&mut self) {
        self.pool.give(std::mem::take(&mut self.data));
    }
}

/// A relay lane drives the session's read half directly: the wire is decrypted into this half's buffer and the frames borrow the plaintext window, so no copy or reader thread stands between decryption and the relay.
struct PullReader {
    reader: Reader,
    window: Arc<PlainWindow>,
    pool: Arc<PlainPool>,
    at: usize,
    end: usize,
}

impl PullReader {
    fn new(reader: Reader) -> Self {
        let pool = Arc::new(PlainPool::new());
        let window = Arc::new(PlainWindow {
            data: pool.take(),
            pool: Arc::clone(&pool),
        });
        Self {
            reader,
            window,
            pool,
            at: 0,
            end: 0,
        }
    }

    fn discard(&mut self) {
        self.at = 0;
        self.end = 0;
    }

    fn next_frame(&self) -> Option<(u8, usize)> {
        let rest = self.end - self.at;
        if rest < HEADER {
            return None;
        }
        let at = self.at;
        let data = &self.window.data;
        let length = usize::from(u16::from_be_bytes([data[at + 5], data[at + 6]]));
        (rest >= HEADER + length).then(|| (data[at], length))
    }

    fn take_buffered(&mut self) -> Option<Frame> {
        let (command, length) = self.next_frame()?;
        let at = self.at;
        let data = &self.window.data;
        let stream = u32::from_be_bytes([data[at + 1], data[at + 2], data[at + 3], data[at + 4]]);
        let payload = if length == 0 {
            Payload::empty()
        } else {
            Payload::Window {
                window: Arc::clone(&self.window),
                at: at + HEADER,
                end: at + HEADER + length,
            }
        };
        self.at += HEADER + length;
        if self.at == self.end {
            self.at = 0;
            self.end = 0;
        }
        Some(Frame {
            command,
            stream,
            payload,
        })
    }

    /// Reclaims the window once every frame that borrowed it is gone; a frame still held elsewhere keeps its bytes alive while the rest moves to a fresh window.
    fn writable(&mut self) {
        if Arc::get_mut(&mut self.window).is_some() {
            return;
        }
        let rest = self.end - self.at;
        let mut data = self.pool.take();
        if rest > 0 {
            data[..rest].copy_from_slice(&self.window.data[self.at..self.end]);
        }
        self.window = Arc::new(PlainWindow {
            data,
            pool: Arc::clone(&self.pool),
        });
        self.at = 0;
        self.end = rest;
    }

    /// One complete frame, the wire's next bytes, or a wait tick; partial reads stay parked in the buffer so a retry resumes them.
    fn pull(&mut self, alive: &AtomicBool) -> OpenFrame {
        loop {
            if !alive.load(Ordering::Relaxed) {
                self.discard();
                return OpenFrame::Closed;
            }
            if let Some(frame) = self.take_buffered() {
                return OpenFrame::Frame(frame);
            }
            if self.end == self.window.data.len() {
                self.writable();
                if self.at > 0 {
                    let window = Arc::get_mut(&mut self.window).expect("the window is unique");
                    let rest = self.end - self.at;
                    window.data.copy_within(self.at..self.end, 0);
                    self.at = 0;
                    self.end = rest;
                }
            } else if Arc::get_mut(&mut self.window).is_none() {
                self.writable();
            }
            let end = self.end;
            let read = {
                let window = Arc::get_mut(&mut self.window).expect("the window is unique");
                self.reader.read(&mut window.data[end..])
            };
            match read {
                Ok(0) => {
                    self.discard();
                    return OpenFrame::Closed;
                }
                Ok(read) => {
                    self.end += read;
                }
                Err(error) if is_wait(&error) => {
                    if retry_wait(&error) {
                        continue;
                    }
                    return OpenFrame::Idle;
                }
                Err(_) => {
                    self.discard();
                    return OpenFrame::Closed;
                }
            }
        }
    }
}

fn retry_wait(error: &std::io::Error) -> bool {
    error.kind() == std::io::ErrorKind::Interrupted || proxy::is_driven_yield(error)
}

enum PullStep {
    Progress,
    Idle,
    Closed,
    Busy,
}

struct Frame {
    command: u8,
    stream: u32,
    payload: Payload,
}

fn frame_bytes(command: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(HEADER + payload.len());
    push_frame(&mut frame, command, stream, payload);
    frame
}

fn frame_header(command: u8, stream: u32, length: usize) -> [u8; HEADER] {
    let mut head = [0u8; HEADER];
    head[0] = command;
    head[1..5].copy_from_slice(&stream.to_be_bytes());
    head[5..7].copy_from_slice(&(length as u16).to_be_bytes());
    head
}

/// A window just past the `u16` field balances its two frames; the one-byte tail a plain split
/// leaves behind costs a whole TLS record.
fn frame_chunks(data: &[u8]) -> FrameChunks<'_> {
    FrameChunks { data, at: 0 }
}

struct FrameChunks<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> Iterator for FrameChunks<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<&'a [u8]> {
        let data = self.data;
        let left = data.len() - self.at;
        if left == 0 {
            return None;
        }
        let take = if left > MAX_FRAME && left <= 2 * MAX_FRAME {
            left.div_ceil(2)
        } else {
            left.min(MAX_FRAME)
        };
        let start = self.at;
        self.at += take;
        Some(&data[start..self.at])
    }
}

fn push_frame(out: &mut Vec<u8>, command: u8, stream: u32, payload: &[u8]) {
    // The length field is u16: clamp the payload to it so the header can never understate the bytes written and desync the stream (callers already chunk to MAX_FRAME; this is the seatbelt).
    let payload = &payload[..payload.len().min(MAX_FRAME)];
    let length = payload.len();
    out.reserve(HEADER + length);
    let at = out.len();
    // SAFETY: the reservation leaves room for the header and payload, and every write stays inside it.
    unsafe {
        let dst = out.as_mut_ptr().add(at);
        dst.write(command);
        std::ptr::copy_nonoverlapping(stream.to_be_bytes().as_ptr(), dst.add(1), 4);
        std::ptr::copy_nonoverlapping((length as u16).to_be_bytes().as_ptr(), dst.add(5), 2);
        std::ptr::copy_nonoverlapping(payload.as_ptr(), dst.add(HEADER), length);
        out.set_len(at + HEADER + length);
    }
}

fn push_waste(out: &mut Vec<u8>, len: usize) {
    push_header(out, WASTE, 0, len);
    out.resize(out.len() + len, 0);
}

fn push_header(out: &mut Vec<u8>, command: u8, stream: u32, length: usize) {
    out.extend_from_slice(&frame_header(command, stream, length));
}

/// A frame read hands the stream its buffer; the stream hands it back once the last byte leaves, so
/// the next frame skips both the allocation and the zero pass a fresh `vec![0u8; length]` pays.
const FRAME_POOL_MAX: usize = 32;
const FRAME_BUF_CAP: usize = MAX_FRAME + 4096;
static FRAME_POOL: Mutex<Vec<(Vec<u8>, usize)>> = Mutex::new(Vec::new());

/// A frame read from either direction may own a pooled buffer; the stream that drains it hands the
/// room back, so a server upload record skips the allocation and zero pass as well.
#[cfg(test)]
fn recycle_frame(recycled: bool, buf: Vec<u8>) {
    if recycled {
        give_frame_room(buf);
    }
}

fn take_frame_room(length: usize) -> Vec<u8> {
    take_frame_room_from(&FRAME_POOL, length)
}

fn take_frame_room_from(pool: &Mutex<Vec<(Vec<u8>, usize)>>, length: usize) -> Vec<u8> {
    let (mut buf, mut init) = pool
        .lock()
        .ok()
        .and_then(|mut pool| pool.pop())
        .unwrap_or_default();
    // SAFETY: `init` names this buffer's initialised bytes; the helper only zeroes the rest.
    unsafe { ferrox_core::read::init_room(&mut buf, &mut init, length) };
    buf
}

fn give_frame_room(buf: Vec<u8>) {
    give_frame_room_to(&FRAME_POOL, buf);
}

fn give_frame_room_to(pool: &Mutex<Vec<(Vec<u8>, usize)>>, mut buf: Vec<u8>) {
    let cap = buf.capacity();
    if cap == 0 || cap > FRAME_BUF_CAP {
        return;
    }
    let init = buf.len();
    buf.clear();
    if let Ok(mut pool) = pool.lock()
        && pool.len() < FRAME_POOL_MAX
    {
        pool.push((buf, init));
    }
}

fn write_padded(
    writer: &mut dyn crate::proxy::FrameWrite,
    payload: &[u8],
    mut remaining: usize,
    empty: bool,
) -> std::io::Result<()> {
    let mut payload = payload;
    loop {
        let mut heads = [[0u8; HEADER]; WASTE_BATCH];
        let mut wastes = [0usize; WASTE_BATCH];
        let mut count = 0;
        if empty {
            while remaining > 0 && count < WASTE_BATCH {
                let waste = remaining.min(MAX_FRAME);
                heads[count] = frame_header(WASTE, 0, waste);
                wastes[count] = waste;
                remaining -= waste;
                count += 1;
            }
        } else {
            while remaining > HEADER && count < WASTE_BATCH {
                let waste = (remaining - HEADER).min(MAX_FRAME);
                heads[count] = frame_header(WASTE, 0, waste);
                wastes[count] = waste;
                remaining -= HEADER + waste;
                count += 1;
            }
        }
        let mut parts: [&[u8]; 1 + 2 * WASTE_BATCH] = [&[]; 1 + 2 * WASTE_BATCH];
        let mut at = 0;
        if !payload.is_empty() {
            parts[0] = payload;
            at = 1;
            payload = &[];
        }
        for index in 0..count {
            parts[at] = &heads[index];
            parts[at + 1] = &ZEROS[..wastes[index]];
            at += 2;
        }
        if at == 0 {
            break;
        }
        if !writer.write_slices(&parts[..at]) {
            return Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe));
        }
        if (empty && remaining == 0) || (!empty && remaining <= HEADER) {
            break;
        }
    }
    Ok(())
}

#[cfg(test)]
fn read_frame(
    reader: &mut dyn Read,
    alive: &AtomicBool,
    recycled: bool,
) -> std::io::Result<Option<Frame>> {
    let mut header = [0u8; HEADER];
    let mut at = 0;
    while at < header.len() {
        if !alive.load(Ordering::Relaxed) {
            return Ok(None);
        }
        match reader.read(&mut header[at..]) {
            Ok(0) => {
                if at == 0 {
                    return Ok(None);
                }
                return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof));
            }
            Ok(n) => at += n,
            Err(error) => {
                if !is_wait(&error) {
                    return Err(error);
                }
            }
        }
    }
    let command = header[0];
    let stream = u32::from_be_bytes([header[1], header[2], header[3], header[4]]);
    let length = usize::from(u16::from_be_bytes([header[5], header[6]]));
    let recycle = recycled && length > 0;
    let mut payload = if recycle {
        take_frame_room(length)
    } else {
        vec![0u8; length]
    };
    let mut at = 0;
    while at < length {
        if !alive.load(Ordering::Relaxed) {
            recycle_frame(recycle, payload);
            return Ok(None);
        }
        match reader.read(&mut payload[at..]) {
            Ok(0) => {
                recycle_frame(recycle, payload);
                return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof));
            }
            Ok(n) => at += n,
            Err(error) => {
                if !is_wait(&error) {
                    recycle_frame(recycle, payload);
                    return Err(error);
                }
            }
        }
    }
    Ok(Some(Frame {
        command,
        stream,
        payload: Payload::owned(payload, recycle),
    }))
}

fn read_exact_deadline(
    reader: &mut dyn Read,
    buf: &mut [u8],
    deadline: Instant,
) -> std::io::Result<()> {
    let mut at = 0;
    while at < buf.len() {
        if Instant::now() >= deadline {
            return Err(std::io::Error::from(std::io::ErrorKind::TimedOut));
        }
        match reader.read(&mut buf[at..]) {
            Ok(0) => return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof)),
            Ok(n) => at += n,
            Err(error) => {
                if !is_wait(&error) {
                    return Err(error);
                }
            }
        }
    }
    Ok(())
}

fn write_all_retry(writer: &mut dyn Write, mut buf: &[u8]) -> std::io::Result<()> {
    while !buf.is_empty() {
        match writer.write(buf) {
            Ok(0) => return Err(std::io::Error::from(std::io::ErrorKind::WriteZero)),
            Ok(n) => buf = &buf[n..],
            Err(error) => {
                if !is_wait(&error) {
                    return Err(error);
                }
            }
        }
    }
    writer.flush()
}

fn is_wait(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::WouldBlock
            | std::io::ErrorKind::TimedOut
            | std::io::ErrorKind::Interrupted
    )
}

enum Address {
    Name(String, u16),
    Address(SocketAddr),
}

fn encode_address(destination: &Destination, out: &mut Vec<u8>) -> Result<(), ()> {
    match destination {
        Destination::Name(host, port) => {
            let host = host.as_bytes();
            if host.len() > 255 {
                return Err(());
            }
            out.push(3);
            out.push(host.len() as u8);
            out.extend_from_slice(host);
            out.extend_from_slice(&port.to_be_bytes());
        }
        Destination::Address(address) => match address.ip() {
            std::net::IpAddr::V4(ip) => {
                out.push(1);
                out.extend_from_slice(&ip.octets());
                out.extend_from_slice(&address.port().to_be_bytes());
            }
            std::net::IpAddr::V6(ip) => {
                out.push(4);
                out.extend_from_slice(&ip.octets());
                out.extend_from_slice(&address.port().to_be_bytes());
            }
        },
    }
    Ok(())
}

fn read_address_from(
    mut read: impl FnMut(&mut [u8]) -> std::io::Result<()>,
) -> std::io::Result<Address> {
    let mut kind = [0u8; 1];
    read(&mut kind)?;
    match kind[0] {
        1 => {
            let mut tail = [0u8; 6];
            read(&mut tail)?;
            let octets: [u8; 4] = tail[..4].try_into().expect("four octets");
            Ok(Address::Address(SocketAddr::new(
                std::net::IpAddr::V4(octets.into()),
                u16::from_be_bytes([tail[4], tail[5]]),
            )))
        }
        4 => {
            let mut tail = [0u8; 18];
            read(&mut tail)?;
            let octets: [u8; 16] = tail[..16].try_into().expect("sixteen octets");
            Ok(Address::Address(SocketAddr::new(
                std::net::IpAddr::V6(octets.into()),
                u16::from_be_bytes([tail[16], tail[17]]),
            )))
        }
        3 => {
            let mut len = [0u8; 1];
            read(&mut len)?;
            let mut tail = vec![0u8; usize::from(len[0]) + 2];
            read(&mut tail)?;
            let port = u16::from_be_bytes([tail[tail.len() - 2], tail[tail.len() - 1]]);
            tail.truncate(tail.len() - 2);
            let host = String::from_utf8(tail)
                .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidData))?;
            Ok(Address::Name(host, port))
        }
        _ => Err(std::io::Error::from(std::io::ErrorKind::InvalidData)),
    }
}

fn read_address_stream(stream: &AnyTlsStream, deadline: Instant) -> std::io::Result<Address> {
    read_address_from(|buf| stream.read_exact(buf, deadline))
}

#[cfg(test)]
fn read_address(reader: &mut dyn Read, deadline: Instant) -> std::io::Result<Address> {
    read_address_from(|buf| read_exact_deadline(reader, buf, deadline))
}

fn password_hash(password: &str) -> [u8; PASSWORD_LEN] {
    let digest = Sha256::digest(password.as_bytes());
    let mut hash = [0u8; PASSWORD_LEN];
    hash.copy_from_slice(&digest);
    hash
}

fn settings_bytes(version: u32, client: Option<&str>, padding_md5: Option<&str>) -> Vec<u8> {
    let mut capacity = 2 + decimal_len(version);
    if let Some(client) = client {
        capacity += "client=".len() + client.len() + 1;
    }
    if let Some(md5) = padding_md5 {
        capacity += "padding-md5=".len() + md5.len() + 1;
    }
    let mut out = Vec::with_capacity(capacity);
    if let Some(client) = client {
        out.extend_from_slice(b"client=");
        out.extend_from_slice(client.as_bytes());
        out.push(b'\n');
    }
    if let Some(md5) = padding_md5 {
        out.extend_from_slice(b"padding-md5=");
        out.extend_from_slice(md5.as_bytes());
        out.push(b'\n');
    }
    out.extend_from_slice(b"v=");
    push_decimal(&mut out, version);
    out
}

fn decimal_len(mut value: u32) -> usize {
    let mut len = 1;
    while value >= 10 {
        value /= 10;
        len += 1;
    }
    len
}

fn push_decimal(out: &mut Vec<u8>, mut value: u32) {
    let mut digits = [0u8; 10];
    let mut at = digits.len();
    loop {
        at -= 1;
        digits[at] = b'0' + (value % 10) as u8;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    out.extend_from_slice(&digits[at..]);
}

fn padding_scheme(node: &Json) -> Option<String> {
    node.as_str().map(str::to_owned).or_else(|| {
        let lines = node
            .as_arr()?
            .iter()
            .map(Json::as_str)
            .collect::<Option<Vec<_>>>()?;
        Some(lines.join("\n"))
    })
}

fn canonical_key(key: &str) -> bool {
    !key.is_empty()
        && key.bytes().all(|byte| byte.is_ascii_digit())
        && (key.len() == 1 || key.as_bytes()[0] != b'0')
}

fn parse_settings(payload: &[u8]) -> BTreeMap<String, String> {
    let mut parsed = BTreeMap::new();
    let text = String::from_utf8_lossy(payload);
    for line in text.split('\n') {
        if let Some((key, value)) = line.split_once('=') {
            parsed.insert(key.to_owned(), value.to_owned());
        }
    }
    parsed
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::Adopted;
    use std::collections::VecDeque;

    /// An over-long payload is clamped to the u16 length field, so the header always states exactly the bytes that follow it.
    #[test]
    fn an_overlong_frame_payload_is_clamped_to_the_length_field() {
        let mut out = Vec::new();
        push_frame(&mut out, 1, 7, &vec![0x5au8; MAX_FRAME + 5]);
        assert_eq!(out.len(), HEADER + MAX_FRAME);
        assert_eq!(
            u16::from_be_bytes([out[5], out[6]]),
            u16::try_from(MAX_FRAME).expect("fits")
        );
        assert!(out[HEADER..].iter().all(|byte| *byte == 0x5a));
    }

    /// A window just past the length field becomes two balanced frames instead of a full frame and a one-byte tail.
    #[test]
    fn frame_chunks_balances_the_window_past_the_length_field() {
        let data = vec![0x5au8; MAX_FRAME + 1];
        let sizes: Vec<usize> = frame_chunks(&data).map(<[u8]>::len).collect();
        assert_eq!(sizes, [32_768, 32_768]);
        assert!(sizes.iter().all(|&size| size > 1 && size <= MAX_FRAME));
        let joined: Vec<u8> = frame_chunks(&data)
            .flat_map(|frame| frame.iter().copied())
            .collect();
        assert_eq!(joined, data);

        let long = vec![0x5au8; 2 * MAX_FRAME + 1];
        let sizes: Vec<usize> = frame_chunks(&long).map(<[u8]>::len).collect();
        assert_eq!(sizes, [MAX_FRAME, 32_768, 32_768]);
    }

    /// The downlink's copy removal: the relay takes the queued allocation itself, not a copy of it.
    #[test]
    fn a_whole_frame_is_adopted_without_a_copy() {
        let state = StreamState::new(Arc::new(QueueBudget::new(SESSION_QUEUE_LIMIT)));
        let alive = AtomicBool::new(true);
        let mut frame = Vec::with_capacity(4096);
        frame.extend_from_slice(&[0x5au8; 1024]);
        let base = frame.as_ptr();
        let capacity = frame.capacity();
        state.push(frame, false, &alive);
        let adopted = state.take_whole().expect("a whole frame is adoptable");
        assert_eq!(
            adopted.bytes().as_ptr(),
            base,
            "the adopted frame is the queued allocation"
        );
        assert_eq!(adopted.capacity(), capacity, "and its capacity, uncopied");
        assert_eq!(adopted.bytes().len(), 1024);
        assert!(adopted.bytes().iter().all(|&byte| byte == 0x5a));
        assert!(
            state.take_whole().is_none(),
            "an emptied queue adopts nothing"
        );
    }

    /// A relay lane that drained the queue waits for the next whole frame and adopts its allocation, with the same base and capacity.
    #[test]
    fn a_waited_frame_is_adopted_without_a_copy() {
        let state = StreamState::new(Arc::new(QueueBudget::new(SESSION_QUEUE_LIMIT)));
        let alive = AtomicBool::new(true);
        assert!(matches!(
            state.wait_whole(Duration::from_millis(1), &alive),
            proxy::FrameWait::Idle
        ));
        let mut frame = Vec::with_capacity(4096);
        frame.extend_from_slice(&[0x5au8; 1024]);
        let base = frame.as_ptr();
        let capacity = frame.capacity();
        state.push(frame, false, &alive);
        let proxy::FrameWait::Frame(adopted) = state.wait_whole(Duration::from_millis(1), &alive)
        else {
            panic!("the queued frame is adopted");
        };
        assert_eq!(adopted.bytes().as_ptr(), base);
        assert_eq!(adopted.capacity(), capacity);
        assert_eq!(adopted.bytes().len(), 1024);
        assert!(matches!(
            state.wait_whole(Duration::from_millis(1), &alive),
            proxy::FrameWait::Idle
        ));
    }

    /// A front the read path already consumed a prefix of cannot be adopted whole, or the relay would resend its prefix.
    #[test]
    fn a_partly_read_front_is_not_adopted() {
        let state = StreamState::new(Arc::new(QueueBudget::new(SESSION_QUEUE_LIMIT)));
        let alive = AtomicBool::new(true);
        state.push(vec![1u8; 8], false, &alive);
        let mut one = [0u8; 1];
        assert_eq!(state.read(&mut one, None, &alive).expect("reads"), 1);
        assert!(
            state.take_whole().is_none(),
            "a consumed prefix stays for the read path"
        );
        assert!(matches!(
            state.wait_whole(Duration::from_millis(1), &alive),
            proxy::FrameWait::Unsupported
        ));
        let mut rest = [0u8; 7];
        assert_eq!(state.read(&mut rest, None, &alive).expect("reads"), 7);
        assert!(
            state.take_whole().is_none(),
            "an emptied queue adopts nothing"
        );
    }

    struct Chunks {
        bytes: Vec<u8>,
        at: usize,
        step: usize,
    }

    impl Read for Chunks {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.at == self.bytes.len() {
                return Err(std::io::Error::from(std::io::ErrorKind::WouldBlock));
            }
            let take = (self.bytes.len() - self.at).min(buf.len()).min(self.step);
            buf[..take].copy_from_slice(&self.bytes[self.at..self.at + take]);
            self.at += take;
            Ok(take)
        }
    }

    /// A lane that waits on a pull-driven session reads and dispatches the frame itself, even when the wire splits a frame across reads.
    #[test]
    fn a_pull_waited_frame_survives_split_reads_and_ends_on_fin() {
        let mut wire = frame_bytes(PSH, 1, b"hello");
        wire.extend_from_slice(&frame_bytes(FIN, 1, &[]));
        let shared = Arc::new(Shared::with_pull_reader(
            Box::new(Sink(Arc::new(Mutex::new(Vec::new())))),
            Padding::new(b"stop=0\n").expect("parses"),
            None,
            Box::new(Chunks {
                bytes: wire,
                at: 0,
                step: 3,
            }),
        ));
        let state = Arc::new(shared.stream_state());
        shared.insert_stream(1, &state);
        let proxy::FrameWait::Frame(frame) =
            state.wait_whole_pull(Duration::from_millis(50), &shared, 1)
        else {
            panic!("the split frame is adopted");
        };
        assert_eq!(frame.bytes(), b"hello");
        assert!(matches!(
            state.wait_whole_pull(Duration::from_millis(50), &shared, 1),
            proxy::FrameWait::Eof
        ));
    }

    /// A pull-driven read returns the queued frame bytes and an idle wire hands the lane its turn back.
    #[test]
    fn a_pull_read_returns_bytes_and_an_idle_wire_waits() {
        let shared = Arc::new(Shared::with_pull_reader(
            Box::new(Sink(Arc::new(Mutex::new(Vec::new())))),
            Padding::new(b"stop=0\n").expect("parses"),
            None,
            Box::new(Chunks {
                bytes: frame_bytes(PSH, 1, b"world"),
                at: 0,
                step: 2,
            }),
        ));
        let state = Arc::new(shared.stream_state());
        shared.insert_stream(1, &state);
        let mut got = [0u8; 16];
        assert_eq!(
            state
                .read_pull(&mut got, Some(Duration::from_millis(50)), &shared)
                .expect("reads"),
            5
        );
        assert_eq!(&got[..5], b"world");
        assert!(matches!(
            state.wait_whole_pull(Duration::from_millis(1), &shared, 1),
            proxy::FrameWait::Idle
        ));
    }

    /// A pulled frame borrows the session's plaintext window instead of copying it into a pooled room.
    #[test]
    fn a_pull_frame_borrows_the_plaintext_window_without_a_copy() {
        let shared = Arc::new(Shared::with_pull_reader(
            Box::new(Sink(Arc::new(Mutex::new(Vec::new())))),
            Padding::new(b"stop=0\n").expect("parses"),
            None,
            Box::new(Chunks {
                bytes: frame_bytes(PSH, 1, b"window"),
                at: 0,
                step: usize::MAX,
            }),
        ));
        let state = Arc::new(shared.stream_state());
        shared.insert_stream(1, &state);
        let (base, capacity) = {
            let pull = shared
                .pull
                .as_ref()
                .expect("pull reader")
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            (
                pull.window.data.as_ptr() as usize,
                pull.window.data.capacity(),
            )
        };
        let proxy::FrameWait::Frame(frame) =
            state.wait_whole_pull(Duration::from_millis(50), &shared, 1)
        else {
            panic!("the frame is adopted");
        };
        let pointer = frame.bytes().as_ptr() as usize;
        assert!(
            pointer >= base && pointer < base + capacity,
            "the adopted frame points inside the plaintext window"
        );
        assert_eq!(
            pointer - base,
            HEADER,
            "at the payload offset in that window"
        );
        assert_eq!(frame.bytes(), b"window");
        let (now_base, now_capacity) = {
            let pull = shared
                .pull
                .as_ref()
                .expect("pull reader")
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            (
                pull.window.data.as_ptr() as usize,
                pull.window.data.capacity(),
            )
        };
        assert_eq!(now_base, base, "the window did not move");
        assert_eq!(now_capacity, capacity, "nor reallocate");
    }

    /// A waited frame goes straight to its lane without reserving the session's queue budget.
    #[test]
    fn a_direct_pull_frame_ignores_a_full_session_budget() {
        let shared = Arc::new(Shared::with_pull_reader(
            Box::new(Sink(Arc::new(Mutex::new(Vec::new())))),
            Padding::new(b"stop=0\n").expect("parses"),
            None,
            Box::new(Chunks {
                bytes: frame_bytes(PSH, 1, b"direct"),
                at: 0,
                step: usize::MAX,
            }),
        ));
        let state = Arc::new(shared.stream_state());
        shared.insert_stream(1, &state);
        assert!(
            shared
                .queue_budget
                .reserve(SESSION_QUEUE_LIMIT, &shared.alive),
            "the budget starts full"
        );
        let waiter = Arc::clone(&state);
        let session = Arc::clone(&shared);
        let (tx, rx) = std::sync::mpsc::channel();
        let handle = std::thread::spawn(move || {
            let result = waiter.wait_whole_pull(Duration::from_millis(200), &session, 1);
            let _ = tx.send(result);
        });
        let received = rx.recv_timeout(Duration::from_millis(100));
        let used = shared
            .queue_budget
            .used
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .bytes;
        shared.queue_budget.release(SESSION_QUEUE_LIMIT);
        let _ = handle.join();
        assert_eq!(used, SESSION_QUEUE_LIMIT, "the direct frame took no budget");
        let proxy::FrameWait::Frame(frame) =
            received.expect("the direct frame does not wait on the full queue budget")
        else {
            panic!("the wire frame is adopted");
        };
        assert_eq!(frame.bytes(), b"direct");
        assert!(state.take_whole().is_none());
    }

    /// A borrowed window moves its unread tail to a fresh allocation without disturbing the bytes a frame still holds.
    #[test]
    fn a_borrowed_window_rotates_around_its_unread_tail() {
        let first = frame_bytes(PSH, 1, b"first-window");
        let second = frame_bytes(PSH, 2, b"second-window");
        let step = first.len() + 5;
        let mut bytes = first;
        bytes.extend_from_slice(&second);
        let shared = Arc::new(Shared::with_pull_reader(
            Box::new(Sink(Arc::new(Mutex::new(Vec::new())))),
            Padding::new(b"stop=0\n").expect("parses"),
            None,
            Box::new(Chunks { bytes, at: 0, step }),
        ));
        let one = Arc::new(shared.stream_state());
        let two = Arc::new(shared.stream_state());
        shared.insert_stream(1, &one);
        shared.insert_stream(2, &two);
        let (old_base, old_capacity) = {
            let pull = shared
                .pull
                .as_ref()
                .expect("pull reader")
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            (
                pull.window.data.as_ptr() as usize,
                pull.window.data.capacity(),
            )
        };
        let proxy::FrameWait::Frame(held) =
            one.wait_whole_pull(Duration::from_millis(50), &shared, 1)
        else {
            panic!("the first frame is adopted");
        };
        assert_eq!(held.bytes(), b"first-window");
        assert_eq!(held.bytes().as_ptr() as usize - old_base, HEADER);
        let old_window = {
            let pull = shared
                .pull
                .as_ref()
                .expect("pull reader")
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            Arc::clone(&pull.window)
        };
        assert_eq!(old_window.data.as_ptr() as usize, old_base);
        let proxy::FrameWait::Frame(moved) =
            two.wait_whole_pull(Duration::from_millis(50), &shared, 2)
        else {
            panic!("the second frame crosses the rotation");
        };
        assert_eq!(moved.bytes(), b"second-window");
        let (new_base, new_capacity) = {
            let pull = shared
                .pull
                .as_ref()
                .expect("pull reader")
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            (
                pull.window.data.as_ptr() as usize,
                pull.window.data.capacity(),
            )
        };
        assert_ne!(new_base, old_base, "the tail moved to a fresh window");
        assert_eq!(new_capacity, old_capacity);
        assert_eq!(moved.bytes().as_ptr() as usize - new_base, HEADER);
        assert_eq!(
            old_window.data.as_ptr() as usize,
            old_base,
            "the borrowed window kept its allocation"
        );
        assert_eq!(old_window.data.capacity(), old_capacity);
        assert_eq!(held.bytes(), b"first-window");
        assert_eq!(held.bytes().as_ptr() as usize - old_base, HEADER);
    }

    /// A refill with room left appends past the unread tail instead of moving it to the window front.
    #[test]
    fn a_partial_tail_refills_without_moving_while_the_window_has_room() {
        let first = frame_bytes(PSH, 1, b"first");
        let second = frame_bytes(PSH, 2, b"tail-stays-put");
        let cut = first.len() + 5;
        let mut bytes = first.clone();
        bytes.extend_from_slice(&second);
        let shared = Arc::new(Shared::with_pull_reader(
            Box::new(Sink(Arc::new(Mutex::new(Vec::new())))),
            Padding::new(b"stop=0\n").expect("parses"),
            None,
            Box::new(Chunks {
                bytes,
                at: 0,
                step: cut,
            }),
        ));
        let one = Arc::new(shared.stream_state());
        let two = Arc::new(shared.stream_state());
        shared.insert_stream(1, &one);
        shared.insert_stream(2, &two);
        let (base, capacity) = {
            let pull = shared
                .pull
                .as_ref()
                .expect("pull reader")
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            (
                pull.window.data.as_ptr() as usize,
                pull.window.data.capacity(),
            )
        };
        let proxy::FrameWait::Frame(held) =
            one.wait_whole_pull(Duration::from_millis(50), &shared, 1)
        else {
            panic!("the first frame is adopted");
        };
        assert_eq!(held.bytes(), b"first");
        drop(held);
        let proxy::FrameWait::Frame(second) =
            two.wait_whole_pull(Duration::from_millis(50), &shared, 2)
        else {
            panic!("the second frame completes in the same window");
        };
        assert_eq!(second.bytes(), b"tail-stays-put");
        assert_eq!(
            second.bytes().as_ptr() as usize - base,
            first.len() + HEADER,
            "the tail kept its offset instead of being moved"
        );
        let (now_base, now_capacity) = {
            let pull = shared
                .pull
                .as_ref()
                .expect("pull reader")
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            (
                pull.window.data.as_ptr() as usize,
                pull.window.data.capacity(),
            )
        };
        assert_eq!(now_base, base, "the window did not move");
        assert_eq!(now_capacity, capacity, "nor reallocate");
    }

    /// A pull stops dispatching past one stream queue, leaving the next frame in the plaintext window for the lane that drains it.
    #[test]
    fn a_pull_stops_dispatching_at_the_stream_queue_limit() {
        let body = vec![b'x'; 30_000];
        let mut wire = Vec::new();
        for _ in 0..3 {
            wire.extend_from_slice(&frame_bytes(PSH, 1, &body));
        }
        let shared = Arc::new(Shared::with_pull_reader(
            Box::new(Sink(Arc::new(Mutex::new(Vec::new())))),
            Padding::new(b"stop=0\n").expect("parses"),
            None,
            Box::new(Chunks {
                bytes: wire,
                at: 0,
                step: usize::MAX,
            }),
        ));
        let state = Arc::new(shared.stream_state());
        shared.insert_stream(1, &state);
        let first = state.wait_whole_pull(Duration::from_millis(50), &shared, 1);
        assert!(matches!(first, proxy::FrameWait::Frame(_)));
        let second = state.take_whole().expect("the second frame fits the queue");
        assert_eq!(second.bytes().len(), 30_000);
        assert!(
            state.take_whole().is_none(),
            "the third waits in the plaintext window past the queue limit"
        );
        drop(first);
        drop(second);
        let proxy::FrameWait::Frame(third) =
            state.wait_whole_pull(Duration::from_millis(50), &shared, 1)
        else {
            panic!("the buffered frame resumes without a wire read");
        };
        assert_eq!(third.bytes().len(), 30_000);
    }

    struct Sink(Arc<Mutex<Vec<u8>>>);

    struct OneByte {
        bytes: Vec<u8>,
        at: usize,
    }

    impl Read for OneByte {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.at == self.bytes.len() || buf.is_empty() {
                return Ok(0);
            }
            buf[0] = self.bytes[self.at];
            self.at += 1;
            Ok(1)
        }
    }

    impl Write for Sink {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl crate::proxy::FrameWrite for Sink {
        fn write_slices(&mut self, parts: &[&[u8]]) -> bool {
            parts.iter().all(|part| self.write_all(part).is_ok())
        }
    }

    struct Bounded(Arc<Mutex<Vec<u8>>>);

    impl Write for Bounded {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl crate::proxy::FrameWrite for Bounded {
        fn write_slices(&mut self, parts: &[&[u8]]) -> bool {
            parts.iter().all(|part| self.write_all(part).is_ok())
        }

        fn write_ready(&mut self, parts: &[&[u8]]) -> Option<std::io::Result<usize>> {
            let take = parts[0].len().min(2);
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .extend_from_slice(&parts[0][..take]);
            Some(Ok(take))
        }
    }

    struct Scripted {
        out: Arc<Mutex<Vec<u8>>>,
        takes: Arc<Mutex<VecDeque<usize>>>,
    }

    impl Write for Scripted {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.out
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl crate::proxy::FrameWrite for Scripted {
        fn write_slices(&mut self, parts: &[&[u8]]) -> bool {
            parts.iter().all(|part| self.write_all(part).is_ok())
        }

        fn write_ready(&mut self, parts: &[&[u8]]) -> Option<std::io::Result<usize>> {
            let take = self
                .takes
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .pop_front()
                .unwrap_or(0);
            let take = parts[0].len().min(take);
            self.out
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .extend_from_slice(&parts[0][..take]);
            Some(Ok(take))
        }
    }

    fn test_stream(shared: &Arc<Shared>, id: u32) -> AnyTlsStream {
        AnyTlsStream {
            session: Arc::new(Session {
                shared: Arc::clone(shared),
                owner: None,
            }),
            id,
            state: Arc::new(shared.stream_state()),
            fin_sent: Arc::new(AtomicBool::new(false)),
            closed: Arc::new(AtomicBool::new(false)),
            holders: Arc::new(AtomicUsize::new(1)),
            pending: Vec::new(),
            pending_input: 0,
            pending_done: Arc::new(AtomicBool::new(false)),
        }
    }

    #[test]
    fn a_partial_anytls_write_is_settle_progress() {
        let written = Arc::new(Mutex::new(Vec::new()));
        let padding = Padding::new(b"stop=0\n").expect("parses");
        let shared = Arc::new(Shared::new(
            Box::new(Bounded(Arc::clone(&written))),
            padding,
            false,
        ));
        let mut stream = test_stream(&shared, 1);
        assert!(matches!(
            crate::proxy::LaneWrite::push(&mut stream, b"abcdef"),
            crate::proxy::Push::Parked
        ));
        assert!(matches!(
            crate::proxy::LaneWrite::settle(&mut stream),
            crate::proxy::Settle::Advanced
        ));
    }

    #[test]
    fn a_settled_parked_push_is_sent_once() {
        let written = Arc::new(Mutex::new(Vec::new()));
        let padding = Padding::new(b"stop=0\n").expect("parses");
        let shared = Arc::new(Shared::new(
            Box::new(Sink(Arc::clone(&written))),
            padding,
            false,
        ));
        let mut stream = test_stream(&shared, 1);
        let held = shared.writer.lock().unwrap_or_else(PoisonError::into_inner);
        let payload = [0x5au8; 16_384];
        assert!(matches!(
            crate::proxy::LaneWrite::push(&mut stream, &payload),
            crate::proxy::Push::Parked
        ));
        drop(held);
        let _ = crate::proxy::LaneWrite::settle(&mut stream);
        let _ = crate::proxy::LaneWrite::settle(&mut stream);
        assert!(matches!(
            crate::proxy::LaneWrite::push(&mut stream, &payload),
            crate::proxy::Push::Took(n) if n == payload.len()
        ));
        let written = written.lock().unwrap_or_else(PoisonError::into_inner);
        assert_eq!(
            written.len(),
            HEADER + payload.len(),
            "the parked window leaves once"
        );
        assert_eq!(written[0], PSH);
        assert_eq!(&written[HEADER..], &payload[..]);
    }

    struct AllTaken {
        out: Arc<Mutex<Vec<u8>>>,
    }

    impl Write for AllTaken {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.out.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl crate::proxy::FrameWrite for AllTaken {
        fn write_slices(&mut self, parts: &[&[u8]]) -> bool {
            parts.iter().all(|part| self.write_all(part).is_ok())
        }

        fn write_ready(&mut self, parts: &[&[u8]]) -> Option<std::io::Result<usize>> {
            let total: usize = parts.iter().map(|part| part.len()).sum();
            for part in parts {
                self.out.lock().unwrap().extend_from_slice(part);
            }
            Some(Ok(total))
        }
    }

    #[test]
    fn a_complete_push_allocates_no_staging_packet() {
        let written = Arc::new(Mutex::new(Vec::with_capacity(1 << 20)));
        let padding = Padding::new(b"stop=0\n").expect("parses");
        let shared = Arc::new(Shared::new(
            Box::new(AllTaken {
                out: Arc::clone(&written),
            }),
            padding,
            false,
        ));
        let mut stream = test_stream(&shared, 1);
        let payload = [0x5au8; 8192];
        for _ in 0..4 {
            assert!(matches!(
                crate::proxy::LaneWrite::push(&mut stream, &payload),
                crate::proxy::Push::Took(8192)
            ));
        }
        let before = written.lock().unwrap().len();
        let ((), counts) = ferrox_core::alloc_count::measure(|| {
            assert!(matches!(
                crate::proxy::LaneWrite::push(&mut stream, &payload),
                crate::proxy::Push::Took(8192)
            ));
        });
        assert_eq!(
            counts.bytes, 0,
            "push allocated a staging packet: {counts:?}"
        );
        let written = written.lock().unwrap();
        assert_eq!(written.len(), before + HEADER + payload.len());
        assert_eq!(&written[before + HEADER..], &payload[..]);
    }

    struct Sealed {
        out: Arc<Mutex<Vec<u8>>>,
        offered: Arc<Mutex<Vec<(usize, usize)>>>,
    }

    impl Write for Sealed {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.out.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl crate::proxy::FrameWrite for Sealed {
        fn ready_is_partial(&self) -> bool {
            false
        }

        fn write_slices(&mut self, parts: &[&[u8]]) -> bool {
            for part in parts {
                self.out.lock().unwrap().extend_from_slice(part);
            }
            !parts.is_empty()
        }

        fn offer_slices(&mut self, parts: &[&[u8]]) -> crate::proxy::Accepted {
            let mut offered = self.offered.lock().unwrap();
            for part in parts {
                offered.push((part.as_ptr() as usize, part.len()));
            }
            for part in parts {
                self.out.lock().unwrap().extend_from_slice(part);
            }
            crate::proxy::Accepted::All
        }
    }

    #[test]
    fn a_sealed_window_is_offered_from_the_caller_slice() {
        let out = Arc::new(Mutex::new(Vec::with_capacity(1 << 18)));
        let offered = Arc::new(Mutex::new(Vec::with_capacity(4)));
        let padding = Padding::new(b"stop=0\n").expect("parses");
        let shared = Arc::new(Shared::new(
            Box::new(Sealed {
                out: Arc::clone(&out),
                offered: Arc::clone(&offered),
            }),
            padding,
            true,
        ));
        let mut stream = test_stream(&shared, 1);
        let payload = vec![0x5au8; 2 * MAX_FRAME];
        let base = payload.as_ptr() as usize;
        assert!(matches!(
            crate::proxy::LaneWrite::push(&mut stream, &payload),
            crate::proxy::Push::Took(n) if n == payload.len()
        ));
        let offered = offered.lock().unwrap();
        assert_eq!(offered.len(), 4);
        assert_eq!(offered[0].1, HEADER);
        assert_eq!(offered[1], (base, MAX_FRAME));
        assert_eq!(offered[2].1, HEADER);
        assert_eq!(offered[3], (base + MAX_FRAME, MAX_FRAME));
        assert_eq!(
            *out.lock().unwrap(),
            stream.data_packet(&payload),
            "the sealed window's wire bytes equal the staged packet's"
        );
    }

    #[test]
    fn a_sealed_vectored_write_offers_the_callers_slices() {
        let out = Arc::new(Mutex::new(Vec::with_capacity(1 << 18)));
        let offered = Arc::new(Mutex::new(Vec::with_capacity(4)));
        let padding = Padding::new(b"stop=0\n").expect("parses");
        let shared = Arc::new(Shared::new(
            Box::new(Sealed {
                out: Arc::clone(&out),
                offered: Arc::clone(&offered),
            }),
            padding,
            true,
        ));
        let mut stream = test_stream(&shared, 1);
        let head = [1u8; 5];
        let payload = [2u8; 7];
        let wrote = stream
            .write_vectored(&[IoSlice::new(&head), IoSlice::new(&payload)])
            .expect("writes");
        assert_eq!(wrote, head.len() + payload.len());
        let offered = offered.lock().unwrap();
        assert_eq!(offered.len(), 3);
        assert_eq!(offered[0].1, HEADER);
        assert_eq!(offered[1], (head.as_ptr() as usize, head.len()));
        assert_eq!(offered[2], (payload.as_ptr() as usize, payload.len()));
        let mut expected = frame_header(PSH, 1, head.len() + payload.len()).to_vec();
        expected.extend_from_slice(&head);
        expected.extend_from_slice(&payload);
        assert_eq!(*out.lock().unwrap(), expected);
    }

    /// The buffer a drained frame hands back keeps its bytes and its allocation, so the next frame
    /// of the same length fills it without an allocation or a zero pass; only a longer frame zeroes
    /// the tail it never reached.
    #[test]
    fn a_recycled_frame_room_keeps_its_bytes_and_allocation() {
        let pool = Mutex::new(Vec::new());
        let mut buf = vec![0x5a; 8192];
        buf.reserve_exact(9000 - 8192);
        let base = buf.as_ptr();
        let capacity = buf.capacity();
        give_frame_room_to(&pool, buf);
        let room = take_frame_room_from(&pool, 8192);
        assert_eq!(room.len(), 8192);
        assert_eq!(room.as_ptr(), base, "the frame room kept its allocation");
        assert_eq!(room.capacity(), capacity);
        assert!(
            room.iter().all(|&byte| byte == 0x5a),
            "the recycled room was zeroed before the read"
        );
        give_frame_room_to(&pool, room);
        let grown = take_frame_room_from(&pool, 9000);
        assert!(
            grown[..8192].iter().all(|&byte| byte == 0x5a),
            "the bytes a shorter frame left are still there"
        );
        assert!(
            grown[8192..].iter().all(|&byte| byte == 0),
            "only the tail past the old length is zeroed"
        );
    }

    /// Once a frame room of a size is in the pool, taking and returning it again allocates nothing,
    /// which is what a steady frame stream after its first frame pays.
    #[test]
    fn a_recycled_frame_room_allocates_nothing() {
        let pool = Mutex::new(Vec::new());
        give_frame_room_to(&pool, vec![0u8; 4096]);
        give_frame_room_to(&pool, take_frame_room_from(&pool, 4096));
        let ((), counts) = ferrox_core::alloc_count::measure(|| {
            give_frame_room_to(&pool, take_frame_room_from(&pool, 4096));
        });
        assert_eq!(
            counts.allocs, 0,
            "the recycled frame room allocated again: {counts:?}"
        );
    }

    struct Stalled;

    impl Write for Stalled {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Ok(0)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl crate::proxy::FrameWrite for Stalled {
        fn write_slices(&mut self, _: &[&[u8]]) -> bool {
            false
        }

        fn write_ready(&mut self, _: &[&[u8]]) -> Option<std::io::Result<usize>> {
            Some(Ok(0))
        }
    }

    #[test]
    fn a_stalled_carrier_does_not_admit_a_second_suffix() {
        let padding = Padding::new(b"stop=0\n").expect("parses");
        let shared = Arc::new(Shared::new(Box::new(Stalled), padding, false));
        let mut first = test_stream(&shared, 1);
        assert!(matches!(
            crate::proxy::LaneWrite::push(&mut first, b"aaaa"),
            crate::proxy::Push::Parked
        ));
        let queued = shared.pending_len();
        assert!(queued > 0, "the first packet is retained for its retry");
        let mut second = test_stream(&shared, 2);
        assert!(matches!(
            crate::proxy::LaneWrite::push(&mut second, b"bbbb"),
            crate::proxy::Push::Parked
        ));
        assert_eq!(
            shared.pending_len(),
            queued,
            "a blocked suffix is drained before another packet is admitted"
        );
        assert!(
            second.pending.is_empty(),
            "the second input stays with its caller"
        );
        assert_eq!(second.pending_input, 0);
    }

    #[test]
    fn a_completed_packet_is_acknowledged_before_a_later_stream() {
        let out = Arc::new(Mutex::new(Vec::new()));
        let takes = Arc::new(Mutex::new(VecDeque::from([2, usize::MAX, 0])));
        let padding = Padding::new(b"stop=0\n").expect("parses");
        let shared = Arc::new(Shared::new(
            Box::new(Scripted {
                out: Arc::clone(&out),
                takes: Arc::clone(&takes),
            }),
            padding,
            false,
        ));
        let mut first = test_stream(&shared, 1);
        assert!(matches!(
            crate::proxy::LaneWrite::push(&mut first, b"aaaaaaaa"),
            crate::proxy::Push::Parked
        ));
        let mut second = test_stream(&shared, 2);
        assert!(matches!(
            crate::proxy::LaneWrite::push(&mut second, b"bbbbbbbb"),
            crate::proxy::Push::Parked
        ));
        assert!(shared.pending_len() > 0, "the second packet is retained");
        assert!(matches!(
            crate::proxy::LaneWrite::push(&mut first, b"aaaaaaaa"),
            crate::proxy::Push::Took(8)
        ));
        assert_eq!(first.pending_input, 0);
        assert!(
            shared.pending_len() > 0,
            "the first stream does not drain the second packet"
        );
    }

    #[test]
    fn a_closed_session_keeps_the_servers_padding_update() {
        let original = Padding::new(b"stop=0\n").expect("parses");
        let updated = Padding::new(b"stop=1\n1=2-2\n").expect("parses");
        let out = Arc::new(AnyTlsOut {
            address: "127.0.0.1".to_owned(),
            port: 443,
            password: [0u8; PASSWORD_LEN],
            client: String::new(),
            tls: Arc::new(TlsConfig::default()),
            padding: Mutex::new(original),
            pool: Mutex::new(Vec::new()),
            sweeper: AtomicBool::new(false),
        });
        let shared = Arc::new(Shared::new(
            Box::new(Bounded(Arc::new(Mutex::new(Vec::new())))),
            updated.clone(),
            false,
        ));
        shared.padding_updated.store(true, Ordering::Relaxed);
        drop(Session {
            shared,
            owner: Some(Arc::downgrade(&out)),
        });
        let retained = out.padding();
        assert_eq!(retained.md5, updated.md5);
        assert_eq!(retained.raw, updated.raw);
    }

    #[test]
    fn a_padding_record_matches_the_reference_arithmetic() {
        let written = Arc::new(Mutex::new(Vec::new()));
        let padding = Padding::new(b"stop=8\n1=100-100").expect("parses");
        let shared = Shared::new(Box::new(Sink(Arc::clone(&written))), padding, false);
        shared.write_frame(PSH, 1, b"abc").expect("writes");
        let bytes = written.lock().unwrap_or_else(PoisonError::into_inner);
        assert_eq!(bytes.len(), 100);
        assert_eq!(bytes[0], PSH);
        assert_eq!(u16::from_be_bytes([bytes[5], bytes[6]]), 3);
        assert_eq!(&bytes[7..10], b"abc");
        assert_eq!(bytes[10], WASTE);
        assert_eq!(u16::from_be_bytes([bytes[15], bytes[16]]), 83);
        assert!(bytes[17..].iter().all(|byte| *byte == 0));
    }

    #[inline(never)]
    fn padded_old(shared: &Shared, packet: Vec<u8>) -> Vec<u8> {
        if !shared.send_padding.load(Ordering::Relaxed) {
            return packet;
        }
        let count = shared.packet_count.fetch_add(1, Ordering::Relaxed) + 1;
        let padding = {
            let held = shared
                .padding
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            Arc::clone(&held)
        };
        if count >= padding.stop {
            shared.send_padding.store(false, Ordering::Relaxed);
            return packet;
        }
        let mut out = Vec::new();
        let mut data = packet.as_slice();
        for size in padding.steps(count) {
            let size = match size {
                PaddingSize::Check => {
                    if data.is_empty() {
                        break;
                    }
                    continue;
                }
                PaddingSize::Bytes(size) => size,
            };
            if data.len() > size {
                out.extend_from_slice(&data[..size]);
                data = &data[size..];
                continue;
            }
            let payload = data;
            let start = out.len();
            if payload.is_empty() {
                let mut remaining = size;
                while remaining > 0 {
                    let waste = remaining.min(MAX_FRAME);
                    push_waste(&mut out, waste);
                    remaining -= waste;
                }
            } else {
                out.extend_from_slice(payload);
                let mut remaining = size.saturating_sub(out.len() - start);
                while remaining > HEADER {
                    let waste = (remaining - HEADER).min(MAX_FRAME);
                    push_waste(&mut out, waste);
                    remaining -= HEADER + waste;
                }
            }
            if out.len() > PADDING_LIMIT {
                out.truncate(start);
                out.extend_from_slice(payload);
                data = &[];
                break;
            }
            if !payload.is_empty() {
                data = &[];
            }
        }
        out.extend_from_slice(data);
        out
    }

    #[inline(never)]
    fn padded_fast(shared: &Shared, packet: Vec<u8>) -> Vec<u8> {
        shared.encode_packet(packet)
    }

    fn padding_cost(rounds: usize, old: bool) -> usize {
        let shared = Shared::new(
            Box::new(Sink(Arc::new(Mutex::new(Vec::new())))),
            Padding::new(b"stop=2\n1=2048-2048").expect("parses"),
            false,
        );
        let mut packet = vec![0xA5; 1024];
        let mut spent = 0usize;
        for _ in 0..rounds {
            shared.packet_count.store(0, Ordering::Relaxed);
            let out = if old {
                padded_old(&shared, packet)
            } else {
                padded_fast(&shared, packet)
            };
            spent = spent.wrapping_add(std::hint::black_box(out.len()));
            packet = out;
            packet.truncate(1024);
        }
        spent
    }

    #[test]
    fn a_padded_packet_stays_where_it_lies() {
        assert_eq!(padding_cost(64, true), padding_cost(64, false));
        let old = Shared::new(
            Box::new(Sink(Arc::new(Mutex::new(Vec::new())))),
            Padding::new(b"stop=2\n1=2048-2048").expect("parses"),
            false,
        );
        let fast = Shared::new(
            Box::new(Sink(Arc::new(Mutex::new(Vec::new())))),
            Padding::new(b"stop=2\n1=2048-2048").expect("parses"),
            false,
        );
        old.packet_count.store(0, Ordering::Relaxed);
        fast.packet_count.store(0, Ordering::Relaxed);
        let packet = vec![0xA5; 1024];
        assert_eq!(
            padded_old(&old, packet.clone()),
            padded_fast(&fast, packet),
            "the appended record is the same bytes"
        );
    }

    #[derive(Default)]
    struct Count(usize);

    impl Write for Count {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            std::hint::black_box(buf);
            self.0 += buf.len();
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl crate::proxy::FrameWrite for Count {
        fn write_slices(&mut self, parts: &[&[u8]]) -> bool {
            std::hint::black_box(parts);
            self.0 += parts.iter().map(|part| part.len()).sum::<usize>();
            true
        }
    }

    #[inline(never)]
    fn write_record_old(
        writer: &mut dyn crate::proxy::FrameWrite,
        payload: &[u8],
        mut remaining: usize,
    ) -> std::io::Result<()> {
        let mut record = Vec::with_capacity(payload.len() + remaining + 64);
        record.extend_from_slice(payload);
        while remaining > HEADER {
            let waste = (remaining - HEADER).min(MAX_FRAME);
            push_waste(&mut record, waste);
            remaining -= HEADER + waste;
        }
        writer.write_all(&record)
    }

    #[inline(never)]
    fn write_record_fast(rounds: usize) -> usize {
        let payload = vec![0xA5; 1400];
        let mut sink = Count::default();
        for _ in 0..rounds {
            super::write_padded(&mut sink, &payload, 648, false).expect("writes");
        }
        sink.0
    }

    #[inline(never)]
    fn write_record_slow(rounds: usize) -> usize {
        let payload = vec![0xA5; 1400];
        let mut sink = Count::default();
        for _ in 0..rounds {
            write_record_old(&mut sink, &payload, 648).expect("writes");
        }
        sink.0
    }

    #[test]
    fn a_padded_write_does_not_stage_the_payload() {
        assert_eq!(write_record_fast(64), write_record_slow(64));
        let payload = vec![0xA5; 1400];
        let mut sink = Count::default();
        let ((), counts) = ferrox_core::alloc_count::measure(|| {
            super::write_padded(&mut sink, &payload, 648, false).expect("writes");
        });
        assert_eq!(
            counts.allocs, 0,
            "the waste frames are written where they lie"
        );
        let ((), counts) = ferrox_core::alloc_count::measure(|| {
            write_record_old(&mut sink, &payload, 648).expect("writes");
        });
        assert_eq!(counts.allocs, 1, "the old record staged the payload");
    }

    #[test]
    fn a_frame_does_not_copy_the_padding_scheme() {
        struct Null;
        impl Write for Null {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        impl crate::proxy::FrameWrite for Null {
            fn write_slices(&mut self, parts: &[&[u8]]) -> bool {
                parts.iter().all(|part| self.write_all(part).is_ok())
            }
        }
        fn cost(padding: Padding) -> ferrox_core::alloc_count::Counts {
            let shared = Shared::new(Box::new(Null), padding, false);
            let ((), counts) = ferrox_core::alloc_count::measure(|| {
                shared.write_frame(PSH, 1, b"abc").expect("writes");
            });
            counts
        }
        let _ = a_size(1, 2);
        let wide = cost(Padding::default_scheme());
        let narrow = cost(Padding::new(b"stop=8\n1=100-100").expect("parses"));
        assert_eq!(
            wide.allocs, narrow.allocs,
            "a frame pays for its packet, not for a copy of the scheme"
        );
        // The same record with seven more around it: the frame the first packet writes is byte-for-byte the same shape, so a scheme-sized buffer would show up as a byte difference.
        let big = cost(
            Padding::new(b"stop=8\n1=100-100\n2=100-100\n3=100-100\n4=100-100\n5=100-100\n6=100-100\n7=100-100")
                .expect("parses"),
        );
        let small = cost(Padding::new(b"stop=8\n1=100-100").expect("parses"));
        assert_eq!(big.allocs, small.allocs, "the eight records cost no calls");
        assert_eq!(big.bytes, small.bytes, "the eight records cost no bytes");
    }

    #[test]
    fn peer_padding_cannot_expand_one_packet_without_bound() {
        let mut scheme = String::from("stop=8\n1=");
        for step in 0..4_000 {
            if step > 0 {
                scheme.push(',');
            }
            scheme.push_str("1048576-1048576");
        }
        let padding = Padding::new(scheme.as_bytes()).expect("parses");
        let shared = Shared::new(
            Box::new(Sink(Arc::new(Mutex::new(Vec::new())))),
            padding,
            false,
        );
        let encoded = shared.encode_packet(b"abc".to_vec());
        assert!(
            encoded.len() <= PADDING_LIMIT + 3,
            "one peer-scheduled packet retained {} bytes",
            encoded.len()
        );
        let padding = Padding::new(b"stop=8\n1=1-1,1048576-1048576").expect("parses");
        let shared = Shared::new(
            Box::new(Sink(Arc::new(Mutex::new(Vec::new())))),
            padding,
            false,
        );
        let encoded = shared.encode_packet(b"abc".to_vec());
        assert!(
            encoded.ends_with(b"abc"),
            "the rejected padding record dropped the payload: {encoded:?}"
        );
    }

    /// Identical SETTINGS frames answer once: the reply amplification a repeated frame bought is gone, and any change answers again.
    #[test]
    fn identical_settings_frames_are_answered_once() {
        let shared = Shared::new(
            Box::new(Sink(Arc::new(Mutex::new(Vec::new())))),
            Padding::new(b"stop=8\n1=100-100").expect("parses"),
            true,
        );
        assert!(shared.settings_due("md5-a", 2));
        assert!(!shared.settings_due("md5-a", 2));
        assert!(!shared.settings_due("md5-a", 2));
        assert!(
            shared.settings_due("md5-b", 2),
            "a changed md5 answers again"
        );
        assert!(
            shared.settings_due("md5-b", 3),
            "a changed version answers again"
        );
    }

    struct SharedCount(Arc<std::sync::atomic::AtomicUsize>);

    impl std::io::Write for SharedCount {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.fetch_add(buf.len(), Ordering::Relaxed);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl crate::proxy::FrameWrite for SharedCount {
        fn write_slices(&mut self, parts: &[&[u8]]) -> bool {
            self.0
                .fetch_add(parts.iter().map(|part| part.len()).sum(), Ordering::Relaxed);
            true
        }
    }

    /// The blocking writer path obeys the same per-packet padding budget as `encode_packet`: a peer-scheduled scheme with thousands of 1 MiB steps cannot expand one write to gigabytes.
    #[test]
    fn a_peer_padding_scheme_cannot_expand_one_blocking_write() {
        let mut scheme = String::from("stop=1000000\n1=");
        for step in 0..4_000 {
            if step > 0 {
                scheme.push(',');
            }
            scheme.push_str("1048576-1048576");
        }
        assert!(
            Padding::new(b"stop=-1\n1=100-100").is_none(),
            "a negative stop refuses the whole scheme instead of meaning never"
        );
        let padding = Padding::new(scheme.as_bytes()).expect("parses");
        let counted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let shared = Shared::new(Box::new(SharedCount(Arc::clone(&counted))), padding, false);
        shared.write_frame(PSH, 1, b"abc").expect("writes");
        let emitted = counted.load(Ordering::Relaxed);
        assert!(
            emitted <= PADDING_LIMIT + MAX_FRAME + 64,
            "one blocking write emitted {emitted} bytes under a peer scheme"
        );
    }

    /// With padding off the frame is the caller's own buffer, so it is returned rather than
    /// copied again; the packet's pointer is the witness.
    #[test]
    fn a_frame_without_padding_is_the_packet_it_was_given() {
        let shared = Shared::new(
            Box::new(Sink(Arc::new(Mutex::new(Vec::new())))),
            Padding::new(b"stop=1\n1=100-100").expect("parses"),
            false,
        );
        // The platform mutex can allocate on its first lock; warm it outside the window.
        drop(
            shared
                .padding
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        );
        let packet = b"abc".to_vec();
        let at = packet.as_ptr();
        drop(shared.padding.lock());
        let (encoded, counts) = ferrox_core::alloc_count::measure(|| shared.encode_packet(packet));
        assert_eq!(
            encoded.as_ptr(),
            at,
            "the packet is handed back, not copied"
        );
        assert_eq!(counts.allocs, 0, "no second frame is allocated: {counts:?}");
    }

    #[test]
    fn a_step_list_is_walked_not_collected() {
        let padding = Padding::new(b"stop=8\n2=10-20,c,30-30").expect("parses");
        let _ = a_size(1, 2);
        let (steps, counts) = ferrox_core::alloc_count::measure(|| padding.steps(2).count());
        assert_eq!(steps, 3);
        assert_eq!(counts.allocs, 0, "the walk holds no list of its own");
    }

    #[test]
    fn a_duplicate_holds_the_stream_open() {
        let written = Arc::new(Mutex::new(Vec::new()));
        let shared = Arc::new(Shared::new(
            Box::new(Sink(Arc::clone(&written))),
            Padding::new(b"stop=0").expect("parses"),
            false,
        ));
        let session = Arc::new(Session {
            shared: Arc::clone(&shared),
            owner: None,
        });
        let stream = AnyTlsStream {
            session,
            id: 7,
            state: Arc::new(shared.stream_state()),
            fin_sent: Arc::new(AtomicBool::new(false)),
            closed: Arc::new(AtomicBool::new(false)),
            holders: Arc::new(AtomicUsize::new(1)),
            pending: Vec::new(),
            pending_input: 0,
            pending_done: Arc::new(AtomicBool::new(false)),
        };
        let duplicate = stream.clone();
        drop(stream);
        assert!(
            written
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .is_empty()
        );
        drop(duplicate);
        let bytes = written.lock().unwrap_or_else(PoisonError::into_inner);
        assert_eq!(bytes[0], FIN);
        assert_eq!(bytes.len(), HEADER);
    }

    #[test]
    fn an_out_of_order_syn_is_admitted() {
        let written = Arc::new(Mutex::new(Vec::new()));
        let shared = Arc::new(Shared::new(
            Box::new(Sink(Arc::clone(&written))),
            Padding::new(b"stop=0").expect("parses"),
            false,
        ));
        let session = Arc::new(Session {
            shared: Arc::clone(&shared),
            owner: None,
        });
        let context = Arc::new(ServerContext {
            freedom: false,
            plan: None,
        });
        let live = Arc::new(AtomicUsize::new(0));
        open_stream(&session, &shared, &live, &context, 2);
        open_stream(&session, &shared, &live, &context, 1);
        let held = shared
            .streams
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        assert!(held.contains_key(&2), "the higher id is admitted");
        assert!(
            held.contains_key(&1),
            "a lower id that was never seen is a new stream, not an old one"
        );
        drop(held);
        shared.shutdown("test");
    }

    #[test]
    fn a_remote_fin_leaves_the_id_for_its_worker_to_release() {
        let written = Arc::new(Mutex::new(Vec::new()));
        let shared = Arc::new(Shared::new(
            Box::new(Sink(Arc::clone(&written))),
            Padding::new(b"stop=0").expect("parses"),
            false,
        ));
        let id = 11;
        let state = Arc::new(shared.stream_state());
        shared.insert_stream(id, &state);
        remote_fin(&shared, id);
        assert!(
            shared
                .streams
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .contains_key(&id),
            "a FIN does not free the id while the worker may still dial"
        );
        shared.remove_stream(id);
        assert!(
            !shared
                .streams
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .contains_key(&id),
            "the worker's close releases it"
        );
    }

    #[test]
    fn a_spill_keeps_the_stream_writable() {
        let written = Arc::new(Mutex::new(Vec::new()));
        let shared = Arc::new(Shared::new(
            Box::new(Sink(Arc::clone(&written))),
            Padding::new(b"stop=0").expect("parses"),
            false,
        ));
        let mut stream = test_stream(&shared, 9);
        crate::proxy::HalfShut::spill(&stream);
        stream.write_all(b"still open").expect("writes");
        let bytes = written.lock().unwrap_or_else(PoisonError::into_inner);
        assert_eq!(bytes[0], PSH);
        assert_eq!(u16::from_be_bytes([bytes[5], bytes[6]]), 10);
        assert_eq!(&bytes[7..17], b"still open");
        assert!(bytes.iter().all(|byte| *byte != FIN));
    }

    #[test]
    fn a_synack_waits_for_a_v2_peer() {
        let written = Arc::new(Mutex::new(Vec::new()));
        let shared = Arc::new(Shared::new(
            Box::new(Sink(Arc::clone(&written))),
            Padding::new(b"stop=0").expect("parses"),
            true,
        ));
        let stream = test_stream(&shared, 1);
        stream.synack(&[]);
        assert!(
            written
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .is_empty()
        );
        shared.peer_version.store(VERSION, Ordering::Relaxed);
        stream.synack(&[]);
        let bytes = written.lock().unwrap_or_else(PoisonError::into_inner);
        assert_eq!(bytes[0], SYNACK);
        assert_eq!(bytes.len(), HEADER);
    }

    #[test]
    fn the_default_padding_md5_is_the_reference_one() {
        assert_eq!(
            Padding::default_scheme().md5,
            "75cff2ad89aadf5e257059ee571ebe11"
        );
    }

    #[test]
    fn settings_are_sorted_and_round_trip() {
        let raw = settings_bytes(2, Some("ferrox"), Some("abc"));
        assert_eq!(raw, b"client=ferrox\npadding-md5=abc\nv=2");
        let parsed = parse_settings(&raw);
        assert_eq!(parsed.get("v").map(String::as_str), Some("2"));
        assert_eq!(parsed.get("client").map(String::as_str), Some("ferrox"));
        let empty = settings_bytes(2, Some(""), Some("abc"));
        assert_eq!(empty, b"client=\npadding-md5=abc\nv=2");
        let answer = settings_bytes(2, None, None);
        assert_eq!(answer, b"v=2");
    }

    #[test]
    fn padding_scheme_steps_and_handshake_match_the_reference() {
        let padding =
            Padding::new(b"stop=8\n0=30-30\n2=10-20,c,30-30\n3=9-9,500-1000").expect("parses");
        assert_eq!(padding.handshake_padding(), 30);
        let steps: Vec<PaddingSize> = padding.steps(2).collect();
        assert_eq!(steps.len(), 3);
        assert!(matches!(&steps[0], PaddingSize::Bytes(size) if (10..20).contains(size)));
        assert!(matches!(steps[1], PaddingSize::Check));
        assert!(matches!(steps[2], PaddingSize::Bytes(30)));
        assert_eq!(padding.steps(9).count(), 0);
    }

    #[test]
    fn outbound_spellings_parse() {
        let tls =
            r#""streamSettings": {"security": "tls", "tlsSettings": {"allowInsecure": true}}"#;
        let nested = crate::json::parse(&format!(
            r#"{{"outbounds": [{{"protocol": "anytls", "settings": {{"servers": [{{"address": "a.test", "port": 443, "password": "secret", "client_metadata": "meta"}}]}}, {tls}}}]}}"#
        ))
        .expect("parses");
        let parsed = outbound(&nested).expect("builds").expect("anytls");
        assert_eq!(parsed.address, "a.test");
        assert_eq!(parsed.port, 443);
        assert_eq!(parsed.client, "meta");

        let flat = crate::json::parse(&format!(
            r#"{{"outbounds": [{{"protocol": "anytls", "settings": {{"address": "b.test", "port": 8443, "password": "secret"}}, {tls}}}]}}"#
        ))
        .expect("parses");
        let parsed = outbound(&flat).expect("builds").expect("anytls");
        assert_eq!(parsed.address, "b.test");
        assert_eq!(parsed.port, 8443);
        assert_eq!(parsed.client, "");
    }

    #[test]
    fn anytls_uot_server_relays_a_connected_datagram() {
        let echo = UdpSocket::bind("127.0.0.1:0").expect("echo binds");
        echo.set_read_timeout(Some(Duration::from_secs(5)))
            .expect("echo timeout");
        let echo_addr = echo.local_addr().expect("echo addr");
        let echo_thread = thread::spawn(move || {
            let mut buf = [0u8; 32];
            let (n, from) = echo.recv_from(&mut buf).expect("echo receives");
            assert_eq!(&buf[..n], b"uot-anytls-ping");
            echo.send_to(&buf[..n], from).expect("echo replies");
        });

        let written = Arc::new(Mutex::new(Vec::new()));
        let shared = Arc::new(Shared::new(
            Box::new(Sink(Arc::clone(&written))),
            Padding::default_scheme(),
            true,
        ));
        shared.peer_version.store(VERSION, Ordering::Relaxed);
        let stream = test_stream(&shared, 1);
        let mut wire = Vec::new();
        let magic = Destination::Name(crate::uot::UOT_V2.to_owned(), 0);
        encode_address(&magic, &mut wire).expect("encodes magic");
        crate::uot::write_uot_request(&mut wire, true, &Destination::Address(echo_addr))
            .expect("request");
        wire.extend_from_slice(&(15u16).to_be_bytes());
        wire.extend_from_slice(b"uot-anytls-ping");
        stream.state.push(wire, false, &shared.alive);
        let runner = stream.clone();
        let worker = thread::spawn(move || {
            let context = ServerContext {
                freedom: true,
                plan: None,
            };
            serve_stream(runner, &context);
        });

        let deadline = Instant::now() + Duration::from_secs(5);
        let mut relayed = false;
        while Instant::now() < deadline {
            if written
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .windows(15)
                .any(|window| window == b"uot-anytls-ping")
            {
                relayed = true;
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        stream.state.end(Terminal::Eof);
        worker.join().expect("worker");
        echo_thread.join().expect("echo");
        assert!(relayed, "the UoT server frames the echoed datagram");
    }

    #[test]
    fn a_uot_datagram_rides_one_anytls_frame() {
        let written = Arc::new(Mutex::new(Vec::new()));
        let padding = Padding::new(b"stop=0\n").expect("parses");
        let shared = Arc::new(Shared::new(
            Box::new(Sink(Arc::clone(&written))),
            padding,
            false,
        ));
        let mut stream = test_stream(&shared, 1);
        let target = Destination::Address("192.0.2.1:53".parse().expect("addr"));
        crate::uot::write_uot_packet(&mut stream, true, &target, b"hi").expect("writes");
        assert_eq!(
            *written.lock().unwrap(),
            [PSH, 0, 0, 0, 1, 0, 4, 0, 2, b'h', b'i']
        );
    }

    #[test]
    fn vectored_frames_keep_the_window_split() {
        let padding = Padding::new(b"stop=0\n").expect("parses");
        let shared = Arc::new(Shared::new(Box::new(Count::default()), padding, false));
        let stream = test_stream(&shared, 1);
        for total in [
            1,
            MAX_FRAME - 1,
            MAX_FRAME,
            MAX_FRAME + 1,
            2 * MAX_FRAME + 1,
        ] {
            let data: Vec<u8> = (0..total).map(|at| at as u8).collect();
            let cut = total / 3;
            let bufs = [IoSlice::new(&data[..cut]), IoSlice::new(&data[cut..])];
            assert_eq!(
                stream.data_packet_slices(&bufs, total),
                stream.data_packet(&data),
                "vectored framing diverged at {total} bytes"
            );
        }
    }

    #[test]
    fn addresses_survive_split_reads() {
        let destination = Destination::Name("example.com".to_owned(), 443);
        let mut encoded = Vec::new();
        encode_address(&destination, &mut encoded).expect("encodes");
        let mut reader = OneByte {
            bytes: encoded.clone(),
            at: 0,
        };
        assert!(matches!(
            read_address(&mut reader, Instant::now() + OPEN_TIMEOUT),
            Ok(Address::Name(host, 443)) if host == "example.com"
        ));
        encoded.pop();
        let mut reader = OneByte {
            bytes: encoded,
            at: 0,
        };
        let error = read_address(&mut reader, Instant::now() + OPEN_TIMEOUT)
            .err()
            .expect("short address");
        assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn stream_addresses_survive_split_frames() {
        let written = Arc::new(Mutex::new(Vec::new()));
        let shared = Arc::new(Shared::new(
            Box::new(Sink(Arc::clone(&written))),
            Padding::default_scheme(),
            false,
        ));
        let destination = Destination::Name("example.com".to_owned(), 443);
        let mut encoded = Vec::new();
        encode_address(&destination, &mut encoded).expect("encodes");
        let stream = test_stream(&shared, 1);
        for byte in &encoded {
            stream.state.push(vec![*byte], false, &shared.alive);
        }
        assert!(matches!(
            read_address_stream(&stream, Instant::now() + OPEN_TIMEOUT),
            Ok(Address::Name(host, 443)) if host == "example.com"
        ));

        let short = test_stream(&shared, 2);
        encoded.pop();
        short.state.push(encoded, false, &shared.alive);
        short.state.end(Terminal::Eof);
        let error = read_address_stream(&short, Instant::now() + OPEN_TIMEOUT)
            .err()
            .expect("short address");
        assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn a_read_drains_across_queued_frames_and_then_the_end() {
        let written = Arc::new(Mutex::new(Vec::new()));
        let shared = Arc::new(Shared::new(
            Box::new(Sink(written)),
            Padding::default_scheme(),
            false,
        ));
        let stream = test_stream(&shared, 4);
        stream.state.push(vec![0xa; 3], false, &shared.alive);
        stream.state.push(vec![0xb; 2], false, &shared.alive);
        stream.state.end(Terminal::Eof);
        let mut buf = [0u8; 4];
        assert_eq!(
            stream
                .state
                .read(&mut buf, None, &shared.alive)
                .expect("reads"),
            4
        );
        assert_eq!(buf, [0xa, 0xa, 0xa, 0xb]);
        assert_eq!(
            stream
                .state
                .read(&mut buf, None, &shared.alive)
                .expect("reads"),
            1
        );
        assert_eq!(buf[0], 0xb);
        assert_eq!(
            stream
                .state
                .read(&mut buf, None, &shared.alive)
                .expect("ends"),
            0
        );
    }

    #[test]
    fn a_queued_frame_keeps_the_buffer_it_arrived_in() {
        let written = Arc::new(Mutex::new(Vec::new()));
        let shared = Arc::new(Shared::new(
            Box::new(Sink(written)),
            Padding::default_scheme(),
            false,
        ));
        let stream = test_stream(&shared, 6);
        for size in [MAX_FRAME, 4096, 1] {
            let payload = vec![0x5a; size];
            let base = payload.as_ptr();
            let room = payload.capacity();
            stream.state.push(payload, false, &shared.alive);
            let inner = stream
                .state
                .inner
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let queued = inner.queue.back().expect("a queued chunk");
            assert_eq!(queued.as_slice().as_ptr(), base);
            assert_eq!(queued.capacity(), room);
            drop(inner);
            let mut buf = vec![0u8; size];
            assert_eq!(
                stream
                    .state
                    .read(&mut buf, None, &shared.alive)
                    .expect("reads"),
                size
            );
            assert!(buf.iter().all(|byte| *byte == 0x5a));
        }
    }

    #[test]
    fn a_stream_queue_keeps_its_slots_bounded() {
        let written = Arc::new(Mutex::new(Vec::new()));
        let shared = Arc::new(Shared::new(
            Box::new(Sink(written)),
            Padding::default_scheme(),
            false,
        ));
        let stream = test_stream(&shared, 5);
        for _ in 0..4096 {
            stream.state.push(vec![0x7], false, &shared.alive);
        }
        let inner = stream
            .state
            .inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        assert!(inner.queue.len() <= QUEUE_CHUNKS);
        assert_eq!(inner.queued, 4096);
    }

    #[test]
    fn addresses_round_trip() {
        for destination in [
            Destination::Name("example.com".to_owned(), 443),
            Destination::Address("192.0.2.1:80".parse().expect("parses")),
            Destination::Address("[2001:db8::1]:53".parse().expect("parses")),
        ] {
            let mut encoded = Vec::new();
            encode_address(&destination, &mut encoded).expect("encodes");
            let decoded = read_address(&mut encoded.as_slice(), Instant::now() + OPEN_TIMEOUT)
                .expect("decodes");
            match (destination, decoded) {
                (Destination::Name(left, left_port), Address::Name(right, right_port)) => {
                    assert_eq!((left, left_port), (right, right_port));
                }
                (Destination::Address(left), Address::Address(right)) => assert_eq!(left, right),
                _ => panic!("the address family changed"),
            }
        }
    }
    /// The formatter and parser the address read used to run: one `String` per literal destination, then a parse back to the same bytes.
    #[inline(never)]
    fn address_read_fold(bytes: &[u8], rounds: usize) -> usize {
        let mut hits = 0usize;
        for _ in 0..rounds {
            let mut at = 0usize;
            let mut read = |buf: &mut [u8]| -> std::io::Result<()> {
                buf.copy_from_slice(&bytes[at..at + buf.len()]);
                at += buf.len();
                Ok(())
            };
            let mut kind = [0u8; 1];
            read(&mut kind).expect("kind");
            let host = match kind[0] {
                1 => {
                    let mut octets = [0u8; 4];
                    read(&mut octets).expect("v4");
                    std::net::IpAddr::V4(octets.into()).to_string()
                }
                4 => {
                    let mut octets = [0u8; 16];
                    read(&mut octets).expect("v6");
                    std::net::IpAddr::V6(octets.into()).to_string()
                }
                _ => panic!("the sample is a literal address"),
            };
            let mut port = [0u8; 2];
            read(&mut port).expect("port");
            let socket = SocketAddr::new(host.parse().expect("parses"), u16::from_be_bytes(port));
            hits = hits.wrapping_add(usize::from(socket.port()));
        }
        hits
    }

    /// The address read as it stands: the octets go straight into a `SocketAddr`.
    #[inline(never)]
    fn address_read_probe(bytes: &[u8], rounds: usize) -> usize {
        let mut hits = 0usize;
        for _ in 0..rounds {
            let mut at = 0usize;
            let address = read_address_from(|buf| {
                buf.copy_from_slice(&bytes[at..at + buf.len()]);
                at += buf.len();
                Ok(())
            })
            .expect("the sample address reads");
            if let Address::Address(socket) = address {
                hits = hits.wrapping_add(usize::from(socket.port()));
            }
        }
        hits
    }

    #[test]
    fn the_address_read_costs_the_octets_and_nothing_else() {
        let mut v4 = vec![1];
        v4.extend_from_slice(&[192, 0, 2, 1]);
        v4.extend_from_slice(&443u16.to_be_bytes());
        let mut v6 = vec![4];
        v6.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        v6.extend_from_slice(&53u16.to_be_bytes());
        assert_eq!(address_read_probe(&v4, 1), address_read_fold(&v4, 1));
        assert_eq!(address_read_probe(&v6, 1), address_read_fold(&v6, 1));
        let (_, fresh) = ferrox_core::alloc_count::measure(|| address_read_probe(&v4, 1));
        let (_, folded) = ferrox_core::alloc_count::measure(|| address_read_fold(&v4, 1));
        assert_eq!(fresh.allocs, 0, "an IPv4 destination allocates nothing");
        assert!(
            folded.allocs > fresh.allocs,
            "the formatter and parser allocate where the direct read does not"
        );
    }

    #[test]
    fn an_admission_slot_is_released_when_its_worker_exits() {
        let live = Arc::new(AtomicUsize::new(0));
        let first = admit_slot(&live, 1).expect("the first worker fits");
        assert!(
            admit_slot(&live, 1).is_none(),
            "a second worker is refused at the cap"
        );
        drop(first);
        assert!(
            admit_slot(&live, 1).is_some(),
            "a released slot is reusable"
        );
    }

    #[test]
    fn an_anytls_inbound_needs_tls_unless_it_names_none() {
        let absent = crate::json::parse("{}").expect("parses");
        assert!(
            inbound_tls(&absent).is_err(),
            "an omitted security is refused, not plaintext"
        );
        let none = crate::json::parse(r#"{"streamSettings":{"security":"none"}}"#).expect("parses");
        assert!(
            inbound_tls(&none).is_ok_and(|tls| tls.is_none()),
            "none is the explicit plaintext opt-in"
        );
        let tls = crate::json::parse(r#"{"streamSettings":{"security":"tls"}}"#).expect("parses");
        assert!(
            inbound_tls(&tls).is_err(),
            "tls without an identity is refused"
        );
    }
    #[inline(never)]
    fn push_header_old(out: &mut Vec<u8>, command: u8, stream: u32, length: usize) {
        out.push(command);
        out.extend_from_slice(&stream.to_be_bytes());
        out.extend_from_slice(&(length as u16).to_be_bytes());
    }

    #[inline(never)]
    fn frame_header_previous(
        command: u8,
        stream: u32,
        payload: &[u8],
        out: &mut Vec<u8>,
        rounds: usize,
    ) -> usize {
        let mut spent = 0usize;
        for _ in 0..rounds {
            out.clear();
            push_header(out, command, stream, payload.len());
            out.extend_from_slice(payload);
            spent = spent.wrapping_add(std::hint::black_box(out.len()));
        }
        spent
    }

    #[inline(never)]
    fn frame_header_old(
        command: u8,
        stream: u32,
        payload: &[u8],
        out: &mut Vec<u8>,
        rounds: usize,
    ) -> usize {
        let mut spent = 0usize;
        for _ in 0..rounds {
            out.clear();
            push_header_old(out, command, stream, payload.len());
            out.extend_from_slice(payload);
            spent = spent.wrapping_add(std::hint::black_box(out.len()));
        }
        spent
    }

    #[inline(never)]
    fn frame_header_new(
        command: u8,
        stream: u32,
        payload: &[u8],
        out: &mut Vec<u8>,
        rounds: usize,
    ) -> usize {
        let mut spent = 0usize;
        for _ in 0..rounds {
            out.clear();
            push_frame(out, command, stream, payload);
            spent = spent.wrapping_add(std::hint::black_box(out.len()));
        }
        spent
    }

    #[test]
    fn a_frame_header_is_one_write() {
        let payload = [0x5au8; 64];
        let mut old = Vec::new();
        let mut new = Vec::new();
        frame_header_old(PSH, 7, &payload, &mut old, 1);
        frame_header_new(PSH, 7, &payload, &mut new, 1);
        assert_eq!(old, new);
        let previous_spent = frame_header_previous(PSH, 7, &payload, &mut old, 4096);
        let new_spent = frame_header_new(PSH, 7, &payload, &mut new, 4096);
        assert_eq!(previous_spent, new_spent);
        let old_spent = frame_header_old(PSH, 7, &payload, &mut old, 4096);
        assert_eq!(old_spent, new_spent);
    }

    #[inline(never)]
    fn settings_bytes_previous(
        version: u32,
        client: Option<&str>,
        padding_md5: Option<&str>,
        rounds: usize,
    ) -> usize {
        let mut spent = 0usize;
        for _ in 0..rounds {
            let mut out = String::new();
            if let Some(client) = client {
                out.push_str("client=");
                out.push_str(client);
                out.push('\n');
            }
            if let Some(md5) = padding_md5 {
                out.push_str("padding-md5=");
                out.push_str(md5);
                out.push('\n');
            }
            out.push_str("v=");
            out.push_str(&version.to_string());
            spent = spent.wrapping_add(std::hint::black_box(out.len()));
        }
        spent
    }

    #[inline(never)]
    fn settings_bytes_old(
        version: u32,
        client: Option<&str>,
        padding_md5: Option<&str>,
        rounds: usize,
    ) -> usize {
        let mut spent = 0usize;
        for _ in 0..rounds {
            let mut fields = BTreeMap::new();
            fields.insert("v".to_owned(), version.to_string());
            if let Some(client) = client {
                fields.insert("client".to_owned(), client.to_owned());
            }
            if let Some(md5) = padding_md5 {
                fields.insert("padding-md5".to_owned(), md5.to_owned());
            }
            let mut out = String::new();
            for (index, (key, value)) in fields.iter().enumerate() {
                if index > 0 {
                    out.push('\n');
                }
                out.push_str(key);
                out.push('=');
                out.push_str(value);
            }
            spent = spent.wrapping_add(std::hint::black_box(out.len()));
        }
        spent
    }

    #[inline(never)]
    fn settings_bytes_new(
        version: u32,
        client: Option<&str>,
        padding_md5: Option<&str>,
        rounds: usize,
    ) -> usize {
        let mut spent = 0usize;
        for _ in 0..rounds {
            spent = spent.wrapping_add(std::hint::black_box(
                settings_bytes(version, client, padding_md5).len(),
            ));
        }
        spent
    }

    #[test]
    fn the_settings_string_is_built_in_order() {
        for (client, md5) in [
            (Some("ferrox"), Some("abc")),
            (Some(""), Some("abc")),
            (None, None),
            (Some("ferrox"), None),
        ] {
            let old = settings_bytes_old(2, client, md5, 1);
            let new = settings_bytes_new(2, client, md5, 1);
            assert_eq!(old, new);
            assert_eq!(settings_bytes(2, client, md5), {
                let mut fields = BTreeMap::new();
                fields.insert("v".to_owned(), "2".to_owned());
                if let Some(client) = client {
                    fields.insert("client".to_owned(), client.to_owned());
                }
                if let Some(md5) = md5 {
                    fields.insert("padding-md5".to_owned(), md5.to_owned());
                }
                fields
                    .iter()
                    .map(|(key, value)| format!("{key}={value}"))
                    .collect::<Vec<_>>()
                    .join("\n")
                    .into_bytes()
            });
        }
        let previous_spent = settings_bytes_previous(2, Some("ferrox"), Some("abc"), 4096);
        let new_spent = settings_bytes_new(2, Some("ferrox"), Some("abc"), 4096);
        assert_eq!(previous_spent, new_spent);
        let old_spent = settings_bytes_old(2, Some("ferrox"), Some("abc"), 4096);
        assert_eq!(old_spent, new_spent);
    }
}

#[cfg(test)]
mod math_order6_cost {
    use super::canonical_key;

    fn old_key(key: &str) -> bool {
        let Ok(packet) = key.parse::<u32>() else {
            return false;
        };
        packet.to_string() == key
    }

    fn fast_key(key: &str) -> bool {
        canonical_key(key) && key.parse::<u32>().is_ok()
    }

    #[inline(never)]
    fn key_old(key: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total += usize::from(old_key(std::hint::black_box(key)));
        }
        total
    }

    #[inline(never)]
    fn key_fast(key: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total += usize::from(fast_key(std::hint::black_box(key)));
        }
        total
    }

    #[test]
    fn the_padding_key_costs_no_spelling() {
        for key in [
            "0",
            "1",
            "42",
            "4294967295",
            "00",
            "01",
            "+1",
            "-1",
            "",
            " 1",
            "1 ",
            "4294967296",
        ] {
            assert_eq!(fast_key(key), old_key(key), "{key:?}");
        }
        assert_eq!(key_fast("5001000", 64), key_old("5001000", 64));
    }
}

#[cfg(test)]
mod math_order10_frame_cost {
    use super::*;

    fn old_push_frame(out: &mut Vec<u8>, command: u8, stream: u32, payload: &[u8]) {
        let payload = &payload[..payload.len().min(MAX_FRAME)];
        let length = payload.len();
        let head = frame_header(command, stream, length);
        out.reserve(HEADER + length);
        let at = out.len();
        // SAFETY: the reservation leaves room for the header and payload, and both copies stay inside it.
        unsafe {
            let dst = out.as_mut_ptr().add(at);
            std::ptr::copy_nonoverlapping(head.as_ptr(), dst, HEADER);
            std::ptr::copy_nonoverlapping(payload.as_ptr(), dst.add(HEADER), length);
            out.set_len(at + HEADER + length);
        }
    }

    #[inline(never)]
    fn old_probe(payload: &[u8], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let mut out = Vec::with_capacity(HEADER + payload.len());
            old_push_frame(&mut out, PSH, 7, std::hint::black_box(payload));
            total = total.wrapping_add(out.len());
        }
        total
    }

    #[inline(never)]
    fn fast_probe(payload: &[u8], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let mut out = Vec::with_capacity(HEADER + payload.len());
            push_frame(&mut out, PSH, 7, std::hint::black_box(payload));
            total = total.wrapping_add(out.len());
        }
        total
    }

    #[test]
    fn the_frame_header_matches_the_assembled_one() {
        let payload: Vec<u8> = (0..MAX_FRAME + 33).map(|at| (at * 37) as u8).collect();
        for len in [0, 1, 2, 7, 4096, MAX_FRAME, MAX_FRAME + 1] {
            let mut fast = Vec::new();
            let mut old = Vec::new();
            push_frame(&mut fast, PSH, 0x1234_5678, &payload[..len]);
            old_push_frame(&mut old, PSH, 0x1234_5678, &payload[..len]);
            assert_eq!(fast, old, "len {len}");
        }
        assert_eq!(
            fast_probe(&payload[..4096], 64),
            old_probe(&payload[..4096], 64)
        );
    }

    #[test]
    fn the_data_capacity_holds_every_frame() {
        for len in [
            0,
            1,
            MAX_FRAME - 1,
            MAX_FRAME,
            MAX_FRAME + 1,
            2 * MAX_FRAME,
            2 * MAX_FRAME + 1,
            3 * MAX_FRAME + 17,
        ] {
            let data = vec![0x5au8; len];
            let chunks = frame_chunks(&data).count();
            assert_eq!(chunks, len.div_ceil(MAX_FRAME), "len {len}");
            let mut packet = Vec::with_capacity(len + HEADER * chunks);
            let base = packet.as_ptr();
            for chunk in frame_chunks(&data) {
                push_frame(&mut packet, PSH, 7, chunk);
            }
            assert_eq!(packet.as_ptr(), base, "len {len}");
            assert_eq!(packet.len(), len + HEADER * chunks, "len {len}");
        }
    }
}

#[cfg(test)]
mod math_order11_server_frame_cost {
    use super::*;
    use std::io::Cursor;
    use std::sync::atomic::AtomicBool;

    fn wire(frames: &[(u8, u32, usize)]) -> Vec<u8> {
        let mut out = Vec::new();
        for (command, stream, length) in frames {
            out.push(*command);
            out.extend_from_slice(&stream.to_be_bytes());
            out.extend_from_slice(&(*length as u16).to_be_bytes());
            out.extend((0..*length).map(|at| (at * 17) as u8));
        }
        out
    }

    #[inline(never)]
    fn read_probe(data: &[u8], frames: usize, rounds: usize, recycled: bool) -> usize {
        let alive = AtomicBool::new(true);
        let mut total = 0usize;
        for _ in 0..rounds {
            let mut reader = Cursor::new(data);
            for _ in 0..frames {
                let frame = read_frame(&mut reader, &alive, recycled)
                    .expect("frame")
                    .expect("some");
                total = total
                    .wrapping_add(frame.command as usize)
                    .wrapping_add(frame.payload.len());
            }
        }
        total
    }

    #[inline(never)]
    fn fast_probe(data: &[u8], frames: usize, rounds: usize) -> usize {
        read_probe(data, frames, rounds, true)
    }

    #[inline(never)]
    fn old_probe(data: &[u8], frames: usize, rounds: usize) -> usize {
        read_probe(data, frames, rounds, false)
    }

    #[test]
    fn the_server_frame_read_returns_the_pooled_room() {
        let data = wire(&[(PSH, 7, 1), (PSH, 7, 1500), (PSH, 9, 4096)]);
        let alive = AtomicBool::new(true);
        let mut reader = Cursor::new(&data[..]);
        for _ in 0..3 {
            let frame = read_frame(&mut reader, &alive, true)
                .expect("frame")
                .expect("some");
            assert_eq!(frame.command, PSH);
            drop(frame);
        }
        let probe = wire(&[(PSH, 7, 1500)]);
        let ((), counts) = ferrox_core::alloc_count::measure(|| {
            let frame = read_frame(&mut Cursor::new(&probe[..]), &alive, true)
                .expect("frame")
                .expect("some");
            drop(frame);
        });
        assert_eq!(counts.allocs, 0, "the upload read takes the pooled room");
        let mut fast = Cursor::new(&data[..]);
        let mut old = Cursor::new(&data[..]);
        let mut fast_frames = Vec::new();
        let mut old_frames = Vec::new();
        for _ in 0..3 {
            let frame = read_frame(&mut fast, &alive, true)
                .expect("frame")
                .expect("some");
            fast_frames.push((
                frame.command,
                frame.stream,
                frame.payload.as_slice().to_vec(),
            ));
            let frame = read_frame(&mut old, &alive, false)
                .expect("frame")
                .expect("some");
            old_frames.push((
                frame.command,
                frame.stream,
                frame.payload.as_slice().to_vec(),
            ));
        }
        assert_eq!(fast_frames, old_frames);
        assert_eq!(fast_probe(&data, 3, 64), old_probe(&data, 3, 64));
    }
}

#[cfg(test)]
mod math_order13_address_cost {
    use super::*;

    fn read_address_old(
        mut read: impl FnMut(&mut [u8]) -> std::io::Result<()>,
    ) -> std::io::Result<Address> {
        let mut kind = [0u8; 1];
        read(&mut kind)?;
        match kind[0] {
            1 => {
                let mut octets = [0u8; 4];
                read(&mut octets)?;
                let mut port = [0u8; 2];
                read(&mut port)?;
                Ok(Address::Address(SocketAddr::new(
                    std::net::IpAddr::V4(octets.into()),
                    u16::from_be_bytes(port),
                )))
            }
            4 => {
                let mut octets = [0u8; 16];
                read(&mut octets)?;
                let mut port = [0u8; 2];
                read(&mut port)?;
                Ok(Address::Address(SocketAddr::new(
                    std::net::IpAddr::V6(octets.into()),
                    u16::from_be_bytes(port),
                )))
            }
            3 => {
                let mut len = [0u8; 1];
                read(&mut len)?;
                let mut name = vec![0u8; usize::from(len[0])];
                read(&mut name)?;
                let host = String::from_utf8(name)
                    .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidData))?;
                let mut port = [0u8; 2];
                read(&mut port)?;
                Ok(Address::Name(host, u16::from_be_bytes(port)))
            }
            _ => Err(std::io::Error::from(std::io::ErrorKind::InvalidData)),
        }
    }

    fn read_from(wire: &[u8], fast: bool) -> (Address, usize) {
        let mut at = 0;
        let mut calls = 0;
        let read = |buf: &mut [u8]| -> std::io::Result<()> {
            calls += 1;
            let end = at + buf.len();
            buf.copy_from_slice(&wire[at..end]);
            at = end;
            Ok(())
        };
        let address = if fast {
            read_address_from(read)
        } else {
            read_address_old(read)
        }
        .expect("address");
        (address, calls)
    }

    #[inline(never)]
    fn address_fast(wire: &[u8], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(read_from(std::hint::black_box(wire), true).1);
        }
        total
    }

    #[inline(never)]
    fn address_old(wire: &[u8], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(read_from(std::hint::black_box(wire), false).1);
        }
        total
    }

    #[test]
    fn the_address_read_takes_the_same_bytes_in_one_fewer_call() {
        let ipv4 = [1u8, 192, 0, 2, 1, 0x01, 0xbb];
        let mut ipv6 = [0u8; 19];
        ipv6[0] = 4;
        ipv6[1..17].copy_from_slice(&[0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        ipv6[17..].copy_from_slice(&0x01bbu16.to_be_bytes());
        let name = [3u8, 4, b't', b'e', b's', b't', 0x01, 0xbb];
        for wire in [&ipv4[..], &ipv6[..], &name[..]] {
            let (fast, fast_calls) = read_from(wire, true);
            let (old, old_calls) = read_from(wire, false);
            match (fast, old) {
                (Address::Address(left), Address::Address(right)) => assert_eq!(left, right),
                (Address::Name(left, left_port), Address::Name(right, right_port)) => {
                    assert_eq!((left, left_port), (right, right_port));
                }
                _ => panic!("the address family changed"),
            }
            assert_eq!(fast_calls + 1, old_calls, "one fewer read");
        }
        assert_eq!(
            address_fast(&ipv4, 64) + 64,
            address_old(&ipv4, 64),
            "one fewer read per address"
        );
    }
}

#[cfg(test)]
mod math_order19_pending_cost {
    use super::*;
    use crate::proxy::{Accepted, FrameWrite, LaneWrite, Push};

    struct Sink {
        out: Option<Arc<Mutex<Vec<u8>>>>,
    }

    impl Write for Sink {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if let Some(out) = &self.out {
                out.lock().unwrap().extend_from_slice(buf);
            }
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl FrameWrite for Sink {
        fn write_slices(&mut self, parts: &[&[u8]]) -> bool {
            if let Some(out) = &self.out {
                let mut out = out.lock().unwrap();
                for part in parts {
                    out.extend_from_slice(part);
                }
            }
            true
        }

        fn ready_is_partial(&self) -> bool {
            false
        }

        fn offer_slices(&mut self, parts: &[&[u8]]) -> Accepted {
            if let Some(out) = &self.out {
                let mut out = out.lock().unwrap();
                for part in parts {
                    out.extend_from_slice(part);
                }
            }
            Accepted::All
        }
    }

    fn stream_for(shared: &Arc<Shared>) -> AnyTlsStream {
        AnyTlsStream {
            session: Arc::new(Session {
                shared: Arc::clone(shared),
                owner: None,
            }),
            id: 7,
            state: Arc::new(shared.stream_state()),
            fin_sent: Arc::new(AtomicBool::new(false)),
            closed: Arc::new(AtomicBool::new(false)),
            holders: Arc::new(AtomicUsize::new(1)),
            pending: Vec::new(),
            pending_input: 0,
            pending_done: Arc::new(AtomicBool::new(false)),
        }
    }

    fn old_pending_len(shared: &Shared) -> usize {
        shared
            .pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map_or(0, |pending| pending.bytes.len() - pending.at)
    }

    fn old_try_fast_push(stream: &mut AnyTlsStream, data: &[u8]) -> Option<Push> {
        if stream.session.shared.send_padding.load(Ordering::Relaxed) {
            return None;
        }
        let mut guard = stream.session.shared.writer.try_lock().ok()?;
        let writer = guard.as_mut()?;
        {
            let pending = stream
                .session
                .shared
                .pending
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if pending.is_some() || stream.session.shared.send_padding.load(Ordering::Relaxed) {
                return None;
            }
        }
        if !writer.ready_is_partial() && data.len() <= 2 * MAX_FRAME {
            let mut heads = [[0u8; HEADER]; 2];
            let mut chunks: [&[u8]; 2] = [&[]; 2];
            let mut count = 0;
            for chunk in frame_chunks(data) {
                heads[count] = frame_header(PSH, stream.id, chunk.len());
                chunks[count] = chunk;
                count += 1;
            }
            let mut parts: [&[u8]; 4] = [&[]; 4];
            parts[0] = &heads[0];
            parts[1] = chunks[0];
            if count == 2 {
                parts[2] = &heads[1];
                parts[3] = chunks[1];
            }
            match writer.offer_slices(&parts[..2 * count]) {
                Accepted::All => return Some(Push::Took(data.len())),
                Accepted::Full => {}
                Accepted::Lost => return Some(Push::Lost),
            }
        }
        None
    }

    fn old_push(stream: &mut AnyTlsStream, data: &[u8]) -> Push {
        if data.is_empty() {
            return Push::Took(0);
        }
        if !stream.session.shared.alive() {
            return Push::Lost;
        }
        if stream.pending_input > 0 && stream.pending_done.swap(false, Ordering::SeqCst) {
            return Push::Took(std::mem::take(&mut stream.pending_input));
        }
        if stream.pending.is_empty() && stream.pending_input == 0 {
            if old_pending_len(&stream.session.shared) > 0 {
                let (push, _) = stream.flush_pending(false);
                if matches!(push, Push::Lost) {
                    return Push::Lost;
                }
                if old_pending_len(&stream.session.shared) > 0 {
                    return Push::Parked;
                }
            }
            if let Some(push) = old_try_fast_push(stream, data) {
                return push;
            }
            return Push::Lost;
        }
        stream.flush_pending(false).0
    }

    #[inline(never)]
    fn old_probe(stream: &mut AnyTlsStream, data: &[u8], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            match old_push(stream, std::hint::black_box(data)) {
                Push::Took(n) => total = total.wrapping_add(n),
                _ => total = total.wrapping_add(1),
            }
        }
        total
    }

    #[inline(never)]
    fn fast_probe(stream: &mut AnyTlsStream, data: &[u8], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            match LaneWrite::push(stream, std::hint::black_box(data)) {
                Push::Took(n) => total = total.wrapping_add(n),
                _ => total = total.wrapping_add(1),
            }
        }
        total
    }

    fn shared(out: Option<Arc<Mutex<Vec<u8>>>>) -> Arc<Shared> {
        Arc::new(Shared::new(
            Box::new(Sink { out }),
            Padding::new(b"stop=0\n").expect("parses"),
            true,
        ))
    }

    #[test]
    fn a_complete_push_skips_the_pending_lock() {
        let data = vec![0x5au8; 2 * MAX_FRAME];
        let old_out = Arc::new(Mutex::new(Vec::new()));
        let new_out = Arc::new(Mutex::new(Vec::new()));
        let old_shared = shared(Some(Arc::clone(&old_out)));
        let new_shared = shared(Some(Arc::clone(&new_out)));
        let mut old_stream = stream_for(&old_shared);
        let mut new_stream = stream_for(&new_shared);
        assert!(matches!(
            old_push(&mut old_stream, &data),
            Push::Took(n) if n == data.len()
        ));
        assert!(matches!(
            LaneWrite::push(&mut new_stream, &data),
            Push::Took(n) if n == data.len()
        ));
        assert_eq!(
            *old_out.lock().unwrap(),
            *new_out.lock().unwrap(),
            "the pending flag changes no wire byte"
        );

        let old_shared = shared(None);
        let new_shared = shared(None);
        let mut old_stream = stream_for(&old_shared);
        let mut new_stream = stream_for(&new_shared);
        let (old_total, old_counts) =
            ferrox_core::alloc_count::measure(|| old_probe(&mut old_stream, &data, 64));
        let (new_total, new_counts) =
            ferrox_core::alloc_count::measure(|| fast_probe(&mut new_stream, &data, 64));
        assert_eq!(old_total, data.len() * 64);
        assert_eq!(old_total, new_total);
        assert_eq!(old_counts, new_counts, "the fast path allocates no more");
        assert_eq!(new_counts.allocs, 0, "the fast path allocates nothing");
    }

    #[test]
    fn the_pending_flag_tracks_the_queue() {
        let shared = shared(None);
        assert!(!shared.has_pending());
        assert!(!shared.pending_queued());
        shared.queue_pending(vec![1, 2, 3]);
        assert!(shared.has_pending());
        assert!(shared.pending_queued());
        assert_eq!(shared.pending_len(), 3);
        let pending = shared.take_pending().expect("the packet is queued");
        assert_eq!(pending.bytes, vec![1, 2, 3]);
        assert!(!shared.has_pending());
        assert!(!shared.pending_queued());
        assert_eq!(shared.pending_len(), 0);
    }

    #[test]
    fn the_empty_pending_check_does_not_take_the_queue_lock() {
        let shared = shared(None);
        let held = shared
            .pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let probe = Arc::clone(&shared);
        let (tx, rx) = std::sync::mpsc::channel();
        let thread = std::thread::spawn(move || {
            let _ = tx.send((probe.has_pending(), probe.pending_len()));
        });
        let answer = rx.recv_timeout(std::time::Duration::from_secs(2));
        drop(held);
        thread.join().expect("the probe thread finishes");
        assert_eq!(answer, Ok((false, 0)));
    }
}
