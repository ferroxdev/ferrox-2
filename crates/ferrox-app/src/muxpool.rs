//! xray's sender-side mux carrier pool: one underlayer per `MaxConcurrency` flows, a serialized
//! writer under it, and a demux that hands each session's replies to its own flow.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};

use ferrox_core::mux::{self, NewTail};

/// The reference's `MaxConnection`: a carrier is retired after this many sessions and a fresh one
/// dialed for the sessions that follow, while the flows it already carries drain.
pub(crate) const LIFETIME: usize = 1024;

/// Carriers one manager holds at once: past this, a pick refuses instead of dialing another connection.
pub(crate) const MAX_CARRIERS: usize = 64;

/// The reference's worker monitor: a carrier with no sessions whose last pick or close is older
/// than this is retired, so an idle pool does not hold its underlayer open.
const IDLE: Duration = Duration::from_secs(16);

/// The reference's `Dispatch` retries a pick this many times when the last slot fills under it.
const PICKS: usize = 16;

/// One flow's reply queue; a flow that cannot keep up is ended without stalling the demux.
const REPLIES: usize = 64;

/// A carrier's two halves and the close that tears its socket down.
pub(crate) struct Uplink {
    pub(crate) read: Box<dyn Read + Send>,
    pub(crate) write: Box<dyn Write + Send>,
    pub(crate) close: Arc<dyn Fn() + Send + Sync>,
}

/// A reply payload: the default copy path owns a `Vec`; the `mux-zero-copy` feature shares one read
/// window with every reply in it, and keeps a carrier that owns no shared window as `Owned`.
#[cfg(not(feature = "mux-zero-copy"))]
pub(crate) type Payload = Vec<u8>;
#[cfg(feature = "mux-zero-copy")]
pub(crate) enum Payload {
    Owned(Vec<u8>),
    Shared(Slice),
}

#[cfg(not(feature = "mux-zero-copy"))]
pub(crate) fn payload(buf: Vec<u8>) -> Payload {
    buf
}
#[cfg(feature = "mux-zero-copy")]
pub(crate) fn payload(buf: Vec<u8>) -> Payload {
    Payload::Owned(buf)
}

/// What one demuxed frame hands its flow.
pub(crate) struct Msg {
    pub(crate) data: Payload,
    pub(crate) end: bool,
}

/// A reply's payload leaves the demux thread and returns from the downlink worker, so the same
/// window is refilled for the next frame instead of asking the allocator for every one.
/// The largest reply window the pool retains: one demux batch, so a batched reply's buffer
/// returns for the next batch instead of asking the allocator per window.
#[cfg(not(feature = "mux-zero-copy"))]
const MSG_BUF_MAX: usize = READ_ROOM;
/// Retained batch-sized buffers: eight flows of the widest cell, never the 64 small windows'
/// worth of resident bytes the count cap alone would allow at this size.
#[cfg(not(feature = "mux-zero-copy"))]
const MSG_POOL_LARGE_MAX: usize = 8;
#[cfg(not(feature = "mux-zero-copy"))]
const MSG_POOL_MAX: usize = 64;
#[cfg(not(feature = "mux-zero-copy"))]
static MSG_POOL: Mutex<Vec<Vec<u8>>> = Mutex::new(Vec::new());

#[cfg(not(feature = "mux-zero-copy"))]
fn take_msg_buf(len: usize) -> Vec<u8> {
    take_msg_buf_from(&MSG_POOL, len)
}

#[cfg(not(feature = "mux-zero-copy"))]
fn take_msg_buf_from(pool: &Mutex<Vec<Vec<u8>>>, len: usize) -> Vec<u8> {
    if len <= MSG_BUF_MAX
        && let Ok(mut pool) = pool.lock()
        && let Some(mut buf) = pool.pop()
    {
        buf.clear();
        return buf;
    }
    Vec::with_capacity(len)
}

/// Hands a written reply's window back for the next frame; a worker that ended early simply drops it.
#[cfg(not(feature = "mux-zero-copy"))]
pub(crate) fn give_msg_buf(buf: Vec<u8>) {
    give_msg_buf_to(&MSG_POOL, buf);
}

#[cfg(not(feature = "mux-zero-copy"))]
fn give_msg_buf_to(pool: &Mutex<Vec<Vec<u8>>>, mut buf: Vec<u8>) {
    if buf.capacity() == 0 || buf.capacity() > MSG_BUF_MAX {
        return;
    }
    buf.clear();
    if let Ok(mut pool) = pool.lock()
        && pool.len() < MSG_POOL_MAX
        && (buf.capacity() <= mux::CHUNK_MAX
            || pool
                .iter()
                .filter(|held| held.capacity() > mux::CHUNK_MAX)
                .count()
                < MSG_POOL_LARGE_MAX)
    {
        pool.push(buf);
    }
}

/// With `mux-zero-copy` one read window is shared by every reply in it until each writer has
/// drained its range.
#[cfg(feature = "mux-zero-copy")]
struct Arena {
    buf: Vec<u8>,
    init: usize,
}

#[cfg(feature = "mux-zero-copy")]
impl Drop for Arena {
    fn drop(&mut self) {
        give_arena(std::mem::take(&mut self.buf), self.init);
    }
}

/// A demuxed payload as the range one read filled for it.
#[cfg(feature = "mux-zero-copy")]
pub(crate) struct Slice {
    arena: Arc<Arena>,
    range: std::ops::Range<usize>,
}

#[cfg(feature = "mux-zero-copy")]
impl std::ops::Deref for Slice {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.arena.buf[self.range.clone()]
    }
}

#[cfg(feature = "mux-zero-copy")]
impl std::ops::Deref for Payload {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        match self {
            Self::Owned(buf) => &buf[..],
            Self::Shared(slice) => &slice[..],
        }
    }
}

/// The pool keeps the largest live windows, so a read does not ask the allocator once per batch.
#[cfg(feature = "mux-zero-copy")]
const ARENA_POOL_MAX: usize = 8;
#[cfg(feature = "mux-zero-copy")]
static ARENA_POOL: Mutex<Vec<(Vec<u8>, usize)>> = Mutex::new(Vec::new());

#[cfg(feature = "mux-zero-copy")]
fn take_arena() -> (Vec<u8>, usize) {
    take_arena_from(&ARENA_POOL)
}

#[cfg(feature = "mux-zero-copy")]
fn take_arena_from(pool: &Mutex<Vec<(Vec<u8>, usize)>>) -> (Vec<u8>, usize) {
    if let Ok(mut pool) = pool.lock()
        && let Some(item) = pool.pop()
    {
        return item;
    }
    (Vec::with_capacity(READ_ROOM), 0)
}

#[cfg(feature = "mux-zero-copy")]
fn give_arena(buf: Vec<u8>, init: usize) {
    give_arena_to(&ARENA_POOL, buf, init);
}

#[cfg(feature = "mux-zero-copy")]
fn give_arena_to(pool: &Mutex<Vec<(Vec<u8>, usize)>>, mut buf: Vec<u8>, init: usize) {
    let cap = buf.capacity();
    if !(READ_ROOM..=4 * READ_ROOM).contains(&cap) {
        return;
    }
    buf.clear();
    if let Ok(mut pool) = pool.lock()
        && pool.len() < ARENA_POOL_MAX
    {
        pool.push((buf, init.min(cap)));
    }
}

/// A frame decoded from one read, kept until the window that holds it is shared.
#[cfg(feature = "mux-zero-copy")]
struct Pending {
    id: u16,
    status: mux::Status,
    target: Option<SocketAddr>,
    off: usize,
    len: usize,
    has_data: bool,
}

/// One TCP session on a carrier.
pub(crate) struct Flow {
    carrier: Arc<Carrier>,
    id: u16,
    replies: Option<Receiver<Msg>>,
    closed: Arc<std::sync::atomic::AtomicBool>,
    ended: std::sync::atomic::AtomicBool,
    gate: Arc<std::sync::Mutex<()>>,
}

impl Flow {
    /// One bulk `Keep`; the carrier's writer lock keeps concurrent sessions from interleaving and
    /// the whole payload leaves in one vectored write.
    pub(crate) fn send(&self, data: &[u8]) -> bool {
        let _gate = self
            .gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.closed.load(std::sync::atomic::Ordering::Relaxed)
            || self.ended.load(std::sync::atomic::Ordering::Relaxed)
        {
            return false;
        }
        self.carrier.keep(self.id, data)
    }

    /// Hands the reply lane to the downlink worker while this handle keeps the writer.
    pub(crate) fn take_replies(&mut self) -> Option<Receiver<Msg>> {
        self.replies.take()
    }

    pub(crate) fn end_upload(&self) {
        let _gate = self
            .gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.ended.swap(true, std::sync::atomic::Ordering::Relaxed) {
            return;
        }
        self.carrier
            .frame(self.id, mux::Status::End, 0, None, None, &[]);
    }

    fn close_inner(&self) {
        // End is on the wire before the id returns to the table; the writer lock orders every frame.
        self.end_upload();
        self.carrier.release(self.id);
    }

    pub(crate) fn close(self) {
        self.close_inner();
    }
}

impl Drop for Flow {
    fn drop(&mut self) {
        self.close_inner();
    }
}

/// One datagram session; its replies go to the association's own relay socket.
pub(crate) struct UdpFlow {
    carrier: Arc<Carrier>,
    id: u16,
    ended: Arc<std::sync::atomic::AtomicBool>,
    gate: Arc<std::sync::Mutex<()>>,
}

impl UdpFlow {
    pub(crate) fn send(&self, target: &mux::Target<'_>, data: &[u8]) -> bool {
        if data.len() > mux::CHUNK_MAX {
            return false;
        }
        let _gate = self
            .gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.ended.load(std::sync::atomic::Ordering::Relaxed) {
            return false;
        }
        self.carrier.frame(
            self.id,
            mux::Status::Keep,
            mux::DATA,
            Some(*target),
            None,
            data,
        )
    }

    fn close_inner(&self) {
        // Same order as `Flow::close`: the End write returns before the id is released.
        let _gate = self
            .gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !self.ended.swap(true, std::sync::atomic::Ordering::Relaxed) {
            self.carrier
                .frame(self.id, mux::Status::End, 0, None, None, &[]);
        }
        self.carrier.release(self.id);
    }

    pub(crate) fn close(self) {
        self.close_inner();
    }
}

impl Drop for UdpFlow {
    fn drop(&mut self) {
        self.close_inner();
    }
}

pub(crate) type Deliver = Arc<dyn Fn(&[u8], Option<SocketAddr>) + Send + Sync>;

#[derive(Clone)]
enum Sink {
    Tcp(SyncSender<Msg>, Arc<std::sync::atomic::AtomicBool>),
    Udp(
        Deliver,
        Arc<std::sync::atomic::AtomicBool>,
        Arc<std::sync::Mutex<()>>,
    ),
}

/// Frames one bulk `Keep` leaves in a single vectored write: a 64 KiB upload read is eight frames
/// and one syscall where it used to be four writes of four, and no payload byte moves.
const BATCH: usize = 8;

/// The segments one batch hands the kernel: a head and a payload part for each frame.
const BATCH_PARTS: usize = 2 * BATCH;

/// The empty segment a parts list starts from, overwritten by every frame it holds.
const NO_PART: &[u8] = &[];

/// The room the demux gives the kernel per read: one batch of frames, so a 64 KiB burst is one
/// read rather than eight.
const READ_ROOM: usize = BATCH * mux::CHUNK_MAX;

struct Writer {
    out: Box<dyn Write + Send>,
    header: Vec<u8>,
    heads: Vec<u8>,
}

impl Writer {
    fn frame(
        &mut self,
        id: u16,
        status: mux::Status,
        options: u8,
        target: Option<mux::Target<'_>>,
        global_id: Option<[u8; mux::GLOBAL_ID]>,
        data: &[u8],
    ) -> bool {
        let frame = mux::Outgoing {
            id,
            status,
            options,
            target,
            global_id,
        };
        let at = frame.encode_header_into(&mut self.header);
        if options & mux::DATA == 0 {
            self.header.truncate(at);
            return crate::proxy::write_all_parts::<2>(&mut *self.out, &[&self.header[..], &[]])
                .is_ok();
        }
        frame.patch_payload_len(&mut self.header, at, data.len());
        crate::proxy::write_all_parts::<2>(&mut *self.out, &[&self.header[..], data]).is_ok()
    }

    /// A bulk `Keep`: the payload split into frame-sized chunks, every head encoded ahead of the
    /// write so the chunks leave as one vectored call. The heads are eight bytes each; the payload
    /// goes to the kernel from where it was read, never through `heads`.
    fn keep(&mut self, id: u16, data: &[u8]) -> bool {
        let keep = mux::Outgoing::bare(id, mux::Status::Keep, mux::DATA);
        let mut rest = data;
        loop {
            let take = rest.len().min(BATCH * mux::CHUNK_MAX);
            let (batch, tail) = rest.split_at(take);
            if !self.keep_batch(&keep, batch) {
                return false;
            }
            if tail.is_empty() {
                return true;
            }
            rest = tail;
        }
    }

    fn keep_batch(&mut self, keep: &mux::Outgoing<'_>, batch: &[u8]) -> bool {
        self.heads.clear();
        let mut payloads: [&[u8]; BATCH] = [NO_PART; BATCH];
        let mut spans = [(0usize, 0usize); BATCH];
        let mut frames = 0usize;
        let mut rest = batch;
        loop {
            let take = rest.len().min(mux::CHUNK_MAX);
            let (chunk, tail) = rest.split_at(take);
            let at = keep.encode_header_into(&mut self.header);
            keep.patch_payload_len(&mut self.header, at, chunk.len());
            let start = self.heads.len();
            self.heads.extend_from_slice(&self.header);
            spans[frames] = (start, self.heads.len());
            payloads[frames] = chunk;
            frames += 1;
            if tail.is_empty() {
                break;
            }
            rest = tail;
        }
        let mut parts: [&[u8]; BATCH_PARTS] = [NO_PART; BATCH_PARTS];
        for frame in 0..frames {
            let (start, end) = spans[frame];
            parts[2 * frame] = &self.heads[start..end];
            parts[2 * frame + 1] = payloads[frame];
        }
        crate::proxy::write_all_parts::<BATCH_PARTS>(&mut *self.out, &parts[..2 * frames]).is_ok()
    }
}

struct Table {
    ids: mux::Ids,
    sinks: HashMap<u16, Sink>,
    pending: std::collections::HashSet<u16>,
    full: bool,
    last_active: Instant,
}

struct Carrier {
    write: Mutex<Writer>,
    table: Mutex<Table>,
    cap: usize,
    lifetime: usize,
    idle: Duration,
    dead: std::sync::atomic::AtomicBool,
    close: Arc<dyn Fn() + Send + Sync>,
}

impl std::fmt::Debug for Carrier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Carrier")
            .field("cap", &self.cap)
            .field("dead", &self.dead())
            .finish_non_exhaustive()
    }
}

/// The configured lifetime in a carrier's own id space: ids start at one, so the highest is one below the space.
fn lifetime_in_ids(requested: usize) -> usize {
    requested.clamp(1, mux::ID_SPACE - 1)
}

impl Carrier {
    fn new(uplink: Uplink, cap: usize, lifetime: usize, idle: Duration) -> Arc<Self> {
        let carrier = Arc::new(Carrier {
            write: Mutex::new(Writer {
                out: uplink.write,
                header: Vec::with_capacity(64),
                heads: Vec::with_capacity(BATCH * 8),
            }),
            table: Mutex::new(Table {
                ids: mux::Ids::new(0),
                sinks: HashMap::new(),
                pending: std::collections::HashSet::new(),
                full: false,
                last_active: Instant::now(),
            }),
            cap: cap.max(1),
            lifetime: lifetime_in_ids(lifetime),
            idle,
            dead: std::sync::atomic::AtomicBool::new(false),
            close: uplink.close,
        });
        let reader = Arc::clone(&carrier);
        std::thread::spawn(move || reader.demux(uplink.read));
        carrier
    }

    fn dead(&self) -> bool {
        self.dead.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn accepts(&self) -> bool {
        if self.dead() {
            return false;
        }
        let Ok(mut table) = self.table.lock() else {
            return false;
        };
        if table.full || table.ids.live() >= self.cap {
            return false;
        }
        table.last_active = Instant::now();
        true
    }

    fn frame(
        &self,
        id: u16,
        status: mux::Status,
        options: u8,
        target: Option<mux::Target<'_>>,
        global_id: Option<[u8; mux::GLOBAL_ID]>,
        data: &[u8],
    ) -> bool {
        if self.dead() {
            return false;
        }
        let Ok(mut writer) = self.write.lock() else {
            return false;
        };
        if self.dead() {
            return false;
        }
        let written = writer.frame(id, status, options, target, global_id, data);
        let retire = !written && !self.dead.swap(true, std::sync::atomic::Ordering::Relaxed);
        drop(writer);
        if retire {
            self.finish_retire();
        }
        written
    }

    /// The client's bulk path: one head per frame-sized chunk, one vectored write for the batch.
    fn keep(&self, id: u16, data: &[u8]) -> bool {
        if self.dead() {
            return false;
        }
        let Ok(mut writer) = self.write.lock() else {
            return false;
        };
        if self.dead() {
            return false;
        }
        let written = writer.keep(id, data);
        let retire = !written && !self.dead.swap(true, std::sync::atomic::Ordering::Relaxed);
        drop(writer);
        if retire {
            self.finish_retire();
        }
        written
    }

    /// The id is released only after its End frame is written, and `Ids` never reissues one.
    fn release(&self, id: u16) {
        let retire = {
            let Ok(mut table) = self.table.lock() else {
                return;
            };
            let sink = table.sinks.remove(&id).is_some();
            let pending = table.pending.remove(&id);
            if !sink && !pending {
                return;
            }
            table.ids.give_back();
            table.last_active = Instant::now();
            table.full && table.ids.live() == 0
        };
        if retire {
            self.retire();
        }
    }

    fn drop_sink(&self, id: u16) {
        let Ok(mut table) = self.table.lock() else {
            return;
        };
        if table.sinks.remove(&id).is_some() {
            table.pending.insert(id);
        }
    }

    fn begin_idle_retire(&self) -> Option<bool> {
        let table = match self.table.lock() {
            Ok(table) => table,
            Err(poisoned) => poisoned.into_inner(),
        };
        if self.dead() {
            return Some(false);
        }
        if !table.sinks.is_empty()
            || !table.pending.is_empty()
            || table.last_active.elapsed() < self.idle
        {
            return None;
        }
        Some(!self.dead.swap(true, std::sync::atomic::Ordering::Relaxed))
    }

    fn finish_retire(&self) {
        (self.close)();
        let mut table = match self.table.lock() {
            Ok(table) => table,
            Err(poisoned) => poisoned.into_inner(),
        };
        for (_, sink) in table.sinks.drain() {
            if let Sink::Tcp(sender, _) = sink {
                let _ = sender.try_send(Msg {
                    #[cfg(not(feature = "mux-zero-copy"))]
                    data: Vec::new(),
                    #[cfg(feature = "mux-zero-copy")]
                    data: Payload::Owned(Vec::new()),
                    end: true,
                });
            }
        }
    }

    fn retire(&self) {
        if self.dead.swap(true, std::sync::atomic::Ordering::Relaxed) {
            return;
        }
        self.finish_retire();
    }

    /// Sends the batch one demux read accumulated for a flow, if there is anything to send:
    /// consecutive DATA frames of one flow coalesce into one reply instead of a table lock,
    /// a pooled buffer and a channel wakeup per 8 KiB frame.
    #[cfg(not(feature = "mux-zero-copy"))]
    fn flush_batch(
        &self,
        flow: &mut Option<(u16, SyncSender<Msg>, Arc<std::sync::atomic::AtomicBool>)>,
        batch: &mut Vec<u8>,
        end: bool,
    ) {
        let Some((id, sender, closed)) = flow.as_ref() else {
            batch.clear();
            return;
        };
        if batch.is_empty() && !end {
            return;
        }
        let data = std::mem::take(batch);
        *batch = take_msg_buf(0);
        // A full channel is the app not draining yet: park the demux, so the carrier's own window carries the back-pressure instead of a dropped reply ending the download.
        if sender.send(Msg { data, end }).is_err() {
            closed.store(true, std::sync::atomic::Ordering::Relaxed);
            self.drop_sink(*id);
            *flow = None;
        } else if end {
            *flow = None;
        }
    }

    #[cfg(not(feature = "mux-zero-copy"))]
    fn demux(self: Arc<Self>, mut read: Box<dyn Read + Send>) {
        let mut buf: Vec<u8> = Vec::with_capacity(READ_ROOM);
        let mut buf_init = 0usize;
        let mut at = 0;
        let mut batch: Vec<u8> = take_msg_buf(0);
        let mut batch_flow: Option<(u16, SyncSender<Msg>, Arc<std::sync::atomic::AtomicBool>)> =
            None;
        let mut last_sink: Option<(u16, Sink)> = None;
        loop {
            let mut progressed = false;
            loop {
                match mux::decode(&buf[at..], NewTail::Forward) {
                    Err(mux::Error::Short { .. }) => break,
                    Err(_) => {
                        self.flush_batch(&mut batch_flow, &mut batch, false);
                        self.retire();
                        return;
                    }
                    Ok((frame, used)) => {
                        at += used;
                        progressed = true;
                        let hit = matches!(&last_sink, Some((lid, _)) if *lid == frame.id);
                        let sink = if hit {
                            Some(last_sink.as_ref().expect("the cached sink").1.clone())
                        } else {
                            let found = self
                                .table
                                .lock()
                                .ok()
                                .and_then(|table| table.sinks.get(&frame.id).cloned());
                            last_sink = found.as_ref().map(|sink| (frame.id, sink.clone()));
                            found
                        };
                        let Some(sink) = sink else {
                            self.flush_batch(&mut batch_flow, &mut batch, false);
                            continue;
                        };
                        let target = frame.target.as_ref().and_then(sockaddr);
                        match sink {
                            Sink::Tcp(sender, closed) => {
                                if batch_flow
                                    .as_ref()
                                    .is_none_or(|(bid, _, _)| *bid != frame.id)
                                {
                                    self.flush_batch(&mut batch_flow, &mut batch, false);
                                    batch_flow = Some((frame.id, sender, closed));
                                }
                                batch.extend_from_slice(frame.data.unwrap_or(&[]));
                                if frame.status == mux::Status::End {
                                    self.flush_batch(&mut batch_flow, &mut batch, true);
                                    last_sink = None;
                                }
                            }
                            Sink::Udp(deliver, ended, gate) => {
                                self.flush_batch(&mut batch_flow, &mut batch, false);
                                if frame.status == mux::Status::End {
                                    let _gate = gate
                                        .lock()
                                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                                    ended.store(true, std::sync::atomic::Ordering::Relaxed);
                                    self.release(frame.id);
                                    last_sink = None;
                                    continue;
                                }
                                if let Some(data) = frame.data {
                                    deliver(data, target);
                                }
                            }
                        }
                    }
                }
            }
            self.flush_batch(&mut batch_flow, &mut batch, false);
            if progressed {
                if at >= buf.len() {
                    buf.clear();
                } else if at > 0 {
                    buf.drain(..at);
                }
                at = 0;
            }
            // SAFETY: `buf_init` describes `buf`, whose tail this loop owns.
            match unsafe {
                crate::proxy::read_into_tail_room(&mut read, &mut buf, &mut buf_init, READ_ROOM)
            } {
                Ok(0) => {
                    self.flush_batch(&mut batch_flow, &mut batch, false);
                    self.retire();
                    return;
                }
                Ok(_) => {}
                Err(error) if crate::proxy::is_timeout(&error) => {}
                Err(_) => {
                    self.flush_batch(&mut batch_flow, &mut batch, false);
                    self.retire();
                    return;
                }
            }
        }
    }

    #[cfg(feature = "mux-zero-copy")]
    fn demux(self: Arc<Self>, mut read: Box<dyn Read + Send>) {
        let (mut carry, mut carry_init) = take_arena();
        let mut pending: Vec<Pending> = Vec::with_capacity(BATCH);
        loop {
            let mut buf = carry;
            let mut init = carry_init;
            // SAFETY: `init` describes `buf`, whose tail this loop owns.
            match unsafe {
                crate::proxy::read_into_tail_room(&mut read, &mut buf, &mut init, READ_ROOM)
            } {
                Ok(0) => {
                    self.retire();
                    return;
                }
                Ok(_) => {}
                Err(error) if crate::proxy::is_timeout(&error) => {
                    carry = buf;
                    carry_init = init;
                    continue;
                }
                Err(_) => {
                    self.retire();
                    return;
                }
            }
            let origin = buf.as_ptr() as usize;
            let mut at = 0;
            let mut failed = false;
            pending.clear();
            loop {
                match mux::decode(&buf[at..], NewTail::Forward) {
                    Err(mux::Error::Short { .. }) => break,
                    Err(_) => {
                        failed = true;
                        break;
                    }
                    Ok((frame, used)) => {
                        let (off, len) = match frame.data {
                            Some(data) if !data.is_empty() => {
                                (data.as_ptr() as usize - origin, data.len())
                            }
                            _ => (0, 0),
                        };
                        pending.push(Pending {
                            id: frame.id,
                            status: frame.status,
                            target: frame.target.as_ref().and_then(sockaddr),
                            off,
                            len,
                            has_data: frame.data.is_some(),
                        });
                        at += used;
                    }
                }
            }
            if pending.is_empty() {
                if failed {
                    self.retire();
                    return;
                }
                carry = buf;
                carry_init = init;
            } else {
                let (mut next, next_init) = take_arena();
                next.extend_from_slice(&buf[at..]);
                let arena = Arc::new(Arena { buf, init });
                for frame in &pending {
                    self.deliver(&arena, frame);
                }
                if failed {
                    self.retire();
                    return;
                }
                carry = next;
                carry_init = next_init;
            }
        }
    }

    #[cfg(feature = "mux-zero-copy")]
    fn deliver(&self, arena: &Arc<Arena>, frame: &Pending) {
        let sink = self
            .table
            .lock()
            .ok()
            .and_then(|table| table.sinks.get(&frame.id).cloned());
        let Some(sink) = sink else {
            return;
        };
        match sink {
            Sink::Tcp(sender, closed) => {
                let msg = Msg {
                    data: Payload::Shared(Slice {
                        arena: Arc::clone(arena),
                        range: frame.off..frame.off + frame.len,
                    }),
                    end: frame.status == mux::Status::End,
                };
                // A full channel is the app not draining yet: park the demux, so the carrier's own window carries the back-pressure instead of a dropped reply ending the download.
                if sender.send(msg).is_err() {
                    closed.store(true, std::sync::atomic::Ordering::Relaxed);
                    self.drop_sink(frame.id);
                }
            }
            Sink::Udp(deliver, ended, gate) => {
                if frame.status == mux::Status::End {
                    let _gate = gate
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    ended.store(true, std::sync::atomic::Ordering::Relaxed);
                    self.release(frame.id);
                    return;
                }
                if frame.has_data {
                    deliver(&arena.buf[frame.off..frame.off + frame.len], frame.target);
                }
            }
        }
    }
}

/// A frame target as the SOCKS reply header can name it; a name has no address to report.
fn sockaddr(target: &mux::Target<'_>) -> Option<SocketAddr> {
    match target.addr {
        ferrox_core::addr::Addr::V4(octets) => {
            Some(SocketAddr::from((Ipv4Addr::from(octets), target.port)))
        }
        ferrox_core::addr::Addr::V6(octets) => {
            Some(SocketAddr::from((Ipv6Addr::from(octets), target.port)))
        }
        ferrox_core::addr::Addr::Name(_) => None,
    }
}

pub(crate) struct Manager {
    open: Box<dyn Fn() -> Option<Uplink> + Send + Sync>,
    cap: usize,
    lifetime: usize,
    idle: Duration,
    carriers: Mutex<Vec<Arc<Carrier>>>,
    self_weak: OnceLock<Weak<Manager>>,
    monitor: std::sync::atomic::AtomicBool,
}

impl Drop for Manager {
    fn drop(&mut self) {
        let carriers = match self.carriers.get_mut() {
            Ok(carriers) => std::mem::take(carriers),
            Err(poisoned) => std::mem::take(poisoned.into_inner()),
        };
        for carrier in carriers {
            carrier.retire();
        }
    }
}

impl std::fmt::Debug for Manager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Manager")
            .field("cap", &self.cap)
            .field("lifetime", &self.lifetime)
            .field("idle", &self.idle)
            .finish_non_exhaustive()
    }
}

impl Manager {
    pub(crate) fn new(
        cap: usize,
        open: impl Fn() -> Option<Uplink> + Send + Sync + 'static,
    ) -> Arc<Self> {
        Self::with_lifetime(cap, LIFETIME, open)
    }

    pub(crate) fn with_lifetime(
        cap: usize,
        lifetime: usize,
        open: impl Fn() -> Option<Uplink> + Send + Sync + 'static,
    ) -> Arc<Self> {
        Self::with_timing(cap, lifetime, IDLE, open)
    }

    #[cfg(all(test, unix))]
    pub(crate) fn with_idle(
        cap: usize,
        lifetime: usize,
        idle: Duration,
        open: impl Fn() -> Option<Uplink> + Send + Sync + 'static,
    ) -> Arc<Self> {
        Self::with_timing(cap, lifetime, idle, open)
    }

    fn with_timing(
        cap: usize,
        lifetime: usize,
        idle: Duration,
        open: impl Fn() -> Option<Uplink> + Send + Sync + 'static,
    ) -> Arc<Self> {
        let manager = Arc::new(Manager {
            open: Box::new(open),
            cap: cap.max(1),
            lifetime: lifetime.max(1),
            idle: idle.max(Duration::from_millis(1)),
            carriers: Mutex::new(Vec::new()),
            self_weak: OnceLock::new(),
            monitor: std::sync::atomic::AtomicBool::new(false),
        });
        let _ = manager.self_weak.set(Arc::downgrade(&manager));
        manager
    }

    fn ensure_monitor(&self) {
        if self
            .monitor
            .swap(true, std::sync::atomic::Ordering::Relaxed)
        {
            return;
        }
        let Some(weak) = self.self_weak.get().cloned() else {
            self.monitor
                .store(false, std::sync::atomic::Ordering::Relaxed);
            return;
        };
        let idle = self.idle;
        std::thread::spawn(move || {
            loop {
                std::thread::sleep(idle);
                let Some(manager) = weak.upgrade() else {
                    return;
                };
                manager.retire_idle();
            }
        });
    }

    fn retire_idle(&self) {
        let mut retiring = Vec::new();
        {
            let Ok(mut carriers) = self.carriers.lock() else {
                return;
            };
            carriers.retain(|carrier| match carrier.begin_idle_retire() {
                None => true,
                Some(started) => {
                    if started {
                        retiring.push(Arc::clone(carrier));
                    }
                    false
                }
            });
        }
        for carrier in retiring {
            carrier.finish_retire();
        }
    }

    fn pick(&self) -> Option<Arc<Carrier>> {
        {
            let mut carriers = self.carriers.lock().ok()?;
            carriers.retain(|carrier| !carrier.dead());
            for carrier in carriers.iter() {
                if carrier.accepts() {
                    return Some(Arc::clone(carrier));
                }
            }
            if carriers.len() >= MAX_CARRIERS {
                return None;
            }
        }
        // Dial outside the carriers lock: a handshake taken under it stalls every other pick (and every reserve behind it) on this manager for the dial's whole duration.
        let uplink = (self.open)()?;
        let carrier = Carrier::new(uplink, self.cap, self.lifetime, self.idle);
        enum Slot {
            Held(Arc<Carrier>),
            Full,
            Fresh,
        }
        let slot = {
            let mut carriers = self.carriers.lock().ok()?;
            carriers.retain(|held| !held.dead());
            match carriers.iter().find(|held| held.accepts()) {
                Some(held) => Slot::Held(Arc::clone(held)),
                None if carriers.len() >= MAX_CARRIERS => Slot::Full,
                None => {
                    carriers.push(Arc::clone(&carrier));
                    Slot::Fresh
                }
            }
        };
        match slot {
            // Another thread's carrier took the slot while we dialled; retire ours (outside the lock) rather than leaking its demux thread on a read nobody will close.
            Slot::Held(held) => {
                carrier.retire();
                Some(held)
            }
            Slot::Full => {
                carrier.retire();
                None
            }
            Slot::Fresh => {
                self.ensure_monitor();
                Some(carrier)
            }
        }
    }

    fn reserve<T>(&self, mut make: impl FnMut(u16) -> (Sink, T)) -> Option<(Arc<Carrier>, u16, T)> {
        for _ in 0..PICKS {
            let carrier = self.pick()?;
            let mut table = carrier.table.lock().ok()?;
            if carrier.dead() || table.full || table.ids.live() >= carrier.cap {
                continue;
            }
            let Ok(id) = table.ids.take() else {
                table.full = true;
                continue;
            };
            if table.ids.opened() as usize >= carrier.lifetime {
                table.full = true;
            }
            table.last_active = Instant::now();
            let (sink, extra) = make(id);
            table.sinks.insert(id, sink);
            drop(table);
            return Some((carrier, id, extra));
        }
        None
    }

    /// One TCP session, on the first carrier with room or on a fresh one.
    pub(crate) fn dial(&self, target: &mux::Target<'_>) -> Option<Flow> {
        let closed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (carrier, id, replies) = self.reserve(|_| {
            let (send, replies) = sync_channel(REPLIES);
            (Sink::Tcp(send, Arc::clone(&closed)), replies)
        })?;
        if !carrier.frame(id, mux::Status::New, mux::DATA, Some(*target), None, &[]) {
            carrier.release(id);
            return None;
        }
        Some(Flow {
            carrier,
            id,
            replies: Some(replies),
            closed,
            ended: std::sync::atomic::AtomicBool::new(false),
            gate: Arc::new(std::sync::Mutex::new(())),
        })
    }

    /// One datagram session; its `New` frame carries the first payload and the deliver closure
    /// writes every reply back to the association.
    pub(crate) fn udp(
        &self,
        target: &mux::Target<'_>,
        global_id: Option<&[u8; mux::GLOBAL_ID]>,
        payload: &[u8],
        deliver: &Deliver,
    ) -> Option<UdpFlow> {
        if payload.len() > mux::CHUNK_MAX {
            return None;
        }
        let ended = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let gate = Arc::new(std::sync::Mutex::new(()));
        let (carrier, id, ()) = self.reserve(|_| {
            (
                Sink::Udp(Arc::clone(deliver), Arc::clone(&ended), Arc::clone(&gate)),
                (),
            )
        })?;
        if !carrier.frame(
            id,
            mux::Status::New,
            mux::DATA,
            Some(*target),
            global_id.copied(),
            payload,
        ) {
            carrier.release(id);
            return None;
        }
        Some(UdpFlow {
            carrier,
            id,
            ended,
            gate,
        })
    }

    #[cfg(all(test, unix))]
    pub(crate) fn carrier_count(&self) -> usize {
        self.carriers.lock().map_or(0, |carriers| carriers.len())
    }

    /// The staging header's base and capacity, both unchanged by a push/drain cycle only if the
    /// frame encoder reuses its buffer instead of reallocating it.
    #[cfg(all(test, unix))]
    pub(crate) fn staged_identity(&self) -> (usize, usize) {
        self.carriers.lock().map_or((0, 0), |carriers| {
            carriers
                .iter()
                .map(|carrier| {
                    carrier.write.lock().map_or((0, 0), |writer| {
                        (writer.header.as_ptr() as usize, writer.header.capacity())
                    })
                })
                .max()
                .unwrap_or((0, 0))
        })
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::net::UnixStream;
    use std::sync::mpsc::{Sender, channel};

    #[cfg(not(feature = "mux-zero-copy"))]
    #[test]
    fn a_reply_buffer_returns_to_the_pool() {
        let pool = Mutex::new(Vec::new());
        let mut buf = take_msg_buf_from(&pool, 64);
        buf.extend_from_slice(&[7u8; 64]);
        let base = buf.as_ptr() as usize;
        let capacity = buf.capacity();
        give_msg_buf_to(&pool, buf);
        let got = take_msg_buf_from(&pool, 64);
        assert_eq!(got.as_ptr() as usize, base);
        assert_eq!(got.capacity(), capacity);
        assert_eq!(got.len(), 0);
    }

    #[cfg(feature = "mux-zero-copy")]
    #[test]
    fn a_reply_buffer_returns_to_the_pool() {
        let pool = Mutex::new(Vec::new());
        let (mut buf, init) = take_arena_from(&pool);
        buf.extend_from_slice(&[7u8; 64]);
        let base = buf.as_ptr() as usize;
        let capacity = buf.capacity();
        give_arena_to(&pool, buf, init.max(64));
        let (got, _) = take_arena_from(&pool);
        assert_eq!(got.as_ptr() as usize, base);
        assert_eq!(got.capacity(), capacity);
        assert_eq!(got.len(), 0);
    }

    /// A reader that answers one whole buffer, so the demo's window boundary is the test's and not a
    /// socket's: the demux sees both frames in the one read this hands it.
    #[cfg(feature = "mux-zero-copy")]
    struct Wire(Receiver<Vec<u8>>);

    #[cfg(feature = "mux-zero-copy")]
    impl Read for Wire {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let Ok(data) = self.0.recv() else {
                return Ok(0);
            };
            let n = data.len().min(buf.len());
            buf[..n].copy_from_slice(&data[..n]);
            Ok(n)
        }
    }

    /// A read fills one window and every reply it held keeps a range into it, so the payload reaches
    /// the app without the copy a per-frame buffer paid: the two payloads are `first_len` apart, the
    /// exact wire distance between them, and not two separate allocations.
    #[cfg(feature = "mux-zero-copy")]
    #[test]
    fn a_demuxed_batch_hands_one_window_by_pointer() {
        let (tx, rx) = channel();
        let slot: Arc<Mutex<Option<Receiver<Vec<u8>>>>> = Arc::new(Mutex::new(Some(rx)));
        let taken = Arc::clone(&slot);
        let manager = Manager::with_lifetime(2, LIFETIME, move || {
            let rx = taken.lock().ok()?.take()?;
            Some(Uplink {
                read: Box::new(Wire(rx)),
                write: Box::new(std::io::sink()),
                close: Arc::new(|| {}),
            })
        });
        let mut flow = manager.dial(&target()).expect("a flow");
        let id = flow.id;
        let replies = flow.take_replies().expect("the flow's replies");
        let mut wire = Vec::new();
        let mut first_len = 0;
        for at in 0..2u8 {
            let keep = mux::Outgoing::bare(id, mux::Status::Keep, mux::DATA);
            let mut frame = Vec::new();
            let header = keep.encode_header_into(&mut frame);
            keep.patch_payload_len(&mut frame, header, 64);
            frame.extend_from_slice(&[at + 1; 64]);
            if at == 0 {
                first_len = frame.len();
            }
            wire.extend_from_slice(&frame);
        }
        tx.send(wire).expect("the one window");
        let first = replies
            .recv_timeout(Duration::from_secs(5))
            .expect("the first reply never arrived");
        let second = replies
            .recv_timeout(Duration::from_secs(5))
            .expect("the second reply never arrived");
        let first_base = first.data.as_ptr() as usize;
        let second_base = second.data.as_ptr() as usize;
        assert_eq!(&first.data[..], &[1u8; 64]);
        assert_eq!(&second.data[..], &[2u8; 64]);
        assert!(
            second_base > first_base,
            "the second frame follows the first in one window"
        );
        assert_eq!(
            second_base - first_base,
            first_len,
            "both payloads are ranges into the one window the read filled"
        );
    }

    /// A frame decoded before a malformed one is still handed to its flow, then the carrier
    /// retires: the order the old dispatch-then-retire path kept.
    #[test]
    fn a_frame_before_a_malformed_one_is_still_handed_on() {
        let peers: Arc<Mutex<Vec<UnixStream>>> = Arc::new(Mutex::new(Vec::new()));
        let held = Arc::clone(&peers);
        let manager = Manager::with_lifetime(2, LIFETIME, move || {
            let (mine, peer) = UnixStream::pair().ok()?;
            let read = mine.try_clone().ok()?;
            held.lock().ok()?.push(peer);
            Some(Uplink {
                read: Box::new(read),
                write: Box::new(mine),
                close: Arc::new(|| {}),
            })
        });
        let mut flow = manager.dial(&target()).expect("a flow");
        let id = flow.id;
        let replies = flow.take_replies().expect("the flow's replies");
        let keep = mux::Outgoing::bare(id, mux::Status::Keep, mux::DATA);
        let mut wire = Vec::new();
        let header = keep.encode_header_into(&mut wire);
        keep.patch_payload_len(&mut wire, header, 64);
        wire.extend_from_slice(&[7u8; 64]);
        wire.extend_from_slice(&[0x00, 0x01]);
        peers
            .lock()
            .expect("the peer")
            .last_mut()
            .expect("a peer")
            .write_all(&wire)
            .expect("the frame then the malformed head");
        let good = replies
            .recv_timeout(Duration::from_secs(5))
            .expect("the good frame never arrived");
        assert_eq!(&good.data[..], &[7u8; 64]);
        assert!(!good.end, "the good frame is not an end");
        let end = replies
            .recv_timeout(Duration::from_secs(5))
            .expect("the demux never retired");
        assert!(end.end, "the malformed frame retires the carrier");
        assert!(end.data.is_empty(), "an end carries no payload");
    }

    /// Consecutive DATA frames of one flow in one demux read arrive as one reply carrying
    /// both payloads, instead of a channel wakeup and a pooled buffer per frame.
    #[cfg(not(feature = "mux-zero-copy"))]
    #[test]
    fn consecutive_data_frames_arrive_as_one_batched_reply() {
        let peers: Arc<Mutex<Vec<UnixStream>>> = Arc::new(Mutex::new(Vec::new()));
        let held = Arc::clone(&peers);
        let manager = Manager::with_lifetime(2, LIFETIME, move || {
            let (mine, peer) = UnixStream::pair().ok()?;
            let read = mine.try_clone().ok()?;
            held.lock().ok()?.push(peer);
            Some(Uplink {
                read: Box::new(read),
                write: Box::new(mine),
                close: Arc::new(|| {}),
            })
        });
        let mut flow = manager.dial(&target()).expect("a flow");
        let id = flow.id;
        let replies = flow.take_replies().expect("the flow's replies");
        let keep = mux::Outgoing::bare(id, mux::Status::Keep, mux::DATA);
        let mut wire = Vec::new();
        for byte in [1u8, 2] {
            let mut frame = Vec::new();
            let header = keep.encode_header_into(&mut frame);
            keep.patch_payload_len(&mut frame, header, 64);
            frame.extend_from_slice(&[byte; 64]);
            wire.extend_from_slice(&frame);
        }
        peers
            .lock()
            .expect("the peer")
            .last_mut()
            .expect("a peer")
            .write_all(&wire)
            .expect("both frames in one window");
        let reply = replies
            .recv_timeout(Duration::from_secs(5))
            .expect("the batched reply never arrived");
        assert!(!reply.end, "a keep batch is not an end");
        let mut want = vec![1u8; 64];
        want.extend_from_slice(&[2u8; 64]);
        assert_eq!(&reply.data[..], &want[..], "both payloads in one reply");
    }

    fn target() -> mux::Target<'static> {
        mux::Target {
            network: mux::Network::Tcp,
            port: 80,
            addr: ferrox_core::addr::Addr::V4([127, 0, 0, 1]),
        }
    }

    fn datagram() -> mux::Target<'static> {
        mux::Target {
            network: mux::Network::Udp,
            port: 53,
            addr: ferrox_core::addr::Addr::V4([127, 0, 0, 1]),
        }
    }

    /// A manager whose carriers are loopback pairs the test keeps alive, so the demux never sees
    /// an end and the pool's own bookkeeping is what the assertions read.
    fn pooled(cap: usize, lifetime: usize) -> (Arc<Manager>, Arc<Mutex<Vec<UnixStream>>>) {
        pooled_with_idle(cap, lifetime, IDLE)
    }

    fn pooled_with_idle(
        cap: usize,
        lifetime: usize,
        idle: Duration,
    ) -> (Arc<Manager>, Arc<Mutex<Vec<UnixStream>>>) {
        let peers: Arc<Mutex<Vec<UnixStream>>> = Arc::new(Mutex::new(Vec::new()));
        let held = Arc::clone(&peers);
        let manager = Manager::with_idle(cap, lifetime, idle, move || {
            let (mine, peer) = UnixStream::pair().ok()?;
            let read = mine.try_clone().ok()?;
            let close = mine.try_clone().ok()?;
            // The peer only has to stay open and drain, so a full socket buffer never parks a writer.
            let mut sink = peer.try_clone().ok()?;
            std::thread::spawn(move || std::io::copy(&mut sink, &mut std::io::sink()));
            held.lock().ok()?.push(peer);
            Some(Uplink {
                read: Box::new(read),
                write: Box::new(mine),
                close: Arc::new(move || {
                    let _ = close.shutdown(std::net::Shutdown::Both);
                }),
            })
        });
        (manager, peers)
    }

    #[test]
    fn a_pool_runs_a_hundred_and_twenty_eight_flows_on_one_carrier() {
        let (manager, peers) = pooled(128, LIFETIME);
        let mut flows = Vec::new();
        for _ in 0..128 {
            flows.push(manager.dial(&target()).expect("a flow"));
        }
        assert_eq!(manager.carrier_count(), 1, "128 sessions share the carrier");
        flows.push(manager.dial(&target()).expect("a flow past the cap"));
        assert_eq!(manager.carrier_count(), 2, "the cap dials a fresh carrier");
        assert!(peers.lock().is_ok_and(|peers| peers.len() == 2));
    }

    #[test]
    fn a_lifetime_cannot_outrun_the_id_space() {
        assert_eq!(lifetime_in_ids(mux::ID_SPACE), mux::ID_SPACE - 1);
        assert_eq!(lifetime_in_ids(mux::ID_SPACE + 1), mux::ID_SPACE - 1);
        assert_eq!(lifetime_in_ids(3), 3);
    }

    #[test]
    fn a_tcp_flow_refuses_a_send_after_end_upload() {
        let (manager, _peers) = pooled(4, LIFETIME);
        let flow = manager.dial(&target()).expect("a flow");
        flow.end_upload();
        assert!(!flow.send(b"late"), "an ended flow writes no Keep");
    }

    #[test]
    fn a_lifetime_retires_the_carrier_once_its_sessions_are_opened() {
        let (manager, _peers) = pooled(128, 3);
        let _flows: Vec<_> = (0..3)
            .map(|_| manager.dial(&target()).expect("a flow"))
            .collect();
        assert_eq!(manager.carrier_count(), 1);
        manager.dial(&target()).expect("a flow past the lifetime");
        assert_eq!(
            manager.carrier_count(),
            2,
            "the retired carrier takes no more"
        );
    }

    #[test]
    fn an_idle_carrier_retires_after_one_window() {
        assert_eq!(IDLE, Duration::from_secs(16), "the reference's tick");
        let idle = Duration::from_millis(50);
        let (manager, peers) = pooled_with_idle(4, LIFETIME, idle);
        let flow = manager.dial(&target()).expect("a flow");
        std::thread::sleep(idle * 3);
        assert_eq!(manager.carrier_count(), 1, "a live flow keeps its carrier");
        flow.close();
        let deadline = Instant::now() + Duration::from_secs(5);
        while manager.carrier_count() != 0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(manager.carrier_count(), 0, "the idle carrier retired");
        let mut peer = peers
            .lock()
            .expect("the peer list")
            .pop()
            .expect("the retired carrier's peer");
        peer.set_nonblocking(true).expect("a nonblocking peer");
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut byte = [0u8; 64];
        loop {
            match peer.read(&mut byte) {
                Ok(0) => break,
                Ok(_) => {}
                Err(error)
                    if error.kind() == std::io::ErrorKind::WouldBlock
                        && Instant::now() < deadline =>
                {
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(error) => panic!("the peer did not observe EOF: {error}"),
            }
        }
        let _fresh = manager.dial(&target()).expect("a fresh carrier");
        assert_eq!(manager.carrier_count(), 1, "the next flow dials anew");
    }

    #[test]
    fn dropping_the_manager_closes_its_carriers() {
        let closed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = Arc::clone(&closed);
        let manager = Manager::with_timing(4, LIFETIME, IDLE, move || {
            let (mine, peer) = UnixStream::pair().ok()?;
            let read = mine.try_clone().ok()?;
            std::thread::spawn(move || {
                let mut peer = peer;
                let _ = std::io::copy(&mut peer, &mut std::io::sink());
            });
            let flag = Arc::clone(&flag);
            Some(Uplink {
                read: Box::new(read),
                write: Box::new(mine),
                close: Arc::new(move || flag.store(true, std::sync::atomic::Ordering::Relaxed)),
            })
        });
        let _flow = manager.dial(&target()).expect("a flow");
        drop(manager);
        let deadline = Instant::now() + Duration::from_secs(5);
        while !closed.load(std::sync::atomic::Ordering::Relaxed) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            closed.load(std::sync::atomic::Ordering::Relaxed),
            "a dropped manager closes its carriers"
        );
    }

    #[test]
    fn dropping_a_flow_releases_its_session() {
        let idle = Duration::from_millis(50);
        let (manager, _peers) = pooled_with_idle(4, LIFETIME, idle);
        drop(manager.dial(&target()).expect("a flow"));
        let deadline = Instant::now() + Duration::from_secs(5);
        while manager.carrier_count() != 0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(
            manager.carrier_count(),
            0,
            "a dropped flow must not pin its carrier"
        );
    }

    #[test]
    fn dropping_a_datagram_flow_releases_its_session() {
        let idle = Duration::from_millis(50);
        let (manager, _peers) = pooled_with_idle(4, LIFETIME, idle);
        let deliver: Deliver = Arc::new(|_, _| {});
        drop(
            manager
                .udp(&datagram(), None, b"first", &deliver)
                .expect("a session"),
        );
        let deadline = Instant::now() + Duration::from_secs(5);
        while manager.carrier_count() != 0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(
            manager.carrier_count(),
            0,
            "a dropped datagram flow must not pin its carrier"
        );
    }

    #[test]
    fn a_peer_end_frees_a_datagram_session() {
        let peer = Arc::new(Mutex::new(None));
        let held = Arc::clone(&peer);
        let manager = Manager::with_lifetime(1, LIFETIME, move || {
            let (mine, other) = UnixStream::pair().ok()?;
            let read = mine.try_clone().ok()?;
            if let Ok(mut slot) = held.lock() {
                *slot = Some(other);
            }
            Some(Uplink {
                read: Box::new(read),
                write: Box::new(mine),
                close: Arc::new(|| {}),
            })
        });
        let deliver: Deliver = Arc::new(|_, _| {});
        let flow = manager
            .udp(&datagram(), None, b"first", &deliver)
            .expect("a session");
        let mut header = Vec::new();
        let end = mux::Outgoing {
            id: 1,
            status: mux::Status::End,
            options: 0,
            target: None,
            global_id: None,
        };
        let at = end.encode_header_into(&mut header);
        header.truncate(at);
        {
            let mut slot = peer.lock().expect("the peer");
            slot.as_mut()
                .expect("a peer")
                .write_all(&header)
                .expect("the end frame");
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while flow.send(&datagram(), b"later") && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(
            !flow.send(&datagram(), b"later"),
            "the ended flow refuses a send"
        );
        assert!(
            manager.udp(&datagram(), None, b"next", &deliver).is_some(),
            "the id came back"
        );
    }

    #[test]
    fn the_pool_refuses_a_carrier_past_its_bound() {
        let (manager, peers) = pooled(1, LIFETIME);
        let mut flows = Vec::new();
        for _ in 0..MAX_CARRIERS {
            flows.push(
                manager
                    .dial(&target())
                    .expect("a flow within the carrier bound"),
            );
        }
        assert!(
            manager.dial(&target()).is_none(),
            "past the carrier bound no new connection is dialed"
        );
        assert_eq!(
            peers.lock().expect("peers").len(),
            MAX_CARRIERS,
            "exactly the bound of carriers was opened"
        );
    }

    #[test]
    fn an_oversized_datagram_is_refused_before_the_writer_lock() {
        let (manager, _peers) = pooled(4, LIFETIME);
        let deliver: Deliver = Arc::new(|_, _| {});
        let oversized = vec![0u8; mux::CHUNK_MAX + 1];
        assert!(
            manager
                .udp(&datagram(), None, &oversized, &deliver)
                .is_none(),
            "a new session refuses a datagram past the chunk limit"
        );
        let flow = manager
            .udp(&datagram(), None, b"ok", &deliver)
            .expect("a session");
        assert!(
            !flow.send(&datagram(), &oversized),
            "a live session refuses a datagram past the chunk limit"
        );
        assert!(
            flow.send(&datagram(), b"still alive"),
            "the refusal did not retire the carrier"
        );
    }

    struct Recorder(Arc<Mutex<Vec<u8>>>);

    impl Write for Recorder {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0
                .lock()
                .expect("the recorded stream")
                .extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn frames(bytes: &[u8]) -> Vec<(u16, mux::Status)> {
        let mut at = 0;
        let mut out = Vec::new();
        while at < bytes.len() {
            let (frame, used) = mux::decode(&bytes[at..], NewTail::Forward).expect("a frame");
            out.push((frame.id, frame.status));
            at += used;
        }
        out
    }

    #[test]
    fn an_id_is_not_reused_before_its_end_is_written() {
        let seen: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&seen);
        let peers: Arc<Mutex<Vec<UnixStream>>> = Arc::new(Mutex::new(Vec::new()));
        let held = Arc::clone(&peers);
        let manager = Manager::with_lifetime(4, LIFETIME, move || {
            let (mine, peer) = UnixStream::pair().ok()?;
            let read = mine.try_clone().ok()?;
            held.lock().ok()?.push(peer);
            Some(Uplink {
                read: Box::new(read),
                write: Box::new(Recorder(Arc::clone(&sink))),
                close: Arc::new(|| {}),
            })
        });
        let flow = manager.dial(&target()).expect("a flow");
        let id = flow.id;
        let carrier = Arc::clone(&flow.carrier);
        flow.close();
        let after_close = frames(&seen.lock().expect("the recorded stream"));
        assert_eq!(
            after_close.last(),
            Some(&(id, mux::Status::End)),
            "close returns after the End frame is on the wire"
        );
        assert!(carrier.frame(id, mux::Status::Keep, mux::DATA, None, None, b"reused"));
        assert_eq!(
            frames(&seen.lock().expect("the recorded stream")),
            vec![
                (id, mux::Status::New),
                (id, mux::Status::End),
                (id, mux::Status::Keep)
            ],
            "a frame for a reused id never crosses the old session's End"
        );
        assert_eq!(
            peers.lock().map_or(0, |peers| peers.len()),
            1,
            "the carrier's peer stays open so its demux does not retire"
        );
    }

    #[test]
    fn a_udp_close_writes_one_end() {
        let seen: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&seen);
        let manager = Manager::with_idle(4, LIFETIME, IDLE, move || {
            let (mine, _peer) = UnixStream::pair().ok()?;
            let read = mine.try_clone().ok()?;
            Some(Uplink {
                read: Box::new(read),
                write: Box::new(Recorder(Arc::clone(&sink))),
                close: Arc::new(|| {}),
            })
        });
        let deliver: Deliver = Arc::new(|_, _| {});
        let flow = manager
            .udp(&datagram(), None, b"first", &deliver)
            .expect("a session");
        let id = flow.id;
        flow.close();
        let written = frames(&seen.lock().expect("the recorded stream"));
        assert_eq!(written.last(), Some(&(id, mux::Status::End)));
        assert_eq!(
            written
                .iter()
                .filter(|(_, status)| *status == mux::Status::End)
                .count(),
            1,
            "close and drop write one End"
        );
    }

    struct Calls(Arc<Mutex<(Vec<u8>, usize)>>);

    impl Write for Calls {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.write_vectored(&[std::io::IoSlice::new(buf)])
        }

        fn write_vectored(&mut self, bufs: &[std::io::IoSlice<'_>]) -> std::io::Result<usize> {
            let mut seen = self.0.lock().expect("the recorded stream");
            for buf in bufs {
                seen.0.extend_from_slice(buf);
            }
            seen.1 += 1;
            Ok(bufs.iter().map(|buf| buf.len()).sum())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// The gate for `uplink-frames-per-write`: a 64 KiB send leaves as eight frames under one call,
    /// and every payload byte reaches the wire.
    #[test]
    fn a_bulk_uplink_frames_eight_keeps_in_one_write() {
        let seen: Arc<Mutex<(Vec<u8>, usize)>> = Arc::new(Mutex::new((Vec::new(), 0)));
        let sink = Arc::clone(&seen);
        let peers: Arc<Mutex<Vec<UnixStream>>> = Arc::new(Mutex::new(Vec::new()));
        let held = Arc::clone(&peers);
        let manager = Manager::with_lifetime(4, LIFETIME, move || {
            let (mine, peer) = UnixStream::pair().ok()?;
            let read = mine.try_clone().ok()?;
            held.lock().ok()?.push(peer);
            Some(Uplink {
                read: Box::new(read),
                write: Box::new(Calls(Arc::clone(&sink))),
                close: Arc::new(|| {}),
            })
        });
        let flow = manager.dial(&target()).expect("a flow");
        let payload: Vec<u8> = (0..8 * mux::CHUNK_MAX).map(|at| at as u8).collect();
        assert!(flow.send(&payload));
        let (bytes, calls) = {
            let seen = seen.lock().expect("the recorded stream");
            (seen.0.clone(), seen.1)
        };
        assert_eq!(
            calls, 2,
            "the New frame and the eight-frame batch are one call each"
        );
        assert_eq!(
            frames(&bytes)
                .iter()
                .filter(|(_, status)| *status == mux::Status::Keep)
                .count(),
            8,
            "64 KiB leaves as eight 8 KiB keeps",
        );
        let mut at = 0;
        let mut kept = Vec::new();
        while at < bytes.len() {
            let (frame, used) = mux::decode(&bytes[at..], NewTail::Forward).expect("a frame");
            kept.extend_from_slice(frame.data.unwrap_or(&[]));
            at += used;
        }
        assert_eq!(kept, payload, "every payload byte reaches the wire");
        assert_eq!(
            peers.lock().map_or(0, |peers| peers.len()),
            1,
            "the carrier's peer stays open so its demux does not retire"
        );
    }

    struct Room(Arc<Mutex<Sender<usize>>>, UnixStream);

    impl Read for Room {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if let Ok(tx) = self.0.lock() {
                let _ = tx.send(buf.len());
            }
            self.1.read(buf)
        }
    }

    /// The gate for `demux-read-room-bytes`: the demux offers the kernel a whole batch, so a 64 KiB
    /// burst is one read rather than eight.
    #[test]
    fn a_demux_read_asks_for_a_whole_batch_of_frames() {
        let (tx, rx) = channel();
        let room = Arc::new(Mutex::new(tx));
        let opened = Arc::clone(&room);
        let peers: Arc<Mutex<Vec<UnixStream>>> = Arc::new(Mutex::new(Vec::new()));
        let held = Arc::clone(&peers);
        let manager = Manager::with_lifetime(1, LIFETIME, move || {
            let (mine, peer) = UnixStream::pair().ok()?;
            let read = mine.try_clone().ok()?;
            held.lock().ok()?.push(peer);
            Some(Uplink {
                read: Box::new(Room(Arc::clone(&opened), read)),
                write: Box::new(mine),
                close: Arc::new(|| {}),
            })
        });
        let _flow = manager.dial(&target()).expect("a flow");
        let offered = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("the demux read");
        assert_eq!(
            offered,
            64 * 1024,
            "one read asks for a batch of 8 KiB payloads, not a frame"
        );
    }

    #[test]
    fn the_frame_header_holds_its_staging_across_a_push_drain_cycle() {
        let (manager, _peers) = pooled(128, LIFETIME);
        let flow = manager.dial(&target()).expect("a flow");
        assert!(flow.send(b"first"));
        let before = manager.staged_identity();
        assert_ne!(before.0, 0, "a carrier has encoded a frame");
        for _ in 0..2_000 {
            assert!(flow.send(b"payload"));
        }
        assert_eq!(manager.staged_identity(), before, "the header reallocated");
    }

    /// Every reply the carrier reads reaches its flow, in order, even before the app drains a slot:
    /// a full channel parks the demux, where a dropped reply ends an eight-flow download short.
    #[test]
    fn a_full_reply_channel_parks_the_demux_and_keeps_every_reply() {
        let peers: Arc<Mutex<Vec<UnixStream>>> = Arc::new(Mutex::new(Vec::new()));
        let held = Arc::clone(&peers);
        let manager = Manager::with_lifetime(1, LIFETIME, move || {
            let (mine, peer) = UnixStream::pair().ok()?;
            let read = mine.try_clone().ok()?;
            held.lock().ok()?.push(peer);
            Some(Uplink {
                read: Box::new(read),
                write: Box::new(mine),
                close: Arc::new(|| {}),
            })
        });
        let mut flow = manager.dial(&target()).expect("a flow");
        let id = flow.id;
        let replies = flow.take_replies().expect("the flow's replies");
        let over = REPLIES + 16;
        let mut wire = Vec::new();
        for at in 0..over {
            let keep = mux::Outgoing::bare(id, mux::Status::Keep, mux::DATA);
            let mut frame = Vec::new();
            let header = keep.encode_header_into(&mut frame);
            keep.patch_payload_len(&mut frame, header, 1);
            frame.push(at as u8);
            wire.extend_from_slice(&frame);
        }
        peers
            .lock()
            .expect("the peer")
            .last_mut()
            .expect("a peer")
            .write_all(&wire)
            .expect("the reply burst");
        let mut crossed: Vec<u8> = Vec::new();
        while crossed.len() < over {
            let msg = replies
                .recv_timeout(Duration::from_secs(5))
                .unwrap_or_else(|_| panic!("reply never arrived after {crossed:?}"));
            assert!(!msg.end, "a keep is not an end");
            crossed.extend_from_slice(&msg.data);
        }
        assert_eq!(
            crossed,
            (0..over).map(|at| at as u8).collect::<Vec<u8>>(),
            "every reply crossed in order"
        );
    }

    /// A downlink that gives up drops its receiver, and the demux parked on that flow's full channel
    /// resumes for every other flow, where a park with no exit would hold the carrier's whole window.
    #[test]
    fn a_dropped_reply_receiver_unparks_the_demux_for_another_flow() {
        let peers: Arc<Mutex<Vec<UnixStream>>> = Arc::new(Mutex::new(Vec::new()));
        let held = Arc::clone(&peers);
        let manager = Manager::with_lifetime(2, LIFETIME, move || {
            let (mine, peer) = UnixStream::pair().ok()?;
            let read = mine.try_clone().ok()?;
            held.lock().ok()?.push(peer);
            Some(Uplink {
                read: Box::new(read),
                write: Box::new(mine),
                close: Arc::new(|| {}),
            })
        });
        let mut stalled = manager.dial(&target()).expect("a flow");
        let mut other = manager.dial(&target()).expect("a flow");
        let (stalled_id, other_id) = (stalled.id, other.id);
        assert_ne!(stalled_id, other_id);
        let replies = stalled.take_replies().expect("the flow's replies");
        let other_replies = other.take_replies().expect("the flow's replies");
        let mut wire = Vec::new();
        for _ in 0..=REPLIES {
            let keep = mux::Outgoing::bare(stalled_id, mux::Status::Keep, mux::DATA);
            let mut frame = Vec::new();
            let header = keep.encode_header_into(&mut frame);
            keep.patch_payload_len(&mut frame, header, 1);
            frame.push(7);
            wire.extend_from_slice(&frame);
        }
        let keep = mux::Outgoing::bare(other_id, mux::Status::Keep, mux::DATA);
        let mut frame = Vec::new();
        let header = keep.encode_header_into(&mut frame);
        keep.patch_payload_len(&mut frame, header, 1);
        frame.push(9);
        wire.extend_from_slice(&frame);
        peers
            .lock()
            .expect("the peer")
            .last_mut()
            .expect("a peer")
            .write_all(&wire)
            .expect("the reply burst");
        drop(replies);
        let msg = other_replies
            .recv_timeout(Duration::from_secs(5))
            .expect("the other flow's reply never arrived");
        assert_eq!(
            &msg.data[..],
            &[9u8],
            "the demux resumed for the other flow"
        );
    }

    /// A writer that passed the first dead check must not append to a carrier retired while it
    /// waited for the writer lock.
    #[test]
    fn a_carrier_retired_under_the_writer_lock_refuses_a_parked_send() {
        let written = Arc::new(Mutex::new(Vec::new()));
        let (mine, _peer) = UnixStream::pair().expect("a pair");
        let carrier = Carrier::new(
            Uplink {
                read: Box::new(mine),
                write: Box::new(Recorder(Arc::clone(&written))),
                close: Arc::new(|| {}),
            },
            4,
            LIFETIME,
            IDLE,
        );
        let flow = Flow {
            carrier: Arc::clone(&carrier),
            id: 1,
            replies: None,
            closed: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            ended: std::sync::atomic::AtomicBool::new(false),
            gate: Arc::new(Mutex::new(())),
        };
        let held = carrier.write.lock().expect("writer");
        let (sent, got) = channel();
        let sender = std::thread::spawn(move || {
            let _ = sent.send(flow.send(b"late"));
        });
        std::thread::sleep(Duration::from_millis(50));
        carrier
            .dead
            .store(true, std::sync::atomic::Ordering::Relaxed);
        drop(held);
        assert!(
            !got.recv_timeout(Duration::from_secs(2)).expect("the send"),
            "a retired carrier accepted a frame from a parked writer"
        );
        sender.join().expect("the sender");
        assert!(
            written.lock().expect("written").is_empty(),
            "the retired carrier wrote a frame"
        );
    }

    /// Once `end_upload` has written End, a later send is refused before it reaches the writer.
    #[test]
    fn a_send_after_end_upload_writes_nothing() {
        let written = Arc::new(Mutex::new(Vec::new()));
        let (mine, _peer) = UnixStream::pair().expect("a pair");
        let carrier = Carrier::new(
            Uplink {
                read: Box::new(mine),
                write: Box::new(Recorder(Arc::clone(&written))),
                close: Arc::new(|| {}),
            },
            4,
            LIFETIME,
            IDLE,
        );
        let flow = Flow {
            carrier,
            id: 1,
            replies: None,
            closed: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            ended: std::sync::atomic::AtomicBool::new(false),
            gate: Arc::new(Mutex::new(())),
        };
        flow.end_upload();
        let after_end = written.lock().expect("written").clone();
        assert_eq!(frames(&after_end), vec![(1, mux::Status::End)]);
        assert!(!flow.send(b"late"), "a send after End was accepted");
        let bytes = written.lock().expect("written");
        assert_eq!(
            *bytes, after_end,
            "the refused send appended a frame after End"
        );
    }
}
