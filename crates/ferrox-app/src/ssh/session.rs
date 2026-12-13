//! One SSH transport under many `direct-tcpip` channels: the session cache, userauth, the
//! reader thread, and the channel that the relay reads and writes like a socket.

use std::collections::{HashMap, VecDeque};
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::time::{Duration, Instant};

use crate::budgets;
use crate::conn::Connection;
use crate::json::Json;
use crate::proxy::{self, Destination, FrameWait, LaneWrite, Push};

use super::keys::{PrivateKey, authorized_keys};
use super::packet::{
    Algorithms, KexContext, MSG_CHANNEL_CLOSE, MSG_CHANNEL_DATA, MSG_CHANNEL_EOF,
    MSG_CHANNEL_FAILURE, MSG_CHANNEL_OPEN, MSG_CHANNEL_OPEN_CONFIRMATION, MSG_CHANNEL_OPEN_FAILURE,
    MSG_CHANNEL_REQUEST, MSG_CHANNEL_WINDOW_ADJUST, MSG_DEBUG, MSG_DISCONNECT, MSG_EXT_INFO,
    MSG_GLOBAL_REQUEST, MSG_IGNORE, MSG_KEXINIT, MSG_REQUEST_FAILURE, MSG_SERVICE_ACCEPT,
    MSG_SERVICE_REQUEST, MSG_USERAUTH_BANNER, MSG_USERAUTH_FAILURE, MSG_USERAUTH_PK_OK,
    MSG_USERAUTH_REQUEST, MSG_USERAUTH_SUCCESS, Packet, PacketReader, PacketWriter, kex, random,
    read_banner, read_until, truncated_owned,
};
use super::wire::{expand_env, put_str, put_u32, take_str, take_u32};

/// How long an idle session is kept before the next dial replaces it.
const IDLE_SESSION: Duration = Duration::from_secs(60);
/// How long a channel-open waits for the server's confirmation.
const OPEN_BUDGET: Duration = Duration::from_secs(10);
/// The window this side grants the server per channel: two megabytes, adjusted at half.
const LOCAL_WINDOW: u32 = 2 * 1024 * 1024;
/// The largest payload the server may send in one `CHANNEL_DATA`.
const LOCAL_MAX_PACKET: u32 = 128 * 1024;
/// The largest `CHANNEL_DATA` payload this side sends in one packet.
const MAX_SEND: usize = 32 * 1024;
/// How many received buffers the reader reuses instead of allocating a fresh one per packet:
/// the local window is at most sixteen 128 KiB records, so the pool can hold a whole window.
const RECYCLE_BUFFERS: usize = 16;

pub(crate) struct SshOut {
    config: Arc<SshConfig>,
    session: Mutex<Option<Arc<Session>>>,
    connecting: Mutex<()>,
}

impl std::fmt::Debug for SshOut {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SshOut")
            .field("address", &self.config.address)
            .field("port", &self.config.port)
            .field("user", &self.config.user)
            .finish_non_exhaustive()
    }
}

struct SshConfig {
    address: String,
    port: u16,
    user: String,
    methods: Vec<AuthMethod>,
    algorithms: Algorithms,
    pins: Vec<Vec<u8>>,
    client_version: Vec<u8>,
}

enum AuthMethod {
    Password(Vec<u8>),
    Key(PrivateKey),
}

impl SshOut {
    pub(crate) fn edge(&self) -> Option<SocketAddr> {
        proxy::resolve_outbound(&self.config.address, self.config.port)
    }

    pub(crate) fn dial(self: &Arc<Self>, client: &Connection, target: &Destination) {
        let Some(channel) = self.open(target) else {
            return;
        };
        proxy::relay_ssh_stream(client, channel, None);
    }

    fn open(self: &Arc<Self>, target: &Destination) -> Option<SshChannel> {
        for _ in 0..2 {
            let session = self.session()?;
            match session.open(target) {
                Ok(channel) => return Some(channel),
                Err(_) if session.alive() => return None,
                Err(_) => session.close(),
            }
        }
        None
    }

    fn session(self: &Arc<Self>) -> Option<Arc<Session>> {
        let _gate = self.connecting.lock().ok()?;
        {
            let mut slot = self.session.lock().ok()?;
            if let Some(existing) = slot.as_ref() {
                if existing.alive() && !existing.idle_expired() {
                    return Some(Arc::clone(existing));
                }
                if let Some(stale) = slot.take() {
                    stale.close();
                }
            }
        }
        let session = self.connect()?;
        *self.session.lock().ok()? = Some(Arc::clone(&session));
        Some(session)
    }

    fn connect(self: &Arc<Self>) -> Option<Arc<Session>> {
        Session::connect(&self.config)
    }
}

struct Session {
    transport: Arc<Transport>,
    next_id: AtomicU32,
    active: AtomicUsize,
    last_used: Mutex<Instant>,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.transport.shutdown();
    }
}

impl Session {
    fn connect(config: &Arc<SshConfig>) -> Option<Arc<Self>> {
        let server = proxy::resolve_outbound(&config.address, config.port)?;
        let raw = proxy::dial_or_report(&server)?;
        let reader_io = raw.try_clone().ok()?;
        let writer_io = raw.try_clone().ok()?;
        let budget = budgets::handshake();
        let _ = raw.set_read_timeout(Some(budget));
        let _ = raw.set_write_timeout(Some(budget));
        let mut writer = PacketWriter::new(writer_io);
        let recycle = Arc::new(Mutex::new(Vec::new()));
        let mut reader = PacketReader::new(reader_io, Arc::clone(&recycle));
        writer.send_identification(&config.client_version).ok()?;
        let server_version = read_banner(&mut reader).ok()?;
        let context = KexContext {
            algorithms: &config.algorithms,
            client_version: &config.client_version,
            server_version: &server_version,
            pins: &config.pins,
            session_id: None,
            server_init: None,
        };
        let session_id = kex(&mut writer, &mut reader, &context).ok()?;
        service(&mut writer, &mut reader).ok()?;
        authenticate(&mut writer, &mut reader, config, &session_id).ok()?;
        let _ = raw.set_read_timeout(None);
        let _ = raw.set_write_timeout(Some(budgets::relay_stall()));
        let transport = Arc::new(Transport {
            writer: Mutex::new(writer),
            io: raw,
            alive: AtomicBool::new(true),
            channels: Mutex::new(HashMap::new()),
            recycle,
        });
        let session = Arc::new(Self {
            transport: Arc::clone(&transport),
            next_id: AtomicU32::new(0),
            active: AtomicUsize::new(0),
            last_used: Mutex::new(Instant::now()),
        });
        let read_config = Arc::clone(config);
        std::thread::Builder::new()
            .name("ferrox-ssh".to_owned())
            .spawn(move || {
                read_loop(
                    &transport,
                    reader,
                    &read_config,
                    &server_version,
                    session_id,
                );
            })
            .ok()?;
        Some(session)
    }

    fn alive(&self) -> bool {
        self.transport.alive.load(Ordering::Acquire)
    }

    fn idle_expired(&self) -> bool {
        self.active.load(Ordering::Relaxed) == 0
            && self
                .last_used
                .lock()
                .is_ok_and(|last| last.elapsed() >= IDLE_SESSION)
    }

    fn close(&self) {
        self.transport.shutdown();
    }

    fn touch(&self) {
        if let Ok(mut last) = self.last_used.lock() {
            *last = Instant::now();
        }
    }

    fn channel_closed(&self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
        self.touch();
    }

    fn open(self: &Arc<Self>, target: &Destination) -> io::Result<SshChannel> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let state = Arc::new(ChannelState::new(Arc::downgrade(&self.transport), id));
        self.transport
            .channels
            .lock()
            .map_err(poison)?
            .insert(id, Arc::clone(&state));
        self.active.fetch_add(1, Ordering::Relaxed);
        let (host, port) = target_parts(target);
        let mut request = vec![MSG_CHANNEL_OPEN];
        put_str(&mut request, b"direct-tcpip");
        put_u32(&mut request, id);
        put_u32(&mut request, LOCAL_WINDOW);
        put_u32(&mut request, LOCAL_MAX_PACKET);
        put_str(&mut request, host.as_bytes());
        put_u32(&mut request, u32::from(port));
        put_str(&mut request, b"0.0.0.0");
        put_u32(&mut request, 0);
        if self.transport.send(&request).is_err() {
            self.transport.remove_channel(id);
            self.active.fetch_sub(1, Ordering::Relaxed);
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "the ssh session is closed",
            ));
        }
        if let Err(error) = state.wait_open() {
            self.transport.remove_channel(id);
            self.active.fetch_sub(1, Ordering::Relaxed);
            return Err(error);
        }
        self.touch();
        Ok(SshChannel {
            session: Arc::clone(self),
            state,
            holders: Arc::new(AtomicUsize::new(1)),
        })
    }
}

/// Return a received buffer to the reader's pool unless it already holds a whole window.
fn recycle_into(pool: &Mutex<Vec<Vec<u8>>>, buffer: Vec<u8>) {
    if let Ok(mut pool) = pool.lock()
        && pool.len() < RECYCLE_BUFFERS
    {
        pool.push(buffer);
    }
}

struct Transport {
    writer: Mutex<PacketWriter>,
    io: Connection,
    alive: AtomicBool,
    channels: Mutex<HashMap<u32, Arc<ChannelState>>>,
    recycle: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl Transport {
    fn recycle_buffer(&self, buffer: Vec<u8>) {
        recycle_into(&self.recycle, buffer);
    }

    fn send(&self, payload: &[u8]) -> io::Result<()> {
        let result = match self.writer.lock() {
            Ok(mut writer) => writer.send(payload),
            Err(_) => return Err(io::Error::other("the ssh writer is poisoned")),
        };
        if result.is_err() {
            self.shutdown();
        }
        result
    }

    fn channel_data(&self, remote: u32, data: &[u8]) -> io::Result<()> {
        let result = match self.writer.lock() {
            Ok(mut writer) => writer.send_channel_data(remote, data),
            Err(_) => return Err(io::Error::other("the ssh writer is poisoned")),
        };
        if result.is_err() {
            self.shutdown();
        }
        result
    }

    fn window_adjust(&self, remote: u32, amount: u32) {
        let mut payload = vec![MSG_CHANNEL_WINDOW_ADJUST];
        put_u32(&mut payload, remote);
        put_u32(&mut payload, amount);
        let _ = self.send(&payload);
    }

    fn channel_eof(&self, remote: u32) {
        let mut payload = vec![MSG_CHANNEL_EOF];
        put_u32(&mut payload, remote);
        let _ = self.send(&payload);
    }

    fn channel_close(&self, remote: u32) {
        let mut payload = vec![MSG_CHANNEL_CLOSE];
        put_u32(&mut payload, remote);
        let _ = self.send(&payload);
    }

    fn channel_failure(&self, remote: u32) {
        let mut payload = vec![MSG_CHANNEL_FAILURE];
        put_u32(&mut payload, remote);
        let _ = self.send(&payload);
    }

    fn request_failure(&self) {
        let _ = self.send(&[MSG_REQUEST_FAILURE]);
    }

    fn remove_channel(&self, id: u32) {
        if let Ok(mut channels) = self.channels.lock() {
            channels.remove(&id);
        }
    }

    fn shutdown(&self) {
        let was_alive = self.alive.swap(false, Ordering::AcqRel);
        if was_alive {
            let _ = self.io.shutdown(Shutdown::Both);
        }
        let states: Vec<Arc<ChannelState>> = match self.channels.lock() {
            Ok(channels) => channels.values().cloned().collect(),
            Err(_) => return,
        };
        for state in states {
            if let Ok(mut inner) = state.inner.lock() {
                inner.eof = true;
                inner.closed = true;
            }
            state.ready.notify_all();
        }
    }
}

struct ChannelState {
    transport: Weak<Transport>,
    id: u32,
    inner: Mutex<ChannelInner>,
    ready: Condvar,
    armed: AtomicBool,
}

#[allow(clippy::struct_excessive_bools)]
struct ChannelInner {
    opened: bool,
    failed: Option<String>,
    remote_id: u32,
    remote_window: u32,
    remote_max_packet: u32,
    window_in: u32,
    data: VecDeque<Chunk>,
    consumed: u32,
    eof: bool,
    closed: bool,
    eof_sent: bool,
    close_sent: bool,
}

/// One received `CHANNEL_DATA` payload kept in the reader's own buffer, not copied out.
struct Chunk {
    buffer: Vec<u8>,
    start: usize,
    end: usize,
}

/// A whole queued `CHANNEL_DATA` payload the download lane adopts: the payload keeps the reader's
/// packet allocation, and that allocation returns to the session's pool once the client takes it.
pub(crate) struct SshFrame {
    buffer: Vec<u8>,
    start: usize,
    end: usize,
    recycle: Option<Arc<Mutex<Vec<Vec<u8>>>>>,
}

impl SshFrame {
    fn new(chunk: Chunk, recycle: Option<Arc<Mutex<Vec<Vec<u8>>>>>) -> Self {
        Self {
            buffer: chunk.buffer,
            start: chunk.start,
            end: chunk.end,
            recycle,
        }
    }

    fn payload(&self) -> &[u8] {
        &self.buffer[self.start..self.end]
    }
}

impl crate::proxy::Adopted for SshFrame {
    fn bytes(&self) -> &[u8] {
        self.payload()
    }
}

impl Drop for SshFrame {
    fn drop(&mut self) {
        let Some(recycle) = self.recycle.take() else {
            return;
        };
        recycle_into(&recycle, std::mem::take(&mut self.buffer));
    }
}

/// Charge bytes handed to the flow and return the window adjust they earn, if half is spent.
fn charge(inner: &mut ChannelInner, bytes: u32) -> Option<(u32, u32)> {
    inner.consumed = inner.consumed.saturating_add(bytes);
    if inner.consumed < LOCAL_WINDOW / 2 {
        return None;
    }
    let amount = inner.consumed;
    inner.consumed = 0;
    inner.window_in = inner.window_in.saturating_add(amount);
    Some((inner.remote_id, amount))
}

/// Pops the front queued record under the channel lock and charges the window, leaving the caller
/// to send the adjustment after the lock is released.
fn pop_locked(inner: &mut ChannelInner) -> Option<(Chunk, Option<(u32, u32)>, bool)> {
    let front = inner.data.front()?;
    let length = u32::try_from(front.end - front.start).ok()?;
    let chunk = inner.data.pop_front()?;
    let adjustment = charge(inner, length);
    Some((chunk, adjustment, inner.opened))
}

impl ChannelState {
    fn new(transport: Weak<Transport>, id: u32) -> Self {
        Self {
            transport,
            id,
            inner: Mutex::new(ChannelInner {
                opened: false,
                failed: None,
                remote_id: 0,
                remote_window: 0,
                remote_max_packet: 0,
                window_in: LOCAL_WINDOW,
                data: VecDeque::new(),
                consumed: 0,
                eof: false,
                closed: false,
                eof_sent: false,
                close_sent: false,
            }),
            ready: Condvar::new(),
            armed: AtomicBool::new(false),
        }
    }

    fn wait_open(&self) -> io::Result<()> {
        let deadline = Instant::now() + OPEN_BUDGET;
        let mut inner = self.inner.lock().map_err(poison)?;
        loop {
            if inner.opened {
                return Ok(());
            }
            if let Some(failure) = inner.failed.take() {
                return Err(io::Error::new(io::ErrorKind::ConnectionRefused, failure));
            }
            if inner.closed {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "the ssh session closed before the channel opened",
                ));
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "the ssh channel open timed out",
                ));
            }
            let (next, _) = self.ready.wait_timeout(inner, left).map_err(poison)?;
            inner = next;
        }
    }

    /// Blocks up to `turn` for a queued record so a drained lane adopts the next one instead of
    /// copying it through a read; the window is charged exactly as `take_frame` charges it.
    fn wait_frame(&self, turn: Duration) -> FrameWait<SshFrame> {
        let transport = self.transport.upgrade();
        loop {
            let (chunk, adjustment, opened) = {
                let mut inner = match self.inner.lock() {
                    Ok(inner) => inner,
                    Err(_) => return FrameWait::Lost,
                };
                match pop_locked(&mut inner) {
                    Some(popped) => popped,
                    None if inner.eof || inner.closed => return FrameWait::Eof,
                    None => {
                        let (next, wait) = match self.ready.wait_timeout(inner, turn) {
                            Ok((next, wait)) => (next, wait),
                            Err(_) => return FrameWait::Lost,
                        };
                        drop(next);
                        if wait.timed_out() {
                            return FrameWait::Idle;
                        }
                        continue;
                    }
                }
            };
            if opened
                && let Some((remote, amount)) = adjustment
                && let Some(transport) = &transport
            {
                transport.window_adjust(remote, amount);
            }
            let recycle = transport.map(|transport| Arc::clone(&transport.recycle));
            return FrameWait::Frame(SshFrame::new(chunk, recycle));
        }
    }
}

pub(crate) struct SshChannel {
    session: Arc<Session>,
    state: Arc<ChannelState>,
    holders: Arc<AtomicUsize>,
}

impl Clone for SshChannel {
    fn clone(&self) -> Self {
        self.holders.fetch_add(1, Ordering::Relaxed);
        Self {
            session: Arc::clone(&self.session),
            state: Arc::clone(&self.state),
            holders: Arc::clone(&self.holders),
        }
    }
}

impl Read for SshChannel {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let armed = self.state.armed.load(Ordering::Relaxed);
        let transport = self.state.transport.upgrade();
        loop {
            let mut inner = self.state.inner.lock().map_err(poison)?;
            let mut take = 0;
            while take < buf.len() {
                let moved = {
                    let Some(front) = inner.data.front_mut() else {
                        break;
                    };
                    let len = front.end - front.start;
                    let n = len.min(buf.len() - take);
                    buf[take..take + n]
                        .copy_from_slice(&front.buffer[front.start..front.start + n]);
                    front.start += n;
                    (n, len, front.start == front.end)
                };
                take += moved.0;
                if moved.2
                    && let Some(chunk) = inner.data.pop_front()
                    && let Some(transport) = &transport
                {
                    // The reader drops the pool lock before taking the channel.
                    transport.recycle_buffer(chunk.buffer);
                }
                if moved.0 < moved.1 || take == buf.len() {
                    break;
                }
            }
            if take > 0 {
                let adjustment = charge(&mut inner, take as u32);
                let opened = inner.opened;
                drop(inner);
                if opened
                    && let Some((remote, amount)) = adjustment
                    && let Some(transport) = &transport
                {
                    transport.window_adjust(remote, amount);
                }
                return Ok(take);
            }
            if inner.eof || inner.closed {
                return Ok(0);
            }
            if armed {
                let (next, wait) = self
                    .state
                    .ready
                    .wait_timeout(inner, budgets::RELAY_POLL)
                    .map_err(poison)?;
                drop(next);
                if wait.timed_out() {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "the ssh channel read timed out",
                    ));
                }
            } else {
                drop(self.state.ready.wait(inner).map_err(poison)?);
            }
        }
    }
}

impl Write for SshChannel {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        match self.push(buf) {
            Push::Took(take) => Ok(take),
            Push::Parked => Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "the ssh channel window is full",
            )),
            Push::Lost => Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "the ssh channel is closed",
            )),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl LaneWrite for SshChannel {
    fn push(&mut self, data: &[u8]) -> Push {
        if data.is_empty() {
            return Push::Took(0);
        }
        let Some(transport) = self.state.transport.upgrade() else {
            return Push::Lost;
        };
        let (remote, take) = {
            let Ok(mut inner) = self.state.inner.lock() else {
                return Push::Lost;
            };
            if inner.closed || inner.failed.is_some() || inner.eof_sent {
                return Push::Lost;
            }
            let take = data
                .len()
                .min(inner.remote_window as usize)
                .min(inner.remote_max_packet as usize)
                .min(MAX_SEND);
            if take == 0 || !inner.opened {
                return Push::Parked;
            }
            inner.remote_window -= u32::try_from(take).unwrap_or(0);
            (inner.remote_id, take)
        };
        match transport.channel_data(remote, &data[..take]) {
            Ok(()) => Push::Took(take),
            Err(_) => Push::Lost,
        }
    }

    fn wait_room(&mut self, turn: Duration) {
        let Ok(inner) = self.state.inner.lock() else {
            return;
        };
        if inner.remote_window > 0 || inner.closed || inner.failed.is_some() {
            return;
        }
        drop(
            self.state
                .ready
                .wait_timeout(inner, turn)
                .map(|(inner, _)| inner),
        );
    }
}

impl proxy::Duplicate for SshChannel {
    fn duplicate(&self) -> Option<Self> {
        Some(self.clone())
    }

    fn arm_read(&self) {
        self.state.armed.store(true, Ordering::Relaxed);
    }
}

impl proxy::HalfShut for SshChannel {
    fn spill(&self) {
        let Ok(mut inner) = self.state.inner.lock() else {
            return;
        };
        if inner.eof_sent || inner.closed {
            return;
        }
        inner.eof_sent = true;
        let remote = inner.remote_id;
        let opened = inner.opened;
        drop(inner);
        if opened && let Some(transport) = self.state.transport.upgrade() {
            transport.channel_eof(remote);
        }
    }
}

impl SshChannel {
    /// Hand the download lane a whole queued record, keeping the reader's allocation and charging
    /// the window as a read would; `None` leaves the lane to wait on `Read`.
    pub(crate) fn take_frame(&self) -> Option<SshFrame> {
        let transport = self.state.transport.upgrade();
        let (chunk, adjustment, opened) = {
            let mut inner = self.state.inner.lock().ok()?;
            pop_locked(&mut inner)?
        };
        if opened
            && let Some((remote, amount)) = adjustment
            && let Some(transport) = &transport
        {
            transport.window_adjust(remote, amount);
        }
        let recycle = transport.map(|transport| Arc::clone(&transport.recycle));
        Some(SshFrame::new(chunk, recycle))
    }

    /// Blocks up to `turn` for the next queued record so the download lane adopts it instead of
    /// copying it through a read.
    pub(crate) fn wait_frame(&self, turn: Duration) -> FrameWait<SshFrame> {
        self.state.wait_frame(turn)
    }
}

impl Drop for SshChannel {
    fn drop(&mut self) {
        if self.holders.fetch_sub(1, Ordering::AcqRel) != 1 {
            return;
        }
        let (remote, send) = {
            let Ok(mut inner) = self.state.inner.lock() else {
                self.session.channel_closed();
                return;
            };
            let send = inner.opened && !inner.close_sent && !inner.closed;
            inner.close_sent = true;
            inner.eof = true;
            inner.closed = true;
            let remote = inner.remote_id;
            (remote, send)
        };
        self.state.ready.notify_all();
        if let Some(transport) = self.state.transport.upgrade() {
            if send {
                transport.channel_close(remote);
            }
            transport.remove_channel(self.state.id);
        }
        self.session.channel_closed();
    }
}

fn read_loop(
    transport: &Transport,
    mut reader: PacketReader,
    config: &SshConfig,
    server_version: &[u8],
    session_id: [u8; 32],
) {
    while let Ok(packet) = reader.recv() {
        if packet.kind() == Some(MSG_KEXINIT) {
            let raw = packet.raw().to_vec();
            reader.recycle(packet.into_buffer());
            let context = KexContext {
                algorithms: &config.algorithms,
                client_version: &config.client_version,
                server_version,
                pins: &config.pins,
                session_id: Some(session_id),
                server_init: Some(&raw),
            };
            let result = match transport.writer.lock() {
                Ok(mut writer) => kex(&mut writer, &mut reader, &context),
                Err(_) => break,
            };
            if result.is_err() {
                break;
            }
            continue;
        }
        let (keep, leftover) = if packet.kind() == Some(MSG_CHANNEL_DATA) {
            queue_channel_data(transport, packet)
        } else {
            let keep = dispatch(transport, &packet);
            (keep, Some(packet.into_buffer()))
        };
        if let Some(buffer) = leftover {
            reader.recycle(buffer);
        }
        if !keep {
            break;
        }
    }
    transport.shutdown();
}

fn queue_channel_data(transport: &Transport, packet: Packet) -> (bool, Option<Vec<u8>>) {
    let body = packet.body();
    let mut at = 0;
    let (Ok(local), Ok(data)) = (take_u32(body, &mut at), take_str(body, &mut at)) else {
        return (true, Some(packet.into_buffer()));
    };
    let Ok(length) = u32::try_from(data.len()) else {
        return (false, Some(packet.into_buffer()));
    };
    if length > LOCAL_MAX_PACKET {
        return (false, Some(packet.into_buffer()));
    }
    let Some(state) = channel(transport, local) else {
        return (true, Some(packet.into_buffer()));
    };
    let Ok(mut inner) = state.inner.lock() else {
        return (true, Some(packet.into_buffer()));
    };
    if inner.closed || inner.eof || length == 0 {
        drop(inner);
        state.ready.notify_all();
        return (true, Some(packet.into_buffer()));
    }
    if length > inner.window_in {
        drop(inner);
        state.ready.notify_all();
        return (false, Some(packet.into_buffer()));
    }
    inner.window_in -= length;
    let (buffer, start, end) = packet.into_channel_data(length as usize);
    inner.data.push_back(Chunk { buffer, start, end });
    drop(inner);
    state.ready.notify_all();
    (true, None)
}

#[allow(clippy::too_many_lines)]
fn dispatch(transport: &Transport, packet: &Packet) -> bool {
    let Some(kind) = packet.kind() else {
        return true;
    };
    let body = packet.body();
    match kind {
        MSG_DISCONNECT => false,
        MSG_GLOBAL_REQUEST => {
            let mut at = 0;
            if take_str(body, &mut at).is_err() {
                return true;
            }
            let want_reply = body.get(at).is_some_and(|byte| *byte != 0);
            if want_reply {
                transport.request_failure();
            }
            true
        }
        MSG_CHANNEL_OPEN_CONFIRMATION => {
            let mut at = 0;
            let (Ok(local), Ok(remote), Ok(window), Ok(max_packet)) = (
                take_u32(body, &mut at),
                take_u32(body, &mut at),
                take_u32(body, &mut at),
                take_u32(body, &mut at),
            ) else {
                return true;
            };
            if let Some(state) = channel(transport, local) {
                if let Ok(mut inner) = state.inner.lock() {
                    inner.opened = true;
                    inner.remote_id = remote;
                    inner.remote_window = window;
                    inner.remote_max_packet = max_packet.max(1);
                }
                state.ready.notify_all();
            } else {
                transport.channel_close(remote);
            }
            true
        }
        MSG_CHANNEL_OPEN_FAILURE => {
            let mut at = 0;
            let Ok(local) = take_u32(body, &mut at) else {
                return true;
            };
            let reason = take_u32(body, &mut at).unwrap_or(0);
            let message = take_str(body, &mut at)
                .ok()
                .and_then(|bytes| std::str::from_utf8(bytes).ok())
                .filter(|text| !text.is_empty())
                .unwrap_or("the server refused the channel");
            if let Some(state) = channel(transport, local) {
                if let Ok(mut inner) = state.inner.lock() {
                    inner.failed = Some(format!("{message} (reason {reason})"));
                }
                state.ready.notify_all();
            }
            true
        }
        MSG_CHANNEL_WINDOW_ADJUST => {
            let mut at = 0;
            let (Ok(local), Ok(extra)) = (take_u32(body, &mut at), take_u32(body, &mut at)) else {
                return true;
            };
            if let Some(state) = channel(transport, local) {
                if let Ok(mut inner) = state.inner.lock() {
                    inner.remote_window = inner.remote_window.saturating_add(extra);
                }
                state.ready.notify_all();
            }
            true
        }
        MSG_CHANNEL_EOF => {
            let mut at = 0;
            let Ok(local) = take_u32(body, &mut at) else {
                return true;
            };
            if let Some(state) = channel(transport, local) {
                if let Ok(mut inner) = state.inner.lock() {
                    inner.eof = true;
                }
                state.ready.notify_all();
            }
            true
        }
        MSG_CHANNEL_CLOSE => {
            let mut at = 0;
            let Ok(local) = take_u32(body, &mut at) else {
                return true;
            };
            if let Some(state) = channel(transport, local) {
                let (remote, reply) = match state.inner.lock() {
                    Ok(mut inner) => {
                        inner.eof = true;
                        inner.closed = true;
                        let remote = inner.remote_id;
                        let reply = inner.opened && !inner.close_sent;
                        inner.close_sent = true;
                        (remote, reply)
                    }
                    Err(_) => (0, false),
                };
                state.ready.notify_all();
                if reply {
                    transport.channel_close(remote);
                }
            }
            true
        }
        MSG_CHANNEL_REQUEST => {
            let mut at = 0;
            let (Ok(local), Ok(_request)) = (take_u32(body, &mut at), take_str(body, &mut at))
            else {
                return true;
            };
            let want_reply = body.get(at).is_some_and(|byte| *byte != 0);
            if want_reply
                && let Some(state) = channel(transport, local)
                && let Ok(inner) = state.inner.lock()
                && inner.opened
            {
                let remote = inner.remote_id;
                drop(inner);
                transport.channel_failure(remote);
            }
            true
        }
        _ => true,
    }
}

fn channel(transport: &Transport, id: u32) -> Option<Arc<ChannelState>> {
    let channels = transport.channels.lock().ok()?;
    channels.get(&id).cloned()
}

fn service(writer: &mut PacketWriter, reader: &mut PacketReader) -> io::Result<()> {
    let mut request = vec![MSG_SERVICE_REQUEST];
    put_str(&mut request, b"ssh-userauth");
    writer.send(&request)?;
    let packet = read_until(reader, MSG_SERVICE_ACCEPT)?;
    reader.recycle(packet.into_buffer());
    Ok(())
}

fn authenticate(
    writer: &mut PacketWriter,
    reader: &mut PacketReader,
    config: &SshConfig,
    session_id: &[u8; 32],
) -> io::Result<()> {
    if none_auth(writer, reader, &config.user)? {
        return Ok(());
    }
    for method in &config.methods {
        match method {
            AuthMethod::Password(password) => {
                if password_auth(writer, reader, &config.user, password)? {
                    return Ok(());
                }
            }
            AuthMethod::Key(key) => {
                for &algorithm in key.algorithms() {
                    if key_auth(writer, reader, &config.user, key, algorithm, session_id)? {
                        return Ok(());
                    }
                }
            }
        }
    }
    Err(truncated_owned("ssh authentication failed".to_owned()))
}

fn none_auth(writer: &mut PacketWriter, reader: &mut PacketReader, user: &str) -> io::Result<bool> {
    let mut request = vec![MSG_USERAUTH_REQUEST];
    put_str(&mut request, user.as_bytes());
    put_str(&mut request, b"ssh-connection");
    put_str(&mut request, b"none");
    writer.send(&request)?;
    auth_reply(reader)
}

fn password_auth(
    writer: &mut PacketWriter,
    reader: &mut PacketReader,
    user: &str,
    password: &[u8],
) -> io::Result<bool> {
    let mut request = vec![MSG_USERAUTH_REQUEST];
    put_str(&mut request, user.as_bytes());
    put_str(&mut request, b"ssh-connection");
    put_str(&mut request, b"password");
    request.push(0);
    put_str(&mut request, password);
    writer.send(&request)?;
    auth_reply(reader)
}

fn key_auth(
    writer: &mut PacketWriter,
    reader: &mut PacketReader,
    user: &str,
    key: &PrivateKey,
    algorithm: &str,
    session_id: &[u8; 32],
) -> io::Result<bool> {
    let mut probe = vec![MSG_USERAUTH_REQUEST];
    put_str(&mut probe, user.as_bytes());
    put_str(&mut probe, b"ssh-connection");
    put_str(&mut probe, b"publickey");
    probe.push(0);
    put_str(&mut probe, algorithm.as_bytes());
    put_str(&mut probe, &key.blob());
    writer.send(&probe)?;
    match key_reply(reader)? {
        KeyReply::Ok => {}
        KeyReply::Rejected => return Ok(false),
        KeyReply::Done => return Ok(true),
    }
    let mut request = vec![MSG_USERAUTH_REQUEST];
    put_str(&mut request, user.as_bytes());
    put_str(&mut request, b"ssh-connection");
    put_str(&mut request, b"publickey");
    request.push(1);
    put_str(&mut request, algorithm.as_bytes());
    put_str(&mut request, &key.blob());
    let mut signed = Vec::with_capacity(request.len() + 36);
    put_str(&mut signed, session_id);
    signed.extend_from_slice(&request);
    let signature = key.sign(algorithm, &signed)?;
    put_str(&mut request, &signature);
    writer.send(&request)?;
    auth_reply(reader)
}

enum KeyReply {
    Ok,
    Rejected,
    Done,
}

fn key_reply(reader: &mut PacketReader) -> io::Result<KeyReply> {
    loop {
        let packet = reader.recv()?;
        match packet.kind() {
            Some(MSG_USERAUTH_PK_OK) => {
                reader.recycle(packet.into_buffer());
                return Ok(KeyReply::Ok);
            }
            Some(MSG_USERAUTH_FAILURE) => {
                reader.recycle(packet.into_buffer());
                return Ok(KeyReply::Rejected);
            }
            Some(MSG_USERAUTH_SUCCESS) => {
                reader.recycle(packet.into_buffer());
                return Ok(KeyReply::Done);
            }
            Some(MSG_USERAUTH_BANNER | MSG_EXT_INFO | MSG_IGNORE | MSG_DEBUG) => {
                reader.recycle(packet.into_buffer());
            }
            Some(MSG_DISCONNECT) => {
                return Err(truncated_owned(
                    "the server disconnected during authentication".to_owned(),
                ));
            }
            Some(other) => {
                return Err(truncated_owned(format!(
                    "the server sent message {other} while checking a key"
                )));
            }
            None => {
                return Err(truncated_owned(
                    "the server sent an empty packet".to_owned(),
                ));
            }
        }
    }
}

fn auth_reply(reader: &mut PacketReader) -> io::Result<bool> {
    loop {
        let packet = reader.recv()?;
        let success = match packet.kind() {
            Some(MSG_USERAUTH_SUCCESS) => true,
            Some(MSG_USERAUTH_FAILURE) => false,
            Some(MSG_USERAUTH_BANNER | MSG_EXT_INFO | MSG_IGNORE | MSG_DEBUG) => {
                reader.recycle(packet.into_buffer());
                continue;
            }
            Some(MSG_DISCONNECT) => {
                return Err(truncated_owned(
                    "the server disconnected during authentication".to_owned(),
                ));
            }
            Some(other) => {
                return Err(truncated_owned(format!(
                    "the server sent message {other} during authentication"
                )));
            }
            None => {
                return Err(truncated_owned(
                    "the server sent an empty packet".to_owned(),
                ));
            }
        };
        reader.recycle(packet.into_buffer());
        return Ok(success);
    }
}

fn target_parts(target: &Destination) -> (String, u16) {
    match target {
        Destination::Name(host, port) => (host.clone(), *port),
        Destination::Address(address) => (address.ip().to_string(), address.port()),
    }
}

fn poison<T>(_: std::sync::PoisonError<T>) -> io::Error {
    io::Error::other("the ssh session state is poisoned")
}

#[allow(clippy::too_many_lines)]
pub(crate) fn outbound(root: &Json) -> Result<Option<SshOut>, String> {
    let Some(list) = root.get("outbounds").and_then(Json::as_arr) else {
        return Ok(None);
    };
    let Some(first) = list.iter().find(|item| {
        let protocol = item
            .get("protocol")
            .or_else(|| item.get("type"))
            .and_then(Json::as_str);
        protocol == Some("ssh")
    }) else {
        return Ok(None);
    };
    let settings = first.get("settings").unwrap_or(first);
    let server = settings
        .get("servers")
        .and_then(Json::as_arr)
        .and_then(|servers| servers.first())
        .unwrap_or(settings);
    let field = |name: &str| {
        [server.get(name), settings.get(name)]
            .into_iter()
            .flatten()
            .find(|value| !matches!(**value, Json::Null))
    };
    let address = field("address")
        .or_else(|| field("server"))
        .and_then(Json::as_str)
        .filter(|value| !value.is_empty())
        .ok_or("ssh outbound has no server address")?;
    let port = match field("port")
        .or_else(|| field("server_port"))
        .filter(|value| !matches!(**value, Json::Null))
    {
        None => 22,
        Some(value) => value
            .as_port()
            .map(|port| if port == 0 { 22 } else { port })
            .ok_or("ssh outbound `port` is not a port")?,
    };
    let user = field("user")
        .and_then(Json::as_str)
        .filter(|value| !value.is_empty())
        .unwrap_or("root")
        .to_owned();
    let password = field("password")
        .and_then(Json::as_str)
        .filter(|value| !value.is_empty())
        .map(|value| value.as_bytes().to_vec());
    let mut key_texts = strings("private_key", field("private_key"), false)?;
    let key_path = match field("private_key_path") {
        Some(Json::Null) | None => None,
        Some(Json::Str(text)) => Some(text.as_str()),
        Some(_) => return Err("ssh outbound private_key_path is not a string".to_owned()),
    };
    if key_texts.is_empty()
        && let Some(path) = key_path.filter(|value| !value.is_empty())
    {
        let expanded = expand_env(path);
        let bytes = crate::config::read_cert_file(&expanded)
            .ok_or_else(|| format!("ssh outbound cannot read private_key_path {expanded}"))?;
        key_texts.push(
            String::from_utf8(bytes)
                .map_err(|_| "ssh outbound private_key_path is not UTF-8".to_owned())?,
        );
    }
    let mut methods = Vec::new();
    if let Some(password) = password {
        methods.push(AuthMethod::Password(password));
    }
    let keys = match key_texts
        .iter()
        .map(|text| PrivateKey::parse(text.as_bytes()))
        .collect::<Result<Vec<_>, _>>()
    {
        Ok(keys) => keys,
        Err(error) => {
            let joined = if key_texts.len() > 1 {
                PrivateKey::parse(key_texts.join("\n").as_bytes()).ok()
            } else {
                None
            };
            match joined {
                Some(key) => vec![key],
                None => return Err(format!("ssh outbound private key: {error}")),
            }
        }
    };
    methods.extend(keys.into_iter().map(AuthMethod::Key));
    let host_keys = strings("host_key", field("host_key"), false)?;
    let pins = if host_keys.is_empty() {
        Vec::new()
    } else {
        authorized_keys(&host_keys.join("\n"))
            .map_err(|error| format!("ssh outbound host_key: {error}"))?
    };
    let host_key_algorithms = field("host_key_algorithms")
        .map(|value| strings("host_key_algorithms", Some(value), true))
        .transpose()?;
    let algorithms = Algorithms::from_config(server, settings, host_key_algorithms.as_deref())
        .map_err(|error| format!("ssh outbound algorithms: {error}"))?;
    let client_version = match field("client_version")
        .and_then(Json::as_str)
        .filter(|value| !value.is_empty())
    {
        Some(version) => {
            if version.contains('\r') || version.contains('\n') {
                return Err("ssh outbound client_version carries a line break".to_owned());
            }
            version.as_bytes().to_vec()
        }
        None => random_version(),
    };
    Ok(Some(SshOut {
        config: Arc::new(SshConfig {
            address: address.to_owned(),
            port,
            user,
            methods,
            algorithms,
            pins,
            client_version,
        }),
        session: Mutex::new(None),
        connecting: Mutex::new(()),
    }))
}

fn strings(name: &str, value: Option<&Json>, split: bool) -> Result<Vec<String>, String> {
    match value {
        None | Some(Json::Null) => Ok(Vec::new()),
        Some(Json::Str(text)) => {
            if split {
                Ok(text
                    .split(',')
                    .map(str::trim)
                    .filter(|item| !item.is_empty())
                    .map(str::to_owned)
                    .collect())
            } else if text.is_empty() {
                Ok(Vec::new())
            } else {
                Ok(vec![text.clone()])
            }
        }
        Some(Json::Arr(items)) => {
            let mut out = Vec::new();
            for item in items {
                if matches!(item, Json::Null) {
                    continue;
                }
                let text = item
                    .as_str()
                    .ok_or_else(|| format!("ssh outbound {name} holds a non-string"))?;
                let text = text.trim();
                if !text.is_empty() {
                    out.push(text.to_owned());
                }
            }
            Ok(out)
        }
        Some(_) => Err(format!("ssh outbound {name} is not a list")),
    }
}

fn random_version() -> Vec<u8> {
    let picks = random::<2>().unwrap_or_default();
    if picks[0].is_multiple_of(2) {
        format!("SSH-2.0-OpenSSH_7.{}", picks[1] % 10).into_bytes()
    } else {
        format!("SSH-2.0-OpenSSH_8.{}", picks[1] % 9).into_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Result<Option<SshOut>, String> {
        let root = crate::json::parse(text).expect("json");
        outbound(&root)
    }

    #[test]
    fn the_reference_defaults_fill_a_server() {
        let out = parse(r#"{"outbounds":[{"type":"ssh","server":"example.com"}]}"#)
            .expect("config")
            .expect("ssh");
        assert_eq!(out.config.address, "example.com");
        assert_eq!(out.config.port, 22);
        assert_eq!(out.config.user, "root");
        assert!(out.config.methods.is_empty());
        assert_eq!(out.config.pins, Vec::<Vec<u8>>::new());
    }

    #[test]
    fn the_xray_settings_shape_and_a_password_are_read() {
        let out = parse(
            r#"{"outbounds":[{"protocol":"ssh","settings":{"servers":[{"address":"host","port":2222,"user":"bob","password":"pw"}]}}]}"#,
        )
        .expect("config")
        .expect("ssh");
        assert_eq!(out.config.address, "host");
        assert_eq!(out.config.port, 2222);
        assert_eq!(out.config.user, "bob");
        assert!(
            matches!(out.config.methods[0], AuthMethod::Password(ref pw) if pw.as_slice() == b"pw")
        );
    }

    #[test]
    fn a_zero_port_takes_twenty_two_and_a_bad_port_is_refused() {
        let out = parse(r#"{"outbounds":[{"type":"ssh","server":"host","port":0}]}"#)
            .expect("config")
            .expect("ssh");
        assert_eq!(out.config.port, 22);
        assert_eq!(
            parse(r#"{"outbounds":[{"type":"ssh","server":"host","port":70000}]}"#).unwrap_err(),
            "ssh outbound `port` is not a port"
        );
    }

    #[test]
    fn a_passphrase_without_a_key_is_not_a_refusal() {
        let out = parse(
            r#"{"outbounds":[{"type":"ssh","server":"host","password":"pw","private_key_passphrase":"secret"}]}"#,
        )
        .expect("config")
        .expect("ssh");
        assert_eq!(out.config.user, "root");
        assert_eq!(out.config.methods.len(), 1);
    }

    #[test]
    fn a_missing_server_and_a_line_break_are_refused() {
        assert_eq!(
            parse(r#"{"outbounds":[{"type":"ssh","user":"bob"}]}"#).unwrap_err(),
            "ssh outbound has no server address"
        );
        let error = parse(
            r#"{"outbounds":[{"type":"ssh","server":"host","client_version":"SSH-2.0-a\nb"}]}"#,
        )
        .unwrap_err();
        assert_eq!(error, "ssh outbound client_version carries a line break");
    }

    #[test]
    fn another_protocol_is_not_an_ssh_outbound() {
        assert!(
            parse(r#"{"outbounds":[{"type":"snell","server":"host"}]}"#)
                .expect("config")
                .is_none()
        );
    }

    #[test]
    fn a_taken_frame_adopts_the_queued_allocation() {
        let payload: Vec<u8> = (0..97).map(|byte| byte as u8).collect();
        let mut buffer = vec![0u8; 9 + payload.len()];
        buffer[9..].copy_from_slice(&payload);
        let base = buffer.as_ptr();
        let capacity = buffer.capacity();
        let recycle = Arc::new(Mutex::new(Vec::new()));
        let chunk = Chunk {
            buffer,
            start: 9,
            end: 9 + payload.len(),
        };
        let frame = SshFrame::new(chunk, Some(Arc::clone(&recycle)));
        assert_eq!(frame.payload().as_ptr(), base.wrapping_add(9));
        assert_eq!(frame.payload(), payload.as_slice());
        drop(frame);
        let pool = recycle.lock().expect("pool");
        assert_eq!(pool.len(), 1);
        assert_eq!(pool[0].as_ptr(), base);
        assert_eq!(pool[0].capacity(), capacity);
    }

    #[inline(never)]
    fn adopt_probe(state: &ChannelState, count: usize) -> usize {
        let mut total = 0;
        for _ in 0..count {
            match state.wait_frame(Duration::ZERO) {
                FrameWait::Frame(frame) => total += frame.payload().len(),
                _ => break,
            }
        }
        total
    }

    #[test]
    fn the_queued_record_adopts_the_reader_allocation() {
        let state = Arc::new(ChannelState::new(Weak::new(), 7));
        let payload: Vec<u8> = (0..97).map(|byte| byte as u8).collect();
        let len = payload.len();
        let mut buffer = vec![0u8; 9 + len];
        buffer[9..].copy_from_slice(&payload);
        let base = buffer.as_ptr();
        let producer = {
            let state = Arc::clone(&state);
            thread::spawn(move || {
                thread::sleep(Duration::from_millis(5));
                state.inner.lock().expect("inner").data.push_back(Chunk {
                    buffer,
                    start: 9,
                    end: 9 + len,
                });
                state.ready.notify_all();
            })
        };
        let frame = match state.wait_frame(Duration::from_secs(2)) {
            FrameWait::Frame(frame) => frame,
            _ => panic!("the wait must adopt the queued record"),
        };
        assert_eq!(frame.payload().as_ptr(), base.wrapping_add(9));
        assert_eq!(frame.payload(), payload.as_slice());
        producer.join().expect("producer");
    }

    #[test]
    fn the_queue_adoption_costs_the_queue_move() {
        let state = Arc::new(ChannelState::new(Weak::new(), 9));
        let mut expected = 0;
        for index in 0..16u8 {
            let len = 32 + usize::from(index);
            let mut buffer = vec![0u8; len];
            buffer.fill(index);
            expected += len;
            state.inner.lock().expect("inner").data.push_back(Chunk {
                buffer,
                start: 0,
                end: len,
            });
        }
        assert_eq!(adopt_probe(&state, 16), expected);
    }
}
