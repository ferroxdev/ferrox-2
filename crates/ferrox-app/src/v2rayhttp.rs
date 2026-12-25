use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use crate::config::HttpSettings;
use crate::conn::Connection;
use crate::proxy::{Accepted, CarrierSink, FrameWrite, Push, RelayPoll, Settle};
use crate::xhttp_h2::{H2Client, H2Conn, H2Service, H2StreamOut};

const HEAD_LIMIT: usize = 64 * 1024;
const MAX_POOLED_BODY: u64 = (1 << 16) + (1 << 13);
const MAGIC: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

#[derive(Clone, PartialEq, Eq, Hash)]
struct PoolKey {
    server: SocketAddr,
    host: String,
    settings: HttpSettings,
    identity: crate::xmux::Identity,
    log_sink: Option<String>,
}

#[derive(Clone)]
pub(crate) struct HttpPool(Arc<crate::xmux::Manager>);

#[derive(Clone)]
pub(crate) struct H3Pool(Arc<H3PoolInner>);

struct H3PoolInner {
    /// Keeps the TLS identity behind the pool key allocated for as long as the pool lives.
    _tls: Arc<ferrox_core::tls::TlsConfig>,
    idle: Duration,
    entry: Mutex<Option<Arc<H3Entry>>>,
}

struct H3Entry {
    client: Arc<crate::xhttp_h3::H3Client>,
    last_used: Mutex<Instant>,
}

impl H3Entry {
    fn touch(&self) {
        if let Ok(mut at) = self.last_used.lock() {
            *at = Instant::now();
        }
    }
}

impl H3PoolInner {
    fn stale(&self, entry: &H3Entry) -> bool {
        !entry.client.reusable()
            || (self.idle > Duration::ZERO
                && !entry.client.in_use()
                && entry
                    .last_used
                    .lock()
                    .is_ok_and(|at| at.elapsed() >= self.idle))
    }

    fn prune(&self, slot: &mut Option<Arc<H3Entry>>) {
        if slot.as_ref().is_some_and(|entry| self.stale(entry)) {
            *slot = None;
        }
    }

    fn existing(&self) -> Option<Arc<H3Entry>> {
        let mut slot = self.entry.lock().unwrap_or_else(PoisonError::into_inner);
        self.prune(&mut slot);
        slot.as_ref().map(Arc::clone)
    }

    fn adopt(&self, client: Arc<crate::xhttp_h3::H3Client>) -> Option<Arc<H3Entry>> {
        let mut slot = self.entry.lock().unwrap_or_else(PoisonError::into_inner);
        self.prune(&mut slot);
        if slot.is_some() {
            return None;
        }
        let entry = Arc::new(H3Entry {
            client,
            last_used: Mutex::new(Instant::now()),
        });
        *slot = Some(Arc::clone(&entry));
        Some(entry)
    }

    fn retire(&self, entry: &Arc<H3Entry>) {
        let mut slot = self.entry.lock().unwrap_or_else(PoisonError::into_inner);
        if slot.as_ref().is_some_and(|held| Arc::ptr_eq(held, entry)) {
            *slot = None;
        }
    }
}

impl H3Pool {
    fn existing(&self) -> Option<Arc<H3Entry>> {
        self.0.existing()
    }

    fn adopt(&self, client: Arc<crate::xhttp_h3::H3Client>) -> Option<Arc<H3Entry>> {
        self.0.adopt(client)
    }

    fn retire(&self, entry: &Arc<H3Entry>) {
        self.0.retire(entry);
    }
}

static POOLS: Mutex<Option<HashMap<PoolKey, HttpPool>>> = Mutex::new(None);
static H3_POOLS: Mutex<Option<HashMap<PoolKey, H3Pool>>> = Mutex::new(None);

fn h3_pool(
    server: SocketAddr,
    host: &str,
    settings: &HttpSettings,
    tls: &Arc<ferrox_core::tls::TlsConfig>,
) -> H3Pool {
    let key = PoolKey {
        server,
        host: host.to_owned(),
        settings: settings.clone(),
        identity: crate::xmux::Identity::Tls(Arc::as_ptr(tls) as usize),
        log_sink: None,
    };
    let mut pools = H3_POOLS.lock().unwrap_or_else(PoisonError::into_inner);
    let map = pools.get_or_insert_with(HashMap::new);
    if let Some(found) = map.get(&key) {
        return found.clone();
    }
    let created = H3Pool(Arc::new(H3PoolInner {
        _tls: Arc::clone(tls),
        idle: Duration::from_millis(settings.idle_timeout_ms),
        entry: Mutex::new(None),
    }));
    map.insert(key, created.clone());
    created
}

pub(crate) fn pool(
    server: SocketAddr,
    host: &str,
    settings: &HttpSettings,
    identity: crate::xmux::Identity,
    log_sink: Option<String>,
    config: Option<Arc<ferrox_core::tls::TlsConfig>>,
) -> HttpPool {
    let key = PoolKey {
        server,
        host: host.to_owned(),
        settings: settings.clone(),
        identity,
        log_sink,
    };
    let mut pools = POOLS.lock().unwrap_or_else(PoisonError::into_inner);
    let map = pools.get_or_insert_with(HashMap::new);
    if let Some(found) = map.get(&key) {
        return found.clone();
    }
    let created = HttpPool(crate::xmux::Manager::new(
        crate::xhttp::Xmux::default(),
        config,
    ));
    map.insert(key, created.clone());
    created
}

impl HttpPool {
    pub(crate) fn existing(&self) -> Option<crate::xmux::Lease> {
        self.0.existing()
    }

    pub(crate) fn adopt(&self, client: Arc<H2Client>) -> crate::xmux::Lease {
        self.0.adopt(client)
    }
}

pub(crate) trait HttpRead: Read + RelayPoll + Send {}
impl<T: Read + RelayPoll + Send> HttpRead for T {}

impl RelayPoll for Box<dyn HttpRead + Send> {
    fn arm_relay_poll(&mut self) {
        (**self).arm_relay_poll();
    }

    #[cfg(target_os = "linux")]
    fn wait_fd(&self) -> Option<crate::proxy::WaitFd> {
        (**self).wait_fd()
    }

    fn arm_head_poll(&mut self) {
        (**self).arm_head_poll();
    }

    fn arm_head_poll_for(&mut self, left: Duration) {
        (**self).arm_head_poll_for(left);
    }

    fn pump_control(&mut self) -> Option<bool> {
        (**self).pump_control()
    }
}

pub(crate) struct Prefixed<R> {
    prefix: Vec<u8>,
    at: usize,
    read: R,
}

impl<R> Prefixed<R> {
    pub(crate) fn new(prefix: Vec<u8>, read: R) -> Self {
        Self {
            prefix,
            at: 0,
            read,
        }
    }

    fn into_parts(mut self) -> (Vec<u8>, usize, R) {
        if self.at >= self.prefix.len() {
            self.prefix = Vec::new();
            self.at = 0;
        }
        (self.prefix, self.at, self.read)
    }

    fn after(prefix: Vec<u8>, at: usize, read: R) -> Self {
        if at < prefix.len() {
            Self { prefix, at, read }
        } else {
            Self::new(Vec::new(), read)
        }
    }
}

impl<R: Read> Read for Prefixed<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.at < self.prefix.len() {
            let n = (self.prefix.len() - self.at).min(buf.len());
            buf[..n].copy_from_slice(&self.prefix[self.at..self.at + n]);
            self.at += n;
            if self.at >= self.prefix.len() {
                self.prefix = Vec::new();
                self.at = 0;
            }
            return Ok(n);
        }
        self.prefix = Vec::new();
        self.at = 0;
        self.read.read(buf)
    }
}

impl<R: RelayPoll> RelayPoll for Prefixed<R> {
    fn arm_relay_poll(&mut self) {
        self.read.arm_relay_poll();
    }

    #[cfg(target_os = "linux")]
    fn wait_fd(&self) -> Option<crate::proxy::WaitFd> {
        self.read.wait_fd()
    }

    fn arm_head_poll(&mut self) {
        self.read.arm_head_poll();
    }

    fn arm_head_poll_for(&mut self, left: Duration) {
        self.read.arm_head_poll_for(left);
    }

    fn pump_control(&mut self) -> Option<bool> {
        self.read.pump_control()
    }
}

enum Wire {
    Plain {
        write: Box<dyn FrameWrite + Send>,
        pending: Option<Vec<u8>>,
    },
    H2(H2StreamOut),
    H3(crate::xhttp_h3::H3StreamOut),
}

struct SinkState {
    wire: Wire,
    closed: bool,
    upload_done: bool,
    close: Arc<dyn Fn() + Send + Sync>,
    _lease: Option<Arc<crate::xmux::Lease>>,
}

impl SinkState {
    fn finish(&mut self) {
        let upload_done = self.upload_done;
        match &mut self.wire {
            Wire::Plain { write, .. } => write.shutdown_both(),
            Wire::H2(out) if !upload_done => out.end(),
            Wire::H2(_) => {}
            Wire::H3(out) => out.end(),
        }
    }
}

impl Drop for SinkState {
    fn drop(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;
        self.finish();
        let close = Arc::clone(&self.close);
        close();
    }
}

#[derive(Clone)]
pub(crate) struct HttpSink {
    inner: Arc<Mutex<SinkState>>,
}

impl HttpSink {
    pub(crate) fn plain<W: FrameWrite + Send + 'static>(
        write: W,
        pending: Option<Vec<u8>>,
        close: Arc<dyn Fn() + Send + Sync>,
    ) -> Self {
        Self {
            inner: Arc::new(Mutex::new(SinkState {
                wire: Wire::Plain {
                    write: Box::new(write),
                    pending,
                },
                closed: false,
                upload_done: false,
                close,
                _lease: None,
            })),
        }
    }

    pub(crate) fn h2(out: H2StreamOut) -> Self {
        Self {
            inner: Arc::new(Mutex::new(SinkState {
                wire: Wire::H2(out),
                closed: false,
                upload_done: false,
                close: Arc::new(|| {}),
                _lease: None,
            })),
        }
    }

    pub(crate) fn h3(out: crate::xhttp_h3::H3StreamOut) -> Self {
        Self {
            inner: Arc::new(Mutex::new(SinkState {
                wire: Wire::H3(out),
                closed: false,
                upload_done: false,
                close: Arc::new(|| {}),
                _lease: None,
            })),
        }
    }

    fn h2_pooled(out: H2StreamOut, lease: crate::xmux::Lease) -> Self {
        Self {
            inner: Arc::new(Mutex::new(SinkState {
                wire: Wire::H2(out),
                closed: false,
                upload_done: false,
                close: Arc::new(|| {}),
                _lease: Some(Arc::new(lease)),
            })),
        }
    }

    pub(crate) fn arm_relay(&self) {
        if let Ok(mut state) = self.inner.lock()
            && let Wire::Plain { write, .. } = &mut state.wire
        {
            write.arm_write(crate::budgets::RELAY_POLL);
        }
    }

    fn end(&self) {
        let Ok(mut state) = self.inner.lock() else {
            return;
        };
        if state.closed {
            return;
        }
        state.closed = true;
        state.finish();
        let close = Arc::clone(&state.close);
        drop(state);
        close();
    }

    pub(crate) fn upload_done(&self) {
        let Ok(mut state) = self.inner.lock() else {
            return;
        };
        if state.closed || state.upload_done {
            return;
        }
        state.upload_done = true;
        match &mut state.wire {
            Wire::Plain { write, pending } => {
                if let Some(head) = pending.take()
                    && !write.write_slices(&[head.as_slice()])
                {
                    *pending = Some(head);
                    return;
                }
                write.shutdown_write();
            }
            Wire::H2(out) => out.end(),
            Wire::H3(out) => out.end(),
        }
    }
}

fn h2_groups<T>(parts: &[&[u8]], apply: impl FnOnce(&[&[&[u8]]]) -> T) -> T {
    if parts.is_empty() {
        return apply(&[]);
    }
    if parts.len() <= 4 {
        return apply(&[parts]);
    }
    const STACKED: usize = 16;
    if parts.len() <= STACKED * 4 {
        const EMPTY: &[&[u8]] = &[];
        let mut groups = [EMPTY; STACKED];
        let mut used = 0;
        for chunk in parts.chunks(4) {
            groups[used] = chunk;
            used += 1;
        }
        return apply(&groups[..used]);
    }
    let groups: Vec<&[&[u8]]> = parts.chunks(4).collect();
    apply(&groups)
}

fn write_with_pending(
    write: &mut (dyn FrameWrite + Send),
    pending: &mut Option<Vec<u8>>,
    parts: &[&[u8]],
) -> bool {
    let Some(head) = pending.take() else {
        return write.write_slices(parts);
    };
    let sent = {
        let mut all = Vec::with_capacity(parts.len() + 1);
        all.push(head.as_slice());
        all.extend_from_slice(parts);
        write.write_slices(&all)
    };
    if !sent {
        *pending = Some(head);
    }
    sent
}

impl Write for HttpSink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let mut state = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if state.closed || state.upload_done {
            return Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe));
        }
        match &mut state.wire {
            Wire::Plain { write, pending } => {
                if !write_with_pending(write.as_mut(), pending, &[buf]) {
                    return Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe));
                }
                Ok(buf.len())
            }
            Wire::H2(out) => {
                if out.data(buf) {
                    Ok(buf.len())
                } else {
                    Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
                }
            }
            Wire::H3(out) => {
                if out.data(buf) {
                    Ok(buf.len())
                } else {
                    Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
                }
            }
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl FrameWrite for HttpSink {
    fn write_slices(&mut self, parts: &[&[u8]]) -> bool {
        let Ok(mut state) = self.inner.lock() else {
            return false;
        };
        if state.closed || state.upload_done {
            return false;
        }
        match &mut state.wire {
            Wire::Plain { write, pending } => write_with_pending(write.as_mut(), pending, parts),
            Wire::H2(out) => {
                if parts.is_empty() {
                    return true;
                }
                h2_groups(parts, |groups| out.batch_parts(groups))
            }
            Wire::H3(out) => parts.iter().all(|part| out.data(part)),
        }
    }

    fn write_ready(&mut self, parts: &[&[u8]]) -> Option<std::io::Result<usize>> {
        let Ok(mut state) = self.inner.lock() else {
            return Some(Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe)));
        };
        if state.closed || state.upload_done {
            return Some(Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe)));
        }
        match &mut state.wire {
            Wire::Plain { write, pending } => {
                if pending.is_some() {
                    return None;
                }
                write.write_ready(parts)
            }
            Wire::H2(out) if parts.len() == 1 => {
                let part = parts[0];
                if out.try_data_ready(part)? {
                    Some(Ok(part.len()))
                } else {
                    Some(Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe)))
                }
            }
            Wire::H2(_) | Wire::H3(_) => None,
        }
    }

    fn ready_is_partial(&self) -> bool {
        let Ok(state) = self.inner.lock() else {
            return false;
        };
        match &state.wire {
            Wire::Plain { write, .. } => write.ready_is_partial(),
            Wire::H2(_) | Wire::H3(_) => false,
        }
    }

    fn offer_slices(&mut self, parts: &[&[u8]]) -> Accepted {
        let Ok(mut state) = self.inner.lock() else {
            return Accepted::Lost;
        };
        if state.closed || state.upload_done {
            return Accepted::Lost;
        }
        match &mut state.wire {
            Wire::Plain { write, pending } => {
                if pending.is_some() {
                    return if write_with_pending(write.as_mut(), pending, parts) {
                        Accepted::All
                    } else {
                        Accepted::Lost
                    };
                }
                write.offer_slices(parts)
            }
            Wire::H2(out) => {
                if parts.is_empty() {
                    return Accepted::All;
                }
                h2_groups(parts, |groups| match out.try_batch_parts(groups) {
                    Some(true) => Accepted::All,
                    None => Accepted::Full,
                    Some(false) => Accepted::Lost,
                })
            }
            Wire::H3(out) => {
                if parts.iter().all(|part| out.data(part)) {
                    Accepted::All
                } else {
                    Accepted::Lost
                }
            }
        }
    }

    fn room(&self) -> u64 {
        let Ok(state) = self.inner.lock() else {
            return 0;
        };
        match &state.wire {
            Wire::Plain { write, .. } => write.room(),
            Wire::H2(out) => out.room(),
            Wire::H3(_) => u64::MAX,
        }
    }

    fn wait_room(&self, turn: Duration) {
        let Ok(state) = self.inner.lock() else {
            return;
        };
        match &state.wire {
            Wire::Plain { write, .. } => write.wait_room(turn),
            Wire::H2(out) => out.wait_room(turn),
            Wire::H3(_) => {}
        }
    }

    fn settle(&mut self) -> Settle {
        let Ok(mut state) = self.inner.lock() else {
            return Settle::Lost;
        };
        match &mut state.wire {
            Wire::Plain { write, .. } => write.settle(),
            Wire::H2(out) => out.settle(),
            Wire::H3(_) => Settle::Clear,
        }
    }

    fn arm_write(&mut self, timeout: Duration) {
        if let Ok(mut state) = self.inner.lock()
            && let Wire::Plain { write, .. } = &mut state.wire
        {
            write.arm_write(timeout);
        }
    }

    fn clear_write_timeout(&mut self) {
        if let Ok(mut state) = self.inner.lock()
            && let Wire::Plain { write, .. } = &mut state.wire
        {
            write.clear_write_timeout();
        }
    }

    fn shutdown_write(&mut self) {
        HttpSink::upload_done(self);
    }

    fn shutdown_both(&mut self) {
        self.end();
    }
}

impl CarrierSink for HttpSink {
    fn send(&self, bytes: &[u8]) -> bool {
        let Ok(mut state) = self.inner.lock() else {
            return false;
        };
        if state.closed || state.upload_done {
            return false;
        }
        match &mut state.wire {
            Wire::Plain { write, pending } => write_with_pending(write.as_mut(), pending, &[bytes]),
            Wire::H2(out) => out.data(bytes),
            Wire::H3(out) => out.data(bytes),
        }
    }

    fn push_ready(&self, bytes: &[u8]) -> Push {
        let Ok(mut state) = self.inner.lock() else {
            return Push::Lost;
        };
        if state.closed || state.upload_done {
            return Push::Lost;
        }
        match &mut state.wire {
            Wire::Plain { write, pending } => {
                if pending.is_some() {
                    return if write_with_pending(write.as_mut(), pending, &[bytes]) {
                        Push::Took(bytes.len())
                    } else {
                        Push::Lost
                    };
                }
                match write.write_ready(&[bytes]) {
                    Some(Ok(0)) => Push::Parked,
                    Some(Ok(n)) => Push::Took(n.min(bytes.len())),
                    Some(Err(error)) if crate::proxy::is_timeout(&error) => Push::Parked,
                    Some(Err(_)) => Push::Lost,
                    None => match write.offer_slices(&[bytes]) {
                        Accepted::All => Push::Took(bytes.len()),
                        Accepted::Full => Push::Parked,
                        Accepted::Lost => Push::Lost,
                    },
                }
            }
            Wire::H2(out) => match out.try_data_ready(bytes) {
                Some(true) => Push::Took(bytes.len()),
                None => Push::Parked,
                Some(false) => Push::Lost,
            },
            Wire::H3(out) => {
                if out.data(bytes) {
                    Push::Took(bytes.len())
                } else {
                    Push::Lost
                }
            }
        }
    }

    fn settle(&self) -> Settle {
        let Ok(mut state) = self.inner.lock() else {
            return Settle::Lost;
        };
        match &mut state.wire {
            Wire::Plain { write, .. } => write.settle(),
            Wire::H2(out) => out.settle(),
            Wire::H3(_) => Settle::Clear,
        }
    }

    fn read_window(&self) -> Option<usize> {
        let state = self.inner.lock().ok()?;
        match &state.wire {
            Wire::Plain { .. } | Wire::H3(_) => None,
            Wire::H2(out) => {
                let room = out.room();
                usize::try_from(room)
                    .ok()
                    .filter(|room| *room > 0)
                    .map(|room| room.min(64 * 1024))
            }
        }
    }

    fn wait_for_room(&self, turn: Duration) {
        if let Ok(state) = self.inner.lock()
            && let Wire::H2(out) = &state.wire
        {
            out.wait_room(turn);
        }
    }

    fn close(&self) {
        self.end();
    }

    fn upload_done(&self) {
        HttpSink::upload_done(self);
    }
}

fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

fn sanitize(value: &str) -> String {
    value
        .chars()
        .filter(|ch| !matches!(ch, '\r' | '\n'))
        .collect()
}

fn wire_path(path: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    const SAFE: &[u8] = b"-._~!$&'()*+,;=:@/";
    let bytes = path.as_bytes();
    let mut out = String::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] == b'%'
            && at + 2 < bytes.len()
            && bytes[at + 1].is_ascii_hexdigit()
            && bytes[at + 2].is_ascii_hexdigit()
        {
            out.push_str(&path[at..at + 3]);
            at += 3;
            continue;
        }
        let byte = bytes[at];
        if byte.is_ascii_alphanumeric() || SAFE.contains(&byte) {
            out.push(byte as char);
        } else {
            out.push('%');
            out.push(HEX[usize::from(byte >> 4)] as char);
            out.push(HEX[usize::from(byte & 0x0f)] as char);
        }
        at += 1;
    }
    out
}

static NEXT_HOST: AtomicUsize = AtomicUsize::new(0);

fn request_authority(settings: &HttpSettings) -> Option<&str> {
    if settings.hosts.len() <= 1 {
        return settings.hosts.first().map(String::as_str);
    }
    let index = NEXT_HOST.fetch_add(1, Ordering::Relaxed) % settings.hosts.len();
    settings.hosts.get(index).map(String::as_str)
}

fn h1_request(settings: &HttpSettings, host: &str) -> Vec<u8> {
    let authority = if let Some(authority) =
        header_value(&settings.headers, "host").filter(|value| !value.is_empty())
    {
        authority.to_owned()
    } else if let Some(authority) = request_authority(settings) {
        authority.to_owned()
    } else if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(settings.client_method().as_bytes());
    out.push(b' ');
    out.extend_from_slice(wire_path(&settings.path).as_bytes());
    out.extend_from_slice(b" HTTP/1.1\r\nHost: ");
    out.extend_from_slice(sanitize(&authority).as_bytes());
    out.extend_from_slice(b"\r\n");
    for (name, value) in &settings.headers {
        if !request_header_allowed(name) {
            continue;
        }
        out.extend_from_slice(sanitize(name).as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(sanitize(value).as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out
}

pub(crate) fn connect_h1<R: Read + RelayPoll + Send + 'static, W: FrameWrite + Send + 'static>(
    read: R,
    write: W,
    settings: &HttpSettings,
    host: &str,
    close: Arc<dyn Fn() + Send + Sync>,
) -> (Box<dyn HttpRead + Send>, HttpSink) {
    let pending = h1_request(settings, host);
    let sink = HttpSink::plain(write, Some(pending), close);
    let reader = H1Response {
        read,
        state: H1State::Unread,
    };
    (Box::new(reader), sink)
}

enum H1State {
    Unread,
    Rest(Vec<u8>, usize),
    Failed,
}

struct H1Response<R> {
    read: R,
    state: H1State,
}

impl<R: Read> H1Response<R> {
    fn establish(&mut self) -> std::io::Result<()> {
        let (head, at) = crate::proxy::read_exact_head(
            &mut self.read,
            HEAD_LIMIT,
            crate::budgets::head_arrival(),
        )
        .ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "http response head")
        })?;
        let status = head[..at]
            .split(|byte| *byte == b'\n')
            .next()
            .and_then(|line| {
                line.split(u8::is_ascii_whitespace)
                    .filter(|part| !part.is_empty())
                    .nth(1)
            })
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "http status"))?;
        if status != b"200" {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "v2ray-http: unexpected status",
            ));
        }
        self.state = if at < head.len() {
            H1State::Rest(head, at)
        } else {
            H1State::Rest(Vec::new(), 0)
        };
        Ok(())
    }
}

impl<R: Read> Read for H1Response<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if matches!(self.state, H1State::Unread)
            && let Err(error) = self.establish()
        {
            self.state = H1State::Failed;
            return Err(error);
        }
        match &mut self.state {
            H1State::Rest(rest, at) => {
                if *at < rest.len() {
                    let n = (rest.len() - *at).min(buf.len());
                    buf[..n].copy_from_slice(&rest[*at..*at + n]);
                    *at += n;
                    if *at >= rest.len() {
                        self.state = H1State::Rest(Vec::new(), 0);
                    }
                    return Ok(n);
                }
            }
            H1State::Failed => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "v2ray-http response failed",
                ));
            }
            H1State::Unread => {}
        }
        self.read.read(buf)
    }
}

impl<R: Read + RelayPoll> RelayPoll for H1Response<R> {
    fn arm_relay_poll(&mut self) {
        self.read.arm_relay_poll();
    }

    #[cfg(target_os = "linux")]
    fn wait_fd(&self) -> Option<crate::proxy::WaitFd> {
        self.read.wait_fd()
    }

    fn arm_head_poll(&mut self) {
        self.read.arm_head_poll();
    }

    fn arm_head_poll_for(&mut self, left: Duration) {
        self.read.arm_head_poll_for(left);
    }

    fn pump_control(&mut self) -> Option<bool> {
        self.read.pump_control()
    }
}

fn h2_request_block(settings: &HttpSettings, scheme: &str) -> Vec<u8> {
    let authority = request_authority(settings).unwrap_or("www.example.com");
    let mut out = Vec::with_capacity(256);
    crate::h2::push_header(&mut out, ":method", settings.client_method());
    crate::h2::push_header(&mut out, ":path", &wire_path(&settings.path));
    crate::h2::push_header(&mut out, ":scheme", scheme);
    crate::h2::push_header(&mut out, ":authority", authority);
    for (name, value) in &settings.headers {
        if !request_header_allowed(name) {
            continue;
        }
        let value = sanitize(value);
        crate::h2::push_lower(&mut out, name, &value);
    }
    out
}

fn h3_request_block(settings: &HttpSettings) -> Vec<u8> {
    let authority = request_authority(settings).unwrap_or("www.example.com");
    let mut fields: Vec<(String, String)> = vec![
        (":method".to_owned(), settings.client_method().to_owned()),
        (":path".to_owned(), wire_path(&settings.path)),
        (":scheme".to_owned(), "https".to_owned()),
        (":authority".to_owned(), authority.to_owned()),
    ];
    for (name, value) in &settings.headers {
        if !request_header_allowed(name) {
            continue;
        }
        fields.push((name.to_ascii_lowercase(), sanitize(value)));
    }
    let refs: Vec<(&str, &str)> = fields
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    let mut out = Vec::new();
    ferrox_core::foxy::hpack::qpack_literal_many(&refs, &mut out);
    out
}

pub(crate) fn connect_h2<R: Read + Send + 'static, W: FrameWrite + Send + 'static>(
    read: R,
    write: W,
    raw: Option<Arc<Connection>>,
    settings: &HttpSettings,
    scheme: &str,
) -> Option<(Box<dyn HttpRead + Send>, HttpSink)> {
    let client = H2Client::new(read, write, raw)?;
    let deadline = Instant::now() + crate::budgets::handshake();
    let block = h2_request_block(settings, scheme);
    let (reader, out) = client.open_owned(&block, false, deadline).ok()?;
    if !matches!(reader.wait_head(deadline), Some((200, _))) {
        out.reset();
        return None;
    }
    let sink = HttpSink::h2(out);
    Some((Box::new(reader), sink))
}

pub(crate) fn open_pooled(
    client: &Arc<H2Client>,
    settings: &HttpSettings,
    scheme: &str,
    deadline: Instant,
    lease: crate::xmux::Lease,
) -> Option<(Box<dyn HttpRead + Send>, HttpSink)> {
    let block = h2_request_block(settings, scheme);
    let (reader, out) = client.open_unowned_result(&block, false, deadline).ok()?;
    if !matches!(reader.wait_head(deadline), Some((200, _))) {
        out.reset();
        return None;
    }
    Some((Box::new(reader), HttpSink::h2_pooled(out, lease)))
}

pub(crate) fn connect_h3(
    peer: SocketAddr,
    host: &str,
    settings: &HttpSettings,
    tls: &Arc<ferrox_core::tls::TlsConfig>,
) -> Option<(Box<dyn HttpRead + Send>, HttpSink)> {
    let pool = h3_pool(peer, host, settings, tls);
    let block = h3_request_block(settings);
    if let Some(entry) = pool.existing() {
        entry.touch();
        match entry.client.open_plain_result(&block, false) {
            Ok((mut reader, out)) => match reader.read_response_head() {
                Ok(Some((200, _))) => {
                    return Some((Box::new(reader), HttpSink::h3(out)));
                }
                Ok(Some(_)) => {
                    out.reset();
                    return None;
                }
                _ => {
                    out.reset();
                    pool.retire(&entry);
                    return None;
                }
            },
            Err(crate::xhttp_h3::H3OpenError::Full) => {}
            Err(crate::xhttp_h3::H3OpenError::Closed) => pool.retire(&entry),
        }
    }
    let name = if tls.server_name.is_empty() {
        host
    } else {
        &tls.server_name
    };
    let client = crate::xhttp_h3::H3Client::connect_for_http(
        peer,
        name,
        tls,
        settings.idle_timeout_ms,
        settings.ping_timeout_ms,
    )?;
    let (mut reader, out) = client.open_plain_result(&block, false).ok()?;
    if let Ok(Some((200, _))) = reader.read_response_head() {
        let _ = pool.adopt(client);
        Some((Box::new(reader), HttpSink::h3(out)))
    } else {
        out.reset();
        None
    }
}

struct ParsedRequest<'a> {
    method: &'a [u8],
    target: &'a [u8],
    host: &'a [u8],
    content_length: Option<u64>,
}

fn http_token(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && bytes.iter().all(|byte| {
            matches!(
                byte,
                b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.'
                    | b'^' | b'_' | b'`' | b'|' | b'~' | b'0'..=b'9' | b'A'..=b'Z'
                    | b'a'..=b'z'
            )
        })
}

fn http_field_value(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .all(|byte| *byte == b'\t' || (*byte >= 0x20 && *byte != 0x7f))
}

fn http_target(bytes: &[u8]) -> bool {
    !bytes.is_empty() && bytes.iter().all(|byte| *byte > 0x20 && *byte != 0x7f)
}

fn request_header_allowed(name: &str) -> bool {
    http_token(name.as_bytes())
        && !name.eq_ignore_ascii_case("host")
        && !name.eq_ignore_ascii_case("connection")
        && !name.eq_ignore_ascii_case("keep-alive")
        && !name.eq_ignore_ascii_case("proxy-connection")
        && !name.eq_ignore_ascii_case("transfer-encoding")
        && !name.eq_ignore_ascii_case("upgrade")
        && !name.eq_ignore_ascii_case("content-length")
}

fn response_header_allowed(name: &str) -> bool {
    request_header_allowed(name) && !name.eq_ignore_ascii_case("te")
}

fn parse_content_length(value: &[u8]) -> Option<u64> {
    if value.is_empty() || !value.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let mut parsed = 0u64;
    for byte in value {
        parsed = parsed
            .checked_mul(10)?
            .checked_add(u64::from(*byte - b'0'))?;
    }
    Some(parsed)
}

fn parse_request(head: &[u8]) -> Option<ParsedRequest<'_>> {
    parse_request_version(head, false)
}

fn parse_request_h3(head: &[u8]) -> Option<ParsedRequest<'_>> {
    parse_request_version(head, true)
}

fn parse_request_version(head: &[u8], h3: bool) -> Option<ParsedRequest<'_>> {
    let mut lines = head.split(|byte| *byte == b'\n');
    let first = lines.next()?;
    let first = first.strip_suffix(b"\r").unwrap_or(first);
    if first.contains(&b'\r') {
        return None;
    }
    let mut parts = first.split(|byte| *byte == b' ');
    let method = parts.next()?;
    let target = parts.next()?;
    let version = parts.next()?;
    let version_ok = if h3 {
        version == b"HTTP/3"
    } else {
        version == b"HTTP/1.1" || version == b"HTTP/1.0"
    };
    if parts.next().is_some() || !http_token(method) || !http_target(target) || !version_ok {
        return None;
    }
    let mut host = None;
    let mut content_length = None;
    for line in lines {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            break;
        }
        if line.contains(&b'\r') {
            return None;
        }
        let colon = line.iter().position(|byte| *byte == b':')?;
        let (name, value) = (&line[..colon], &line[colon + 1..]);
        if !http_token(name) {
            return None;
        }
        let value = value.trim_ascii();
        if !http_field_value(value) {
            return None;
        }
        if name.eq_ignore_ascii_case(b"host") {
            if host.is_some() {
                return None;
            }
            host = Some(value);
        } else if name.eq_ignore_ascii_case(b"content-length") {
            let parsed = parse_content_length(value)?;
            if content_length.is_some_and(|previous| previous != parsed) {
                return None;
            }
            content_length = Some(parsed);
        }
    }
    let host = host.unwrap_or(&[]);
    if !h3 && version == b"HTTP/1.1" && host.is_empty() {
        return None;
    }
    Some(ParsedRequest {
        method,
        target,
        host,
        content_length,
    })
}

fn decode_path(target: &[u8]) -> Option<Vec<u8>> {
    let target = target.split(|byte| *byte == b'?').next().unwrap_or(target);
    let mut out = Vec::with_capacity(target.len());
    let mut at = 0;
    while at < target.len() {
        if target[at] == b'%' {
            if at + 2 >= target.len() {
                return None;
            }
            let high = (target[at + 1] as char).to_digit(16)?;
            let low = (target[at + 2] as char).to_digit(16)?;
            out.push((high * 16 + low) as u8);
            at += 3;
            continue;
        }
        out.push(target[at]);
        at += 1;
    }
    Some(out)
}

fn request_status(
    request: &ParsedRequest<'_>,
    settings: &HttpSettings,
    cap_body: bool,
) -> Option<&'static str> {
    if !settings.hosts.is_empty()
        && !settings
            .hosts
            .iter()
            .any(|host| host.as_bytes().eq_ignore_ascii_case(request.host))
    {
        return Some("400 Bad Request");
    }
    let Some(path) = decode_path(request.target) else {
        return Some("400 Bad Request");
    };
    if !path.starts_with(settings.path.as_bytes()) {
        return Some("404 Not Found");
    }
    if !settings.method.is_empty() && request.method != settings.method.as_bytes() {
        return Some("404 Not Found");
    }
    if cap_body
        && request
            .content_length
            .is_some_and(|length| length > MAX_POOLED_BODY)
    {
        return Some("413 Request Entity Too Large");
    }
    None
}

fn push_h1_headers(out: &mut Vec<u8>, settings: &HttpSettings) {
    let mut cache = false;
    for (name, value) in &settings.headers {
        if name.eq_ignore_ascii_case("cache-control") && response_header_allowed(name) {
            cache = true;
            out.extend_from_slice(b"Cache-Control: ");
            out.extend_from_slice(sanitize(value).as_bytes());
            out.extend_from_slice(b"\r\n");
        }
    }
    if !cache {
        out.extend_from_slice(b"Cache-Control: no-store\r\n");
    }
    for (name, value) in &settings.headers {
        if name.eq_ignore_ascii_case("cache-control") || !response_header_allowed(name) {
            continue;
        }
        out.extend_from_slice(sanitize(name).as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(sanitize(value).as_bytes());
        out.extend_from_slice(b"\r\n");
    }
}

fn h1_response(settings: &HttpSettings, status: Option<&str>) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    if let Some(status) = status {
        out.extend_from_slice(b"HTTP/1.1 ");
        out.extend_from_slice(status.as_bytes());
        out.extend_from_slice(b"\r\n");
        if status.starts_with("413 ") {
            push_h1_headers(&mut out, settings);
        }
        out.extend_from_slice(b"Content-Length: 0\r\nConnection: close\r\n\r\n");
        return out;
    }
    out.extend_from_slice(b"HTTP/1.1 200 OK\r\n");
    push_h1_headers(&mut out, settings);
    out.extend_from_slice(b"\r\n");
    out
}

pub(crate) type Serve = Arc<dyn Fn(Box<dyn HttpRead + Send>, HttpSink) + Send + Sync>;

struct HttpService {
    settings: HttpSettings,
    serve: Serve,
}

fn response_fields(settings: &HttpSettings, status: &str) -> Vec<(String, String)> {
    let mut fields: Vec<(String, String)> = vec![(":status".to_owned(), status.to_owned())];
    let mut cache = false;
    for (name, value) in &settings.headers {
        let lower = name.to_ascii_lowercase();
        if !response_header_allowed(&lower) {
            continue;
        }
        if lower == "cache-control" {
            cache = true;
        }
        fields.push((lower, sanitize(value)));
    }
    if !cache {
        fields.push(("cache-control".to_owned(), "no-store".to_owned()));
    }
    fields
}

fn borrowed_fields(fields: &[(String, String)]) -> Vec<(&str, &str)> {
    fields
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect()
}

impl H2Service for HttpService {
    #[allow(clippy::too_many_lines)]
    fn open(&self, conn: &Arc<H2Conn>, sid: u32, block: &[u8], end_stream: bool) -> bool {
        let mut method = Vec::new();
        let mut path = Vec::new();
        let mut authority = Vec::new();
        let (mut have_method, mut have_path, mut have_authority, mut have_scheme) =
            (false, false, false, false);
        let mut content_length = None;
        let mut safe = true;
        let mut bytes = 0usize;
        let decoded = conn.decode_block(block, |name, value| {
            if !safe {
                return;
            }
            bytes = bytes.saturating_add(name.len()).saturating_add(value.len());
            if bytes > HEAD_LIMIT {
                safe = false;
                return;
            }
            if name.first() == Some(&b':') {
                if name == b":method" && !have_method {
                    have_method = true;
                    method.extend_from_slice(value);
                } else if name == b":path" && !have_path {
                    have_path = true;
                    path.extend_from_slice(value);
                } else if name == b":authority" && !have_authority {
                    have_authority = true;
                    authority.extend_from_slice(value);
                } else if name == b":scheme" && !have_scheme {
                    have_scheme = true;
                    if !value.eq_ignore_ascii_case(b"http") && !value.eq_ignore_ascii_case(b"https")
                    {
                        safe = false;
                    }
                } else {
                    safe = false;
                }
            } else if name.eq_ignore_ascii_case(b"content-length")
                && !name.iter().any(u8::is_ascii_uppercase)
            {
                let Some(parsed) = parse_content_length(value) else {
                    safe = false;
                    return;
                };
                if content_length.is_some_and(|previous| previous != parsed) {
                    safe = false;
                    return;
                }
                content_length = Some(parsed);
            } else if !http_token(name)
                || name.contains(&b':')
                || name.iter().any(u8::is_ascii_uppercase)
                || !http_field_value(value)
            {
                safe = false;
            }
        });
        if !decoded
            || !have_method
            || !have_path
            || !have_scheme
            || !safe
            || !http_token(&method)
            || !http_target(&path)
            || (have_authority && !http_target(&authority))
        {
            conn.reset(sid);
            return false;
        }
        let request = ParsedRequest {
            method: &method,
            target: &path,
            host: &authority,
            content_length,
        };
        let rejection = if !have_authority && !self.settings.hosts.is_empty() {
            Some("400 Bad Request")
        } else {
            request_status(&request, &self.settings, false)
        };
        let Some((reader, _writer, out)) = conn.open(sid, end_stream) else {
            return false;
        };
        if let Some(status) = rejection {
            let code = status.split_ascii_whitespace().next().unwrap_or("404");
            let sent = if status.starts_with("413 ") {
                let fields = response_fields(&self.settings, code);
                let borrowed = borrowed_fields(&fields);
                conn.respond_end(sid, &borrowed)
            } else {
                conn.respond_end(sid, &[(":status", code)])
            };
            if sent && !end_stream {
                out.reset();
            }
            drop((reader, out));
            return sent;
        }
        let fields = response_fields(&self.settings, "200");
        let borrowed = borrowed_fields(&fields);
        if !conn.respond(sid, &borrowed) {
            out.reset();
            return false;
        }
        let serve = Arc::clone(&self.serve);
        let sink = HttpSink::h2(out);
        crate::proxy::spawn_carried(move || {
            serve(Box::new(reader) as Box<dyn HttpRead + Send>, sink);
        });
        true
    }
}

pub(crate) fn serve<R: Read + RelayPoll + Send + 'static, W: FrameWrite + Send + 'static>(
    mut read: R,
    write: W,
    settings: &HttpSettings,
    closer: Arc<dyn Fn() + Send + Sync>,
    handler: Serve,
) {
    let mut probe = Vec::with_capacity(MAGIC.len());
    let until = Instant::now() + crate::budgets::head_arrival();
    while probe.len() < MAGIC.len() && MAGIC.starts_with(&probe) {
        if Instant::now() >= until {
            return;
        }
        let want = MAGIC.len() - probe.len();
        let mut chunk = [0u8; 24];
        let left = want.min(chunk.len());
        match read.read(&mut chunk[..left]) {
            Ok(0) => return,
            Ok(n) => probe.extend_from_slice(&chunk[..n]),
            Err(error) if crate::proxy::is_timeout(&error) => {
                std::thread::sleep(crate::budgets::RELAY_POLL);
            }
            Err(_) => return,
        }
    }
    if probe.len() == MAGIC.len() && probe == MAGIC {
        let service = HttpService {
            settings: settings.clone(),
            serve: handler,
        };
        let read = Prefixed::new(probe, read);
        crate::xhttp_h2::serve_h2_service(read, write, &service, None);
        return;
    }
    let mut prefixed = Prefixed::new(probe, read);
    let Some((head, at)) =
        crate::proxy::read_exact_head(&mut prefixed, HEAD_LIMIT, crate::budgets::head_arrival())
    else {
        return;
    };
    let (leftover, leftover_at, read) = prefixed.into_parts();
    let mut rest = head;
    if leftover_at < leftover.len() {
        rest.extend_from_slice(&leftover[leftover_at..]);
    }
    let request = parse_request(&rest[..at]);
    let rejection = match request.as_ref() {
        Some(request) => request_status(request, settings, true),
        None => Some("400 Bad Request"),
    };
    let mut write = write;
    let response = h1_response(settings, rejection);
    if !write.write_slices(&[&response]) {
        return;
    }
    if rejection.is_some() {
        return;
    }
    let reader = Prefixed::after(rest, at, read);
    let sink = HttpSink::plain(write, None, closer);
    handler(Box::new(reader) as Box<dyn HttpRead + Send>, sink);
}

pub(crate) fn serve_h3(
    address: &str,
    identity: &ferrox_core::tls::TlsServerConfig,
    settings: &HttpSettings,
    handler: Serve,
    stop: Option<Arc<crate::proxy::Stop>>,
    v6_only: bool,
) -> Result<u16, String> {
    let mut config = crate::quic::serve_config(identity).ok_or("unreadable http h3 identity")?;
    if settings.idle_timeout_ms > 0 {
        config.set_max_idle_timeout(settings.idle_timeout_ms.max(1));
    }
    let sock = if v6_only {
        crate::quic::bind_datagram_plain_v6_only(address)
    } else {
        crate::quic::bind_datagram_plain(address)
    }
    .map_err(|error| format!("cannot bind http h3 `{address}`: {error}"))?;
    let port = sock
        .local_addr()
        .map_err(|error| format!("http h3 `{address}` has no local address: {error}"))?
        .port();
    let settings = settings.clone();
    let serve: crate::quic::Serve = Arc::new(move |stream| {
        stream.preface_h3();
        serve_h3_one(&stream, &settings, &handler);
    });
    let stop_flag = stop.as_ref().map_or_else(
        || Arc::new(std::sync::atomic::AtomicBool::new(false)),
        |stop| stop.shared(),
    );
    std::thread::Builder::new()
        .name("v2ray-http3".to_owned())
        .spawn(move || {
            crate::quic::serve_loop(
                crate::quic::Datagram::plain(sock),
                &Arc::new(Mutex::new(config)),
                &serve,
                &stop_flag,
            );
            if let Some(stop) = stop {
                stop.mark_closed();
            }
        })
        .map_err(|error| format!("http h3 listener: {error}"))?;
    Ok(port)
}

fn serve_h3_one(stream: &crate::quic::QuicStream, settings: &HttpSettings, handler: &Serve) {
    let wire = crate::xhttp_h3::Wire::Server(stream.clone());
    let mut reader = crate::xhttp_h3::H3Reader::new(wire.clone());
    let Ok(Some(head)) = reader.read_head() else {
        stream.close();
        return;
    };
    let request = parse_request_h3(&head);
    let rejection = match request.as_ref() {
        Some(request) if request.host.is_empty() && !settings.hosts.is_empty() => {
            Some("400 Bad Request")
        }
        Some(request) => request_status(request, settings, false),
        None => Some("400 Bad Request"),
    };
    if let Some(status) = rejection {
        let code = status.split_ascii_whitespace().next().unwrap_or("404");
        let sent = if status.starts_with("413 ") {
            let fields = response_fields(settings, code);
            let borrowed = borrowed_fields(&fields);
            crate::xhttp_h3::send_response_headers(&wire, &borrowed)
        } else {
            crate::xhttp_h3::send_response_headers(&wire, &[(":status", code)])
        };
        if sent {
            wire.fin();
        } else {
            stream.close();
        }
        return;
    }
    let fields = response_fields(settings, "200");
    let borrowed = borrowed_fields(&fields);
    if !crate::xhttp_h3::send_response_headers(&wire, &borrowed) {
        stream.close();
        return;
    }
    let out = crate::xhttp_h3::H3StreamOut::new(wire, stream.owner());
    let sink = HttpSink::h3(out);
    let serve = Arc::clone(handler);
    crate::proxy::spawn_carried(move || {
        serve(Box::new(reader) as Box<dyn HttpRead + Send>, sink);
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    fn settings() -> HttpSettings {
        HttpSettings {
            hosts: vec!["edge.test".to_owned()],
            path: "/carrier".to_owned(),
            method: "POST".to_owned(),
            headers: vec![
                ("Host".to_owned(), "header.test".to_owned()),
                ("X-Test".to_owned(), "one".to_owned()),
            ],
            ..HttpSettings::default()
        }
    }

    #[test]
    fn h1_request_keeps_configured_host_and_method() {
        let request = h1_request(&settings(), "127.0.0.1");
        let text = std::str::from_utf8(&request).expect("ascii");
        assert!(text.starts_with("POST /carrier HTTP/1.1\r\nHost: header.test\r\n"));
        assert!(text.contains("X-Test: one\r\n"));
        assert_eq!(text.matches("Host:").count(), 1);
        assert!(text.ends_with("\r\n\r\n"));

        let fallback = HttpSettings::default();
        let request = h1_request(&fallback, "2001:db8::1");
        let text = std::str::from_utf8(&request).expect("ascii");
        assert!(text.starts_with("PUT / HTTP/1.1\r\nHost: [2001:db8::1]\r\n\r\n"));

        let mut escaped = settings();
        escaped.path = "/carrier a%2fb?q#".to_owned();
        let request = h1_request(&escaped, "127.0.0.1");
        let text = std::str::from_utf8(&request).expect("ascii");
        assert!(text.starts_with("POST /carrier%20a%2fb%3Fq%23 HTTP/1.1\r\n"));
    }

    #[test]
    fn h3_request_block_uses_qpack_fields() {
        let block = h3_request_block(&settings());
        let fields = ferrox_core::foxy::hpack::qpack_fields(&block).expect("qpack fields");
        let pairs: Vec<(&[u8], &[u8])> = fields
            .iter()
            .map(|(name, value)| (name.as_slice(), value.as_slice()))
            .collect();
        assert!(pairs.contains(&(&b":method"[..], &b"POST"[..])));
        assert!(pairs.contains(&(&b":path"[..], &b"/carrier"[..])));
        assert!(pairs.contains(&(&b":scheme"[..], &b"https"[..])));
        assert!(pairs.contains(&(&b":authority"[..], &b"edge.test"[..])));
        assert!(pairs.contains(&(&b"x-test"[..], &b"one"[..])));
        assert!(!pairs.iter().any(|(name, _)| *name == b"host"));
    }

    #[test]
    fn request_status_validates_host_path_method_and_escaping() {
        let request = parse_request(b"POST /carrier%2Fone?q=1 HTTP/1.1\r\nHost: edge.test\r\n\r\n")
            .expect("request");
        assert_eq!(request.host, b"edge.test");
        assert_eq!(decode_path(request.target).expect("path"), b"/carrier/one");
        assert_eq!(request_status(&request, &settings(), true), None);

        let missing_host = parse_request(b"GET /carrier HTTP/1.1\r\n\r\n");
        assert!(missing_host.is_none());
        let http10 =
            parse_request(b"GET /carrier HTTP/1.0\r\n\r\n").expect("http/1.0 without host");
        assert_eq!(http10.host, b"");
        assert_eq!(
            request_status(&http10, &HttpSettings::default(), true),
            None
        );

        let wrong_host =
            parse_request(b"GET /carrier HTTP/1.1\r\nHost: other.test\r\n\r\n").expect("request");
        assert_eq!(
            request_status(&wrong_host, &settings(), true),
            Some("400 Bad Request")
        );
        let wrong_path =
            parse_request(b"GET /other HTTP/1.1\r\nHost: edge.test\r\n\r\n").expect("request");
        assert_eq!(
            request_status(&wrong_path, &settings(), true),
            Some("404 Not Found")
        );
        let wrong_method =
            parse_request(b"GET /carrier HTTP/1.1\r\nHost: edge.test\r\n\r\n").expect("request");
        assert_eq!(
            request_status(&wrong_method, &settings(), true),
            Some("404 Not Found")
        );
        let bad_escape =
            parse_request(b"GET /carrier%2 HTTP/1.1\r\nHost: edge.test\r\n\r\n").expect("request");
        assert_eq!(
            request_status(&bad_escape, &settings(), true),
            Some("400 Bad Request")
        );
        let largest = parse_request(
            b"POST /carrier HTTP/1.1\r\nHost: edge.test\r\nContent-Length: 73728\r\n\r\n",
        )
        .expect("request");
        assert_eq!(request_status(&largest, &settings(), true), None);
        let oversized = parse_request(
            b"POST /carrier HTTP/1.1\r\nHost: edge.test\r\nContent-Length: 73729\r\n\r\n",
        )
        .expect("request");
        assert_eq!(
            request_status(&oversized, &settings(), true),
            Some("413 Request Entity Too Large")
        );
        assert!(
            parse_request(
                b"POST /carrier HTTP/1.1\r\nHost: edge.test\r\nContent-Length: 1x\r\n\r\n"
            )
            .is_none()
        );
    }

    #[test]
    fn parse_request_rejects_malformed_request_lines_and_headers() {
        for raw in [
            b"GET  /carrier HTTP/1.1\r\nHost: edge.test\r\n\r\n".as_slice(),
            b"GET /carrier HTTP/1.2\r\nHost: edge.test\r\n\r\n",
            b"GET /carrier HTTP/1.1\r\nHost: edge.test\r\nNoColon\r\n\r\n",
            b"GET /carrier HTTP/1.1\r\nBad Name: x\r\nHost: edge.test\r\n\r\n",
            b"GET /carrier HTTP/1.1\r\nHost: edge.test\r\nHost: edge.test\r\n\r\n",
            b"GET /carrier HTTP/1.1\r\nHost: edge.test\r\nX-Test: a\rb\r\n\r\n",
        ] {
            assert!(parse_request(raw).is_none(), "{raw:?}");
        }
    }

    #[test]
    fn h1_response_carries_configured_headers_on_413_only() {
        let too_large = String::from_utf8(h1_response(
            &settings(),
            Some("413 Request Entity Too Large"),
        ))
        .expect("ascii");
        assert!(too_large.starts_with("HTTP/1.1 413 Request Entity Too Large\r\n"));
        assert!(too_large.contains("Cache-Control: no-store\r\n"));
        assert!(too_large.contains("X-Test: one\r\n"));
        assert!(too_large.ends_with("Content-Length: 0\r\nConnection: close\r\n\r\n"));

        let not_found =
            String::from_utf8(h1_response(&settings(), Some("404 Not Found"))).expect("ascii");
        assert!(not_found.starts_with("HTTP/1.1 404 Not Found\r\n"));
        assert!(!not_found.contains("X-Test:"));
        assert!(!not_found.contains("Cache-Control:"));
    }

    #[test]
    fn h1_response_does_not_duplicate_framing_headers() {
        let mut configured = settings();
        configured.headers = vec![
            ("Content-Length".to_owned(), "5".to_owned()),
            ("Connection".to_owned(), "keep-alive".to_owned()),
            ("Transfer-Encoding".to_owned(), "chunked".to_owned()),
            ("X-Test".to_owned(), "one".to_owned()),
        ];
        let response = String::from_utf8(h1_response(&configured, None)).expect("ascii");
        assert_eq!(response.matches("Content-Length:").count(), 0);
        assert!(!response.contains("Connection:"));
        assert!(!response.contains("Transfer-Encoding:"));
        assert!(response.contains("X-Test: one\r\n"));
    }

    #[test]
    fn h2_request_headers_drop_hop_by_hop_and_keep_te() {
        let mut configured = settings();
        configured.headers = vec![
            ("Proxy-Connection".to_owned(), "keep-alive".to_owned()),
            ("Content-Length".to_owned(), "5".to_owned()),
            ("Connection".to_owned(), "close".to_owned()),
            ("TE".to_owned(), "trailers".to_owned()),
            ("X-Test".to_owned(), "two".to_owned()),
        ];
        let block = h2_request_block(&configured, "https");
        let mut decoder = crate::h2::Decoder::default();
        let mut fields = Vec::new();
        decoder
            .decode(&block, &mut |name, value| {
                fields.push((
                    String::from_utf8_lossy(name).into_owned(),
                    String::from_utf8_lossy(value).into_owned(),
                ));
            })
            .expect("header block");
        assert!(fields.contains(&("te".to_owned(), "trailers".to_owned())));
        assert!(fields.contains(&("x-test".to_owned(), "two".to_owned())));
        assert!(!fields.iter().any(|(name, _)| matches!(
            name.as_str(),
            "proxy-connection" | "content-length" | "connection" | "host"
        )));
    }

    #[test]
    fn h2_response_fields_carry_configured_headers_on_413_only() {
        let too_large = response_fields(&settings(), "413");
        assert!(too_large.contains(&(":status".to_owned(), "413".to_owned())));
        assert!(too_large.contains(&("cache-control".to_owned(), "no-store".to_owned())));
        assert!(too_large.contains(&("x-test".to_owned(), "one".to_owned())));
        assert!(!too_large.iter().any(|(name, _)| name == "host"));
    }

    #[test]
    fn h2_response_keeps_repeated_headers_and_drops_framing() {
        let mut configured = settings();
        configured.headers = vec![
            ("X-List".to_owned(), "one".to_owned()),
            ("X-List".to_owned(), "two".to_owned()),
            ("Content-Length".to_owned(), "5".to_owned()),
            ("Connection".to_owned(), "close".to_owned()),
        ];
        let fields = response_fields(&configured, "200");
        let repeated: Vec<&str> = fields
            .iter()
            .filter(|(name, _)| name == "x-list")
            .map(|(_, value)| value.as_str())
            .collect();
        assert_eq!(repeated, ["one", "two"]);
        assert!(!fields.iter().any(|(name, _)| name == "content-length"));
        assert!(!fields.iter().any(|(name, _)| name == "connection"));
    }

    #[test]
    fn h1_response_strips_its_head_and_keeps_payload() {
        let mut response = H1Response {
            read: std::io::Cursor::new(
                b"HTTP/1.1 200 OK\r\nCache-Control: no-store\r\n\r\npayload".to_vec(),
            ),
            state: H1State::Unread,
        };
        let mut out = Vec::new();
        response.read_to_end(&mut out).expect("reads payload");
        assert_eq!(out, b"payload");

        let mut response = H1Response {
            read: std::io::Cursor::new(b"HTTP/1.1 404 Not Found\r\n\r\n".to_vec()),
            state: H1State::Unread,
        };
        let mut out = Vec::new();
        assert!(response.read_to_end(&mut out).is_err());
    }

    #[test]
    fn prefixed_after_skips_its_consumed_head_and_keeps_the_rest() {
        let head = b"HEADtail".to_vec();
        let base = head.as_ptr();
        let mut read = Prefixed::after(head, 4, std::io::Cursor::new(b"more".to_vec()));
        assert_eq!(read.prefix.as_ptr(), base, "the head buffer is kept");
        assert_eq!(read.at, 4);
        let mut out = Vec::new();
        read.read_to_end(&mut out).expect("reads tail and stream");
        assert_eq!(out, b"tailmore");
    }

    #[test]
    fn prefixed_parts_keep_the_head_buffer_and_its_offset() {
        let head = b"HEADtail".to_vec();
        let base = head.as_ptr();
        let mut read = Prefixed::new(head, std::io::Cursor::new(Vec::new()));
        let mut buf = [0u8; 4];
        read.read_exact(&mut buf).expect("reads head");
        let (rest, at, _) = read.into_parts();
        assert_eq!(rest.as_ptr(), base, "the head buffer is not copied");
        assert_eq!(at, 4);
        assert_eq!(&rest[at..], b"tail");

        let mut spent = Prefixed::new(b"HEAD".to_vec(), std::io::Cursor::new(Vec::new()));
        spent.read_exact(&mut buf).expect("reads spent head");
        let (rest, at, _) = spent.into_parts();
        assert_eq!(rest.len(), 0);
        assert_eq!(at, 0);
    }

    #[test]
    fn h1_response_keeps_the_tail_in_the_head_buffer() {
        const HEAD: &[u8] = b"HTTP/1.1 200 OK\r\nCache-Control: no-store\r\n\r\n";
        let mut response = H1Response {
            read: std::io::Cursor::new([HEAD, b"payload"].concat()),
            state: H1State::Unread,
        };
        let ((), counts) = ferrox_core::alloc_count::measure(|| {
            response.establish().expect("reads head");
        });
        assert_eq!(counts.allocs, 1, "only the head buffer allocates");
        let (rest, at) = match &response.state {
            H1State::Rest(rest, at) => (rest, *at),
            _ => panic!("established response is not rest"),
        };
        assert!(rest.starts_with(HEAD), "the head stays in the buffer");
        assert_eq!(&rest[at..], b"payload");
        let mut buf = [0u8; 16];
        let n = response.read(&mut buf).expect("reads payload");
        assert_eq!(&buf[..n], b"payload");
    }

    struct ProbeSink {
        out: Arc<Mutex<Vec<u8>>>,
        fail_first: bool,
        shutdown: Arc<AtomicBool>,
        write_shutdown: Arc<AtomicBool>,
    }

    impl Write for ProbeSink {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if self.fail_first {
                self.fail_first = false;
                return Err(std::io::ErrorKind::BrokenPipe.into());
            }
            self.out.lock().expect("out").extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl FrameWrite for ProbeSink {
        fn write_slices(&mut self, parts: &[&[u8]]) -> bool {
            if self.fail_first {
                self.fail_first = false;
                return false;
            }
            for part in parts {
                self.out.lock().expect("out").extend_from_slice(part);
            }
            true
        }

        fn shutdown_both(&mut self) {
            self.shutdown.store(true, Ordering::SeqCst);
        }

        fn shutdown_write(&mut self) {
            self.write_shutdown.store(true, Ordering::SeqCst);
        }
    }

    #[test]
    fn a_failed_first_write_keeps_the_pending_request_head() {
        let out = Arc::new(Mutex::new(Vec::new()));
        let shutdown = Arc::new(AtomicBool::new(false));
        let mut sink = HttpSink::plain(
            ProbeSink {
                out: Arc::clone(&out),
                fail_first: true,
                shutdown: Arc::clone(&shutdown),
                write_shutdown: Arc::new(AtomicBool::new(false)),
            },
            Some(b"HEAD\r\n\r\n".to_vec()),
            Arc::new(|| {}),
        );
        assert!(sink.write(b"first").is_err());
        sink.write_all(b"second").expect("second write");
        assert_eq!(&out.lock().expect("out")[..], b"HEAD\r\n\r\nsecond");
    }

    struct ReadySink {
        result: Result<usize, std::io::ErrorKind>,
        calls: Arc<AtomicBool>,
    }

    impl Write for ReadySink {
        fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
            Ok(0)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl FrameWrite for ReadySink {
        fn write_slices(&mut self, _parts: &[&[u8]]) -> bool {
            false
        }

        fn write_ready(&mut self, _parts: &[&[u8]]) -> Option<std::io::Result<usize>> {
            self.calls.store(true, Ordering::SeqCst);
            Some(self.result.map_err(std::io::Error::from))
        }
    }

    #[test]
    fn a_timed_out_plain_http_offer_parks_the_lane() {
        let calls = Arc::new(AtomicBool::new(false));
        let sink = HttpSink::plain(
            ReadySink {
                result: Err(std::io::ErrorKind::WouldBlock),
                calls: Arc::clone(&calls),
            },
            None,
            Arc::new(|| {}),
        );
        assert!(matches!(sink.push_ready(b"payload"), Push::Parked));
        assert!(calls.load(Ordering::SeqCst));
    }

    #[test]
    fn a_partial_plain_http_offer_reports_the_taken_prefix() {
        let calls = Arc::new(AtomicBool::new(false));
        let sink = HttpSink::plain(
            ReadySink {
                result: Ok(3),
                calls: Arc::clone(&calls),
            },
            None,
            Arc::new(|| {}),
        );
        assert!(matches!(sink.push_ready(b"payload"), Push::Took(3)));
        assert!(calls.load(Ordering::SeqCst));
    }

    #[test]
    fn upload_done_flushes_the_pending_request_head_before_closing_write() {
        let out = Arc::new(Mutex::new(Vec::new()));
        let write_shutdown = Arc::new(AtomicBool::new(false));
        let sink = HttpSink::plain(
            ProbeSink {
                out: Arc::clone(&out),
                fail_first: false,
                shutdown: Arc::new(AtomicBool::new(false)),
                write_shutdown: Arc::clone(&write_shutdown),
            },
            Some(b"HEAD\r\n\r\n".to_vec()),
            Arc::new(|| {}),
        );
        sink.upload_done();
        assert_eq!(&out.lock().expect("out")[..], b"HEAD\r\n\r\n");
        assert!(write_shutdown.load(Ordering::SeqCst));
    }

    #[test]
    fn closed_http_sink_rejects_later_writes() {
        let sink = HttpSink::plain(
            Capture(Arc::new(Mutex::new(Vec::new()))),
            None,
            Arc::new(|| {}),
        );
        sink.close();
        let mut sink = sink;
        assert!(sink.write(b"late").is_err());
        assert!(!sink.write_slices(&[b"late"]));
        assert!(!sink.send(b"late"));
        assert!(matches!(sink.push_ready(b"late"), Push::Lost));
    }

    #[test]
    fn dropping_the_last_sink_closes_the_transport_once() {
        let out = Arc::new(Mutex::new(Vec::new()));
        let shutdown = Arc::new(AtomicBool::new(false));
        let closed = Arc::new(AtomicBool::new(false));
        let closed_flag = Arc::clone(&closed);
        let sink = HttpSink::plain(
            ProbeSink {
                out,
                fail_first: false,
                shutdown: Arc::clone(&shutdown),
                write_shutdown: Arc::new(AtomicBool::new(false)),
            },
            None,
            Arc::new(move || {
                assert!(!closed_flag.swap(true, Ordering::SeqCst));
            }),
        );
        let clone = sink.clone();
        drop(sink);
        assert!(!shutdown.load(Ordering::SeqCst));
        drop(clone);
        assert!(shutdown.load(Ordering::SeqCst));
        assert!(closed.load(Ordering::SeqCst));
    }

    #[test]
    fn upload_done_half_closes_a_plain_carrier_once() {
        let out = Arc::new(Mutex::new(Vec::new()));
        let shutdown = Arc::new(AtomicBool::new(false));
        let write_shutdown = Arc::new(AtomicBool::new(false));
        let sink = HttpSink::plain(
            ProbeSink {
                out,
                fail_first: false,
                shutdown: Arc::clone(&shutdown),
                write_shutdown: Arc::clone(&write_shutdown),
            },
            None,
            Arc::new(|| {}),
        );
        sink.upload_done();
        sink.upload_done();
        assert!(write_shutdown.load(Ordering::SeqCst));
        assert!(!shutdown.load(Ordering::SeqCst));
        drop(sink);
        assert!(shutdown.load(Ordering::SeqCst));
    }

    struct Capture(Arc<Mutex<Vec<u8>>>);

    impl Write for Capture {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("out").extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl FrameWrite for Capture {
        fn write_slices(&mut self, parts: &[&[u8]]) -> bool {
            let mut out = self.0.lock().expect("out");
            for part in parts {
                out.extend_from_slice(part);
            }
            true
        }
    }

    fn h2_frames(bytes: &[u8]) -> Vec<(u8, u8, u32)> {
        let mut frames = Vec::new();
        let mut at = 0;
        while at + 9 <= bytes.len() {
            let len = usize::from(bytes[at]) << 16
                | usize::from(bytes[at + 1]) << 8
                | usize::from(bytes[at + 2]);
            let kind = bytes[at + 3];
            let flags = bytes[at + 4];
            let sid =
                u32::from_be_bytes([bytes[at + 5], bytes[at + 6], bytes[at + 7], bytes[at + 8]]);
            frames.push((kind, flags, sid));
            at += 9 + len;
        }
        frames
    }

    fn client_h2_frames(bytes: &[u8]) -> Vec<(u8, u8, u32)> {
        let preface = bytes
            .strip_prefix(MAGIC)
            .expect("the client connection starts with its preface");
        h2_frames(preface)
    }

    #[test]
    fn upload_done_ends_an_h2_request_once() {
        let out = Arc::new(Mutex::new(Vec::new()));
        let client = H2Client::new(
            std::io::Cursor::new(Vec::new()),
            Capture(Arc::clone(&out)),
            None,
        )
        .expect("client");
        let block = crate::h2::block_encode(&[
            (":method", "POST"),
            (":path", "/carrier"),
            (":scheme", "https"),
            (":authority", "edge.test"),
        ]);
        let (_reader, stream) = client
            .open_unowned_result(&block, false, Instant::now() + Duration::from_secs(1))
            .expect("stream");
        let sink = HttpSink::h2(stream);
        sink.upload_done();
        sink.upload_done();
        sink.close();
        drop(sink);
        let frames = client_h2_frames(&out.lock().expect("out"));
        assert_eq!(
            frames
                .iter()
                .filter(|(kind, flags, sid)| *kind == 0 && flags & 1 != 0 && *sid == 1)
                .count(),
            1,
            "upload_done must send one END_STREAM: {frames:?}"
        );
    }

    #[test]
    fn h2_sink_batches_a_small_scatter_without_allocation() {
        let out = Arc::new(Mutex::new(Vec::new()));
        let client = H2Client::new(
            std::io::Cursor::new(Vec::new()),
            Capture(Arc::clone(&out)),
            None,
        )
        .expect("client");
        let block = crate::h2::block_encode(&[
            (":method", "POST"),
            (":path", "/carrier"),
            (":scheme", "https"),
            (":authority", "edge.test"),
        ]);
        let (_reader, stream) = client
            .open_unowned_result(&block, false, Instant::now() + Duration::from_secs(1))
            .expect("stream");
        let mut sink = HttpSink::h2(stream);
        let parts = [
            b"head".as_slice(),
            b"one".as_slice(),
            b"two".as_slice(),
            b"three".as_slice(),
            b"body".as_slice(),
        ];
        // Warm the platform mutexes the first write locks.
        assert!(sink.write_slices(&parts));
        out.lock().expect("out").clear();
        out.lock().expect("out").reserve(4096);
        let (sent, counts) = ferrox_core::alloc_count::measure(|| sink.write_slices(&parts));
        assert!(sent);
        assert_eq!(counts.allocs, 0, "a small scatter stays on the stack");
    }

    struct Offer {
        data: Vec<u8>,
        at: usize,
        gate: Arc<(Mutex<bool>, std::sync::Condvar)>,
    }

    impl Read for Offer {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.at < self.data.len() {
                let n = (self.data.len() - self.at).min(buf.len());
                buf[..n].copy_from_slice(&self.data[self.at..self.at + n]);
                self.at += n;
                return Ok(n);
            }
            let (lock, ready) = &*self.gate;
            let mut released = lock.lock().expect("gate");
            while !*released {
                released = ready.wait(released).expect("gate");
            }
            Ok(0)
        }
    }

    fn h2_response_status(bytes: &[u8]) -> Option<String> {
        let mut at = 0;
        while at + 9 <= bytes.len() {
            let len = usize::from(bytes[at]) << 16
                | usize::from(bytes[at + 1]) << 8
                | usize::from(bytes[at + 2]);
            let kind = bytes[at + 3];
            let sid =
                u32::from_be_bytes([bytes[at + 5], bytes[at + 6], bytes[at + 7], bytes[at + 8]]);
            if kind == 1 && sid == 1 && at + 9 + len <= bytes.len() {
                let mut status = None;
                crate::h2::Decoder::default().decode(
                    &bytes[at + 9..at + 9 + len],
                    &mut |name, value| {
                        if name == b":status" {
                            status = Some(String::from_utf8_lossy(value).into_owned());
                        }
                    },
                )?;
                return status;
            }
            at += 9 + len;
        }
        None
    }

    fn h2_request_response(block: &[u8]) -> Vec<u8> {
        let mut data = Vec::new();
        data.extend_from_slice(MAGIC);
        data.extend_from_slice(&[0, 0, 0, 4, 0, 0, 0, 0, 0]);
        data.extend_from_slice(&crate::h2::frame_head(block.len(), 1, 4, 1));
        data.extend_from_slice(block);
        let out = Arc::new(Mutex::new(Vec::new()));
        let gate = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
        let service = HttpService {
            settings: settings(),
            serve: Arc::new(|_, _| {}),
        };
        let reader = Offer {
            data,
            at: 0,
            gate: Arc::clone(&gate),
        };
        let writer = Capture(Arc::clone(&out));
        let server = std::thread::spawn(move || {
            crate::xhttp_h2::serve_h2_service(reader, writer, &service, None);
        });
        let mut responded = false;
        for _ in 0..200 {
            if h2_response_status(&out.lock().expect("out")).is_some() {
                responded = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        {
            let (lock, ready) = &*gate;
            *lock.lock().expect("gate") = true;
            ready.notify_all();
        }
        server.join().expect("server");
        assert!(responded, "no h2 response was sent");
        out.lock().expect("out").clone()
    }

    fn rejected_h2_request(block: &[u8]) -> Vec<u8> {
        let mut data = Vec::new();
        data.extend_from_slice(MAGIC);
        data.extend_from_slice(&[0, 0, 0, 4, 0, 0, 0, 0, 0]);
        data.extend_from_slice(&crate::h2::frame_head(block.len(), 1, 4, 1));
        data.extend_from_slice(block);
        let out = Arc::new(Mutex::new(Vec::new()));
        let gate = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
        let service = HttpService {
            settings: settings(),
            serve: Arc::new(|_, _| {}),
        };
        let reader = Offer {
            data,
            at: 0,
            gate: Arc::clone(&gate),
        };
        let writer = Capture(Arc::clone(&out));
        let server = std::thread::spawn(move || {
            crate::xhttp_h2::serve_h2_service(reader, writer, &service, None);
        });
        let mut reset = false;
        for _ in 0..200 {
            if h2_frames(&out.lock().expect("out"))
                .iter()
                .any(|(kind, _, sid)| *kind == 3 && *sid == 1)
            {
                reset = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        {
            let (lock, ready) = &*gate;
            *lock.lock().expect("gate") = true;
            ready.notify_all();
        }
        server.join().expect("server");
        assert!(reset, "a rejected open request stream was not reset");
        out.lock().expect("out").clone()
    }

    /// A rejected h2 request whose body is still open must end its response and reset the request
    /// stream, or every later DATA frame stays queued for a reader nobody kept.
    #[test]
    fn a_rejected_h2_request_without_end_stream_is_reset() {
        let block = crate::h2::block_encode(&[
            (":method", "POST"),
            (":path", "/wrong"),
            (":scheme", "http"),
            (":authority", "edge.test"),
        ]);
        let bytes = rejected_h2_request(&block);
        assert!(
            h2_frames(&bytes)
                .iter()
                .any(|(kind, _, sid)| *kind == 3 && *sid == 1)
        );
    }

    #[test]
    fn an_oversized_h2_content_length_is_accepted_without_a_reset() {
        let block = crate::h2::block_encode(&[
            (":method", "POST"),
            (":path", "/carrier"),
            (":scheme", "http"),
            (":authority", "edge.test"),
            ("content-length", "73729"),
        ]);
        let bytes = h2_request_response(&block);
        assert_eq!(h2_response_status(&bytes).as_deref(), Some("200"));
        assert!(
            !h2_frames(&bytes)
                .iter()
                .any(|(kind, _, sid)| *kind == 3 && *sid == 1)
        );
    }

    #[test]
    fn http_pools_partition_by_identity_and_settings() {
        let server: SocketAddr = "127.0.0.1:443".parse().expect("address");
        let tls = Arc::new(ferrox_core::tls::TlsConfig::default());
        let identity = crate::xmux::Identity::Tls(Arc::as_ptr(&tls) as usize);
        let first = pool(
            server,
            "edge.test",
            &settings(),
            identity.clone(),
            None,
            Some(Arc::clone(&tls)),
        );
        let again = pool(
            server,
            "edge.test",
            &settings(),
            identity,
            None,
            Some(Arc::clone(&tls)),
        );
        assert!(Arc::ptr_eq(&first.0, &again.0));
        let mut changed = settings();
        changed.path = "/other".to_owned();
        let other = pool(
            server,
            "edge.test",
            &changed,
            crate::xmux::Identity::Reality {
                server_name: "reality.test".to_owned(),
                public_key: [1; 32],
                short_id: [2; 8],
                fingerprint: "chrome".to_owned(),
                mldsa65_verify: None,
            },
            None,
            None,
        );
        assert!(!Arc::ptr_eq(&first.0, &other.0));
    }

    #[test]
    fn h3_pools_partition_by_tls_identity_and_settings() {
        let server: SocketAddr = "127.0.0.1:443".parse().expect("address");
        let tls = Arc::new(ferrox_core::tls::TlsConfig::default());
        let mut h3 = settings();
        h3.h3 = true;
        let first = h3_pool(server, "edge.test", &h3, &tls);
        let again = h3_pool(server, "edge.test", &h3, &tls);
        assert!(Arc::ptr_eq(&first.0, &again.0));
        let other_tls = h3_pool(
            server,
            "edge.test",
            &h3,
            &Arc::new(ferrox_core::tls::TlsConfig::default()),
        );
        assert!(!Arc::ptr_eq(&first.0, &other_tls.0));
        let mut changed = h3;
        changed.path = "/other".to_owned();
        let other_settings = h3_pool(server, "edge.test", &changed, &tls);
        assert!(!Arc::ptr_eq(&first.0, &other_settings.0));
    }
}
