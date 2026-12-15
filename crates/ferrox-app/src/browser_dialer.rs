use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

use base64::Engine as _;

use crate::conn::Connection;
use crate::json::{self, Json};
use crate::proxy::WindowRead;
use crate::ws::{WsReader, WsWriter};

const PAGE: &str = include_str!("browser_dialer.html");
const POOL: usize = 256;
const TASK: Duration = Duration::from_secs(8);
const TASK_TOTAL: Duration = Duration::from_secs(16);
const CONNECTIONS: usize = 512;
const CLOSE: Duration = Duration::from_millis(500);
const HEAD_LIMIT: usize = 16 * 1024;

static BRIDGE: OnceLock<Option<Arc<Bridge>>> = OnceLock::new();

pub(crate) fn active() -> bool {
    bridge().is_some()
}

fn bridge() -> Option<&'static Arc<Bridge>> {
    BRIDGE.get_or_init(start_from_env).as_ref()
}

fn start_from_env() -> Option<Arc<Bridge>> {
    let addr = std::env::var("xray.browser.dialer")
        .ok()
        .or_else(|| std::env::var("XRAY_BROWSER_DIALER").ok())?;
    if addr.trim().is_empty() {
        return None;
    }
    if let Some(bridge) = Bridge::start(addr.trim()) {
        Some(bridge)
    } else {
        eprintln!("browser dialer: cannot listen on {addr}");
        None
    }
}

struct Slot {
    reader: WsReader<Connection>,
    writer: WsWriter,
    /// The connection this slot was queued for stays counted until its relay closes, not merely until its head is read.
    live: Live,
}

/// A downlink reader that holds the page slot until the relay drops it.
pub(crate) struct KeepRead<R> {
    inner: R,
    _live: Live,
}

impl<R: Read> Read for KeepRead<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.inner.read(buf)
    }
}

impl<R: WindowRead> WindowRead for KeepRead<R> {
    fn read_window(&mut self) -> std::io::Result<crate::proxy::Window<'_>> {
        self.inner.read_window()
    }

    fn parks_on_timeout(&self) -> bool {
        self.inner.parks_on_timeout()
    }

    fn set_head_progress(&mut self, progress: Arc<AtomicU64>) {
        self.inner.set_head_progress(progress);
    }

    fn awaits_head(&self) -> bool {
        self.inner.awaits_head()
    }
}

impl KeepRead<WsReader<Connection>> {
    pub(crate) fn set_poll(&mut self, every: Option<Duration>) {
        self.inner.set_poll(every);
    }
}

struct Live(Arc<Bridge>);

impl Drop for Live {
    fn drop(&mut self) {
        self.0.live.fetch_sub(1, Ordering::Relaxed);
    }
}

pub(crate) struct Bridge {
    #[cfg_attr(not(test), allow(dead_code, reason = "the page port is a test hook"))]
    addr: SocketAddr,
    token: String,
    opener: Mutex<Option<String>>,
    page: String,
    queue: Mutex<VecDeque<Slot>>,
    ready: Condvar,
    live: AtomicUsize,
}

impl Bridge {
    pub(crate) fn start(addr: &str) -> Option<Arc<Self>> {
        let mut listener = None;
        let mut narrowed_wildcard = false;
        for candidate in crate::sockopt::resolve_bind_addrs(addr).ok()? {
            // Narrow an unspecified candidate to loopback BEFORE binding: bind-then-rebind would release the port in between for a squatter to claim and receive the token page.
            let bind_addr = if candidate.ip().is_unspecified() {
                SocketAddr::new(
                    if candidate.is_ipv4() {
                        IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
                    } else {
                        IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
                    },
                    candidate.port(),
                )
            } else {
                candidate
            };
            if let Ok(bound) = TcpListener::bind(bind_addr) {
                // Only a successful bind of a narrowed candidate earns the wildcard line below; a failed narrowed candidate followed by a literal bind must not claim both messages.
                narrowed_wildcard = candidate.ip().is_unspecified();
                listener = Some(bound);
                break;
            }
        }
        let listener = listener?;
        let local = listener.local_addr().ok()?;
        if narrowed_wildcard {
            eprintln!("browser dialer: {addr} is a wildcard bind; the bridge listens on {local}");
        }
        // The page carries the token and the dialer trusts that page with every request header and payload, so a bridge the network can reach would hand a dial proxy to anyone who opens the port. The reference's page runs beside the proxy, on loopback.
        let listener = if local.ip().is_loopback() {
            listener
        } else {
            eprintln!(
                "browser dialer: {local} is not a loopback address; the page holds the only credential, so the bridge refuses to serve it"
            );
            return None;
        };
        let token = uuid_v4()?;
        let opener_secret = uuid_v4()?;
        let bridge = Arc::new(Self {
            addr: local,
            page: PAGE.to_owned(),
            token,
            opener: Mutex::new(Some(opener_secret.clone())),
            queue: Mutex::new(VecDeque::new()),
            ready: Condvar::new(),
            live: AtomicUsize::new(0),
        });
        eprintln!("browser dialer: open http://{local}/?open={opener_secret}");
        let worker = Arc::clone(&bridge);
        std::thread::Builder::new()
            .name("browser-dialer".to_owned())
            .spawn(move || worker.accept(&listener))
            .ok()?;
        Some(bridge)
    }

    #[cfg_attr(not(test), allow(dead_code, reason = "the page port is a test hook"))]
    pub(crate) fn addr(&self) -> SocketAddr {
        self.addr
    }

    #[cfg_attr(not(test), allow(dead_code, reason = "the opener URL is a test hook"))]
    pub(crate) fn opener(&self) -> String {
        self.opener
            .lock()
            .ok()
            .and_then(|guard| guard.clone())
            .unwrap_or_default()
    }

    fn accept(self: Arc<Self>, listener: &TcpListener) {
        for stream in listener.incoming() {
            let Ok(stream) = stream else {
                std::thread::sleep(Duration::from_millis(10));
                continue;
            };
            if self
                .live
                .try_update(Ordering::AcqRel, Ordering::Relaxed, |live| {
                    (live < CONNECTIONS).then_some(live + 1)
                })
                .is_err()
            {
                continue;
            }
            let this = Arc::clone(&self);
            if std::thread::Builder::new()
                .name("browser-page".to_owned())
                .spawn(move || {
                    let live = Live(Arc::clone(&this));
                    this.serve(live, Connection::Tcp(stream));
                })
                .is_err()
            {
                self.live.fetch_sub(1, Ordering::Relaxed);
            }
        }
    }

    fn serve(&self, live: Live, mut stream: Connection) {
        let Some((head, at)) = crate::proxy::read_http_head_kept(
            &mut stream,
            HEAD_LIMIT,
            crate::budgets::head_arrival(),
        ) else {
            return;
        };
        let Some(target) = request_target(&head[..at]) else {
            return;
        };
        if self.addr.ip().is_loopback() {
            let allowed = request_host(&head[..at]).is_some_and(host_is_loopback);
            if !allowed {
                let _ = stream.write_all(
                    b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
                let _ = stream.shutdown(Shutdown::Both);
                return;
            }
        }
        if target.split('?').next() == Some("/websocket") {
            // A browser always sends Origin on a WebSocket handshake: when present it must name this bridge itself, so same-host loopback web content cannot ride the ambient session cookie into a page slot.
            let origin_ok = std::str::from_utf8(&head[..at])
                .ok()
                .and_then(|text| {
                    text.split("\r\n").skip(1).find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        name.trim()
                            .eq_ignore_ascii_case("origin")
                            .then_some(value.trim())
                    })
                })
                .is_none_or(|origin| origin_matches_bridge(origin, self.addr));
            if !origin_ok {
                let _ = stream.write_all(
                    b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
                let _ = stream.shutdown(Shutdown::Both);
                return;
            }
            if !self.has_session(&head[..at]) {
                let _ = stream.write_all(
                    b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
                let _ = stream.shutdown(Shutdown::Both);
                return;
            }
            let Some((reader, writer)) = crate::ws::accept_head(stream, head, at, "/websocket")
            else {
                return;
            };
            self.push(live, reader, writer);
            return;
        }
        if let Some(given) = opener_param(target) {
            if self.redeem_opener(given) {
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: default-src 'none'; script-src 'unsafe-inline'; connect-src http: https: ws: wss:\r\nSet-Cookie: bd={}; HttpOnly; Path=/; SameSite=Strict\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    self.token,
                    self.page.len(),
                    self.page
                );
                let _ = stream.write_all(response.as_bytes());
            } else {
                let _ = stream.write_all(
                    b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            }
            let _ = stream.shutdown(Shutdown::Both);
            return;
        }
        if !self.has_session(&head[..at]) {
            let body = "browser dialer: open the one-time URL printed by ferrox to use this page\n";
            let _ = stream.write_all(
                format!(
                    "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            );
            let _ = stream.shutdown(Shutdown::Both);
            return;
        }
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: default-src 'none'; script-src 'unsafe-inline'; connect-src http: https: ws: wss:\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            self.page.len(),
            self.page
        );
        let _ = stream.write_all(response.as_bytes());
        let _ = stream.shutdown(Shutdown::Both);
    }

    fn redeem_opener(&self, given: &str) -> bool {
        let Ok(mut opener) = self.opener.lock() else {
            return false;
        };
        let Some(expected) = opener.as_deref() else {
            return false;
        };
        if crate::proxy::constant_time_eq(given.as_bytes(), expected.as_bytes()) {
            opener.take();
            true
        } else {
            false
        }
    }

    fn has_session(&self, head: &[u8]) -> bool {
        let Some(cookie) = request_header(head, "cookie") else {
            return false;
        };
        cookie.split(';').any(|part| {
            part.trim().strip_prefix("bd=").is_some_and(|value| {
                crate::proxy::constant_time_eq(value.as_bytes(), self.token.as_bytes())
            })
        })
    }

    fn push(&self, live: Live, reader: WsReader<Connection>, writer: WsWriter) {
        let mut slot = Some(Slot {
            reader,
            writer,
            live,
        });
        let queued = {
            let Ok(mut queue) = self.queue.lock() else {
                return;
            };
            if queue.len() < POOL {
                if let Some(slot) = slot.take() {
                    queue.push_back(slot);
                    self.ready.notify_one();
                }
                true
            } else {
                false
            }
        };
        if !queued && let Some(mut slot) = slot {
            hang_up(&mut slot.writer);
        }
    }

    fn take(&self, deadline: Instant) -> Option<Slot> {
        let mut queue = self.queue.lock().ok()?;
        loop {
            if let Some(slot) = queue.pop_front() {
                return Some(slot);
            }
            let now = Instant::now();
            if now >= deadline {
                return None;
            }
            let (next, waited) = self.ready.wait_timeout(queue, deadline - now).ok()?;
            queue = next;
            if waited.timed_out() && queue.is_empty() {
                return None;
            }
        }
    }

    fn task(&self, task: &Json) -> Option<Slot> {
        let mut text = String::new();
        json::write(task, &mut text);
        let deadline = Instant::now() + TASK_TOTAL;
        loop {
            let mut slot = self.take(deadline)?;
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                slot.writer.close();
                return None;
            }
            slot.reader.set_poll(Some(left.min(TASK)));
            slot.reader.set_handshake_budget(Some(deadline));
            slot.writer.set_write_timeout(Some(left.min(TASK)));
            if !slot.writer.send_text(text.as_bytes()) {
                hang_up(&mut slot.writer);
                continue;
            }
            let ack = read_ack(&mut slot.reader, deadline);
            slot.writer.set_write_timeout(None);
            slot.reader.set_poll(None);
            slot.reader.set_handshake_budget(None);
            match ack {
                Ack::Ok => return Some(slot),
                Ack::Fail => {
                    hang_up(&mut slot.writer);
                    return None;
                }
                Ack::Closed => hang_up(&mut slot.writer),
            }
        }
    }
}

fn task(method: &str, url: String, extra: Option<Json>, stream: bool) -> Json {
    let mut fields = vec![
        ("method".to_owned(), Json::Str(method.to_owned())),
        ("url".to_owned(), Json::Str(url)),
    ];
    if let Some(extra) = extra {
        fields.push(("extra".to_owned(), extra));
    }
    fields.push(("streamResponse".to_owned(), Json::Bool(stream)));
    Json::Obj(fields)
}

fn http_extra(parts: &HeadParts) -> Option<Json> {
    let mut fields = Vec::new();
    if let Some(referrer) = &parts.referrer {
        fields.push(("referrer".to_owned(), Json::Str(referrer.clone())));
    }
    if !parts.headers.is_empty() {
        fields.push((
            "headers".to_owned(),
            Json::Obj(
                parts
                    .headers
                    .iter()
                    .map(|(name, value)| (name.clone(), Json::Str(value.clone())))
                    .collect(),
            ),
        ));
    }
    if !parts.cookies.is_empty() {
        fields.push((
            "cookies".to_owned(),
            Json::Obj(
                parts
                    .cookies
                    .iter()
                    .map(|(name, value)| (name.clone(), Json::Str(value.clone())))
                    .collect(),
            ),
        ));
    }
    if fields.is_empty() {
        None
    } else {
        Some(Json::Obj(fields))
    }
}

#[derive(Clone, Copy)]
enum Ack {
    Ok,
    Fail,
    Closed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PacketOutcome {
    NotSent,
    Unknown,
    Sent,
}

fn packet_outcome(sent: bool, ack: Ack) -> PacketOutcome {
    if !sent {
        PacketOutcome::NotSent
    } else if matches!(ack, Ack::Ok) {
        PacketOutcome::Sent
    } else {
        PacketOutcome::Unknown
    }
}

/// A page that stops reading cannot hold the dial thread: a close frame is given half a second, then the writer is left to the socket's own close.
fn hang_up(writer: &mut WsWriter) {
    writer.set_write_timeout(Some(CLOSE));
    writer.close();
    writer.set_write_timeout(None);
}

fn read_ack(reader: &mut WsReader<Connection>, deadline: Instant) -> Ack {
    let mut buf = [0u8; 2];
    let mut at = 0;
    while at < buf.len() {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Ack::Closed;
        }
        // Re-arm each wait to what is left, so a slow trickle cannot outlive the task budget.
        reader.set_poll(Some(left.min(TASK)));
        match reader.read(&mut buf[at..]) {
            Ok(0) | Err(_) => return Ack::Closed,
            Ok(n) => at += n,
        }
    }
    if buf == *b"ok" { Ack::Ok } else { Ack::Fail }
}

pub(crate) struct WsTarget<'a> {
    pub(crate) host: &'a str,
    pub(crate) port: u16,
    pub(crate) tls: bool,
    pub(crate) path: &'a str,
    pub(crate) ed: u32,
    pub(crate) first: &'a [u8],
}

pub(crate) fn dial_ws(target: &WsTarget<'_>) -> Option<(WsReader<Connection>, WsWriter)> {
    dial_ws_on(bridge()?, target)
}

fn early_fits(url: &str, first: &[u8]) -> bool {
    const RESERVE: usize = 2 * 1024;
    first
        .len()
        .saturating_mul(4)
        .div_ceil(3)
        .saturating_add(url.len())
        .saturating_add(RESERVE)
        <= HEAD_LIMIT
}

/// Whether a config host may be concatenated into a browser URL: authority delimiters, whitespace or controls would let the browser's URL parser reinterpret the authority the dial was meant for.
fn url_safe_host(host: &str) -> bool {
    let host = host.trim();
    if host.is_empty() {
        return true;
    }
    // Validate the whole string: delimiters anywhere (including after a colon) would let the browser reinterpret the authority.
    if host
        .bytes()
        .any(|byte| byte <= b' ' || byte == 0x7f || byte == b'\\')
    {
        return false;
    }
    if let Some(rest) = host.strip_prefix('[') {
        // Bracketed: `[ip]` or `[ip]:port` and nothing else.
        let Some((ip, tail)) = rest.split_once(']') else {
            return false;
        };
        let port_ok = tail.is_empty()
            || tail
                .strip_prefix(':')
                .is_some_and(|port| port.parse::<u16>().is_ok());
        return port_ok && ip.parse::<std::net::Ipv6Addr>().is_ok();
    }
    if host.contains(['@', '/', '?', '#', '[', ']', '\\']) {
        return false;
    }
    match host.split_once(':') {
        None => true,
        Some((name, port)) => {
            // One colon: the suffix must be a port. Several: the whole host must be an IPv6 literal.
            if host.matches(':').count() == 1 {
                !name.is_empty() && port.parse::<u16>().is_ok()
            } else {
                host.parse::<std::net::Ipv6Addr>().is_ok()
            }
        }
    }
}

fn url_safe_path(path: &str) -> bool {
    !path
        .bytes()
        .any(|byte| byte < b' ' || byte == 0x7f || byte == b'\\')
}

/// Whether a fully-built dial URL may be handed to the browser: no controls/backslashes anywhere, and no userinfo in the authority segment.
fn url_dialable(url: &str) -> bool {
    if url
        .bytes()
        .any(|byte| byte <= b' ' || byte == 0x7f || byte == b'\\')
    {
        return false;
    }
    match url.split_once("://") {
        Some((_, rest)) => !rest.split('/').next().unwrap_or("").contains('@'),
        None => false,
    }
}

fn dial_ws_on(bridge: &Bridge, target: &WsTarget<'_>) -> Option<(WsReader<Connection>, WsWriter)> {
    if !url_safe_host(target.host) || !url_safe_path(target.path) {
        return None;
    }
    let scheme = if target.tls { "wss" } else { "ws" };
    let path = if target.path.is_empty() {
        "/".to_owned()
    } else if target.path.starts_with('/') {
        target.path.to_owned()
    } else {
        format!("/{}", target.path)
    };
    let url = format!(
        "{scheme}://{}{path}",
        authority(target.host, target.port, target.tls)
    );
    if !url_dialable(&url) {
        return None;
    }
    let early = !target.first.is_empty()
        && target.first.len() as u64 <= u64::from(target.ed)
        && early_fits(&url, target.first);
    let extra = if early {
        Some(Json::Obj(vec![(
            "protocol".to_owned(),
            Json::Str(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(target.first)),
        )]))
    } else {
        None
    };
    let slot = bridge.task(&task("WS", url, extra, true))?;
    let Slot {
        reader,
        mut writer,
        live,
    } = slot;
    if !early && !target.first.is_empty() {
        writer.set_write_timeout(Some(TASK));
        let sent = writer.send(target.first);
        writer.set_write_timeout(None);
        if !sent {
            return None;
        }
    }
    writer.keep(crate::ws::Keep::new(Arc::new(live)));
    Some((reader, writer))
}

pub(crate) fn dial_get(url: String, parts: &HeadParts) -> Option<KeepRead<WsReader<Connection>>> {
    if !url_dialable(&url) {
        return None;
    }
    let bridge = bridge()?;
    let slot = bridge.task(&task("GET", url, http_extra(parts), true))?;
    Some(KeepRead {
        inner: slot.reader,
        _live: slot.live,
    })
}

pub(crate) fn dial_packet(
    method: &str,
    url: String,
    parts: &HeadParts,
    payload: &[u8],
) -> PacketOutcome {
    if !url_dialable(&url) {
        return PacketOutcome::NotSent;
    }
    let Some(bridge) = bridge() else {
        return PacketOutcome::NotSent;
    };
    let Some(mut slot) = bridge.task(&task(method, url, http_extra(parts), false)) else {
        return PacketOutcome::NotSent;
    };
    slot.reader.set_poll(Some(TASK));
    slot.reader
        .set_handshake_budget(Some(Instant::now() + TASK_TOTAL));
    slot.writer.set_write_timeout(Some(TASK));
    let sent = slot.writer.send(payload);
    slot.writer.set_write_timeout(None);
    let ack = if sent {
        read_ack(&mut slot.reader, Instant::now() + TASK_TOTAL)
    } else {
        Ack::Closed
    };
    match packet_outcome(sent, ack) {
        PacketOutcome::NotSent => return PacketOutcome::NotSent,
        PacketOutcome::Unknown => return PacketOutcome::Unknown,
        PacketOutcome::Sent => {}
    }
    slot.reader.set_handshake_budget(None);
    hang_up(&mut slot.writer);
    PacketOutcome::Sent
}

pub(crate) struct HeadParts {
    pub(crate) method: String,
    pub(crate) target: String,
    pub(crate) referrer: Option<String>,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) cookies: Vec<(String, String)>,
}

pub(crate) fn head_parts(head: &str) -> Option<HeadParts> {
    let (first, rest) = head.split_once("\r\n")?;
    let mut line = first.split(' ');
    let method = line.next()?.to_owned();
    let target = line.next()?.to_owned();
    let mut referrer = None;
    let mut headers = Vec::new();
    let mut cookies = Vec::new();
    for header in rest.split("\r\n") {
        if header.is_empty() {
            break;
        }
        let (name, value) = header.split_once(':')?;
        let name = name.trim();
        let value = value.trim();
        match name.to_ascii_lowercase().as_str() {
            "host" | "connection" | "content-length" | "transfer-encoding" => {}
            "referer" => referrer = Some(value.to_owned()),
            "cookie" => {
                for cookie in value.split(';') {
                    if let Some((key, value)) = cookie.trim().split_once('=') {
                        cookies.push((key.to_owned(), value.to_owned()));
                    }
                }
            }
            _ => headers.push((name.to_owned(), value.to_owned())),
        }
    }
    Some(HeadParts {
        method,
        target,
        referrer,
        headers,
        cookies,
    })
}

pub(crate) fn authority(host: &str, port: u16, tls: bool) -> String {
    let host = host.trim();
    if host.is_empty() {
        return host_port("127.0.0.1", port);
    }
    let bracketed = host.starts_with('[');
    let has_port = if bracketed {
        host.split_once("]:")
            .is_some_and(|(_, port)| port.parse::<u16>().is_ok())
    } else {
        host.matches(':').count() == 1
            && host
                .rsplit_once(':')
                .is_some_and(|(_, port)| port.parse::<u16>().is_ok())
    };
    let default = if tls { 443 } else { 80 };
    if has_port {
        return host.to_owned();
    }
    let bare = if bracketed {
        host.strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
            .unwrap_or(host)
    } else {
        host
    };
    if port == default {
        return if bare.contains(':') && !bracketed {
            bracketed_authority(bare, port)
        } else {
            host.to_owned()
        };
    }
    if bare.contains(':') {
        bracketed_authority(bare, port)
    } else {
        host_port(host, port)
    }
}

pub(crate) fn host_port(host: &str, port: u16) -> String {
    let mut out = String::with_capacity(host.len() + 6);
    out.push_str(host);
    out.push(':');
    push_port(&mut out, port);
    out
}

pub(crate) fn bracketed_authority(host: &str, port: u16) -> String {
    let mut out = String::with_capacity(host.len() + 8);
    out.push('[');
    out.push_str(host);
    out.push_str("]:");
    push_port(&mut out, port);
    out
}

fn push_port(out: &mut String, mut port: u16) {
    if port == 0 {
        out.push('0');
        return;
    }
    let mut digits = [0u8; 5];
    let mut at = 5;
    while port > 0 {
        at -= 1;
        digits[at] = b'0' + (port % 10) as u8;
        port /= 10;
    }
    out.push_str(std::str::from_utf8(&digits[at..]).expect("decimal digits are ascii"));
}

pub(crate) fn http_url(authority: &str, tls: bool, target: &str) -> String {
    let mut out = String::with_capacity(authority.len() + target.len() + 8);
    out.push_str("http");
    if tls {
        out.push('s');
    }
    out.push_str("://");
    out.push_str(authority);
    out.push_str(target);
    out
}

fn request_target(head: &[u8]) -> Option<&str> {
    let text = std::str::from_utf8(head).ok()?;
    text.split("\r\n").next()?.split(' ').nth(1)
}

fn request_host(head: &[u8]) -> Option<&str> {
    let text = std::str::from_utf8(head).ok()?;
    text.split("\r\n").skip(1).find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.eq_ignore_ascii_case("host").then_some(value.trim())
    })
}

/// Whether an `Origin` header names this bridge: a loopback authority (either IP or `localhost` spelling) on the bridge's own port.
fn origin_matches_bridge(origin: &str, addr: std::net::SocketAddr) -> bool {
    // Serialized origins are canonical: scheme://authority with nothing after the host[:port] authority.
    let Some((scheme, authority)) = origin.split_once("://") else {
        return false;
    };
    if !matches!(
        scheme.to_ascii_lowercase().as_str(),
        "http" | "https" | "ws" | "wss"
    ) {
        return false;
    }
    if authority.contains('/') {
        return false;
    }
    let Some(port) = authority
        .rsplit(':')
        .next()
        .and_then(|port| port.parse::<u16>().ok())
    else {
        return false;
    };
    if port != addr.port() {
        return false;
    }
    // The host must name this bridge's own loopback address (either spelling), not merely some loopback address on the same port.
    let host = if let Some(rest) = authority.strip_prefix('[') {
        rest.split_once(']').map_or(rest, |(ip, _)| ip)
    } else {
        authority
            .rsplit_once(':')
            .map_or(authority, |(host, _)| host)
    };
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip == addr.ip())
}

pub(crate) fn host_is_loopback(host: &str) -> bool {
    let name = host
        .rsplit_once(':')
        .filter(|(_, port)| port.parse::<u16>().is_ok())
        .map_or(host, |(name, _)| name);
    let name = name
        .strip_prefix('[')
        .and_then(|name| name.strip_suffix(']'))
        .unwrap_or(name);
    name.eq_ignore_ascii_case("localhost")
        || name
            .parse::<IpAddr>()
            .is_ok_and(|address| address.is_loopback())
}

fn opener_param(target: &str) -> Option<&str> {
    let (_, query) = target.split_once('?')?;
    query.split('&').find_map(|pair| {
        let (name, value) = pair.split_once('=')?;
        (name == "open").then_some(value)
    })
}

fn request_header<'a>(head: &'a [u8], name: &str) -> Option<&'a str> {
    let text = std::str::from_utf8(head).ok()?;
    text.split("\r\n").skip(1).find_map(|line| {
        let (field, value) = line.split_once(':')?;
        field.eq_ignore_ascii_case(name).then_some(value.trim())
    })
}

fn uuid_v4() -> Option<String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).ok()?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let mut out = String::with_capacity(36);
    for (i, byte) in bytes.iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            out.push('-');
        }
        out.push(b"0123456789abcdef"[usize::from(byte >> 4)] as char);
        out.push(b"0123456789abcdef"[usize::from(byte & 0xf)] as char);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    fn raw_get(bridge: &Bridge, target: &str, headers: &str) -> String {
        let mut stream =
            Connection::Tcp(std::net::TcpStream::connect(bridge.addr()).expect("connects"));
        stream
            .write_all(
                format!("GET {target} HTTP/1.1\r\nHost: 127.0.0.1\r\n{headers}\r\n").as_bytes(),
            )
            .expect("writes");
        let mut response = String::new();
        stream.read_to_string(&mut response).expect("reads");
        response
    }

    fn connect_page(bridge: &Bridge) -> (WsReader<Connection>, WsWriter) {
        let redeemed = raw_get(bridge, &format!("/?open={}", bridge.opener()), "");
        assert!(redeemed.starts_with("HTTP/1.1 200 OK"), "{redeemed}");
        let cookie = redeemed
            .lines()
            .find_map(|line| {
                line.to_ascii_lowercase()
                    .starts_with("set-cookie:")
                    .then(|| line.split(';').next().expect("cookie pair"))
                    .map(|pair| {
                        pair.split(':')
                            .nth(1)
                            .expect("cookie value")
                            .trim()
                            .to_owned()
                    })
            })
            .expect("session cookie");
        let stream = std::net::TcpStream::connect(bridge.addr()).expect("connects");
        crate::ws::connect(
            Connection::Tcp(stream),
            "127.0.0.1",
            "/websocket",
            0,
            &[],
            &[("Cookie".to_owned(), cookie)],
            0,
        )
        .expect("upgrades")
    }

    /// The bridge origin matches by loopback host + own port under either spelling; foreign ports and non-loopback hosts refuse.
    #[test]
    fn bridge_origin_matches_by_loopback_host_and_port() {
        let addr: std::net::SocketAddr = "127.0.0.1:48152".parse().expect("addr");
        for origin in [
            "http://127.0.0.1:48152",
            "http://localhost:48152",
            "ws://127.0.0.1:48152",
        ] {
            assert!(origin_matches_bridge(origin, addr), "{origin}");
        }
        for origin in [
            "http://127.0.0.1:9",
            "http://localhost:9",
            "http://evil.example:48152",
            "http://127.0.0.1",
            "127.0.0.1:48152",
            "evil://127.0.0.1:48152",
            "http://[::1]garbage:48152",
            "http://127.0.0.1:48152/path",
        ] {
            assert!(!origin_matches_bridge(origin, addr), "{origin}");
        }
        let v6: std::net::SocketAddr = "[::1]:48152".parse().expect("addr");
        assert!(origin_matches_bridge("http://[::1]:48152", v6));
        assert!(!origin_matches_bridge("http://[::1]:48152", addr));
    }

    #[test]
    fn authority_keeps_the_reference_shape() {
        assert_eq!(authority("example.com", 443, true), "example.com");
        assert_eq!(authority("example.com", 8443, true), "example.com:8443");
        assert_eq!(authority("2001:db8::1", 443, true), "[2001:db8::1]:443");
        assert_eq!(authority("[::1]", 80, false), "[::1]");
    }

    /// Hosts carrying authority delimiters, whitespace or controls refuse before any URL is built for the browser; plain names, host:port and IPv6 literals pass.
    #[test]
    fn a_host_with_authority_delimiters_never_reaches_the_browser_url() {
        for host in [
            "127.0.0.1@evil.example",
            "evil.example/path",
            "evil.example#frag",
            "evil example",
            "exam\x01ple.com",
            "good:123@evil.example",
            "good:443#x",
            "good:443/x",
            "[::1]:443@evil.example",
            "[::1]garbage:443",
            "good:notaport",
        ] {
            assert!(!url_safe_host(host), "{host:?}");
        }
        for host in [
            "example.com",
            "example.com:8443",
            "[2001:db8::1]",
            "2001:db8::1",
        ] {
            assert!(url_safe_host(host), "{host:?}");
        }
        assert!(!url_safe_path("/ok\\evil"));
        assert!(!url_safe_path("/ok\r\nInjected: 1"));
        assert!(url_safe_path("/ok?ed=3"));
        let bridge = Bridge::start("127.0.0.1:0").expect("starts");
        assert!(
            dial_ws_on(
                &bridge,
                &WsTarget {
                    host: "127.0.0.1@evil.example",
                    port: 443,
                    tls: true,
                    path: "/",
                    ed: 0,
                    first: &[][..],
                },
            )
            .is_none(),
            "no task reaches the page for a diverted authority"
        );
    }

    /// A WebSocket upgrade carrying a foreign Origin is refused even with the session cookie: same-host loopback web content cannot ride the ambient cookie into a page slot.
    #[test]
    fn a_foreign_origin_upgrade_is_refused_despite_the_cookie() {
        let bridge = Bridge::start("127.0.0.1:0").expect("starts");
        let redeemed = raw_get(&bridge, &format!("/?open={}", bridge.opener()), "");
        assert!(redeemed.starts_with("HTTP/1.1 200 OK"), "{redeemed}");
        let cookie = redeemed
            .lines()
            .find_map(|line| {
                line.to_ascii_lowercase()
                    .starts_with("set-cookie:")
                    .then(|| line.split(';').next().expect("cookie pair"))
                    .map(|pair| {
                        pair.split(':')
                            .nth(1)
                            .expect("cookie value")
                            .trim()
                            .to_owned()
                    })
            })
            .expect("session cookie");
        let mut stream =
            Connection::Tcp(std::net::TcpStream::connect(bridge.addr()).expect("connects"));
        stream
            .write_all(
                format!(
                    "GET /websocket HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nCookie: {cookie}\r\nOrigin: http://127.0.0.1:9\r\n\r\n",
                    bridge.addr().port()
                )
                .as_bytes(),
            )
            .expect("writes");
        let mut response = String::new();
        stream.read_to_string(&mut response).expect("reads");
        assert!(response.starts_with("HTTP/1.1 403 Forbidden"), "{response}");
    }

    #[test]
    fn early_data_falls_back_when_the_head_would_exceed_the_limit() {
        let url = "ws://127.0.0.1:443/";
        assert!(early_fits(url, &[0u8; 32]));
        assert!(!early_fits(url, &vec![0u8; 12_288]));
    }

    #[test]
    fn a_packet_outcome_distinguishes_an_unsent_body() {
        assert_eq!(packet_outcome(false, Ack::Ok), PacketOutcome::NotSent);
        assert_eq!(packet_outcome(true, Ack::Ok), PacketOutcome::Sent);
        assert_eq!(packet_outcome(true, Ack::Fail), PacketOutcome::Unknown);
        assert_eq!(packet_outcome(true, Ack::Closed), PacketOutcome::Unknown);
    }

    #[test]
    fn only_loopback_hosts_reach_a_loopback_bridge() {
        assert!(host_is_loopback("localhost:8080"));
        assert!(host_is_loopback("127.0.0.1:8080"));
        assert!(host_is_loopback("[::1]:8080"));
        assert!(!host_is_loopback("evil.example:8080"));
    }

    #[test]
    fn head_parts_move_the_referrer_and_cookies_out_of_headers() {
        let parts = head_parts(
            "POST /a?b=c HTTP/1.1\r\nHost: example.com\r\nReferer: https://example.com/x\r\nCookie: a=1; b=2\r\nX-Test: yes\r\n\r\n",
        )
        .expect("parts");
        assert_eq!(parts.method, "POST");
        assert_eq!(parts.target, "/a?b=c");
        assert_eq!(parts.referrer.as_deref(), Some("https://example.com/x"));
        assert_eq!(
            parts.cookies,
            vec![("a".into(), "1".into()), ("b".into(), "2".into())]
        );
        assert_eq!(parts.headers, vec![("X-Test".into(), "yes".into())]);
    }

    #[test]
    fn the_page_requires_the_one_time_opener_and_hides_its_secrets() {
        let bridge = Bridge::start("127.0.0.1:0").expect("starts");
        assert!(
            raw_get(&bridge, "/", "").starts_with("HTTP/1.1 403"),
            "a bare page fetch is refused"
        );
        assert!(
            raw_get(&bridge, "/?open=nope", "").starts_with("HTTP/1.1 403"),
            "a wrong opener is refused"
        );

        let opener = bridge.opener();
        let redeemed = raw_get(&bridge, &format!("/?open={opener}"), "");
        assert!(redeemed.starts_with("HTTP/1.1 200 OK"), "{redeemed}");
        assert!(redeemed.contains("Set-Cookie: bd="), "{redeemed}");
        let body = redeemed
            .split("\r\n\r\n")
            .nth(1)
            .expect("a body after the head");
        assert!(!body.contains(&opener), "the opener never rides the page");
        assert!(
            !body.contains(bridge.token.as_str()),
            "the session secret never rides the page body"
        );
        assert!(
            raw_get(&bridge, &format!("/?open={opener}"), "").starts_with("HTTP/1.1 403"),
            "the opener is single-use"
        );

        let cookie = redeemed
            .lines()
            .find_map(|line| {
                line.to_ascii_lowercase()
                    .starts_with("set-cookie:")
                    .then(|| line.split(';').next().expect("cookie pair"))
                    .map(|pair| {
                        pair.split(':')
                            .nth(1)
                            .expect("cookie value")
                            .trim()
                            .to_owned()
                    })
            })
            .expect("session cookie");
        assert!(
            raw_get(&bridge, "/", &format!("Cookie: {cookie}\r\n")).starts_with("HTTP/1.1 200 OK"),
            "the session cookie reloads the page"
        );

        let mut wrong = std::net::TcpStream::connect(bridge.addr()).expect("connects");
        wrong
            .write_all(b"GET /websocket?token=nope HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .expect("writes");
        let mut status = [0u8; 12];
        wrong.read_exact(&mut status).expect("reads");
        assert_eq!(&status, b"HTTP/1.1 403");
    }

    #[test]
    fn the_websocket_branch_drains_both_directions() {
        let branch = PAGE
            .split("if (task.method === \"WS\")")
            .nth(1)
            .and_then(|rest| {
                rest.split("if (task.method === \"GET\" && task.streamResponse)")
                    .next()
            })
            .expect("the ws branch");
        assert!(branch.contains("const flushToTarget = pipe(ws, target);"));
        assert!(branch.contains("const flushToBridge = pipe(target, ws);"));
        assert!(branch.contains("Promise.allSettled([flushToTarget(), flushToBridge()])"));
        assert_eq!(
            branch.matches("flushed().then(").count(),
            3,
            "both closes and an open error wait for the queue"
        );
        let pipe = PAGE.split("function pipe(").nth(1).expect("the pipe");
        let drain = pipe.find("await drain(to);").expect("drains");
        let send = pipe.find("to.send(event.data);").expect("sends");
        assert!(drain < send, "the pipe drains before it sends");
        assert!(
            pipe.contains("(queued > HIGH_WATER && queued > size) || frames > 4096)"),
            "the queue is bounded"
        );
        assert!(
            pipe.contains("from.close()"),
            "a stalled pipe closes its source"
        );
        assert!(
            pipe.contains("return () => tail;"),
            "a close can wait for the queue"
        );
        assert!(
            pipe.contains("frames -= 1;"),
            "an empty frame is counted too"
        );
    }

    #[test]
    fn dial_ws_crosses_the_browser_bridge() {
        let target = std::net::TcpListener::bind("127.0.0.1:0").expect("binds target");
        let target_addr = target.local_addr().expect("target addr");
        thread::spawn(move || {
            let (stream, _) = target.accept().expect("accepts target");
            let (mut reader, writer) = crate::ws::accept(Connection::Tcp(stream), "/").expect("ws");
            let mut buf = [0u8; 64];
            let n = reader.read(&mut buf).expect("reads");
            writer.send(&buf[..n]);
        });

        let bridge = Bridge::start("127.0.0.1:0").expect("starts");
        let (mut browser, browser_writer) = connect_page(&bridge);
        let worker = thread::spawn(move || {
            let mut task = [0u8; 1024];
            let n = browser.read(&mut task).expect("task");
            let task = std::str::from_utf8(&task[..n]).expect("text");
            assert!(task.contains("\"method\":\"WS\""));
            assert!(task.contains(&format!(":{}", target_addr.port())));
            browser_writer.send_text(b"ok");

            let mut buf = [0u8; 64];
            let n = browser.read(&mut buf).expect("payload");
            let target = std::net::TcpStream::connect(target_addr).expect("target dial");
            let (mut target_reader, target_writer) =
                crate::ws::connect(Connection::Tcp(target), "127.0.0.1", "/", 0, &[], &[], 0)
                    .expect("target ws");
            target_writer.send(&buf[..n]);
            let n = target_reader.read(&mut buf).expect("echo");
            browser_writer.send(&buf[..n]);
        });

        let (mut reader, writer) = dial_ws_on(
            &bridge,
            &WsTarget {
                host: "127.0.0.1",
                port: target_addr.port(),
                tls: false,
                path: "/",
                ed: 0,
                first: &[][..],
            },
        )
        .expect("browser dial");
        writer.send(b"hello");
        reader.set_poll(Some(Duration::from_millis(100)));
        reader.set_handshake_budget(Some(Instant::now() + Duration::from_secs(2)));
        let mut buf = [0u8; 5];
        reader.read_exact(&mut buf).expect("echo");
        assert_eq!(&buf, b"hello");
        worker.join().expect("worker");
    }
}

#[cfg(test)]
mod math_order2_cost {
    fn old_authority(host: &str, port: u16, tls: bool) -> String {
        let host = host.trim();
        if host.is_empty() {
            return format!("127.0.0.1:{port}");
        }
        let bracketed = host.starts_with('[');
        let has_port = if bracketed {
            host.split_once("]:")
                .is_some_and(|(_, port)| port.parse::<u16>().is_ok())
        } else {
            host.matches(':').count() == 1
                && host
                    .rsplit_once(':')
                    .is_some_and(|(_, port)| port.parse::<u16>().is_ok())
        };
        let default = if tls { 443 } else { 80 };
        if has_port {
            return host.to_owned();
        }
        let bare = if bracketed {
            host.strip_prefix('[')
                .and_then(|host| host.strip_suffix(']'))
                .unwrap_or(host)
        } else {
            host
        };
        if port == default {
            return if bare.contains(':') && !bracketed {
                format!("[{bare}]:{port}")
            } else {
                host.to_owned()
            };
        }
        if bare.contains(':') {
            format!("[{bare}]:{port}")
        } else {
            format!("{host}:{port}")
        }
    }

    fn old_http_url(authority: &str, tls: bool, target: &str) -> String {
        format!("http{}://{authority}{target}", if tls { "s" } else { "" })
    }

    #[inline(never)]
    fn authority_fast(host: &str, port: u16, tls: bool, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(
                super::authority(
                    std::hint::black_box(host),
                    std::hint::black_box(port),
                    std::hint::black_box(tls),
                )
                .len(),
            );
        }
        total
    }

    #[inline(never)]
    fn authority_old(host: &str, port: u16, tls: bool, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(
                old_authority(
                    std::hint::black_box(host),
                    std::hint::black_box(port),
                    std::hint::black_box(tls),
                )
                .len(),
            );
        }
        total
    }

    #[inline(never)]
    fn url_fast(authority: &str, tls: bool, target: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(
                super::http_url(
                    std::hint::black_box(authority),
                    std::hint::black_box(tls),
                    std::hint::black_box(target),
                )
                .len(),
            );
        }
        total
    }

    #[inline(never)]
    fn url_old(authority: &str, tls: bool, target: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(
                old_http_url(
                    std::hint::black_box(authority),
                    std::hint::black_box(tls),
                    std::hint::black_box(target),
                )
                .len(),
            );
        }
        total
    }

    #[test]
    fn the_browser_authority_costs_the_port_digits() {
        let host = "example.com";
        assert_eq!(
            authority_fast(host, 8443, true, 4),
            authority_old(host, 8443, true, 4)
        );
        assert_eq!(
            super::authority(host, 8443, true),
            old_authority(host, 8443, true)
        );
    }

    #[test]
    fn the_browser_url_costs_the_three_parts() {
        let authority = "example.com:8443";
        assert_eq!(
            url_fast(authority, true, "/index.html", 4),
            url_old(authority, true, "/index.html", 4)
        );
        assert_eq!(
            super::http_url(authority, true, "/index.html"),
            old_http_url(authority, true, "/index.html")
        );
    }
}
