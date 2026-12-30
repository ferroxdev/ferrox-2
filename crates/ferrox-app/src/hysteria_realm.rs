//! The realm rendezvous and punch: STUN discovery of the reflexive address, the HTTP
//! exchange of addresses with the rendezvous, and the UDP hole punch that carries the QUIC peer.
//!
//! The reference carries this as `stun.Message` objects, `encoding/json` bodies and a `sha256.Hash`
//! per punch, with a readiness map that raids every pending metadata on every packet. This tree
//! carries the same bytes on the stack: the binding request is twenty bytes in the caller's buffer,
//! the punch packet is built behind its salt in the caller's buffer and decodes by re-xoring the
//! header in place, and a candidate is punched only in a family its locals allow. The lean choices
//! the reference leaves behind — the bodies the events stream re-creates, the copies it joins behind
//! the salt — are the counts the buffers state.

use std::io::{BufRead, BufReader, Read, Write};

/// The socket a rendezvous exchange rides, plain or behind TLS. One trait object the plain
/// `TcpStream` and the client TLS session both answer, so `open` hands back one shape either way.
trait Io: Read + Write + Send {}
impl<T: Read + Write + Send> Io for T {}
type DynStream = Box<dyn Io>;
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

use ferrox_core::realm::{self, Config, Family, Metadata, PacketType};

const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(5);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_HTTP_LINE: usize = 64 * 1024;
const MAX_SSE_EVENT: usize = 64 * 1024;
const MAX_PUNCH_THREADS: usize = 64;

fn read_line_bounded<R: BufRead>(reader: &mut R, line: &mut String, limit: usize) -> Option<bool> {
    line.clear();
    let read = reader
        .by_ref()
        .take((limit as u64).saturating_add(1))
        .read_line(line)
        .ok()?;
    if read > limit || (read != 0 && !line.ends_with('\n')) {
        return None;
    }
    Some(read != 0)
}

fn napping(duration: Duration, stopped: impl Fn() -> bool) {
    let deadline = Instant::now() + duration;
    while !stopped() {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        std::thread::sleep(left.min(Duration::from_millis(50)));
    }
}

fn push_decimal_bytes(out: &mut Vec<u8>, mut value: usize) {
    let mut digits = [0u8; 20];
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

fn build_request(
    method: &str,
    path: &str,
    host: &str,
    port: Option<u16>,
    token: &str,
    soap_action: Option<(&str, &str)>,
    body: Option<(&str, &[u8])>,
) -> Vec<u8> {
    let mut request =
        Vec::with_capacity(256 + host.len() + token.len() + body.map_or(0, |(_, body)| body.len()));
    request.extend_from_slice(method.as_bytes());
    request.push(b' ');
    request.extend_from_slice(path.as_bytes());
    request.extend_from_slice(b" HTTP/1.1\r\nHost: ");
    request.extend_from_slice(host.as_bytes());
    if let Some(port) = port {
        request.push(b':');
        push_decimal_bytes(&mut request, usize::from(port));
    }
    request.extend_from_slice(b"\r\n");
    if !token.is_empty() {
        request.extend_from_slice(b"Authorization: Bearer ");
        request.extend_from_slice(token.as_bytes());
        request.extend_from_slice(b"\r\n");
    }
    if let Some((service, action)) = soap_action {
        request.extend_from_slice(b"SOAPAction: \"");
        request.extend_from_slice(service.as_bytes());
        request.push(b'#');
        request.extend_from_slice(action.as_bytes());
        request.extend_from_slice(b"\"\r\n");
    }
    if let Some((content_type, body)) = body {
        request.extend_from_slice(b"Content-Type: ");
        request.extend_from_slice(content_type.as_bytes());
        request.extend_from_slice(b"\r\nContent-Length: ");
        push_decimal_bytes(&mut request, body.len());
        request.extend_from_slice(b"\r\n");
    }
    request.extend_from_slice(b"Connection: close\r\n\r\n");
    if let Some((_, body)) = body {
        request.extend_from_slice(body);
    }
    request
}

/// The request sockets one registration session holds, so its replacement can interrupt them without refusing the next session.
#[derive(Default)]
struct RequestWatch {
    stopped: std::sync::atomic::AtomicBool,
    sockets: std::sync::Mutex<Vec<TcpStream>>,
}

impl RequestWatch {
    fn watch(&self, stream: TcpStream) -> bool {
        if let Ok(mut sockets) = self.sockets.lock() {
            if self.stopped.load(std::sync::atomic::Ordering::SeqCst) {
                let _ = stream.shutdown(std::net::Shutdown::Both);
                return false;
            }
            sockets.push(stream);
            return true;
        }
        false
    }

    fn clear(&self) {
        if let Ok(mut sockets) = self.sockets.lock() {
            sockets.clear();
        }
    }

    fn interrupt(&self) {
        self.stopped
            .store(true, std::sync::atomic::Ordering::SeqCst);
        if let Ok(mut sockets) = self.sockets.lock() {
            for stream in sockets.drain(..) {
                let _ = stream.shutdown(std::net::Shutdown::Both);
            }
        }
    }
}

struct RequestScope<'a>(Option<&'a RequestWatch>);

impl Drop for RequestScope<'_> {
    fn drop(&mut self) {
        if let Some(watch) = self.0 {
            watch.clear();
        }
    }
}

/// The realm rendezvous over hand-written HTTP/1.1. One request is one closed exchange, so the
/// caller never holds a pooled HTTP connection beside the QUIC peer it punches for.
#[derive(Clone)]
pub(crate) struct Client {
    scheme: String,
    host: String,
    port: u16,
    authority: String,
    token: String,
}

impl Client {
    /// The rendezvous `config` names. `scheme` is `http` or `https`; `host` and `port` are reached as
    /// the origin the request line carries.
    #[must_use]
    pub(crate) fn new(config: &Config) -> Self {
        Self {
            scheme: config.scheme.clone(),
            host: config.host.clone(),
            port: config.port,
            authority: format!("{}:{}", config.host, config.port),
            token: config.token.clone(),
        }
    }

    /// One HTTP exchange, answered with its body text. The request line and headers ride the same
    /// buffer, so the body it carries is one write. `None` answers only a transport failure, a
    /// non-`expected_status` reply, or a body that will not fit the ceiling — a rendezvous that
    /// refuses is `None` with nothing dialled direct.
    fn exchange(
        &self,
        method: &str,
        path: &str,
        token: &str,
        body: Option<&str>,
    ) -> Option<String> {
        self.exchange_watching(method, path, token, body, None)
    }

    fn exchange_watching(
        &self,
        method: &str,
        path: &str,
        token: &str,
        body: Option<&str>,
        watch: Option<&RequestWatch>,
    ) -> Option<String> {
        if self.cleartext_credential(token) {
            return None;
        }
        let _scope = RequestScope(watch);
        let timeout = if path.ends_with("/connect") {
            CONNECT_TIMEOUT
        } else {
            EXCHANGE_TIMEOUT
        };
        let mut stream = match watch {
            Some(watch) => self
                .open_with_timeout(Some(timeout), |handle| watch.watch(handle))
                .map(|(stream, _)| stream)?,
            None => self
                .open_with_timeout(Some(timeout), |_| true)
                .map(|(stream, _)| stream)?,
        };
        let request = build_request(
            method,
            path,
            self.host_header(),
            None,
            token,
            None,
            body.map(|body| ("application/json", body.as_bytes())),
        );
        stream.write_all(&request).ok()?;
        stream.flush().ok()?;
        read_http_body(&mut stream, self.is_https())
    }

    fn open_with_timeout(
        &self,
        read_timeout: Option<Duration>,
        on_connect: impl FnOnce(TcpStream) -> bool,
    ) -> Option<(DynStream, TcpStream)> {
        let candidates =
            crate::proxy::resolve_name_all_watching(&self.host, self.port, false, None)?;
        let mut stream = None;
        for address in candidates.iter() {
            // Pin-checked underlay dial like every other edge: a rendezvous dial into a live capture would loop into the tunnel it is trying to establish.
            if matches!(
                crate::tun_route::pin_dialled_outcome(address.ip()),
                crate::tun_route::PinOutcome::Refused,
            ) {
                continue;
            }
            if let Ok(connected) = crate::conn::dial_tcp_stream(address, Duration::from_secs(5)) {
                stream = Some(connected);
                break;
            }
        }
        let stream = stream?;
        let interrupt = stream.try_clone().ok()?;
        if !on_connect(stream.try_clone().ok()?) {
            return None;
        }
        let _ = stream.set_read_timeout(read_timeout);
        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
        if !self.is_https() {
            return Some((Box::new(stream), interrupt));
        }
        let config = ferrox_core::tls::TlsConfig {
            server_name: self.host.clone(),
            roots: crate::quic::system_roots(),
            insecure: false,
            resumption: true,
            ..Default::default()
        };
        let tls = ferrox_core::tls::connect(&config, stream).ok()?;
        Some((Box::new(tls), interrupt))
    }

    fn host_header(&self) -> &str {
        &self.authority
    }

    fn is_https(&self) -> bool {
        self.scheme == "https"
    }

    /// A bearer is never written to a plaintext rendezvous: no request line, no events stream.
    fn cleartext_credential(&self, token: &str) -> bool {
        !self.is_https() && !token.is_empty()
    }

    /// `POST /v1/{id}` with the locals this side announces, answered with `{session_id, ttl}`.
    #[must_use]
    pub(crate) fn register(
        &self,
        id: &str,
        locals: &[SocketAddr],
        state: Option<&RealmState>,
    ) -> Option<(String, u64)> {
        let body = encode_addresses(locals);
        let reply = crate::json::parse(&self.exchange_watching(
            "POST",
            &join_path(id, ""),
            &self.token,
            Some(&body),
            state.map(|state| &state.requests),
        )?)
        .ok()?;
        Some((
            json_string(&reply, "session_id")?,
            json_u64(&reply, "ttl").unwrap_or(60),
        ))
    }

    /// `DELETE /v1/{id}` under the session token. The body is the deregistration the run loop
    /// issues when it closes; a failure to deregister is logged by the caller, never fatal.
    pub(crate) fn deregister(&self, id: &str, session: &str) -> bool {
        self.exchange("DELETE", &join_path(id, ""), session, None)
            .is_some()
    }

    /// `POST /v1/{id}/heartbeat` with new locals when they moved. Answered with the new TTL.
    #[must_use]
    fn heartbeat(
        &self,
        id: &str,
        session: &str,
        locals: Option<&[SocketAddr]>,
        watch: &RequestWatch,
    ) -> Option<u64> {
        let body = match locals {
            Some(addrs) => encode_addresses(addrs),
            None => String::new(),
        };
        let reply = crate::json::parse(&self.exchange_watching(
            "POST",
            &join_path(id, "heartbeat"),
            session,
            if body.is_empty() { None } else { Some(&body) },
            Some(watch),
        )?)
        .ok()?;
        Some(json_u64(&reply, "ttl").unwrap_or(60))
    }

    /// `POST /v1/{id}/connect` with the locals announced and fresh punch metadata attached,
    /// answered with the peer's addresses and its own metadata.
    #[must_use]
    pub(crate) fn connect(
        &self,
        id: &str,
        locals: &[SocketAddr],
        meta: &Metadata,
    ) -> Option<(Vec<SocketAddr>, Metadata)> {
        let nonce_hex = realm::hex_encode(&meta.nonce);
        let obfs_hex = realm::hex_encode(&meta.obfs);
        let body = connect_body(locals, &nonce_hex, &obfs_hex);
        let reply = crate::json::parse(&self.exchange(
            "POST",
            &join_path(id, "connect"),
            &self.token,
            Some(&body),
        )?)
        .ok()?;
        let addresses = json_addr_list(&reply, "addresses");
        let nonce = json_string(&reply, "nonce")?;
        let obfs = json_string(&reply, "obfs")?;
        let peer_meta = realm::decode_metadata_hex(&nonce, &obfs)?;
        Some((addresses, peer_meta))
    }

    /// `POST /v1/{id}/connects/{nonce}` with the locals this side answers. The body is
    /// `{"addresses":[...]}`; the rendezvous answers it with no body.
    pub(crate) fn connect_response(
        &self,
        id: &str,
        session: &str,
        nonce: &str,
        locals: &[SocketAddr],
        state: Option<&RealmState>,
    ) -> bool {
        let body = encode_addresses(locals);
        self.exchange_watching(
            "POST",
            &connect_path(id, nonce),
            session,
            Some(&body),
            state.map(|state| &state.requests),
        )
        .is_some()
    }

    /// `GET /v1/{id}/events`, held open for the punches the rendezvous delivers. The returned
    /// stream is read line by line for `event: punch` and the `data:` JSON that follows. The read
    /// times out at sixty seconds — longer than the rendezvous keep-alive comments — so a silent dead
    /// connection ends the stream and the caller re-registers, rather than blocking the serve loop
    /// forever. A non-2xx reply ends the open instead of
    /// the punches the loop would otherwise read off the error body.
    #[must_use]
    pub(crate) fn open_events(
        &self,
        id: &str,
        session: &str,
        stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
        on_connect: impl FnOnce(TcpStream) -> bool,
    ) -> Option<EventStream> {
        if self.cleartext_credential(session) {
            return None;
        }
        let (mut stream, _) = self.open_with_timeout(Some(Duration::from_secs(60)), on_connect)?;
        let host_header = self.host_header();
        let path = join_path(id, "events");
        let mut request = Vec::with_capacity(128);
        let _ = write!(request, "GET {path} HTTP/1.1\r\n");
        let _ = write!(request, "Host: {host_header}\r\n");
        let _ = write!(request, "Authorization: Bearer {session}\r\n");
        let _ = write!(request, "Accept: text/event-stream\r\n");
        let _ = write!(request, "Connection: close\r\n\r\n");
        stream.write_all(&request).ok()?;
        stream.flush().ok()?;
        let mut reader = BufReader::new(stream);
        let mut head = String::new();
        if !read_line_bounded(&mut reader, &mut head, MAX_HTTP_LINE)? {
            return None;
        }
        let status = head.split_whitespace().nth(1)?.parse::<u16>().ok()?;
        if !(200..300).contains(&status) {
            return None;
        }
        let mut chunked = false;
        loop {
            let mut line = String::new();
            if !read_line_bounded(&mut reader, &mut line, MAX_HTTP_LINE)? {
                return None;
            }
            if line == "\r\n" || line == "\n" {
                break;
            }
            if let Some((name, value)) = line.split_once(':')
                && name.trim().eq_ignore_ascii_case("transfer-encoding")
                && value.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            }
        }
        let source: Box<dyn Read + Send> = if chunked {
            Box::new(ChunkedReader::new(reader))
        } else {
            Box::new(reader)
        };
        Some(EventStream {
            reader: BufReader::new(source),
            event: String::new(),
            data: String::new(),
            stop,
        })
    }
}

/// The `Transfer-Encoding: chunked` frame around an events body: sizes and trailers are consumed
/// here, so the SSE parser only sees the decoded event lines no matter how a chunk boundary splits them.
struct ChunkedReader<R> {
    inner: R,
    remaining: usize,
    done: bool,
}

impl<R: BufRead> ChunkedReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            remaining: 0,
            done: false,
        }
    }

    fn line(&mut self) -> std::io::Result<Option<String>> {
        let mut line = String::new();
        if (&mut self.inner).take(1024).read_line(&mut line)? == 0 {
            return Ok(None);
        }
        if !line.ends_with('\n') {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "chunk line too long",
            ));
        }
        Ok(Some(line))
    }

    fn next_size(&mut self) -> std::io::Result<usize> {
        let Some(line) = self.line()? else {
            self.done = true;
            return Ok(0);
        };
        let size = line
            .trim()
            .split(';')
            .next()
            .and_then(|size| usize::from_str_radix(size, 16).ok())
            .ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "bad chunk size")
            })?;
        if size == 0 {
            while let Some(trailer) = self.line()? {
                if trailer == "\r\n" || trailer == "\n" {
                    break;
                }
            }
            self.done = true;
        }
        Ok(size)
    }
}

impl<R: BufRead> Read for ChunkedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.done || buf.is_empty() {
            return Ok(0);
        }
        while self.remaining == 0 {
            self.remaining = self.next_size()?;
            if self.done {
                return Ok(0);
            }
        }
        let want = buf.len().min(self.remaining);
        let read = self.inner.read(&mut buf[..want])?;
        if read == 0 {
            self.done = true;
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "chunk ended early",
            ));
        }
        self.remaining -= read;
        if self.remaining == 0 {
            let mut crlf = [0u8; 2];
            self.inner.read_exact(&mut crlf)?;
            if crlf != *b"\r\n" {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "bad chunk terminator",
                ));
            }
        }
        Ok(read)
    }
}

/// One server-sent event off a rendezvous `events` stream.
pub(crate) struct EventStream {
    reader: BufReader<Box<dyn Read + Send>>,
    event: String,
    data: String,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl EventStream {
    /// The next punch event, or `None` when the stream ends. A `: comment` heartbeat is skipped, a
    /// non-`punch` event resets the pending data, and a malformed arm ends the stream — the caller's
    /// backoff opens a fresh one rather than the reader guessing at a split event.
    #[must_use]
    pub(crate) fn next_punch(&mut self) -> Option<(Vec<SocketAddr>, Metadata, String)> {
        loop {
            if self.stop.load(std::sync::atomic::Ordering::Relaxed) {
                return None;
            }
            let mut line = String::new();
            if !read_line_bounded(&mut self.reader, &mut line, MAX_HTTP_LINE)? {
                return None;
            }
            let line = line.trim_end_matches(['\r', '\n']);
            if line.starts_with(':') {
                continue;
            }
            if line.is_empty() {
                let event = std::mem::take(&mut self.event);
                let data = std::mem::take(&mut self.data);
                if event != "punch" {
                    continue;
                }
                let data = crate::json::parse(&data).ok()?;
                let addresses = json_addr_list(&data, "addresses");
                let nonce = json_string(&data, "nonce")?;
                let obfs = json_string(&data, "obfs")?;
                let meta = realm::decode_metadata_hex(&nonce, &obfs)?;
                return Some((addresses, meta, nonce));
            }
            if let Some((field, value)) = line.split_once(':') {
                let value = value.trim_start();
                match field.trim() {
                    "event" => {
                        if value.len() > MAX_SSE_EVENT {
                            return None;
                        }
                        self.event = value.to_owned();
                    }
                    "data" => {
                        let extra = value.len() + usize::from(!self.data.is_empty());
                        if self.data.len().saturating_add(extra) > MAX_SSE_EVENT {
                            return None;
                        }
                        if !self.data.is_empty() {
                            self.data.push('\n');
                        }
                        self.data.push_str(value);
                    }
                    _ => {}
                }
            }
        }
    }
}

/// `/v1/{id}` or `/v1/{id}/{sub}`, with the slot escaped as a single name — the caller's id has
/// already answered `valid_realm_id`, so the escape is the one needed for anything the pattern
/// admits.
fn join_path(id: &str, sub: &str) -> String {
    let mut out = String::with_capacity(5 + id.len() + sub.len());
    out.push_str("/v1/");
    for character in id.chars() {
        match character {
            '%' => out.push_str("%25"),
            '?' => out.push_str("%3F"),
            character => out.push(character),
        }
    }
    if !sub.is_empty() {
        out.push('/');
        out.push_str(sub);
    }
    out
}

fn connect_path(id: &str, nonce: &str) -> String {
    let mut path = join_path(id, "connects");
    path.push('/');
    path.push_str(nonce);
    path
}

#[cfg(test)]
fn sanitize_id(id: &str) -> String {
    if !id.contains(['%', '?']) {
        return id.to_owned();
    }
    let mut out = String::with_capacity(id.len());
    for character in id.chars() {
        match character {
            '%' => out.push_str("%25"),
            '?' => out.push_str("%3F"),
            character => out.push(character),
        }
    }
    out
}

/// The most addresses the reference rendezvous accepts in one announcement.
const MAX_ANNOUNCED: usize = 8;

/// Keep both families in a merged candidate list while bounding it to the rendezvous limit. A list
/// already within the limit is returned unchanged.
fn cap_locals(mut locals: Vec<SocketAddr>) -> Vec<SocketAddr> {
    if locals.len() <= MAX_ANNOUNCED {
        return locals;
    }
    locals.sort_unstable();
    locals.dedup();
    let mut out = Vec::with_capacity(MAX_ANNOUNCED);
    let mut v4 = locals.iter().copied().filter(SocketAddr::is_ipv4);
    let mut v6 = locals.iter().copied().filter(SocketAddr::is_ipv6);
    loop {
        let mut pushed = false;
        if let Some(addr) = v4.next() {
            out.push(addr);
            pushed = true;
        }
        if out.len() == MAX_ANNOUNCED {
            break;
        }
        if let Some(addr) = v6.next() {
            out.push(addr);
            pushed = true;
        }
        if out.len() == MAX_ANNOUNCED || !pushed {
            break;
        }
    }
    out.sort_unstable();
    out
}

/// The JSON addresses object the rendezvous reads: `{"addresses":["ip:port"]}`.
fn encode_addresses(addrs: &[SocketAddr]) -> String {
    let mut body = String::with_capacity(17 + addrs.len() * 24);
    body.push_str("{\"addresses\":");
    push_address_list(&mut body, addrs);
    body.push('}');
    body
}

#[cfg(test)]
fn encode_address_list(addrs: &[SocketAddr]) -> String {
    let mut body = String::with_capacity(2 + addrs.len() * 24);
    push_address_list(&mut body, addrs);
    body
}

fn connect_body(locals: &[SocketAddr], nonce_hex: &str, obfs_hex: &str) -> String {
    let mut body = String::with_capacity(35 + locals.len() * 24 + nonce_hex.len() + obfs_hex.len());
    body.push_str("{\"addresses\":");
    push_address_list(&mut body, locals);
    body.push_str(",\"nonce\":\"");
    body.push_str(nonce_hex);
    body.push_str("\",\"obfs\":\"");
    body.push_str(obfs_hex);
    body.push_str("\"}");
    body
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

fn push_address_list(body: &mut String, addrs: &[SocketAddr]) {
    body.push('[');
    for (at, addr) in addrs.iter().enumerate() {
        if at > 0 {
            body.push(',');
        }
        body.push('"');
        match addr {
            SocketAddr::V4(addr) => {
                for (index, octet) in addr.ip().octets().iter().enumerate() {
                    if index > 0 {
                        body.push('.');
                    }
                    push_decimal(body, u16::from(*octet));
                }
                body.push(':');
                push_decimal(body, addr.port());
            }
            SocketAddr::V6(_) => {
                let _ = std::fmt::write(body, format_args!("{addr}"));
            }
        }
        body.push('"');
    }
    body.push(']');
}

/// Read one HTTP response body off `stream` as text, refusing the body a chunked or content-length
/// head cannot name within the ceiling.
fn read_http_body(stream: &mut dyn Io, with_tls: bool) -> Option<String> {
    const MAX_BODY: usize = 64 * 1024;
    let _ = with_tls;
    let mut reader = BufReader::new(StreamReader {
        stream,
        deadline: Some(Instant::now() + Duration::from_secs(5)),
    });
    let mut head = String::new();
    read_line_bounded(&mut reader, &mut head, MAX_HTTP_LINE)?;
    let status = head.split_whitespace().nth(1)?.parse::<u16>().ok()?;
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut line = head;
    line.clear();
    loop {
        line.clear();
        if !read_line_bounded(&mut reader, &mut line, MAX_HTTP_LINE)? {
            return None;
        }
        if line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            let name = name.trim();
            let value = value.trim();
            if name.eq_ignore_ascii_case("content-length") {
                content_length = Some(value.parse().ok()?);
            } else if name.eq_ignore_ascii_case("transfer-encoding")
                && value
                    .split(',')
                    .any(|part| part.trim().eq_ignore_ascii_case("chunked"))
            {
                chunked = true;
            }
        }
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    reader.get_mut().deadline = Some(deadline);
    let bodyless = status == 204 || status == 205 || status == 304 || (100..200).contains(&status);
    let body = if bodyless {
        String::new()
    } else if chunked {
        // One buffer for every chunk, read straight into its tail: no per-chunk staging copy.
        let mut out = Vec::new();
        loop {
            if Instant::now() >= deadline {
                return None;
            }
            line.clear();
            read_line_bounded(&mut reader, &mut line, MAX_HTTP_LINE)?;
            let size_text = line.trim().split(';').next()?.trim();
            let size = usize::from_str_radix(size_text, 16).ok()?;
            if size == 0 {
                read_line_bounded(&mut reader, &mut line, MAX_HTTP_LINE)?;
                break;
            }
            if size > MAX_BODY - out.len() {
                return None;
            }
            let start = out.len();
            out.resize(start + size, 0);
            reader.read_exact(&mut out[start..]).ok()?;
            let mut tail = [0u8; 2];
            reader.read_exact(&mut tail).ok()?;
        }
        String::from_utf8(out).ok()?
    } else if let Some(content_length) = content_length {
        if content_length > MAX_BODY {
            return None;
        }
        let mut buf = vec![0u8; content_length];
        reader.read_exact(&mut buf).ok()?;
        String::from_utf8(buf).ok()?
    } else {
        let mut out = Vec::new();
        reader
            .by_ref()
            .take((MAX_BODY as u64).saturating_add(1))
            .read_to_end(&mut out)
            .ok()?;
        if out.len() > MAX_BODY {
            return None;
        }
        String::from_utf8(out).ok()?
    };
    if !(200..300).contains(&status) && status != 204 {
        return None;
    }
    Some(body)
}

/// Borrow open-ended [`Read`] for [`BufReader`]: the ownership this helper hands `BufReader` a
/// `&mut dyn` and then gives back, without a wrapper type that lives beside the stream.
struct StreamReader<'a> {
    stream: &'a mut dyn Io,
    deadline: Option<Instant>,
}

impl Read for StreamReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self
            .deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "the response header deadline passed",
            ));
        }
        self.stream.read(buf)
    }
}

/// Pull a string field `key` out of the parsed top-level object.
fn json_string(value: &crate::json::Json, key: &str) -> Option<String> {
    value.get(key)?.as_str().map(str::to_owned)
}

/// Pull a u64 field `key` out of the parsed top-level object.
fn json_u64(value: &crate::json::Json, key: &str) -> Option<u64> {
    u64::try_from(value.get(key)?.as_i64()?).ok()
}

/// Pull the address list `key` names out of the parsed top-level object as socket addresses. A
/// malformed address is dropped rather than failing the whole list — the rendezvous may name an
/// IPv6 endpoint this side cannot parse, and the others still punch.
fn json_addr_list(value: &crate::json::Json, key: &str) -> Vec<SocketAddr> {
    value
        .get(key)
        .and_then(crate::json::Json::as_arr)
        .map_or_else(Vec::new, |items| {
            items
                .iter()
                .filter_map(|item| item.as_str()?.parse::<SocketAddr>().ok())
                .collect()
        })
}

/// Discover the reflexive addresses `socket` names to the STUN servers, sorted distinct. `servers`
/// are `host` (3478) or `host:port` strings; a host that will not resolve is skipped, as the
/// reference skips it. `None` answers only a fresh transaction the RNG fails to draw.
#[must_use]
pub(crate) fn stun_discover(
    socket: &UdpSocket,
    servers: &[String],
    family: Family,
) -> Vec<SocketAddr> {
    let mut transactions: Vec<[u8; ferrox_core::stun::TRANSACTION_SIZE]> =
        Vec::with_capacity(servers.len());
    let mut targets: Vec<SocketAddr> = Vec::with_capacity(servers.len());
    for server in servers {
        let (host, port) = split_server(server);
        let Some(resolved) =
            crate::proxy::resolve_name_all_watching(&host, port, false, None).map(|a| a.to_vec())
        else {
            continue;
        };
        let Some(target) = resolved
            .into_iter()
            .find(|addr| addr.is_ipv4() == addr_is_v4_of_local(socket))
        else {
            continue;
        };
        let mut transaction = [0u8; ferrox_core::stun::TRANSACTION_SIZE];
        if getrandom::fill(&mut transaction).is_err() {
            continue;
        }
        let mut request = [0u8; ferrox_core::stun::HEADER_LEN];
        let _ = ferrox_core::stun::binding_request_into(&mut request, &transaction);
        let _ = socket.send_to(&request, target);
        transactions.push(transaction);
        targets.push(target);
    }
    if transactions.is_empty() {
        return Vec::new();
    }
    let deadline = Instant::now() + Duration::from_secs(4);
    let _ = socket.set_read_timeout(Some(Duration::from_millis(50)));
    let mut results: Vec<SocketAddr> = Vec::new();
    let mut buffer = [0u8; 1500];
    while !transactions.is_empty() && Instant::now() < deadline {
        let Ok((length, source)) = socket.recv_from(&mut buffer) else {
            continue;
        };
        if !targets.contains(&source) {
            continue;
        }
        let packet = &buffer[..length.min(buffer.len())];
        for (at, transaction) in transactions.iter().enumerate() {
            if let Some(mapped) = ferrox_core::stun::decode_binding_response(packet, transaction) {
                results.push(mapped);
                transactions.remove(at);
                targets.remove(at);
                break;
            }
        }
    }
    let _ = socket.set_read_timeout(None);
    results.sort_unstable();
    results.dedup();
    match family {
        Family::V4 => results.retain(SocketAddr::is_ipv4),
        Family::V6 => results.retain(SocketAddr::is_ipv6),
        Family::Dual => {}
    }
    results
}

fn addr_is_v4_of_local(socket: &UdpSocket) -> bool {
    socket.local_addr().is_ok_and(|addr| addr.is_ipv4())
}

fn split_server(server: &str) -> (String, u16) {
    let server = server.trim();
    if let Ok(addr) = server.parse::<SocketAddr>() {
        return (addr.ip().to_string(), addr.port());
    }
    if let Some((host, port)) = server.rsplit_once(':')
        && let Ok(port) = port.parse::<u16>()
    {
        return (host.trim_matches(['[', ']']).to_owned(), port);
    }
    (server.to_owned(), 3478)
}

/// Discover, connect and punch one peer to dial: the reflexive locals STUN names, the rendezvous
/// names the peer's publics, and the punch opens the hole the QUIC dial then walks. `None` fails the
/// dial — the peer is only reachable through the punch, so no direct address is dialled instead.
#[must_use]
pub(crate) fn dial_peer(socket: &UdpSocket, config: &Config) -> Option<SocketAddr> {
    let locals = cap_locals(stun_discover(socket, &config.stun_servers, config.family));
    if locals.is_empty() {
        return None;
    }
    let meta = realm::Metadata::new_random()?;
    let client = Client::new(config);
    let (raw_peers, peer_meta) = client.connect(&config.id, &locals, &meta)?;
    let peers = realm::punch_candidates(&locals, &raw_peers, config.family);
    punch(socket, &peer_meta, &peers)
}

/// The pending state the serve loop's packet router demultiplexes into: one sender a STUN
/// discovery waits on, and one sender a punch attempt waits on. The router is the only reader of the
/// inbound socket, so no second reader steals the answers; the registration threads only hold these
/// senders.
#[allow(clippy::type_complexity)]
pub(crate) struct RealmState {
    events_stopped: std::sync::atomic::AtomicBool,
    events: std::sync::Mutex<Option<TcpStream>>,
    requests: RequestWatch,
    stun: std::sync::Mutex<
        std::collections::HashMap<
            [u8; ferrox_core::stun::TRANSACTION_SIZE],
            std::sync::mpsc::Sender<SocketAddr>,
        >,
    >,
    punch: std::sync::Mutex<
        std::collections::HashMap<
            [u8; realm::NONCE_SIZE],
            (realm::Metadata, std::sync::mpsc::Sender<SocketAddr>),
        >,
    >,
}

impl RealmState {
    /// Empty pending state: no discovery or punch is waiting for an answer yet.
    #[must_use]
    pub(crate) fn new() -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self {
            events_stopped: std::sync::atomic::AtomicBool::new(false),
            events: std::sync::Mutex::new(None),
            requests: RequestWatch::default(),
            stun: std::sync::Mutex::new(std::collections::HashMap::new()),
            punch: std::sync::Mutex::new(std::collections::HashMap::new()),
        })
    }

    /// Remember the events socket a stop must interrupt, refusing one that arrives after cancellation.
    pub(crate) fn watch_events(&self, stream: TcpStream) -> bool {
        if let Ok(mut slot) = self.events.lock() {
            if self
                .events_stopped
                .load(std::sync::atomic::Ordering::SeqCst)
            {
                let _ = stream.shutdown(std::net::Shutdown::Both);
                return false;
            }
            *slot = Some(stream);
            return true;
        }
        false
    }

    /// Forget the events socket once its stream ends.
    pub(crate) fn clear_events(&self) {
        if let Ok(mut slot) = self.events.lock() {
            let _ = slot.take();
        }
    }

    /// Shut registration request sockets so a blocked exchange returns before the worker joins.
    pub(crate) fn interrupt_requests(&self) {
        self.requests.interrupt();
    }

    /// Shut the events socket so a blocked read returns.
    pub(crate) fn interrupt_events(&self) {
        self.events_stopped
            .store(true, std::sync::atomic::Ordering::SeqCst);
        if let Ok(mut slot) = self.events.lock()
            && let Some(stream) = slot.take()
        {
            let _ = stream.shutdown(std::net::Shutdown::Both);
        }
    }
}

/// Discover the reflexive addresses the rendezvous names to for this `config`, through the serve
/// router's pending state rather than a second reader of the socket. The binding requests go out on
/// the serve socket; each answer the demux names it is forwarded here. `None` answers a fresh
/// transaction the RNG fails to draw, or a discovery that named no address at all — callers must
/// not announce an empty list.
#[must_use]
pub(crate) fn stun_discover_via_state(
    state: &RealmState,
    sock: &crate::quic::Datagram,
    servers: &[String],
    family: Family,
) -> Option<Vec<SocketAddr>> {
    let local = sock.local_addr().ok()?;
    let mut results: Vec<SocketAddr> = Vec::new();
    for server in servers {
        let (host, port) = split_server(server);
        let Some(resolved) =
            crate::proxy::resolve_name_all_watching(&host, port, false, None).map(|a| a.to_vec())
        else {
            continue;
        };
        let Some(target) = resolved
            .into_iter()
            .find(|addr| addr.is_ipv4() == local.is_ipv4())
        else {
            continue;
        };
        let mut transaction = [0u8; ferrox_core::stun::TRANSACTION_SIZE];
        if getrandom::fill(&mut transaction).is_err() {
            continue;
        }
        let (tx, rx) = std::sync::mpsc::channel();
        state
            .stun
            .lock()
            .ok()
            .map(|mut map| map.insert(transaction, tx));
        let mut request = [0u8; ferrox_core::stun::HEADER_LEN];
        let _ = ferrox_core::stun::binding_request_into(&mut request, &transaction);
        let _ = sock.send_to(&request, target);
        if let Ok(mapped) = rx.recv_timeout(Duration::from_secs(2)) {
            results.push(mapped);
        }
        state
            .stun
            .lock()
            .ok()
            .map(|mut map| map.remove(&transaction));
    }
    results.sort_unstable();
    results.dedup();
    match family {
        Family::V4 => results.retain(SocketAddr::is_ipv4),
        Family::V6 => results.retain(SocketAddr::is_ipv6),
        Family::Dual => {}
    }
    if results.is_empty() {
        return None;
    }
    Some(results)
}

/// Punch one peer through the serve router's pending state: hello every interval until the demux
/// hands an ack's source back. `None` answers only an empty peer list.
#[must_use]
pub(crate) fn punch_via_state(
    state: &RealmState,
    sock: &crate::quic::Datagram,
    meta: &realm::Metadata,
    peers: &[SocketAddr],
    stop: Option<&std::sync::atomic::AtomicBool>,
) -> Option<SocketAddr> {
    if peers.is_empty() {
        return None;
    }
    let (tx, rx) = std::sync::mpsc::channel();
    if let Ok(mut map) = state.punch.lock() {
        map.insert(meta.nonce, (meta.clone(), tx));
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut next_send = Instant::now();
    let found = loop {
        if stop.is_some_and(|stop| stop.load(std::sync::atomic::Ordering::Relaxed)) {
            break None;
        }
        let now = Instant::now();
        if now >= deadline {
            break None;
        }
        if now >= next_send {
            for peer in peers {
                let mut packet = [0u8; realm::MAX_WIRE_LEN];
                if let Some(written) = realm::encode_punch(PacketType::Hello, meta, &mut packet) {
                    let _ = sock.send_to(&packet[..written], *peer);
                }
            }
            next_send = now + Duration::from_millis(100);
        }
        let wait = next_send.min(deadline).saturating_duration_since(now);
        match rx.recv_timeout(wait.max(Duration::from_millis(1))) {
            Ok(from) => break Some(from),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(_) => break None,
        }
    };
    if let Ok(mut map) = state.punch.lock() {
        map.remove(&meta.nonce);
    }
    found
}

/// Try the demux once for a packet the router arrived: a STUN binding success for a pending
/// discovery, or a punch packet for a pending punch. `true` says the packet was the realm's and the
/// router must not feed it to quiche. A hello is answered ack immediately, so the NAT filter opens on
/// the peer's next visit even before the punch loop's hello lands.
#[must_use]
pub(crate) fn demux(
    state: &RealmState,
    sock: &crate::quic::Datagram,
    packet: &[u8],
    from: SocketAddr,
) -> bool {
    if ferrox_core::stun::is_message(packet) {
        // The transaction is the header bytes 8..20.
        let Ok(transaction) = <[u8; ferrox_core::stun::TRANSACTION_SIZE]>::try_from(&packet[8..20])
        else {
            return false;
        };
        if let Some(mapped) = ferrox_core::stun::decode_binding_response(packet, &transaction)
            && let Ok(mut map) = state.stun.lock()
            && let Some(tx) = map.remove(&transaction)
        {
            let _ = tx.send(mapped);
            return true;
        }
        // Even if no transaction is waiting, a STUN message the peer spoke is not a QUIC packet.
        return false;
    }
    if packet.len() < realm::MIN_WIRE_LEN || packet.len() > realm::MAX_WIRE_LEN {
        return false;
    }
    let mut found = None;
    if let Ok(map) = state.punch.lock() {
        for (meta, sender) in map.values() {
            let Some(key) = realm::punch_salt_key(packet, &meta.obfs) else {
                continue;
            };
            if !realm::magic_matches(packet, &key) {
                continue;
            }
            if let Some(decoded) = realm::decode_punch_with_key(packet, meta, &key) {
                found = Some((decoded.packet_type, meta.clone(), sender.clone()));
                break;
            }
        }
    }
    let Some((packet_type, meta, sender)) = found else {
        return false;
    };
    if packet_type == PacketType::Hello {
        let mut ack = [0u8; realm::MAX_WIRE_LEN];
        if let Some(written) = realm::encode_punch(PacketType::Ack, &meta, &mut ack) {
            let _ = sock.send_to(&ack[..written], from);
        }
    }
    let _ = sender.send(from);
    true
}

fn end_registration_session(
    session_stop: &mut Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    heartbeat: &mut Option<std::thread::JoinHandle<()>>,
    requests: &mut Option<std::sync::Arc<RequestWatch>>,
) {
    if let Some(stop) = session_stop.take() {
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
    }
    if let Some(requests) = requests.take() {
        requests.interrupt();
    }
    if let Some(handle) = heartbeat.take() {
        let _ = handle.join();
    }
}

/// Register this serve at the rendezvous and answer its punches until `stop` names the end: the
/// heartbeat and the events stream run beside each other, each recovering from a refused or closed
/// rendezvous with the reference's backoff (one second doubling to thirty), and each punch event
/// answers its `connect_response` before its hello walk begins. A rendezvous that refuses is
/// logged and retried — the direct lane still serves — while a punch that times out simply ends its
/// visit: the peer punches again and the demux hands the next answer to the next attempt.
#[allow(
    clippy::needless_pass_by_value,
    clippy::too_many_lines,
    clippy::never_loop
)]
pub(crate) fn serve_registration(
    sock: std::sync::Arc<crate::quic::Datagram>,
    config: &Config,
    state: std::sync::Arc<RealmState>,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
) {
    let client = Client::new(config);
    let mut backoff = Duration::from_secs(1);
    let mut heartbeat: Option<std::thread::JoinHandle<()>> = None;
    let mut punches: Vec<std::thread::JoinHandle<()>> = Vec::new();
    let mut active_requests: Option<std::sync::Arc<RequestWatch>> = None;
    let mut active_stop: Option<std::sync::Arc<std::sync::atomic::AtomicBool>> = None;
    loop {
        if stop.load(std::sync::atomic::Ordering::Relaxed) {
            break;
        }
        let Some(base) =
            stun_discover_via_state(&state, &sock, &config.stun_servers, config.family)
        else {
            napping(backoff.min(Duration::from_secs(30)), || {
                stop.load(std::sync::atomic::Ordering::Relaxed)
            });
            backoff = (backoff * 2).min(Duration::from_secs(30));
            continue;
        };
        let mut locals = base;
        if let Some(mapping) = &config.port_mapping.filter(|mapping| mapping.enabled) {
            if let Some(external) = crate::hysteria_realm::port_mapping_external(
                sock.local_addr().ok(),
                mapping.timeout,
                mapping.lifetime,
            ) {
                if !locals.contains(&external) {
                    locals.push(external);
                    locals.sort_unstable();
                    locals.dedup();
                }
            } else {
                eprintln!(
                    "hysteria realm port mapping: gateway unreachable; serving without a gateway address"
                );
            }
        }
        locals = cap_locals(locals);
        let shared_locals = std::sync::Arc::new(std::sync::Mutex::new(locals.clone()));
        let Some((session, ttl)) = client.register(&config.id, &locals, Some(&state)) else {
            napping(backoff.min(Duration::from_secs(30)), || {
                stop.load(std::sync::atomic::Ordering::Relaxed)
            });
            backoff = (backoff * 2).min(Duration::from_secs(30));
            continue;
        };
        let heartbeat_client = client.clone();
        let heartbeat_id = config.id.clone();
        let heartbeat_session = session.clone();
        let heartbeat_sock = std::sync::Arc::clone(&sock);
        let heartbeat_state = std::sync::Arc::clone(&state);
        let heartbeat_locals = std::sync::Arc::clone(&shared_locals);
        let heartbeat_stop = std::sync::Arc::clone(&stop);
        let heartbeat_servers = config.stun_servers.clone();
        let heartbeat_family = config.family;
        let heartbeat_mapping = config.port_mapping;
        let ttl_for_heartbeat = ttl;
        let session_stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let heartbeat_session_stop = std::sync::Arc::clone(&session_stop);
        let session_requests = std::sync::Arc::new(RequestWatch::default());
        let heartbeat_requests = std::sync::Arc::clone(&session_requests);
        heartbeat = Some(std::thread::spawn(move || {
            heartbeat_loop(
                heartbeat_client,
                &heartbeat_id,
                &heartbeat_session,
                heartbeat_sock,
                heartbeat_state,
                heartbeat_locals,
                heartbeat_servers,
                heartbeat_family,
                heartbeat_mapping,
                ttl_for_heartbeat,
                heartbeat_stop,
                heartbeat_session_stop,
                heartbeat_requests,
            );
        }));
        active_stop = Some(std::sync::Arc::clone(&session_stop));
        active_requests = Some(session_requests);
        let events_client = client.clone();
        if stop.load(std::sync::atomic::Ordering::Relaxed) {
            let _ = events_client.deregister(&config.id, &session);
            break;
        }
        let Some(mut stream) = events_client.open_events(
            &config.id,
            &session,
            std::sync::Arc::clone(&stop),
            |handle| state.watch_events(handle),
        ) else {
            state.clear_events();
            end_registration_session(&mut active_stop, &mut heartbeat, &mut active_requests);
            let _ = events_client.deregister(&config.id, &session);
            napping(backoff.min(Duration::from_secs(30)), || {
                stop.load(std::sync::atomic::Ordering::Relaxed)
            });
            backoff = (backoff * 2).min(Duration::from_secs(30));
            continue;
        };
        if stop.load(std::sync::atomic::Ordering::Relaxed) {
            state.clear_events();
            break;
        }
        backoff = Duration::from_secs(1);
        while let Some((peer_addresses, meta, nonce)) = stream.next_punch() {
            punches.retain(|handle| !handle.is_finished());
            if stop.load(std::sync::atomic::Ordering::Relaxed) {
                break;
            }
            let cached = shared_locals
                .lock()
                .ok()
                .map_or_else(|| locals.clone(), |guard| guard.clone());
            let discovered =
                stun_discover_via_state(&state, &sock, &config.stun_servers, config.family);
            let mut current_locals = fresh_locals(discovered, cached);
            if let Some(mapping) = config.port_mapping.filter(|mapping| mapping.enabled)
                && let Some(external) =
                    port_mapping_external(sock.local_addr().ok(), mapping.timeout, mapping.lifetime)
                && !current_locals.contains(&external)
            {
                current_locals.push(external);
                current_locals.sort_unstable();
                current_locals.dedup();
            }
            let expanded = realm::punch_candidates(&current_locals, &peer_addresses, config.family);
            if expanded.is_empty() || punches.len() >= MAX_PUNCH_THREADS {
                continue;
            }
            if let Ok(mut guard) = shared_locals.lock() {
                guard.clone_from(&current_locals);
            }
            let _ = events_client.connect_response(
                &config.id,
                &session,
                &nonce,
                &current_locals,
                Some(&state),
            );
            if stop.load(std::sync::atomic::Ordering::Relaxed) {
                break;
            }
            let punch_state = std::sync::Arc::clone(&state);
            let punch_sock = std::sync::Arc::clone(&sock);
            let punch_stop = std::sync::Arc::clone(&stop);
            if let Ok(handle) = std::thread::Builder::new().spawn(move || {
                let _ = punch_via_state(
                    &punch_state,
                    &punch_sock,
                    &meta,
                    &expanded,
                    Some(&punch_stop),
                );
            }) {
                punches.push(handle);
            }
        }
        punches.retain(|handle| !handle.is_finished());
        state.clear_events();
        if stop.load(std::sync::atomic::Ordering::Relaxed) {
            break;
        }
        end_registration_session(&mut active_stop, &mut heartbeat, &mut active_requests);
        let _ = events_client.deregister(&config.id, &session);
        napping(backoff.min(Duration::from_secs(30)), || {
            stop.load(std::sync::atomic::Ordering::Relaxed)
        });
        backoff = (backoff * 2).min(Duration::from_secs(30));
    }
    end_registration_session(&mut active_stop, &mut heartbeat, &mut active_requests);
    for handle in punches {
        let _ = handle.join();
    }
}

/// One heartbeat wait: every `ttl / 2` (fifteen seconds when the rendezvous names no ttl) the
/// reflexive locals are re-discovered, and only a change travels as the heartbeat body.
#[allow(clippy::too_many_arguments, clippy::needless_pass_by_value)]
fn heartbeat_loop(
    client: Client,
    id: &str,
    session: &str,
    sock: std::sync::Arc<crate::quic::Datagram>,
    state: std::sync::Arc<RealmState>,
    locals: std::sync::Arc<std::sync::Mutex<Vec<SocketAddr>>>,
    servers: Vec<String>,
    family: Family,
    mapping: Option<realm::PortMapping>,
    ttl: u64,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    session_stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    requests: std::sync::Arc<RequestWatch>,
) {
    let mut interval = if ttl > 0 {
        Duration::from_secs(ttl / 2).max(Duration::from_secs(1))
    } else {
        Duration::from_secs(15)
    };
    if let Some(mapping) = mapping
        .as_ref()
        .filter(|mapping| mapping.enabled && mapping.lifetime > 0)
    {
        interval =
            interval.min(Duration::from_secs(mapping.lifetime / 2).max(Duration::from_secs(1)));
    }
    loop {
        if stop.load(std::sync::atomic::Ordering::Relaxed)
            || session_stop.load(std::sync::atomic::Ordering::Relaxed)
        {
            return;
        }
        napping(interval, || {
            stop.load(std::sync::atomic::Ordering::Relaxed)
                || session_stop.load(std::sync::atomic::Ordering::Relaxed)
        });
        if stop.load(std::sync::atomic::Ordering::Relaxed)
            || session_stop.load(std::sync::atomic::Ordering::Relaxed)
        {
            return;
        }
        let mut next = stun_discover_via_state(&state, &sock, &servers, family)
            .or_else(|| locals.lock().ok().map(|locals| locals.to_vec()))
            .unwrap_or_default();
        if let Some(mapping) = mapping.filter(|mapping| mapping.enabled)
            && let Some(external) =
                port_mapping_external(sock.local_addr().ok(), mapping.timeout, mapping.lifetime)
            && !next.contains(&external)
        {
            next.push(external);
            next.sort_unstable();
            next.dedup();
        }
        next = cap_locals(next);
        let moved = locals.lock().is_ok_and(|guard| *guard != next);
        let sent = if moved {
            client.heartbeat(id, session, Some(&next), &requests)
        } else {
            client.heartbeat(id, session, None, &requests)
        };
        if sent.is_some()
            && moved
            && let Ok(mut guard) = locals.lock()
        {
            guard.clone_from(&next);
        }
    }
}

/// The locals a punch announces: a fresh discovery wins over the cached set, because a NAT rebind
/// between heartbeats would otherwise advertise an address no longer reachable.
fn fresh_locals(discovered: Option<Vec<SocketAddr>>, cached: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let mut locals = discovered.unwrap_or(cached);
    locals.sort_unstable();
    locals.dedup();
    locals
}

/// Ask the local gateway for a UDP mapping of `local` and read its external address back: SSDP
/// discovery finds the gateway, its description names the `WAN` service the mapping travels to, and
/// `AddPortMapping` followed by `GetExternalIPAddress` carries it — every write lands in the caller's
/// buffer before it leaves. `None` answers when no gateway names itself in time; the caller
/// continues without a gateway address, as the reference does when its mapper fails to initialise.
#[must_use]
pub(crate) fn port_mapping_external(
    local: Option<SocketAddr>,
    timeout_secs: u64,
    lifetime_secs: u64,
) -> Option<SocketAddr> {
    let local = local?;
    let deadline = Instant::now() + Duration::from_secs(timeout_secs.max(1));
    let location = ssdp_discover(deadline)?;
    map_via_gateway(&location, local.ip(), local.port(), lifetime_secs)
}

/// Map `internal_port` through the gateway a device description at `location` names: fetch its
/// description, `AddPortMapping` on the `WAN` service it lists, then `GetExternalIPAddress` for the
/// address the mapping is reachable at. `None` answers when any hop refuses; the caller continues
/// with its STUN address instead.
fn map_via_gateway(
    location: &str,
    internal_client: std::net::IpAddr,
    internal_port: u16,
    lifetime_secs: u64,
) -> Option<SocketAddr> {
    let (gateway_host, gateway_port, root_path) = ferrox_core::portmap::split_url(location)?;
    let root = http_get(&gateway_host, gateway_port, &root_path)?;
    let (url_base, service) = ferrox_core::portmap::parse_root_desc(&root)?;
    let base = url_base.as_deref().unwrap_or(location);
    let control = ferrox_core::portmap::join_control(Some(base), &service.control_url);
    let (control_host, control_port, control_path) = ferrox_core::portmap::split_url(&control)?;
    if !same_host(&gateway_host, &control_host) {
        return None;
    }
    let internal_client = reachable_client(internal_client, &control_host, control_port)?;
    let mut body = [0u8; 4096];
    let lease = u32::try_from(lifetime_secs).unwrap_or(u32::MAX);
    let written = ferrox_core::portmap::add_mapping_body(
        &service.service_type,
        internal_client,
        internal_port,
        "hysteria-realm",
        lease,
        &mut body,
    )?;
    soap_call(
        &control_host,
        control_port,
        &control_path,
        &service.service_type,
        "AddPortMapping",
        &body[..written],
    )?;
    let external_port = internal_port;
    let mut body = [0u8; 1024];
    let written = ferrox_core::portmap::external_ip_body(&service.service_type, &mut body)?;
    let reply = soap_call(
        &control_host,
        control_port,
        &control_path,
        &service.service_type,
        "GetExternalIPAddress",
        &body[..written],
    )?;
    let ip = ferrox_core::portmap::parse_external_ip(&reply)?;
    if ip.is_unspecified() || ip.is_loopback() {
        return None;
    }
    Some(SocketAddr::new(ip, external_port))
}

/// The LAN address a wildcard-bound socket reaches the gateway from, so a mapping names an address
/// the gateway can return traffic to.
fn reachable_client(client: std::net::IpAddr, host: &str, port: u16) -> Option<std::net::IpAddr> {
    if !client.is_unspecified() {
        return Some(client);
    }
    let bind = if client.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    // A gateway host from SSDP is never resolved here: probe only literal addresses, so a spoofed LOCATION cannot make this process query a stranger's name.
    let ip: std::net::IpAddr = host.parse().ok()?;
    let probe = std::net::UdpSocket::bind(bind).ok()?;
    probe.connect(SocketAddr::new(ip, port)).ok()?;
    let ip = probe.local_addr().ok()?.ip();
    (!ip.is_unspecified()).then_some(ip)
}

/// The default gateway of the serving route, when the platform route table names one.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn default_gateway() -> Option<std::net::IpAddr> {
    let mut manager = route_manager::RouteManager::new().ok()?;
    manager.list().ok()?.into_iter().find_map(|route| {
        (route.destination().is_unspecified()
            && route.prefix() == 0
            && route.kind() == route_manager::RouteKind::Unicast)
            .then_some(route.gateway())
            .flatten()
            .filter(std::net::IpAddr::is_ipv4)
    })
}

#[cfg(target_os = "windows")]
fn default_gateway() -> Option<std::net::IpAddr> {
    let mut manager = route_manager::RouteManager::new().ok()?;
    manager.list().ok()?.into_iter().find_map(|route| {
        (route.destination().is_unspecified() && route.prefix() == 0)
            .then_some(route.gateway())
            .flatten()
            .filter(std::net::IpAddr::is_ipv4)
    })
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
fn default_gateway() -> Option<std::net::IpAddr> {
    None
}

/// SSDP `M-SEARCH` discovery: one multicast search per advertised type, plus a unicast search to the
/// default gateway of the local route when the local address names its subnet. The first `LOCATION`
/// any router answers names the gateway the mapping travels to.
fn ssdp_discover(deadline: Instant) -> Option<String> {
    use std::net::UdpSocket;
    let sock = UdpSocket::bind("0.0.0.0:0")
        .ok()
        .or_else(|| UdpSocket::bind("[::]:0").ok())?;
    let _ = sock.set_read_timeout(Some(Duration::from_millis(100)));
    let _ = sock.set_multicast_loop_v4(true);
    let mut buf = [0u8; 1024];
    let unicast = default_gateway()
        .map(|gateway| SocketAddr::new(gateway, ferrox_core::portmap::SSDP_MULTICAST.port()));
    let mut x = 0u64;
    while Instant::now() < deadline {
        for st in ferrox_core::portmap::SEARCH_TYPES {
            let written = ferrox_core::portmap::ssdp_search(st, &mut buf)?;
            let _ = sock.send_to(&buf[..written], ferrox_core::portmap::SSDP_MULTICAST);
            if let Some(unicast) = unicast {
                let _ = sock.send_to(&buf[..written], unicast);
            }
        }
        let mut reply = [0u8; 2048];
        if let Ok((len, from)) = sock.recv_from(&mut reply) {
            let reply = &reply[..len];
            if ssdp_response(reply)
                && let Some(location) = ferrox_core::portmap::ssdp_location(reply)
            {
                let Some((host, _, _)) = ferrox_core::portmap::split_url(&location) else {
                    continue;
                };
                if host
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|host| host == from.ip())
                {
                    return Some(location);
                }
            }
        }
        x = x.wrapping_add(1);
        let _ = x;
    }
    None
}

/// A datagram is an SSDP search response, not a search request or an unsolicited advert: it
/// carries a success status rather than a search request's `MAN` header.
fn ssdp_response(bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    let mut lines = text.lines();
    let Some(status) = lines.next() else {
        return false;
    };
    if !(status.starts_with("HTTP/1.1 200") || status.starts_with("HTTP/1.0 200")) {
        return false;
    }
    !lines.any(|line| {
        line.split_once(':')
            .is_some_and(|(name, _)| name.trim().eq_ignore_ascii_case("man"))
    })
}

/// The description and its control URL must name the same gateway the SSDP reply came from.
fn same_host(left: &str, right: &str) -> bool {
    if left.eq_ignore_ascii_case(right) {
        return true;
    }
    matches!(
        (
            left.parse::<std::net::IpAddr>(),
            right.parse::<std::net::IpAddr>()
        ),
        (Ok(left), Ok(right)) if left == right
    )
}

/// One closed HTTP exchange to the gateway's description or control URL. `None` answers only a
/// transport failure, a non-2xx reply, or a body that will not fit the ceiling.
fn http_get(host: &str, port: u16, path: &str) -> Option<String> {
    http_exchange(host, port, "GET", path, None, None)
}

/// One SOAP call to the control URL the description names. The envelope rides its own `SOAPAction`
/// header and `text/xml` body, as the gateway requires.
fn soap_call(
    host: &str,
    port: u16,
    path: &str,
    service: &str,
    action: &str,
    body: &[u8],
) -> Option<String> {
    http_exchange(
        host,
        port,
        "POST",
        path,
        Some((service, action)),
        Some(body),
    )
}

fn http_exchange(
    host: &str,
    port: u16,
    method: &str,
    path: &str,
    soap_action: Option<(&str, &str)>,
    body: Option<&[u8]>,
) -> Option<String> {
    // UPnP control hosts are link-local literals: a name here arrived via SSDP and is refused before any resolve or dial.
    let ip: std::net::IpAddr = host.parse().ok()?;
    let address = SocketAddr::new(ip, port);
    let mut stream = ferrox_core::tcp::connect_timeout(&address, Duration::from_secs(3)).ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
    let request = build_request(
        method,
        path,
        host,
        Some(port),
        "",
        soap_action,
        body.map(|body| ("text/xml", body)),
    );
    stream.write_all(&request).ok()?;
    stream.flush().ok()?;
    read_http_body(&mut stream, false)
}

/// Punch the hole the QUIC dial walks: at every interval a hello goes to every candidate, and the
/// first packet that answers as the meta the punch is under returns its source. A hello from the
/// peer is answered with an ack before the return, so both NAT filters open before QUIC arrives.
/// The walk ends at the punch timeout with `None`.
#[must_use]
pub(crate) fn punch(
    socket: &UdpSocket,
    meta: &Metadata,
    peers: &[SocketAddr],
) -> Option<SocketAddr> {
    if peers.is_empty() {
        return None;
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut next_send = Instant::now();
    let mut buffer = [0u8; realm::MAX_WIRE_LEN];
    loop {
        let now = Instant::now();
        if now >= deadline {
            return None;
        }
        if now >= next_send {
            for peer in peers {
                let mut packet = [0u8; realm::MAX_WIRE_LEN];
                if let Some(written) = realm::encode_punch(PacketType::Hello, meta, &mut packet) {
                    let _ = socket.send_to(&packet[..written], peer);
                }
            }
            next_send = now + Duration::from_millis(100);
        }
        let wait = next_send.min(deadline).saturating_duration_since(now);
        let _ = socket.set_read_timeout(Some(wait.max(Duration::from_millis(1))));
        let Ok((length, from)) = socket.recv_from(&mut buffer) else {
            continue;
        };
        if let Some(packet) = realm::decode_punch(&buffer[..length], meta) {
            if packet.packet_type == PacketType::Hello {
                let mut ack = [0u8; realm::MAX_WIRE_LEN];
                if let Some(written) = realm::encode_punch(PacketType::Ack, meta, &mut ack) {
                    let _ = socket.send_to(&ack[..written], from);
                }
            }
            return Some(from);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    #[test]
    fn a_chunk_size_line_is_bounded() {
        let mut reader = ChunkedReader::new(std::io::Cursor::new(vec![b'a'; 1100]));
        let error = reader.read(&mut [0u8; 8]).expect_err("too long");
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    }

    /// The body cap cannot bound a header line the reader buffers before it sees the body.
    #[test]
    fn an_unbounded_http_header_line_is_refused() {
        let mut response = Vec::new();
        response.extend_from_slice(b"HTTP/1.1 200 OK\r\nX: ");
        response.extend_from_slice(&vec![b'a'; 128 * 1024]);
        response.extend_from_slice(b"\r\nContent-Length: 0\r\n\r\n");
        let mut cursor = std::io::Cursor::new(response);
        assert!(read_http_body(&mut cursor, false).is_none());
    }

    /// A long-lived SSE stream stays useful only while each decoded event is bounded.
    #[test]
    fn an_unbounded_sse_event_is_refused() {
        let huge = "a".repeat(128 * 1024);
        let body = format!("data:{huge}\n");
        let mut stream = EventStream {
            reader: std::io::BufReader::new(Box::new(std::io::Cursor::new(body.into_bytes()))),
            event: String::new(),
            data: String::new(),
            stop: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        };
        assert!(stream.next_punch().is_none());
        assert!(
            stream.data.len() < 128 * 1024,
            "the event buffer grew to {} bytes",
            stream.data.len()
        );
    }

    /// A malformed peer is dropped before the walk, so it can never become a punch destination;
    /// the valid peers the same response names still reach the candidate list.
    #[test]
    fn a_malformed_peer_never_joins_the_punch_walk() {
        let body = r#"{"addresses":["192.0.2.1:5000","192.0.2.2:notaport","[2001:db8::1]:6000"]}"#;
        assert_eq!(
            json_addr_list(&crate::json::parse(body).expect("json"), "addresses"),
            vec![
                "192.0.2.1:5000".parse().expect("address"),
                "[2001:db8::1]:6000".parse().expect("address"),
            ]
        );
    }

    /// The response path indexes the pending connect by the event's own spelling.
    #[test]
    fn a_punch_event_keeps_the_nonce_spelling() {
        let nonce = realm::hex_encode(&[0xab; realm::NONCE_SIZE]).to_ascii_uppercase();
        let obfs = realm::hex_encode(&[0xcd; realm::OBFS_SIZE]);
        let body = format!(
            "event:punch\ndata:{{\"addresses\":[],\"nonce\":\"{nonce}\",\"obfs\":\"{obfs}\"}}\n\n"
        );
        let mut stream = EventStream {
            reader: std::io::BufReader::new(Box::new(std::io::Cursor::new(body.into_bytes()))),
            event: String::new(),
            data: String::new(),
            stop: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        };
        let (_, _, seen) = stream.next_punch().expect("punch");
        assert_eq!(seen, nonce);
    }

    /// Whitespace around a field's colon is legal JSON and must not hide the field.
    #[test]
    fn a_reply_with_spaces_parses() {
        let body = crate::json::parse(r#"{"session_id" : "abc", "ttl" : 20}"#).expect("json");
        assert_eq!(json_string(&body, "session_id").as_deref(), Some("abc"));
        assert_eq!(json_u64(&body, "ttl"), Some(20));
    }

    /// The rendezvous accepts at most eight addresses; a longer merged list keeps both families.
    #[test]
    fn a_long_candidate_list_keeps_both_families() {
        let locals = (1..=6)
            .map(|port| format!("192.0.2.1:{port}").parse().expect("v4"))
            .chain((1..=4).map(|port| format!("[2001:db8::1]:{port}").parse().expect("v6")))
            .collect();
        let capped = cap_locals(locals);
        assert_eq!(capped.len(), 8);
        assert!(capped.iter().any(SocketAddr::is_ipv4));
        assert!(capped.iter().any(SocketAddr::is_ipv6));
    }

    /// Chunk boundaries count bytes, so a character split across two chunks still decodes once.
    #[test]
    fn a_character_split_across_chunks_still_decodes() {
        let response =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\n\xc3\r\n1\r\n\xa9\r\n0\r\n\r\n";
        assert_eq!(
            read_http_body(&mut std::io::Cursor::new(response.to_vec()), false).as_deref(),
            Some("\u{e9}")
        );
    }

    /// A close-delimited body is read to the end instead of being treated as empty.
    #[test]
    fn a_close_delimited_body_is_read() {
        let response = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nhello";
        assert_eq!(
            read_http_body(&mut std::io::Cursor::new(response.to_vec()), false).as_deref(),
            Some("hello")
        );
    }

    /// A status that cannot carry a body ends at the blank line, so a peer that holds the
    /// connection open is not read until the deadline.
    #[test]
    fn a_bodyless_status_does_not_wait_for_one() {
        struct HeadThenStall {
            head: Vec<u8>,
        }
        impl Read for HeadThenStall {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.head.is_empty() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::WouldBlock,
                        "body read after a bodyless status",
                    ));
                }
                let at = buf.len().min(self.head.len());
                buf[..at].copy_from_slice(&self.head[..at]);
                self.head.drain(..at);
                Ok(at)
            }
        }
        impl Write for HeadThenStall {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        for (status, expected) in [
            ("205 Reset Content", Some("")),
            ("101 Switching Protocols", None),
            ("304 Not Modified", None),
        ] {
            let mut stream = HeadThenStall {
                head: format!("HTTP/1.1 {status}\r\n\r\n").into_bytes(),
            };
            assert_eq!(
                read_http_body(&mut stream, false).as_deref(),
                expected,
                "{status} read a body"
            );
        }
    }

    /// A loopback gateway whose description has no `URLBase`, so its relative control URL resolves
    /// against the description location, and whose empty `AddPortMapping` reply leaves the external
    /// port as the requested one. The mapping the realm registers is the one this gateway handed out.
    #[test]
    fn a_gateway_maps_the_port_and_names_its_external_address() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("binds");
        let port = listener.local_addr().expect("addr").port();
        std::thread::spawn(move || {
            for client in listener.incoming() {
                let Ok(stream) = client else { continue };
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut reader = std::io::BufReader::new(stream.try_clone().expect("clones"));
                let mut request = String::new();
                {
                    let mut line = String::new();
                    if reader.read_line(&mut line).is_err() {
                        continue;
                    }
                    request.push_str(&line);
                    let mut content_length = 0usize;
                    loop {
                        let mut header = String::new();
                        if reader.read_line(&mut header).is_err()
                            || header == "\r\n"
                            || header == "\n"
                        {
                            break;
                        }
                        if let Some((name, value)) = header.split_once(':')
                            && name.trim().eq_ignore_ascii_case("content-length")
                        {
                            content_length = value.trim().parse().unwrap_or(0);
                        }
                        request.push_str(&header);
                    }
                    let mut body = vec![0u8; content_length];
                    if content_length > 0 && reader.read_exact(&mut body).is_err() {
                        continue;
                    }
                    request.push_str(std::str::from_utf8(&body).unwrap_or(""));
                }
                let mut stream = stream;
                let head = request;
                let first = head.lines().next().unwrap_or_default();
                if first.starts_with("GET ") {
                    let body = r"<root><serviceList><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>../ctl/wan</controlURL></service></serviceList></root>";
                    let _ = write!(
                        stream,
                        "HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                } else if first.starts_with("POST /ctl/wan ") {
                    let action = head
                        .lines()
                        .find_map(|line| line.strip_prefix("SOAPAction:"))
                        .unwrap_or_default()
                        .trim()
                        .trim_matches('"');
                    let body = if action.ends_with("AddPortMapping") {
                        r"<s:Envelope><s:Body><u:AddPortMappingResponse></u:AddPortMappingResponse></s:Body></s:Envelope>".to_owned()
                    } else {
                        r"<s:Envelope><s:Body><u:GetExternalIPAddressResponse><NewExternalIPAddress>203.0.113.7</NewExternalIPAddress></u:GetExternalIPAddressResponse></s:Body></s:Envelope>".to_owned()
                    };
                    let _ = write!(
                        stream,
                        "HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                }
            }
        });
        let location = format!("http://127.0.0.1:{port}/rootDesc.xml");
        let mapped = map_via_gateway(&location, [0, 0, 0, 0].into(), 4000, 600)
            .expect("a mapping and its external address");
        assert_eq!(
            mapped.to_string(),
            "203.0.113.7:4000",
            "the gateway's port and address are the registered ones"
        );
    }

    fn pending_punch() -> (
        std::sync::Arc<RealmState>,
        Metadata,
        std::sync::mpsc::Receiver<SocketAddr>,
    ) {
        let state = RealmState::new();
        let meta = Metadata {
            nonce: [7; realm::NONCE_SIZE],
            obfs: [9; realm::OBFS_SIZE],
        };
        let (tx, rx) = std::sync::mpsc::channel();
        state
            .punch
            .lock()
            .expect("punch lock")
            .insert(meta.nonce, (meta.clone(), tx));
        (state, meta, rx)
    }

    /// A packet that is not the pending punch costs no vector: the demux walks the map where it lies.
    #[test]
    fn a_pending_punch_costs_no_vector_on_a_foreign_packet() {
        let (state, _, _rx) = pending_punch();
        let sock = crate::quic::Datagram::plain(UdpSocket::bind("127.0.0.1:0").expect("binds"));
        let packet = [0u8; realm::MIN_WIRE_LEN];
        let from: SocketAddr = "127.0.0.1:9".parse().expect("address");
        let (handled, counts) =
            ferrox_core::alloc_count::measure(|| demux(&state, &sock, &packet, from));
        assert!(!handled);
        assert_eq!(
            counts.allocs, 0,
            "a foreign packet allocated a pending-punch copy"
        );
    }

    #[test]
    fn a_punch_uses_fresh_locals_over_the_cached_set() {
        let cached = vec!["192.0.2.1:1".parse().expect("cached")];
        let fresh = vec!["198.51.100.1:1".parse().expect("fresh")];
        assert_eq!(
            fresh_locals(Some(fresh.clone()), cached.clone()),
            fresh,
            "a rebind between heartbeats must announce the new address"
        );
        assert_eq!(
            fresh_locals(None, cached.clone()),
            cached,
            "a failed discovery falls back to the last good set"
        );
    }

    /// The events head is read with the same ceiling as every other HTTP head: a status or header
    /// line that never ends cannot grow the buffer without bound.
    #[test]
    fn an_unbounded_events_header_is_refused() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("binds");
        let port = listener.local_addr().expect("addr").port();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accepts");
            let mut reply = b"HTTP/1.1 200 OK\r\nX-Long: ".to_vec();
            reply.extend(std::iter::repeat_n(b'a', MAX_HTTP_LINE + 1));
            reply.extend_from_slice(b"\r\n\r\n");
            let _ = stream.write_all(&reply);
        });
        let client = Client {
            scheme: "http".to_owned(),
            host: "127.0.0.1".to_owned(),
            port,
            authority: format!("127.0.0.1:{port}"),
            token: String::new(),
        };
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        assert!(
            client.open_events("slot", "", stop, |_| true).is_none(),
            "a header line over the ceiling ends the open"
        );
        server.join().expect("joins");
    }

    #[test]
    fn an_ssdp_search_request_is_not_a_response() {
        assert!(ssdp_response(
            b"HTTP/1.1 200 OK\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\nUSN: uuid:1\r\nLOCATION: http://127.0.0.1/rootDesc.xml\r\n\r\n"
        ));
        assert!(!ssdp_response(
            b"M-SEARCH * HTTP/1.1\r\nMAN: \"ssdp:discover\"\r\nST: ssdp:all\r\n\r\n"
        ));
    }

    #[test]
    fn a_gateway_control_url_must_name_the_reply_host() {
        assert!(same_host("192.0.2.1", "192.0.2.1"));
        assert!(same_host("2001:db8::1", "2001:db8::1"));
        assert!(!same_host("192.0.2.1", "192.0.2.2"));
        assert!(!same_host("192.0.2.1", "example.test"));
    }

    /// The rendezvous may wait ten seconds for fresh addresses, so `/connect` cannot share the
    /// ordinary exchange's five-second read deadline.
    #[test]
    fn a_connect_exchange_waits_past_the_ordinary_read_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("binds");
        let port = listener.local_addr().expect("addr").port();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accepts");
            std::thread::sleep(std::time::Duration::from_millis(5_500));
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        });
        let client = Client {
            scheme: "http".to_owned(),
            host: "127.0.0.1".to_owned(),
            port,
            authority: format!("127.0.0.1:{port}"),
            token: String::new(),
        };
        let reply = client.exchange("POST", "/v1/id/connect", "", None);
        server.join().expect("joins");
        assert!(
            reply.is_some(),
            "the connect exchange kept its longer deadline"
        );
    }

    #[test]
    fn a_cleartext_rendezvous_never_receives_a_bearer() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("binds");
        listener.set_nonblocking(true).expect("nonblocking");
        let port = listener.local_addr().expect("addr").port();
        let client = Client {
            scheme: "http".to_owned(),
            host: "127.0.0.1".to_owned(),
            port,
            authority: format!("127.0.0.1:{port}"),
            token: "realm-token".to_owned(),
        };
        assert!(
            client
                .exchange("POST", "/v1/slot", "realm-token", None)
                .is_none(),
            "a cleartext credential is refused"
        );
        assert!(
            listener.accept().is_err(),
            "nothing was dialled before the refusal"
        );
        let client = Client {
            token: String::new(),
            ..client
        };
        assert!(
            client
                .open_events(
                    "slot",
                    "session-id",
                    std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
                    |_| true,
                )
                .is_none(),
            "a cleartext session bearer is refused"
        );
        assert!(
            listener.accept().is_err(),
            "the events request was refused before a dial"
        );
    }

    /// The rendezvous registers and deregisters at `/v1/{id}`; only a named sub-slot adds a slash.
    #[test]
    fn a_slot_without_a_subpath_has_no_trailing_slash() {
        assert_eq!(join_path("realm-a", ""), "/v1/realm-a");
        assert_eq!(join_path("realm-a", "heartbeat"), "/v1/realm-a/heartbeat");
        assert_eq!(join_path("realm-a", "connect"), "/v1/realm-a/connect");
    }

    /// The pending punch still reads its own hello and hands the source to the waiter.
    #[test]
    fn a_punch_packet_still_reaches_its_waiter() {
        let (state, meta, rx) = pending_punch();
        let sock = crate::quic::Datagram::plain(UdpSocket::bind("127.0.0.1:0").expect("binds"));
        let mut packet = [0u8; realm::MAX_WIRE_LEN];
        let written = realm::encode_punch(PacketType::Hello, &meta, &mut packet).expect("hello");
        let from: SocketAddr = "127.0.0.1:9".parse().expect("address");
        assert!(demux(&state, &sock, &packet[..written], from));
        assert_eq!(
            rx.recv_timeout(Duration::from_secs(1)).expect("the waiter"),
            from
        );
    }

    #[test]
    fn a_punch_passes_decoy_metas_to_its_waiter() {
        let state = RealmState::new();
        let decoy = Metadata {
            nonce: [1; realm::NONCE_SIZE],
            obfs: [2; realm::OBFS_SIZE],
        };
        let (decoy_tx, decoy_rx) = std::sync::mpsc::channel();
        state
            .punch
            .lock()
            .expect("punch lock")
            .insert(decoy.nonce, (decoy, decoy_tx));
        let meta = Metadata {
            nonce: [7; realm::NONCE_SIZE],
            obfs: [9; realm::OBFS_SIZE],
        };
        let (tx, rx) = std::sync::mpsc::channel();
        state
            .punch
            .lock()
            .expect("punch lock")
            .insert(meta.nonce, (meta.clone(), tx));
        let sock = crate::quic::Datagram::plain(UdpSocket::bind("127.0.0.1:0").expect("binds"));
        let mut packet = [0u8; realm::MAX_WIRE_LEN];
        let written = realm::encode_punch(PacketType::Ack, &meta, &mut packet).expect("ack packet");
        let from: SocketAddr = "127.0.0.1:9".parse().expect("address");
        assert!(demux(&state, &sock, &packet[..written], from));
        assert_eq!(
            rx.recv_timeout(Duration::from_secs(1)).expect("the waiter"),
            from
        );
        assert!(
            decoy_rx.recv_timeout(Duration::from_millis(10)).is_err(),
            "a decoy meta is never delivered a packet its key did not screen"
        );
    }

    /// Either events stream failure retires the session it just registered; the next registration
    /// may not replace it without deregistering first.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn both_events_failures_deregister_before_registering_again() {
        for (events_reply, what) in [
            (
                "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                "refused",
            ),
            (
                "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                "finished",
            ),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").expect("binds");
            listener.set_nonblocking(true).expect("nonblocking");
            let port = listener.local_addr().expect("addr").port();
            let methods = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
            let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let server = {
                let methods = std::sync::Arc::clone(&methods);
                let stop = std::sync::Arc::clone(&stop);
                std::thread::spawn(move || {
                    while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                        let Ok((mut stream, _)) = listener.accept() else {
                            std::thread::sleep(Duration::from_millis(5));
                            continue;
                        };
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let mut reader =
                            std::io::BufReader::new(stream.try_clone().expect("clones"));
                        let mut head = String::new();
                        if reader.read_line(&mut head).is_err() {
                            continue;
                        }
                        let mut content_length = 0usize;
                        loop {
                            let mut line = String::new();
                            if reader.read_line(&mut line).is_err()
                                || line == "\r\n"
                                || line == "\n"
                            {
                                break;
                            }
                            if let Some((name, value)) = line.split_once(':')
                                && name.trim().eq_ignore_ascii_case("content-length")
                            {
                                content_length = value.trim().parse().unwrap_or(0);
                            }
                        }
                        let mut body = vec![0u8; content_length];
                        if content_length > 0 && reader.read_exact(&mut body).is_err() {
                            continue;
                        }
                        let method = head.split_whitespace().next().unwrap_or_default();
                        let path = head.split_whitespace().nth(1).unwrap_or_default();
                        let register = method == "POST" && path == "/v1/realm-a";
                        let events = method == "GET" && path == "/v1/realm-a/events";
                        let delete = method == "DELETE" && path == "/v1/realm-a";
                        if register {
                            methods.lock().expect("locks").push("POST".to_owned());
                            let _ = write!(
                                stream,
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 26\r\nConnection: close\r\n\r\n{{\"session_id\":\"\",\"ttl\":60}}"
                            );
                            let _ = stream.flush();
                        } else if events {
                            methods.lock().expect("locks").push("GET".to_owned());
                            let _ = stream.write_all(events_reply.as_bytes());
                            let _ = stream.flush();
                        } else if delete {
                            methods.lock().expect("locks").push("DELETE".to_owned());
                            let _ = write!(
                                stream,
                                "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            );
                            let _ = stream.flush();
                            stop.store(true, std::sync::atomic::Ordering::Relaxed);
                        } else {
                            let _ = write!(
                                stream,
                                "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            );
                            let _ = stream.flush();
                        }
                    }
                })
            };
            let watchdog = {
                let stop = std::sync::Arc::clone(&stop);
                std::thread::spawn(move || {
                    let deadline = Instant::now() + Duration::from_secs(8);
                    while !stop.load(std::sync::atomic::Ordering::Relaxed)
                        && Instant::now() < deadline
                    {
                        std::thread::sleep(Duration::from_millis(25));
                    }
                    stop.store(true, std::sync::atomic::Ordering::Relaxed);
                })
            };
            let state = RealmState::new();
            let sock = std::sync::Arc::new(crate::quic::Datagram::plain(
                UdpSocket::bind("127.0.0.1:0").expect("binds"),
            ));
            let mapping = "127.0.0.1:15000".parse().expect("address");
            let stun = {
                let state = std::sync::Arc::clone(&state);
                let stop = std::sync::Arc::clone(&stop);
                std::thread::spawn(move || {
                    while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                        let waiting = state
                            .stun
                            .lock()
                            .ok()
                            .and_then(|map| map.keys().next().copied())
                            .and_then(|transaction| {
                                state
                                    .stun
                                    .lock()
                                    .ok()
                                    .and_then(|mut map| map.remove(&transaction))
                            });
                        if let Some(sender) = waiting {
                            let _ = sender.send(mapping);
                        }
                        std::thread::sleep(Duration::from_millis(5));
                    }
                })
            };
            let config = Config {
                scheme: "http".to_owned(),
                host: "127.0.0.1".to_owned(),
                port,
                token: String::new(),
                id: "realm-a".to_owned(),
                stun_servers: vec!["127.0.0.1:9".to_owned()],
                family: Family::V4,
                port_mapping: None,
            };
            serve_registration(
                std::sync::Arc::clone(&sock),
                &config,
                std::sync::Arc::clone(&state),
                std::sync::Arc::clone(&stop),
            );
            stop.store(true, std::sync::atomic::Ordering::Relaxed);
            let _ = stun.join();
            let _ = server.join();
            let _ = watchdog.join();
            let methods = methods.lock().expect("locks").clone();
            let delete = methods.iter().position(|method| method == "DELETE");
            let second_register = methods
                .iter()
                .enumerate()
                .filter(|(_, method)| *method == "POST")
                .nth(1)
                .map(|(at, _)| at);
            assert!(
                delete.is_some(),
                "the {what} events stream deregistered: {methods:?}"
            );
            assert!(
                second_register.is_none_or(|at| delete.is_some_and(|delete| delete < at)),
                "the session was retired before the retry after {what}: {methods:?}"
            );
        }
    }
}

#[cfg(test)]
mod http_body_cost {
    use super::{MAX_HTTP_LINE, read_http_body, read_line_bounded};
    use std::io::{BufReader, Read};

    fn old_read_http_body(stream: &mut dyn super::Io, with_tls: bool) -> Option<String> {
        const MAX_BODY: usize = 64 * 1024;
        let _ = with_tls;
        let mut reader = BufReader::new(super::StreamReader {
            stream,
            deadline: Some(std::time::Instant::now() + std::time::Duration::from_secs(5)),
        });
        let mut head = String::new();
        super::read_line_bounded(&mut reader, &mut head, MAX_HTTP_LINE)?;
        let status = head.split_whitespace().nth(1)?.parse::<u16>().ok()?;
        let mut content_length = 0usize;
        let mut chunked = false;
        loop {
            let mut line = String::new();
            if !read_line_bounded(&mut reader, &mut line, MAX_HTTP_LINE)? {
                return None;
            }
            if line == "\r\n" || line == "\n" {
                break;
            }
            if let Some((name, value)) = line.split_once(':') {
                let name = name.trim();
                let value = value.trim();
                if name.eq_ignore_ascii_case("content-length") {
                    content_length = value.parse().ok()?;
                } else if name.eq_ignore_ascii_case("transfer-encoding")
                    && value
                        .split(',')
                        .any(|part| part.trim().eq_ignore_ascii_case("chunked"))
                {
                    chunked = true;
                }
            }
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        reader.get_mut().deadline = Some(deadline);
        let body = if chunked {
            let mut out = String::new();
            loop {
                if std::time::Instant::now() >= deadline {
                    return None;
                }
                let mut line = String::new();
                read_line_bounded(&mut reader, &mut line, MAX_HTTP_LINE)?;
                let size_text = line.trim().split(';').next()?.trim();
                let size = usize::from_str_radix(size_text, 16).ok()?;
                if size == 0 {
                    read_line_bounded(&mut reader, &mut line, MAX_HTTP_LINE)?;
                    break;
                }
                if size > MAX_BODY - out.len() {
                    return None;
                }
                let mut buf = vec![0u8; size];
                reader.read_exact(&mut buf).ok()?;
                out.push_str(std::str::from_utf8(&buf).ok()?);
                let mut tail = [0u8; 2];
                reader.read_exact(&mut tail).ok()?;
            }
            out
        } else {
            if content_length > MAX_BODY {
                return None;
            }
            let mut buf = vec![0u8; content_length];
            reader.read_exact(&mut buf).ok()?;
            String::from_utf8(buf).ok()?
        };
        if !(200..300).contains(&status) && status != 204 {
            return None;
        }
        Some(body)
    }

    fn raw(status: &str) -> Vec<u8> {
        let mut out = format!("HTTP/1.1 {status} OK\r\n");
        for index in 0..24 {
            out.push_str("X-Probe-");
            out.push_str(&index.to_string());
            out.push_str(": value\r\n");
        }
        out.push_str("Content-Length: 5\r\n\r\nhello");
        out.into_bytes()
    }

    #[inline(never)]
    fn body_fast(raw: &[u8], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let mut stream = std::io::Cursor::new(std::hint::black_box(raw).to_vec());
            total =
                total.wrapping_add(read_http_body(&mut stream, false).map_or(0, |body| body.len()));
        }
        total
    }

    #[inline(never)]
    fn body_old(raw: &[u8], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let mut stream = std::io::Cursor::new(std::hint::black_box(raw).to_vec());
            total = total
                .wrapping_add(old_read_http_body(&mut stream, false).map_or(0, |body| body.len()));
        }
        total
    }

    fn chunked(chunks: usize) -> Vec<u8> {
        let mut out = Vec::from(&b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"[..]);
        for index in 0..chunks {
            out.extend_from_slice(format!("{:x}\r\n", 64).as_bytes());
            out.extend(std::iter::repeat_n(b'a' + (index % 26) as u8, 64));
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"0\r\n\r\n");
        out
    }

    #[inline(never)]
    fn chunked_fast(raw: &[u8], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let mut stream = std::io::Cursor::new(std::hint::black_box(raw).to_vec());
            total =
                total.wrapping_add(read_http_body(&mut stream, false).map_or(0, |body| body.len()));
        }
        total
    }

    #[inline(never)]
    fn chunked_old(raw: &[u8], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let mut stream = std::io::Cursor::new(std::hint::black_box(raw).to_vec());
            total = total
                .wrapping_add(old_read_http_body(&mut stream, false).map_or(0, |body| body.len()));
        }
        total
    }

    #[test]
    fn the_chunked_body_reuses_its_buffers() {
        let raw = chunked(64);
        assert_eq!(
            read_http_body(&mut std::io::Cursor::new(raw.clone()), false),
            old_read_http_body(&mut std::io::Cursor::new(raw.clone()), false)
        );
        assert_eq!(chunked_fast(&raw, 16), chunked_old(&raw, 16));
    }

    #[test]
    fn the_http_body_reuses_its_header_line() {
        let raw = raw("200");
        assert_eq!(
            read_http_body(&mut std::io::Cursor::new(raw.clone()), false),
            old_read_http_body(&mut std::io::Cursor::new(raw.clone()), false)
        );
        assert_eq!(body_fast(&raw, 64), body_old(&raw, 64));
    }
}

#[cfg(test)]
mod math_order5_cost {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn addresses() -> Vec<SocketAddr> {
        let mut out = Vec::new();
        for index in 0..32u16 {
            out.push(SocketAddr::from((
                Ipv4Addr::new(192, 0, 2, index as u8),
                1000 + index,
            )));
            out.push(SocketAddr::from((
                Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, index + 1),
                2000 + index,
            )));
        }
        out
    }

    fn old_encode_address_list(addrs: &[SocketAddr]) -> String {
        let mut body = String::with_capacity(16 + addrs.len() * 20);
        body.push('[');
        for (at, addr) in addrs.iter().enumerate() {
            if at > 0 {
                body.push(',');
            }
            crate::json::write(&crate::json::Json::Str(addr.to_string()), &mut body);
        }
        body.push(']');
        body
    }

    fn old_encode_addresses(addrs: &[SocketAddr]) -> String {
        format!("{{\"addresses\":{}}}", old_encode_address_list(addrs))
    }

    fn old_sanitize_id(id: &str) -> String {
        id.replace('%', "%25").replace('?', "%3F")
    }

    fn old_join_path(id: &str, sub: &str) -> String {
        let id = old_sanitize_id(id);
        if sub.is_empty() {
            format!("/v1/{id}")
        } else {
            format!("/v1/{id}/{sub}")
        }
    }

    #[inline(never)]
    fn addresses_old(addrs: &[SocketAddr], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total += old_encode_addresses(std::hint::black_box(addrs)).len();
        }
        total
    }

    #[inline(never)]
    fn addresses_fast(addrs: &[SocketAddr], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total += encode_addresses(std::hint::black_box(addrs)).len();
        }
        total
    }

    #[inline(never)]
    fn address_list_old(addrs: &[SocketAddr], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total += old_encode_address_list(std::hint::black_box(addrs)).len();
        }
        total
    }

    #[inline(never)]
    fn address_list_fast(addrs: &[SocketAddr], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total += encode_address_list(std::hint::black_box(addrs)).len();
        }
        total
    }

    #[inline(never)]
    fn sanitize_old(id: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total += old_sanitize_id(std::hint::black_box(id)).len();
        }
        total
    }

    #[inline(never)]
    fn sanitize_fast(id: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total += sanitize_id(std::hint::black_box(id)).len();
        }
        total
    }

    #[inline(never)]
    fn path_old(id: &str, sub: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total += old_join_path(std::hint::black_box(id), std::hint::black_box(sub)).len();
        }
        total
    }

    #[inline(never)]
    fn path_fast(id: &str, sub: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total += join_path(std::hint::black_box(id), std::hint::black_box(sub)).len();
        }
        total
    }

    #[test]
    fn the_realm_body_costs_one_address_list() {
        let addrs = addresses();
        assert_eq!(encode_addresses(&addrs), old_encode_addresses(&addrs));
        assert_eq!(encode_address_list(&addrs), old_encode_address_list(&addrs));
        assert_eq!(addresses_fast(&addrs, 8), addresses_old(&addrs, 8));
        assert_eq!(address_list_fast(&addrs, 8), address_list_old(&addrs, 8));
    }

    #[test]
    fn the_realm_path_costs_one_escape() {
        for (id, sub) in [
            ("realm-a", ""),
            ("realm-a", "heartbeat"),
            ("a%20b", "connect"),
            ("x?y", "events"),
            ("plain", "connect"),
        ] {
            assert_eq!(join_path(id, sub), old_join_path(id, sub));
            assert_eq!(sanitize_id(id), old_sanitize_id(id));
        }
        assert_eq!(
            path_fast("x?y%z", "connect", 64),
            path_old("x?y%z", "connect", 64)
        );
        assert_eq!(
            sanitize_fast("plain-realm-id", 64),
            sanitize_old("plain-realm-id", 64)
        );
    }
}

#[cfg(test)]
mod host_cost {
    use super::*;

    #[inline(never)]
    fn fast(client: &Client, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(std::hint::black_box(client).host_header().len());
        }
        total
    }

    #[inline(never)]
    fn old(host: &str, port: u16, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(
                format!(
                    "{}:{}",
                    std::hint::black_box(host),
                    std::hint::black_box(port)
                )
                .len(),
            );
        }
        total
    }

    #[test]
    fn the_origin_header_costs_no_host_string() {
        let client = Client {
            scheme: "https".to_owned(),
            host: "origin.test".to_owned(),
            port: 443,
            authority: "origin.test:443".to_owned(),
            token: String::new(),
        };
        assert_eq!(client.host_header(), "origin.test:443");
        assert_eq!(fast(&client, 8), old("origin.test", 443, 8));
    }
}

#[cfg(test)]
mod connect_path_cost {
    use super::*;

    fn old(id: &str, nonce: &str) -> String {
        format!("/v1/{}/connects/{nonce}", sanitize_id(id))
    }

    #[inline(never)]
    fn fast(id: &str, nonce: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(
                connect_path(std::hint::black_box(id), std::hint::black_box(nonce)).len(),
            );
        }
        total
    }

    #[inline(never)]
    fn slow(id: &str, nonce: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total
                .wrapping_add(old(std::hint::black_box(id), std::hint::black_box(nonce)).len());
        }
        total
    }

    #[test]
    fn the_connect_path_costs_one_build() {
        for (id, nonce) in [
            ("realm-a", "0123456789abcdef"),
            ("a%20b", "nonce"),
            ("x?y", "nonce"),
        ] {
            assert_eq!(connect_path(id, nonce), old(id, nonce));
            assert_eq!(fast(id, nonce, 8), slow(id, nonce, 8));
        }
    }
}

#[cfg(test)]
mod exchange_request_cost {
    use super::*;

    fn old(client: &Client, method: &str, path: &str, token: &str, body: Option<&str>) -> Vec<u8> {
        let host_header = client.host_header();
        let mut request = Vec::with_capacity(256 + body.map_or(0, str::len));
        let _ = write!(request, "{method} {path} HTTP/1.1\r\n");
        let _ = write!(request, "Host: {host_header}\r\n");
        if !token.is_empty() {
            let _ = write!(request, "Authorization: Bearer {token}\r\n");
        }
        if let Some(body) = body {
            let _ = write!(request, "Content-Type: application/json\r\n");
            let _ = write!(request, "Content-Length: {}\r\n", body.len());
            let _ = write!(request, "Connection: close\r\n\r\n");
            request.extend_from_slice(body.as_bytes());
        } else {
            let _ = write!(request, "Connection: close\r\n\r\n");
        }
        request
    }

    #[inline(never)]
    fn fast(
        client: &Client,
        method: &str,
        path: &str,
        token: &str,
        body: Option<&str>,
        rounds: usize,
    ) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(
                build_request(
                    std::hint::black_box(method),
                    std::hint::black_box(path),
                    std::hint::black_box(client.host_header()),
                    None,
                    std::hint::black_box(token),
                    None,
                    body.map(|body| ("application/json", body.as_bytes())),
                )
                .len(),
            );
        }
        total
    }

    #[inline(never)]
    fn slow(
        client: &Client,
        method: &str,
        path: &str,
        token: &str,
        body: Option<&str>,
        rounds: usize,
    ) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(
                old(
                    std::hint::black_box(client),
                    std::hint::black_box(method),
                    std::hint::black_box(path),
                    std::hint::black_box(token),
                    body,
                )
                .len(),
            );
        }
        total
    }

    #[test]
    fn the_exchange_request_costs_no_formatting() {
        let client = Client {
            scheme: "https".to_owned(),
            host: "origin.test".to_owned(),
            port: 443,
            authority: "origin.test:443".to_owned(),
            token: "token".to_owned(),
        };
        for (method, path, token, body) in [
            ("GET", "/v1/realm/events", "token", None),
            (
                "POST",
                "/v1/realm/connect",
                "token",
                Some("{\"hello\":true}"),
            ),
            ("GET", "/v1/realm/events", "", Some("")),
        ] {
            assert_eq!(
                build_request(
                    method,
                    path,
                    client.host_header(),
                    None,
                    token,
                    None,
                    body.map(|body| ("application/json", body.as_bytes()))
                ),
                old(&client, method, path, token, body)
            );
            assert_eq!(
                fast(&client, method, path, token, body, 32),
                slow(&client, method, path, token, body, 32)
            );
        }
    }
}

#[cfg(test)]
mod http_exchange_request_cost {
    use super::*;

    fn old(host: &str, port: u16, method: &str, path: &str, body: Option<&[u8]>) -> Vec<u8> {
        let host_header = format!("{host}:{port}");
        let mut request = Vec::with_capacity(256 + body.map_or(0, <[u8]>::len));
        let _ = write!(request, "{method} {path} HTTP/1.1\r\n");
        let _ = write!(request, "Host: {host_header}\r\n");
        if body.is_some() {
            let _ = write!(request, "Content-Type: text/xml\r\n");
            let _ = write!(
                request,
                "Content-Length: {}\r\n",
                body.map_or(0, <[u8]>::len)
            );
        }
        let _ = write!(request, "Connection: close\r\n\r\n");
        if let Some(body) = body {
            request.extend_from_slice(body);
        }
        request
    }

    #[inline(never)]
    fn fast(
        host: &str,
        port: u16,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
        rounds: usize,
    ) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(
                build_request(
                    std::hint::black_box(method),
                    std::hint::black_box(path),
                    std::hint::black_box(host),
                    Some(port),
                    "",
                    None,
                    body.map(|body| ("text/xml", body)),
                )
                .len(),
            );
        }
        total
    }

    #[inline(never)]
    fn slow(
        host: &str,
        port: u16,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
        rounds: usize,
    ) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(
                old(
                    std::hint::black_box(host),
                    port,
                    std::hint::black_box(method),
                    std::hint::black_box(path),
                    body,
                )
                .len(),
            );
        }
        total
    }

    #[test]
    fn the_http_exchange_request_costs_no_formatting() {
        for (method, path, body) in [
            ("GET", "/rootDesc.xml", None),
            ("POST", "/control", Some(&b"<xml/>"[..])),
            ("POST", "/control", Some(&b""[..])),
        ] {
            assert_eq!(
                build_request(
                    method,
                    path,
                    "192.0.2.1",
                    Some(1900),
                    "",
                    None,
                    body.map(|body| ("text/xml", body))
                ),
                old("192.0.2.1", 1900, method, path, body)
            );
            assert_eq!(
                fast("192.0.2.1", 1900, method, path, body, 32),
                slow("192.0.2.1", 1900, method, path, body, 32)
            );
        }
    }
}

#[cfg(test)]
mod soap_action_cost {
    use super::*;

    fn old(host: &str, port: u16, service: &str, action: &str, body: &[u8]) -> Vec<u8> {
        let action = format!("\"{service}#{action}\"");
        let host_header = format!("{host}:{port}");
        let mut request = Vec::with_capacity(256 + body.len());
        let _ = write!(request, "POST /control HTTP/1.1\r\n");
        let _ = write!(request, "Host: {host_header}\r\n");
        let _ = write!(request, "SOAPAction: {action}\r\n");
        let _ = write!(request, "Content-Type: text/xml\r\n");
        let _ = write!(request, "Content-Length: {}\r\n", body.len());
        let _ = write!(request, "Connection: close\r\n\r\n");
        request.extend_from_slice(body);
        request
    }

    #[inline(never)]
    fn fast(
        host: &str,
        port: u16,
        service: &str,
        action: &str,
        body: &[u8],
        rounds: usize,
    ) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(
                build_request(
                    "POST",
                    "/control",
                    std::hint::black_box(host),
                    Some(port),
                    "",
                    Some((std::hint::black_box(service), std::hint::black_box(action))),
                    Some(("text/xml", body)),
                )
                .len(),
            );
        }
        total
    }

    #[inline(never)]
    fn slow(
        host: &str,
        port: u16,
        service: &str,
        action: &str,
        body: &[u8],
        rounds: usize,
    ) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(
                old(
                    std::hint::black_box(host),
                    port,
                    std::hint::black_box(service),
                    std::hint::black_box(action),
                    body,
                )
                .len(),
            );
        }
        total
    }

    #[test]
    fn the_soap_action_costs_no_formatting() {
        let service = "urn:schemas-upnp-org:service:WANIPConnection:1";
        let action = "GetExternalIPAddress";
        let body = b"<xml/>";
        assert_eq!(
            build_request(
                "POST",
                "/control",
                "192.0.2.1",
                Some(1900),
                "",
                Some((service, action)),
                Some(("text/xml", body))
            ),
            old("192.0.2.1", 1900, service, action, body)
        );
        assert_eq!(
            fast("192.0.2.1", 1900, service, action, body, 32),
            slow("192.0.2.1", 1900, service, action, body, 32)
        );
    }
}

#[cfg(test)]
mod math_order10_connect_cost {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn addresses() -> Vec<SocketAddr> {
        let mut out = Vec::new();
        for index in 0..8u16 {
            out.push(SocketAddr::from((
                Ipv4Addr::new(192, 0, 2, index as u8 + 1),
                1000 + index,
            )));
            out.push(SocketAddr::from((
                Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, index + 1),
                2000 + index,
            )));
        }
        out
    }

    fn old_address_list(addrs: &[SocketAddr]) -> String {
        let mut body = String::with_capacity(2 + addrs.len() * 20);
        body.push('[');
        for (at, addr) in addrs.iter().enumerate() {
            if at > 0 {
                body.push(',');
            }
            body.push('"');
            let _ = std::fmt::write(&mut body, format_args!("{addr}"));
            body.push('"');
        }
        body.push(']');
        body
    }

    fn old_connect_body(locals: &[SocketAddr], nonce_hex: &str, obfs_hex: &str) -> String {
        format!(
            "{{\"addresses\":{},\"nonce\":\"{nonce_hex}\",\"obfs\":\"{obfs_hex}\"}}",
            old_address_list(locals)
        )
    }

    #[inline(never)]
    fn old_address_probe(addrs: &[SocketAddr], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total += old_address_list(std::hint::black_box(addrs)).len();
        }
        total
    }

    #[inline(never)]
    fn fast_address_probe(addrs: &[SocketAddr], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total += encode_address_list(std::hint::black_box(addrs)).len();
        }
        total
    }

    #[inline(never)]
    fn old_connect_probe(addrs: &[SocketAddr], nonce: &str, obfs: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total += old_connect_body(
                std::hint::black_box(addrs),
                std::hint::black_box(nonce),
                std::hint::black_box(obfs),
            )
            .len();
        }
        total
    }

    #[inline(never)]
    fn fast_connect_probe(addrs: &[SocketAddr], nonce: &str, obfs: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total += connect_body(
                std::hint::black_box(addrs),
                std::hint::black_box(nonce),
                std::hint::black_box(obfs),
            )
            .len();
        }
        total
    }

    #[test]
    fn the_connect_body_matches_the_format() {
        let addrs = addresses();
        let nonce = "00112233445566778899aabbccddeeff";
        let obfs = "ffeeddccbbaa99887766554433221100";
        assert_eq!(
            encode_address_list(&addrs),
            old_address_list(&addrs),
            "address list"
        );
        assert_eq!(
            connect_body(&addrs, nonce, obfs),
            old_connect_body(&addrs, nonce, obfs),
            "connect body"
        );
        assert_eq!(
            fast_address_probe(&addrs, 64),
            old_address_probe(&addrs, 64)
        );
        assert_eq!(
            fast_connect_probe(&addrs, nonce, obfs, 64),
            old_connect_probe(&addrs, nonce, obfs, 64)
        );
    }
}
