#![allow(dead_code)]

use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::budgets::RELAY_POLL;
use crate::conn::{Connection, Target};
use crate::h2::block_encode;
use crate::json::Json;
use crate::proxy::{self, Accepted, FrameWrite, Settle};
use crate::xhttp_h2::{H2Client, H2OpenError, H2StreamReader};

use super::keys::{self, KeyState};
use super::noise::{Initiator, NoiseReader, NoiseWriter};

const CAPABILITY_VERSION: u16 = 130;
const KEY_PATH: &str = "/key?v=130";
const TS2021_PATH: &str = "/ts2021";
const REGISTER_PATH: &str = "/machine/register";
const MAP_PATH: &str = "/machine/map";
const UPGRADE_PROTOCOL: &str = "tailscale-control-protocol";
const HANDSHAKE_HEADER: &str = "X-Tailscale-Handshake";
const CHALLENGE_MAGIC: [u8; 5] = [0xff, 0xff, 0xff, b'T', b'S'];
const MAX_CHALLENGE: usize = 1024;
const MAX_HEAD: usize = 16 * 1024;
const MAX_KEY_BODY: usize = 1 << 20;
const MAX_MAP_FRAME: usize = 64 << 20;
const MAX_TRAILERS: usize = 1024;

pub(crate) type HeadRead = (u16, Vec<(String, String)>, Vec<u8>);

#[derive(Clone, Debug)]
pub(crate) struct Endpoint {
    pub(crate) tls: bool,
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) authority: String,
    pub(crate) scheme: &'static str,
}

impl Endpoint {
    pub(crate) fn parse(url: &str) -> Result<Self, String> {
        let (scheme, rest) = url
            .split_once("://")
            .ok_or_else(|| format!("tailscale: invalid control_url `{url}`"))?;
        let (tls, scheme, default_port) = match scheme {
            "https" => (true, "https", 443),
            "http" => (false, "http", 80),
            _ => return Err(format!("tailscale: invalid control_url scheme `{scheme}`")),
        };
        let end = rest.find('/').unwrap_or(rest.len());
        let authority = &rest[..end];
        let authority = authority.rsplit('@').next().unwrap_or(authority);
        if authority.is_empty() {
            return Err("tailscale: control_url has no host".to_owned());
        }
        let (host, port) = split_authority(authority, default_port)?;
        Ok(Self {
            tls,
            host,
            port,
            authority: authority.to_owned(),
            scheme,
        })
    }

    fn tls_config(&self) -> ferrox_core::tls::TlsConfig {
        ferrox_core::tls::TlsConfig {
            server_name: self.host.clone(),
            roots: crate::quic::system_roots(),
            alpn: Arc::from(vec![b"http/1.1".to_vec()]),
            ..Default::default()
        }
    }
}

fn split_authority(authority: &str, default_port: u16) -> Result<(String, u16), String> {
    if let Some(rest) = authority.strip_prefix('[') {
        let Some(close) = rest.find(']') else {
            return Err(format!("tailscale: invalid control_url host `{authority}`"));
        };
        let host = rest[..close].to_owned();
        let tail = &rest[close + 1..];
        let port = if tail.is_empty() {
            default_port
        } else {
            let port = tail
                .strip_prefix(':')
                .ok_or_else(|| format!("tailscale: invalid control_url host `{authority}`"))?;
            port.parse()
                .map_err(|_| format!("tailscale: invalid control_url port `{port}`"))?
        };
        return Ok((host, port));
    }
    match authority.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') => Ok((
            host.to_owned(),
            port.parse()
                .map_err(|_| format!("tailscale: invalid control_url port `{port}`"))?,
        )),
        Some(_) => Err(format!("tailscale: invalid control_url host `{authority}`")),
        None => Ok((authority.to_owned(), default_port)),
    }
}

fn resolve(endpoint: &Endpoint) -> Result<SocketAddr, String> {
    proxy::resolve_outbound(&endpoint.host, endpoint.port)
        .ok_or_else(|| format!("tailscale: cannot resolve `{}`", endpoint.host))
}

fn dial(endpoint: &Endpoint, deadline: Instant) -> Result<Connection, String> {
    let address = resolve(endpoint)?;
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err("tailscale: control dial timed out".to_owned());
    }
    let connection = crate::conn::connect(&Target::Ip(address), left)
        .map_err(|error| format!("tailscale: control dial: {error}"))?;
    let _ = connection.set_read_timeout(Some(RELAY_POLL));
    Ok(connection)
}

pub(crate) fn is_retryable(error: &io::Error) -> bool {
    proxy::is_timeout(error) || error.kind() == io::ErrorKind::Interrupted
}

pub(crate) fn read_full<R: Read + ?Sized>(
    reader: &mut R,
    mut buf: &mut [u8],
    deadline: Instant,
) -> Result<(), String> {
    while !buf.is_empty() {
        match reader.read(buf) {
            Ok(0) => return Err("tailscale: control stream ended".to_owned()),
            Ok(count) => buf = &mut buf[count..],
            Err(error) if is_retryable(&error) => {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Err("tailscale: control read timed out".to_owned());
                }
                std::thread::sleep(left.min(RELAY_POLL));
            }
            Err(error) => return Err(format!("tailscale: control read: {error}")),
        }
    }
    Ok(())
}

fn read_to_end<R: Read + ?Sized>(
    reader: &mut R,
    mut out: Vec<u8>,
    limit: usize,
    deadline: Instant,
) -> Result<Vec<u8>, String> {
    let mut chunk = [0u8; 1024];
    loop {
        if out.len() > limit {
            return Err("tailscale: control response is too long".to_owned());
        }
        match reader.read(&mut chunk) {
            Ok(0) => return Ok(out),
            Ok(count) => {
                if out.len().saturating_add(count) > limit {
                    return Err("tailscale: control response is too long".to_owned());
                }
                out.extend_from_slice(&chunk[..count]);
            }
            Err(error) if is_retryable(&error) => {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Err("tailscale: control body timed out".to_owned());
                }
                std::thread::sleep(left.min(RELAY_POLL));
            }
            Err(error) => return Err(format!("tailscale: control body: {error}")),
        }
    }
}

pub(crate) fn read_head<R: Read + ?Sized>(
    reader: &mut R,
    deadline: Instant,
) -> Result<HeadRead, String> {
    let mut bytes = Vec::with_capacity(512);
    let mut chunk = [0u8; 512];
    let head_end = loop {
        if let Some(at) = ferrox_core::foxy::head_end(&bytes) {
            break at;
        }
        if bytes.len() >= MAX_HEAD {
            return Err("tailscale: control response head is too long".to_owned());
        }
        match reader.read(&mut chunk) {
            Ok(0) => return Err("tailscale: control response head ended".to_owned()),
            Ok(count) => bytes.extend_from_slice(&chunk[..count]),
            Err(error) if is_retryable(&error) => {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Err("tailscale: control response head timed out".to_owned());
                }
                std::thread::sleep(left.min(RELAY_POLL));
            }
            Err(error) => return Err(format!("tailscale: control response head: {error}")),
        }
    };
    let head = std::str::from_utf8(&bytes[..head_end])
        .map_err(|_| "tailscale: control response head is not utf-8".to_owned())?;
    let mut lines = head.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| "tailscale: control response lacks a status".to_owned())?;
    let mut parts = status_line.split_whitespace();
    parts.next();
    let status: u16 = parts
        .next()
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| "tailscale: control response has no status code".to_owned())?;
    let mut headers = Vec::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_ascii_lowercase(), value.trim().to_owned()));
        }
    }
    Ok((status, headers, bytes[head_end + 4..].to_vec()))
}

struct SplitIo {
    read: Connection,
    write: Connection,
}

impl Read for SplitIo {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.read.read(buf)
    }
}

impl Write for SplitIo {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.write.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.write.flush()
    }
}

fn dial_key_io(endpoint: &Endpoint, deadline: Instant) -> Result<Box<dyn ReadWrite>, String> {
    if endpoint.tls {
        let address = resolve(endpoint)?;
        let session =
            proxy::dial_tls_session_until(&address, &endpoint.tls_config(), None, Some(deadline))
                .ok_or_else(|| "tailscale: control TLS handshake failed".to_owned())?;
        return Ok(Box::new(session));
    }
    let connection = dial(endpoint, deadline)?;
    let writer = connection
        .try_clone()
        .map_err(|error| format!("tailscale: clone control socket: {error}"))?;
    Ok(Box::new(SplitIo {
        read: connection,
        write: writer,
    }))
}

trait ReadWrite: Read + Write {}
impl<T: Read + Write> ReadWrite for T {}

fn read_line<R: Read + ?Sized>(reader: &mut R, deadline: Instant) -> Result<String, String> {
    let mut line = Vec::new();
    loop {
        let mut byte = [0u8; 1];
        read_full(reader, &mut byte, deadline)?;
        if byte[0] == b'\n' {
            break;
        }
        if byte[0] != b'\r' {
            line.push(byte[0]);
        }
        if line.len() > 1024 {
            return Err("tailscale: control chunk line is too long".to_owned());
        }
    }
    String::from_utf8(line).map_err(|_| "tailscale: control chunk line is not utf-8".to_owned())
}

fn read_chunked<R: Read + ?Sized>(reader: &mut R, deadline: Instant) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let line = read_line(reader, deadline)?;
        let size_text = line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_text, 16)
            .map_err(|_| "tailscale: invalid control chunk size".to_owned())?;
        if size == 0 {
            for _ in 0..=MAX_TRAILERS {
                if read_line(reader, deadline)?.is_empty() {
                    return Ok(out);
                }
            }
            return Err("tailscale: too many control trailers".to_owned());
        }
        let end = out
            .len()
            .checked_add(size)
            .filter(|end| *end <= MAX_KEY_BODY)
            .ok_or_else(|| "tailscale: control response is too long".to_owned())?;
        out.resize(end, 0);
        read_full(reader, &mut out[end - size..], deadline)?;
        let mut crlf = [0u8; 2];
        read_full(reader, &mut crlf, deadline)?;
        if crlf != *b"\r\n" {
            return Err("tailscale: invalid control chunk terminator".to_owned());
        }
    }
}

fn http_get(
    io: &mut dyn ReadWrite,
    endpoint: &Endpoint,
    path: &str,
    deadline: Instant,
) -> Result<Vec<u8>, String> {
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {}\r\nUser-Agent: ferrox\r\nAccept: application/json\r\nConnection: close\r\n\r\n",
        endpoint.authority
    );
    io.write_all(request.as_bytes())
        .map_err(|error| format!("tailscale: control request: {error}"))?;
    io.flush()
        .map_err(|error| format!("tailscale: control flush: {error}"))?;
    let (status, headers, rest) = read_head(io, deadline)?;
    if !(200..300).contains(&status) {
        return Err(format!("tailscale: control returned status {status}"));
    }
    if headers.iter().any(|(name, value)| {
        name == "transfer-encoding" && value.to_ascii_lowercase().contains("chunked")
    }) {
        let mut prefixed = PrefixReader::new(rest, io);
        return read_chunked(&mut prefixed, deadline);
    }
    if let Some(length) = headers
        .iter()
        .find(|(name, _)| name == "content-length")
        .and_then(|(_, value)| value.parse::<usize>().ok())
    {
        if length > MAX_KEY_BODY {
            return Err("tailscale: control response is too long".to_owned());
        }
        let mut body = rest;
        if body.len() < length {
            let mut tail = vec![0u8; length - body.len()];
            read_full(io, &mut tail, deadline)?;
            body.extend_from_slice(&tail);
        }
        body.truncate(length);
        return Ok(body);
    }
    read_to_end(io, rest, MAX_KEY_BODY, deadline)
}

fn fetch_control_key(endpoint: &Endpoint, deadline: Instant) -> Result<[u8; 32], String> {
    let mut io = dial_key_io(endpoint, deadline)?;
    let body = http_get(io.as_mut(), endpoint, KEY_PATH, deadline)?;
    let text = std::str::from_utf8(&body)
        .map_err(|_| "tailscale: control key response is not utf-8".to_owned())?;
    let document = crate::json::parse_expanded(text, false)
        .map_err(|error| format!("tailscale: parse control key: {error}"))?;
    let value = document
        .get("publicKey")
        .or_else(|| document.get("legacyPublicKey"))
        .and_then(Json::as_str)
        .ok_or_else(|| "tailscale: control key response has no public key".to_owned())?;
    keys::decode_public_text(value, "mkey")
        .ok_or_else(|| "tailscale: control key is not a machine key".to_owned())
}

#[allow(clippy::large_enum_variant)]
enum UpgradeReader {
    Tls(Box<dyn Read + Send>),
    Plain(Connection),
}

impl Read for UpgradeReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Tls(inner) => inner.read(buf),
            Self::Plain(inner) => inner.read(buf),
        }
    }
}

#[allow(clippy::large_enum_variant)]
enum UpgradeWriter {
    Tls(Box<dyn FrameWrite + Send>),
    Plain(Connection),
}

impl Write for UpgradeWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Tls(inner) => inner.write(buf),
            Self::Plain(inner) => inner.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Tls(inner) => inner.flush(),
            Self::Plain(inner) => inner.flush(),
        }
    }
}

impl FrameWrite for UpgradeWriter {
    fn write_slices(&mut self, parts: &[&[u8]]) -> bool {
        match self {
            Self::Tls(inner) => inner.write_slices(parts),
            Self::Plain(inner) => inner.write_slices(parts),
        }
    }

    fn write_ready(&mut self, parts: &[&[u8]]) -> Option<io::Result<usize>> {
        match self {
            Self::Tls(inner) => inner.write_ready(parts),
            Self::Plain(inner) => Some(inner.write_ready(parts)),
        }
    }

    fn ready_is_partial(&self) -> bool {
        match self {
            Self::Tls(inner) => inner.ready_is_partial(),
            Self::Plain(inner) => inner.ready_is_partial(),
        }
    }

    fn offer_slices(&mut self, parts: &[&[u8]]) -> Accepted {
        match self {
            Self::Tls(inner) => inner.offer_slices(parts),
            Self::Plain(inner) => inner.offer_slices(parts),
        }
    }

    fn room(&self) -> u64 {
        match self {
            Self::Tls(inner) => inner.room(),
            Self::Plain(inner) => inner.room(),
        }
    }

    fn wait_room(&self, turn: Duration) {
        match self {
            Self::Tls(inner) => inner.wait_room(turn),
            Self::Plain(inner) => FrameWrite::wait_room(inner, turn),
        }
    }

    fn settle(&mut self) -> Settle {
        match self {
            Self::Tls(inner) => inner.settle(),
            Self::Plain(inner) => inner.settle(),
        }
    }

    fn arm_write(&mut self, timeout: Duration) {
        match self {
            Self::Tls(inner) => inner.arm_write(timeout),
            Self::Plain(inner) => inner.arm_write(timeout),
        }
    }

    fn clear_write_timeout(&mut self) {
        match self {
            Self::Tls(inner) => inner.clear_write_timeout(),
            Self::Plain(inner) => inner.clear_write_timeout(),
        }
    }

    fn shutdown_both(&mut self) {
        match self {
            Self::Tls(inner) => inner.shutdown_both(),
            Self::Plain(inner) => inner.shutdown_both(),
        }
    }
}

pub(crate) struct PrefixReader<R> {
    head: Vec<u8>,
    at: usize,
    inner: R,
}

impl<R> PrefixReader<R> {
    pub(crate) fn new(head: Vec<u8>, inner: R) -> Self {
        Self { head, at: 0, inner }
    }
}

impl<R: Read> Read for PrefixReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.at < self.head.len() {
            let count = (self.head.len() - self.at).min(buf.len());
            buf[..count].copy_from_slice(&self.head[self.at..self.at + count]);
            self.at += count;
            if self.at == self.head.len() {
                self.head.clear();
                self.at = 0;
            }
            return Ok(count);
        }
        self.inner.read(buf)
    }
}

fn upgrade(
    endpoint: &Endpoint,
    initiator: Initiator,
    initiation: &[u8],
    deadline: Instant,
) -> Result<Arc<H2Client>, String> {
    let handshake = ferrox_core::b64::encode(initiation);
    let request = format!(
        "POST {TS2021_PATH} HTTP/1.1\r\nHost: {}\r\nConnection: Upgrade\r\nUpgrade: {UPGRADE_PROTOCOL}\r\n{HANDSHAKE_HEADER}: {handshake}\r\nContent-Length: 0\r\n\r\n",
        endpoint.authority
    );
    let (mut reader, writer) = if endpoint.tls {
        let address = resolve(endpoint)?;
        let mut session =
            proxy::dial_tls_session_until(&address, &endpoint.tls_config(), None, Some(deadline))
                .ok_or_else(|| "tailscale: control TLS handshake failed".to_owned())?;
        session
            .write_all(request.as_bytes())
            .map_err(|error| format!("tailscale: upgrade request: {error}"))?;
        session
            .flush()
            .map_err(|error| format!("tailscale: upgrade flush: {error}"))?;
        let (reader, mut writer) = proxy::tls_client_halves(session)
            .ok_or_else(|| "tailscale: control split failed".to_owned())?;
        writer.arm_write(RELAY_POLL);
        (UpgradeReader::Tls(reader), UpgradeWriter::Tls(writer))
    } else {
        let mut connection = dial(endpoint, deadline)?;
        connection
            .write_all(request.as_bytes())
            .map_err(|error| format!("tailscale: upgrade request: {error}"))?;
        connection
            .flush()
            .map_err(|error| format!("tailscale: upgrade flush: {error}"))?;
        let reader = connection
            .try_clone()
            .map_err(|error| format!("tailscale: clone control socket: {error}"))?;
        (
            UpgradeReader::Plain(reader),
            UpgradeWriter::Plain(connection),
        )
    };
    let (status, _headers, rest) = read_head(&mut reader, deadline)?;
    if status != 101 {
        return Err(format!("tailscale: control upgrade returned {status}"));
    }
    let mut prefixed = PrefixReader::new(rest, reader);
    let mut header = [0u8; 3];
    read_full(&mut prefixed, &mut header, deadline)?;
    if header[0] != 0x02 {
        return Err("tailscale: control sent a non-response noise message".to_owned());
    }
    let length = usize::from(u16::from_be_bytes([header[1], header[2]]));
    if length != 48 {
        return Err("tailscale: control noise response has the wrong length".to_owned());
    }
    let mut response = [0u8; 48];
    read_full(&mut prefixed, &mut response, deadline)?;
    let (send, receive) = initiator.finish(&response)?;
    let mut noise_reader = NoiseReader::new(prefixed, &receive)?;
    let noise_writer = NoiseWriter::new(writer, &send)?;
    let mut magic = [0u8; 5];
    read_full(&mut noise_reader, &mut magic, deadline)?;
    if magic == CHALLENGE_MAGIC {
        let mut raw = [0u8; 4];
        read_full(&mut noise_reader, &mut raw, deadline)?;
        let length = usize::try_from(u32::from_be_bytes(raw))
            .map_err(|_| "tailscale: invalid challenge length".to_owned())?;
        if length > MAX_CHALLENGE {
            return Err("tailscale: challenge is too long".to_owned());
        }
        let mut challenge = vec![0u8; length];
        read_full(&mut noise_reader, &mut challenge, deadline)?;
    } else {
        noise_reader.push_front(&magic);
    }
    H2Client::new_windowed(noise_reader, noise_writer, None, None)
        .ok_or_else(|| "tailscale: control HTTP/2 setup failed".to_owned())
}

pub(crate) struct Control {
    client: Arc<H2Client>,
    endpoint: Endpoint,
    node_key: String,
}

impl Control {
    pub(crate) fn connect(url: &str, state: &KeyState) -> Result<Self, String> {
        let endpoint = Endpoint::parse(url)?;
        let key_deadline = Instant::now() + crate::budgets::handshake();
        let control_key = fetch_control_key(&endpoint, key_deadline)?;
        let (initiator, initiation) =
            Initiator::new(&state.machine, &control_key, CAPABILITY_VERSION)?;
        let deadline = Instant::now() + crate::budgets::handshake();
        let client = upgrade(&endpoint, initiator, &initiation, deadline)?;
        Ok(Self {
            client,
            endpoint,
            node_key: state.node.public_text("nodekey"),
        })
    }

    pub(crate) fn post(
        &self,
        path: &str,
        body: &[u8],
        deadline: Instant,
    ) -> Result<(u16, H2StreamReader), String> {
        let block = block_encode(&[
            (":method", "POST"),
            (":scheme", self.endpoint.scheme),
            (":authority", self.endpoint.authority.as_str()),
            (":path", path),
            ("content-type", "application/json"),
            ("user-agent", "ferrox"),
            ("ts-lb", self.node_key.as_str()),
        ]);
        let (reader, out) = self
            .client
            .open_unowned_result(&block, false, deadline)
            .map_err(|error| match error {
                H2OpenError::Full => "tailscale: control stream table is full".to_owned(),
                H2OpenError::Closed | H2OpenError::Failed => {
                    "tailscale: control stream open failed".to_owned()
                }
            })?;
        if !body.is_empty() && !out.data(body) {
            out.reset();
            return Err("tailscale: control request body failed".to_owned());
        }
        out.end();
        let Some((status, _padding)) = reader.wait_head(deadline) else {
            return Err("tailscale: control response head timed out".to_owned());
        };
        Ok((status, reader))
    }

    pub(crate) fn set_dns(&self, name: &str, value: &str) -> Result<(), String> {
        let mut body = String::new();
        crate::json::write(
            &Json::Obj(vec![
                (
                    "Version".to_owned(),
                    Json::Num(f64::from(CAPABILITY_VERSION)),
                ),
                ("NodeKey".to_owned(), Json::Str(self.node_key.clone())),
                ("Name".to_owned(), Json::Str(name.to_owned())),
                ("Type".to_owned(), Json::Str("TXT".to_owned())),
                ("Value".to_owned(), Json::Str(value.to_owned())),
            ]),
            &mut body,
        );
        let deadline = Instant::now() + crate::budgets::handshake().max(Duration::from_secs(30));
        let (status, mut reader) = self.post("/machine/set-dns", body.as_bytes(), deadline)?;
        let payload = read_to_end(&mut reader, Vec::new(), MAX_KEY_BODY, deadline)?;
        if !(200..300).contains(&status) {
            let text = String::from_utf8_lossy(&payload);
            let text: String = text.chars().take(256).collect();
            return Err(format!("tailscale: set-dns returned {status}: {text}"));
        }
        Ok(())
    }

    pub(crate) fn register(&self, body: &str, deadline: Instant) -> Result<(u16, Vec<u8>), String> {
        let (status, mut reader) = self.post(REGISTER_PATH, body.as_bytes(), deadline)?;
        let payload = read_to_end(&mut reader, Vec::new(), MAX_KEY_BODY, deadline)?;
        Ok((status, payload))
    }

    pub(crate) fn map(
        &self,
        body: &str,
        deadline: Instant,
    ) -> Result<(u16, H2StreamReader), String> {
        self.post(MAP_PATH, body.as_bytes(), deadline)
    }
}

fn map_frame_length(length: u32) -> Result<usize, String> {
    if length > MAX_MAP_FRAME as u32 {
        return Err("tailscale: map frame is too long".to_owned());
    }
    Ok(length as usize)
}

pub(crate) fn read_map_frame(
    reader: &mut H2StreamReader,
    stop: &AtomicBool,
    suspend: &AtomicBool,
) -> Result<Option<Json>, String> {
    let halt = || stop.load(Ordering::Relaxed) || suspend.load(Ordering::Acquire);
    let mut length = [0u8; 4];
    let mut at = 0usize;
    while at < length.len() {
        if halt() {
            return Ok(None);
        }
        match reader.read(&mut length[at..]) {
            Ok(0) => return Ok(None),
            Ok(count) => at += count,
            Err(error) if is_retryable(&error) => {
                if halt() {
                    return Ok(None);
                }
                std::thread::sleep(RELAY_POLL);
            }
            Err(error) => return Err(format!("tailscale: map frame: {error}")),
        }
    }
    let length = map_frame_length(u32::from_le_bytes(length))?;
    let mut payload = vec![0u8; length];
    let mut at = 0usize;
    while at < payload.len() {
        if halt() {
            return Ok(None);
        }
        match reader.read(&mut payload[at..]) {
            Ok(0) => return Ok(None),
            Ok(count) => at += count,
            Err(error) if is_retryable(&error) => {
                if halt() {
                    return Ok(None);
                }
                std::thread::sleep(RELAY_POLL);
            }
            Err(error) => return Err(format!("tailscale: map frame: {error}")),
        }
    }
    let text = std::str::from_utf8(&payload)
        .map_err(|_| "tailscale: map frame is not utf-8".to_owned())?;
    let value = crate::json::parse_expanded(text, false)
        .map_err(|error| format!("tailscale: parse map frame: {error}"))?;
    Ok(Some(value))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_a_map_frame_above_the_cap_before_allocating() {
        assert!(map_frame_length(MAX_MAP_FRAME as u32).is_ok());
        assert!(map_frame_length(MAX_MAP_FRAME as u32 + 1).is_err());
    }

    #[test]
    fn decodes_a_chunked_response_split_across_reads() {
        let response = b"5\r\nhello\r\n6;ext=1\r\n world\r\n0\r\nX-Trailer: 1\r\n\r\n";
        let mut prefixed = PrefixReader::new(response[..9].to_vec(), &response[9..]);
        let body = read_chunked(&mut prefixed, Instant::now() + Duration::from_secs(1)).unwrap();
        assert_eq!(body, b"hello world");
        let too_long = format!("{:x}\r\n", MAX_KEY_BODY + 1)
            .into_bytes()
            .into_iter()
            .chain(b"x".iter().copied())
            .collect::<Vec<_>>();
        let mut prefixed = PrefixReader::new(Vec::new(), &too_long[..]);
        assert!(read_chunked(&mut prefixed, Instant::now() + Duration::from_secs(1)).is_err());
    }

    #[test]
    fn parses_control_urls() {
        let endpoint = Endpoint::parse("https://controlplane.tailscale.com").unwrap();
        assert!(endpoint.tls);
        assert_eq!(endpoint.host, "controlplane.tailscale.com");
        assert_eq!(endpoint.port, 443);
        let endpoint = Endpoint::parse("http://127.0.0.1:8080/path").unwrap();
        assert!(!endpoint.tls);
        assert_eq!(endpoint.host, "127.0.0.1");
        assert_eq!(endpoint.port, 8080);
        assert_eq!(endpoint.authority, "127.0.0.1:8080");
        let endpoint = Endpoint::parse("https://[::1]:443").unwrap();
        assert_eq!(endpoint.host, "::1");
        assert_eq!(endpoint.port, 443);
        assert!(Endpoint::parse("ftp://example.com").is_err());
    }
}

#[cfg(test)]
mod head_cost {
    #[inline(never)]
    fn head_old(bytes: &[u8], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(
                std::hint::black_box(bytes)
                    .windows(4)
                    .position(|window| window == b"\r\n\r\n")
                    .unwrap_or(0),
            );
        }
        total
    }

    #[inline(never)]
    fn head_new(bytes: &[u8], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(
                ferrox_core::foxy::head_end(std::hint::black_box(bytes)).unwrap_or(0),
            );
        }
        total
    }

    #[test]
    fn the_control_head_scan_costs_the_word_scan() {
        let head = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 128\r\nConnection: keep-alive\r\nCache-Control: no-store\r\nServer: tailscale-control\r\nX-Tailscale-Request-Id: 0123456789abcdef\r\n\r\nbody";
        assert_eq!(head_old(head, 4), head_new(head, 4));
        for length in 0..head.len() {
            assert_eq!(
                head_old(&head[..length], 1),
                head_new(&head[..length], 1),
                "{length}"
            );
        }
        assert_eq!(head_old(head, 64), head_new(head, 64));
    }
}
