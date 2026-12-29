//! `ShadowTLS` v1-v3: a TLS handshake over a camouflage server and the record layer after it.

use crate::conn::Connection;
use crate::json::Json;
use crate::proxy::{self, Destination};
use ferrox_core::tls::{RecordAlignment, TlsConfig, TlsProvider as _};
use hmac::{KeyInit as _, Mac as _};
use sha1::Sha1;
use std::io::{self, IoSlice, IoSliceMut, Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

const MAX_PLAIN: usize = 16_384;
const TAG: usize = 4;
const V2_TAG: usize = 8;
const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Version {
    V1,
    V2,
    V3,
}

impl Version {
    fn parse(value: Option<&Json>) -> Result<Self, String> {
        let Some(value) = value else {
            return Ok(Self::V1);
        };
        match value {
            Json::Null => Ok(Self::V1),
            _ => match value.as_u32() {
                Some(0 | 1) => Ok(Self::V1),
                Some(2) => Ok(Self::V2),
                Some(3) => Ok(Self::V3),
                Some(other) => Err(format!("shadowtls version {other} is not carried")),
                None => Err("shadowtls version must be 1, 2, or 3".to_owned()),
            },
        }
    }
}

#[derive(Debug)]
pub(crate) struct ShadowTlsOut {
    address: String,
    port: u16,
    password: String,
    version: Version,
    strict: bool,
    handshake_timeout: Option<Duration>,
    tls: Arc<TlsConfig>,
}

#[derive(Debug)]
struct ServerUser {
    password: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WildcardSni {
    Off,
    Authed,
    All,
}

impl WildcardSni {
    fn parse(value: Option<&Json>) -> Result<Self, String> {
        let Some(value) = value else {
            return Ok(Self::Off);
        };
        match value {
            Json::Null => Ok(Self::Off),
            _ => match value.as_str() {
                Some("off" | "") => Ok(Self::Off),
                Some("authed") => Ok(Self::Authed),
                Some("all") => Ok(Self::All),
                Some(other) => Err(format!("shadowtls wildcard_sni `{other}` is not carried")),
                None => Err("shadowtls wildcard_sni must be a string".to_owned()),
            },
        }
    }
}

fn optional_bool(value: Option<&Json>, name: &str) -> Result<bool, String> {
    match value {
        None | Some(Json::Null) => Ok(false),
        Some(Json::Bool(value)) => Ok(*value),
        Some(_) => Err(format!("shadowtls {name} must be a boolean")),
    }
}

#[derive(Debug)]
struct HandshakeServer {
    address: String,
    port: u16,
    detour: Option<String>,
}

#[derive(Debug)]
struct ServerConfig {
    version: Version,
    password: String,
    users: Vec<ServerUser>,
    strict: bool,
    wildcard: WildcardSni,
    handshake: Option<HandshakeServer>,
    handshake_for_name: Vec<(String, HandshakeServer)>,
    detour: Option<String>,
    detour_target: Option<(String, u16)>,
}

#[derive(Default)]
struct Authorized {
    password: Option<String>,
    server_random: Option<[u8; 32]>,
    read: Option<Hmac>,
}

type Hmac = hmac::Hmac<Sha1>;

fn context(password: &str) -> Hmac {
    Hmac::new_from_slice(password.as_bytes()).expect("HMAC accepts any key length")
}

fn tag(context: &Hmac) -> [u8; 20] {
    let sum = context.clone().finalize().into_bytes();
    let mut out = [0u8; 20];
    out.copy_from_slice(&sum);
    out
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn xor_avx2(data: &mut [u8], mask: &[u8; 32]) -> usize {
    use core::arch::x86_64::{_mm256_loadu_si256, _mm256_storeu_si256, _mm256_xor_si256};
    let key = unsafe { _mm256_loadu_si256(mask.as_ptr().cast()) };
    let mut at = 0;
    while at + 32 <= data.len() {
        let ptr = unsafe { data.as_mut_ptr().add(at).cast() };
        unsafe {
            _mm256_storeu_si256(ptr, _mm256_xor_si256(_mm256_loadu_si256(ptr), key));
        }
        at += 32;
    }
    at
}

#[cfg(target_arch = "aarch64")]
fn xor_neon(data: &mut [u8], mask: &[u8; 32]) -> usize {
    use core::arch::aarch64::{veorq_u8, vld1q_u8, vst1q_u8};
    let ptr = data.as_mut_ptr();
    let mut at = 0;
    // SAFETY: NEON is mandatory on aarch64, key holds 32 octets, and every load and store stays inside the whole 32-octet blocks.
    unsafe {
        let key0 = vld1q_u8(mask.as_ptr());
        let key1 = vld1q_u8(mask.as_ptr().add(16));
        while at + 32 <= data.len() {
            let low = vld1q_u8(ptr.add(at));
            let high = vld1q_u8(ptr.add(at + 16));
            vst1q_u8(ptr.add(at), veorq_u8(low, key0));
            vst1q_u8(ptr.add(at + 16), veorq_u8(high, key1));
            at += 32;
        }
    }
    at
}

fn xor(data: &mut [u8], mask: &[u8; 32]) {
    #[cfg(target_arch = "x86_64")]
    let at = if data.len() >= 32 && is_x86_feature_detected!("avx2") {
        unsafe { xor_avx2(data, mask) }
    } else {
        0
    };
    #[cfg(target_arch = "aarch64")]
    let at = if data.len() >= 32 {
        xor_neon(data, mask)
    } else {
        0
    };
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    let at = 0;
    let mut chunks = data[at..].chunks_exact_mut(mask.len());
    for chunk in &mut chunks {
        for (byte, key) in chunk.iter_mut().zip(mask) {
            *byte ^= *key;
        }
    }
    for (byte, key) in chunks.into_remainder().iter_mut().zip(mask) {
        *byte ^= *key;
    }
}

fn kdf(password: &str, random: &[u8; 32]) -> [u8; 32] {
    use sha2::{Digest as _, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(password.as_bytes());
    hasher.update(random);
    let mut out = [0u8; 32];
    out.copy_from_slice(&hasher.finalize());
    out
}

fn read_frame_into<R: Read>(reader: &mut R, frame: &mut Vec<u8>) -> io::Result<()> {
    let mut header = [0u8; 5];
    reader.read_exact(&mut header)?;
    let length = usize::from(u16::from_be_bytes([header[3], header[4]]));
    frame.clear();
    frame.extend_from_slice(&header);
    frame.reserve(length);
    let read = reader.take(length as u64).read_to_end(frame)?;
    if read != length {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(())
}

fn read_frame<R: Read>(reader: &mut R) -> io::Result<Vec<u8>> {
    let mut frame = Vec::new();
    read_frame_into(reader, &mut frame)?;
    Ok(frame)
}

fn read_frame_into_gapped<R: Read>(reader: &mut R, frame: &mut Vec<u8>) -> io::Result<()> {
    let mut header = [0u8; 5];
    reader.read_exact(&mut header)?;
    let length = usize::from(u16::from_be_bytes([header[3], header[4]]));
    frame.clear();
    frame.extend_from_slice(&header);
    if header[0] == 23 {
        frame.resize(5 + TAG, 0);
    }
    frame.reserve(length);
    let read = reader.take(length as u64).read_to_end(frame)?;
    if read != length {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(())
}

fn record(kind: u8, version: [u8; 2], body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + body.len());
    out.push(kind);
    out.extend_from_slice(&version);
    out.extend_from_slice(&u16::try_from(body.len()).unwrap_or(u16::MAX).to_be_bytes());
    out.extend_from_slice(body);
    out
}

fn write_all(stream: &mut impl Write, data: &[u8]) -> io::Result<()> {
    stream.write_all(data)?;
    stream.flush()
}

fn is_timeout(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

struct Prefixed<R> {
    inner: R,
    prefix: Vec<u8>,
    at: usize,
}

impl<R: Read> Read for Prefixed<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.at < self.prefix.len() {
            let take = buf.len().min(self.prefix.len() - self.at);
            buf[..take].copy_from_slice(&self.prefix[self.at..self.at + take]);
            self.at += take;
            return Ok(take);
        }
        self.inner.read(buf)
    }
}

/// Names the socket a timed-out read would park on, so a lane waiting for the next record is woken by the peer's write rather than the clock.
fn note_wait(inner: &Connection, error: &io::Error) {
    #[cfg(unix)]
    if is_timeout(error) {
        crate::proxy::note_wait_fd(crate::proxy::wait_key(inner));
    }
    #[cfg(not(unix))]
    let _ = (inner, error);
}

impl<R: Read + Write> Write for Prefixed<R> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

fn send_alert(writer: &mut impl Write) {
    let mut body = [0u8; 26];
    if crate::entropy::fill(&mut body).is_none() {
        return;
    }
    let _ = writer.write_all(&record(21, [3, 3], &body));
}

#[allow(clippy::struct_excessive_bools)]
struct Tap {
    io: Connection,
    version: Version,
    password: String,
    v2_hash: Option<Hmac>,
    read_hmac: Option<Hmac>,
    mask: Option<[u8; 32]>,
    random: Option<[u8; 32]>,
    tls13: bool,
    authorized: bool,
    out: Vec<u8>,
    out_at: usize,
}

impl std::fmt::Debug for Tap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tap")
            .field("version", &self.version)
            .field("authorized", &self.authorized)
            .finish_non_exhaustive()
    }
}

impl RecordAlignment for Tap {
    fn engage_record_alignment(&mut self) {
        self.io.engage_record_alignment();
    }

    fn disarm_record_alignment(&mut self) {
        self.io.disarm_record_alignment();
    }

    fn write_all_slices(&mut self, parts: &[&[u8]]) -> io::Result<()> {
        for part in parts {
            self.write_all(part)?;
        }
        Ok(())
    }
}

impl Tap {
    fn new(io: Connection, version: Version, password: String) -> Self {
        let v2_hash = (version == Version::V2).then(|| context(&password));
        Self {
            io,
            version,
            password,
            v2_hash,
            read_hmac: None,
            mask: None,
            random: None,
            tls13: false,
            authorized: false,
            out: Vec::new(),
            out_at: 0,
        }
    }

    fn process(&mut self, mut frame: Vec<u8>) -> io::Result<Vec<u8>> {
        if self.version == Version::V2
            && let Some(hash) = self.v2_hash.as_mut()
        {
            hash.update(&frame);
        }
        if self.version != Version::V3 {
            return Ok(frame);
        }
        if frame[0] == 22
            && self.random.is_none()
            && let Some((random, tls13)) = server_hello_info(&frame)
        {
            self.random = Some(random);
            self.tls13 = tls13;
            self.authorized = false;
            let mut context = context(&self.password);
            context.update(&random);
            self.read_hmac = Some(context);
            self.mask = Some(kdf(&self.password, &random));
        }
        if frame[0] != 23 {
            return Ok(frame);
        }
        self.authorized = false;
        if frame.len() <= 9 {
            return Ok(frame);
        }
        let Some(hash) = self.read_hmac.as_mut() else {
            return Ok(frame);
        };
        let cipher = &frame[9..];
        hash.update(cipher);
        let sum = tag(hash);
        if !crate::proxy::constant_time_eq(&sum[..TAG], &frame[5..9]) {
            return Err(io::Error::other("shadowtls v3: handshake HMAC mismatch"));
        }
        let plain_len = frame.len() - 9;
        xor(
            &mut frame[9..],
            self.mask.as_ref().expect("mask follows the random"),
        );
        frame.copy_within(9.., 5);
        frame.truncate(5 + plain_len);
        frame[3..5].copy_from_slice(
            &u16::try_from(plain_len)
                .map_err(|_| io::Error::other("shadowtls v3: record too long"))?
                .to_be_bytes(),
        );
        self.authorized = true;
        Ok(frame)
    }

    fn finish(self, leftover: Vec<u8>) -> io::Result<TlsState> {
        if self.version == Version::V3 && (!self.authorized || self.random.is_none()) {
            return Err(io::Error::other(
                "shadowtls v3: traffic was not authenticated",
            ));
        }
        let v2_sum = self.v2_hash.map(|hash| {
            let mut out = [0u8; V2_TAG];
            out.copy_from_slice(&tag(&hash)[..V2_TAG]);
            out
        });
        Ok(TlsState {
            io: self.io,
            version: self.version,
            password: self.password,
            server_random: self.random,
            tls13: self.tls13,
            read_hmac: self.read_hmac,
            v2_sum,
            prefix: leftover,
        })
    }
}

impl Read for Tap {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.out_at >= self.out.len() {
            let mut frame = std::mem::take(&mut self.out);
            read_frame_into(&mut self.io, &mut frame)?;
            self.out = self.process(frame)?;
            self.out_at = 0;
        }
        let take = buf.len().min(self.out.len() - self.out_at);
        buf[..take].copy_from_slice(&self.out[self.out_at..self.out_at + take]);
        self.out_at += take;
        Ok(take)
    }
}

impl Write for Tap {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.io.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.io.flush()
    }
}

struct TlsState {
    io: Connection,
    version: Version,
    password: String,
    server_random: Option<[u8; 32]>,
    tls13: bool,
    read_hmac: Option<Hmac>,
    v2_sum: Option<[u8; V2_TAG]>,
    prefix: Vec<u8>,
}

impl TlsState {
    fn post_keys(&self) -> io::Result<PostKeys> {
        let random = self
            .server_random
            .ok_or_else(|| io::Error::other("shadowtls: no server random"))?;
        let mut read = context(&self.password);
        read.update(&random);
        read.update(b"S");
        let mut write = context(&self.password);
        write.update(&random);
        write.update(b"C");
        let ignore = self.read_hmac.clone();
        Ok(PostKeys {
            read,
            write,
            ignore,
        })
    }
}

struct PostKeys {
    read: Hmac,
    write: Hmac,
    ignore: Option<Hmac>,
}

/// A plaintext stream over a `ShadowTLS` tunnel: reads decode a record and writes frame one, so a
/// dialerProxy hop hands this straight to the relay instead of splitting the codec behind a pipe.
/// Each direction owns its own lock, because the blocking relay drives the two from two threads.
pub(crate) struct CodecStream {
    reader: Mutex<Reader>,
    writer: Mutex<Writer>,
}

impl std::fmt::Debug for CodecStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CodecStream")
    }
}

impl CodecStream {
    pub(crate) fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.reader
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .read(buf)
    }

    pub(crate) fn read_vectored(&self, bufs: &mut [IoSliceMut<'_>]) -> io::Result<usize> {
        match bufs.iter_mut().find(|buf| !buf.is_empty()) {
            Some(buf) => self.read(buf),
            None => Ok(0),
        }
    }

    pub(crate) fn write(&self, buf: &[u8]) -> io::Result<usize> {
        self.writer
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .write(buf)
    }

    pub(crate) fn write_vectored(&self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        match bufs.iter().find(|buf| !buf.is_empty()) {
            Some(buf) => self.write(buf),
            None => Ok(0),
        }
    }

    pub(crate) fn flush(&self) -> io::Result<()> {
        self.writer
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .flush()
    }

    /// Whether the writer still owes framed head bytes or an unaccepted body remainder.
    pub(crate) fn writer_pending(&self) -> bool {
        let writer = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        writer.batch.pending()
    }

    /// Relay a v3 record straight from the frame, so the dialerProxy read leg does not copy each
    /// payload through the relay window; this is the same `pump_to` the inbound already serves.
    /// v1 and v2 keep the relay's copy, so their every read stays byte-for-byte the old loop.
    pub(crate) fn pump_to(&self, mut to: &Connection) -> Option<usize> {
        let mut reader = self.reader.lock().unwrap_or_else(PoisonError::into_inner);
        if reader.version != Version::V3 {
            return None;
        }
        Some(reader.pump_to(&mut to))
    }

    /// Report the decoded bytes a following read would return, so an inbound sniffing its first
    /// byte sees the plaintext rather than the tunnel's framing.
    pub(crate) fn peek(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.reader
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .peek(buf)
    }

    /// Whether this codec is v2 or v3 over unmasked sockets, whose records a lane can decode and
    /// relay without two live threads; a mask's encoded length keeps the blocking pair-thread copy.
    pub(crate) fn can_lane(&self) -> bool {
        let reader = self.reader.lock().unwrap_or_else(PoisonError::into_inner);
        if reader.version == Version::V1 || reader.io.inner.has_mask() {
            return false;
        }
        drop(reader);
        let writer = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        !writer.io.has_mask()
    }

    /// One decode lane step: offer the next v2 or v3 record's plaintext straight to `to`.
    #[cfg(any(unix, windows))]
    pub(crate) fn pump_step(&self, to: &mut Connection) -> crate::proxy::lane_pool::Next {
        self.reader
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pump_step(to)
    }
}

#[cfg(test)]
pub(crate) fn v2_codec_for_test(io: Connection) -> io::Result<Connection> {
    let raw_read = io.try_clone()?;
    let raw_write = io.try_clone()?;
    let reader = Reader {
        io: Prefixed {
            inner: raw_read,
            prefix: Vec::new(),
            at: 0,
        },
        version: Version::V2,
        read: None,
        ignore: None,
        frame: Vec::new(),
        init: 0,
        bulk: BulkRead::default(),
        at: 0,
        pending_end: 0,
        remaining: 0,
        head: [0; 5],
        head_at: 0,
        body_at: 0,
        filling: false,
    };
    let writer = Writer {
        io: raw_write,
        version: Version::V2,
        write: None,
        v2_sum: Some([0; V2_TAG]),
        batch: WriteBatch::default(),
        scratch: Vec::new(),
    };
    Ok(Connection::Codec {
        inner: Box::new(io),
        codec: Arc::new(CodecStream {
            reader: Mutex::new(reader),
            writer: Mutex::new(writer),
        }),
    })
}

const BULK_SPANS: usize = 8;

#[cfg_attr(not(any(unix, windows)), allow(dead_code))]
struct BulkRead {
    raw: Vec<u8>,
    at: usize,
    end: usize,
    spans: [(usize, usize); BULK_SPANS],
    span_at: usize,
    span_used: usize,
    terminal: u8,
}

impl Default for BulkRead {
    fn default() -> Self {
        Self {
            raw: Vec::new(),
            at: 0,
            end: 0,
            spans: [(0, 0); BULK_SPANS],
            span_at: 0,
            span_used: 0,
            terminal: 0,
        }
    }
}

struct Reader {
    io: Prefixed<Connection>,
    version: Version,
    read: Option<Hmac>,
    ignore: Option<Hmac>,
    frame: Vec<u8>,
    /// First byte of `frame`'s allocation a read has not yet defined.
    init: usize,
    /// Read-ahead for the decode lane: one socket read fills `raw` for every complete record it holds.
    #[cfg_attr(not(any(unix, windows)), allow(dead_code))]
    bulk: BulkRead,
    at: usize,
    pending_end: usize,
    /// The payload bytes of a v2 record still to read straight into a caller buffer.
    remaining: usize,
    /// A v3 record being read a lane step at a time: the fixed header, how much of it is in, and how
    /// much of its body has landed in `frame`, so a timed-out read parks without losing its place.
    head: [u8; 5],
    head_at: usize,
    body_at: usize,
    filling: bool,
}

impl Read for Reader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.at < self.pending_end {
            let take = buf.len().min(self.pending_end - self.at);
            buf[..take].copy_from_slice(&self.frame[self.at..self.at + take]);
            self.at += take;
            return Ok(take);
        }
        match self.version {
            Version::V1 => self.io.read(buf),
            Version::V2 => {
                while self.remaining == 0 {
                    self.v2_fill_header()?;
                }
                let take = buf.len().min(self.remaining);
                let read = self.io.read(&mut buf[..take])?;
                self.remaining -= read;
                Ok(read)
            }
            Version::V3 => loop {
                if self.at < self.pending_end {
                    let take = buf.len().min(self.pending_end - self.at);
                    buf[..take].copy_from_slice(&self.frame[self.at..self.at + take]);
                    self.at += take;
                    return Ok(take);
                }
                // Resumable fill: a timeout mid-record parks with head/body progress kept, and no alert is sent for a mere poll timeout (alerts are for integrity failures in `verify_record`).
                self.fill_record()?;
                match self.verify_record() {
                    Verified::Payload | Verified::Skip => {}
                    Verified::End => return Ok(0),
                }
            },
        }
    }
}

/// What the frame buffer held after a v3 record was checked: a payload to relay, a record to drop
/// (ignored or empty), or the end of the leg.
enum Verified {
    Payload,
    Skip,
    End,
}

/// Check one framed record against the read/ignore keys; `Err` means the stream is corrupt and owes
/// an alert.
fn verify_fields(
    ignore: &mut Option<Hmac>,
    read: &mut Option<Hmac>,
    frame: &[u8],
) -> Result<Verified, ()> {
    let kind = frame[0];
    if kind == 21 {
        return Ok(Verified::End);
    }
    if !(kind == 23 && frame.len() >= 9 && frame[1] == 3 && frame[2] == 3) {
        return Err(());
    }
    if let Some(ignored) = ignore.as_mut() {
        ignored.update(&frame[9..]);
        if crate::proxy::constant_time_eq(&tag(ignored)[..TAG], &frame[5..9]) {
            return Ok(Verified::Skip);
        }
        *ignore = None;
    }
    let Some(hash) = read.as_mut() else {
        return Err(());
    };
    hash.update(&frame[9..]);
    let sum = tag(hash);
    if !crate::proxy::constant_time_eq(&sum[..TAG], &frame[5..9]) {
        return Err(());
    }
    hash.update(&sum[..TAG]);
    if frame.len() == 9 {
        return Ok(Verified::Skip);
    }
    Ok(Verified::Payload)
}

impl Reader {
    /// Read one whole v3 record into `frame` a lane step at a time. A header or body the socket has
    /// not finished answers its timeout, leaving `head_at`/`body_at` where they stopped so the next
    /// step resumes the same record instead of decoding a torn one.
    fn fill_record(&mut self) -> io::Result<()> {
        if self.head_at == 0 && !self.filling {
            self.body_at = 0;
            self.frame.clear();
        }
        while self.head_at < 5 {
            match self.io.read(&mut self.head[self.head_at..]) {
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(n) => self.head_at += n,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => {
                    note_wait(&self.io.inner, &error);
                    return Err(error);
                }
            }
        }
        if !self.filling {
            let total = 5 + usize::from(u16::from_be_bytes([self.head[3], self.head[4]]));
            // SAFETY: bytes below `init` are defined; `init_room` zeroes new room and head/body rewrite the frame before verify.
            unsafe { ferrox_core::read::init_room(&mut self.frame, &mut self.init, total) };
            self.frame[..5].copy_from_slice(&self.head);
            self.filling = true;
        }
        let total = self.frame.len();
        while 5 + self.body_at < total {
            match self.io.read(&mut self.frame[5 + self.body_at..total]) {
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(n) => self.body_at += n,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => {
                    note_wait(&self.io.inner, &error);
                    return Err(error);
                }
            }
        }
        self.head_at = 0;
        self.body_at = 0;
        self.filling = false;
        Ok(())
    }

    /// Check the record now in `frame` and leave its payload under `at`/`pending_end`, or say it is
    /// dropped and the caller reads the next one.
    fn verify_record(&mut self) -> Verified {
        self.at = 0;
        self.pending_end = 0;
        match verify_fields(&mut self.ignore, &mut self.read, &self.frame) {
            Ok(Verified::Payload) => {
                self.at = 9;
                self.pending_end = self.frame.len();
                Verified::Payload
            }
            Ok(verified) => verified,
            Err(()) => {
                send_alert(&mut self.io);
                Verified::End
            }
        }
    }

    /// One v2 lane step: resuming any partial record left by a peek, read a socket block, offer
    /// every complete record's payload straight to `to`, and keep the partial tail for next time.
    #[cfg(any(unix, windows))]
    #[allow(clippy::too_many_lines)]
    fn pump_step_v2(&mut self, to: &mut Connection) -> crate::proxy::lane_pool::Next {
        use crate::proxy::lane_pool::Next;
        const READ_AHEAD: usize = 4 * (MAX_PLAIN + 5 + V2_TAG);
        if self.at < self.pending_end || self.remaining > 0 || self.head_at > 0 {
            return self.pump_step_v2_resuming(to);
        }
        let mut read_this_step = false;
        loop {
            if self.bulk.span_at < self.bulk.span_used {
                let written = {
                    let mut slices: [std::io::IoSlice<'_>; BULK_SPANS] =
                        std::array::from_fn(|_| std::io::IoSlice::new(&[]));
                    let mut count = 0;
                    for index in self.bulk.span_at..self.bulk.span_used {
                        let (start, end) = self.bulk.spans[index];
                        slices[count] = std::io::IoSlice::new(&self.bulk.raw[start..end]);
                        count += 1;
                    }
                    to.write_vectored(&slices[..count])
                };
                match written {
                    Ok(0) => return Next::Idle,
                    Ok(mut n) => {
                        while n > 0 && self.bulk.span_at < self.bulk.span_used {
                            let (start, end) = &mut self.bulk.spans[self.bulk.span_at];
                            let len = *end - *start;
                            if n >= len {
                                n -= len;
                                *start = *end;
                                self.bulk.span_at += 1;
                            } else {
                                *start += n;
                                n = 0;
                            }
                        }
                        if self.bulk.span_at == self.bulk.span_used {
                            self.bulk.span_at = 0;
                            self.bulk.span_used = 0;
                        } else {
                            return Next::Retry;
                        }
                    }
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(error) if is_timeout(&error) => {
                        #[cfg(unix)]
                        crate::proxy::note_wait_fd_write(crate::proxy::wait_key(&*to));
                        return Next::Idle;
                    }
                    Err(_) => return Next::Done,
                }
                continue;
            }
            while self.bulk.span_used < BULK_SPANS && self.bulk.end - self.bulk.at >= 5 {
                let start = self.bulk.at;
                if self.bulk.raw[start] != 23 {
                    return Next::Done;
                }
                let total = 5 + usize::from(u16::from_be_bytes([
                    self.bulk.raw[start + 3],
                    self.bulk.raw[start + 4],
                ]));
                if self.bulk.end - start < total {
                    break;
                }
                let end = start + total;
                if total > 5 {
                    self.bulk.spans[self.bulk.span_used] = (start + 5, end);
                    self.bulk.span_used += 1;
                }
                self.bulk.at = end;
            }
            if self.bulk.span_used > 0 {
                continue;
            }
            if read_this_step {
                if self.bulk.at == self.bulk.end {
                    self.bulk.at = 0;
                    self.bulk.end = 0;
                }
                return Next::More;
            }
            if self.bulk.at > 0 {
                let remaining = self.bulk.end - self.bulk.at;
                if remaining > 0 {
                    self.bulk.raw.copy_within(self.bulk.at..self.bulk.end, 0);
                }
                self.bulk.at = 0;
                self.bulk.end = remaining;
            }
            if self.bulk.raw.is_empty() && self.io.at >= self.io.prefix.len() {
                match self.io.inner.wait_readable(std::time::Duration::ZERO) {
                    Ok(true) => {}
                    Ok(false) => {
                        note_wait(
                            &self.io.inner,
                            &io::Error::new(io::ErrorKind::TimedOut, "shadowtls lane idle"),
                        );
                        return Next::Idle;
                    }
                    Err(_) => return Next::Done,
                }
            }
            let mut needed = READ_AHEAD;
            if self.bulk.end >= 5 {
                let total =
                    5 + usize::from(u16::from_be_bytes([self.bulk.raw[3], self.bulk.raw[4]]));
                needed = needed.max(total);
            }
            if self.bulk.raw.len() < needed {
                self.bulk.raw.resize(needed, 0);
            }
            let end = self.bulk.end;
            match self.io.read(&mut self.bulk.raw[end..]) {
                Ok(0) => return Next::Done,
                Ok(n) => {
                    self.bulk.end += n;
                    read_this_step = true;
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) if is_timeout(&error) => {
                    note_wait(&self.io.inner, &error);
                    return Next::Idle;
                }
                Err(_) => return Next::Done,
            }
        }
    }

    /// One resuming v2 lane step, for a reader a peek left mid-record; it finishes that record
    /// from `frame`/its remaining bytes before the bulk path takes over.
    #[cfg(any(unix, windows))]
    fn pump_step_v2_resuming(&mut self, to: &mut Connection) -> crate::proxy::lane_pool::Next {
        use crate::proxy::lane_pool::Next;
        loop {
            if self.at < self.pending_end {
                let payload = &self.frame[self.at..self.pending_end];
                match to.write(payload) {
                    Ok(0) => return Next::Idle,
                    Ok(n) => {
                        self.at += n;
                        if self.at < self.pending_end {
                            return Next::Retry;
                        }
                        self.at = 0;
                        self.pending_end = 0;
                        return Next::More;
                    }
                    Err(error) if is_timeout(&error) => {
                        #[cfg(unix)]
                        crate::proxy::note_wait_fd_write(crate::proxy::wait_key(&*to));
                        return Next::Idle;
                    }
                    Err(_) => return Next::Done,
                }
            }
            if self.remaining == 0 {
                match self.v2_fill_header() {
                    Ok(()) => {}
                    Err(error) if is_timeout(&error) => {
                        note_wait(&self.io.inner, &error);
                        return Next::Idle;
                    }
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => return Next::Done,
                }
                if self.remaining == 0 {
                    continue;
                }
            }
            let take = self.remaining.min(MAX_PLAIN);
            if self.frame.len() < take {
                self.frame.resize(take, 0);
            }
            match self.io.read(&mut self.frame[..take]) {
                Ok(0) => return Next::Done,
                Ok(n) => {
                    self.remaining -= n;
                    self.at = 0;
                    self.pending_end = n;
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) if is_timeout(&error) => {
                    note_wait(&self.io.inner, &error);
                    return Next::Idle;
                }
                Err(_) => return Next::Done,
            }
        }
    }

    /// One decode lane step: read ahead a socket block, verify every record it holds, and offer
    /// those payloads straight from the read buffer to `to`, so one read and one vectored write
    /// carry several records.
    #[cfg(any(unix, windows))]
    #[allow(clippy::too_many_lines)]
    fn pump_step(&mut self, to: &mut Connection) -> crate::proxy::lane_pool::Next {
        use crate::proxy::lane_pool::Next;
        const READ_AHEAD: usize = 4 * (MAX_PLAIN + 5 + TAG);
        if self.version == Version::V2 {
            return self.pump_step_v2(to);
        }
        let mut read_this_step = false;
        loop {
            if self.at < self.pending_end {
                let payload = &self.frame[self.at..self.pending_end];
                match to.write(payload) {
                    Ok(0) => return Next::Idle,
                    Ok(n) => self.at += n,
                    Err(error) if is_timeout(&error) => {
                        #[cfg(unix)]
                        crate::proxy::note_wait_fd_write(crate::proxy::wait_key(&*to));
                        return Next::Idle;
                    }
                    Err(_) => return Next::Done,
                }
                if self.at < self.pending_end {
                    return Next::Retry;
                }
                self.at = 0;
                self.pending_end = 0;
                continue;
            }
            if self.bulk.span_at < self.bulk.span_used {
                let written = {
                    let mut slices: [std::io::IoSlice<'_>; BULK_SPANS] =
                        std::array::from_fn(|_| std::io::IoSlice::new(&[]));
                    let mut count = 0;
                    for index in self.bulk.span_at..self.bulk.span_used {
                        let (start, end) = self.bulk.spans[index];
                        slices[count] = std::io::IoSlice::new(&self.bulk.raw[start..end]);
                        count += 1;
                    }
                    to.write_vectored(&slices[..count])
                };
                match written {
                    Ok(0) => return Next::Idle,
                    Ok(mut n) => {
                        while n > 0 && self.bulk.span_at < self.bulk.span_used {
                            let (start, end) = &mut self.bulk.spans[self.bulk.span_at];
                            let len = *end - *start;
                            if n >= len {
                                n -= len;
                                *start = *end;
                                self.bulk.span_at += 1;
                            } else {
                                *start += n;
                                n = 0;
                            }
                        }
                        if self.bulk.span_at == self.bulk.span_used {
                            self.bulk.span_at = 0;
                            self.bulk.span_used = 0;
                        } else {
                            return Next::Retry;
                        }
                    }
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(error) if is_timeout(&error) => {
                        #[cfg(unix)]
                        crate::proxy::note_wait_fd_write(crate::proxy::wait_key(&*to));
                        return Next::Idle;
                    }
                    Err(_) => return Next::Done,
                }
                continue;
            }
            if self.bulk.terminal != 0 {
                let alert = self.bulk.terminal == 2;
                self.bulk.terminal = 0;
                if alert {
                    send_alert(&mut self.io);
                }
                return Next::Done;
            }
            while self.bulk.span_used < BULK_SPANS && self.bulk.end - self.bulk.at >= 5 {
                let start = self.bulk.at;
                let total = 5 + usize::from(u16::from_be_bytes([
                    self.bulk.raw[start + 3],
                    self.bulk.raw[start + 4],
                ]));
                if self.bulk.end - start < total {
                    break;
                }
                let end = start + total;
                match verify_fields(&mut self.ignore, &mut self.read, &self.bulk.raw[start..end]) {
                    Ok(Verified::Payload) => {
                        self.bulk.spans[self.bulk.span_used] = (start + 9, end);
                        self.bulk.span_used += 1;
                        self.bulk.at = end;
                    }
                    Ok(Verified::Skip) => self.bulk.at = end,
                    Ok(Verified::End) => {
                        self.bulk.at = end;
                        self.bulk.terminal = 1;
                        break;
                    }
                    Err(()) => {
                        self.bulk.at = end;
                        self.bulk.terminal = 2;
                        break;
                    }
                }
            }
            if self.bulk.span_used > 0 {
                continue;
            }
            if self.bulk.terminal != 0 {
                let alert = self.bulk.terminal == 2;
                self.bulk.terminal = 0;
                if alert {
                    send_alert(&mut self.io);
                }
                return Next::Done;
            }
            if read_this_step {
                return Next::More;
            }
            if self.bulk.at > 0 {
                let remaining = self.bulk.end - self.bulk.at;
                if remaining > 0 {
                    self.bulk.raw.copy_within(self.bulk.at..self.bulk.end, 0);
                }
                self.bulk.at = 0;
                self.bulk.end = remaining;
            }
            if self.bulk.raw.is_empty() && self.io.at >= self.io.prefix.len() {
                match self.io.inner.wait_readable(std::time::Duration::ZERO) {
                    Ok(true) => {}
                    Ok(false) => {
                        note_wait(
                            &self.io.inner,
                            &io::Error::new(io::ErrorKind::TimedOut, "shadowtls lane idle"),
                        );
                        return Next::Idle;
                    }
                    Err(_) => {
                        send_alert(&mut self.io);
                        return Next::Done;
                    }
                }
            }
            if self.bulk.raw.len() < READ_AHEAD {
                self.bulk.raw.resize(READ_AHEAD, 0);
            }
            let end = self.bulk.end;
            match self.io.read(&mut self.bulk.raw[end..]) {
                Ok(0) => {
                    send_alert(&mut self.io);
                    return Next::Done;
                }
                Ok(n) => {
                    self.bulk.end += n;
                    read_this_step = true;
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) if is_timeout(&error) => {
                    note_wait(&self.io.inner, &error);
                    return Next::Idle;
                }
                Err(_) => {
                    send_alert(&mut self.io);
                    return Next::Done;
                }
            }
        }
    }

    /// Fill the 5-byte v2 record header resumably into `head`, so a timed-out partial header survives for the next attempt instead of desyncing the stream.
    fn v2_fill_header(&mut self) -> io::Result<()> {
        while self.head_at < 5 {
            match self.io.read(&mut self.head[self.head_at..5]) {
                Ok(0) => {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                Ok(n) => self.head_at += n,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
        self.head_at = 0;
        if self.head[0] != 23 {
            return Err(io::Error::other(format!(
                "shadowtls v2: unexpected record type {}",
                self.head[0]
            )));
        }
        self.remaining = usize::from(u16::from_be_bytes([self.head[3], self.head[4]]));
        Ok(())
    }

    /// Report the decoded bytes a following read would return: v3 fills and verifies a record (resumably, without consuming it), v2 resolves its record header then peeks the payload in place, v1 serves any pending tap prefix before the socket. Never consumes beyond the header/buffer state `read` itself manages.
    fn peek(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.at < self.pending_end {
            let take = buf.len().min(self.pending_end - self.at);
            buf[..take].copy_from_slice(&self.frame[self.at..self.at + take]);
            return Ok(take);
        }
        match self.version {
            Version::V1 => {
                if self.io.at < self.io.prefix.len() {
                    let take = buf.len().min(self.io.prefix.len() - self.io.at);
                    buf[..take].copy_from_slice(&self.io.prefix[self.io.at..self.io.at + take]);
                    return Ok(take);
                }
                self.io.inner.peek(buf)
            }
            Version::V2 => loop {
                if self.remaining == 0 {
                    self.v2_fill_header()?;
                }
                if self.remaining > 0 {
                    return self.io.inner.peek(buf);
                }
            },
            Version::V3 => {
                while self.at >= self.pending_end {
                    self.fill_record()?;
                    match self.verify_record() {
                        Verified::Payload => break,
                        Verified::Skip => {}
                        Verified::End => return Ok(0),
                    }
                }
                let take = buf.len().min(self.pending_end - self.at);
                buf[..take].copy_from_slice(&self.frame[self.at..self.at + take]);
                Ok(take)
            }
        }
    }

    /// Relay records to `to` straight from the frame buffer for v3, or through the generic pump for
    /// v1/v2 whose payload is not framed in a frame buffer.
    fn pump_to(&mut self, to: &mut impl Write) -> usize {
        if self.version != Version::V3 {
            return pump(self, to);
        }
        let mut moved = 0usize;
        if self.at < self.pending_end {
            let take = self.pending_end - self.at;
            if to
                .write_all(&self.frame[self.at..self.pending_end])
                .is_err()
            {
                return moved;
            }
            moved += take;
            self.at = self.pending_end;
        }
        loop {
            if read_frame_into(&mut self.io, &mut self.frame).is_err() {
                send_alert(&mut self.io);
                break;
            }
            let frame = &self.frame;
            match frame[0] {
                21 => break,
                23 if frame.len() >= 9 && frame[1] == 3 && frame[2] == 3 => {
                    if let Some(ignore) = self.ignore.as_mut() {
                        ignore.update(&frame[9..]);
                        if crate::proxy::constant_time_eq(&tag(ignore)[..TAG], &frame[5..9]) {
                            continue;
                        }
                        self.ignore = None;
                    }
                    let Some(hash) = self.read.as_mut() else {
                        send_alert(&mut self.io);
                        break;
                    };
                    hash.update(&frame[9..]);
                    let sum = tag(hash);
                    if !crate::proxy::constant_time_eq(&sum[..TAG], &frame[5..9]) {
                        send_alert(&mut self.io);
                        break;
                    }
                    hash.update(&sum[..TAG]);
                    if frame.len() == 9 {
                        continue;
                    }
                    if to.write_all(&frame[9..]).is_err() {
                        break;
                    }
                    moved += frame.len() - 9;
                }
                _ => {
                    send_alert(&mut self.io);
                    break;
                }
            }
        }
        let _ = to.flush();
        moved
    }
}

const WRITE_BATCH: usize = 8;

/// Records framed ahead for one `writev`; the body bytes stay in the caller's slice.
struct WriteBatch {
    heads: [[u8; 5 + V2_TAG]; WRITE_BATCH],
    lens: [u8; WRITE_BATCH],
    bodies: [usize; WRITE_BATCH],
    at: usize,
    count: usize,
    head_at: usize,
}

impl Default for WriteBatch {
    fn default() -> Self {
        Self {
            heads: [[0u8; 5 + V2_TAG]; WRITE_BATCH],
            lens: [0; WRITE_BATCH],
            bodies: [0; WRITE_BATCH],
            at: 0,
            count: 0,
            head_at: 0,
        }
    }
}

impl WriteBatch {
    fn prepare(
        &mut self,
        version: Version,
        write: &mut Option<Hmac>,
        v2_sum: &mut Option<[u8; V2_TAG]>,
        data: &[u8],
    ) -> io::Result<()> {
        let mut at = 0usize;
        let mut count = 0usize;
        while at < data.len() && count < WRITE_BATCH {
            let take = (data.len() - at).min(MAX_PLAIN);
            let Some(framing) = encode_record(version, write, v2_sum, &data[at..at + take])? else {
                return Err(io::Error::other(
                    "shadowtls: unmasked writer without framing",
                ));
            };
            let hlen = 5 + framing.tag_len;
            self.heads[count][..5].copy_from_slice(&framing.header);
            self.heads[count][5..hlen].copy_from_slice(&framing.tag[..framing.tag_len]);
            self.lens[count] = hlen as u8;
            self.bodies[count] = take;
            count += 1;
            at += take;
        }
        self.at = 0;
        self.count = count;
        self.head_at = 0;
        Ok(())
    }

    /// Advance across headers and caller bodies by `written` wire bytes, returning the body bytes
    /// committed so the caller can advance its buffer.
    fn advance(&mut self, mut written: usize) -> usize {
        let mut committed = 0usize;
        while written > 0 && self.at < self.count {
            let hlen = usize::from(self.lens[self.at]);
            let hleft = hlen - self.head_at;
            if written < hleft {
                self.head_at += written;
                break;
            }
            written -= hleft;
            self.head_at = hlen;
            let take = written.min(self.bodies[self.at]);
            self.bodies[self.at] -= take;
            committed += take;
            written -= take;
            if self.bodies[self.at] == 0 {
                self.at += 1;
                self.head_at = 0;
            } else {
                break;
            }
        }
        if self.at == self.count {
            self.at = 0;
            self.count = 0;
            self.head_at = 0;
        }
        committed
    }

    fn pending(&self) -> bool {
        self.count > 0
    }
}

struct Writer {
    io: Connection,
    version: Version,
    write: Option<Hmac>,
    v2_sum: Option<[u8; V2_TAG]>,
    batch: WriteBatch,
    /// A masked stream's encoded length is not the caller's count, so its whole record is staged here
    /// and written blocking, as before; an unmasked stream resumes straight from the caller's buffer.
    scratch: Vec<u8>,
}

/// A record's fixed five-byte header and tag bytes, of which `tag_len` are used.
struct RecordFraming {
    header: [u8; 5],
    tag: [u8; V2_TAG],
    tag_len: usize,
}

/// Frame one record's header and tag, advancing its HMAC; `None` for v1, which frames nothing.
fn encode_record(
    version: Version,
    write: &mut Option<Hmac>,
    v2_sum: &mut Option<[u8; V2_TAG]>,
    body: &[u8],
) -> io::Result<Option<RecordFraming>> {
    match version {
        Version::V1 => Ok(None),
        Version::V2 => {
            let prefix = v2_sum.take();
            let mut tagbuf = [0u8; V2_TAG];
            let tag_len = prefix.map_or(0, |sum| {
                tagbuf.copy_from_slice(&sum);
                V2_TAG
            });
            let mut header = [23, 3, 3, 0, 0];
            header[3..].copy_from_slice(
                &u16::try_from(tag_len + body.len())
                    .map_err(|_| io::Error::other("shadowtls v2: record too long"))?
                    .to_be_bytes(),
            );
            Ok(Some(RecordFraming {
                header,
                tag: tagbuf,
                tag_len,
            }))
        }
        Version::V3 => {
            let mut hash = write
                .take()
                .ok_or_else(|| io::Error::other("shadowtls v3: no write key"))?;
            hash.update(body);
            let sum = tag(&hash);
            hash.update(&sum[..TAG]);
            *write = Some(hash);
            let mut tagbuf = [0u8; V2_TAG];
            tagbuf[..TAG].copy_from_slice(&sum[..TAG]);
            let mut header = [23, 3, 3, 0, 0];
            header[3..].copy_from_slice(
                &u16::try_from(TAG + body.len())
                    .map_err(|_| io::Error::other("shadowtls v3: record too long"))?
                    .to_be_bytes(),
            );
            Ok(Some(RecordFraming {
                header,
                tag: tagbuf,
                tag_len: TAG,
            }))
        }
    }
}

impl Writer {
    /// A masked stream encodes a length that is not the caller's, so a whole record is staged and
    /// written blocking with `write_all`, never asked to report a plaintext partial.
    fn write_masked(&mut self, buf: &[u8]) -> io::Result<usize> {
        for chunk in buf.chunks(MAX_PLAIN) {
            let Some(framing) =
                encode_record(self.version, &mut self.write, &mut self.v2_sum, chunk)?
            else {
                self.io.write_all(chunk)?;
                continue;
            };
            let mut out = std::mem::take(&mut self.scratch);
            out.clear();
            out.reserve(5 + framing.tag_len + chunk.len());
            out.extend_from_slice(&framing.header);
            out.extend_from_slice(&framing.tag[..framing.tag_len]);
            out.extend_from_slice(chunk);
            let result = self.io.write_all(&out);
            self.scratch = out;
            result?;
        }
        Ok(buf.len())
    }
}

impl Write for Writer {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.version == Version::V1 {
            for chunk in buf.chunks(MAX_PLAIN) {
                self.io.write_all(chunk)?;
            }
            return Ok(buf.len());
        }
        if self.io.has_mask() {
            return self.write_masked(buf);
        }
        let mut data = buf;
        let mut committed = 0usize;
        loop {
            if self.batch.count == 0 {
                if data.is_empty() {
                    break;
                }
                self.batch
                    .prepare(self.version, &mut self.write, &mut self.v2_sum, data)?;
            }
            let first = self.batch.at;
            let mut slices: [IoSlice<'_>; 2 * WRITE_BATCH] =
                std::array::from_fn(|_| IoSlice::new(&[]));
            let mut pieces = 0usize;
            let mut offset = 0usize;
            for i in first..self.batch.count {
                if offset == data.len() {
                    break;
                }
                let hlen = usize::from(self.batch.lens[i]);
                let hoff = if i == first { self.batch.head_at } else { 0 };
                if hoff < hlen {
                    slices[pieces] = IoSlice::new(&self.batch.heads[i][hoff..hlen]);
                    pieces += 1;
                }
                let take = (data.len() - offset).min(self.batch.bodies[i]);
                if take > 0 {
                    slices[pieces] = IoSlice::new(&data[offset..offset + take]);
                    pieces += 1;
                    offset += take;
                }
            }
            if pieces == 0 {
                break;
            }
            match self.io.write_vectored(&slices[..pieces]) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => {
                    let moved = self.batch.advance(n);
                    committed += moved;
                    data = &data[moved..];
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) if is_timeout(&error) => {
                    return if committed > 0 {
                        Ok(committed)
                    } else {
                        Err(error)
                    };
                }
                Err(error) => return Err(error),
            }
        }
        Ok(committed)
    }

    fn flush(&mut self) -> io::Result<()> {
        // Drain the current record's retained header; the body remainder stays the caller's to re-offer, per the write contract.
        if self.batch.count > 0 {
            let i = self.batch.at;
            let hlen = usize::from(self.batch.lens[i]);
            while self.batch.head_at < hlen {
                match self
                    .io
                    .write(&self.batch.heads[i][self.batch.head_at..hlen])
                {
                    Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                    Ok(n) => self.batch.head_at += n,
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                    Err(error) => return Err(error),
                }
            }
        }
        self.io.flush()
    }
}

fn server_hello_info(frame: &[u8]) -> Option<([u8; 32], bool)> {
    if frame.first() != Some(&22) {
        return None;
    }
    let body = frame.get(5..)?;
    if body.len() < 38 || body[0] != 2 {
        return None;
    }
    let mut random = [0u8; 32];
    random.copy_from_slice(body.get(6..38)?);
    let sid = usize::from(*body.get(38)?);
    let mut at = 39usize.checked_add(sid)?;
    if body.len() < at + 2 {
        return None;
    }
    at += 2;
    if body.len() < at + 1 {
        return None;
    }
    at += 1;
    if body.len() < at + 2 {
        return None;
    }
    let end = at.checked_add(2)?;
    let mut length = usize::from(u16::from_be_bytes([
        *body.get(end - 2)?,
        *body.get(end - 1)?,
    ]));
    at = end;
    while length >= 4 {
        let kind = u16::from_be_bytes([*body.get(at)?, *body.get(at + 1)?]);
        let len = usize::from(u16::from_be_bytes([*body.get(at + 2)?, *body.get(at + 3)?]));
        let next = at.checked_add(4 + len)?;
        let data = body.get(at + 4..next)?;
        if kind == 43 && data == [0x03, 0x04] {
            return Some((random, true));
        }
        at = next;
        length = length.checked_sub(4 + len)?;
    }
    Some((random, false))
}

fn client_hello_sni(frame: &[u8]) -> Result<Option<String>, ()> {
    if frame.first() != Some(&22) {
        return Err(());
    }
    let body = frame.get(5..).ok_or(())?;
    if body.len() < 38 || body[0] != 1 {
        return Err(());
    }
    let sid = usize::from(*body.get(38).ok_or(())?);
    let mut at = 39usize.checked_add(sid).ok_or(())?;
    if body.len() < at + 2 {
        return Err(());
    }
    let suites = usize::from(u16::from_be_bytes([
        *body.get(at).ok_or(())?,
        *body.get(at + 1).ok_or(())?,
    ]));
    at += 2 + suites;
    if body.len() < at + 1 {
        return Err(());
    }
    let compression = usize::from(*body.get(at).ok_or(())?);
    at += 1 + compression;
    if body.len() < at + 2 {
        return Err(());
    }
    let mut left = usize::from(u16::from_be_bytes([
        *body.get(at).ok_or(())?,
        *body.get(at + 1).ok_or(())?,
    ]));
    at += 2;
    while left >= 4 {
        let kind = u16::from_be_bytes([*body.get(at).ok_or(())?, *body.get(at + 1).ok_or(())?]);
        let len = usize::from(u16::from_be_bytes([
            *body.get(at + 2).ok_or(())?,
            *body.get(at + 3).ok_or(())?,
        ]));
        let next = at.checked_add(4 + len).ok_or(())?;
        let data = body.get(at + 4..next).ok_or(())?;
        if kind == 0 {
            if data.len() < 5 || data[2] != 0 {
                return Err(());
            }
            let name = usize::from(u16::from_be_bytes([data[3], data[4]]));
            let name = data.get(5..5 + name).ok_or(())?;
            return std::str::from_utf8(name)
                .map(|name| Some(name.to_owned()))
                .map_err(|_| ());
        }
        at = next;
        left = left.checked_sub(4 + len).ok_or(())?;
    }
    if left == 0 { Ok(None) } else { Err(()) }
}

fn verify_client_hello<'a>(frame: &[u8], users: &'a [ServerUser]) -> Option<&'a ServerUser> {
    if frame.first() != Some(&22) {
        return None;
    }
    let body = frame.get(5..)?;
    if body.len() < 71 || body[0] != 1 || body[38] != 32 {
        return None;
    }
    let mut matched = None;
    for user in users {
        let mut hash = context(&user.password);
        hash.update(&body[..39]);
        hash.update(&body[39..67]);
        hash.update(&[0u8; 4]);
        hash.update(&body[71..]);
        if crate::proxy::constant_time_eq(&tag(&hash)[..TAG], &body[67..71]) {
            matched.get_or_insert(user);
        }
    }
    matched
}

pub(crate) fn outbound(root: &Json) -> Result<Option<ShadowTlsOut>, String> {
    let Some(first) = root
        .get("outbounds")
        .and_then(Json::as_arr)
        .and_then(|list| list.first())
    else {
        return Ok(None);
    };
    if first.get("protocol").and_then(Json::as_str) != Some("shadowtls") {
        return Ok(None);
    }
    let settings = first.get("settings");
    let server = settings
        .and_then(|node| node.get("servers"))
        .and_then(Json::as_arr)
        .and_then(|servers| servers.first())
        .unwrap_or(first);
    let field = |name: &str| server.get(name).or_else(|| first.get(name));
    let address = field("server")
        .or_else(|| field("address"))
        .and_then(Json::as_str)
        .filter(|value| !value.is_empty())
        .ok_or("shadowtls outbound has no server")?;
    let port = field("server_port")
        .or_else(|| field("port"))
        .and_then(Json::as_port)
        .ok_or("shadowtls outbound has no server_port")?;
    let version = Version::parse(field("version"))?;
    let password = field("password")
        .and_then(Json::as_str)
        .unwrap_or("")
        .to_owned();
    let strict = optional_bool(field("strict_mode"), "strict_mode")?;
    let handshake_timeout = handshake_timeout(first)?;
    let tls = tls_config(first, address, &password, version)?;
    Ok(Some(ShadowTlsOut {
        address: address.to_owned(),
        port,
        password,
        version,
        strict,
        handshake_timeout,
        tls,
    }))
}

/// sing-box bounds its TLS handshake by `handshake_timeout`, defaulting to `TCPTimeout`; xray's
/// `tlsSettings` has no such field and keeps its own socket timeout.
fn handshake_timeout(outbound: &Json) -> Result<Option<Duration>, String> {
    if outbound.get("streamSettings").is_some() {
        return Ok(None);
    }
    let Some(tls) = outbound.get("tls") else {
        return Ok(None);
    };
    match tls.get("handshake_timeout") {
        None | Some(Json::Null) => Ok(Some(DEFAULT_HANDSHAKE_TIMEOUT)),
        Some(node) => {
            let millis = crate::config::duration_ms(node)
                .ok_or("shadowtls handshake_timeout must be a non-negative duration")?;
            Ok(Some(if millis == 0 {
                DEFAULT_HANDSHAKE_TIMEOUT
            } else {
                Duration::from_millis(millis)
            }))
        }
    }
}

fn tls_config(
    outbound: &Json,
    address: &str,
    password: &str,
    version: Version,
) -> Result<Arc<TlsConfig>, String> {
    if outbound.get("streamSettings").is_some() {
        let mut tls = crate::config::outbound_tls(outbound, address)?;
        let config = Arc::make_mut(&mut tls);
        if !config
            .fingerprint
            .is_some_and(ferrox_core::tls::Fingerprint::is_shaped)
        {
            config.fingerprint = Some(ferrox_core::tls::Fingerprint::default());
        }
        if version == Version::V1 {
            config.min_version = Some(0x0303);
            config.max_version = Some(0x0303);
        }
        if version == Version::V3 {
            config.min_version = Some(0x0304);
        }
        if version == Version::V3 {
            config.session_id_hmac = Some(password.as_bytes().to_vec());
        }
        return Ok(tls);
    }
    let tls = outbound.get("tls").ok_or("shadowtls outbound has no TLS")?;
    if !tls.get("enabled").and_then(Json::as_bool).unwrap_or(true) {
        return Err("shadowtls outbound requires TLS".to_owned());
    }
    sing_box_tls(outbound, tls, address, password, version)
}

#[allow(clippy::too_many_lines)]
fn sing_box_tls(
    outbound: &Json,
    options: &Json,
    address: &str,
    password: &str,
    version: Version,
) -> Result<Arc<TlsConfig>, String> {
    let server_name = options
        .get("server_name")
        .or_else(|| options.get("serverName"))
        .and_then(Json::as_str)
        .filter(|value| !value.is_empty())
        .unwrap_or(address)
        .to_owned();
    let cert_pins = pins(options.get("certificate_sha256"), "certificate_sha256")?;
    let spki_pins = ferrox_core::foxy::pin::Pins::parse_checked(strict_pin_strings(
        options.get("certificate_public_key_sha256"),
        "certificate_public_key_sha256",
    )?)
    .ok_or("shadowtls certificate_public_key_sha256 is not base64 over 32 bytes")?;
    let pinned = !cert_pins.is_empty() || !spki_pins.is_empty();
    let names_roots = !listable_strings(options.get("certificate")).is_empty()
        || options
            .get("certificate_path")
            .and_then(Json::as_str)
            .is_some_and(|path| !path.is_empty());
    if pinned && names_roots {
        return Err(
            "shadowtls certificate_sha256 or certificate_public_key_sha256 is conflict with \
             certificate or certificate_path"
                .to_owned(),
        );
    }
    let insecure = options
        .get("insecure")
        .and_then(Json::as_bool)
        .unwrap_or(false)
        || pinned;
    let mut settings = vec![
        ("serverName", Json::Str(server_name.clone())),
        ("allowInsecure", Json::Bool(insecure)),
    ];
    if let Some(alpn) = options.get("alpn") {
        settings.push(("alpn", alpn.clone()));
    }
    if let Some(value) = options
        .get("min_version")
        .or_else(|| options.get("minVersion"))
    {
        settings.push(("minVersion", value.clone()));
    }
    if let Some(value) = options
        .get("max_version")
        .or_else(|| options.get("maxVersion"))
    {
        settings.push(("maxVersion", value.clone()));
    }
    if let Some(fingerprint) = utls_fingerprint(options) {
        settings.push(("fingerprint", Json::Str(fingerprint)));
    }
    if let Some(value) = options
        .get("cipher_suites")
        .or_else(|| options.get("cipherSuites"))
    {
        let suites = listable_strings(Some(value)).join(",");
        if !suites.is_empty() {
            settings.push(("cipherSuites", Json::Str(suites)));
        }
    }
    if let Some(value) = options
        .get("curve_preferences")
        .or_else(|| options.get("curvePreferences"))
    {
        let curves = listable_strings(Some(value))
            .into_iter()
            .map(|name| {
                let curve = match curve_name(&name) {
                    Some(known) => known,
                    None => name.as_str(),
                };
                Json::Str(curve.to_ascii_lowercase())
            })
            .collect::<Vec<_>>();
        if !curves.is_empty() {
            settings.push(("curvePreferences", Json::Arr(curves)));
        }
    }
    let mut certificates = Vec::new();
    for pem in listable_strings(options.get("certificate")) {
        certificates.push(object(vec![("certificate", Json::Str(pem))]));
    }
    if let Some(path) = options
        .get("certificate_path")
        .and_then(Json::as_str)
        .filter(|path| !path.is_empty())
    {
        certificates.push(object(vec![(
            "certificateFile",
            Json::Str(path.to_owned()),
        )]));
    }
    if let Some(entry) = client_certificate(options)? {
        certificates.push(entry);
    }
    if !certificates.is_empty() {
        settings.push(("certificates", Json::Arr(certificates)));
    }
    for (key, field) in [
        ("fragment", "fragment"),
        ("record_fragment", "recordFragment"),
        ("fragment_fallback_delay", "fragmentFallbackDelay"),
        ("kernel_tx", "kernel_tx"),
        ("kernel_rx", "kernel_rx"),
    ] {
        if let Some(value) = options.get(key) {
            settings.push((field, value.clone()));
        }
    }
    if let Some(ech) = options.get("ech") {
        if ech.get("enabled").and_then(Json::as_bool).unwrap_or(false) {
            let configs = listable_strings(ech.get("config"));
            if let Some(config) = configs.first() {
                settings.push(("echConfigList", Json::Str(config.clone())));
            }
            if configs.len() > 1 {
                eprintln!("shadowtls: only the first ech.config entry is carried");
            }
            if ech
                .get("config_path")
                .and_then(Json::as_str)
                .is_some_and(|path| !path.is_empty())
            {
                eprintln!(
                    "shadowtls: ech.config_path is not carried; the dial uses no ECH config from that file"
                );
            }
            if ech
                .get("query_server_name")
                .and_then(Json::as_str)
                .is_some_and(|name| !name.is_empty())
            {
                eprintln!(
                    "shadowtls: ech.query_server_name is not carried; the ECH config is used as given"
                );
            }
        } else if ech.get("config").is_some() || ech.get("config_path").is_some() {
            eprintln!("shadowtls: ech is present but disabled; the setting is ignored");
        }
    }
    if options
        .get("reality")
        .and_then(|reality| reality.get("enabled"))
        .and_then(Json::as_bool)
        .unwrap_or(false)
    {
        eprintln!("shadowtls: reality is not carried by this transport; the setting is ignored");
    }
    if options
        .get("engine")
        .and_then(Json::as_str)
        .is_some_and(|engine| !engine.is_empty() && engine != "go")
    {
        eprintln!("shadowtls: the tls engine is chosen by this build; the setting is ignored");
    }
    for field in ["spoof", "spoof_method"] {
        if options
            .get(field)
            .and_then(Json::as_str)
            .is_some_and(|value| !value.is_empty())
        {
            eprintln!("shadowtls: {field} is not carried; the setting is ignored");
        }
    }
    let synthetic = object(vec![
        (
            "streamSettings",
            object(vec![
                ("security", Json::Str("tls".to_owned())),
                ("tlsSettings", object(settings)),
            ]),
        ),
        (
            "evasion",
            outbound.get("evasion").cloned().unwrap_or(Json::Null),
        ),
    ]);
    let mut tls = crate::config::outbound_tls(&synthetic, &server_name)?;
    let config = Arc::make_mut(&mut tls);
    if version == Version::V1 {
        config.min_version = Some(0x0303);
        config.max_version = Some(0x0303);
    }
    if version == Version::V3 {
        config.session_id_hmac = Some(password.as_bytes().to_vec());
        config.min_version = Some(0x0304);
    }
    if !config
        .fingerprint
        .is_some_and(ferrox_core::tls::Fingerprint::is_shaped)
    {
        config.fingerprint = Some(ferrox_core::tls::Fingerprint::default());
    }
    if options
        .get("disable_sni")
        .or_else(|| options.get("disableSNI"))
        .and_then(Json::as_bool)
        .unwrap_or(false)
    {
        config.omit_sni = true;
    }
    if !cert_pins.is_empty() {
        config.cert_pins = std::sync::Arc::from(cert_pins);
    }
    if !spki_pins.is_empty() {
        config.spki_pins = spki_pins;
    }
    Ok(tls)
}

fn object(pairs: Vec<(&str, Json)>) -> Json {
    Json::Obj(
        pairs
            .into_iter()
            .map(|(key, value)| (key.to_owned(), value))
            .collect(),
    )
}

fn listable_strings(value: Option<&Json>) -> Vec<String> {
    match value {
        Some(Json::Str(text)) if !text.is_empty() => vec![text.clone()],
        Some(Json::Arr(items)) => items
            .iter()
            .filter_map(Json::as_str)
            .filter(|text| !text.is_empty())
            .map(str::to_owned)
            .collect(),
        _ => Vec::new(),
    }
}

/// Pin strings as the reference carries them: one string, or an array of strings. Any other shape (a number where a digest belongs) refuses instead of reading as an empty pin list and widening trust to system roots.
pub(crate) fn strict_pin_strings(value: Option<&Json>, field: &str) -> Result<Vec<String>, String> {
    if let Some(Json::Str(text)) = value
        && !text.is_empty()
    {
        return Ok(vec![text.clone()]);
    }
    if matches!(value, None | Some(Json::Str(_))) {
        return Ok(Vec::new());
    }
    match value {
        Some(Json::Arr(items)) => items
            .iter()
            .map(|item| {
                item.as_str()
                    .filter(|text| !text.is_empty())
                    .map(str::to_owned)
                    .ok_or_else(|| format!("shadowtls {field} entries must be strings"))
            })
            .collect(),
        _ => Err(format!(
            "shadowtls {field} is not a string or array of strings"
        )),
    }
}

pub(crate) fn pins(value: Option<&Json>, field: &str) -> Result<Vec<[u8; 32]>, String> {
    let mut pins = Vec::new();
    for text in strict_pin_strings(value, field)? {
        let bytes = ferrox_core::b64::decode(text.as_bytes())
            .ok_or_else(|| format!("shadowtls {field} `{text}` is not base64"))?;
        let pin = <[u8; 32]>::try_from(bytes.as_slice())
            .map_err(|_| format!("shadowtls {field} `{text}` is not 32 bytes"))?;
        pins.push(pin);
    }
    Ok(pins)
}

fn utls_fingerprint(options: &Json) -> Option<String> {
    let utls = options.get("utls")?;
    if !utls.get("enabled").and_then(Json::as_bool).unwrap_or(false) {
        return None;
    }
    let name = utls
        .get("fingerprint")
        .and_then(Json::as_str)
        .filter(|name| !name.is_empty())
        .unwrap_or("chrome");
    Some(name.to_owned())
}

fn curve_name(name: &str) -> Option<&'static str> {
    Some(match name.trim().to_ascii_uppercase().as_str() {
        "P256" | "CURVEP256" => "curvep256",
        "P384" | "CURVEP384" => "curvep384",
        "P521" | "CURVEP521" => "curvep521",
        "X25519" => "x25519",
        "X25519MLKEM768" => "x25519mlkem768",
        _ => return None,
    })
}

fn client_certificate(options: &Json) -> Result<Option<Json>, String> {
    let certificate = listable_strings(options.get("client_certificate"));
    let key = listable_strings(options.get("client_key"));
    let certificate_path = options
        .get("client_certificate_path")
        .and_then(Json::as_str)
        .filter(|path| !path.is_empty());
    let key_path = options
        .get("client_key_path")
        .and_then(Json::as_str)
        .filter(|path| !path.is_empty());
    let certificate_present = !certificate.is_empty() || certificate_path.is_some();
    let key_present = !key.is_empty() || key_path.is_some();
    if !certificate_present && !key_present {
        return Ok(None);
    }
    if !certificate_present || !key_present {
        return Err(
            "shadowtls client certificate and client key must be provided together".to_owned(),
        );
    }
    let mut entry = vec![("usage", Json::Str("encipherment".to_owned()))];
    if !certificate.is_empty() {
        entry.push(("certificate", Json::Str(certificate.join("\n"))));
    } else if let Some(path) = certificate_path {
        entry.push(("certificateFile", Json::Str(path.to_owned())));
    }
    if !key.is_empty() {
        entry.push(("key", Json::Str(key.join("\n"))));
    } else if let Some(path) = key_path {
        entry.push(("keyFile", Json::Str(path.to_owned())));
    }
    Ok(Some(object(entry)))
}

fn handoff_v1(client: &Connection, state: &TlsState) -> bool {
    if state.version != Version::V1 {
        return false;
    }
    if !state.prefix.is_empty()
        && let Ok(mut front) = client.try_clone()
        && front.write_all(&state.prefix).is_err()
    {
        return true;
    }
    let _ = state.io.set_read_timeout(None);
    let _ = state.io.set_write_timeout(None);
    crate::proxy::relay_handoff(client, &state.io);
    true
}

impl ShadowTlsOut {
    pub(crate) fn edge(&self) -> Option<SocketAddr> {
        proxy::resolve_outbound(&self.address, self.port)
    }

    pub(crate) fn can_stream() -> bool {
        true
    }

    #[allow(clippy::too_many_lines)]
    pub(crate) fn dial(self: &Arc<Self>, client: &Connection, _target: &Destination) {
        let Some(edge) = self.edge() else {
            return;
        };
        let Some(raw) = proxy::dial_or_report(&edge) else {
            return;
        };
        let Some(open_raw) = raw.try_clone().ok() else {
            return;
        };
        let mut state = match self.open(open_raw) {
            Ok(state) => state,
            Err(error) => {
                eprintln!("shadowtls outbound: {error}");
                let _ = raw.shutdown(std::net::Shutdown::Both);
                return;
            }
        };
        if self.version == Version::V3 && self.strict && !state.tls13 {
            eprintln!("shadowtls outbound: strict mode needs TLS 1.3");
            let _ = state.io.shutdown(std::net::Shutdown::Both);
            return;
        }
        if handoff_v1(client, &state) {
            return;
        }
        let keys = if state.version == Version::V3 {
            match state.post_keys() {
                Ok(keys) => keys,
                Err(error) => {
                    eprintln!("shadowtls outbound: {error}");
                    return;
                }
            }
        } else {
            PostKeys {
                read: context(""),
                write: context(""),
                ignore: None,
            }
        };
        let Some(raw_read) = state.io.try_clone().ok() else {
            eprintln!("shadowtls outbound: cannot duplicate the tunnel for the reader");
            return;
        };
        let Some(front_read) = client.try_clone().ok() else {
            eprintln!("shadowtls outbound: cannot duplicate the client for the reader");
            return;
        };
        let Some(front_write) = client.try_clone().ok() else {
            eprintln!("shadowtls outbound: cannot duplicate the client for the writer");
            return;
        };
        let Some(raw_write) = state.io.try_clone().ok() else {
            eprintln!("shadowtls outbound: cannot duplicate the tunnel for the writer");
            return;
        };
        let version = state.version;
        let prefix = std::mem::take(&mut state.prefix);
        let read_ignore = keys.ignore;
        let (read_hash, write_hash) = if state.version == Version::V3 {
            (Some(keys.read), Some(keys.write))
        } else {
            (None, None)
        };
        let v2_sum = state.v2_sum;
        let read = std::thread::Builder::new()
            .name("ferrox-shadowtls-read".to_owned())
            .spawn(move || {
                let mut reader = Reader {
                    io: Prefixed {
                        inner: raw_read,
                        prefix,
                        at: 0,
                    },
                    version,
                    read: read_hash,
                    ignore: read_ignore,
                    frame: Vec::new(),
                    init: 0,
                    bulk: BulkRead::default(),
                    at: 0,
                    pending_end: 0,
                    remaining: 0,
                    head: [0u8; 5],
                    head_at: 0,
                    body_at: 0,
                    filling: false,
                };
                let mut out = front_read;
                reader.pump_to(&mut out);
                let _ = out.shutdown(std::net::Shutdown::Write);
            });
        if read.is_err() {
            eprintln!("shadowtls outbound: cannot spawn the reader thread");
            let _ = state.io.shutdown(std::net::Shutdown::Both);
            let _ = client.shutdown(std::net::Shutdown::Both);
            return;
        }
        let write = std::thread::Builder::new()
            .name("ferrox-shadowtls-write".to_owned())
            .spawn(move || {
                let mut input = front_write;
                let mut writer = Writer {
                    io: raw_write,
                    version,
                    write: write_hash,
                    v2_sum,
                    batch: WriteBatch::default(),
                    scratch: Vec::new(),
                };
                pump(&mut input, &mut writer);
                let _ = writer.flush();
                let _ = writer.io.shutdown(std::net::Shutdown::Write);
            });
        if write.is_err() {
            eprintln!("shadowtls outbound: cannot spawn the writer thread");
            let _ = state.io.shutdown(std::net::Shutdown::Both);
            let _ = client.shutdown(std::net::Shutdown::Both);
        }
    }

    /// Establish the tunnel and return the plaintext stream a fused dialerProxy hands the relay,
    /// so the codec runs on the relay's leg instead of behind a loopback pipe and a second stage.
    pub(crate) fn dial_stream(self: &Arc<Self>, _target: &Destination) -> io::Result<Connection> {
        let edge = self
            .edge()
            .ok_or_else(|| io::Error::other("shadowtls: cannot resolve the edge"))?;
        let raw = proxy::dial_or_report(&edge)
            .ok_or_else(|| io::Error::other("shadowtls: the edge dial failed"))?;
        let open_raw = raw
            .try_clone()
            .map_err(|error| io::Error::other(format!("shadowtls: {error}")))?;
        let mut state = self.open(open_raw)?;
        if self.version == Version::V3 && self.strict && !state.tls13 {
            let _ = state.io.shutdown(std::net::Shutdown::Both);
            return Err(io::Error::other(
                "shadowtls outbound: strict mode needs TLS 1.3",
            ));
        }
        if state.version == Version::V1 && state.prefix.is_empty() {
            let _ = state.io.set_read_timeout(None);
            let _ = state.io.set_write_timeout(None);
            return Ok(state.io);
        }
        let keys = if state.version == Version::V3 {
            state.post_keys()?
        } else {
            PostKeys {
                read: context(""),
                write: context(""),
                ignore: None,
            }
        };
        let raw_read = state
            .io
            .try_clone()
            .map_err(|error| io::Error::other(format!("shadowtls: {error}")))?;
        let raw_write = state
            .io
            .try_clone()
            .map_err(|error| io::Error::other(format!("shadowtls: {error}")))?;
        let inner = state
            .io
            .try_clone()
            .map_err(|error| io::Error::other(format!("shadowtls: {error}")))?;
        let version = state.version;
        let prefix = std::mem::take(&mut state.prefix);
        let read_ignore = keys.ignore;
        let (read_hash, write_hash) = if version == Version::V3 {
            (Some(keys.read), Some(keys.write))
        } else {
            (None, None)
        };
        let v2_sum = state.v2_sum;
        let reader = Reader {
            io: Prefixed {
                inner: raw_read,
                prefix,
                at: 0,
            },
            version,
            read: read_hash,
            ignore: read_ignore,
            frame: Vec::new(),
            init: 0,
            bulk: BulkRead::default(),
            at: 0,
            pending_end: 0,
            remaining: 0,
            head: [0u8; 5],
            head_at: 0,
            body_at: 0,
            filling: false,
        };
        let writer = Writer {
            io: raw_write,
            version,
            write: write_hash,
            v2_sum,
            batch: WriteBatch::default(),
            scratch: Vec::new(),
        };
        Ok(Connection::Codec {
            inner: Box::new(inner),
            codec: Arc::new(CodecStream {
                reader: Mutex::new(reader),
                writer: Mutex::new(writer),
            }),
        })
    }

    fn open(&self, raw: Connection) -> io::Result<TlsState> {
        let _ = raw.set_read_timeout(Some(crate::budgets::handshake()));
        let _ = raw.set_write_timeout(Some(crate::budgets::handshake()));
        let tap = Tap::new(raw, self.version, self.password.clone());
        let mut session = ferrox_core::tls::connect(&self.tls, tap)
            .map_err(|error| io::Error::other(format!("shadowtls TLS: {error}")))?;
        if self.version == Version::V2 {
            session.omit_session_tickets();
        }
        if let Some(timeout) = self.handshake_timeout
            && let Some(deadline) = Instant::now().checked_add(timeout)
        {
            session.set_handshake_deadline(deadline);
        }
        session
            .handshake()
            .map_err(|error| io::Error::other(format!("shadowtls TLS: {error}")))?;
        let (tap, leftover) = session
            .into_shaped_io()
            .map_err(|error| io::Error::other(format!("shadowtls TLS: {error}")))?;
        let _ = tap.io.set_read_timeout(None);
        let _ = tap.io.set_write_timeout(None);
        tap.finish(leftover)
    }
}

fn relay_window() -> crate::proxy::RelayBuf {
    crate::proxy::RelayBuf::with_window(crate::proxy::RELAY_BUFFER)
}

fn pump(from: &mut impl Read, to: &mut impl Write) -> usize {
    let mut relay = relay_window();
    let mut moved = 0usize;
    loop {
        let window = relay.as_mut();
        match from.read(window) {
            Ok(0) => break,
            Ok(read) => {
                moved += read;
                if to.write_all(&window[..read]).is_err() {
                    break;
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    let _ = to.flush();
    moved
}

struct ActiveGuard(Arc<AtomicUsize>);

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

pub(crate) fn serve_inbound(
    address: &str,
    inbound: &Json,
    root: &Json,
    path: &str,
    route: Option<&Arc<proxy::RouteShared>>,
    stop: Option<&Arc<proxy::Stop>>,
    detours: Arc<proxy::Detours>,
) -> bool {
    let config = match server_config(inbound, root, path) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("shadowtls inbound in {path}: {error}");
            return false;
        }
    };
    let target = match crate::conn::parse_target(address) {
        Ok(target) => target,
        Err(error) => {
            eprintln!("shadowtls inbound in {path} cannot resolve {address}: {error}");
            return false;
        }
    };
    let listener = match crate::conn::Listener::bind(&target) {
        Ok(listener) => listener,
        Err(error) => {
            eprintln!("shadowtls inbound in {path} cannot listen on {address}: {error}");
            return false;
        }
    };
    let halted = stop.map_or_else(|| Arc::new(AtomicBool::new(false)), |stop| stop.shared());
    let route = route.cloned();
    let config = Arc::new(config);
    let active = Arc::new(AtomicUsize::new(0));
    let setup = proxy::lane_pool::SetupLanes::new(proxy::lane_pool::SETUP_LANES * 2);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            if halted.load(Ordering::SeqCst) {
                break;
            }
            let Ok(client) = stream else {
                continue;
            };
            let _ = client.set_nodelay(true);
            if active.load(Ordering::SeqCst) >= 1024 {
                continue;
            }
            active.fetch_add(1, Ordering::SeqCst);
            let accepted_at = Instant::now();
            let config = Arc::clone(&config);
            let halted = Arc::clone(&halted);
            let route = route.clone();
            let active = Arc::clone(&active);
            let detours = Arc::clone(&detours);
            setup.submit(move || {
                let _guard = ActiveGuard(active);
                let budget = crate::budgets::handshake();
                let waited = accepted_at.elapsed();
                if waited < budget {
                    let _cap = crate::budgets::cap_handshake(budget.saturating_sub(waited));
                    if let Err(error) =
                        handle_client(client, &config, &halted, route.as_ref(), &detours)
                    {
                        eprintln!("shadowtls inbound: {error}");
                    }
                }
            });
        }
    });
    true
}

fn server_config(inbound: &Json, root: &Json, path: &str) -> Result<ServerConfig, String> {
    let settings = inbound.get("settings");
    let field = |name: &str| {
        settings
            .and_then(|node| node.get(name))
            .or_else(|| inbound.get(name))
    };
    let version = Version::parse(field("version"))?;
    let password = field("password")
        .and_then(Json::as_str)
        .filter(|value| !value.is_empty())
        .unwrap_or("")
        .to_owned();
    let mut users = Vec::new();
    if let Some(list) = field("users").and_then(Json::as_arr) {
        for user in list {
            if let Some(password) = user.get("password").and_then(Json::as_str) {
                users.push(ServerUser {
                    password: password.to_owned(),
                });
            }
        }
    }
    if users.is_empty() && !password.is_empty() {
        users.push(ServerUser {
            password: password.clone(),
        });
    }
    let mut password = password;
    if password.is_empty() && version == Version::V2 {
        match users.as_slice() {
            [only] => password.clone_from(&only.password),
            _ => {
                return Err(format!(
                    "{path} v2 names users without a top-level password"
                ));
            }
        }
    }
    if users.is_empty() && version == Version::V3 {
        return Err(format!("{path} names no password or users"));
    }
    let strict = optional_bool(field("strict_mode"), "strict_mode")?;
    let wildcard = WildcardSni::parse(field("wildcard_sni"))?;
    let handshake = handshake_server(field("handshake"));
    if handshake.is_none() && (version != Version::V3 || wildcard == WildcardSni::Off) {
        return Err("shadowtls inbound has no handshake server".to_owned());
    }
    let mut handshake_for_name = Vec::new();
    if let Some(Json::Obj(entries)) = field("handshake_for_server_name") {
        for (name, value) in entries {
            if let Some(server) = handshake_server(Some(value)) {
                handshake_for_name.push((name.clone(), server));
            }
        }
    }
    let detour = field("detour")
        .and_then(Json::as_str)
        .filter(|value| !value.is_empty())
        .map(str::to_owned);
    let detour_target = match detour.as_deref() {
        Some(tag) => Some(
            detour_address(root, tag)
                .ok_or_else(|| format!("{path} detour `{tag}` names no served inbound"))?,
        ),
        None => None,
    };
    if version == Version::V1
        && let Some(tag) = detour.as_deref()
    {
        let proto = root
            .get("inbounds")
            .and_then(Json::as_arr)
            .and_then(|list| {
                list.iter()
                    .find(|inbound| inbound.get("tag").and_then(Json::as_str) == Some(tag))
            })
            .and_then(|inbound| inbound.get("protocol"))
            .and_then(Json::as_str)
            .unwrap_or("");
        if matches!(proto, "socks" | "http" | "mixed" | "dokodemo-door" | "tun") {
            eprintln!(
                "shadowtls v1 inbound in {path}: detour `{tag}` ({proto}) carries no credential check; anyone who completes the camouflage handshake can use it"
            );
        }
    }
    Ok(ServerConfig {
        version,
        password,
        users,
        strict,
        wildcard,
        handshake,
        handshake_for_name,
        detour,
        detour_target,
    })
}

fn handshake_server(node: Option<&Json>) -> Option<HandshakeServer> {
    let node = node?;
    let address = node
        .get("server")
        .or_else(|| node.get("address"))
        .and_then(Json::as_str)
        .filter(|value| !value.is_empty())?
        .to_owned();
    let port = node
        .get("server_port")
        .or_else(|| node.get("port"))
        .and_then(Json::as_port)?;
    let detour = node
        .get("detour")
        .and_then(Json::as_str)
        .filter(|value| !value.is_empty())
        .map(str::to_owned);
    Some(HandshakeServer {
        address,
        port,
        detour,
    })
}

fn detour_address(root: &Json, tag: &str) -> Option<(String, u16)> {
    let inbounds = root.get("inbounds")?.as_arr()?;
    for inbound in inbounds {
        if inbound.get("tag").and_then(Json::as_str) != Some(tag) {
            continue;
        }
        let port = inbound
            .get("port")
            .and_then(Json::as_port)
            .or_else(|| inbound.get("listen_port").and_then(Json::as_port))?;
        let listen = inbound
            .get("listen")
            .and_then(Json::as_str)
            .filter(|value| !value.is_empty())
            .unwrap_or("127.0.0.1");
        return Some((listen.to_owned(), port));
    }
    None
}

fn dial_handshake(
    server: &HandshakeServer,
    address: Option<&str>,
    port: Option<u16>,
    route: Option<&Arc<proxy::RouteShared>>,
) -> io::Result<Connection> {
    let address = address.unwrap_or(&server.address);
    let port = port.unwrap_or(server.port);
    let edge = proxy::resolve_outbound(address, port)
        .ok_or_else(|| io::Error::other(format!("shadowtls cannot resolve {address}")))?;
    if let Some(tag) = server.detour.as_deref() {
        let route =
            route.ok_or_else(|| io::Error::other("shadowtls handshake detour has no route"))?;
        let mut options = crate::sockopt::SocketOptions::default();
        options.set_dialer_proxy(Some(tag));
        options.install_route(route);
        return proxy::dial_through_proxy_stream(edge, tag, &options, None);
    }
    proxy::dial_or_report(&edge)
        .ok_or_else(|| io::Error::other(format!("shadowtls cannot dial {address}")))
}

fn handle_client(
    client: Connection,
    config: &ServerConfig,
    halted: &Arc<AtomicBool>,
    route: Option<&Arc<proxy::RouteShared>>,
    detours: &Arc<proxy::Detours>,
) -> io::Result<()> {
    let _ = client.set_read_timeout(Some(crate::budgets::handshake()));
    let first = read_frame(&mut &client)?;
    let version = config.version;
    let sni = client_hello_sni(&first);
    if version != Version::V3 {
        let sni = sni.ok().flatten();
        let handshake = if version == Version::V2 {
            config
                .handshake_for_name
                .iter()
                .find(|(name, _)| sni.as_deref() == Some(name.as_str()))
                .map_or(config.handshake.as_ref(), |(_, server)| Some(server))
        } else {
            config.handshake.as_ref()
        };
        let handshake = handshake
            .ok_or_else(|| io::Error::other("shadowtls inbound has no handshake server"))?;
        let upstream = dial_handshake(handshake, None, None, route)?;
        write_all(&mut &upstream, &first)?;
        return match version {
            Version::V1 => {
                relay_v1(&client, &upstream, halted)?;
                serve_inner(
                    client,
                    &upstream,
                    config,
                    None,
                    &Authorized::default(),
                    detours,
                )
            }
            Version::V2 => match relay_v2(&client, &upstream, halted, &config.password)? {
                Some(done) => serve_inner(
                    client,
                    &upstream,
                    config,
                    Some(done),
                    &Authorized::default(),
                    detours,
                ),
                None => Ok(()),
            },
            Version::V3 => unreachable!(),
        };
    }
    let sni = sni.map_err(|()| io::Error::other("shadowtls v3: invalid ClientHello"))?;
    let custom = config
        .handshake_for_name
        .iter()
        .find(|(name, _)| sni.as_deref() == Some(name.as_str()))
        .map(|(_, server)| server);
    let empty = HandshakeServer {
        address: String::new(),
        port: 443,
        detour: None,
    };
    let default = config.handshake.as_ref().unwrap_or(&empty);
    let Some(user) = verify_client_hello(&first, &config.users) else {
        let (handshake, wildcard) = if let Some(custom) = custom {
            (custom, None)
        } else if config.wildcard == WildcardSni::All
            && sni.as_deref().is_some_and(|name| {
                name.parse::<IpAddr>().is_err() && !name.eq_ignore_ascii_case("localhost")
            })
        {
            (default, sni.as_deref())
        } else {
            (default, None)
        };
        let port = wildcard.map(|_| 443);
        let mut fallback = dial_handshake(handshake, wildcard, port, route)?;
        fallback.write_all(&first)?;
        relay_raw(&client, &fallback, halted)?;
        return Ok(());
    };
    let wildcard = (custom.is_none() && config.wildcard != WildcardSni::Off)
        .then_some(sni.as_deref())
        .flatten();
    let handshake = custom.unwrap_or(default);
    let upstream = dial_handshake(handshake, wildcard, wildcard.map(|_| 443), route)?;
    write_all(&mut &upstream, &first)?;
    let sh = read_frame(&mut &upstream)?;
    write_all(&mut &client, &sh)?;
    let Some((random, tls13)) = server_hello_info(&sh) else {
        relay_raw_after(&client, &upstream, halted)?;
        return Ok(());
    };
    if config.strict && !tls13 {
        relay_raw_after(&client, &upstream, halted)?;
        return Ok(());
    }
    let (done, authorized) = relay_v3(&client, &upstream, halted, &user.password, random)?;
    serve_inner(client, &upstream, config, Some(done), &authorized, detours)
}

fn copy_until_ccs(
    from: &mut Connection,
    to: &mut Connection,
    halted: &AtomicBool,
    stop: &AtomicBool,
) -> io::Result<()> {
    let mut seen = false;
    let mut frame = Vec::new();
    loop {
        if halted.load(Ordering::SeqCst) || stop.load(Ordering::SeqCst) {
            return Ok(());
        }
        match read_frame_into(from, &mut frame) {
            Ok(()) => {}
            Err(error) if is_timeout(&error) => continue,
            Err(error) => return Err(error),
        }
        to.write_all(&frame)?;
        match frame[0] {
            20 => {
                if seen {
                    return Ok(());
                }
                seen = true;
            }
            22 => {
                if seen {
                    return Ok(());
                }
            }
            other => {
                return Err(io::Error::other(format!(
                    "shadowtls v1: unexpected record type {other}"
                )));
            }
        }
    }
}

fn relay_v1(
    client: &Connection,
    upstream: &Connection,
    halted: &Arc<AtomicBool>,
) -> io::Result<Vec<u8>> {
    let stop = Arc::new(AtomicBool::new(false));
    let mut upstream_read = upstream.try_clone()?;
    let mut client_write = client.try_clone()?;
    let server_stop = Arc::clone(&stop);
    let server_halted = Arc::clone(halted);
    let server = std::thread::Builder::new()
        .name("ferrox-shadowtls-v1-server".to_owned())
        .spawn(move || {
            let result = copy_until_ccs(
                &mut upstream_read,
                &mut client_write,
                &server_halted,
                &server_stop,
            );
            if result.is_err() {
                server_stop.store(true, Ordering::SeqCst);
                let _ = client_write.shutdown(std::net::Shutdown::Both);
            }
            result
        });
    let mut client_read = client.try_clone()?;
    let mut upstream_write = upstream.try_clone()?;
    let result = copy_until_ccs(&mut client_read, &mut upstream_write, halted, &stop);
    if result.is_err() {
        stop.store(true, Ordering::SeqCst);
        let _ = upstream.shutdown(std::net::Shutdown::Both);
    }
    let server = match server {
        Ok(handle) => handle
            .join()
            .map_err(|_| io::Error::other("shadowtls v1: server thread panicked")),
        Err(error) => Err(error),
    };
    result?;
    server??;
    Ok(Vec::new())
}

fn relay_v2(
    client: &Connection,
    upstream: &Connection,
    halted: &AtomicBool,
    password: &str,
) -> io::Result<Option<Vec<u8>>> {
    let stop = Arc::new(AtomicBool::new(false));
    let snapshots = Arc::new(Mutex::new(Snapshots::default()));
    let upstream_thread = spawn_upstream(
        client,
        upstream,
        Arc::clone(&stop),
        Mode::V2 {
            password: password.to_owned(),
            snapshots: Arc::clone(&snapshots),
        },
    )?;
    let mut reader = client.try_clone()?;
    let mut writer = upstream.try_clone()?;
    let mut app = 0usize;
    let mut frame = Vec::new();
    loop {
        if halted.load(Ordering::SeqCst) {
            break;
        }
        if let Err(error) = read_frame_into(&mut reader, &mut frame) {
            stop.store(true, Ordering::SeqCst);
            let _ = upstream.shutdown(std::net::Shutdown::Both);
            return Err(error);
        }
        if frame[0] == 23 {
            if frame.len() >= 5 + V2_TAG {
                let snap = *snapshots.lock().unwrap_or_else(PoisonError::into_inner);
                let head = &frame[5..5 + V2_TAG];
                let matched = match snap.current {
                    Some(sum) if crate::proxy::constant_time_eq(sum.as_slice(), head) => Some(sum),
                    _ => snap
                        .last
                        .filter(|sum| crate::proxy::constant_time_eq(sum.as_slice(), head)),
                };
                if matched.is_some() {
                    finish_upstream(upstream_thread, &stop, upstream);
                    frame.copy_within(5 + V2_TAG.., 0);
                    frame.truncate(frame.len() - 5 - V2_TAG);
                    return Ok(Some(frame));
                }
            }
            app += 1;
        }
        if let Err(error) = writer.write_all(&frame) {
            stop.store(true, Ordering::SeqCst);
            let _ = upstream.shutdown(std::net::Shutdown::Both);
            return Err(error);
        }
        if app > 2 {
            let mut relay = relay_window();
            let mut failure = None;
            loop {
                if halted.load(Ordering::SeqCst) {
                    break;
                }
                let buffer = relay.as_mut();
                match reader.read(buffer) {
                    Ok(0) => break,
                    Ok(read) => {
                        if let Err(error) = writer.write_all(&buffer[..read]) {
                            failure = Some(error);
                            break;
                        }
                    }
                    Err(error) if is_timeout(&error) => {}
                    Err(error) => {
                        failure = Some(error);
                        break;
                    }
                }
            }
            let _ = writer.flush();
            let _ = upstream.shutdown(std::net::Shutdown::Write);
            return failure.map_or(Ok(None), Err);
        }
    }
    stop.store(true, Ordering::SeqCst);
    Ok(None)
}

fn relay_v3(
    client: &Connection,
    upstream: &Connection,
    halted: &AtomicBool,
    password: &str,
    random: [u8; 32],
) -> io::Result<(Vec<u8>, Authorized)> {
    let stop = Arc::new(AtomicBool::new(false));
    let mut write = context(password);
    write.update(&random);
    let upstream_thread = spawn_upstream(
        client,
        upstream,
        Arc::clone(&stop),
        Mode::V3 {
            password: password.to_owned(),
            random,
            hmac: Box::new(write),
        },
    )?;
    let mut reader = client.try_clone()?;
    let mut writer = upstream.try_clone()?;
    let mut frame = Vec::new();
    loop {
        if halted.load(Ordering::SeqCst) {
            break;
        }
        if let Err(error) = read_frame_into(&mut reader, &mut frame) {
            stop.store(true, Ordering::SeqCst);
            let _ = upstream.shutdown(std::net::Shutdown::Both);
            return Err(error);
        }
        if frame[0] == 23 && frame.len() > 9 {
            let mut verify = context(password);
            verify.update(&random);
            verify.update(b"C");
            verify.update(&frame[9..]);
            if crate::proxy::constant_time_eq(&tag(&verify)[..TAG], &frame[5..9]) {
                verify.update(&frame[5..9]);
                finish_upstream(upstream_thread, &stop, upstream);
                frame.copy_within(9.., 0);
                frame.truncate(frame.len() - 9);
                return Ok((
                    frame,
                    Authorized {
                        password: Some(password.to_owned()),
                        server_random: Some(random),
                        read: Some(verify),
                    },
                ));
            }
        }
        if let Err(error) = writer.write_all(&frame) {
            stop.store(true, Ordering::SeqCst);
            let _ = upstream.shutdown(std::net::Shutdown::Both);
            return Err(error);
        }
    }
    stop.store(true, Ordering::SeqCst);
    Err(io::Error::other("shadowtls v3: no authenticated record"))
}

#[derive(Clone, Copy, Default)]
struct Snapshots {
    current: Option<[u8; V2_TAG]>,
    last: Option<[u8; V2_TAG]>,
}

enum Mode {
    V2 {
        password: String,
        snapshots: Arc<Mutex<Snapshots>>,
    },
    V3 {
        password: String,
        random: [u8; 32],
        hmac: Box<Hmac>,
    },
}

fn spawn_upstream(
    client: &Connection,
    upstream: &Connection,
    stop: Arc<AtomicBool>,
    mode: Mode,
) -> io::Result<std::thread::JoinHandle<()>> {
    let mut reader = upstream.try_clone()?;
    let mut writer = client.try_clone()?;
    let handle = std::thread::Builder::new()
        .name("ferrox-shadowtls-handshake".to_owned())
        .spawn(move || {
            if run_upstream(&mut reader, &mut writer, &stop, mode).is_err() {
                stop.store(true, Ordering::SeqCst);
                let _ = writer.shutdown(std::net::Shutdown::Both);
            }
            let _ = writer.flush();
        })?;
    Ok(handle)
}

/// Stop the handshake relay and join it so no cover frame is written after the authenticated chain takes over.
fn finish_upstream(handle: std::thread::JoinHandle<()>, stop: &AtomicBool, upstream: &Connection) {
    stop.store(true, Ordering::SeqCst);
    let _ = upstream.shutdown(std::net::Shutdown::Both);
    let _ = handle.join();
}

fn run_upstream(
    reader: &mut Connection,
    writer: &mut Connection,
    stop: &AtomicBool,
    mode: Mode,
) -> io::Result<()> {
    let mut frame = Vec::new();
    match mode {
        Mode::V2 {
            password,
            snapshots,
        } => {
            let mut hash = context(&password);
            let mut has_content = false;
            let mut current = None;
            let mut last = None;
            loop {
                if stop.load(Ordering::SeqCst) {
                    return Ok(());
                }
                match read_frame_into(reader, &mut frame) {
                    Ok(()) => {}
                    Err(error) if is_timeout(&error) => continue,
                    Err(_) if stop.load(Ordering::SeqCst) => return Ok(()),
                    Err(error) => return Err(error),
                }
                if has_content {
                    last = current;
                }
                hash.update(&frame);
                current = Some({
                    let mut sum = [0u8; V2_TAG];
                    sum.copy_from_slice(&tag(&hash)[..V2_TAG]);
                    sum
                });
                has_content = true;
                {
                    let mut snap = snapshots.lock().unwrap_or_else(PoisonError::into_inner);
                    snap.last = last;
                    snap.current = current;
                }
                if stop.load(Ordering::SeqCst) {
                    return Ok(());
                }
                writer.write_all(&frame)?;
            }
        }
        Mode::V3 {
            password,
            random,
            mut hmac,
        } => {
            let mask = kdf(&password, &random);
            loop {
                if stop.load(Ordering::SeqCst) {
                    return Ok(());
                }
                match read_frame_into_gapped(reader, &mut frame) {
                    Ok(()) => {}
                    Err(error) if is_timeout(&error) => continue,
                    Err(_) if stop.load(Ordering::SeqCst) => return Ok(()),
                    Err(error) => return Err(error),
                }
                if frame[0] == 23 {
                    let body_len = frame.len() - 9;
                    xor(&mut frame[9..], &mask);
                    hmac.update(&frame[9..]);
                    let sum = tag(&hmac);
                    frame[5..9].copy_from_slice(&sum[..TAG]);
                    frame[3..5].copy_from_slice(
                        &u16::try_from(body_len + TAG)
                            .map_err(|_| io::Error::other("shadowtls v3: record too long"))?
                            .to_be_bytes(),
                    );
                    if stop.load(Ordering::SeqCst) {
                        return Ok(());
                    }
                    writer.write_all(&frame)?;
                } else {
                    if stop.load(Ordering::SeqCst) {
                        return Ok(());
                    }
                    writer.write_all(&frame)?;
                }
            }
        }
    }
}

fn relay_raw(client: &Connection, upstream: &Connection, halted: &AtomicBool) -> io::Result<()> {
    let _ = client.set_read_timeout(None);
    let mut upstream_read = upstream.try_clone()?;
    let mut client_write = client.try_clone()?;
    let server = std::thread::Builder::new()
        .name("ferrox-shadowtls-raw-server".to_owned())
        .spawn(move || {
            pump(&mut upstream_read, &mut client_write);
            let _ = client_write.shutdown(std::net::Shutdown::Write);
        });
    let mut client_read = client.try_clone()?;
    let mut upstream_write = upstream.try_clone()?;
    let mut relay = relay_window();
    let mut failure = None;
    loop {
        if halted.load(Ordering::SeqCst) {
            break;
        }
        let buffer = relay.as_mut();
        let read = match client_read.read(buffer) {
            Ok(0) => break,
            Ok(read) => read,
            Err(error) if is_timeout(&error) => continue,
            Err(error) => {
                failure = Some(error);
                break;
            }
        };
        if upstream_write.write_all(&buffer[..read]).is_err() {
            break;
        }
    }
    let _ = upstream_write.flush();
    let _ = upstream_write.shutdown(std::net::Shutdown::Write);
    let _ = upstream.shutdown(std::net::Shutdown::Both);
    if let Ok(handle) = server {
        let _ = handle.join();
    }
    failure.map_or(Ok(()), Err)
}

fn relay_raw_after(
    client: &Connection,
    upstream: &Connection,
    halted: &AtomicBool,
) -> io::Result<()> {
    relay_raw(client, upstream, halted)
}

#[allow(clippy::similar_names, clippy::too_many_lines)]
fn serve_inner(
    client: Connection,
    upstream: &Connection,
    config: &ServerConfig,
    leftover: Option<Vec<u8>>,
    authorized: &Authorized,
    detours: &Arc<proxy::Detours>,
) -> io::Result<()> {
    let Some((host, port)) = config.detour_target.as_ref() else {
        eprintln!(
            "shadowtls inbound {} closes a flow: it names no detour inbound",
            config.detour.as_deref().unwrap_or("<none>")
        );
        let _ = client.shutdown(std::net::Shutdown::Both);
        let _ = upstream.shutdown(std::net::Shutdown::Both);
        return Ok(());
    };
    let _ = client.set_read_timeout(None);
    let target = crate::conn::parse_target(&if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    })?;
    let version = config.version;
    let first = leftover.unwrap_or_default();
    if version == Version::V1 {
        if first.is_empty()
            && let Some(tag) = config.detour.as_deref()
            && detours.has(tag)
        {
            let _ = upstream.shutdown(std::net::Shutdown::Both);
            detours.serve(tag, client);
            return Ok(());
        }
        let Some(detour) = dial_detour(&target, &client, upstream)? else {
            return Ok(());
        };
        if !first.is_empty() {
            let mut sink = detour.try_clone()?;
            sink.write_all(&first)?;
        }
        let _ = upstream.shutdown(std::net::Shutdown::Both);
        crate::proxy::relay_handoff(&client, &detour);
        return Ok(());
    }
    let password = authorized
        .password
        .clone()
        .unwrap_or_else(|| config.password.clone());
    let random = authorized.server_random;
    let (read_hash, write_hash, ignore) = if version == Version::V3 {
        let keys = PostKeys {
            read: authorized.read.clone().unwrap_or_else(|| {
                let mut hash = context(&password);
                hash.update(&random.expect("v3 authenticated"));
                hash.update(b"C");
                hash
            }),
            write: {
                let mut hash = context(&password);
                hash.update(&random.expect("v3 authenticated"));
                hash.update(b"S");
                hash
            },
            ignore: None,
        };
        (Some(keys.read), Some(keys.write), keys.ignore)
    } else {
        (None, None, None)
    };
    let _ = upstream.shutdown(std::net::Shutdown::Both);
    if version != Version::V1
        && let Some(tag) = config.detour.as_deref()
        && detours.has(tag)
    {
        let inner = client;
        let client_read = inner.try_clone()?;
        let client_write = inner.try_clone()?;
        let pending = first.len();
        let reader = Reader {
            io: Prefixed {
                inner: client_read,
                prefix: Vec::new(),
                at: 0,
            },
            version,
            read: read_hash,
            ignore,
            frame: first,
            init: 0,
            bulk: BulkRead::default(),
            at: 0,
            pending_end: pending,
            remaining: 0,
            head: [0u8; 5],
            head_at: 0,
            body_at: 0,
            filling: false,
        };
        let writer = Writer {
            io: client_write,
            version,
            write: write_hash,
            v2_sum: None,
            batch: WriteBatch::default(),
            scratch: Vec::new(),
        };
        let codec = Arc::new(CodecStream {
            reader: Mutex::new(reader),
            writer: Mutex::new(writer),
        });
        let stream = Connection::Codec {
            inner: Box::new(inner),
            codec,
        };
        detours.serve(tag, stream);
        return Ok(());
    }
    let Some(detour) = dial_detour(&target, &client, upstream)? else {
        return Ok(());
    };
    let (Ok(client_read), Ok(client_write)) = (client.try_clone(), client.try_clone()) else {
        eprintln!("shadowtls inbound: cannot duplicate a socket for the inner relay");
        let _ = client.shutdown(std::net::Shutdown::Both);
        let _ = detour.shutdown(std::net::Shutdown::Both);
        return Ok(());
    };
    let reader = Reader {
        io: Prefixed {
            inner: client_read,
            prefix: first,
            at: 0,
        },
        version,
        read: read_hash,
        ignore,
        frame: Vec::new(),
        init: 0,
        bulk: BulkRead::default(),
        at: 0,
        pending_end: 0,
        remaining: 0,
        head: [0u8; 5],
        head_at: 0,
        body_at: 0,
        filling: false,
    };
    let writer = Writer {
        io: client_write,
        version,
        write: write_hash,
        v2_sum: None,
        batch: WriteBatch::default(),
        scratch: Vec::new(),
    };
    let codec = Arc::new(CodecStream {
        reader: Mutex::new(reader),
        writer: Mutex::new(writer),
    });
    let stream = Connection::Codec {
        inner: Box::new(client),
        codec,
    };
    crate::proxy::relay_handoff(&stream, &detour);
    Ok(())
}

fn dial_detour(
    target: &crate::conn::Target,
    client: &Connection,
    upstream: &Connection,
) -> io::Result<Option<Connection>> {
    match target {
        crate::conn::Target::Ip(addr) => {
            crate::conn::dial_tcp(addr, crate::budgets::dial()).map(Some)
        }
        #[cfg(any(unix, windows))]
        crate::conn::Target::Unix(_) => {
            let _ = client.shutdown(std::net::Shutdown::Both);
            let _ = upstream.shutdown(std::net::Shutdown::Both);
            Ok(None)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::net::{Ipv4Addr, TcpListener, TcpStream};

    fn tcp_pair() -> (Connection, Connection) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        (Connection::Tcp(client), Connection::Tcp(server))
    }

    fn client_hello(sni: Option<&str>) -> Vec<u8> {
        let mut body = vec![1, 0, 0, 0, 3, 3];
        body.extend_from_slice(&[0x11; 32]);
        body.push(32);
        body.extend_from_slice(&[0x22; 32]);
        body.extend_from_slice(&[0, 2, 0x13, 0x01, 1, 0]);
        let mut extensions = Vec::new();
        if let Some(name) = sni {
            let mut data = Vec::new();
            data.extend_from_slice(&u16::try_from(name.len() + 3).unwrap().to_be_bytes());
            data.push(0);
            data.extend_from_slice(&u16::try_from(name.len()).unwrap().to_be_bytes());
            data.extend_from_slice(name.as_bytes());
            extensions.extend_from_slice(&[0, 0]);
            extensions.extend_from_slice(&u16::try_from(data.len()).unwrap().to_be_bytes());
            extensions.extend_from_slice(&data);
        }
        body.extend_from_slice(&u16::try_from(extensions.len()).unwrap().to_be_bytes());
        body.extend_from_slice(&extensions);
        let handshake = u32::try_from(body.len() - 4).unwrap().to_be_bytes();
        body[1..4].copy_from_slice(&handshake[1..]);
        let mut frame = vec![22, 3, 3];
        frame.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
        frame.extend_from_slice(&body);
        frame
    }

    #[test]
    fn reads_server_name_indication() {
        let frame = client_hello(Some("example.com"));
        assert_eq!(
            client_hello_sni(&frame).unwrap().as_deref(),
            Some("example.com")
        );
    }

    #[test]
    fn ignores_a_non_handshake_record_for_sni() {
        let mut frame = client_hello(Some("example.com"));
        frame[0] = 23;
        assert!(client_hello_sni(&frame).is_err());
    }

    #[test]
    fn frames_records() {
        let frame = record(23, [3, 3], b"payload");
        let mut cursor = Cursor::new(frame.clone());
        assert_eq!(read_frame(&mut cursor).unwrap(), frame);
    }

    #[test]
    fn v2_prefixes_the_first_client_record() {
        let (client, mut server) = tcp_pair();
        let mut hash = context("secret");
        hash.update(b"server hello");
        let mut sum = [0u8; V2_TAG];
        sum.copy_from_slice(&tag(&hash)[..V2_TAG]);
        let mut writer = Writer {
            io: client,
            version: Version::V2,
            write: None,
            v2_sum: Some(sum),
            batch: WriteBatch::default(),
            scratch: Vec::new(),
        };
        writer.write_all(b"hello").unwrap();
        writer.flush().unwrap();
        let frame = read_frame(&mut server).unwrap();
        assert_eq!(&frame[5..5 + V2_TAG], &sum);
        assert_eq!(&frame[5 + V2_TAG..], b"hello");
    }

    #[test]
    fn v3_wraps_the_whole_server_handshake_body() {
        let password = "secret";
        let random = [9u8; 32];
        let (mut inbound, mut upstream) = tcp_pair();
        let (mut client, mut downstream) = tcp_pair();
        let plain = b"encrypted handshake record".to_vec();
        inbound.write_all(&record(23, [3, 3], &plain)).unwrap();
        drop(inbound);
        let mut hmac = context(password);
        hmac.update(&random);
        let stop = AtomicBool::new(false);
        let _ = run_upstream(
            &mut upstream,
            &mut client,
            &stop,
            Mode::V3 {
                password: password.to_owned(),
                random,
                hmac: Box::new(hmac),
            },
        );
        let frame = read_frame(&mut downstream).unwrap();
        let mask = kdf(password, &random);
        let mut body = plain;
        xor(&mut body, &mask);
        let mut hash = context(password);
        hash.update(&random);
        hash.update(&body);
        assert_eq!(&frame[5..9], &tag(&hash)[..TAG]);
        assert_eq!(&frame[9..], body.as_slice());
    }

    #[test]
    fn v3_round_trips_framed_payloads() {
        let password = "secret";
        let random = [7u8; 32];
        let mut write = context(password);
        write.update(&random);
        write.update(b"S");
        let (client, server) = tcp_pair();
        let mut writer = Writer {
            io: client,
            version: Version::V3,
            write: Some(write),
            v2_sum: None,
            batch: WriteBatch::default(),
            scratch: Vec::new(),
        };
        writer.write_all(b"world").unwrap();
        writer.flush().unwrap();
        let mut read = context(password);
        read.update(&random);
        read.update(b"S");
        let mut reader = Reader {
            io: Prefixed {
                inner: server,
                prefix: Vec::new(),
                at: 0,
            },
            version: Version::V3,
            read: Some(read),
            ignore: None,
            frame: Vec::new(),
            init: 0,
            bulk: BulkRead::default(),
            at: 0,
            pending_end: 0,
            remaining: 0,
            head: [0u8; 5],
            head_at: 0,
            body_at: 0,
            filling: false,
        };
        let mut got = [0u8; 5];
        reader.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"world");
    }

    #[test]
    fn v3_chains_multiple_application_records() {
        let password = "secret";
        let random = [7u8; 32];
        let mut write = context(password);
        write.update(&random);
        write.update(b"S");
        let (client, server) = tcp_pair();
        let mut writer = Writer {
            io: client,
            version: Version::V3,
            write: Some(write),
            v2_sum: None,
            batch: WriteBatch::default(),
            scratch: Vec::new(),
        };
        writer.write_all(b"first").unwrap();
        writer.flush().unwrap();
        writer.write_all(b"second").unwrap();
        writer.flush().unwrap();
        let mut read = context(password);
        read.update(&random);
        read.update(b"S");
        let mut reader = Reader {
            io: Prefixed {
                inner: server,
                prefix: Vec::new(),
                at: 0,
            },
            version: Version::V3,
            read: Some(read),
            ignore: None,
            frame: Vec::new(),
            init: 0,
            bulk: BulkRead::default(),
            at: 0,
            pending_end: 0,
            remaining: 0,
            head: [0u8; 5],
            head_at: 0,
            body_at: 0,
            filling: false,
        };
        let mut got = [0u8; 5];
        reader.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"first");
        let mut got = [0u8; 6];
        reader.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"second");
    }

    #[test]
    fn v2_reads_the_payload_straight_into_the_caller() {
        let (mut source, server) = tcp_pair();
        source
            .write_all(&record(23, [3, 3], b"hello world"))
            .unwrap();
        source.flush().unwrap();
        drop(source);
        let mut reader = Reader {
            io: Prefixed {
                inner: server,
                prefix: Vec::new(),
                at: 0,
            },
            version: Version::V2,
            read: None,
            ignore: None,
            frame: Vec::new(),
            init: 0,
            bulk: BulkRead::default(),
            at: 0,
            pending_end: 0,
            remaining: 0,
            head: [0u8; 5],
            head_at: 0,
            body_at: 0,
            filling: false,
        };
        let mut first = [0u8; 5];
        reader.read_exact(&mut first).unwrap();
        assert_eq!(&first, b"hello");
        assert_eq!(
            reader.frame.capacity(),
            0,
            "a v2 payload never enters the frame buffer"
        );
        let mut rest = [0u8; 6];
        reader.read_exact(&mut rest).unwrap();
        assert_eq!(&rest, b" world");
    }

    #[test]
    fn a_v2_codec_can_use_a_lane() {
        let (_client, server) = tcp_pair();
        let codec = v2_codec_for_test(server).expect("a fused v2 codec");
        assert!(
            codec.codec().expect("the v2 codec").can_lane(),
            "a v2 codec stays on the blocking pair-thread copy"
        );
    }

    #[test]
    #[cfg(any(unix, windows))]
    fn a_v2_lane_step_reads_several_records_and_relays_them() {
        let chunks: [&[u8]; 3] = [b"one", b"two", b"three"];
        let mut wire = Vec::new();
        for chunk in chunks {
            wire.extend_from_slice(&record(23, [3, 3], chunk));
        }
        let (mut source, server) = tcp_pair();
        source.write_all(&wire).unwrap();
        source.flush().unwrap();
        let (mut out, mut peer) = tcp_pair();
        let mut reader = Reader {
            io: Prefixed {
                inner: server,
                prefix: Vec::new(),
                at: 0,
            },
            version: Version::V2,
            read: None,
            ignore: None,
            frame: Vec::new(),
            init: 0,
            bulk: BulkRead::default(),
            at: 0,
            pending_end: 0,
            remaining: 0,
            head: [0u8; 5],
            head_at: 0,
            body_at: 0,
            filling: false,
        };
        let mut outcome = reader.pump_step(&mut out);
        for _ in 0..8 {
            if !matches!(outcome, crate::proxy::lane_pool::Next::Retry) {
                break;
            }
            outcome = reader.pump_step(&mut out);
        }
        assert!(
            matches!(outcome, crate::proxy::lane_pool::Next::More),
            "a v2 lane step did not offer every complete record"
        );
        assert_eq!(
            reader.bulk.raw.len(),
            4 * (MAX_PLAIN + 5 + V2_TAG),
            "the v2 lane did not read ahead into one buffer"
        );
        drop(out);
        let mut got = [0u8; 11];
        peer.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"onetwothree");
    }

    #[test]
    #[cfg(any(unix, windows))]
    fn a_v2_lane_step_resumes_a_peeked_record_without_losing_payload() {
        let payload: Vec<u8> = (0..(MAX_PLAIN + 1234))
            .map(|index| u8::try_from(index % 251).unwrap())
            .collect();
        let wire = record(23, [3, 3], &payload);
        let (mut source, server) = tcp_pair();
        source.write_all(&wire).unwrap();
        source.flush().unwrap();
        source.shutdown(std::net::Shutdown::Write).unwrap();
        let (mut out, mut peer) = tcp_pair();
        let mut reader = Reader {
            io: Prefixed {
                inner: server,
                prefix: Vec::new(),
                at: 0,
            },
            version: Version::V2,
            read: None,
            ignore: None,
            frame: Vec::new(),
            init: 0,
            bulk: BulkRead::default(),
            at: 0,
            pending_end: 0,
            remaining: 0,
            head: [0u8; 5],
            head_at: 0,
            body_at: 0,
            filling: false,
        };
        let mut peeked = [0u8; 32];
        assert!(reader.peek(&mut peeked).unwrap() > 0);
        assert_eq!(reader.remaining, payload.len());
        let mut outcome = crate::proxy::lane_pool::Next::More;
        let mut steps = 0;
        while matches!(
            outcome,
            crate::proxy::lane_pool::Next::More | crate::proxy::lane_pool::Next::Retry
        ) {
            outcome = reader.pump_step(&mut out);
            steps += 1;
            assert!(steps < 32, "a peeked v2 record never finished");
        }
        assert!(
            matches!(outcome, crate::proxy::lane_pool::Next::Done),
            "a peeked v2 record did not end on EOF"
        );
        let mut got = vec![0u8; payload.len()];
        peer.read_exact(&mut got).unwrap();
        assert_eq!(got, payload);
    }

    #[test]
    fn v3_reader_serves_a_record_larger_than_the_caller_buffer() {
        let password = "secret";
        let random = [7u8; 32];
        let mut write = context(password);
        write.update(&random);
        write.update(b"S");
        let (client, server) = tcp_pair();
        let mut writer = Writer {
            io: client,
            version: Version::V3,
            write: Some(write),
            v2_sum: None,
            batch: WriteBatch::default(),
            scratch: Vec::new(),
        };
        writer
            .write_all(b"a payload split across two reads")
            .unwrap();
        writer.flush().unwrap();
        drop(writer);
        let mut read = context(password);
        read.update(&random);
        read.update(b"S");
        let mut reader = Reader {
            io: Prefixed {
                inner: server,
                prefix: Vec::new(),
                at: 0,
            },
            version: Version::V3,
            read: Some(read),
            ignore: None,
            frame: Vec::new(),
            init: 0,
            bulk: BulkRead::default(),
            at: 0,
            pending_end: 0,
            remaining: 0,
            head: [0u8; 5],
            head_at: 0,
            body_at: 0,
            filling: false,
        };
        let mut got = [0u8; 8];
        reader.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"a payloa");
        let mut rest = vec![0u8; b"d split across two reads".len()];
        reader.read_exact(&mut rest).unwrap();
        assert_eq!(rest, b"d split across two reads");
    }

    #[derive(Default)]
    struct CapturingSink {
        pointer: usize,
        bytes: Vec<u8>,
    }

    impl Write for CapturingSink {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if !buf.is_empty() {
                self.pointer = buf.as_ptr() as usize;
            }
            self.bytes.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn v3_pump_writes_the_payload_from_the_frame_without_copying_it() {
        let password = "secret";
        let random = [7u8; 32];
        let payload = b"straight from the frame";
        let mut write = context(password);
        write.update(&random);
        write.update(b"S");
        let (client, server) = tcp_pair();
        let mut writer = Writer {
            io: client,
            version: Version::V3,
            write: Some(write),
            v2_sum: None,
            batch: WriteBatch::default(),
            scratch: Vec::new(),
        };
        writer.write_all(payload).unwrap();
        writer.flush().unwrap();
        drop(writer);
        let mut read = context(password);
        read.update(&random);
        read.update(b"S");
        let mut reader = Reader {
            io: Prefixed {
                inner: server,
                prefix: Vec::new(),
                at: 0,
            },
            version: Version::V3,
            read: Some(read),
            ignore: None,
            frame: Vec::new(),
            init: 0,
            bulk: BulkRead::default(),
            at: 0,
            pending_end: 0,
            remaining: 0,
            head: [0u8; 5],
            head_at: 0,
            body_at: 0,
            filling: false,
        };
        let mut sink = CapturingSink::default();
        let moved = reader.pump_to(&mut sink);
        assert_eq!(
            moved,
            payload.len(),
            "the meter is charged the payload moved"
        );
        assert_eq!(sink.bytes, payload);
        assert_eq!(
            sink.pointer,
            reader.frame.as_ptr() as usize + 9,
            "the payload is written from the frame buffer, not a second copy"
        );
        assert_eq!(reader.frame.len(), 9 + payload.len());
    }

    #[test]
    #[cfg(any(unix, windows))]
    fn a_lane_step_reads_several_records_into_one_buffer_and_relays_them() {
        let password = "secret";
        let random = [7u8; 32];
        let chunks: [&[u8]; 3] = [b"one", b"two", b"three"];
        let mut hmac = context(password);
        hmac.update(&random);
        hmac.update(b"S");
        let mut wire = Vec::new();
        for chunk in chunks {
            hmac.update(chunk);
            let sum = tag(&hmac);
            wire.extend_from_slice(&[23, 3, 3, 0, 0]);
            let len = u16::try_from(TAG + chunk.len()).unwrap().to_be_bytes();
            let end = wire.len();
            wire[end - 2..].copy_from_slice(&len);
            wire.extend_from_slice(&sum[..TAG]);
            wire.extend_from_slice(chunk);
            hmac.update(&sum[..TAG]);
        }
        let (mut source, server) = tcp_pair();
        source.write_all(&wire).unwrap();
        source.flush().unwrap();
        let mut read = context(password);
        read.update(&random);
        read.update(b"S");
        let (mut out, peer) = tcp_pair();
        let mut reader = Reader {
            io: Prefixed {
                inner: server,
                prefix: Vec::new(),
                at: 0,
            },
            version: Version::V3,
            read: Some(read),
            ignore: None,
            frame: Vec::new(),
            init: 0,
            bulk: BulkRead::default(),
            at: 0,
            pending_end: 0,
            remaining: 0,
            head: [0u8; 5],
            head_at: 0,
            body_at: 0,
            filling: false,
        };
        assert!(matches!(
            reader.pump_step(&mut out),
            crate::proxy::lane_pool::Next::More
        ));
        assert_eq!(
            reader.bulk.raw.len(),
            4 * (MAX_PLAIN + 5 + TAG),
            "the lane read ahead into one buffer"
        );
        assert_eq!(reader.bulk.at, reader.bulk.end);
        drop(out);
        let mut got = vec![0u8; 11];
        let mut peer = peer;
        peer.read_exact(&mut got).unwrap();
        assert_eq!(got.as_slice(), b"onetwothree");
    }

    #[test]
    #[cfg(any(unix, windows))]
    fn an_idle_lane_step_keeps_the_read_buffer_unallocated() {
        let (source, server) = tcp_pair();
        let mut read = context("secret");
        read.update(&[7u8; 32]);
        read.update(b"S");
        let (mut out, _peer) = tcp_pair();
        let mut reader = Reader {
            io: Prefixed {
                inner: server,
                prefix: Vec::new(),
                at: 0,
            },
            version: Version::V3,
            read: Some(read),
            ignore: None,
            frame: Vec::new(),
            init: 0,
            bulk: BulkRead::default(),
            at: 0,
            pending_end: 0,
            remaining: 0,
            head: [0u8; 5],
            head_at: 0,
            body_at: 0,
            filling: false,
        };
        assert!(matches!(
            reader.pump_step(&mut out),
            crate::proxy::lane_pool::Next::Idle
        ));
        assert_eq!(reader.bulk.raw.capacity(), 0);
        drop(source);
    }

    #[test]
    #[cfg(any(unix, windows))]
    fn a_lane_step_flushes_payloads_before_a_terminal_record() {
        let password = "secret";
        let random = [7u8; 32];
        let chunk = b"before";
        let mut hmac = context(password);
        hmac.update(&random);
        hmac.update(b"S");
        hmac.update(chunk);
        let sum = tag(&hmac);
        let mut wire = Vec::new();
        wire.extend_from_slice(&[23, 3, 3, 0, 0]);
        let len = u16::try_from(TAG + chunk.len()).unwrap().to_be_bytes();
        let end = wire.len();
        wire[end - 2..].copy_from_slice(&len);
        wire.extend_from_slice(&sum[..TAG]);
        wire.extend_from_slice(chunk);
        wire.extend_from_slice(&record(21, [3, 3], &[1, 0]));
        let (mut source, server) = tcp_pair();
        source.write_all(&wire).unwrap();
        source.flush().unwrap();
        let (mut out, peer) = tcp_pair();
        let mut read = context(password);
        read.update(&random);
        read.update(b"S");
        let mut reader = Reader {
            io: Prefixed {
                inner: server,
                prefix: Vec::new(),
                at: 0,
            },
            version: Version::V3,
            read: Some(read),
            ignore: None,
            frame: Vec::new(),
            init: 0,
            bulk: BulkRead::default(),
            at: 0,
            pending_end: 0,
            remaining: 0,
            head: [0; 5],
            head_at: 0,
            body_at: 0,
            filling: false,
        };
        assert!(matches!(
            reader.pump_step(&mut out),
            crate::proxy::lane_pool::Next::Done
        ));
        assert_eq!(reader.bulk.span_used, 0);
        assert_eq!(reader.bulk.terminal, 0);
        drop(out);
        let mut got = vec![0u8; chunk.len()];
        let mut peer = peer;
        peer.read_exact(&mut got).unwrap();
        assert_eq!(got.as_slice(), chunk);
    }

    #[test]
    fn a_partial_read_keeps_the_frame_instead_of_copying_it() {
        let password = "secret";
        let random = [7u8; 32];
        let payload = b"a payload split across two reads";
        let mut write = context(password);
        write.update(&random);
        write.update(b"S");
        let (client, server) = tcp_pair();
        let mut writer = Writer {
            io: client,
            version: Version::V3,
            write: Some(write),
            v2_sum: None,
            batch: WriteBatch::default(),
            scratch: Vec::new(),
        };
        writer.write_all(payload).unwrap();
        writer.flush().unwrap();
        let mut read = context(password);
        read.update(&random);
        read.update(b"S");
        let mut reader = Reader {
            io: Prefixed {
                inner: server,
                prefix: Vec::new(),
                at: 0,
            },
            version: Version::V3,
            read: Some(read),
            ignore: None,
            frame: Vec::with_capacity(9 + payload.len() + TAG),
            init: 0,
            bulk: BulkRead::default(),
            at: 0,
            pending_end: 0,
            remaining: 0,
            head: [0u8; 5],
            head_at: 0,
            body_at: 0,
            filling: false,
        };
        let capacity = reader.frame.capacity();
        let pointer = reader.frame.as_ptr();
        let mut first = [0u8; 8];
        let (read, counts) = ferrox_core::alloc_count::measure(|| reader.read(&mut first).unwrap());
        assert_eq!(read, first.len());
        assert_eq!(counts.allocs, 0, "a partial record copies its remainder");
        assert_eq!(&first, b"a payloa");
        assert_eq!(reader.frame.capacity(), capacity);
        assert_eq!(reader.frame.as_ptr(), pointer);
        assert_eq!(reader.pending_end, reader.frame.len());
        let mut rest = vec![0u8; payload.len() - first.len()];
        reader.read_exact(&mut rest).unwrap();
        assert_eq!(rest, b"d split across two reads");
    }

    #[test]
    fn accepts_an_empty_wildcard_sni_as_off() {
        let wildcard = crate::json::parse(r#""""#).unwrap();
        assert_eq!(
            WildcardSni::parse(Some(&wildcard)).unwrap(),
            WildcardSni::Off
        );
    }

    #[test]
    fn v1_accepts_empty_credentials_and_forces_tls12() {
        let root = crate::json::parse(
            r#"{
                "inbounds": [{
                    "type": "shadowtls",
                    "tag": "st",
                    "listen": "127.0.0.1",
                    "port": 8443,
                    "settings": {
                        "version": 1,
                        "handshake": {"server": "edge.example", "server_port": 443}
                    }
                }]
            }"#,
        )
        .unwrap();
        let inbound = &root.get("inbounds").unwrap().as_arr().unwrap()[0];
        let config = server_config(inbound, &root, "st").unwrap();
        assert_eq!(config.version, Version::V1);
        assert_eq!(config.password, "");
        assert!(config.users.is_empty());
        let outbound =
            crate::json::parse(r#"{"tls": {"enabled": true, "insecure": true}}"#).unwrap();
        let tls = tls_config(&outbound, "edge.example", "", Version::V1).unwrap();
        assert_eq!(tls.min_version, Some(0x0303));
        assert_eq!(tls.max_version, Some(0x0303));
        assert!(tls.session_id_hmac.is_none());
    }

    #[test]
    fn v3_sets_session_id_hmac_without_v1_versions() {
        let outbound =
            crate::json::parse(r#"{"tls": {"enabled": true, "insecure": true}}"#).unwrap();
        let tls = tls_config(&outbound, "edge.example", "secret", Version::V3).unwrap();
        assert_eq!(tls.min_version, Some(0x0304));
        assert_eq!(tls.max_version, None);
        assert_eq!(tls.session_id_hmac.as_deref(), Some(&b"secret"[..]));
    }

    #[test]
    fn v3_non_tls13_server_hello_alone_does_not_authenticate_the_tap() {
        let (tap_side, _peer) = tcp_pair();
        let mut tap = Tap::new(tap_side, Version::V3, "secret".to_owned());
        let mut body = vec![2, 0, 0, 0, 3, 3];
        body.extend_from_slice(&[0x11; 32]);
        body.push(0);
        body.extend_from_slice(&[0x13, 0x01, 0, 0, 0]);
        let length = u32::try_from(body.len() - 4).unwrap().to_be_bytes();
        body[1..4].copy_from_slice(&length[1..]);
        let mut frame = vec![22, 3, 3];
        frame.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
        frame.extend_from_slice(&body);
        tap.process(frame).unwrap();
        assert!(!tap.authorized);
    }

    #[test]
    fn v3_short_application_data_revokes_authorization() {
        let (tap_side, _peer) = tcp_pair();
        let mut tap = Tap::new(tap_side, Version::V3, "secret".to_owned());
        tap.authorized = true;
        tap.random = Some([3u8; 32]);
        tap.read_hmac = Some(context("secret"));
        tap.mask = Some([4u8; 32]);
        tap.process(record(23, [3, 3], b"abc")).unwrap();
        assert!(!tap.authorized);
    }

    #[test]
    fn v3_handshake_chain_carries_payloads_without_their_tags() {
        let (tap_side, _peer) = tcp_pair();
        let mut tap = Tap::new(tap_side, Version::V3, "secret".to_owned());
        let random = [3u8; 32];
        let mask = kdf("secret", &random);
        tap.authorized = true;
        tap.random = Some(random);
        tap.mask = Some(mask);
        let mut chain = context("secret");
        tap.read_hmac = Some(chain.clone());
        for payload in [&b"one"[..], &b"two"[..]] {
            let mut cipher = payload.to_vec();
            xor(&mut cipher, &mask);
            chain.update(&cipher);
            let sum = tag(&chain);
            let mut body = sum[..TAG].to_vec();
            body.extend_from_slice(&cipher);
            let mut frame = vec![23, 3, 3];
            frame.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
            frame.extend_from_slice(&body);
            tap.process(frame).unwrap();
        }
        assert!(tap.authorized);
    }

    #[test]
    fn v3_application_data_without_a_record_key_revokes_authorization() {
        let (tap_side, _peer) = tcp_pair();
        let mut tap = Tap::new(tap_side, Version::V3, "secret".to_owned());
        tap.authorized = true;
        tap.process(record(23, [3, 3], b"a record without a tag"))
            .unwrap();
        assert!(!tap.authorized);
    }

    #[test]
    fn v3_reader_skips_an_empty_application_record() {
        let (mut writer, reader_side) = tcp_pair();
        let mut hash = context("secret");
        let empty = tag(&hash);
        writer
            .write_all(&record(23, [3, 3], &empty[..TAG]))
            .unwrap();
        hash.update(&empty[..TAG]);
        let mut check = hash.clone();
        check.update(b"x");
        let sum = tag(&check);
        let mut payload = sum[..TAG].to_vec();
        payload.extend_from_slice(b"x");
        writer.write_all(&record(23, [3, 3], &payload)).unwrap();
        drop(writer);
        let mut reader = Reader {
            io: Prefixed {
                inner: reader_side,
                prefix: Vec::new(),
                at: 0,
            },
            version: Version::V3,
            read: Some(context("secret")),
            ignore: None,
            frame: Vec::new(),
            init: 0,
            bulk: BulkRead::default(),
            at: 0,
            pending_end: 0,
            remaining: 0,
            head: [0u8; 5],
            head_at: 0,
            body_at: 0,
            filling: false,
        };
        let mut got = [0u8; 1];
        reader.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"x");
    }

    #[test]
    fn rejects_a_version_or_wildcard_of_the_wrong_type() {
        let version = crate::json::parse(r#""3""#).unwrap();
        assert!(Version::parse(Some(&version)).is_err());
        let wildcard = crate::json::parse("3").unwrap();
        assert!(WildcardSni::parse(Some(&wildcard)).is_err());
    }

    #[test]
    fn v3_accepts_an_empty_user_password() {
        let root = crate::json::parse(
            r#"{
                "inbounds": [{
                    "type": "shadowtls",
                    "tag": "st",
                    "listen": "127.0.0.1",
                    "port": 8443,
                    "settings": {
                        "version": 3,
                        "users": [{"password": ""}],
                        "handshake": {"server": "edge.example", "server_port": 443}
                    }
                }]
            }"#,
        )
        .unwrap();
        let inbound = &root.get("inbounds").unwrap().as_arr().unwrap()[0];
        let config = server_config(inbound, &root, "st").unwrap();
        assert_eq!(config.users.len(), 1);
        assert_eq!(config.users[0].password, "");
    }

    #[test]
    fn parses_config_and_resolves_detour() {
        let root = crate::json::parse(
            r#"{
                "inbounds": [
                    {
                        "type": "shadowtls",
                        "tag": "st",
                        "listen": "127.0.0.1",
                        "port": 8443,
                        "settings": {
                            "version": 3,
                            "users": [{"password": "secret"}],
                            "wildcard_sni": "all",
                            "strict_mode": true,
                            "detour": "inner",
                            "handshake": {"server": "edge.example", "server_port": 443}
                        }
                    },
                    {"type": "socks", "tag": "inner", "listen": "127.0.0.1", "port": 1080}
                ]
            }"#,
        )
        .unwrap();
        let inbound = &root.get("inbounds").unwrap().as_arr().unwrap()[0];
        let config = server_config(inbound, &root, "st").unwrap();
        assert_eq!(config.version, Version::V3);
        assert_eq!(config.users.len(), 1);
        assert_eq!(config.wildcard, WildcardSni::All);
        assert!(config.strict);
        assert_eq!(
            config.detour_target.as_ref(),
            Some(&("127.0.0.1".to_owned(), 1080))
        );
    }

    #[test]
    fn a_full_record_write_does_not_stage_the_payload() {
        let (client, _server) = tcp_pair();
        let payload = vec![0x5a; MAX_PLAIN];
        let mut writer = Writer {
            io: client,
            version: Version::V2,
            write: None,
            v2_sum: None,
            batch: WriteBatch::default(),
            scratch: Vec::new(),
        };
        let ((), counts) =
            ferrox_core::alloc_count::measure(|| writer.write_all(&payload).unwrap());
        assert_eq!(counts.allocs, 0, "a full record copies the payload");
        assert!(!writer.batch.pending());
    }

    #[test]
    fn a_write_past_the_record_limit_keeps_its_tail_record() {
        let (client, mut server) = tcp_pair();
        let mut writer = Writer {
            io: client,
            version: Version::V2,
            write: None,
            v2_sum: None,
            batch: WriteBatch::default(),
            scratch: Vec::new(),
        };
        writer.write_all(&vec![0x5a; MAX_PLAIN + 1]).unwrap();
        let first = read_frame(&mut server).unwrap();
        assert_eq!(first.len() - 5, MAX_PLAIN);
        let second = read_frame(&mut server).unwrap();
        assert_eq!(second.len() - 5, 1);
    }

    #[test]
    fn a_batched_v2_write_spends_its_digest_once() {
        let (client, mut server) = tcp_pair();
        let mut writer = Writer {
            io: client,
            version: Version::V2,
            write: None,
            v2_sum: Some([0xa5; V2_TAG]),
            batch: WriteBatch::default(),
            scratch: Vec::new(),
        };
        writer.write_all(&vec![0x3c; MAX_PLAIN + 9]).unwrap();
        writer.flush().unwrap();
        drop(writer);
        let first = read_frame(&mut server).unwrap();
        assert_eq!(first.len() - 5, V2_TAG + MAX_PLAIN);
        assert_eq!(&first[5..5 + V2_TAG], &[0xa5; V2_TAG]);
        assert!(first[5 + V2_TAG..].iter().all(|&byte| byte == 0x3c));
        let second = read_frame(&mut server).unwrap();
        assert_eq!(second.len() - 5, 9);
        assert!(second[5..].iter().all(|&byte| byte == 0x3c));
    }

    #[test]
    fn a_partial_batch_write_resumes_every_prepared_record() {
        let payload = vec![0x5au8; MAX_PLAIN * 2 + 7];
        let mut batch = WriteBatch::default();
        let mut write = Some(context("secret"));
        let mut sum: Option<[u8; V2_TAG]> = None;
        batch
            .prepare(Version::V3, &mut write, &mut sum, &payload)
            .unwrap();
        assert_eq!(batch.count, 3);
        let wire: usize = (0..batch.count)
            .map(|i| usize::from(batch.lens[i]) + batch.bodies[i])
            .sum();
        assert_eq!(wire, payload.len() + batch.count * (5 + TAG));
        assert_eq!(batch.advance(3), 0, "a torn header commits no body byte");
        assert!(batch.pending());
        assert_eq!(batch.head_at, 3);
        let moved = batch.advance((5 + TAG - 3) + MAX_PLAIN + 2);
        assert_eq!(moved, MAX_PLAIN);
        assert_eq!(batch.at, 1);
        assert_eq!(batch.head_at, 2);
        let moved = batch.advance(wire - 3 - ((5 + TAG - 3) + MAX_PLAIN + 2));
        assert_eq!(moved, payload.len() - MAX_PLAIN);
        assert!(!batch.pending());
        assert_eq!(batch.at, 0);
        assert_eq!(batch.head_at, 0);
    }

    #[test]
    fn a_batched_v3_write_keeps_the_record_chain_intact() {
        let password = "secret";
        let random = [7u8; 32];
        let payload: Vec<u8> = (0..(MAX_PLAIN * 3 + 17))
            .map(|i| u8::try_from(i % 251).unwrap())
            .collect();
        let mut write = context(password);
        write.update(&random);
        write.update(b"S");
        let (client, server) = tcp_pair();
        let mut writer = Writer {
            io: client,
            version: Version::V3,
            write: Some(write),
            v2_sum: None,
            batch: WriteBatch::default(),
            scratch: Vec::new(),
        };
        writer.write_all(&payload).unwrap();
        writer.flush().unwrap();
        drop(writer);
        let mut read = context(password);
        read.update(&random);
        read.update(b"S");
        let mut reader = Reader {
            io: Prefixed {
                inner: server,
                prefix: Vec::new(),
                at: 0,
            },
            version: Version::V3,
            read: Some(read),
            ignore: None,
            frame: Vec::new(),
            init: 0,
            bulk: BulkRead::default(),
            at: 0,
            pending_end: 0,
            remaining: 0,
            head: [0u8; 5],
            head_at: 0,
            body_at: 0,
            filling: false,
        };
        let mut got = vec![0u8; payload.len()];
        reader.read_exact(&mut got).unwrap();
        assert_eq!(got, payload);
        assert!(
            reader.bulk.raw.is_empty(),
            "the frame reader path is untouched"
        );
    }

    #[test]
    fn read_frame_into_reuses_the_frame_buffer() {
        let first = record(23, [3, 3], b"one");
        let second = record(23, [3, 3], b"two");
        let mut bytes = first.clone();
        bytes.extend_from_slice(&second);
        let mut cursor = Cursor::new(bytes);
        let mut frame = Vec::new();
        read_frame_into(&mut cursor, &mut frame).unwrap();
        let capacity = frame.capacity();
        let pointer = frame.as_ptr();
        assert_eq!(frame, first);
        read_frame_into(&mut cursor, &mut frame).unwrap();
        assert_eq!(frame, second);
        assert_eq!(frame.capacity(), capacity);
        assert_eq!(frame.as_ptr(), pointer);
    }

    #[test]
    fn sing_box_tls_reads_the_whole_tls_object() {
        let cert_pin = ferrox_core::b64::encode(&[5u8; 32]);
        let spki_pin = ferrox_core::b64::encode(&[7u8; 32]);
        let root = crate::json::parse(&format!(
            r#"{{
                "outbounds": [{{
                    "type": "shadowtls",
                    "tag": "st",
                    "server": "edge.example",
                    "server_port": 443,
                    "version": 2,
                    "password": "secret",
                    "tls": {{
                        "enabled": true,
                        "server_name": "cover.example",
                        "alpn": ["h2", "http/1.1"],
                        "min_version": "1.2",
                        "max_version": "1.3",
                        "utls": {{"enabled": true, "fingerprint": "firefox"}},
                        "certificate_sha256": ["{cert_pin}"],
                        "certificate_public_key_sha256": ["{spki_pin}"],
                        "disable_sni": true,
                        "kernel_tx": true,
                        "kernel_rx": true,
                        "fragment": true,
                        "record_fragment": true,
                        "fragment_fallback_delay": "10ms"
                    }}
                }}]
            }}"#
        ))
        .unwrap();
        let outbound = &root.get("outbounds").unwrap().as_arr().unwrap()[0];
        let tls = tls_config(outbound, "edge.example", "secret", Version::V2).unwrap();
        assert_eq!(tls.server_name, "cover.example");
        assert_eq!(
            tls.alpn.as_ref(),
            [b"h2".to_vec(), b"http/1.1".to_vec()].as_slice()
        );
        assert_eq!(tls.min_version, Some(0x0303));
        assert_eq!(tls.max_version, Some(0x0304));
        assert_eq!(
            tls.fingerprint
                .and_then(ferrox_core::tls::Fingerprint::name),
            Some("firefox")
        );
        assert!(tls.omit_sni);
        assert!(tls.insecure);
        assert!(tls.kernel_tx);
        assert!(tls.kernel_rx);
        assert!(tls.fragment.is_some());
        assert_eq!(tls.cert_pins.as_ref(), &[[5u8; 32]][..]);
        assert_eq!(tls.spki_pins.len(), 1);
    }

    #[test]
    fn sing_box_tls_refuses_pins_with_roots() {
        let cert_pin = ferrox_core::b64::encode(&[5u8; 32]);
        let root = crate::json::parse(&format!(
            r#"{{
                "outbounds": [{{
                    "type": "shadowtls",
                    "server": "edge.example",
                    "server_port": 443,
                    "version": 2,
                    "password": "secret",
                    "tls": {{
                        "enabled": true,
                        "certificate": ["CERT"],
                        "certificate_sha256": ["{cert_pin}"]
                    }}
                }}]
            }}"#
        ))
        .unwrap();
        let outbound = &root.get("outbounds").unwrap().as_arr().unwrap()[0];
        let Err(error) = tls_config(outbound, "edge.example", "secret", Version::V2) else {
            panic!("a certificate pin and a root must conflict");
        };
        assert!(error.contains("conflict"), "{error}");
    }

    #[test]
    fn sing_box_tls_refuses_a_half_client_certificate() {
        let root = crate::json::parse(
            r#"{
                "outbounds": [{
                    "type": "shadowtls",
                    "server": "edge.example",
                    "server_port": 443,
                    "version": 2,
                    "password": "secret",
                    "tls": {
                        "enabled": true,
                        "insecure": true,
                        "client_certificate": ["CERT"]
                    }
                }]
            }"#,
        )
        .unwrap();
        let outbound = &root.get("outbounds").unwrap().as_arr().unwrap()[0];
        let Err(error) = tls_config(outbound, "edge.example", "secret", Version::V2) else {
            panic!("a client certificate without a key must be refused");
        };
        assert!(error.contains("provided together"), "{error}");
    }

    #[test]
    fn sing_box_tls_reads_and_defaults_handshake_timeout() {
        let with = crate::json::parse(
            r#"{
                "outbounds": [{
                    "type": "shadowtls",
                    "server": "edge.example",
                    "server_port": 443,
                    "version": 2,
                    "password": "secret",
                    "tls": {
                        "enabled": true,
                        "insecure": true,
                        "handshake_timeout": "250ms"
                    }
                }]
            }"#,
        )
        .unwrap();
        let first = &with.get("outbounds").unwrap().as_arr().unwrap()[0];
        assert_eq!(
            handshake_timeout(first).unwrap(),
            Some(Duration::from_millis(250))
        );
        let default = crate::json::parse(
            r#"{
                "outbounds": [{
                    "type": "shadowtls",
                    "server": "edge.example",
                    "server_port": 443,
                    "version": 2,
                    "password": "secret",
                    "tls": {"enabled": true, "insecure": true}
                }]
            }"#,
        )
        .unwrap();
        let first = &default.get("outbounds").unwrap().as_arr().unwrap()[0];
        assert_eq!(
            handshake_timeout(first).unwrap(),
            Some(DEFAULT_HANDSHAKE_TIMEOUT)
        );
    }
}

#[cfg(test)]
mod math_order3_cost {
    fn old_xor(data: &mut [u8], mask: &[u8; 32]) {
        for (index, byte) in data.iter_mut().enumerate() {
            *byte ^= mask[index % mask.len()];
        }
    }

    #[inline(never)]
    fn xor_fast(data: &mut [u8], mask: &[u8; 32], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let view = std::hint::black_box(&mut data[..]);
            super::xor(view, mask);
            total = total.wrapping_add(data[0] as usize);
        }
        total
    }

    #[inline(never)]
    fn xor_old(data: &mut [u8], mask: &[u8; 32], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let view = std::hint::black_box(&mut data[..]);
            old_xor(view, mask);
            total = total.wrapping_add(data[0] as usize);
        }
        total
    }

    #[test]
    fn the_record_mask_costs_the_chunk_width() {
        let mask = [0x5au8; 32];
        for len in 0..=96 {
            let mut fast = vec![0xa5u8; len];
            let mut old = fast.clone();
            super::xor(&mut fast, &mask);
            old_xor(&mut old, &mask);
            assert_eq!(fast, old);
        }
        let mut fast = vec![0xa5u8; 1500];
        let mut old = fast.clone();
        assert_eq!(xor_fast(&mut fast, &mask, 4), xor_old(&mut old, &mask, 4));
        assert_eq!(fast, old);
    }
}

#[cfg(test)]
mod math_order11_frame_cost {
    use super::*;
    use std::io::{Cursor, Write};

    struct Sink(usize);

    impl Write for Sink {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0 = self.0.wrapping_add(buf.len());
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn the_relay_pump_reuses_its_thread_buffer() {
        let data = vec![0x5au8; 100_000];
        let mut sink = Sink(0);
        let _ = super::pump(&mut Cursor::new(&data[..]), &mut sink);
        let (moved, counts) = ferrox_core::alloc_count::measure(|| {
            let mut sink = Sink(0);
            let moved = super::pump(&mut Cursor::new(&data[..]), &mut sink);
            (moved, sink.0)
        });
        assert_eq!(moved.0, data.len());
        assert_eq!(moved.1, data.len());
        assert_eq!(counts.allocs, 0, "the second pump takes the pooled window");
        assert_eq!(counts.bytes, 0);
    }

    #[test]
    fn the_raw_relay_takes_the_pooled_window() {
        let mut first = relay_window();
        let ptr = first.as_mut().as_ptr();
        drop(first);
        let ((len, second_ptr), counts) = ferrox_core::alloc_count::measure(|| {
            let mut relay = relay_window();
            let window = relay.as_mut();
            (window.len(), window.as_ptr())
        });
        assert_eq!(len, crate::proxy::RELAY_BUFFER);
        assert_eq!(second_ptr, ptr);
        assert_eq!(counts.allocs, 0, "the second raw relay allocates nothing");
        assert_eq!(counts.bytes, 0);
    }
}

#[cfg(test)]
mod math_order13_frame_cost {
    use super::*;
    use std::io::Cursor;

    const MASK: [u8; 32] = [0x5au8; 32];

    fn body(len: usize) -> Vec<u8> {
        (0..len).map(|at| at.wrapping_mul(37) as u8).collect()
    }

    fn wire(cipher: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(5 + cipher.len());
        out.push(23);
        out.extend_from_slice(&[3, 3]);
        out.extend_from_slice(&(cipher.len() as u16).to_be_bytes());
        out.extend_from_slice(cipher);
        out
    }

    fn fast_frame(cipher: &[u8]) -> Vec<u8> {
        let mut frame = Vec::new();
        read_frame_into_gapped(&mut Cursor::new(wire(cipher)), &mut frame).expect("frame");
        let body_len = frame.len() - 9;
        xor(&mut frame[9..], &MASK);
        let mut hmac = context("probe");
        hmac.update(&frame[9..]);
        let sum = tag(&hmac);
        frame[5..9].copy_from_slice(&sum[..TAG]);
        frame[3..5].copy_from_slice(&(body_len as u16 + TAG as u16).to_be_bytes());
        frame
    }

    fn old_frame(cipher: &[u8]) -> Vec<u8> {
        let mut frame = Vec::new();
        read_frame_into(&mut Cursor::new(wire(cipher)), &mut frame).expect("frame");
        let body_len = frame.len() - 5;
        xor(&mut frame[5..], &MASK);
        let mut hmac = context("probe");
        hmac.update(&frame[5..]);
        let sum = tag(&hmac);
        frame.resize(frame.len() + TAG, 0);
        frame.copy_within(5..5 + body_len, 9);
        frame[5..9].copy_from_slice(&sum[..TAG]);
        frame[3..5].copy_from_slice(&(body_len as u16 + TAG as u16).to_be_bytes());
        frame
    }

    #[inline(never)]
    fn fast_probe(rounds: usize) -> usize {
        let cipher = body(1024);
        let mut total = 0usize;
        for _ in 0..rounds {
            let mut frame = fast_frame(&cipher);
            total = total.wrapping_add(frame.len());
            std::hint::black_box(&mut frame);
        }
        total
    }

    #[inline(never)]
    fn old_probe(rounds: usize) -> usize {
        let cipher = body(1024);
        let mut total = 0usize;
        for _ in 0..rounds {
            let mut frame = old_frame(&cipher);
            total = total.wrapping_add(frame.len());
            std::hint::black_box(&mut frame);
        }
        total
    }

    #[test]
    fn the_body_lands_past_the_tag_gap_without_a_shift() {
        for len in [0usize, 1, 4, 7, 31, 32, 33, 63, 64, 65, 127, 128, 129, 4096] {
            let cipher = body(len);
            let fast = fast_frame(&cipher);
            let old = old_frame(&cipher);
            assert_eq!(fast, old, "len {len}");
        }
        assert_eq!(fast_probe(64), old_probe(64));

        let cipher = body(33);
        let mut packet = wire(&cipher);
        packet.extend_from_slice(&[0u8; TAG]);
        let mut frame = Vec::new();
        read_frame_into_gapped(&mut Cursor::new(packet), &mut frame).expect("frame");
        assert_eq!(frame.len(), 5 + TAG + cipher.len());
        assert_eq!(&frame[9..], cipher, "the body lands past the tag gap");

        let mut packet = wire(&cipher);
        packet[0] = 22;
        let mut frame = Vec::new();
        read_frame_into_gapped(&mut Cursor::new(packet), &mut frame).expect("frame");
        assert_eq!(
            &frame[5..],
            cipher,
            "a non-application record keeps its header"
        );
    }
}
