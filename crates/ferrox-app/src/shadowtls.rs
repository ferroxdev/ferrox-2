//! `ShadowTLS` v1-v3: a TLS handshake over a camouflage server and the record layer after it.

use crate::conn::Connection;
use crate::json::Json;
use crate::proxy::{self, Destination};
use ferrox_core::tls::{RecordAlignment, TlsConfig, TlsProvider as _};
use hmac::{KeyInit as _, Mac as _};
use sha1::Sha1;
use std::io::{self, IoSlice, Read, Write};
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

fn xor(data: &mut [u8], mask: &[u8; 32]) {
    let mut chunks = data.chunks_exact_mut(mask.len());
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

fn write_vectored_all<W: Write + ?Sized>(
    writer: &mut W,
    mut parts: &mut [IoSlice<'_>],
) -> io::Result<()> {
    while !parts.is_empty() {
        match writer.write_vectored(parts) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(written) => IoSlice::advance_slices(&mut parts, written),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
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
    if getrandom::fill(&mut body).is_err() {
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

struct Reader {
    io: Prefixed<Connection>,
    version: Version,
    read: Option<Hmac>,
    ignore: Option<Hmac>,
    frame: Vec<u8>,
    at: usize,
    pending_end: usize,
    /// The payload bytes of a v2 record still to read straight into a caller buffer.
    remaining: usize,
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
        loop {
            match self.version {
                Version::V1 => return self.io.read(buf),
                Version::V2 => {
                    if self.remaining == 0 {
                        let mut header = [0u8; 5];
                        self.io.read_exact(&mut header)?;
                        if header[0] != 23 {
                            return Err(io::Error::other(format!(
                                "shadowtls v2: unexpected record type {}",
                                header[0]
                            )));
                        }
                        self.remaining = usize::from(u16::from_be_bytes([header[3], header[4]]));
                    }
                    let take = buf.len().min(self.remaining);
                    let read = self.io.read(&mut buf[..take])?;
                    self.remaining -= read;
                    return Ok(read);
                }
                Version::V3 => {
                    if let Err(error) = read_frame_into(&mut self.io, &mut self.frame) {
                        send_alert(&mut self.io);
                        return Err(error);
                    }
                    self.at = 0;
                    self.pending_end = 0;
                    let frame = &self.frame;
                    match frame[0] {
                        21 => return Err(io::Error::other("shadowtls v3: remote alert")),
                        23 if frame.len() >= 9 && frame[1] == 3 && frame[2] == 3 => {
                            if let Some(ignore) = self.ignore.as_mut() {
                                ignore.update(&frame[9..]);
                                if crate::proxy::constant_time_eq(&tag(ignore)[..TAG], &frame[5..9])
                                {
                                    continue;
                                }
                                self.ignore = None;
                            }
                            let Some(hash) = self.read.as_mut() else {
                                send_alert(&mut self.io);
                                return Err(io::Error::other("shadowtls v3: no record key"));
                            };
                            hash.update(&frame[9..]);
                            let sum = tag(hash);
                            if !crate::proxy::constant_time_eq(&sum[..TAG], &frame[5..9]) {
                                send_alert(&mut self.io);
                                return Err(io::Error::other(
                                    "shadowtls v3: application HMAC mismatch",
                                ));
                            }
                            hash.update(&sum[..TAG]);
                            if frame.len() == 9 {
                                continue;
                            }
                            let take = buf.len().min(frame.len() - 9);
                            buf[..take].copy_from_slice(&frame[9..9 + take]);
                            if take < frame.len() - 9 {
                                self.at = 9 + take;
                                self.pending_end = frame.len();
                            }
                            return Ok(take);
                        }
                        _ => {
                            send_alert(&mut self.io);
                            return Err(io::Error::other(format!(
                                "shadowtls v3: unexpected record type {}",
                                frame[0]
                            )));
                        }
                    }
                }
            }
        }
    }
}

impl Reader {
    /// Relay records to `to` straight from the frame buffer, so a v3 payload is not copied through
    /// a second buffer; v1 and v2 keep the generic pump.
    fn pump_to(&mut self, to: &mut impl Write) {
        if self.version != Version::V3 {
            pump(self, to);
            return;
        }
        if self.at < self.pending_end {
            if to
                .write_all(&self.frame[self.at..self.pending_end])
                .is_err()
            {
                return;
            }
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
                }
                _ => {
                    send_alert(&mut self.io);
                    break;
                }
            }
        }
        let _ = to.flush();
    }
}

struct Writer {
    io: Connection,
    version: Version,
    write: Option<Hmac>,
    v2_sum: Option<[u8; V2_TAG]>,
    scratch: Vec<u8>,
}

impl Writer {
    fn write_parts(&mut self, header: [u8; 5], tag: &[u8], body: &[u8]) -> io::Result<()> {
        if self.io.has_mask() {
            let mut out = std::mem::take(&mut self.scratch);
            out.clear();
            out.reserve(header.len() + tag.len() + body.len());
            out.extend_from_slice(&header);
            out.extend_from_slice(tag);
            out.extend_from_slice(body);
            let result = self.io.write_all(&out);
            self.scratch = out;
            result
        } else {
            let mut parts = [IoSlice::new(&header), IoSlice::new(tag), IoSlice::new(body)];
            write_vectored_all(&mut self.io, &mut parts)
        }
    }

    fn write_record(&mut self, chunks: &[u8]) -> io::Result<()> {
        match self.version {
            Version::V1 => self.io.write_all(chunks),
            Version::V2 => {
                let prefix = self.v2_sum.take();
                let body_len = chunks.len() + prefix.map_or(0, |_| V2_TAG);
                let mut header = [23, 3, 3, 0, 0];
                header[3..].copy_from_slice(
                    &u16::try_from(body_len)
                        .map_err(|_| io::Error::other("shadowtls v2: record too long"))?
                        .to_be_bytes(),
                );
                let prefix = prefix.as_ref().map_or(&[][..], |sum| &sum[..]);
                self.write_parts(header, prefix, chunks)
            }
            Version::V3 => {
                let mut hash = self
                    .write
                    .take()
                    .ok_or_else(|| io::Error::other("shadowtls v3: no write key"))?;
                hash.update(chunks);
                let sum = tag(&hash);
                hash.update(&sum[..TAG]);
                self.write = Some(hash);
                let body_len = TAG + chunks.len();
                let mut header = [23, 3, 3, 0, 0];
                header[3..].copy_from_slice(
                    &u16::try_from(body_len)
                        .map_err(|_| io::Error::other("shadowtls v3: record too long"))?
                        .to_be_bytes(),
                );
                self.write_parts(header, &sum[..TAG], chunks)
            }
        }
    }
}

impl Write for Writer {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        for chunk in buf.chunks(MAX_PLAIN) {
            self.write_record(chunk)?;
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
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
    let spki_pins = ferrox_core::foxy::pin::Pins::parse_checked(listable_strings(
        options.get("certificate_public_key_sha256"),
    ))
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

fn pins(value: Option<&Json>, field: &str) -> Result<Vec<[u8; 32]>, String> {
    let mut pins = Vec::new();
    for text in listable_strings(value) {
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
        // One thread drives both directions over a poll, so the client leg never hands a request to
        // a second thread and wakes it to write the reply.
        #[cfg(unix)]
        if state.version == Version::V3 && !state.io.has_mask() && !client.has_mask() {
            if let (Ok(plain), Ok(sealed)) = (client.try_clone(), state.io.try_clone()) {
                let prefix = std::mem::take(&mut state.prefix);
                let spawned = std::thread::Builder::new()
                    .name("ferrox-shadowtls-relay".to_owned())
                    .spawn(move || {
                        let _ = relay_framed(
                            plain,
                            sealed,
                            keys.write,
                            Some(keys.read),
                            keys.ignore,
                            prefix,
                            &[],
                        );
                    });
                if spawned.is_ok() {
                    return;
                }
                eprintln!("shadowtls outbound: cannot spawn the relay thread");
                let _ = state.io.shutdown(std::net::Shutdown::Both);
                let _ = client.shutdown(std::net::Shutdown::Both);
                return;
            }
        }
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
                    at: 0,
                    pending_end: 0,
                    remaining: 0,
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

fn pump(from: &mut impl Read, to: &mut impl Write) {
    let mut buffer = [0u8; 16 * 1024];
    loop {
        match from.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => {
                if to.write_all(&buffer[..read]).is_err() {
                    break;
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    let _ = to.flush();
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
            let config = Arc::clone(&config);
            let halted = Arc::clone(&halted);
            let route = route.clone();
            let active = Arc::clone(&active);
            let spawned = std::thread::Builder::new()
                .name("ferrox-shadowtls-in".to_owned())
                .spawn(move || {
                    let _guard = ActiveGuard(active);
                    if let Err(error) = handle_client(&client, &config, &halted, route.as_ref()) {
                        eprintln!("shadowtls inbound: {error}");
                    }
                });
            if spawned.is_err() {
                eprintln!("shadowtls inbound: cannot spawn a flow thread");
            }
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
        return proxy::dial_through_proxy(edge, tag, &options, None);
    }
    proxy::dial_or_report(&edge)
        .ok_or_else(|| io::Error::other(format!("shadowtls cannot dial {address}")))
}

fn handle_client(
    client: &Connection,
    config: &ServerConfig,
    halted: &Arc<AtomicBool>,
    route: Option<&Arc<proxy::RouteShared>>,
) -> io::Result<()> {
    let _ = client.set_read_timeout(Some(crate::budgets::handshake()));
    let first = read_frame(&mut client.try_clone()?)?;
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
        write_all(&mut upstream.try_clone()?, &first)?;
        return match version {
            Version::V1 => {
                relay_v1(client, &upstream, halted)?;
                serve_inner(client, &upstream, config, None, &Authorized::default())
            }
            Version::V2 => match relay_v2(client, &upstream, halted, &config.password)? {
                Some(done) => serve_inner(
                    client,
                    &upstream,
                    config,
                    Some(done),
                    &Authorized::default(),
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
        relay_raw(client, &fallback, halted)?;
        return Ok(());
    };
    let wildcard = (custom.is_none() && config.wildcard != WildcardSni::Off)
        .then_some(sni.as_deref())
        .flatten();
    let handshake = custom.unwrap_or(default);
    let upstream = dial_handshake(handshake, wildcard, wildcard.map(|_| 443), route)?;
    write_all(&mut upstream.try_clone()?, &first)?;
    let sh = read_frame(&mut upstream.try_clone()?)?;
    write_all(&mut client.try_clone()?, &sh)?;
    let Some((random, tls13)) = server_hello_info(&sh) else {
        relay_raw_after(client, &upstream, halted)?;
        return Ok(());
    };
    if config.strict && !tls13 {
        relay_raw_after(client, &upstream, halted)?;
        return Ok(());
    }
    let (done, authorized) = relay_v3(client, &upstream, halted, &user.password, random)?;
    serve_inner(client, &upstream, config, Some(done), &authorized)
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
            let mut buffer = [0u8; 16 * 1024];
            let mut failure = None;
            loop {
                if halted.load(Ordering::SeqCst) {
                    break;
                }
                match reader.read(&mut buffer) {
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
                match read_frame_into(reader, &mut frame) {
                    Ok(()) => {}
                    Err(error) if is_timeout(&error) => continue,
                    Err(_) if stop.load(Ordering::SeqCst) => return Ok(()),
                    Err(error) => return Err(error),
                }
                if frame[0] == 23 {
                    let body_len = frame.len() - 5;
                    xor(&mut frame[5..], &mask);
                    hmac.update(&frame[5..]);
                    let sum = tag(&hmac);
                    frame.resize(frame.len() + TAG, 0);
                    frame.copy_within(5..5 + body_len, 9);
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
    let mut buffer = [0u8; 16 * 1024];
    let mut failure = None;
    loop {
        if halted.load(Ordering::SeqCst) {
            break;
        }
        let read = match client_read.read(&mut buffer) {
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
    client: &Connection,
    upstream: &Connection,
    config: &ServerConfig,
    leftover: Option<Vec<u8>>,
    authorized: &Authorized,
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
    let detour = match target {
        crate::conn::Target::Ip(addr) => crate::conn::dial_tcp(&addr, crate::budgets::dial())?,
        #[cfg(any(unix, windows))]
        crate::conn::Target::Unix(_) => {
            let _ = client.shutdown(std::net::Shutdown::Both);
            let _ = upstream.shutdown(std::net::Shutdown::Both);
            return Ok(());
        }
    };
    let version = config.version;
    if version == Version::V1 {
        if let Some(first) = leftover.as_deref()
            && !first.is_empty()
        {
            let mut sink = detour.try_clone()?;
            sink.write_all(first)?;
        }
        let _ = upstream.shutdown(std::net::Shutdown::Both);
        crate::proxy::relay_handoff(client, &detour);
        return Ok(());
    }
    let password = authorized
        .password
        .clone()
        .unwrap_or_else(|| config.password.clone());
    let random = authorized.server_random;
    let duplicated = (
        detour.try_clone(),
        detour.try_clone(),
        client.try_clone(),
        client.try_clone(),
    );
    let (Ok(detour_read), Ok(detour_write), Ok(client_read), Ok(client_write)) = duplicated else {
        eprintln!("shadowtls inbound: cannot duplicate a socket for the inner relay");
        let _ = client.shutdown(std::net::Shutdown::Both);
        let _ = detour.shutdown(std::net::Shutdown::Both);
        return Ok(());
    };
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
    let first = leftover.unwrap_or_default();
    let _ = upstream.shutdown(std::net::Shutdown::Both);
    #[cfg(unix)]
    if version == Version::V3
        && !client.has_mask()
        && !detour.has_mask()
        && read_hash.is_some()
        && write_hash.is_some()
    {
        if let (Ok(plain), Ok(sealed)) = (detour.try_clone(), client.try_clone()) {
            return relay_framed(
                plain,
                sealed,
                write_hash.as_ref().expect("v3 names the write key").clone(),
                Some(read_hash.as_ref().expect("v3 names the read key").clone()),
                None,
                Vec::new(),
                &first,
            );
        }
    }
    let spawned = std::thread::Builder::new()
        .name("ferrox-shadowtls-inner-write".to_owned())
        .spawn(move || {
            let mut detour = detour_write;
            if !first.is_empty() && detour.write_all(&first).is_err() {
                return;
            }
            let mut reader = Reader {
                io: Prefixed {
                    inner: client_read,
                    prefix: Vec::new(),
                    at: 0,
                },
                version,
                read: read_hash,
                ignore,
                frame: Vec::new(),
                at: 0,
                pending_end: 0,
                remaining: 0,
            };
            reader.pump_to(&mut detour);
            let _ = detour.shutdown(std::net::Shutdown::Write);
        });
    let spawned_read = std::thread::Builder::new()
        .name("ferrox-shadowtls-inner-read".to_owned())
        .spawn(move || {
            let mut source = detour_read;
            let mut writer = Writer {
                io: client_write,
                version,
                write: write_hash,
                v2_sum: None,
                scratch: Vec::new(),
            };
            pump(&mut source, &mut writer);
            let _ = writer.flush();
            let _ = writer.io.shutdown(std::net::Shutdown::Write);
        });
    if spawned.is_err() || spawned_read.is_err() {
        eprintln!("shadowtls inbound: cannot spawn an inner relay thread");
        let _ = client.shutdown(std::net::Shutdown::Both);
        let _ = detour.shutdown(std::net::Shutdown::Both);
    }
    Ok(())
}

/// The widest framed record the downlink window holds: the writer's own plaintext ceiling plus a
/// header and a tag, so a peer cannot name a frame the window cannot buffer.
#[cfg(unix)]
const DOWN_CAP: usize = 5 + TAG + MAX_PLAIN;

#[cfg(unix)]
fn would_block(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    )
}

#[cfg(unix)]
fn poll_ready(rows: &mut [libc::pollfd], timeout: libc::c_int) -> io::Result<bool> {
    loop {
        let count = libc::nfds_t::try_from(rows.len()).unwrap_or(libc::nfds_t::MAX);
        let ready = unsafe { libc::poll(rows.as_mut_ptr(), count, timeout) };
        if ready > 0 {
            return Ok(true);
        }
        if ready == 0 {
            return Ok(false);
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

/// What one relay step did: move bytes, or wait for the socket to be ready.
#[cfg(unix)]
#[derive(Clone, Copy)]
enum Leg {
    Progress,
    Wait,
}

/// One shadowtls v3 relay on a single thread: the plaintext socket and the framed tunnel are polled
/// together, so a request is read, sealed and written and its reply is opened and written without a
/// second thread — a round trip never changes threads, which is where the latency went.
#[cfg(unix)]
#[allow(clippy::struct_excessive_bools)]
struct FramedRelay {
    plain: Connection,
    sealed: Connection,
    encode: Hmac,
    decode: Option<Hmac>,
    ignore: Option<Hmac>,
    up: Vec<u8>,
    up_at: usize,
    up_end: usize,
    head: [u8; 5 + TAG],
    head_at: usize,
    body_at: usize,
    body_end: usize,
    up_busy: bool,
    up_fin: bool,
    sealed_write_closed: bool,
    down: Vec<u8>,
    down_at: usize,
    down_end: usize,
    down_fin: bool,
    plain_write_closed: bool,
    rec_start: usize,
    rec_total: usize,
    rec_at: usize,
    rec_end: usize,
    rec_active: bool,
}

#[cfg(unix)]
impl FramedRelay {
    fn new(
        mut plain: Connection,
        sealed: Connection,
        encode: Hmac,
        decode: Option<Hmac>,
        ignore: Option<Hmac>,
        down_seed: Vec<u8>,
        to_plain_seed: &[u8],
    ) -> io::Result<Self> {
        let _ = plain.set_nodelay(true);
        let _ = sealed.set_nodelay(true);
        if !to_plain_seed.is_empty() {
            plain.write_all(to_plain_seed)?;
        }
        sealed.set_nonblocking(true)?;
        plain.set_nonblocking(true)?;
        let mut down = vec![0u8; DOWN_CAP];
        let seed = down_seed.len().min(DOWN_CAP);
        down[..seed].copy_from_slice(&down_seed[..seed]);
        Ok(Self {
            plain,
            sealed,
            encode,
            decode,
            ignore,
            up: vec![0u8; MAX_PLAIN],
            up_at: 0,
            up_end: 0,
            head: [0u8; 5 + TAG],
            head_at: 0,
            body_at: 0,
            body_end: 0,
            up_busy: false,
            up_fin: false,
            sealed_write_closed: false,
            down,
            down_at: 0,
            down_end: seed,
            down_fin: false,
            plain_write_closed: false,
            rec_start: 0,
            rec_total: 0,
            rec_at: 0,
            rec_end: 0,
            rec_active: false,
        })
    }

    fn run(mut self) -> io::Result<()> {
        let stall = crate::budgets::relay_stall();
        let mut quiet_since = Instant::now();
        loop {
            if self.drain()? {
                quiet_since = Instant::now();
            }
            if self.finished() {
                break;
            }
            let left = stall.saturating_sub(quiet_since.elapsed());
            if left.is_zero() {
                break;
            }
            let timeout = libc::c_int::try_from(left.as_millis()).unwrap_or(libc::c_int::MAX);
            if !self.wait(timeout)? {
                break;
            }
            quiet_since = Instant::now();
        }
        let _ = self.sealed.shutdown(std::net::Shutdown::Both);
        let _ = self.plain.shutdown(std::net::Shutdown::Both);
        Ok(())
    }

    fn finished(&self) -> bool {
        self.sealed_write_closed && self.plain_write_closed
    }

    fn down_room(&self) -> bool {
        self.down_end < self.down.len() || self.down_at > 0
    }

    /// Apply every step the sockets answer without waiting: read, seal, write the plaintext leg and
    /// open, write the framed leg until both need a readiness wake. `true` when bytes or state moved.
    fn drain(&mut self) -> io::Result<bool> {
        let mut moved = false;
        loop {
            let mut advanced = false;
            if self.rec_active {
                if matches!(self.write_down()?, Leg::Progress) {
                    advanced = true;
                    moved = true;
                }
            }
            if self.up_busy {
                if matches!(self.write_up()?, Leg::Progress) {
                    advanced = true;
                    moved = true;
                }
            }
            if !self.rec_active && !self.down_fin {
                if matches!(self.open_down()?, Leg::Progress) {
                    advanced = true;
                    moved = true;
                }
            }
            if !self.up_busy && self.up_at < self.up_end {
                self.seal_up();
                advanced = true;
                moved = true;
            }
            if !self.up_busy && self.up_at == self.up_end && !self.up_fin {
                if matches!(self.read_up()?, Leg::Progress) {
                    advanced = true;
                    moved = true;
                }
            }
            if !self.rec_active && !self.down_fin && self.down_room() {
                if matches!(self.read_down()?, Leg::Progress) {
                    advanced = true;
                    moved = true;
                }
            }
            if self.up_fin
                && !self.up_busy
                && self.up_at == self.up_end
                && !self.sealed_write_closed
            {
                let _ = self.sealed.shutdown(std::net::Shutdown::Write);
                self.sealed_write_closed = true;
                advanced = true;
                moved = true;
            }
            if self.down_fin && !self.rec_active && !self.plain_write_closed {
                let _ = self.plain.shutdown(std::net::Shutdown::Write);
                self.plain_write_closed = true;
                advanced = true;
                moved = true;
            }
            if !advanced || self.finished() {
                break;
            }
        }
        Ok(moved)
    }

    fn wait(&mut self, timeout: libc::c_int) -> io::Result<bool> {
        use std::os::fd::AsRawFd;
        let mut rows = [
            libc::pollfd {
                fd: -1,
                events: 0,
                revents: 0,
            },
            libc::pollfd {
                fd: -1,
                events: 0,
                revents: 0,
            },
            libc::pollfd {
                fd: -1,
                events: 0,
                revents: 0,
            },
            libc::pollfd {
                fd: -1,
                events: 0,
                revents: 0,
            },
        ];
        let mut count = 0usize;
        if !self.up_fin && !self.up_busy && self.up_at == self.up_end {
            rows[count] = libc::pollfd {
                fd: self.plain.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            count += 1;
        }
        if self.up_busy {
            rows[count] = libc::pollfd {
                fd: self.sealed.as_raw_fd(),
                events: libc::POLLOUT,
                revents: 0,
            };
            count += 1;
        }
        if !self.down_fin && !self.rec_active && self.down_room() {
            rows[count] = libc::pollfd {
                fd: self.sealed.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            count += 1;
        }
        if self.rec_active {
            rows[count] = libc::pollfd {
                fd: self.plain.as_raw_fd(),
                events: libc::POLLOUT,
                revents: 0,
            };
            count += 1;
        }
        if count == 0 {
            return Ok(false);
        }
        poll_ready(&mut rows[..count], timeout)
    }

    fn read_up(&mut self) -> io::Result<Leg> {
        match self.plain.read(&mut self.up[..]) {
            Ok(0) => {
                self.up_fin = true;
                Ok(Leg::Progress)
            }
            Ok(read) => {
                self.up_at = 0;
                self.up_end = read;
                Ok(Leg::Progress)
            }
            Err(error) if would_block(&error) => Ok(Leg::Wait),
            Err(error) => Err(error),
        }
    }

    fn seal_up(&mut self) {
        let body = &self.up[self.up_at..self.up_end];
        self.encode.update(body);
        let sum = tag(&self.encode);
        let body_len = TAG + body.len();
        self.head[0] = 23;
        self.head[1] = 3;
        self.head[2] = 3;
        self.head[3] = (body_len >> 8) as u8;
        self.head[4] = (body_len & 0xff) as u8;
        self.head[5..].copy_from_slice(&sum[..TAG]);
        self.encode.update(&sum[..TAG]);
        self.head_at = 0;
        self.body_at = self.up_at;
        self.body_end = self.up_end;
        self.up_at = self.up_end;
        self.up_busy = true;
    }

    fn write_up(&mut self) -> io::Result<Leg> {
        let written = {
            let head = &self.head[self.head_at..];
            let body = &self.up[self.body_at..self.body_end];
            let parts = [IoSlice::new(head), IoSlice::new(body)];
            match self.sealed.write_vectored(&parts) {
                Ok(0) => return Err(io::Error::from(io::ErrorKind::WriteZero)),
                Ok(written) => written,
                Err(error) if would_block(&error) => return Ok(Leg::Wait),
                Err(error) => return Err(error),
            }
        };
        let head_remaining = self.head.len() - self.head_at;
        if written < head_remaining {
            self.head_at += written;
        } else {
            self.head_at = self.head.len();
            self.body_at += written - head_remaining;
        }
        if self.head_at == self.head.len() && self.body_at == self.body_end {
            self.up_busy = false;
            if self.up_at == self.up_end {
                self.up_at = 0;
                self.up_end = 0;
            }
        }
        Ok(Leg::Progress)
    }

    fn read_down(&mut self) -> io::Result<Leg> {
        if self.down_at > 0 {
            self.down.copy_within(self.down_at..self.down_end, 0);
            self.down_end -= self.down_at;
            self.down_at = 0;
        }
        if self.down_end == self.down.len() {
            return Err(io::Error::other(
                "shadowtls v3: record exceeds the relay window",
            ));
        }
        match self.sealed.read(&mut self.down[self.down_end..]) {
            Ok(0) => {
                self.down_fin = true;
                Ok(Leg::Progress)
            }
            Ok(read) => {
                self.down_end += read;
                Ok(Leg::Progress)
            }
            Err(error) if would_block(&error) => Ok(Leg::Wait),
            Err(error) => Err(error),
        }
    }

    fn open_down(&mut self) -> io::Result<Leg> {
        let at = self.down_at;
        if self.down_end - at < 5 {
            return Ok(Leg::Wait);
        }
        let length = usize::from(u16::from_be_bytes([self.down[at + 3], self.down[at + 4]]));
        let total = 5 + length;
        if total > DOWN_CAP {
            return Err(io::Error::other(
                "shadowtls v3: record exceeds the relay window",
            ));
        }
        if self.down_end - at < total {
            return Ok(Leg::Wait);
        }
        let tag_bytes = if length >= TAG {
            [
                self.down[at + 5],
                self.down[at + 6],
                self.down[at + 7],
                self.down[at + 8],
            ]
        } else {
            [0u8; TAG]
        };
        match self.down[at] {
            21 => {
                self.down_fin = true;
                self.down_at = at + total;
                Ok(Leg::Progress)
            }
            23 if length >= TAG && self.down[at + 1] == 3 && self.down[at + 2] == 3 => {
                if let Some(ignore) = self.ignore.as_mut() {
                    ignore.update(&self.down[at + 9..at + total]);
                    if crate::proxy::constant_time_eq(&tag(ignore)[..TAG], &tag_bytes) {
                        self.down_at = at + total;
                        return Ok(Leg::Progress);
                    }
                }
                self.ignore = None;
                let Some(decode) = self.decode.as_mut() else {
                    return Err(io::Error::other("shadowtls v3: no record key"));
                };
                decode.update(&self.down[at + 9..at + total]);
                let sum = tag(decode);
                if !crate::proxy::constant_time_eq(&sum[..TAG], &tag_bytes) {
                    return Err(io::Error::other("shadowtls v3: application HMAC mismatch"));
                }
                decode.update(&sum[..TAG]);
                self.rec_start = at;
                self.rec_total = total;
                self.rec_at = at + 9;
                self.rec_end = at + total;
                if self.rec_at == self.rec_end {
                    self.down_at = at + total;
                } else {
                    self.rec_active = true;
                }
                Ok(Leg::Progress)
            }
            _ => Err(io::Error::other("shadowtls v3: unexpected record type")),
        }
    }

    fn write_down(&mut self) -> io::Result<Leg> {
        let at = self.rec_at;
        let end = self.rec_end;
        match self.plain.write(&self.down[at..end]) {
            Ok(0) => Err(io::Error::from(io::ErrorKind::WriteZero)),
            Ok(written) => {
                self.rec_at = at + written;
                if self.rec_at == self.rec_end {
                    self.down_at = self.rec_start + self.rec_total;
                    self.rec_active = false;
                }
                Ok(Leg::Progress)
            }
            Err(error) if would_block(&error) => Ok(Leg::Wait),
            Err(error) => Err(error),
        }
    }
}

#[cfg(unix)]
fn relay_framed(
    plain: Connection,
    sealed: Connection,
    encode: Hmac,
    decode: Option<Hmac>,
    ignore: Option<Hmac>,
    down_seed: Vec<u8>,
    to_plain_seed: &[u8],
) -> io::Result<()> {
    FramedRelay::new(
        plain,
        sealed,
        encode,
        decode,
        ignore,
        down_seed,
        to_plain_seed,
    )?
    .run()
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
            at: 0,
            pending_end: 0,
            remaining: 0,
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
            at: 0,
            pending_end: 0,
            remaining: 0,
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
            at: 0,
            pending_end: 0,
            remaining: 0,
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
            at: 0,
            pending_end: 0,
            remaining: 0,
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
            at: 0,
            pending_end: 0,
            remaining: 0,
        };
        let mut sink = CapturingSink::default();
        reader.pump_to(&mut sink);
        assert_eq!(sink.bytes, payload);
        assert_eq!(
            sink.pointer,
            reader.frame.as_ptr() as usize + 9,
            "the payload is written from the frame buffer, not a second copy"
        );
        assert_eq!(reader.frame.len(), 9 + payload.len());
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
            at: 0,
            pending_end: 0,
            remaining: 0,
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
            at: 0,
            pending_end: 0,
            remaining: 0,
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
            scratch: Vec::new(),
        };
        let ((), counts) =
            ferrox_core::alloc_count::measure(|| writer.write_all(&payload).unwrap());
        assert_eq!(counts.allocs, 0, "a full record copies the payload");
        assert_eq!(writer.scratch.capacity(), 0);
    }

    #[test]
    fn a_write_past_the_record_limit_keeps_its_tail_record() {
        let (client, mut server) = tcp_pair();
        let mut writer = Writer {
            io: client,
            version: Version::V2,
            write: None,
            v2_sum: None,
            scratch: Vec::new(),
        };
        writer.write_all(&vec![0x5a; MAX_PLAIN + 1]).unwrap();
        let first = read_frame(&mut server).unwrap();
        assert_eq!(first.len() - 5, MAX_PLAIN);
        let second = read_frame(&mut server).unwrap();
        assert_eq!(second.len() - 5, 1);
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

    #[cfg(unix)]
    #[test]
    fn the_poll_relay_seals_and_opens_both_ways() {
        fn seal(hash: &mut Hmac, payload: &[u8]) -> Vec<u8> {
            hash.update(payload);
            let sum = tag(hash);
            hash.update(&sum[..TAG]);
            let mut out = vec![23, 3, 3];
            let len = TAG + payload.len();
            out.extend_from_slice(&u16::try_from(len).unwrap().to_be_bytes());
            out.extend_from_slice(&sum[..TAG]);
            out.extend_from_slice(payload);
            out
        }
        fn open(hash: &mut Hmac, frame: &[u8]) -> Vec<u8> {
            let len = usize::from(u16::from_be_bytes([frame[3], frame[4]]));
            let payload = frame[5 + TAG..5 + len].to_vec();
            hash.update(&payload);
            let sum = tag(hash);
            assert_eq!(&sum[..TAG], &frame[5..9], "record tag");
            hash.update(&sum[..TAG]);
            payload
        }
        let (mut app, relay_plain) = tcp_pair();
        let (mut wire, relay_sealed) = tcp_pair();
        let _ = wire.set_read_timeout(Some(Duration::from_secs(10)));
        let _ = app.set_read_timeout(Some(Duration::from_secs(10)));
        let password = "secret";
        let random = [7u8; 32];
        let mut seal_key = context(password);
        seal_key.update(&random);
        seal_key.update(b"C");
        let mut open_key = context(password);
        open_key.update(&random);
        open_key.update(b"S");
        let relay = std::thread::spawn(move || {
            relay_framed(
                relay_plain,
                relay_sealed,
                seal_key,
                Some(open_key),
                None,
                Vec::new(),
                &[],
            )
            .unwrap();
        });
        let mut peer_read = context(password);
        peer_read.update(&random);
        peer_read.update(b"C");
        let mut peer_write = context(password);
        peer_write.update(&random);
        peer_write.update(b"S");
        app.write_all(b"ping").unwrap();
        app.flush().unwrap();
        let frame = read_frame(&mut wire).unwrap();
        assert_eq!(open(&mut peer_read, &frame), b"ping");
        wire.write_all(&seal(&mut peer_write, b"pong")).unwrap();
        wire.flush().unwrap();
        let mut reply = [0u8; 4];
        app.read_exact(&mut reply).unwrap();
        assert_eq!(&reply, b"pong");
        drop(app);
        drop(wire);
        relay.join().unwrap();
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
