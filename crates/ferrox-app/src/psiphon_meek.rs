//! The meek relay the native `Psiphon` lane rides for unfronted and CDN-fronted
//! entries: a loopback TCP stream whose bytes are carried in `POST /` requests.

use crate::psiphon_box::{CryptoBox, generate, parse_public, public};
use crate::psiphon_ssh::{
    MAGIC, Proxy, Rc4, SEED_LENGTH, TlsShape, current_dial_seed, derive_key, dial_fill,
    dial_random, dial_seed_scope, random,
};
use crate::psiphon_webrtc::WebRtcStream;
use aes::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
use ferrox_core::tls::{ClientSession, RecordAlignment as _, TlsConfig, TlsProvider as _};
use hkdf::Hkdf;
use sha2::Sha256;
use std::io::{BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::time::{Duration, Instant};

pub(crate) const MAX_REQUEST_PAYLOAD: usize = 64 * 1024;
const LIMITED_READ_CHUNK: usize = 4 * 1024;
const MIN_COOKIE_PADDING: usize = 16;
const MAX_COOKIE_PADDING: usize = 256;
const POLL: Duration = Duration::from_millis(100);

/// Shared empty-poll backoff state machine for both meek relay loops: wait `interval` (or an immediate 1 ms repoll after data), grow x1.5 capped at `MAX_POLL` on empty+empty rounds, reset on any traffic. Behaviour-preserving extraction; jitter would need the reference shape (not readable in-tree), and `note` is the seam for it.
#[derive(Debug, Clone, Copy)]
struct Poll {
    interval: Duration,
    immediate: bool,
}

impl Poll {
    fn new() -> Self {
        Self {
            interval: POLL,
            immediate: false,
        }
    }

    fn wait(&mut self) -> Duration {
        let wait = if self.immediate {
            Duration::from_millis(1)
        } else {
            self.interval
        };
        self.immediate = false;
        wait
    }

    fn note(&mut self, body_empty: bool, reply_zero: bool) {
        if body_empty && reply_zero {
            self.interval = self.interval.mul_f64(POLL_GROWTH).min(MAX_POLL);
        } else {
            self.interval = POLL;
            self.immediate = true;
        }
    }
}
const MAX_POLL: Duration = Duration::from_secs(5);
/// One stalled connect is a dead candidate, not the whole rotation's budget.
const MAX_CONNECT_ATTEMPT: Duration = Duration::from_secs(12);
/// A UDP front that drops datagrams without an ICMP report is also a dead
/// candidate; a full QUIC handshake fits in this budget on a slow link.
const MAX_HANDSHAKE_ATTEMPT: Duration = Duration::from_secs(15);
const POLL_GROWTH: f64 = 1.5;
/// A rejected request never reached the tunnel server, so its bytes are safe to resend.
const MAX_REQUEST_RETRIES: u8 = 4;
static RELAY_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
const USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36";

const ALTERNATE_CONTENT_TYPES: &[&str] = &[
    "application/octet-stream",
    "audio/mpeg",
    "image/jpeg",
    "video/mpeg",
];

/// The per-connection meek choices the reference draws for the lifetime of
/// the relay: the cookie name, request content type, payload cap and the
/// probability a successful round trip drops the connection.
#[derive(Clone, Debug)]
struct Profile {
    /// The cookie name drawn for this connection.
    cookie_name: String,
    /// The request content type drawn for this connection.
    content_type: &'static str,
    /// The largest request body this connection may send.
    request_limit: usize,
    /// The chance a successful round trip drops the connection.
    redial_tls: f64,
    /// The payload padding this connection selected.
    payload_padding: Option<PaddingConfig>,
    /// The User-Agent this connection sends when the headers name none.
    user_agent: String,
}

/// The padding sizes and omission chance one connection drew.
#[derive(Clone, Copy, Debug)]
struct PaddingConfig {
    omit: f64,
    min: usize,
    max: usize,
}

type PaddingCipher = ctr::Ctr128BE<aes::Aes256>;

/// Derive one direction's padding header stream from the obfuscated key and cookie.
fn padding_cipher(
    obfuscated_key: &str,
    cookie: &str,
    direction: &[u8],
) -> Result<PaddingCipher, String> {
    let hkdf = Hkdf::<Sha256>::new(Some(cookie.as_bytes()), obfuscated_key.as_bytes());
    let mut key = [0u8; 32];
    hkdf.expand(direction, &mut key)
        .map_err(|_| "psiphon meek padding key".to_owned())?;
    PaddingCipher::new_from_slices(&key, &[0u8; 16])
        .map_err(|_| "psiphon meek padding cipher".to_owned())
}

/// The encrypted padding header for one request: the no-padding prefix byte, or a padding frame's three-byte header.
struct PaddingPlan {
    header: [u8; 3],
    header_len: u8,
}

impl PaddingPlan {
    fn as_slice(&self) -> &[u8] {
        &self.header[..usize::from(self.header_len)]
    }
}

/// Prepend padding to a request body, advancing the request cipher once per payload.
struct PaddingSender {
    cipher: PaddingCipher,
    config: PaddingConfig,
    /// The largest request body this connection may send; an empty poll's padding never exceeds it.
    limit: usize,
    /// The cipher's derivation inputs, kept to rebuild it at a rewound keystream position (the CTR wrapper is not Clone).
    key: String,
    cookie: String,
    direction: Vec<u8>,
    /// Header bytes this cipher has encrypted since the last rebuild: the snapshot a front-rejected retry restores.
    consumed: u64,
    /// Random filler for an empty poll's padding frame, bounded by the limit; a payload plan leaves it empty and the caller's body is sent from its own buffer.
    filler: Vec<u8>,
    /// Whether this logical request already drew its empty-poll frame (`empty_poll_size` is `None` when the draw omitted it), held across a retry's replan so the resend keeps the same frame length.
    empty_poll_drawn: bool,
    empty_poll_size: Option<usize>,
}

impl PaddingSender {
    fn new(
        obfuscated_key: &str,
        cookie: &str,
        direction: &[u8],
        config: PaddingConfig,
        limit: usize,
    ) -> Result<Self, String> {
        Ok(Self {
            cipher: padding_cipher(obfuscated_key, cookie, direction)?,
            config,
            limit,
            key: obfuscated_key.to_owned(),
            cookie: cookie.to_owned(),
            direction: direction.to_vec(),
            consumed: 0,
            filler: Vec::new(),
            empty_poll_drawn: false,
            empty_poll_size: None,
        })
    }

    /// The keystream position a retry must restore to resend identical bytes.
    fn snapshot(&self) -> u64 {
        self.consumed
    }

    /// Re-derive the cipher under a renewed cookie, restarting the stream: the next request presents the new cookie, and the server derives its stream from it afresh.
    #[cfg(test)]
    fn rekey(&mut self, cookie: &str) -> Result<(), String> {
        self.cipher = padding_cipher(&self.key, cookie, &self.direction)?;
        cookie.clone_into(&mut self.cookie);
        self.consumed = 0;
        self.finish_plan();
        Ok(())
    }

    /// Rebuild the cipher and fast-forward it to `consumed`, discarding the intervening keystream.
    fn restore(&mut self, consumed: u64) -> Result<(), String> {
        self.cipher = padding_cipher(&self.key, &self.cookie, &self.direction)?;
        self.cipher.seek(consumed);
        self.consumed = consumed;
        Ok(())
    }

    /// A non-empty payload gets the no-padding prefix (the body itself is never refused for size: the shaped limit caps only an empty poll's drawn padding, and a prefix-only frame is valid at any body length); an empty one may be padded or omitted within that limit. The plan carries only the encrypted header: the caller sends the body from its own buffer, so no whole-body copy is made.
    fn plan(&mut self, body: &[u8]) -> Result<PaddingPlan, String> {
        if body.is_empty() {
            let drawn = if self.empty_poll_drawn {
                self.empty_poll_size
            } else {
                let drawn = if coin_probability(self.config.omit) || self.limit <= 3 {
                    None
                } else {
                    let span = self.config.max.saturating_sub(self.config.min) + 1;
                    let size = (self.config.min
                        + usize::try_from(random_below(u64::try_from(span).unwrap_or(1)))
                            .unwrap_or(0))
                    .min(self.limit - 3);
                    Some(size)
                };
                self.empty_poll_drawn = true;
                self.empty_poll_size = drawn;
                drawn
            };
            return match drawn {
                None => {
                    self.filler.clear();
                    Ok(PaddingPlan {
                        header: [0; 3],
                        header_len: 0,
                    })
                }
                Some(size) => {
                    // Fill before touching the keystream: an entropy failure here must leave the cipher position untouched so the snapshot restore stays exact.
                    self.filler.resize(size, 0);
                    crate::entropy::fill(&mut self.filler)
                        .ok_or_else(|| "psiphon meek padding entropy: no entropy".to_owned())?;
                    let mut header = [1u8, (size >> 8) as u8, size as u8];
                    self.cipher.apply_keystream(&mut header);
                    self.consumed += 3;
                    Ok(PaddingPlan {
                        header,
                        header_len: 3,
                    })
                }
            };
        }
        let mut prefix = [0u8];
        self.cipher.apply_keystream(&mut prefix);
        self.consumed += 1;
        self.filler.clear();
        Ok(PaddingPlan {
            header: [prefix[0], 0, 0],
            header_len: 1,
        })
    }

    /// Release the held empty-poll draw once the exchange is done: the next logical request draws afresh. A retry replans before this runs, over a restored cipher, and re-emits the same header.
    fn finish_plan(&mut self) {
        self.empty_poll_drawn = false;
        self.empty_poll_size = None;
    }

    #[cfg(test)]
    fn pad(&mut self, body: &[u8]) -> Result<Vec<u8>, String> {
        let plan = self.plan(body)?;
        let mut out = Vec::with_capacity(plan.header_len as usize + self.filler.len() + body.len());
        out.extend_from_slice(plan.as_slice());
        out.extend_from_slice(&self.filler);
        out.extend_from_slice(body);
        self.finish_plan();
        Ok(out)
    }
}

/// Where a streaming strip sits between padding frames.
#[derive(Clone, Copy)]
enum PadState {
    Prefix,
    Size { filled: u8 },
    Skip { remaining: usize },
    Payload,
}

/// Strip padding from the start of a response body, advancing the response cipher.
struct PaddingReceiver {
    cipher: PaddingCipher,
    state: PadState,
    size_buf: [u8; 2],
    failed: Option<String>,
}

impl PaddingReceiver {
    fn new(obfuscated_key: &str, cookie: &str, direction: &[u8]) -> Result<Self, String> {
        Ok(Self {
            cipher: padding_cipher(obfuscated_key, cookie, direction)?,
            state: PadState::Prefix,
            size_buf: [0; 2],
            failed: None,
        })
    }

    fn poison(&mut self, error: String) -> String {
        self.failed = Some(error.clone());
        error
    }

    /// Feed one wire chunk, writing payload bytes to `sink` as they arrive: padding frames are consumed incrementally, so a response is never buffered whole to be stripped. Cipher advancement matches `strip` byte for byte, whatever the chunk boundaries.
    fn feed<W: Write + ?Sized>(&mut self, mut chunk: &[u8], sink: &mut W) -> Result<(), String> {
        if let Some(error) = &self.failed {
            return Err(error.clone());
        }
        while !chunk.is_empty() {
            match self.state {
                PadState::Prefix => {
                    let mut prefix = [chunk[0]];
                    self.cipher.apply_keystream(&mut prefix);
                    chunk = &chunk[1..];
                    match prefix[0] {
                        0 => self.state = PadState::Payload,
                        1 => self.state = PadState::Size { filled: 0 },
                        _ => {
                            return Err(
                                self.poison("psiphon meek padding: unknown prefix".to_owned())
                            );
                        }
                    }
                }
                PadState::Size { filled } => {
                    let take = (2 - usize::from(filled)).min(chunk.len());
                    self.size_buf[usize::from(filled)..usize::from(filled) + take]
                        .copy_from_slice(&chunk[..take]);
                    chunk = &chunk[take..];
                    let filled = filled + take as u8;
                    if filled < 2 {
                        self.state = PadState::Size { filled };
                    } else {
                        let mut size = self.size_buf;
                        self.cipher.apply_keystream(&mut size);
                        let size = usize::from(u16::from_be_bytes(size));
                        self.state = if size == 0 {
                            PadState::Prefix
                        } else {
                            PadState::Skip { remaining: size }
                        };
                    }
                }
                PadState::Skip { remaining } => {
                    let take = remaining.min(chunk.len());
                    chunk = &chunk[take..];
                    self.state = if take == remaining {
                        PadState::Prefix
                    } else {
                        PadState::Skip {
                            remaining: remaining - take,
                        }
                    };
                }
                PadState::Payload => {
                    sink.write_all(chunk)
                        .map_err(|error| format!("psiphon meek write: {error}"))?;
                    chunk = &[];
                }
            }
        }
        Ok(())
    }

    /// End-of-body check: a body may end at a frame boundary (or never start: an omitted poll), never mid-frame. A clean finish re-arms the prefix state for the next response, whose frames are padded afresh.
    fn finish(&mut self) -> Result<(), String> {
        if let Some(error) = &self.failed {
            return Err(error.clone());
        }
        match self.state {
            PadState::Prefix | PadState::Payload => {
                self.state = PadState::Prefix;
                Ok(())
            }
            PadState::Size { .. } => {
                Err(self.poison("psiphon meek padding: truncated size".to_owned()))
            }
            PadState::Skip { .. } => {
                Err(self.poison("psiphon meek padding: truncated padding".to_owned()))
            }
        }
    }

    /// The frame header was fully consumed (payload or padding-skip in progress): a resumed fresh padded response can be framed from here without touching the cipher.
    fn header_complete(&self) -> bool {
        matches!(self.state, PadState::Payload | PadState::Skip { .. })
    }

    /// Re-arm for a fresh padded response on the same cipher: only sound once the previous header was fully consumed, so both sides' keystreams still agree.
    fn reset_framing(&mut self) {
        self.state = PadState::Prefix;
        self.failed = None;
    }

    #[cfg(test)]
    fn strip<'a>(&mut self, body: &'a [u8]) -> Result<&'a [u8], String> {
        let mut at = 0;
        loop {
            if at >= body.len() {
                return Ok(&[]);
            }
            let mut prefix = [body[at]];
            self.cipher.apply_keystream(&mut prefix);
            at += 1;
            match prefix[0] {
                0 => return Ok(&body[at..]),
                1 => {
                    let Some(size) = body.get(at..at + 2) else {
                        return Err("psiphon meek padding: truncated size".to_owned());
                    };
                    let mut size = [size[0], size[1]];
                    self.cipher.apply_keystream(&mut size);
                    at += 2;
                    let size = usize::from(u16::from_be_bytes(size));
                    if at + size > body.len() {
                        return Err("psiphon meek padding: truncated padding".to_owned());
                    }
                    at += size;
                }
                _ => return Err("psiphon meek padding: unknown prefix".to_owned()),
            }
        }
    }
}

/// A `Write` that strips padding frames from wire chunks into the real sink, keeping the protocol error for the caller (the body readers collapse sink errors to a generic stream failure).
struct StripWriter<'a, W: Write + ?Sized> {
    receiver: &'a mut PaddingReceiver,
    sink: &'a mut W,
    error: Option<String>,
}

impl<W: Write + ?Sized> Write for StripWriter<'_, W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self.receiver.feed(buf, self.sink) {
            Ok(()) => Ok(buf.len()),
            Err(error) => {
                self.error = Some(error);
                Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "psiphon meek padding",
                ))
            }
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.sink.flush()
    }
}

/// The response sink for one round trip: raw, or stripping padding frames into the raw sink.
enum BodySink<'a, W: Write + ?Sized> {
    Raw(&'a mut W),
    Strip(StripWriter<'a, W>),
}

impl<W: Write + ?Sized> Write for BodySink<'_, W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Raw(sink) => sink.write(buf),
            Self::Strip(writer) => writer.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Self::Raw(sink) => sink.flush(),
            Self::Strip(writer) => writer.flush(),
        }
    }
}

/// One random coin with the given probability.
fn coin_probability(probability: f64) -> bool {
    if probability <= 0.0 {
        return false;
    }
    if probability >= 1.0 {
        return true;
    }
    f64::from(u16::from_be_bytes(dial_random::<2>())) / 65_536.0 < probability
}

/// A random value in `0..bound`.
fn random_below(bound: u64) -> u64 {
    if bound <= 1 {
        return 0;
    }
    u64::from_be_bytes(dial_random::<8>()) % bound
}

/// The reference's alternate cookie name: two to ten characters from `[a-z_]`.
fn alternate_cookie_name() -> String {
    let length = 2 + usize::from(dial_random::<1>()[0]) % 9;
    (0..length)
        .map(|_| {
            let draw = dial_random::<1>()[0] % 27;
            if draw == 26 {
                '_'
            } else {
                char::from(b'a' + draw)
            }
        })
        .collect()
}

/// Choose the reference's per-connection meek values from the lane shape.
fn profile(shape: &TlsShape, protocol: &str) -> Profile {
    let cookie_name = if coin_probability(shape.meek_alternate_cookie_name) {
        alternate_cookie_name()
    } else {
        char::from(b'A' + dial_random::<1>()[0] % 26).to_string()
    };
    let content_type = if coin_probability(shape.meek_alternate_content_type) {
        ALTERNATE_CONTENT_TYPES[usize::from(dial_random::<1>()[0]) % ALTERNATE_CONTENT_TYPES.len()]
    } else {
        ALTERNATE_CONTENT_TYPES[0]
    };
    let shaped = shape.meek_traffic_shaping_protocols.is_empty()
        || shape
            .meek_traffic_shaping_protocols
            .iter()
            .any(|name| name == protocol || name == &cookie_protocol(protocol));
    let (request_limit, redial_tls) = if shaped && coin_probability(shape.meek_traffic_shaping) {
        let low = shape.meek_min_limit_request.clamp(1, MAX_REQUEST_PAYLOAD);
        let high = shape
            .meek_max_limit_request
            .clamp(1, MAX_REQUEST_PAYLOAD)
            .max(low);
        let request_limit = low
            + usize::try_from(random_below(u64::try_from(high - low).unwrap_or(0) + 1))
                .unwrap_or(0);
        (request_limit, shape.meek_redial_tls)
    } else {
        (MAX_REQUEST_PAYLOAD, 0.0)
    };
    let payload_padding =
        if protocol.contains("MEEK") && coin_probability(shape.meek_payload_padding) {
            let min = shape.meek_payload_padding_min.min(65_533);
            Some(PaddingConfig {
                omit: shape.meek_payload_padding_omit,
                min,
                max: shape.meek_payload_padding_max.min(65_533).max(min),
            })
        } else {
            None
        };
    let request_limit = if payload_padding.is_some() {
        request_limit.saturating_sub(1).max(1)
    } else {
        request_limit
    };
    let user_agent = if coin_probability(shape.user_agent_probability) {
        crate::psiphon_user_agent::generate()
    } else {
        String::new()
    };
    Profile {
        cookie_name,
        content_type,
        request_limit,
        redial_tls,
        payload_padding,
        user_agent,
    }
}

/// Choose the HTTP/1 response body chunk size for the active buffer limit.
fn response_read_chunk(limit: bool) -> usize {
    if limit {
        LIMITED_READ_CHUNK
    } else {
        crate::foxy_account::DEFAULT_READ_CHUNK
    }
}

/// Choose the HTTP/3 response body chunk size for the active buffer limit.
fn h3_read_chunk(limit: bool) -> usize {
    if limit { LIMITED_READ_CHUNK } else { 16 * 1024 }
}

fn quic_verification_supported(meek: &Meek) -> Result<(), String> {
    if meek.verify_server_names.is_empty() && meek.verify_pins.is_empty() {
        return Ok(());
    }
    Err("psiphon meek: QUIC cannot enforce verifyServerNames or verifyPins".to_owned())
}

/// One server entry's meek front.
#[derive(Debug, Clone)]
#[allow(clippy::struct_excessive_bools)]
pub(crate) struct Meek {
    pub(crate) dial: String,
    pub(crate) port: u16,
    pub(crate) host: String,
    pub(crate) sni: String,
    pub(crate) sni_locked: bool,
    pub(crate) public_key: String,
    pub(crate) obfuscated_key: String,
    pub(crate) disable_sni: bool,
    pub(crate) alpn: Vec<Vec<u8>>,
    pub(crate) fronts: Vec<(String, u16)>,
    pub(crate) hosts: Vec<String>,
    pub(crate) https: bool,
    pub(crate) quic: bool,
    pub(crate) fronted: bool,
    pub(crate) protocol: &'static str,
    pub(crate) provider_id: Option<String>,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) dns: Vec<SocketAddr>,
    pub(crate) verify_server_names: Vec<String>,
    pub(crate) verify_pins: Vec<String>,
    pub(crate) shape: std::sync::Arc<TlsShape>,
}

impl Meek {
    /// The name a TLS front is verified against: the entry's fronting name, then a dialled DNS
    /// name, then its cover host. An IP literal is only the last resort, because rustls
    /// refuses an empty name and an IP name carries no SNI. With SNI disabled the dialled IP
    /// suppresses the extension while still giving rustls a name it accepts.
    fn tls_name(&self, address: Option<IpAddr>) -> String {
        if self.disable_sni {
            return address.map_or_else(|| "0.0.0.0".to_owned(), |address| address.to_string());
        }
        if let Ok(ip) = self.sni.parse::<IpAddr>() {
            return ip.to_string();
        }
        let mut literal = None;
        for name in [&self.sni, &self.dial, &self.host] {
            if name.is_empty() {
                continue;
            }
            if name.parse::<IpAddr>().is_ok() {
                literal.get_or_insert(name.as_str());
                continue;
            }
            if rustls::pki_types::ServerName::try_from(name.as_str()).is_ok() {
                return name.to_owned();
            }
        }
        literal
            .map(str::to_owned)
            .or_else(|| address.map(|address| address.to_string()))
            .unwrap_or_else(|| "0.0.0.0".to_owned())
    }
}

/// Start the loopback relay and return the socket the SSH handshake rides.
pub(crate) fn connect(
    meek: &Meek,
    timeout: Duration,
    proxy: Option<&Proxy>,
    dns: &crate::psiphon_dns::Config,
    limit_buffer_sizes: bool,
) -> Result<TcpStream, String> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .map_err(|error| format!("psiphon meek listener: {error}"))?;
    let address = listener
        .local_addr()
        .map_err(|error| format!("psiphon meek listener: {error}"))?;
    let local = ferrox_core::tcp::connect_timeout(&address, timeout)
        .map_err(|error| format!("psiphon meek loopback: {error}"))?;
    local
        .set_nodelay(true)
        .and_then(|()| local.set_read_timeout(Some(timeout)))
        .and_then(|()| local.set_write_timeout(Some(timeout)))
        .map_err(|error| format!("psiphon meek loopback: {error}"))?;
    let config = meek.clone();
    let proxy = proxy.cloned();
    let dns = dns.clone();
    let seed = current_dial_seed();
    crate::psiphon::dial_thread("psiphon-meek")
        .spawn(move || {
            let _scope = seed.map(dial_seed_scope);
            match listener.accept() {
                Ok((socket, _)) => {
                    if let Err(why) = relay(
                        socket,
                        &config,
                        proxy.as_ref(),
                        timeout,
                        &dns,
                        limit_buffer_sizes,
                    ) {
                        eprintln!("psiphon: fronted-meek relay: {why}");
                    }
                }
                Err(why) => eprintln!("psiphon: fronted-meek accept: {why}"),
            }
        })
        .map_err(|error| format!("psiphon meek thread: {error}"))?;
    Ok(local)
}

/// Start the loopback relay over an in-proxy WebRTC stream.
pub(crate) fn connect_inproxy(
    stream: WebRtcStream,
    meek: &Meek,
    timeout: Duration,
    limit_buffer_sizes: bool,
) -> Result<TcpStream, String> {
    let transport = if meek.quic {
        quic_verification_supported(meek)?;
        stream.set_timeout(Some(timeout));
        let server_name = if meek.disable_sni {
            String::new()
        } else {
            meek.tls_name(None)
        };
        MeekStream::H3(Box::new(crate::psiphon_h3::H3::connect_over(
            stream,
            &meek.dial,
            &server_name,
            timeout,
        )?))
    } else if meek.https {
        stream.set_timeout(Some(timeout));
        let server_name = meek.tls_name(None);
        let fragment = server_name.parse::<IpAddr>().is_err()
            && meek.shape.fragment_client_hello(meek.protocol);
        let verify = !meek.verify_server_names.is_empty() || !meek.verify_pins.is_empty();
        if verify && meek.shape.disable_system_root_cas {
            return Err(
                "psiphon meek: DisableSystemRootCAs cannot be combined with verification"
                    .to_owned(),
            );
        }
        let roots = if verify {
            meek.shape.roots.load()?
        } else {
            Vec::new().into()
        };
        let fingerprint = meek
            .shape
            .fingerprint(meek.fronted, meek.provider_id.as_deref());
        let config = TlsConfig {
            omit_sni: meek.disable_sni,
            server_name,
            alpn: vec![b"http/1.1".to_vec()].into(),
            roots,
            insecure: !verify,
            verify_names: if verify {
                std::sync::Arc::from(meek.verify_server_names.clone())
            } else {
                std::sync::Arc::from([])
            },
            pins: ferrox_core::foxy::pin::Pins::parse_checked(meek.verify_pins.clone())
                .ok_or_else(|| {
                    "psiphon meek: verifyPins names a pin that is not base64 over 32 bytes"
                        .to_owned()
                })?,
            resumption: true,
            fingerprint: Some(fingerprint),
            omit_session_id: meek.shape.omit_session_id(fingerprint),
            padding: meek.shape.padding(),
            obfuscated_ticket: meek
                .shape
                .obfuscated_ticket(meek.protocol, &meek.obfuscated_key)?,
            ..TlsConfig::default()
        };
        let stream = crate::psiphon_fragment::TlsHelloFragmentor::new(stream, fragment);
        let mut tls = ferrox_core::tls::connect(&config, stream)
            .map_err(|error| format!("psiphon meek tls {}: {error}", meek.sni))?;
        tls.handshake()
            .map_err(|error| format!("psiphon meek handshake {}: {error}", meek.sni))?;
        MeekStream::TlsWebRtc(tls)
    } else {
        MeekStream::WebRtc(stream)
    };
    start_relay(meek, timeout, transport, limit_buffer_sizes)
}

pub(crate) fn connect_inproxy_quic(
    stream: crate::psiphon_quic::QuicStream,
    meek: &Meek,
    timeout: Duration,
    limit_buffer_sizes: bool,
) -> Result<TcpStream, String> {
    let transport = if meek.quic {
        quic_verification_supported(meek)?;
        stream.set_timeout(Some(timeout));
        let server_name = if meek.disable_sni {
            String::new()
        } else {
            meek.tls_name(None)
        };
        MeekStream::H3(Box::new(crate::psiphon_h3::H3::connect_reliable(
            stream,
            &meek.dial,
            &server_name,
            timeout,
        )?))
    } else if meek.https {
        stream.set_timeout(Some(timeout));
        let server_name = meek.tls_name(None);
        let fragment = server_name.parse::<IpAddr>().is_err()
            && meek.shape.fragment_client_hello(meek.protocol);
        let verify = !meek.verify_server_names.is_empty() || !meek.verify_pins.is_empty();
        if verify && meek.shape.disable_system_root_cas {
            return Err(
                "psiphon meek: DisableSystemRootCAs cannot be combined with verification"
                    .to_owned(),
            );
        }
        let roots = if verify {
            meek.shape.roots.load()?
        } else {
            Vec::new().into()
        };
        let fingerprint = meek
            .shape
            .fingerprint(meek.fronted, meek.provider_id.as_deref());
        let config = TlsConfig {
            omit_sni: meek.disable_sni,
            server_name,
            alpn: vec![b"http/1.1".to_vec()].into(),
            roots,
            insecure: !verify,
            verify_names: if verify {
                std::sync::Arc::from(meek.verify_server_names.clone())
            } else {
                std::sync::Arc::from([])
            },
            pins: ferrox_core::foxy::pin::Pins::parse_checked(meek.verify_pins.clone())
                .ok_or_else(|| {
                    "psiphon meek: verifyPins names a pin that is not base64 over 32 bytes"
                        .to_owned()
                })?,
            resumption: true,
            fingerprint: Some(fingerprint),
            omit_session_id: meek.shape.omit_session_id(fingerprint),
            padding: meek.shape.padding(),
            obfuscated_ticket: meek
                .shape
                .obfuscated_ticket(meek.protocol, &meek.obfuscated_key)?,
            ..TlsConfig::default()
        };
        let stream = crate::psiphon_fragment::TlsHelloFragmentor::new(stream, fragment);
        let mut tls = ferrox_core::tls::connect(&config, stream)
            .map_err(|error| format!("psiphon meek tls {}: {error}", meek.sni))?;
        tls.handshake()
            .map_err(|error| format!("psiphon meek handshake {}: {error}", meek.sni))?;
        MeekStream::TlsQuic(tls)
    } else {
        MeekStream::Quic(stream)
    };
    start_relay(meek, timeout, transport, limit_buffer_sizes)
}

/// Send one request over a fresh fronted stream and return its response body.
#[allow(
    dead_code,
    reason = "kept as the one-shot entry the bounded variant wraps; bounded callers use post_bounded"
)]
pub(crate) fn post(
    meek: &Meek,
    path: &'static str,
    endpoint: Option<&'static str>,
    body: &[u8],
    timeout: Duration,
    proxy: Option<&Proxy>,
    dns: &crate::psiphon_dns::Config,
) -> Result<Vec<u8>, String> {
    let mut http =
        MeekHttp::new(meek.clone(), proxy.cloned(), timeout, path, endpoint)?.with_dns(dns.clone());
    http.round_trip(body)
}

/// `post` with an explicit reply bound for callers whose payload has a tighter known ceiling than the one-shot wire cap.
#[allow(clippy::too_many_arguments)]
pub(crate) fn post_bounded(
    meek: &Meek,
    path: &'static str,
    endpoint: Option<&'static str>,
    body: &[u8],
    timeout: Duration,
    proxy: Option<&Proxy>,
    dns: &crate::psiphon_dns::Config,
    max_body: usize,
) -> Result<Vec<u8>, String> {
    let mut http =
        MeekHttp::new(meek.clone(), proxy.cloned(), timeout, path, endpoint)?.with_dns(dns.clone());
    http.round_trip_bounded(body, max_body)
}

fn start_relay(
    meek: &Meek,
    timeout: Duration,
    transport: MeekStream,
    limit_buffer_sizes: bool,
) -> Result<TcpStream, String> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .map_err(|error| format!("psiphon meek listener: {error}"))?;
    let address = listener
        .local_addr()
        .map_err(|error| format!("psiphon meek listener: {error}"))?;
    let local = ferrox_core::tcp::connect_timeout(&address, timeout)
        .map_err(|error| format!("psiphon meek loopback: {error}"))?;
    local
        .set_nodelay(true)
        .and_then(|()| local.set_read_timeout(Some(timeout)))
        .and_then(|()| local.set_write_timeout(Some(timeout)))
        .map_err(|error| format!("psiphon meek loopback: {error}"))?;
    let config = meek.clone();
    let seed = current_dial_seed();
    crate::psiphon::dial_thread("psiphon-meek")
        .spawn(move || {
            let _scope = seed.map(dial_seed_scope);
            match listener.accept() {
                Ok((socket, _)) => {
                    if let Err(why) =
                        relay_stream(socket, &config, timeout, transport, limit_buffer_sizes)
                    {
                        eprintln!("psiphon: in-proxy-meek relay: {why}");
                    }
                }
                Err(why) => eprintln!("psiphon: in-proxy-meek accept: {why}"),
            }
        })
        .map_err(|error| format!("psiphon meek thread: {error}"))?;
    Ok(local)
}

/// Carry the fronted meek relay until the local stream closes.
fn relay(
    mut local: TcpStream,
    meek: &Meek,
    proxy: Option<&Proxy>,
    timeout: Duration,
    dns: &crate::psiphon_dns::Config,
    limit_buffer_sizes: bool,
) -> Result<(), String> {
    local
        .set_write_timeout(Some(timeout))
        .map_err(|error| format!("psiphon meek socket: {error}"))?;
    let mut http = MeekHttp::new(meek.clone(), proxy.cloned(), timeout, "/", None)?
        .with_dns(dns.clone())
        .with_limit_buffer_sizes(limit_buffer_sizes);
    let mut buffer = vec![0u8; http.request_limit()];
    let mut poll_state = Poll::new();
    let trace = std::env::var_os("AETHER_PSIPHON_TRACE_FLOWS").is_some();
    let id = RELAY_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut polls = 0u32;
    let mut applied_wait: Option<Duration> = None;
    if trace {
        eprintln!("psiphon: relay {id} start");
    }
    loop {
        // After data flowed, poll again at once instead of waiting out the poll interval.
        let wait = poll_state.wait();
        if applied_wait != Some(wait) {
            local
                .set_read_timeout(Some(wait))
                .map_err(|error| format!("psiphon meek socket: {error}"))?;
            applied_wait = Some(wait);
        }
        let body = match local.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => &buffer[..read],
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) =>
            {
                &[]
            }
            Err(error) => return Err(format!("psiphon meek read: {error}")),
        };
        let reply = http.round_trip_to(body, &mut local)?;
        if trace && (!body.is_empty() || reply > 0) {
            eprintln!("psiphon: relay {id} in {} out {reply}", body.len());
        } else if trace {
            polls = polls.wrapping_add(1);
            if polls.is_multiple_of(100) {
                eprintln!("psiphon: relay {id} poll {polls}");
            }
        }
        poll_state.note(body.is_empty(), reply == 0);
    }
    if trace {
        eprintln!("psiphon: relay {id} end");
    }
    Ok(())
}

/// Carry a preconnected in-proxy meek relay until the local stream closes.
fn relay_stream(
    mut local: TcpStream,
    meek: &Meek,
    timeout: Duration,
    transport: MeekStream,
    limit_buffer_sizes: bool,
) -> Result<(), String> {
    local
        .set_write_timeout(Some(timeout))
        .map_err(|error| format!("psiphon meek socket: {error}"))?;
    let mut http = MeekHttp::new_over(meek.clone(), timeout, "/", transport)?
        .with_limit_buffer_sizes(limit_buffer_sizes);
    let mut buffer = vec![0u8; http.request_limit()];
    let mut poll_state = Poll::new();
    let mut applied_wait: Option<Duration> = None;
    loop {
        let wait = poll_state.wait();
        if applied_wait != Some(wait) {
            local
                .set_read_timeout(Some(wait))
                .map_err(|error| format!("psiphon meek socket: {error}"))?;
            applied_wait = Some(wait);
        }
        let body = match local.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => &buffer[..read],
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) =>
            {
                &[]
            }
            Err(error) => return Err(format!("psiphon meek read: {error}")),
        };
        let reply = http.round_trip_to(body, &mut local)?;
        poll_state.note(body.is_empty(), reply == 0);
    }
    Ok(())
}

/// A TCP stream with or without the fragmentor beneath TLS.
enum FragmentOrTcp {
    Tcp(TcpStream),
    Fragment(crate::psiphon_fragment::FragmentStream),
}

/// A plain TCP or TLS stream carrying meek HTTP.
enum MeekStream {
    Plain(TcpStream),
    Fragment(crate::psiphon_fragment::FragmentStream),
    Tls(ClientSession<crate::psiphon_fragment::TlsHelloFragmentor<TcpStream>>),
    TlsFragment(
        ClientSession<
            crate::psiphon_fragment::TlsHelloFragmentor<crate::psiphon_fragment::FragmentStream>,
        >,
    ),
    WebRtc(WebRtcStream),
    TlsWebRtc(ClientSession<crate::psiphon_fragment::TlsHelloFragmentor<WebRtcStream>>),
    Quic(crate::psiphon_quic::QuicStream),
    TlsQuic(
        ClientSession<crate::psiphon_fragment::TlsHelloFragmentor<crate::psiphon_quic::QuicStream>>,
    ),
    H3(Box<crate::psiphon_h3::H3>),
}

impl Read for MeekStream {
    /// Read from the plain or TLS stream.
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(stream) => stream.read(buf),
            Self::Fragment(stream) => stream.read(buf),
            Self::Tls(stream) => stream.read(buf),
            Self::TlsFragment(stream) => stream.read(buf),
            Self::WebRtc(stream) => stream.read(buf),
            Self::TlsWebRtc(stream) => stream.read(buf),
            Self::Quic(stream) => stream.read(buf),
            Self::TlsQuic(stream) => stream.read(buf),
            Self::H3(_) => Err(std::io::Error::other("psiphon h3 is not a byte stream")),
        }
    }
}

impl Write for MeekStream {
    /// Write to the plain or TLS stream.
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(stream) => stream.write(buf),
            Self::Fragment(stream) => stream.write(buf),
            Self::Tls(stream) => stream.write(buf),
            Self::TlsFragment(stream) => stream.write(buf),
            Self::WebRtc(stream) => stream.write(buf),
            Self::TlsWebRtc(stream) => stream.write(buf),
            Self::Quic(stream) => stream.write(buf),
            Self::TlsQuic(stream) => stream.write(buf),
            Self::H3(_) => Err(std::io::Error::other("psiphon h3 is not a byte stream")),
        }
    }

    /// Flush the plain or TLS stream.
    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Self::Plain(stream) => stream.flush(),
            Self::Fragment(stream) => stream.flush(),
            Self::Tls(stream) => stream.flush(),
            Self::TlsFragment(stream) => stream.flush(),
            Self::WebRtc(stream) => stream.flush(),
            Self::TlsWebRtc(stream) => stream.flush(),
            Self::Quic(stream) => stream.flush(),
            Self::TlsQuic(stream) => stream.flush(),
            Self::H3(_) => Ok(()),
        }
    }
}

impl MeekStream {
    /// The head and the caller's body in one completion: one TLS record, and the body is never
    /// staged in a request buffer first.
    fn write_parts(&mut self, parts: &[&[u8]]) -> std::io::Result<()> {
        match self {
            Self::Plain(stream) => crate::proxy::write_all_parts::<2>(stream, parts),
            Self::Fragment(stream) => crate::proxy::write_all_parts::<2>(stream, parts),
            Self::Tls(stream) => stream.write_all_slices(parts),
            Self::TlsFragment(stream) => stream.write_all_slices(parts),
            Self::WebRtc(stream) => crate::proxy::write_all_parts::<2>(stream, parts),
            Self::TlsWebRtc(stream) => stream.write_all_slices(parts),
            Self::Quic(stream) => crate::proxy::write_all_parts::<2>(stream, parts),
            Self::TlsQuic(stream) => stream.write_all_slices(parts),
            Self::H3(_) => Err(std::io::Error::other("psiphon h3 is not a byte stream")),
        }
    }

    /// Both socket timeouts on the stream under any wrapper.
    fn set_timeout(&mut self, timeout: Duration) -> Result<(), String> {
        match self {
            Self::Plain(stream) => MeekHttp::set_timeouts(stream, timeout),
            Self::Fragment(stream) => {
                // The fragmentor's pauses sleep in-thread, where SO_SNDTIMEO cannot interrupt them: arm its own deadline so a pause is bounded by the same budget.
                stream.set_deadline(Some(request_deadline(timeout)));
                MeekHttp::set_timeouts(stream.get_ref(), timeout)
            }
            Self::Tls(stream) => MeekHttp::set_timeouts(stream.get_ref().inner(), timeout),
            Self::TlsFragment(stream) => {
                stream
                    .get_ref()
                    .inner()
                    .set_deadline(Some(request_deadline(timeout)));
                MeekHttp::set_timeouts(stream.get_ref().inner().get_ref(), timeout)
            }
            Self::WebRtc(stream) => {
                stream.set_timeout(Some(timeout));
                Ok(())
            }
            Self::TlsWebRtc(stream) => {
                stream.get_ref().inner().set_timeout(Some(timeout));
                Ok(())
            }
            Self::Quic(stream) => {
                stream.set_timeout(Some(timeout));
                Ok(())
            }
            Self::TlsQuic(stream) => {
                stream.get_ref().inner().set_timeout(Some(timeout));
                Ok(())
            }
            Self::H3(_) => Ok(()),
        }
    }

    /// Whether the peer closed the stream.
    fn peer_closed(&self) -> bool {
        let stream = match self {
            Self::Plain(stream) => stream,
            Self::Fragment(stream) => stream.get_ref(),
            Self::Tls(stream) if stream.closed() => return true,
            Self::Tls(stream) => stream.get_ref().inner(),
            Self::TlsFragment(stream) if stream.closed() => return true,
            Self::TlsFragment(stream) => stream.get_ref().inner().get_ref(),
            Self::WebRtc(_) | Self::Quic(_) | Self::TlsQuic(_) => return false,
            Self::TlsWebRtc(stream) => return stream.closed(),
            Self::H3(h3) => return h3.is_closed(),
        };
        if stream.set_nonblocking(true).is_err() {
            return false;
        }
        let mut byte = [0u8; 1];
        let closed = match stream.peek(&mut byte) {
            Ok(0) => true,
            Err(error) => matches!(
                error.kind(),
                std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
            ),
            _ => false,
        };
        let _ = stream.set_nonblocking(false);
        closed
    }
}

/// The protocols the reference wraps in its HTTP request transformer.
fn uses_http_transform(protocol: &str) -> bool {
    matches!(
        protocol,
        "UNFRONTED-MEEK-OSSH"
            | "UNFRONTED-MEEK-HTTP-OSSH"
            | "FRONTED-MEEK-HTTP-OSSH"
            | "FRONTED-MEEK-CDN-HTTP-OSSH"
    )
}

/// The HTTP transform this connection selected, or `None` for a non-HTTP or untransformed dial.
fn http_transform(meek: &Meek) -> Option<std::sync::Arc<Vec<crate::psiphon_dns::Transform>>> {
    if !uses_http_transform(meek.protocol) {
        return None;
    }
    meek.shape
        .http_transform(meek.fronted, meek.provider_id.as_deref())
}

/// A stream whose every read and write must finish before one request deadline.
struct DeadlineStream<'a> {
    stream: &'a mut MeekStream,
    deadline: Instant,
    armed_at: Option<Instant>,
}

impl DeadlineStream<'_> {
    /// The request budget left, armed on the stream before the next syscall.
    fn arm(&mut self) -> std::io::Result<()> {
        let now = Instant::now();
        let left = self.deadline.saturating_duration_since(now);
        if left.is_zero() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "psiphon meek request deadline",
            ));
        }
        // Segment reads land microseconds apart under one deadline; skip the sockopts until a millisecond has passed. A trickling peer spaces reads past that window and still re-arms against the same expiry above.
        if self
            .armed_at
            .is_some_and(|at| now.saturating_duration_since(at) < Duration::from_millis(1))
        {
            return Ok(());
        }
        self.stream
            .set_timeout(left)
            .map_err(std::io::Error::other)?;
        self.armed_at = Some(now);
        Ok(())
    }

    fn write_parts(&mut self, parts: &[&[u8]]) -> std::io::Result<()> {
        self.arm()?;
        self.stream.write_parts(parts).map_err(expired_as_timed_out)
    }
}

/// A configured timeout is caller data, so a value too large for `Instant`
/// must not panic; such a budget is effectively unbounded for one request.
fn request_deadline(timeout: Duration) -> Instant {
    Instant::now()
        .checked_add(timeout)
        .unwrap_or_else(|| Instant::now() + Duration::from_hours(100 * 365 * 24))
}

/// The armed socket timeout reports `WouldBlock` on Unix, including macOS;
/// after `arm` that means the request deadline fired.
fn expired_as_timed_out(error: std::io::Error) -> std::io::Error {
    if error.kind() == std::io::ErrorKind::WouldBlock {
        return std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "psiphon meek request deadline",
        );
    }
    error
}

impl Read for DeadlineStream<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.arm()?;
        self.stream.read(buf).map_err(expired_as_timed_out)
    }
}

impl Write for DeadlineStream<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.arm()?;
        self.stream.write(buf).map_err(expired_as_timed_out)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.arm()?;
        self.stream.flush().map_err(expired_as_timed_out)
    }
}

/// A reply sink that knows whether any byte reached it, so a retry cannot duplicate a body.
struct CountingWriter<'a, W: Write + ?Sized> {
    inner: &'a mut W,
    written: usize,
    /// Cumulative stripped-payload budget across every attempt of one logical request: a Range resume must not reset the caller's cap, or a front replaying a full body per attempt multiplies it by the retry count.
    max_total: Option<usize>,
    exceeded: bool,
}

impl<W: Write + ?Sized> Write for CountingWriter<'_, W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if let Some(cap) = self.max_total {
            let allowance = cap.saturating_sub(self.written);
            if allowance == 0 {
                self.exceeded = true;
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "psiphon meek response exceeds the byte bound",
                ));
            }
            let take = buf.len().min(allowance);
            let written = self.inner.write(&buf[..take])?;
            self.written += written;
            if written < take {
                return Ok(written);
            }
            if take < buf.len() {
                // The budget is now exactly spent with bytes remaining: the caller's next write trips `exceeded` above; report the short write so `write_all` loops into it.
                self.exceeded = true;
            }
            return Ok(written);
        }
        let written = self.inner.write(buf)?;
        self.written += written;
        Ok(written)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

#[allow(clippy::struct_excessive_bools)]
pub(crate) struct MeekHttp {
    meek: Meek,
    proxy: Option<Proxy>,
    timeout: Duration,
    deadline: Option<Instant>,
    path: &'static str,
    stream: Option<MeekStream>,
    cookie: Option<(String, String)>,
    cookie_header: Option<String>,
    profile: Profile,
    request_padding: Option<PaddingSender>,
    response_padding: Option<PaddingReceiver>,
    http_transform: Option<std::sync::Arc<Vec<crate::psiphon_dns::Transform>>>,
    front_index: usize,
    pinned: bool,
    alpn_warned: bool,
    preconnected: bool,
    limit_buffer_sizes: bool,
    dns: crate::psiphon_dns::Config,
    /// Dedicated header template built once at construction from the immutable `meek.headers` + profile defaults (excluding Host value `host` and Cookie): per-poll work is a clone, not a rebuild. Cookie rotates via `absorb_cookie` and is never templated.
    header_template: Vec<(String, String)>,
    /// Lower-cased-name form of the template for H3 (built once; Range/Cookie still append per request).
    header_lowered: Vec<(String, String)>,
    /// `host` override captured from templating (a Host header in the configured headers), or the dial host default applied at use.
    header_host: Option<String>,
    /// Joined Cookie parts that came from the configured headers themselves (the rotating session cookie appends after these).
    own_cookie: String,
    /// Candidate addresses named by a test instead of a live resolver.
    #[cfg(test)]
    injected_addresses: Option<Vec<SocketAddr>>,
}

/// Why one meek request failed; a front rejection never carried the body.
#[allow(clippy::struct_excessive_bools)]
struct MeekFailure {
    message: String,
    rejected: bool,
    server_error: bool,
    /// Nothing was written on this attempt (dial/budget/transform failure before the request): restoring the pre-plan snapshot is exact, unlike a failure after the origin may have consumed the frame.
    unsent: bool,
    retry_after: Option<Duration>,
    /// The origin answered with an accepted status: it consumed our request payload (and part of its reply may already be delivered), so a retry resumes with `Range` instead of resending.
    responded: bool,
}

impl MeekFailure {
    fn rejected(status: u16) -> Self {
        Self {
            unsent: false,
            message: format!("psiphon meek status {status}"),
            // Edge-generated statuses (auth, routing, misdirection, throttling, oversized head) prove the body never reached the origin's padding cipher. 404/408 are excluded: both are classic origin responses after the padding was stripped, so an identical resend would decrypt at the wrong position. A 5xx may have been forwarded (origin advanced), so its identical resend would desync; it is retryable only for an empty poll with nothing encrypted, per the retry predicate.
            rejected: matches!(status, 400 | 403 | 405 | 407 | 421 | 429 | 431),
            server_error: (500..=599).contains(&status),
            retry_after: None,
            responded: false,
        }
    }

    fn rejected_with(status: u16, headers: &[(String, String)]) -> Self {
        let mut failure = Self::rejected(status);
        failure.retry_after = headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("retry-after"))
            .and_then(|(_, value)| value.trim().parse::<u64>().ok())
            .map(|seconds| Duration::from_secs(seconds).min(Duration::from_secs(60)));
        failure
    }
}

impl From<String> for MeekFailure {
    fn from(message: String) -> Self {
        Self {
            message,
            rejected: false,
            server_error: false,
            unsent: false,
            retry_after: None,
            responded: false,
        }
    }
}

impl MeekFailure {
    /// A failure before any request byte was written on this attempt.
    fn unsent(message: String) -> Self {
        Self {
            unsent: true,
            ..Self::from(message)
        }
    }
}

/// Build the immutable header template + lowered form + host override + own-cookie join from a config's headers and profile. Excludes Host (returned separately) and Cookie (own parts joined, session cookie appended at use).
#[allow(clippy::type_complexity)]
fn build_header_template(
    meek_headers: &[(String, String)],
    profile: &Profile,
) -> (
    Vec<(String, String)>,
    Vec<(String, String)>,
    Option<String>,
    String,
) {
    let mut host: Option<String> = None;
    let mut headers: Vec<(String, String)> = Vec::with_capacity(meek_headers.len() + 4);
    let mut cookie_parts: Vec<String> = Vec::new();
    for (name, value) in meek_headers {
        if name.eq_ignore_ascii_case("host") {
            host = Some(value.clone());
        } else if name.eq_ignore_ascii_case("user-agent") && value.is_empty() {
            // Omitted by design (an empty configured agent never sends).
        } else if name.eq_ignore_ascii_case("cookie") {
            cookie_parts.push(value.clone());
        } else if !headers
            .iter()
            .any(|(have, _)| have.eq_ignore_ascii_case(name))
        {
            headers.push((name.clone(), value.clone()));
        }
    }
    for (name, value) in [
        ("Content-Type", profile.content_type),
        ("User-Agent", profile.user_agent.as_str()),
        ("Accept", "*/*"),
        ("Connection", "keep-alive"),
    ] {
        if !value.is_empty()
            && !headers
                .iter()
                .any(|(have, _)| have.eq_ignore_ascii_case(name))
        {
            headers.push((name.to_owned(), value.to_owned()));
        }
    }
    let lowered = headers
        .iter()
        .map(|(name, value)| (name.to_ascii_lowercase(), value.clone()))
        .collect();
    (headers, lowered, host, cookie_parts.join("; "))
}

impl MeekHttp {
    /// Build a meek HTTP client from an entry and optional proxy.
    fn new(
        meek: Meek,
        proxy: Option<Proxy>,
        timeout: Duration,
        path: &'static str,
        endpoint: Option<&'static str>,
    ) -> Result<Self, String> {
        let chosen = profile(&meek.shape, meek.protocol);
        let transform = http_transform(&meek);
        let padding = chosen.payload_padding.filter(|_| endpoint.is_none());
        let cookie = Some(make_cookie(
            &meek,
            endpoint,
            &chosen.cookie_name,
            padding.is_some(),
        )?);
        let (request_padding, response_padding) = match (&cookie, padding) {
            (Some((_, value)), Some(config)) => (
                Some(PaddingSender::new(
                    &meek.obfuscated_key,
                    value,
                    b"meek-payload-padding-requests",
                    config,
                    chosen.request_limit,
                )?),
                Some(PaddingReceiver::new(
                    &meek.obfuscated_key,
                    value,
                    b"meek-payload-padding-responses",
                )?),
            ),
            _ => (None, None),
        };
        let dns = crate::psiphon_dns::Config::from_servers(&meek.dns);
        let cookie_header = cookie
            .as_ref()
            .map(|(name, value)| format!("{name}={value}"));
        let (header_template, header_lowered, header_host, own_cookie) =
            build_header_template(&meek.headers, &chosen);
        Ok(Self {
            meek,
            proxy,
            timeout,
            deadline: None,
            path,
            stream: None,
            cookie,
            cookie_header,
            profile: chosen,
            request_padding,
            response_padding,
            http_transform: transform,
            front_index: 0,
            pinned: false,
            alpn_warned: false,
            preconnected: false,
            limit_buffer_sizes: false,
            dns,
            header_template,
            header_lowered,
            header_host,
            own_cookie,
            #[cfg(test)]
            injected_addresses: None,
        })
    }

    /// Apply a per-request timeout to the next round trip and every later dial.
    pub(crate) fn set_timeout(&mut self, timeout: Duration) {
        self.timeout = timeout;
    }

    /// Bound every later dial and round trip by one absolute deadline.
    pub(crate) fn set_deadline(&mut self, deadline: Option<Instant>) {
        self.deadline = deadline;
    }

    /// The timeout for the next operation, capped by the absolute deadline.
    fn budget(&self) -> Result<Duration, String> {
        let Some(deadline) = self.deadline else {
            return Ok(self.timeout);
        };
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err("psiphon meek request deadline".to_owned());
        }
        Ok(self.timeout.min(left))
    }

    /// Build a cookieless HTTP client for a plaintext broker endpoint.
    pub(crate) fn new_plain(
        meek: Meek,
        proxy: Option<Proxy>,
        timeout: Duration,
        path: &'static str,
    ) -> Self {
        let chosen = Profile {
            cookie_name: String::new(),
            content_type: ALTERNATE_CONTENT_TYPES[0],
            request_limit: MAX_REQUEST_PAYLOAD,
            redial_tls: 0.0,
            payload_padding: None,
            user_agent: USER_AGENT.to_owned(),
        };
        let transform = http_transform(&meek);
        let dns = crate::psiphon_dns::Config::from_servers(&meek.dns);
        let (header_template, header_lowered, header_host, own_cookie) =
            build_header_template(&meek.headers, &chosen);
        Self {
            meek,
            proxy,
            timeout,
            deadline: None,
            path,
            stream: None,
            cookie: None,
            cookie_header: None,
            profile: chosen,
            request_padding: None,
            response_padding: None,
            http_transform: transform,
            front_index: 0,
            pinned: false,
            alpn_warned: false,
            preconnected: false,
            limit_buffer_sizes: false,
            dns,
            header_template,
            header_lowered,
            header_host,
            own_cookie,
            #[cfg(test)]
            injected_addresses: None,
        }
    }

    /// Build a client over an already-open in-proxy transport.
    fn new_over(
        meek: Meek,
        timeout: Duration,
        path: &'static str,
        stream: MeekStream,
    ) -> Result<Self, String> {
        let chosen = profile(&meek.shape, meek.protocol);
        let transform = http_transform(&meek);
        let cookie = Some(make_cookie(
            &meek,
            None,
            &chosen.cookie_name,
            chosen.payload_padding.is_some(),
        )?);
        let (request_padding, response_padding) = match (&cookie, chosen.payload_padding) {
            (Some((_, value)), Some(config)) => (
                Some(PaddingSender::new(
                    &meek.obfuscated_key,
                    value,
                    b"meek-payload-padding-requests",
                    config,
                    chosen.request_limit,
                )?),
                Some(PaddingReceiver::new(
                    &meek.obfuscated_key,
                    value,
                    b"meek-payload-padding-responses",
                )?),
            ),
            _ => (None, None),
        };
        let dns = crate::psiphon_dns::Config::from_servers(&meek.dns);
        let cookie_header = cookie
            .as_ref()
            .map(|(name, value)| format!("{name}={value}"));
        let (header_template, header_lowered, header_host, own_cookie) =
            build_header_template(&meek.headers, &chosen);
        Ok(Self {
            meek,
            proxy: None,
            timeout,
            deadline: None,
            path,
            stream: Some(stream),
            cookie,
            cookie_header,
            profile: chosen,
            request_padding,
            response_padding,
            http_transform: transform,
            front_index: 0,
            pinned: false,
            alpn_warned: false,
            preconnected: true,
            limit_buffer_sizes: false,
            dns,
            header_template,
            header_lowered,
            header_host,
            own_cookie,
            #[cfg(test)]
            injected_addresses: None,
        })
    }

    /// Use the lane's resolver knobs and cache instead of a per-client default.
    pub(crate) fn with_dns(mut self, dns: crate::psiphon_dns::Config) -> Self {
        self.dns = dns;
        self
    }

    /// Apply `LimitMeekBufferSizes` to both response readers.
    fn with_limit_buffer_sizes(mut self, limit: bool) -> Self {
        self.limit_buffer_sizes = limit;
        self
    }

    /// The HTTP/1 response chunk this client will pass to `read_reply`.
    #[cfg(test)]
    fn response_chunk(&self) -> usize {
        response_read_chunk(self.limit_buffer_sizes)
    }

    /// The HTTP/3 response chunk this client will pass to `H3::round_trip`.
    #[cfg(test)]
    fn h3_response_chunk(&self) -> usize {
        h3_read_chunk(self.limit_buffer_sizes)
    }

    /// The largest request body this connection may stage.
    fn request_limit(&self) -> usize {
        self.profile.request_limit
    }

    /// Send one request body and return the response body.
    #[allow(
        dead_code,
        reason = "the unbounded one-shot shape; bounded callers use round_trip_bounded"
    )]
    pub(crate) fn round_trip(&mut self, body: &[u8]) -> Result<Vec<u8>, String> {
        // One-shot callers (tactics fetches) buffer the reply: bound it at the padded wire cap the streaming path already accepts, not the 1 MiB general cap a legitimate reply can exceed.
        self.round_trip_bounded(body, 8 * 1024 * 1024)
    }

    /// Send one request body and return the response body, refusing a reply past `max_body` payload bytes (broker packets are single records, so their transport binds far below the one-shot cap instead of buffering up to it).
    pub(crate) fn round_trip_bounded(
        &mut self,
        body: &[u8],
        max_body: usize,
    ) -> Result<Vec<u8>, String> {
        // One-shot callers get one absolute deadline for the whole logical request: without it each retry re-budgets the full timeout and a stubborn front multiplies the caller's bound by the retry count.
        let prior = self.deadline;
        let call_deadline = request_deadline(self.timeout);
        self.deadline = Some(prior.map_or(call_deadline, |deadline| deadline.min(call_deadline)));
        let mut reply = Vec::new();
        // Restore on every path out, including a panicking sink: the deadline slot is a field, so an RAII guard borrowing it would fight the `&mut self` call.
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.round_trip_into(body, &mut reply, Some(max_body))
        }));
        self.deadline = prior;
        match outcome {
            Ok(result) => {
                result?;
                Ok(reply)
            }
            Err(payload) => std::panic::resume_unwind(payload),
        }
    }

    /// Send one request body and stream the response body into `sink`.
    pub(crate) fn round_trip_to<W: Write + ?Sized>(
        &mut self,
        body: &[u8],
        sink: &mut W,
    ) -> Result<usize, String> {
        // Streaming sinks carry no total bound: memory stays O(chunk) and duration is bounded by the per-exchange deadline, so no artificial wire cap applies to them.
        self.round_trip_into(body, sink, None)
    }

    /// One request, a sink for the reply body and the body bound that sink allows.
    #[allow(clippy::too_many_lines)]
    fn round_trip_into<W: Write + ?Sized>(
        &mut self,
        body: &[u8],
        sink: &mut W,
        max_body: Option<usize>,
    ) -> Result<usize, String> {
        if self.stream.is_none() {
            self.open()?;
        }
        let poll = body.is_empty();
        let raw_body = body;
        let mut sender = self.request_padding.take();
        let padded_on = sender.is_some();
        let mut ever_acked = false;
        let mut drop_padding = false;
        let mut last_snapshot: Option<u64> = None;
        let result = (|| -> Result<usize, String> {
            // Snapshot before padding advances the cipher: a front-rejected attempt never reached the server, so restoring the snapshot resends the identical bytes without desyncing the pair.
            let mut cipher_snapshot = sender.as_ref().map(PaddingSender::snapshot);
            last_snapshot = cipher_snapshot;
            // Plan only the encrypted header (and an empty poll's bounded filler): the body rides the caller's own buffer, never a whole-body copy.
            let mut plan: Option<PaddingPlan> = match sender.as_mut() {
                Some(sender) => Some(sender.plan(raw_body)?),
                None => None,
            };
            let mut sink = CountingWriter {
                inner: sink,
                written: 0,
                max_total: max_body,
                exceeded: false,
            };
            let mut attempts = 0u8;
            // Once the origin answers (accepted status), it has consumed our payload: retries omit the body and resume the reply by Range instead of resending.
            let mut server_acked = false;
            let mut attempt_body: &[u8] = raw_body;
            loop {
                let prefix: &[u8] = plan.as_ref().map_or(&[], PaddingPlan::as_slice);
                let filler: &[u8] = match (sender.as_ref(), plan.as_ref()) {
                    (Some(sender), Some(plan)) if plan.header_len == 3 => &sender.filler,
                    _ => &[],
                };
                let range_from = server_acked.then_some(sink.written as u64);
                // Per-attempt wire bound: remaining payload allowance plus one maximal padding frame (1 prefix + 2 size + 65535 filler, +1 slack). Streaming sinks pass usize::MAX — their memory is O(chunk) and the deadline bounds duration, so no artificial cap applies.
                let max_wire_attempt = match max_body {
                    Some(cap) => cap.saturating_sub(sink.written).saturating_add(65_539),
                    None => usize::MAX,
                };
                match self.exchange_into(
                    prefix,
                    filler,
                    attempt_body,
                    range_from,
                    &mut sink,
                    max_wire_attempt,
                ) {
                    Ok(()) => {
                        ever_acked = true;
                        break;
                    }
                    Err(failure) => {
                        // The cumulative payload budget is spent: no Range resume can shrink a reply already delivered past the bound, so this is terminal, never retried.
                        if sink.exceeded {
                            ever_acked |= failure.responded || sink.written > 0;
                            drop_padding = true;
                            return Err(match max_body {
                                Some(cap) => {
                                    format!("psiphon meek response exceeds the {cap} byte bound")
                                }
                                None => failure.message,
                            });
                        }
                        server_acked |= failure.responded || sink.written > 0;
                        ever_acked |= server_acked;
                        let resume = server_acked && !failure.rejected;
                        // A padded attempt that may have reached the server has moved its cipher; only a front rejection (never tunnelled) is safe to resend identical, with the snapshot restored. An answered attempt instead resumes by Range with an empty body, both ciphers continuing.
                        let retry = !self.preconnected
                            && attempts < MAX_REQUEST_RETRIES
                            && (resume
                                || (sink.written == 0
                                    && (failure.rejected
                                        || (failure.server_error
                                            && poll
                                            && plan
                                                .as_ref()
                                                .is_none_or(|plan| plan.header_len == 0))
                                        || (!padded_on && (poll || self.stream.is_none())))));
                        self.stream = None;
                        if !retry {
                            // A terminal front rejection never reached the server: restore the sender snapshot so a reused client resends identically instead of desyncing. Any other terminal failure may have been consumed by the origin, so rewinding would desync silently: drop the padding sender instead and let the next request go unpadded (a visible failure) rather than garbled.
                            if !resume && (failure.rejected || failure.unsent) {
                                if let (Some(sender), Some(snapshot)) =
                                    (sender.as_mut(), cipher_snapshot)
                                {
                                    let _ = sender.restore(snapshot);
                                }
                            } else if !resume {
                                drop_padding = true;
                            }
                            return Err(failure.message);
                        }
                        let mut repad = false;
                        if let Some(sender) = sender.as_mut() {
                            if resume {
                                // Both streams continue: the replanned empty poll advances the request stream exactly as the reference's omitted-payload retry does.
                                repad = true;
                                // The resumed tail is a fresh padded response: re-arm the receiver framing when its header was fully consumed, else the cipher positions cannot be reconciled and the session is dead rather than silently corrupted.
                                if let Some(receiver) = self.response_padding.as_mut()
                                    && (receiver.failed.is_some() || !receiver.header_complete())
                                {
                                    return Err(failure.message);
                                }
                                if let Some(receiver) = self.response_padding.as_mut() {
                                    receiver.reset_framing();
                                }
                            } else if let Some(snapshot) = cipher_snapshot
                                && sender.restore(snapshot).is_err()
                            {
                                return Err(failure.message);
                            } else if cipher_snapshot.is_some() {
                                // The restored cipher re-emits the identical header on replan (an empty poll keeps its drawn size), so the resend is byte-identical without holding the first attempt's bytes.
                                repad = true;
                            }
                        }
                        attempts += 1;
                        let backoff = Duration::from_millis(50 * u64::from(attempts));
                        // Cap the wait by the absolute budget: a 60 s Retry-After must not park the relay past its own deadline.
                        let wait = failure.retry_after.unwrap_or_default().max(backoff);
                        // An expired absolute budget waits zero: sleeping the parsed Retry-After anyway would park the relay past the deadline it must enforce, holding the client lock for up to a minute.
                        let wait = self.budget().map_or(Duration::ZERO, |left| wait.min(left));
                        std::thread::sleep(wait);
                        if !resume {
                            // The front rejected this attempt: rotate like a dead front instead of redialing the pinned one.
                            self.pinned = false;
                        }
                        self.open()?;
                        if resume {
                            attempt_body = &[];
                        }
                        if repad && let Some(sender) = sender.as_mut() {
                            // Snapshot the position the next attempt's plan starts from, so a later front-rejection of that attempt restores exactly its own pre-plan state — never a pre-first-attempt snapshot a server-acked attempt has already moved past.
                            cipher_snapshot = Some(sender.snapshot());
                            last_snapshot = cipher_snapshot;
                            plan = Some(sender.plan(attempt_body)?);
                        }
                    }
                }
            }
            if sink.written > 0 {
                self.pinned = true;
            }
            if coin_probability(self.profile.redial_tls) && !self.preconnected {
                self.stream = None;
            }
            Ok(sink.written)
        })();
        self.request_padding = sender;
        if drop_padding {
            self.request_padding = None;
        }
        if result.is_err()
            && !ever_acked
            && let (Some(sender), Some(snapshot)) = (self.request_padding.as_mut(), last_snapshot)
            && sender.restore(snapshot).is_err()
        {
            // The sender cipher is at an unknown position vs the server: padding from here would emit garbage the peer strips into corruption. Drop padding for this client instead of desyncing silently.
            self.request_padding = None;
        }
        if let Some(sender) = self.request_padding.as_mut() {
            sender.finish_plan();
        }
        if result.is_err()
            && let Some(receiver) = self.response_padding.as_mut()
            && receiver.failed.is_none()
            && matches!(receiver.state, PadState::Size { .. })
        {
            // Stopped mid-size: the next response's first bytes would be consumed as the missing size. Poison so reuse fails fast instead of misaligning silently.
            receiver.poison("psiphon meek padding: truncated size".to_owned());
        }
        if result.is_err()
            && let Some(receiver) = self.response_padding.as_mut()
            && receiver.failed.is_none()
            && receiver.header_complete()
        {
            // The terminal failure interrupted a body whose frame header was fully consumed: re-arm framing so a reused client stays in step with the server cipher instead of leaking the next response's prefix into its payload. Poisoned or mid-header receivers stay poisoned — restarting their keystream under the same cookie cannot resync with a server that advances its streams for the session's life, so callers redial fresh instead.
            receiver.reset_framing();
        }
        result
    }

    /// Try each front and each resolved address until one handshakes. A single
    /// refused front is a dead candidate, not the end of the relay.
    fn open(&mut self) -> Result<(), String> {
        if self.preconnected {
            return Err("psiphon meek connection is gone".to_owned());
        }
        let timeout = self.budget()?;
        let deadline = request_deadline(timeout);
        let mut last = "psiphon meek: no front to dial".to_owned();
        // A live session is bound to its handshake origin; a reconnect redials that same front first — but if the pinned front is dead, unpin and rotate through the rest in this same call instead of failing the session outright.
        let total_fronts = self.meek.fronts.len().max(1);
        let mut attempts = if self.pinned { 1 } else { total_fronts };
        let mut unpinned_retry_done = false;
        loop {
            for index in 0..attempts {
                if !self.pinned {
                    self.rotate_front();
                }
                // Per-front slice of the shared deadline: one front's DNS/handshake stall must not starve the fronts behind it.
                let Some(remaining) = Self::remaining(deadline, timeout) else {
                    break;
                };
                let fronts_left = attempts - index;
                let slice = remaining
                    .checked_div(u32::try_from(fronts_left).unwrap_or(u32::MAX))
                    .unwrap_or(remaining)
                    .max(Duration::from_millis(500));
                let front_deadline = deadline.min(Instant::now() + slice);
                let addresses = match &self.proxy {
                    Some(_) => vec![SocketAddr::from((Ipv4Addr::UNSPECIFIED, self.meek.port))],
                    None => match self.resolved_addresses(front_deadline) {
                        Ok(addresses) => addresses,
                        Err(why) => {
                            last = why;
                            continue;
                        }
                    },
                };
                for address in addresses {
                    if Self::remaining(front_deadline, timeout).is_none() {
                        break;
                    }
                    match self.open_once(address, front_deadline) {
                        Ok(()) => {
                            if self.meek.fronted {
                                self.dns
                                    .verify_cache_extension(&self.meek.dial, address.ip());
                            }
                            return Ok(());
                        }
                        Err(why) => last = why,
                    }
                }
            }
            if self.pinned && !unpinned_retry_done {
                self.pinned = false;
                unpinned_retry_done = true;
                attempts = total_fronts;
                continue;
            }
            break;
        }
        if self.meek.fronted
            && let Some(provider) = self.meek.provider_id.as_deref()
        {
            self.dns.forget_steering(provider);
        }
        Err(last)
    }

    /// The candidate addresses for the current front. Tests name them directly
    /// so the resolved-IP rotation does not need a live resolver.
    fn resolved_addresses(&self, deadline: Instant) -> Result<Vec<SocketAddr>, String> {
        #[cfg(test)]
        if let Some(addresses) = &self.injected_addresses {
            return Ok(addresses.clone());
        }
        crate::psiphon_dns::resolve_fronting(
            &self.dns,
            self.meek.provider_id.as_deref(),
            &self.meek.dial,
            self.meek.port,
            Some(deadline),
        )
        .map_err(|error| format!("psiphon meek resolve {}: {error}", self.meek.dial))
    }

    /// Dial one address and start a TLS session when the front requires one.
    #[allow(clippy::too_many_lines)]
    fn open_once(&mut self, address: SocketAddr, deadline: Instant) -> Result<(), String> {
        if self.meek.quic && self.proxy.is_none() {
            quic_verification_supported(&self.meek)?;
            let sni = if self.meek.disable_sni {
                String::new()
            } else {
                self.meek.sni.clone()
            };
            let timeout = Self::remaining(deadline, Duration::MAX)
                .ok_or_else(|| "psiphon meek connect deadline".to_owned())?;
            // A silent UDP front gets a capped handshake so the next front still runs.
            let handshake = timeout.min(MAX_HANDSHAKE_ATTEMPT);
            let h3 = crate::psiphon_h3::H3::connect_address(
                address,
                &self.meek.dial,
                &sni,
                handshake,
                self.timeout,
            )?;
            self.stream = Some(MeekStream::H3(Box::new(h3)));
            return Ok(());
        }
        let timeout = Self::remaining(deadline, Duration::MAX)
            .ok_or_else(|| "psiphon meek connect deadline".to_owned())?;
        // A stalled direct connect is one candidate; the proxy leg keeps its full handshake budget.
        let connect = timeout.min(MAX_CONNECT_ATTEMPT);
        let stream = match &self.proxy {
            Some(proxy) => proxy.connect_host(&self.meek.dial, self.meek.port, deadline)?,
            None => crate::conn::dial_tcp_stream(&address, connect).map_err(|error| {
                format!(
                    "psiphon meek connect {} ({address}): {error}",
                    self.meek.dial
                )
            })?,
        };
        let timeout = Self::remaining(deadline, Duration::MAX)
            .ok_or_else(|| "psiphon meek connect deadline".to_owned())?;
        let fragment = self.meek.shape.may_fragment(self.meek.protocol);
        Self::set_timeouts(&stream, timeout)?;
        if !self.meek.https {
            self.stream = Some(if fragment {
                MeekStream::Fragment(crate::psiphon_fragment::FragmentStream::new(
                    stream,
                    self.meek.shape.fragmentor.clone(),
                ))
            } else {
                MeekStream::Plain(stream)
            });
            return Ok(());
        }
        let stream = if fragment {
            FragmentOrTcp::Fragment(crate::psiphon_fragment::FragmentStream::new(
                stream,
                self.meek.shape.fragmentor.clone(),
            ))
        } else {
            FragmentOrTcp::Tcp(stream)
        };
        // The SSH host key authenticates the payload; the fronting certificate is only cover.
        let server_name = self.meek.tls_name(Some(address.ip()));
        let alpn =
            if self.meek.alpn.is_empty() || self.meek.alpn.iter().any(|name| name == b"http/1.1") {
                vec![b"http/1.1".to_vec()]
            } else {
                if !self.alpn_warned {
                    eprintln!("psiphon: fronting ALPN names no http/1.1; using http/1.1");
                    self.alpn_warned = true;
                }
                vec![b"http/1.1".to_vec()]
            };
        let fragment = server_name.parse::<IpAddr>().is_err()
            && self.meek.shape.fragment_client_hello(self.meek.protocol);
        let verify = !self.meek.verify_server_names.is_empty() || !self.meek.verify_pins.is_empty();
        if verify && self.meek.shape.disable_system_root_cas {
            return Err(
                "psiphon meek: DisableSystemRootCAs cannot be combined with verification"
                    .to_owned(),
            );
        }
        let roots = if verify {
            self.meek.shape.roots.load()?
        } else {
            Vec::new().into()
        };
        let fingerprint = self
            .meek
            .shape
            .fingerprint(self.meek.fronted, self.meek.provider_id.as_deref());
        let config = TlsConfig {
            omit_sni: self.meek.disable_sni,
            server_name,
            alpn: alpn.into(),
            roots,
            insecure: !verify,
            verify_names: if verify {
                std::sync::Arc::from(self.meek.verify_server_names.clone())
            } else {
                std::sync::Arc::from([])
            },
            pins: ferrox_core::foxy::pin::Pins::parse_checked(self.meek.verify_pins.clone())
                .ok_or_else(|| {
                    "psiphon meek: verifyPins names a pin that is not base64 over 32 bytes"
                        .to_owned()
                })?,
            resumption: true,
            fingerprint: Some(fingerprint),
            omit_session_id: self.meek.shape.omit_session_id(fingerprint),
            padding: self.meek.shape.padding(),
            obfuscated_ticket: self
                .meek
                .shape
                .obfuscated_ticket(self.meek.protocol, &self.meek.obfuscated_key)?,
            ..TlsConfig::default()
        };
        match stream {
            FragmentOrTcp::Tcp(stream) => {
                let stream = crate::psiphon_fragment::TlsHelloFragmentor::new(stream, fragment);
                let mut tls = ferrox_core::tls::connect(&config, stream)
                    .map_err(|error| format!("psiphon meek tls {}: {error}", self.meek.sni))?;
                tls.set_handshake_deadline(deadline.min(Instant::now() + MAX_HANDSHAKE_ATTEMPT));
                if tls.is_shaped() {
                    tls.get_ref()
                        .inner()
                        .set_read_timeout(Some(POLL))
                        .map_err(|error| format!("psiphon meek handshake timeout: {error}"))?;
                }
                tls.handshake().map_err(|error| {
                    format!("psiphon meek handshake {}: {error}", self.meek.sni)
                })?;
                Self::set_timeouts(tls.get_ref().inner(), timeout)?;
                self.stream = Some(MeekStream::Tls(tls));
            }
            FragmentOrTcp::Fragment(stream) => {
                let stream = crate::psiphon_fragment::TlsHelloFragmentor::new(stream, fragment);
                let mut tls = ferrox_core::tls::connect(&config, stream)
                    .map_err(|error| format!("psiphon meek tls {}: {error}", self.meek.sni))?;
                tls.set_handshake_deadline(deadline.min(Instant::now() + MAX_HANDSHAKE_ATTEMPT));
                if tls.is_shaped() {
                    tls.get_ref()
                        .inner()
                        .get_ref()
                        .set_read_timeout(Some(POLL))
                        .map_err(|error| format!("psiphon meek handshake timeout: {error}"))?;
                }
                tls.handshake().map_err(|error| {
                    format!("psiphon meek handshake {}: {error}", self.meek.sni)
                })?;
                Self::set_timeouts(tls.get_ref().inner().get_ref(), timeout)?;
                self.stream = Some(MeekStream::TlsFragment(tls));
            }
        }
        Ok(())
    }

    /// Both socket timeouts on the TCP stream under any meek wrapper.
    fn set_timeouts(stream: &TcpStream, timeout: Duration) -> Result<(), String> {
        stream
            .set_nodelay(true)
            .and_then(|()| stream.set_read_timeout(Some(timeout)))
            .and_then(|()| stream.set_write_timeout(Some(timeout)))
            .map_err(|error| format!("psiphon meek socket: {error}"))
    }

    /// The per-attempt budget left before the whole rotation's deadline.
    fn remaining(deadline: Instant, cap: Duration) -> Option<Duration> {
        let left = deadline.saturating_duration_since(Instant::now());
        (!left.is_zero()).then(|| left.min(cap))
    }

    /// Advance to the next fronting address.
    fn rotate_front(&mut self) {
        let index = self.front_index;
        self.front_index = self.front_index.wrapping_add(1);
        if let Some((dial, port)) = self.meek.fronts.get(index % self.meek.fronts.len().max(1)) {
            self.meek.dial.clone_from(dial);
            self.meek.port = *port;
            // A domain front names its own certificate; an IP front keeps the decoded SNI.
            if self.meek.fronted
                && self.meek.https
                && !self.meek.disable_sni
                && !self.meek.sni_locked
                && dial.parse::<IpAddr>().is_err()
            {
                self.meek.sni.clone_from(dial);
            }
        }
        if let Some(host) = self.meek.hosts.get(index % self.meek.hosts.len().max(1)) {
            self.meek.host.clone_from(host);
        }
    }

    /// Whether the current front closed the stream.
    fn peer_closed(&self) -> bool {
        self.stream.as_ref().is_none_or(MeekStream::peer_closed)
    }

    /// Whether a status carries the body slice this attempt asked for: a plain 200 only when nothing was already written, a resume only as 206. A mismatched 200/206 carries the wrong slice and must be discarded, never appended.
    fn meek_accepted(status: u16, range_from: Option<u64>) -> bool {
        matches!((status, range_from), (200, None | Some(0)) | (206, Some(_)))
    }

    /// Exchange one request, writing the response body to the sink. The request rides as header, filler and body parts, so a payload body is never copied into a padded buffer.
    #[allow(clippy::too_many_lines)]
    fn exchange_into<W: Write + ?Sized>(
        &mut self,
        prefix: &[u8],
        filler: &[u8],
        body: &[u8],
        range_from: Option<u64>,
        sink: &mut W,
        max_wire_attempt: usize,
    ) -> Result<(), MeekFailure> {
        if self.stream.is_none() {
            self.open().map_err(MeekFailure::unsent)?;
        }
        let total = prefix.len() + filler.len() + body.len();
        // An empty poll is still a request on this stream: skipping the FIN check for omitted-padding polls made peer-close survival coin-flip-dependent on the padding draw.
        if self.peer_closed() {
            self.stream = None;
            self.open().map_err(MeekFailure::unsent)?;
        }
        let cookie = self.cookie_header.as_deref();
        let host: &str = self
            .header_host
            .as_deref()
            .unwrap_or(self.meek.host.as_str());
        // Per-request headers are the prebuilt template plus the rotating session cookie (own cookie parts first: the old combine order) plus Range below.
        let mut appended_cookie: Option<String> = None;
        if let Some(session) = cookie {
            appended_cookie = Some(if self.own_cookie.is_empty() {
                session.to_owned()
            } else {
                format!("{}; {session}", self.own_cookie)
            });
        } else if !self.own_cookie.is_empty() {
            appended_cookie = Some(self.own_cookie.clone());
        }
        let mut headers: Vec<(String, String)> = Vec::with_capacity(self.header_template.len() + 1);
        headers.extend(self.header_template.iter().cloned());
        if let Some(value) = &appended_cookie {
            headers.push(("Cookie".to_owned(), value.clone()));
        }
        // A resumed retry asks for the unreceived tail only; the origin skips that many payload bytes it already sent.
        let range_value = range_from.map(|from| format!("bytes={from}-"));
        if let Some(range) = &range_value {
            headers.push(("Range".to_owned(), range.clone()));
        }
        let timeout = self.budget().map_err(MeekFailure::unsent)?;
        if let Some(MeekStream::H3(h3)) = self.stream.as_mut() {
            headers.retain(|(name, _)| !is_hop_by_hop(name));
            // Lowered names come from the prebuilt template (hop-by-hop filtered, as the old per-request retain did); the appended Cookie/Range entries lower inline.
            let mut lowered_refs: Vec<(&str, &str)> = self
                .header_lowered
                .iter()
                .filter(|(name, _)| !is_hop_by_hop(name))
                .map(|(name, value)| (name.as_str(), value.as_str()))
                .collect();
            if let Some(value) = &appended_cookie {
                lowered_refs.push(("cookie", value.as_str()));
            }
            if let Some(range) = &range_value {
                lowered_refs.push(("range", range.as_str()));
            }
            let mut body_sink = match self.response_padding.as_mut() {
                Some(receiver) => BodySink::Strip(StripWriter {
                    receiver,
                    sink: &mut *sink,
                    error: None,
                }),
                None => BodySink::Raw(sink),
            };
            let reply = h3.round_trip_to(
                host,
                self.path,
                &lowered_refs,
                &[prefix, filler, body],
                timeout,
                h3_read_chunk(self.limit_buffer_sizes),
                &mut body_sink,
                max_wire_attempt,
                range_from,
            );
            if let BodySink::Strip(writer) = &mut body_sink
                && let Some(error) = writer.error.take()
            {
                let mut failure: MeekFailure = error.into();
                failure.responded = true;
                return Err(failure);
            }
            let (status, reply_headers) = reply?;
            if !Self::meek_accepted(status, range_from) {
                drop(body_sink);
                return Err(MeekFailure::rejected_with(status, &reply_headers));
            }
            if let BodySink::Strip(writer) = &mut body_sink
                && let Err(error) = writer.receiver.finish()
            {
                let mut failure: MeekFailure = error.into();
                failure.responded = true;
                return Err(failure);
            }
            drop(body_sink);
            // Absorb after the strip: this response was padded under the cookie the request presented.
            self.absorb_cookie(&reply_headers);
            return Ok(());
        }
        let header_refs: Vec<(&str, &str)> = headers
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect();
        let mut head: std::borrow::Cow<'_, [u8]> = std::borrow::Cow::Owned(
            crate::foxy_account::request_head("POST", host, self.path, &header_refs, total),
        );
        if let Some(transform) = self.http_transform.as_deref().map(Vec::as_slice) {
            head = crate::psiphon_dns::apply_bytes_transform(transform, head)
                .map_err(|error| MeekFailure::unsent(format!("psiphon meek transform: {error}")))?;
        }
        let deadline = request_deadline(timeout);
        let chunk = response_read_chunk(self.limit_buffer_sizes);
        let connection_close;
        let mut reply;
        {
            let stream = self
                .stream
                .as_mut()
                .ok_or_else(|| "psiphon meek has no connection".to_owned())?;
            let mut stream = DeadlineStream {
                stream,
                deadline,
                armed_at: None,
            };
            if let Err(error) = stream
                .write_parts(&[head.as_ref(), prefix, filler, body])
                .and_then(|()| stream.flush())
            {
                return Err(format!("psiphon meek request: {error}").into());
            }
            let mut reader = BufReader::with_capacity(1024, &mut stream);
            reply = crate::foxy_account::read_head_limited(
                &mut reader,
                crate::foxy_account::MAX_HEADER_BLOCK,
            )
            .map_err(|_| "psiphon meek response".to_owned())?;
            // Interim 1xx heads (100 Continue, 103 Early Hints) precede the final response; only 101 is terminal.
            while (100..200).contains(&reply.status) && reply.status != 101 {
                reply = crate::foxy_account::read_head_limited(
                    &mut reader,
                    crate::foxy_account::MAX_HEADER_BLOCK,
                )
                .map_err(|_| "psiphon meek response".to_owned())?;
            }
            let accepted = Self::meek_accepted(reply.status, range_from);
            if !accepted {
                return Err(MeekFailure::rejected_with(reply.status, &reply.headers));
            }
            connection_close = crate::foxy_account::connection_closes(&reply.headers);
            if let Some(receiver) = self.response_padding.as_mut() {
                // Streamed, never buffered whole: the wire cap counts chunked wire bytes inside `read_body_to` exactly as the buffered read counted them, and the strip consumes padding frames as chunks arrive.
                let mut strip = StripWriter {
                    receiver,
                    sink,
                    error: None,
                };
                let streamed = crate::foxy_account::read_body_to(
                    &mut reader,
                    &reply.headers,
                    chunk,
                    max_wire_attempt,
                    &mut strip,
                );
                if let Some(error) = strip.error.take() {
                    let mut failure: MeekFailure = error.into();
                    failure.responded = true;
                    return Err(failure);
                }
                if streamed.is_err() {
                    let mut failure: MeekFailure = "psiphon meek response".to_owned().into();
                    failure.responded = true;
                    return Err(failure);
                }
                if let Err(error) = strip.receiver.finish() {
                    let mut failure: MeekFailure = error.into();
                    failure.responded = true;
                    return Err(failure);
                }
            } else if crate::foxy_account::read_body_to(
                &mut reader,
                &reply.headers,
                chunk,
                max_wire_attempt,
                sink,
            )
            .is_err()
            {
                let mut failure: MeekFailure = "psiphon meek response".to_owned().into();
                failure.responded = true;
                return Err(failure);
            }
        }
        self.absorb_cookie(&reply.headers);
        if connection_close {
            self.stream = None;
        }
        Ok(())
    }

    /// Take a renewed meek cookie from a response.
    fn absorb_cookie(&mut self, headers: &[(String, String)]) {
        let Some((cookie_name, cookie_value)) = self.cookie.as_mut() else {
            return;
        };
        // First matching cookie wins, as the reference takes it; later duplicates (front/CDN-injected) never replace the session id.
        for (name, value) in headers {
            if !name.eq_ignore_ascii_case("set-cookie") {
                continue;
            }
            let pair = value.split(';').next().unwrap_or(value);
            if let Some((name, value)) = pair.split_once('=')
                && name.trim() == cookie_name
            {
                value.trim().clone_into(cookie_value);
                break;
            }
        }
        if let Some(header) = self.cookie_header.as_mut() {
            header.clear();
            header.push_str(cookie_name);
            header.push('=');
            header.push_str(cookie_value);
        }
        // No padding rekey here: both peers created their padding streams once, from the original cookie, and advance them for the session's life; a renewed session id changes only the presented cookie. (The sender taken by `round_trip_into` likewise keeps its stream.)
    }
}

/// Whether a header is connection-specific and must not cross HTTP/3.
fn is_hop_by_hop(name: &str) -> bool {
    match name.len() {
        4 => name.eq_ignore_ascii_case("host"),
        7 => name.eq_ignore_ascii_case("upgrade"),
        10 => name.eq_ignore_ascii_case("connection") || name.eq_ignore_ascii_case("keep-alive"),
        16 => name.eq_ignore_ascii_case("proxy-connection"),
        17 => name.eq_ignore_ascii_case("transfer-encoding"),
        _ => false,
    }
}

/// The protocol name the meek cookie reports, with the CDN marker removed.
fn cookie_protocol(protocol: &str) -> String {
    protocol.replacen("-CDN", "", 1)
}

/// The JSON a meek cookie carries before encryption.
fn cookie_plaintext(protocol: &str, endpoint: Option<&str>, padding: bool) -> String {
    let protocol = cookie_protocol(protocol);
    let mut out = String::with_capacity(32 + protocol.len() + endpoint.map_or(0, str::len));
    out.push_str(r#"{"v":4,"#);
    if padding {
        out.push_str(r#""p":true,"#);
    }
    out.push_str(r#""t":""#);
    out.push_str(&protocol);
    out.push('"');
    if let Some(endpoint) = endpoint {
        out.push_str(r#","e":""#);
        out.push_str(endpoint);
        out.push('"');
    }
    out.push('}');
    out
}

/// Build the cookie header for a meek request with the profile's cookie name.
fn make_cookie(
    meek: &Meek,
    endpoint: Option<&str>,
    name: &str,
    padding: bool,
) -> Result<(String, String), String> {
    let key = ferrox_core::b64::decode(meek.public_key.as_bytes())
        .ok_or_else(|| "psiphon meek cookie key is not base64".to_owned())?;
    let key =
        parse_public(&key).ok_or_else(|| "psiphon meek cookie key is not 32 bytes".to_owned())?;
    let secret = generate();
    let ephemeral = public(&secret);
    let boxed = CryptoBox::new(&key, &secret);
    let plaintext = cookie_plaintext(meek.protocol, endpoint, padding);
    let sealed = boxed
        .encrypt(&[0u8; 24], plaintext.as_bytes())
        .ok_or_else(|| "psiphon meek cookie encryption".to_owned())?;
    let seed = random::<SEED_LENGTH>();
    let mut client = Rc4::new(&derive_key(
        &seed,
        meek.obfuscated_key.as_bytes(),
        b"client_to_server",
    ));
    let padding_len = MIN_COOKIE_PADDING
        + usize::from(u16::from_be_bytes(dial_random::<2>()))
            % (MAX_COOKIE_PADDING - MIN_COOKIE_PADDING + 1);
    let mut value = Vec::with_capacity(SEED_LENGTH + 8 + padding_len + 32 + sealed.len());
    value.extend_from_slice(&seed);
    value.extend_from_slice(&MAGIC.to_be_bytes());
    value.extend_from_slice(&u32::try_from(padding_len).unwrap_or(0).to_be_bytes());
    let mut padding = vec![0u8; padding_len];
    dial_fill(&mut padding);
    value.extend_from_slice(&padding);
    client.apply(&mut value[SEED_LENGTH..]);
    let seed_len = value.len();
    value.extend_from_slice(ephemeral.as_bytes());
    value.extend_from_slice(&sealed);
    client.apply(&mut value[seed_len..]);
    Ok((name.to_owned(), ferrox_core::b64::encode(&value)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn poll_backoff_grows_caps_and_resets_on_traffic() {
        let mut poll = super::Poll::new();
        assert_eq!(poll.wait(), Duration::from_millis(100));
        poll.note(true, true);
        assert_eq!(poll.wait(), Duration::from_millis(150));
        poll.note(true, true);
        assert_eq!(poll.wait(), Duration::from_millis(225));
        poll.note(false, false);
        assert_eq!(
            poll.wait(),
            Duration::from_millis(1),
            "traffic repolls at once"
        );
        assert_eq!(
            poll.wait(),
            Duration::from_millis(100),
            "then back to the base interval"
        );
        for _ in 0..40 {
            poll.note(true, true);
            poll.wait();
        }
        assert_eq!(
            poll.wait(),
            Duration::from_secs(5),
            "growth caps at MAX_POLL"
        );
    }

    #[test]
    fn header_template_excludes_host_and_cookie_and_dedupes() {
        let profile = super::Profile {
            cookie_name: String::new(),
            content_type: "text/plain",
            request_limit: 8192,
            redial_tls: 0.0,
            payload_padding: None,
            user_agent: "UA".to_owned(),
        };
        let headers = vec![
            ("Host".to_owned(), "front.example".to_owned()),
            ("X-Test".to_owned(), "1".to_owned()),
            ("x-test".to_owned(), "2".to_owned()),
            ("Cookie".to_owned(), "a=b".to_owned()),
            ("User-Agent".to_owned(), String::new()),
        ];
        let (template, lowered, host, own_cookie) =
            super::build_header_template(&headers, &profile);
        assert_eq!(host.as_deref(), Some("front.example"));
        assert_eq!(own_cookie, "a=b");
        assert!(template.iter().any(|(n, v)| n == "X-Test" && v == "1"));
        assert!(!template.iter().any(|(n, _)| {
            n.eq_ignore_ascii_case("x-test")
                && template
                    .iter()
                    .filter(|(m, _)| m.eq_ignore_ascii_case("x-test"))
                    .count()
                    > 1
        }));
        assert_eq!(
            template
                .iter()
                .filter(|(n, _)| n.eq_ignore_ascii_case("user-agent"))
                .count(),
            1,
            "the empty configured agent is replaced by the profile default"
        );
        assert!(
            lowered
                .iter()
                .all(|(n, _)| n.chars().all(|c| !c.is_ascii_uppercase()))
        );
    }

    /// Front sockets disable Nagle, like the reference dialer: a POST must not wait on delayed ACKs.
    #[cfg(unix)]
    #[test]
    fn a_front_socket_has_nodelay() {
        use std::os::unix::io::AsRawFd as _;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("binds");
        let address = listener.local_addr().expect("address");
        let client = TcpStream::connect(address).expect("connects");
        let (server, _) = listener.accept().expect("accepts");
        drop(server);
        MeekHttp::set_timeouts(&client, Duration::from_secs(1)).expect("timeouts");
        let mut value: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                client.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_NODELAY,
                (&raw mut value).cast(),
                &raw mut len,
            )
        };
        assert_eq!(rc, 0, "getsockopt TCP_NODELAY");
        assert_ne!(value, 0, "front sockets must disable Nagle");
    }

    /// One deterministic fronted-meek entry for the unit tests.
    fn entry() -> Meek {
        Meek {
            dial: "front.example".to_owned(),
            port: 443,
            host: "cdn.example".to_owned(),
            sni: "front.example".to_owned(),
            sni_locked: false,
            public_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_owned(),
            obfuscated_key: "key".to_owned(),
            disable_sni: false,
            alpn: Vec::new(),
            fronts: vec![("front.example".to_owned(), 443)],
            hosts: vec!["cdn.example".to_owned()],
            https: true,
            quic: false,
            fronted: true,
            protocol: "FRONTED-MEEK-OSSH",
            headers: Vec::new(),
            dns: Vec::new(),
            provider_id: None,
            verify_server_names: Vec::new(),
            verify_pins: Vec::new(),
            shape: std::sync::Arc::new(TlsShape {
                meek_alternate_cookie_name: 0.0,
                meek_alternate_content_type: 0.0,
                ..TlsShape::default()
            }),
        }
    }

    /// Bind a port and release it so the next connect is refused immediately.
    fn refused_address() -> SocketAddr {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind a dead front");
        let address = listener.local_addr().expect("dead front address");
        drop(listener);
        address
    }

    #[test]
    fn quic_refuses_verification_it_cannot_apply() {
        let mut entry = entry();
        assert!(quic_verification_supported(&entry).is_ok());
        entry.verify_server_names.push("front.example".to_owned());
        assert!(quic_verification_supported(&entry).is_err());
        entry.verify_server_names.clear();
        entry.verify_pins.push("pin".to_owned());
        assert!(quic_verification_supported(&entry).is_err());
    }

    #[test]
    fn a_refused_front_does_not_end_the_dial() {
        let live = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind a live front");
        let live_port = live.local_addr().expect("live front address").port();
        let dead_port = refused_address().port();
        let meek = Meek {
            dial: "127.0.0.1".to_owned(),
            port: dead_port,
            fronts: vec![
                (Ipv4Addr::LOCALHOST.to_string(), dead_port),
                (Ipv4Addr::LOCALHOST.to_string(), live_port),
            ],
            hosts: vec!["cdn.example".to_owned()],
            https: false,
            quic: false,
            ..entry()
        };
        let mut http = MeekHttp::new_plain(meek, None, Duration::from_secs(8), "/");
        http.open().expect("the second front handshakes");
        assert!(http.stream.is_some());
        assert_eq!(http.meek.port, live_port);
    }

    #[test]
    fn a_proxied_front_keeps_its_domain_name() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind a proxy");
        let port = listener.local_addr().expect("proxy address").port();
        let (sent, received) = std::sync::mpsc::channel();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept the front dial");
            let mut head = Vec::new();
            let mut window = [0u8; 256];
            while !head.ends_with(b"\r\n\r\n") {
                let read = stream.read(&mut window).expect("read the CONNECT");
                if read == 0 {
                    break;
                }
                head.extend_from_slice(&window[..read]);
            }
            sent.send(String::from_utf8_lossy(&head).into_owned())
                .expect("report the CONNECT");
            stream
                .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .expect("accept the CONNECT");
            std::thread::sleep(Duration::from_millis(100));
        });
        let proxy = Proxy::parse(
            &format!("http://127.0.0.1:{port}"),
            &crate::psiphon_dns::Config::from_servers(&[]),
        )
        .expect("parse the proxy");
        let meek = Meek {
            dial: "front.example".to_owned(),
            port: 443,
            fronts: vec![("front.example".to_owned(), 443)],
            https: false,
            quic: false,
            ..entry()
        };
        let mut http = MeekHttp::new_plain(meek, Some(proxy), Duration::from_secs(5), "/");
        http.open().expect("the proxy carries the front");
        let head = received
            .recv_timeout(Duration::from_secs(2))
            .expect("the proxy saw the CONNECT");
        assert!(head.starts_with("CONNECT front.example:443 "), "{head}");
        drop(http);
        server.join().expect("proxy thread");
    }

    #[test]
    fn a_refused_resolved_ip_does_not_end_the_dial() {
        let live = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind a live front");
        let live = live.local_addr().expect("live front address");
        let dead = refused_address();
        let meek = Meek {
            https: false,
            quic: false,
            ..entry()
        };
        let mut http = MeekHttp::new_plain(meek, None, Duration::from_secs(8), "/");
        http.injected_addresses = Some(vec![dead, live]);
        http.open().expect("the next resolved IP handshakes");
        assert!(http.stream.is_some());
    }

    #[test]
    fn all_refused_fronts_report_the_last_failure() {
        let first = refused_address().port();
        let second = refused_address().port();
        let meek = Meek {
            dial: "127.0.0.1".to_owned(),
            port: first,
            fronts: vec![
                (Ipv4Addr::LOCALHOST.to_string(), first),
                (Ipv4Addr::LOCALHOST.to_string(), second),
            ],
            hosts: vec!["cdn.example".to_owned()],
            https: false,
            quic: false,
            ..entry()
        };
        let mut http = MeekHttp::new_plain(meek, None, Duration::from_secs(8), "/");
        let why = http.open().expect_err("no front connects");
        assert!(why.contains("psiphon meek connect"), "{why}");
        assert!(http.stream.is_none());
        assert_eq!(http.front_index, 2);
    }

    #[test]
    fn a_rotated_domain_front_carries_its_own_sni_and_an_ip_keeps_the_last_one() {
        let meek = Meek {
            dial: "first.example".to_owned(),
            fronts: vec![
                ("first.example".to_owned(), 443),
                ("203.0.113.7".to_owned(), 443),
                ("third.example".to_owned(), 443),
            ],
            sni: "front.example".to_owned(),
            sni_locked: false,
            ..entry()
        };
        let mut http = MeekHttp::new_plain(meek, None, Duration::from_secs(8), "/");
        for (dial, sni) in [
            ("first.example", "first.example"),
            ("203.0.113.7", "first.example"),
            ("third.example", "third.example"),
        ] {
            http.rotate_front();
            assert_eq!(http.meek.dial, dial);
            assert_eq!(http.meek.sni, sni);
        }
    }

    #[test]
    fn a_domain_rotation_leaves_sni_alone_when_it_is_disabled() {
        let meek = Meek {
            dial: "first.example".to_owned(),
            fronts: vec![
                ("first.example".to_owned(), 443),
                ("second.example".to_owned(), 443),
            ],
            sni: String::new(),
            disable_sni: true,
            ..entry()
        };
        let mut http = MeekHttp::new_plain(meek, None, Duration::from_secs(8), "/");
        http.rotate_front();
        assert_eq!(http.meek.dial, "first.example");
        http.rotate_front();
        assert_eq!(http.meek.dial, "second.example");
        assert_eq!(http.meek.sni, "");
    }

    #[test]
    fn a_pinned_front_redials_the_same_origin() {
        let first = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind the first front");
        let first_port = first.local_addr().expect("first address").port();
        let second = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind the second front");
        let second_port = second.local_addr().expect("second address").port();
        let meek = Meek {
            dial: Ipv4Addr::LOCALHOST.to_string(),
            port: second_port,
            fronts: vec![
                (Ipv4Addr::LOCALHOST.to_string(), first_port),
                (Ipv4Addr::LOCALHOST.to_string(), second_port),
            ],
            hosts: vec!["cdn.example".to_owned()],
            https: false,
            quic: false,
            ..entry()
        };
        let mut http = MeekHttp::new_plain(meek, None, Duration::from_secs(8), "/");
        http.pinned = true;
        http.open().expect("the pinned front reconnects");
        assert_eq!(http.meek.port, second_port);
        assert_eq!(http.front_index, 0);
    }

    /// A pinned front that cannot resolve unpins and rotates through the remaining fronts in the same `open()` instead of failing the session.
    #[test]
    fn a_dead_pinned_front_unpins_and_rotates() {
        let live = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind the live front");
        let live_port = live.local_addr().expect("live address").port();
        let meek = Meek {
            dial: "bad..invalid".to_owned(),
            port: 443,
            fronts: vec![
                ("bad..invalid".to_owned(), 443),
                (Ipv4Addr::LOCALHOST.to_string(), live_port),
            ],
            hosts: vec!["cdn.example".to_owned()],
            https: false,
            quic: false,
            ..entry()
        };
        let mut http = MeekHttp::new_plain(meek, None, Duration::from_secs(8), "/");
        http.pinned = true;
        http.open().expect("unpins and reaches the live front");
        assert!(!http.pinned, "the dead pin is cleared");
        assert_eq!(http.meek.port, live_port);
    }

    #[test]
    fn an_empty_front_sni_falls_back_to_a_name_rustls_accepts() {
        let mut meek = entry();
        meek.sni.clear();
        meek.dial = "203.0.113.7".to_owned();
        assert_eq!(meek.tls_name(None), "cdn.example");
        meek.host.clear();
        assert_eq!(meek.tls_name(None), "203.0.113.7");
        meek.dial = "front.example".to_owned();
        assert_eq!(meek.tls_name(None), "front.example");
        meek.disable_sni = true;
        assert_eq!(meek.tls_name(None), "0.0.0.0");
        assert_eq!(
            meek.tls_name(Some("203.0.113.7".parse().expect("ip"))),
            "203.0.113.7"
        );
    }

    /// An absolute deadline caps the next operation and expires before a later one.
    #[test]
    fn an_absolute_deadline_caps_the_operation_budget() {
        let mut http = MeekHttp::new_plain(entry(), None, Duration::from_secs(8), "/");
        http.set_deadline(Some(Instant::now() + Duration::from_secs(1)));
        assert!(http.budget().expect("budget") <= Duration::from_secs(1));
        http.set_deadline(Some(Instant::now()));
        assert!(http.budget().is_err());
    }

    /// A reply body larger than the one-shot cap streams whole into the relay.
    #[test]
    fn a_large_response_body_streams_without_the_one_mib_cap() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind a front");
        let port = listener.local_addr().expect("front address").port();
        let body_len = 2 * 1024 * 1024;
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut seen = Vec::new();
            let mut buffer = [0u8; 1024];
            while !seen.windows(4).any(|window| window == b"\r\n\r\n") {
                let read = stream.read(&mut buffer).expect("request");
                if read == 0 {
                    return;
                }
                seen.extend_from_slice(&buffer[..read]);
            }
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {body_len}\r\nConnection: keep-alive\r\n\r\n"
            )
            .expect("head");
            let block = vec![b'x'; 64 * 1024];
            let mut left = body_len;
            while left > 0 {
                let take = left.min(block.len());
                stream.write_all(&block[..take]).expect("body");
                left -= take;
            }
            stream.flush().expect("flush");
        });
        let meek = Meek {
            dial: "127.0.0.1".to_owned(),
            port,
            fronts: vec![(Ipv4Addr::LOCALHOST.to_string(), port)],
            hosts: vec!["cdn.example".to_owned()],
            https: false,
            quic: false,
            ..entry()
        };
        let mut http = MeekHttp::new_plain(meek, None, Duration::from_secs(8), "/");
        let mut reply = Vec::new();
        let read = http
            .round_trip_to(b"", &mut reply)
            .expect("the body streams");
        assert_eq!(read, body_len);
        assert_eq!(reply.len(), body_len);
        assert!(reply.iter().all(|byte| *byte == b'x'));
        server.join().expect("server");
    }

    /// A front that resets mid-body: the retry omits the already-acked request payload, resumes by `Range` at the delivered byte count, and accepts the 206 tail — the relay session survives instead of dying at the first reset.
    #[test]
    fn a_mid_body_reset_resumes_by_range() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind a front");
        let port = listener.local_addr().expect("front address").port();
        let (head_tx, head_rx) = std::sync::mpsc::channel::<String>();
        let (body_tx, body_rx) = std::sync::mpsc::channel::<Vec<u8>>();
        let server = std::thread::spawn(move || {
            let (mut first, _) = listener.accept().expect("accept the first dial");
            let (head, _) = read_request(&mut first);
            head_tx.send(head).expect("report the first head");
            first
                .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n")
                .expect("partial body");
            first.flush().expect("flush");
            drop(first);
            let (mut second, _) = listener.accept().expect("accept the resumed dial");
            let (head, body) = read_request(&mut second);
            head_tx.send(head).expect("report the resumed head");
            body_tx.send(body).expect("report the resumed body");
            second
                .write_all(b"HTTP/1.1 206 Partial Content\r\nContent-Length: 6\r\nConnection: close\r\n\r\n world")
                .expect("tail");
            second.flush().expect("flush");
        });
        let meek = Meek {
            dial: "127.0.0.1".to_owned(),
            port,
            fronts: vec![(Ipv4Addr::LOCALHOST.to_string(), port)],
            hosts: vec!["cdn.example".to_owned()],
            https: false,
            quic: false,
            ..entry()
        };
        let mut http = MeekHttp::new_plain(meek, None, Duration::from_secs(8), "/");
        let mut reply = Vec::new();
        http.round_trip_to(b"hello", &mut reply)
            .expect("the reply resumes whole");
        assert_eq!(reply, b"hello world");
        let first_head = head_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("first head");
        assert!(
            first_head
                .lines()
                .any(|line| line.eq_ignore_ascii_case("content-length: 5")),
            "the first attempt carries the payload: {first_head}"
        );
        let resumed_head = head_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("resumed head");
        assert!(
            resumed_head
                .lines()
                .any(|line| line.eq_ignore_ascii_case("range: bytes=5-")),
            "the retry resumes at the delivered byte: {resumed_head}"
        );
        assert_eq!(
            body_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("resumed body"),
            Vec::<u8>::new(),
            "the acknowledged payload is not resent"
        );
        server.join().expect("server");
    }

    /// A resume answered 200 (the front ignored Range) carries the whole body again: it must be discarded and fail, never appended as a duplicate.
    #[test]
    fn a_resume_answered_with_200_is_discarded_not_appended() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind a front");
        let port = listener.local_addr().expect("front address").port();
        let server = std::thread::spawn(move || {
            let (mut first, _) = listener.accept().expect("accept the first dial");
            let _ = read_request(&mut first);
            first
                .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n")
                .expect("partial body");
            first.flush().expect("flush");
            drop(first);
            let (mut second, _) = listener.accept().expect("accept the resumed dial");
            let _ = read_request(&mut second);
            second
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\nhello world")
                .expect("full body replay");
            second.flush().expect("flush");
        });
        let meek = Meek {
            dial: "127.0.0.1".to_owned(),
            port,
            fronts: vec![(Ipv4Addr::LOCALHOST.to_string(), port)],
            hosts: vec!["cdn.example".to_owned()],
            https: false,
            quic: false,
            ..entry()
        };
        let mut http = MeekHttp::new_plain(meek, None, Duration::from_secs(8), "/");
        let mut reply = Vec::new();
        assert!(
            http.round_trip_to(b"hello", &mut reply).is_err(),
            "a 200 on resume is the wrong slice and must fail"
        );
        assert_eq!(reply, b"hello", "the replayed body is not appended");
        server.join().expect("server");
    }

    /// The bounded reply cap is cumulative across Range resumes: two under-cap slices that together exceed the bound still refuse.
    #[test]
    fn a_bounded_reply_cap_is_cumulative_across_resumes() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind a front");
        let port = listener.local_addr().expect("front address").port();
        let (head_tx, head_rx) = std::sync::mpsc::channel::<String>();
        let server = std::thread::spawn(move || {
            let (mut first, _) = listener.accept().expect("accept the first dial");
            let _ = read_request(&mut first);
            let mut wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n258\r\n".to_vec();
            wire.extend_from_slice(&vec![b'a'; 600]);
            wire.extend_from_slice(b"\r\n");
            first.write_all(&wire).expect("partial body");
            first.flush().expect("flush");
            drop(first);
            let (mut second, _) = listener.accept().expect("accept the resumed dial");
            let (head, _) = read_request(&mut second);
            head_tx.send(head).expect("report the resumed head");
            let mut tail =
                b"HTTP/1.1 206 Partial Content\r\nContent-Length: 600\r\nConnection: close\r\n\r\n"
                    .to_vec();
            tail.extend_from_slice(&vec![b'a'; 600]);
            second.write_all(&tail).expect("tail");
            second.flush().expect("flush");
        });
        let meek = Meek {
            dial: "127.0.0.1".to_owned(),
            port,
            fronts: vec![(Ipv4Addr::LOCALHOST.to_string(), port)],
            hosts: vec!["cdn.example".to_owned()],
            https: false,
            quic: false,
            ..entry()
        };
        let mut http = MeekHttp::new_plain(meek, None, Duration::from_secs(8), "/");
        assert!(
            http.round_trip_bounded(b"hi", 1024).is_err(),
            "600 + 600 bytes past a 1024 bound refuses instead of landing at 1200"
        );
        let resumed_head = head_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("resumed head");
        assert!(
            resumed_head
                .lines()
                .any(|line| line.eq_ignore_ascii_case("range: bytes=600-")),
            "the retry resumes at the delivered byte: {resumed_head}"
        );
        server.join().expect("server");
    }

    /// A padded mid-body drop resumes by Range under the same cipher pair: the receiver re-arms its framing (header already consumed) and the tail's fresh padding frame strips clean, instead of leaking its prefix byte into the payload.
    #[test]
    fn a_padded_mid_body_drop_resumes_by_range() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind a front");
        let port = listener.local_addr().expect("front address").port();
        let mut meek = entry();
        meek.dial = "127.0.0.1".to_owned();
        meek.port = port;
        meek.fronts = vec![(Ipv4Addr::LOCALHOST.to_string(), port)];
        meek.hosts = vec!["cdn.example".to_owned()];
        meek.https = false;
        meek.quic = false;
        {
            let shape = std::sync::Arc::make_mut(&mut meek.shape);
            shape.meek_payload_padding = 1.0;
            shape.meek_payload_padding_min = 8;
            shape.meek_payload_padding_max = 16;
            shape.meek_payload_padding_omit = 0.0;
        }
        let mut http = MeekHttp::new(meek, None, Duration::from_secs(8), "/", None).expect("http");
        let (_, cookie) = http.cookie.clone().expect("cookie");
        let key = http.meek.obfuscated_key.clone();
        let server = std::thread::spawn(move || {
            let mut sender = PaddingSender::new(
                &key,
                &cookie,
                b"meek-payload-padding-responses",
                PaddingConfig {
                    omit: 0.0,
                    min: 8,
                    max: 16,
                },
                usize::MAX,
            )
            .expect("sender");
            let padded = sender.pad(b"hello world").expect("pads");
            let partial = &padded[..padded.len() - 8];
            let (mut first, _) = listener.accept().expect("accept the first dial");
            let _ = read_request(&mut first);
            let mut wire = format!(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n",
                partial.len()
            )
            .into_bytes();
            wire.extend_from_slice(partial);
            wire.extend_from_slice(b"\r\n");
            first.write_all(&wire).expect("partial padded body");
            first.flush().expect("flush");
            drop(first);
            let tail = sender.pad(b"lo world").expect("pads the tail");
            let (mut second, _) = listener.accept().expect("accept the resumed dial");
            let _ = read_request(&mut second);
            let mut response = format!(
                "HTTP/1.1 206 Partial Content\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                tail.len()
            )
            .into_bytes();
            response.extend_from_slice(&tail);
            second.write_all(&response).expect("tail");
            second.flush().expect("flush");
        });
        let mut reply = Vec::new();
        http.round_trip_to(b"hello", &mut reply)
            .expect("the padded reply resumes whole");
        assert_eq!(reply, b"hello world");
        server.join().expect("server");
    }

    /// An interim 1xx head before the final 200 is skipped, not treated as the response.
    #[test]
    fn an_interim_1xx_head_is_skipped() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind a front");
        let port = listener.local_addr().expect("front address").port();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let _ = read_request(&mut stream);
            stream
                .write_all(b"HTTP/1.1 103 Early Hints\r\nLink: </style.css>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello")
                .expect("early hints then final");
            stream.flush().expect("flush");
        });
        let meek = Meek {
            dial: "127.0.0.1".to_owned(),
            port,
            fronts: vec![(Ipv4Addr::LOCALHOST.to_string(), port)],
            hosts: vec!["cdn.example".to_owned()],
            https: false,
            quic: false,
            ..entry()
        };
        let mut http = MeekHttp::new_plain(meek, None, Duration::from_secs(8), "/");
        let mut reply = Vec::new();
        http.round_trip_to(b"hi", &mut reply)
            .expect("the final head answers");
        assert_eq!(reply, b"hello");
        server.join().expect("server");
    }

    /// The one-shot buffered path accepts replies past the general 1 MiB cap, up to the padded wire bound (tactics replies are server-sized).
    #[test]
    fn a_buffered_reply_past_one_mib_still_lands() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind a front");
        let port = listener.local_addr().expect("front address").port();
        let body_len = 1024 * 1024 + 1;
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let _ = read_request(&mut stream);
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {body_len}\r\nConnection: close\r\n\r\n"
            )
            .expect("head");
            let block = vec![b'y'; 64 * 1024];
            let mut left = body_len;
            while left > 0 {
                let take = left.min(block.len());
                stream.write_all(&block[..take]).expect("body");
                left -= take;
            }
            stream.flush().expect("flush");
        });
        let meek = Meek {
            dial: "127.0.0.1".to_owned(),
            port,
            fronts: vec![(Ipv4Addr::LOCALHOST.to_string(), port)],
            hosts: vec!["cdn.example".to_owned()],
            https: false,
            quic: false,
            ..entry()
        };
        let mut http = MeekHttp::new_plain(meek, None, Duration::from_secs(8), "/");
        let reply = http.round_trip(b"hi").expect("the buffered reply lands");
        assert_eq!(reply.len(), body_len);
        assert!(reply.iter().all(|byte| *byte == b'y'));
        server.join().expect("server");
    }

    /// A bounded buffered reply refuses past its cap instead of buffering to the one-shot bound (the broker transport's packet-sized limit).
    #[test]
    fn a_bounded_buffered_reply_refuses_past_its_cap() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind a front");
        let port = listener.local_addr().expect("front address").port();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let _ = read_request(&mut stream);
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2048\r\nConnection: close\r\n\r\n")
                .expect("head");
            let _ = stream.write_all(&vec![b'z'; 2048]);
            stream.flush().expect("flush");
        });
        let meek = Meek {
            dial: "127.0.0.1".to_owned(),
            port,
            fronts: vec![(Ipv4Addr::LOCALHOST.to_string(), port)],
            hosts: vec!["cdn.example".to_owned()],
            https: false,
            quic: false,
            ..entry()
        };
        let mut http = MeekHttp::new_plain(meek, None, Duration::from_secs(8), "/");
        assert!(
            http.round_trip_bounded(b"hi", 1024).is_err(),
            "a 2048-byte reply past the 1024 cap is refused, not buffered"
        );
        server.join().expect("server");
    }

    /// Read one HTTP request (head and Content-Length body) from a front.
    fn read_request(stream: &mut TcpStream) -> (String, Vec<u8>) {
        let mut data = Vec::new();
        let mut buffer = [0u8; 1024];
        while !data.windows(4).any(|window| window == b"\r\n\r\n") {
            let read = stream.read(&mut buffer).expect("request head");
            if read == 0 {
                break;
            }
            data.extend_from_slice(&buffer[..read]);
        }
        let split = data
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .map_or(data.len(), |at| at + 4);
        let head = String::from_utf8_lossy(&data[..split]).into_owned();
        let length = head
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                if name.eq_ignore_ascii_case("content-length") {
                    value.trim().parse::<usize>().ok()
                } else {
                    None
                }
            })
            .unwrap_or(0);
        let mut body = data[split..].to_vec();
        while body.len() < length {
            let read = stream.read(&mut buffer).expect("request body");
            if read == 0 {
                break;
            }
            body.extend_from_slice(&buffer[..read]);
        }
        body.truncate(length);
        (head, body)
    }

    /// A front that rejects the first request never passed the body on, so the
    /// relay resends the same bytes on a fresh connection instead of dropping
    /// the tunnel.
    #[test]
    fn a_rejected_request_is_retried_on_a_fresh_connection() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind a front");
        let port = listener.local_addr().expect("front address").port();
        let (sent, received) = std::sync::mpsc::channel();
        let server = std::thread::spawn(move || {
            let (mut rejected, _) = listener.accept().expect("accept the rejected dial");
            let (_, rejected_body) = read_request(&mut rejected);
            sent.send(rejected_body).expect("report the rejected body");
            rejected
                .write_all(
                    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .expect("reject");
            rejected.flush().expect("flush the rejection");
            drop(rejected);
            let (mut retried, _) = listener.accept().expect("accept the retried dial");
            let (_, retried_body) = read_request(&mut retried);
            sent.send(retried_body).expect("report the retried body");
            retried
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .expect("accept");
            retried.flush().expect("flush the acceptance");
        });
        let meek = Meek {
            dial: "127.0.0.1".to_owned(),
            port,
            fronts: vec![(Ipv4Addr::LOCALHOST.to_string(), port)],
            hosts: vec!["cdn.example".to_owned()],
            https: false,
            quic: false,
            ..entry()
        };
        let mut http = MeekHttp::new_plain(meek, None, Duration::from_secs(8), "/");
        let mut reply = Vec::new();
        let read = http
            .round_trip_to(b"hello", &mut reply)
            .expect("the retry carries the body");
        assert_eq!(read, 0);
        assert_eq!(reply.len(), 0);
        assert_eq!(
            received
                .recv_timeout(Duration::from_secs(2))
                .expect("first body"),
            b"hello".to_vec()
        );
        assert_eq!(
            received
                .recv_timeout(Duration::from_secs(2))
                .expect("retried body"),
            b"hello".to_vec()
        );
        server.join().expect("server");
    }

    /// A 404 may be the origin answering after it stripped the padding, so it is terminal and the padding sender is dropped: the next request goes unpadded instead of desyncing silently.
    #[test]
    fn a_failed_padded_attempt_drops_padding_instead_of_desyncing() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind a front");
        let port = listener.local_addr().expect("front address").port();
        let (sent, received) = std::sync::mpsc::channel();
        let server = std::thread::spawn(move || {
            let (mut first, _) = listener.accept().expect("accept the first dial");
            let (_, body) = read_request(&mut first);
            sent.send(body).expect("report the first body");
            first
                .write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .expect("answer 404");
            first.flush().expect("flush");
            drop(first);
            let (mut second, _) = listener.accept().expect("accept the second dial");
            let (_, body) = read_request(&mut second);
            sent.send(body).expect("report the second body");
            second
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .expect("accept");
            second.flush().expect("flush");
        });
        let mut meek = entry();
        meek.dial = "127.0.0.1".to_owned();
        meek.port = port;
        meek.fronts = vec![(Ipv4Addr::LOCALHOST.to_string(), port)];
        meek.hosts = vec!["cdn.example".to_owned()];
        meek.https = false;
        meek.quic = false;
        {
            let shape = std::sync::Arc::make_mut(&mut meek.shape);
            shape.meek_payload_padding = 1.0;
            shape.meek_payload_padding_min = 8;
            shape.meek_payload_padding_max = 16;
            shape.meek_payload_padding_omit = 0.0;
        }
        let mut http = MeekHttp::new(meek, None, Duration::from_secs(8), "/", None).expect("http");
        assert!(http.request_padding.is_some(), "padding selected");
        let _cookie = http.cookie.clone().expect("cookie");
        let mut reply = Vec::new();
        assert!(
            http.round_trip_to(b"hello", &mut reply).is_err(),
            "a 404 is terminal: the origin may have consumed the padded frame"
        );
        let _first_wire = received
            .recv_timeout(Duration::from_secs(2))
            .expect("first body");
        assert!(
            http.request_padding.is_none(),
            "padding is dropped after a possibly-consumed failure"
        );
        http.round_trip_to(b"second", &mut reply)
            .expect("the next request goes through unpadded");
        let second_body = received
            .recv_timeout(Duration::from_secs(2))
            .expect("second body");
        server.join().expect("server");
        assert_eq!(
            second_body, b"second",
            "the next request body arrives intact"
        );
    }

    #[test]
    fn the_limited_response_chunk_is_four_kib() {
        assert_eq!(
            response_read_chunk(false),
            crate::foxy_account::DEFAULT_READ_CHUNK
        );
        assert_eq!(response_read_chunk(true), LIMITED_READ_CHUNK);
        assert_eq!(h3_read_chunk(false), 16 * 1024);
        assert_eq!(h3_read_chunk(true), LIMITED_READ_CHUNK);
    }

    #[test]
    fn both_relay_paths_carry_the_limit_into_each_response_reader() {
        for (limit, http1, h3) in [
            (false, crate::foxy_account::DEFAULT_READ_CHUNK, 16 * 1024),
            (true, LIMITED_READ_CHUNK, LIMITED_READ_CHUNK),
        ] {
            let http = MeekHttp::new(entry(), None, Duration::from_secs(1), "/", None)
                .expect("http")
                .with_limit_buffer_sizes(limit);
            assert_eq!(http.response_chunk(), http1);
            assert_eq!(http.h3_response_chunk(), h3);
        }
    }

    #[test]
    fn the_cookie_header_is_cached_and_renewed() {
        let mut http =
            MeekHttp::new(entry(), None, Duration::from_secs(8), "/", None).expect("meek http");
        let (name, value) = http.cookie.clone().expect("cookie");
        let expected = format!("{name}={value}");
        assert_eq!(http.cookie_header.as_deref(), Some(expected.as_str()));
        http.absorb_cookie(&[("Set-Cookie".to_owned(), format!("{name}=renewed; Path=/"))]);
        assert_eq!(http.cookie_header, Some(format!("{name}=renewed")));
    }

    /// A renewed session cookie changes only the presented cookie: both peers created their padding streams once from the original cookie and advance them for the session's life, so absorb must not rekey (the reference behaviour), and the first matching Set-Cookie wins.
    #[test]
    fn a_renewed_cookie_does_not_rekey_the_padding_streams() {
        let mut meek = entry();
        {
            let shape = std::sync::Arc::make_mut(&mut meek.shape);
            shape.meek_payload_padding = 1.0;
            shape.meek_payload_padding_min = 8;
            shape.meek_payload_padding_max = 16;
            shape.meek_payload_padding_omit = 0.0;
        }
        let mut http = MeekHttp::new(meek, None, Duration::from_secs(8), "/", None).expect("http");
        assert!(http.request_padding.is_some(), "padding selected");
        let (name, original) = http.cookie.clone().expect("cookie");
        let key = http.meek.obfuscated_key.clone();
        let config = http.profile.payload_padding.expect("config");
        let limit = http.profile.request_limit;
        // Both directions pad once under the original cookie, then the server renews the session id.
        let sender = http.request_padding.as_mut().expect("sender survives");
        let _ = sender.pad(b"first").expect("pads");
        let mut peer_sender = PaddingSender::new(
            &key,
            &original,
            b"meek-payload-padding-responses",
            config,
            limit,
        )
        .expect("sender");
        let wire_one = peer_sender.pad(b"answer-one").expect("pads");
        let first = http
            .response_padding
            .as_mut()
            .expect("receiver survives")
            .strip(&wire_one)
            .expect("strips")
            .to_vec();
        assert_eq!(first, b"answer-one");
        http.absorb_cookie(&[
            ("Set-Cookie".to_owned(), format!("{name}=renewed")),
            ("Set-Cookie".to_owned(), format!("{name}=evil-later")),
        ]);
        assert_eq!(
            http.cookie_header,
            Some(format!("{name}=renewed")),
            "the first matching cookie wins and is presented next"
        );
        // The continuing streams are byte-identical to peers that never heard of the renewal.
        let mut expected_sender = PaddingSender::new(
            &key,
            &original,
            b"meek-payload-padding-requests",
            config,
            limit,
        )
        .expect("sender");
        let _ = expected_sender.pad(b"first").expect("pads");
        let got = http
            .request_padding
            .as_mut()
            .expect("sender survives")
            .pad(b"second")
            .expect("pads");
        assert_eq!(got, expected_sender.pad(b"second").expect("pads"));
        let wire_two = peer_sender.pad(b"answer-two").expect("pads");
        let second = http
            .response_padding
            .as_mut()
            .expect("receiver survives")
            .strip(&wire_two)
            .expect("strips")
            .to_vec();
        assert_eq!(second, b"answer-two");
    }

    /// A sender rekeyed mid-session pads under the new cookie from a fresh stream, byte-identical to a sender built for that cookie.
    #[test]
    fn a_rekeyed_sender_pads_under_the_new_cookie() {
        let config = PaddingConfig {
            omit: 0.0,
            min: 8,
            max: 16,
        };
        let mut sender =
            PaddingSender::new("key", "cookie0", b"requests", config, 1024).expect("sender");
        let _first = sender.pad(b"first").expect("pads");
        sender.rekey("renewed").expect("rekeys");
        let wire = sender.pad(b"second").expect("pads");
        let mut fresh =
            PaddingSender::new("key", "renewed", b"requests", config, 1024).expect("sender");
        assert_eq!(wire, fresh.pad(b"second").expect("pads"));
        let mut receiver = PaddingReceiver::new("key", "renewed", b"requests").expect("receiver");
        let mut sink = Vec::new();
        receiver.feed(&wire, &mut sink).expect("feeds");
        receiver.finish().expect("clean");
        assert_eq!(sink, b"second");
    }

    /// An empty poll's padding never exceeds the connection's request limit, whatever the shaping range drew.
    #[test]
    fn an_empty_poll_pad_never_exceeds_the_request_limit() {
        let config = PaddingConfig {
            omit: 0.0,
            min: 8,
            max: 60_000,
        };
        let mut sender =
            PaddingSender::new("key", "cookie", b"requests", config, 1024).expect("sender");
        for _ in 0..16 {
            let padded = sender.pad(&[]).expect("pads");
            assert!(
                padded.len() <= 1024,
                "the poll pad fits the request limit: {}",
                padded.len()
            );
            assert!(
                padded.is_empty() || padded.len() >= 3 + 8,
                "a sent poll carries a whole padding frame"
            );
        }
    }

    /// A payload past the connection limit still pads (prefix only, body verbatim) and round-trips; restoring a pre-pad cipher snapshot re-emits identical bytes for a front-rejected retry.
    #[test]
    fn an_over_limit_payload_pads_prefix_only_and_a_restored_cipher_repeats_identical_bytes() {
        let config = PaddingConfig {
            omit: 0.0,
            min: 8,
            max: 16,
        };
        let mut sender =
            PaddingSender::new("key", "cookie", b"requests", config, 16).expect("sender");
        let wire = sender.pad(&[7u8; 17]).expect("pads past the limit");
        assert_eq!(wire.len(), 18, "one prefix byte plus the body");
        let mut receiver = PaddingReceiver::new("key", "cookie", b"requests").expect("receiver");
        let mut sink = Vec::new();
        receiver.feed(&wire, &mut sink).expect("feeds");
        receiver.finish().expect("clean");
        assert_eq!(sink, [7u8; 17], "the body survives verbatim");
        let snapshot = sender.snapshot();
        let first = sender.pad(&[7u8; 16]).expect("pads at the limit");
        assert_eq!(first.len(), 17);
        sender.restore(snapshot).expect("restores");
        let second = sender.pad(&[7u8; 16]).expect("pads again");
        assert_eq!(
            first, second,
            "the restored cipher re-emits the identical frame"
        );
    }

    /// The planned parts borrow the caller's body buffer: its pointer and capacity do not move, a payload plan holds no body copy, and an empty poll's filler stays inside the limit across a restore-and-replan retry.
    #[test]
    fn planned_parts_borrow_the_callers_body_without_copying_it() {
        let config = PaddingConfig {
            omit: 0.0,
            min: 8,
            max: 32,
        };
        let mut sender =
            PaddingSender::new("key", "cookie", b"requests", config, 1024).expect("sender");
        let body = vec![0x5au8; 8192];
        let body_ptr = body.as_ptr();
        let body_cap = body.capacity();
        let plan = sender.plan(&body).expect("plans");
        assert_eq!(plan.header_len, 1, "a payload carries the prefix only");
        let parts: [&[u8]; 3] = [plan.as_slice(), &sender.filler, &body];
        assert_eq!(
            parts[2].as_ptr(),
            body_ptr,
            "the body part is the caller's buffer"
        );
        assert_eq!(body.as_ptr(), body_ptr, "the caller's buffer did not move");
        assert_eq!(
            body.capacity(),
            body_cap,
            "the caller's buffer did not grow"
        );
        assert!(
            sender.filler.is_empty(),
            "a payload plan holds no body copy"
        );
        sender.finish_plan();
        let snapshot = sender.snapshot();
        let first = sender.plan(&[]).expect("plans a poll");
        assert_eq!(
            first.header_len, 3,
            "a padded poll carries its frame header"
        );
        assert!(
            3 + sender.filler.len() <= 1024,
            "the poll frame fits the request limit"
        );
        let first_header = first.header;
        let first_len = sender.filler.len();
        let filler_cap = sender.filler.capacity();
        sender.restore(snapshot).expect("restores");
        let second = sender.plan(&[]).expect("replans the poll");
        assert_eq!(
            second.header, first_header,
            "the replanned header is identical"
        );
        assert_eq!(
            sender.filler.len(),
            first_len,
            "the replanned poll keeps its size"
        );
        assert_eq!(
            sender.filler.capacity(),
            filler_cap,
            "the filler buffer does not grow on a retry"
        );
        sender.finish_plan();
    }

    /// A cookie carries the seed and the encrypted endpoint payload.
    #[test]
    fn a_cookie_carries_a_seed_then_an_encrypted_payload() {
        let meek = entry();
        let chosen = profile(&meek.shape, meek.protocol);
        let (name, value) = make_cookie(&meek, None, &chosen.cookie_name, false).expect("cookie");
        assert_eq!(name, chosen.cookie_name);
        assert!(name.as_bytes()[0].is_ascii_uppercase());
        let bytes = ferrox_core::b64::decode(value.as_bytes()).expect("base64");
        assert!(bytes.len() > SEED_LENGTH + 8 + MIN_COOKIE_PADDING + 32);
    }

    /// The default profile draws one uppercase cookie letter.
    #[test]
    fn the_cookie_name_is_one_letter_when_the_alternate_coin_fails() {
        let meek = entry();
        let chosen = profile(&meek.shape, meek.protocol);
        let (name, _) = make_cookie(&meek, None, &chosen.cookie_name, false).expect("cookie");
        assert_eq!(name.len(), 1);
    }

    /// An alternate cookie name is a two-to-ten character lowercase word.
    #[test]
    fn an_alternate_cookie_name_is_a_lowercase_word() {
        let shape = TlsShape {
            meek_alternate_cookie_name: 1.0,
            ..TlsShape::default()
        };
        for _ in 0..64 {
            let chosen = profile(&shape, "FRONTED-MEEK-OSSH");
            assert!((2..=10).contains(&chosen.cookie_name.len()));
            assert!(
                chosen
                    .cookie_name
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte == b'_')
            );
        }
    }

    #[test]
    fn the_profile_draws_a_user_agent_by_probability() {
        let always = TlsShape {
            user_agent_probability: 1.0,
            ..TlsShape::default()
        };
        let never = TlsShape {
            user_agent_probability: 0.0,
            ..TlsShape::default()
        };
        for _ in 0..16 {
            let chosen = profile(&always, "FRONTED-MEEK-OSSH");
            assert!(chosen.user_agent.starts_with("Mozilla/5.0 ("));
        }
        let empty = profile(&never, "FRONTED-MEEK-OSSH");
        assert!(!empty.user_agent.starts_with("Mozilla/5.0 ("));
    }

    /// An alternate content type is one of the cover media types.
    #[test]
    fn an_alternate_content_type_is_a_cover_type() {
        let shape = TlsShape {
            meek_alternate_content_type: 1.0,
            ..TlsShape::default()
        };
        for _ in 0..64 {
            let chosen = profile(&shape, "FRONTED-MEEK-OSSH");
            assert!(ALTERNATE_CONTENT_TYPES.contains(&chosen.content_type));
        }
    }

    /// A shaped request cap falls inside the configured range.
    #[test]
    fn traffic_shaping_draws_the_request_limit_inside_its_range() {
        let shape = TlsShape {
            meek_traffic_shaping: 1.0,
            meek_min_limit_request: 1024,
            meek_max_limit_request: 2048,
            ..TlsShape::default()
        };
        for _ in 0..64 {
            let chosen = profile(&shape, "FRONTED-MEEK-OSSH");
            assert!((1024..=2048).contains(&chosen.request_limit));
        }
    }

    /// A protocol outside the shaping list keeps the full cap.
    #[test]
    fn traffic_shaping_skips_a_protocol_outside_its_limit() {
        let shape = TlsShape {
            meek_traffic_shaping: 1.0,
            meek_traffic_shaping_protocols: vec!["TLS-OSSH".to_owned()],
            meek_min_limit_request: 1024,
            meek_max_limit_request: 2048,
            ..TlsShape::default()
        };
        let chosen = profile(&shape, "FRONTED-MEEK-OSSH");
        assert_eq!(chosen.request_limit, MAX_REQUEST_PAYLOAD);
    }

    /// Redial is selected only when the shaping coin lands.
    #[test]
    fn redial_tls_is_selected_only_inside_traffic_shaping() {
        let shaped = TlsShape {
            meek_traffic_shaping: 1.0,
            meek_redial_tls: 1.0,
            ..TlsShape::default()
        };
        assert_eq!(profile(&shaped, "FRONTED-MEEK-OSSH").redial_tls, 1.0);
        let unshaped = TlsShape {
            meek_traffic_shaping: 0.0,
            meek_redial_tls: 1.0,
            ..TlsShape::default()
        };
        assert_eq!(profile(&unshaped, "FRONTED-MEEK-OSSH").redial_tls, 0.0);
    }

    /// A head and the caller's body reach the socket as the one request the staged buffer built.
    #[test]
    fn the_head_and_body_are_the_request_the_staging_buffer_built() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("binds");
        let address = listener.local_addr().expect("address");
        let body = vec![0x5au8; 4096];
        let head = crate::foxy_account::request_head(
            "POST",
            "cdn.example",
            "/",
            &[("X-A", "1")],
            body.len(),
        );
        let want = crate::foxy_account::request("POST", "cdn.example", "/", &[("X-A", "1")], &body);
        let total = want.len();
        let reader = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().expect("accepts");
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .expect("timeout");
            let mut got = vec![0u8; total];
            socket.read_exact(&mut got).expect("reads");
            got
        });
        let stream = TcpStream::connect(address).expect("connects");
        let mut meek = MeekStream::Plain(stream);
        meek.write_parts(&[&head, &body]).expect("writes");
        meek.flush().expect("flushes");
        assert_eq!(reader.join().expect("joins"), want);
    }

    /// A timeout larger than an `Instant` can hold is a budget, not a panic.
    #[test]
    fn a_timeout_too_large_for_an_instant_still_gets_a_deadline() {
        assert!(request_deadline(Duration::MAX) > Instant::now());
    }

    /// A response that trickles bytes still stops at the request deadline.
    #[test]
    fn a_trickling_response_cannot_outlive_the_request_deadline() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("binds");
        let address = listener.local_addr().expect("address");
        let writer = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().expect("accepts");
            for _ in 0..50 {
                if socket.write_all(b"x").is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        });
        let stream = TcpStream::connect(address).expect("connects");
        let mut meek = MeekStream::Plain(stream);
        let mut io = DeadlineStream {
            stream: &mut meek,
            deadline: Instant::now() + Duration::from_millis(40),
            armed_at: None,
        };
        let mut got = 0usize;
        let mut buf = [0u8; 8];
        let error = loop {
            match io.read(&mut buf) {
                Ok(0) => break None,
                Ok(read) => got += read,
                Err(error) => break Some(error),
            }
        };
        assert!(
            got < 50,
            "the deadline stopped the trickle after {got} bytes"
        );
        assert_eq!(
            error.expect("a timed-out read").kind(),
            std::io::ErrorKind::TimedOut
        );
        drop(meek);
        writer.join().expect("joins");
    }

    /// Padding is selected only for a MEEK protocol and only when its coin lands.
    #[test]
    fn payload_padding_is_selected_only_for_meek_when_the_coin_lands() {
        let shape = TlsShape {
            meek_payload_padding: 1.0,
            meek_payload_padding_min: 8,
            meek_payload_padding_max: 16,
            ..TlsShape::default()
        };
        let chosen = profile(&shape, "FRONTED-MEEK-OSSH");
        assert!(chosen.payload_padding.is_some());
        assert_eq!(chosen.request_limit, MAX_REQUEST_PAYLOAD - 1);
        assert!(profile(&shape, "TLS-OSSH").payload_padding.is_none());
        let off = TlsShape {
            meek_payload_padding: 0.0,
            ..TlsShape::default()
        };
        assert!(profile(&off, "FRONTED-MEEK-OSSH").payload_padding.is_none());
    }

    fn padding_pair(omit: f64) -> (PaddingSender, PaddingReceiver) {
        let config = PaddingConfig {
            omit,
            min: 8,
            max: 16,
        };
        (
            PaddingSender::new("key", "cookie", b"requests", config, usize::MAX).expect("sender"),
            PaddingReceiver::new("key", "cookie", b"requests").expect("receiver"),
        )
    }

    /// A non-empty payload carries the no-padding prefix and is restored byte for byte.
    #[test]
    fn a_padded_payload_round_trips_through_the_sender_and_receiver() {
        for len in [1usize, 17, 4096] {
            let (mut sender, mut receiver) = padding_pair(0.0);
            let body = vec![0x5au8; len];
            let padded = sender.pad(&body).expect("pads");
            assert_eq!(padded.len(), len + 1);
            assert_eq!(receiver.strip(&padded).expect("strips"), body);
        }
    }

    /// An empty payload is either a full padding frame or omitted entirely.
    #[test]
    fn an_empty_payload_is_padded_or_omitted() {
        let (mut sender, mut receiver) = padding_pair(0.0);
        let padded = sender.pad(&[]).expect("pads");
        assert!((3 + 8..=3 + 16).contains(&padded.len()));
        assert_eq!(receiver.strip(&padded).expect("strips"), [] as [u8; 0]);

        let (mut sender, _) = padding_pair(1.0);
        assert_eq!(sender.pad(&[]).expect("pads"), [] as [u8; 0]);
    }

    /// Consecutive padded frames are consumed until the payload begins.
    #[test]
    fn a_padding_receiver_consumes_every_frame_before_the_payload() {
        let (mut sender, mut receiver) = padding_pair(0.0);
        let mut frames = sender.pad(&[]).expect("pads");
        frames.extend(sender.pad(&[]).expect("pads"));
        frames.extend(sender.pad(&[0x42, 0x43]).expect("pads"));
        assert_eq!(receiver.strip(&frames).expect("strips"), [0x42, 0x43]);
    }

    #[test]
    fn the_stripped_payload_is_borrowed_from_the_received_body() {
        let (mut sender, mut receiver) = padding_pair(0.0);
        let frames = sender.pad(&[0x42, 0x43]).expect("pads");
        let body = receiver.strip(&frames).expect("strips");
        assert_eq!(body, [0x42, 0x43]);
        assert_eq!(body.as_ptr(), frames[frames.len() - body.len()..].as_ptr());
    }

    /// The streaming strip agrees with the whole-buffer strip at every chunk boundary, including frames split mid-header.
    #[test]
    fn a_streaming_strip_matches_the_whole_buffer_strip_at_every_split() {
        let (mut sender, _) = padding_pair(0.0);
        let mut wire = sender.pad(&[]).expect("pads");
        wire.extend(sender.pad(&[]).expect("pads"));
        wire.extend(sender.pad(&[0x42, 0x43]).expect("pads"));
        for split in 0..=wire.len() {
            let (_, mut receiver) = padding_pair(0.0);
            let mut sink = Vec::new();
            receiver
                .feed(&wire[..split], &mut sink)
                .expect("first chunk");
            receiver
                .feed(&wire[split..], &mut sink)
                .expect("second chunk");
            receiver.finish().expect("whole frames");
            assert_eq!(sink, [0x42, 0x43], "split at {split}");
        }
        let (_, mut receiver) = padding_pair(0.0);
        let mut sink = Vec::new();
        for byte in &wire {
            receiver
                .feed(std::slice::from_ref(byte), &mut sink)
                .expect("one byte");
        }
        receiver.finish().expect("whole frames");
        assert_eq!(sink, [0x42, 0x43], "byte at a time");
    }

    /// A body cut mid-frame is an error at the end, with nothing written for the incomplete frame.
    #[test]
    fn a_streaming_strip_refuses_truncated_frames() {
        let (mut sender, _) = padding_pair(0.0);
        let frame = sender.pad(&[]).expect("pads");
        let (_, mut receiver) = padding_pair(0.0);
        let mut sink = Vec::new();
        receiver
            .feed(&frame[..2], &mut sink)
            .expect("prefix and one size byte");
        assert_eq!(
            receiver.finish(),
            Err("psiphon meek padding: truncated size".to_owned())
        );
        assert_eq!(sink.len(), 0);

        let (_, mut receiver) = padding_pair(0.0);
        let mut sink = Vec::new();
        receiver
            .feed(&frame[..frame.len() - 1], &mut sink)
            .expect("all but one pad byte");
        assert_eq!(
            receiver.finish(),
            Err("psiphon meek padding: truncated padding".to_owned())
        );
        assert_eq!(sink.len(), 0);
    }

    /// An unknown prefix poisons the receiver: later feeds fail the same way instead of emitting garbage from a desynced stream.
    #[test]
    fn a_streaming_strip_poisons_on_an_unknown_prefix() {
        let (_, mut receiver) = padding_pair(0.0);
        let mut bogus = [2u8];
        receiver.cipher.apply_keystream(&mut bogus);
        let mut sink = Vec::new();
        assert_eq!(
            receiver.feed(&bogus, &mut sink),
            Err("psiphon meek padding: unknown prefix".to_owned())
        );
        assert_eq!(
            receiver.feed(&[0], &mut sink),
            Err("psiphon meek padding: unknown prefix".to_owned())
        );
        assert_eq!(sink.len(), 0);
    }

    /// Framing resets between responses: a second padded body through the same receiver strips clean instead of leaking its prefix and padding frames into the payload.
    #[test]
    fn a_streaming_strip_resets_framing_between_responses() {
        let (mut sender, mut receiver) = padding_pair(0.0);
        for payload in [&b"first"[..], &b"second"[..], &b""[..], &b"fourth"[..]] {
            let wire = sender.pad(payload).expect("pads");
            let mut sink = Vec::new();
            receiver.feed(&wire, &mut sink).expect("feeds");
            receiver.finish().expect("clean finish");
            assert_eq!(sink, payload, "payload {payload:?} round-trips in sequence");
        }
    }

    /// An omitted poll (no wire bytes at all) finishes clean with no payload, exactly as the whole-buffer strip reads an empty body.
    #[test]
    fn a_streaming_strip_accepts_an_omitted_body() {
        let (_, mut receiver) = padding_pair(0.0);
        let mut sink = Vec::new();
        receiver.feed(&[], &mut sink).expect("no chunks");
        receiver.finish().expect("clean finish");
        assert_eq!(sink.len(), 0);
    }

    /// The cookie signals payload padding only when the profile selected it.
    #[test]
    fn the_cookie_signals_payload_padding() {
        assert_eq!(
            cookie_plaintext("FRONTED-MEEK-OSSH", None, false),
            r#"{"v":4,"t":"FRONTED-MEEK-OSSH"}"#
        );
        assert_eq!(
            cookie_plaintext("FRONTED-MEEK-CDN-OSSH", Some("endpoint"), true),
            r#"{"v":4,"p":true,"t":"FRONTED-MEEK-OSSH","e":"endpoint"}"#
        );
    }

    #[test]
    fn the_cookie_names_the_base_tunnel_protocol() {
        assert_eq!(
            cookie_protocol("FRONTED-MEEK-CDN-OSSH"),
            "FRONTED-MEEK-OSSH"
        );
        assert_eq!(
            cookie_protocol("FRONTED-MEEK-CDN-HTTP-OSSH"),
            "FRONTED-MEEK-HTTP-OSSH"
        );
        assert_eq!(
            cookie_protocol("UNFRONTED-MEEK-HTTPS-OSSH"),
            "UNFRONTED-MEEK-HTTPS-OSSH"
        );
    }
}

#[cfg(test)]
mod math_order_cost {
    use std::hint::black_box;

    fn old_cookie_plaintext(protocol: &str, endpoint: Option<&str>, padding: bool) -> String {
        let protocol = super::cookie_protocol(protocol);
        match (padding, endpoint) {
            (true, Some(endpoint)) => {
                format!(r#"{{"v":4,"p":true,"t":"{protocol}","e":"{endpoint}"}}"#)
            }
            (true, None) => format!(r#"{{"v":4,"p":true,"t":"{protocol}"}}"#),
            (false, Some(endpoint)) => format!(r#"{{"v":4,"t":"{protocol}","e":"{endpoint}"}}"#),
            (false, None) => format!(r#"{{"v":4,"t":"{protocol}"}}"#),
        }
    }

    fn long_protocol() -> String {
        let mut protocol = String::from("FRONTED-MEEK-CDN-OSSH");
        for _ in 0..64 {
            protocol.push_str("-SEGMENT");
        }
        protocol
    }

    fn long_endpoint() -> String {
        let mut endpoint = String::from("https://meek.example/");
        for _ in 0..64 {
            endpoint.push_str("segment/");
        }
        endpoint
    }

    #[inline(never)]
    fn plaintext_fast(rounds: usize) -> usize {
        let protocol = long_protocol();
        let endpoint = long_endpoint();
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(
                super::cookie_plaintext(
                    black_box(protocol.as_str()),
                    Some(black_box(endpoint.as_str())),
                    true,
                )
                .len(),
            );
        }
        total
    }

    #[inline(never)]
    fn plaintext_old(rounds: usize) -> usize {
        let protocol = long_protocol();
        let endpoint = long_endpoint();
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(
                old_cookie_plaintext(
                    black_box(protocol.as_str()),
                    Some(black_box(endpoint.as_str())),
                    true,
                )
                .len(),
            );
        }
        total
    }

    #[test]
    fn the_meek_plaintext_costs_the_format() {
        let protocol = long_protocol();
        let endpoint = long_endpoint();
        for padding in [false, true] {
            for endpoint in [None, Some(endpoint.as_str())] {
                assert_eq!(
                    super::cookie_plaintext(&protocol, endpoint, padding),
                    old_cookie_plaintext(&protocol, endpoint, padding)
                );
            }
        }
        assert_eq!(plaintext_fast(16), plaintext_old(16));
    }
}

#[cfg(test)]
mod pad_cost {
    use super::*;

    fn old_pad(sender: &mut PaddingSender, body: &[u8]) -> Result<Vec<u8>, String> {
        if body.is_empty() {
            if coin_probability(sender.config.omit) {
                return Ok(Vec::new());
            }
            let span = sender.config.max - sender.config.min + 1;
            let size = sender.config.min
                + usize::try_from(random_below(u64::try_from(span).unwrap_or(1))).unwrap_or(0);
            let mut header = [1u8, (size >> 8) as u8, size as u8];
            sender.cipher.apply_keystream(&mut header);
            let mut out = Vec::with_capacity(header.len() + size);
            out.extend_from_slice(&header);
            out.resize(header.len() + size, 0);
            crate::entropy::fill(&mut out[header.len()..])
                .ok_or_else(|| "psiphon meek padding entropy: no entropy".to_owned())?;
            return Ok(out);
        }
        let mut prefix = [0u8];
        sender.cipher.apply_keystream(&mut prefix);
        let mut out = Vec::with_capacity(1 + body.len());
        out.push(prefix[0]);
        out.extend_from_slice(body);
        Ok(out)
    }

    fn sender() -> PaddingSender {
        PaddingSender::new(
            "obfuscated-key",
            "cookie-value",
            b"meek-payload-padding-requests",
            PaddingConfig {
                omit: 0.0,
                min: 8,
                max: 32,
            },
            usize::MAX,
        )
        .expect("sender")
    }

    #[inline(never)]
    fn pad_fast(sender: &mut PaddingSender, body: &[u8], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let plan = sender.plan(std::hint::black_box(body)).unwrap();
            let len = usize::from(plan.header_len) + sender.filler.len() + body.len();
            let first = if plan.header_len > 0 {
                plan.header[0]
            } else {
                body[0]
            };
            sender.finish_plan();
            total = total.wrapping_add(len).wrapping_add(usize::from(first));
        }
        total
    }

    #[inline(never)]
    fn pad_old(sender: &mut PaddingSender, body: &[u8], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let out = old_pad(sender, std::hint::black_box(body)).unwrap();
            total = total
                .wrapping_add(out.len())
                .wrapping_add(usize::from(out[0]));
        }
        total
    }

    #[test]
    fn the_reused_padding_buffer_matches_the_fresh_one() {
        let body: Vec<u8> = (0..1400).map(|at| (at * 47) as u8).collect();
        let mut fast = sender();
        let mut old = sender();
        assert_eq!(
            fast.pad(&body).unwrap(),
            old_pad(&mut old, &body).unwrap().as_slice()
        );
        assert_eq!(pad_fast(&mut fast, &body, 4), pad_old(&mut old, &body, 4));
    }
}

#[cfg(test)]
mod math_order9_cost {
    use super::*;

    fn sender() -> PaddingSender {
        PaddingSender::new(
            "obfuscated-key",
            "cookie-value",
            b"meek-payload-padding-requests",
            PaddingConfig {
                omit: 0.0,
                min: 8,
                max: 32,
            },
            usize::MAX,
        )
        .expect("sender")
    }

    fn restore_old(sender: &mut PaddingSender, consumed: u64) -> Result<(), String> {
        sender.cipher = padding_cipher(&sender.key, &sender.cookie, &sender.direction)?;
        let mut left = consumed;
        let mut scratch = [0u8; 1024];
        while left > 0 {
            let n = left.min(scratch.len() as u64) as usize;
            sender.cipher.apply_keystream(&mut scratch[..n]);
            left -= n as u64;
        }
        sender.consumed = consumed;
        Ok(())
    }

    #[inline(never)]
    fn restore_old_probe(consumed: u64, rounds: usize) -> usize {
        let mut sender = sender();
        let mut total = 0usize;
        for _ in 0..rounds {
            restore_old(&mut sender, std::hint::black_box(consumed)).unwrap();
            let mut block = [0u8; 16];
            sender.cipher.apply_keystream(&mut block);
            total = total.wrapping_add(usize::from(block[0]));
        }
        total
    }

    #[inline(never)]
    fn restore_new_probe(consumed: u64, rounds: usize) -> usize {
        let mut sender = sender();
        let mut total = 0usize;
        for _ in 0..rounds {
            sender.restore(std::hint::black_box(consumed)).unwrap();
            let mut block = [0u8; 16];
            sender.cipher.apply_keystream(&mut block);
            total = total.wrapping_add(usize::from(block[0]));
        }
        total
    }

    #[test]
    fn the_rebuild_seeks_to_the_same_position() {
        for consumed in [0, 1, 15, 16, 17, 31, 32, 33, 4095, 4096, 65537, 1 << 20] {
            let mut old = sender();
            let mut new = sender();
            restore_old(&mut old, consumed).unwrap();
            new.restore(consumed).unwrap();
            let mut old_block = [0u8; 32];
            let mut new_block = [0u8; 32];
            old.cipher.apply_keystream(&mut old_block);
            new.cipher.apply_keystream(&mut new_block);
            assert_eq!(old.consumed, new.consumed);
            assert_eq!(old_block, new_block);
        }
        assert_eq!(restore_old_probe(65537, 4), restore_new_probe(65537, 4));
    }
}

#[cfg(test)]
mod math_order10_hop_cost {
    use super::is_hop_by_hop;

    fn old(name: &str) -> bool {
        [
            "connection",
            "keep-alive",
            "proxy-connection",
            "transfer-encoding",
            "upgrade",
            "host",
        ]
        .into_iter()
        .any(|hop| name.eq_ignore_ascii_case(hop))
    }

    #[inline(never)]
    fn fast_probe(name: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total += usize::from(is_hop_by_hop(std::hint::black_box(name)));
        }
        total
    }

    #[inline(never)]
    fn old_probe(name: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total += usize::from(old(std::hint::black_box(name)));
        }
        total
    }

    #[test]
    fn the_hop_match_costs_one_length_switch() {
        for name in [
            "connection",
            "Connection",
            "keep-alive",
            "proxy-connection",
            "transfer-encoding",
            "upgrade",
            "host",
            "content-length",
            "x-forwarded-for",
            "",
            "a",
            "1234567890123456",
        ] {
            assert_eq!(is_hop_by_hop(name), old(name), "{name:?}");
            assert_eq!(fast_probe(name, 64), old_probe(name, 64), "{name:?}");
        }
    }
}
