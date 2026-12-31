//! Juicity over QUIC: exporter authentication, trojanc streams, and UDP over stream.

use crate::conn::Connection;
use crate::json::Json;
use crate::proxy::{self, Destination};
use crate::quic::{self, Activity, Datagram, QuicStream, QuicheConnection};
use bytes::BufMut as _;
use ferrox_core::juicity as wire;
use ferrox_core::tls::Anchors;
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::thread;
use std::time::{Duration, Instant};

const SCID_LEN: usize = 16;
const DEFAULT_HEARTBEAT: Duration = Duration::from_secs(5);
const POLL: Duration = Duration::from_millis(100);
const PEER_POLL: Duration = Duration::from_millis(1);
const ACK_POLL: Duration = Duration::from_millis(25);
const CLIENT_UDP_IDLE: Duration = Duration::from_secs(300);
const SERVER_UDP_IDLE: Duration = Duration::from_secs(180);
const UDP_DRAIN_TIMEOUT: Duration = Duration::from_secs(10);
const AUTH_TIMEOUT: Duration = Duration::from_secs(10);
const HEADER_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_SESSIONS: usize = 1024;
const MAX_UDP_SOCKETS: usize = 2048;
const MAX_LANES: usize = 64;
const LANES_PER_KEY: usize = 8;
/// Slots per client lane: eight lanes keep their batches alive for the lane's lifetime, so a full
/// sixteen-slot batch costs ~1 MiB each; four slots still take a GSO burst of over a hundred packets.
const CLIENT_RECV_SLOTS: usize = 4;
const UDP_BUFFER: usize = 65_535;
const UDP_FRAME_HEADER_MAX: usize = 2 + wire::MAX_ADDRESS + 2 + 2;
const MAX_FRAME: usize = UDP_FRAME_HEADER_MAX + u16::MAX as usize;
const MAX_UDP_DOMAIN_ENTRIES: usize = 256;
const UNDERLAY_MAX_SESSIONS: usize = 4096;
const UNDERLAY_MAX_ADOPTING: usize = 128;
const UNDERLAY_MAX_FLOWS: usize = 256;
const UNDERLAY_MAX_QUEUE: usize = 4096;
const UNDERLAY_MAX_QUEUE_BYTES: usize = 8 * 1024 * 1024;
const UNDERLAY_AUTH_CHUNK: usize = 4096;
const MAX_UNDERLAY_AUTH: usize =
    wire::UNDERLAY_SALT_LEN + wire::UNDERLAY_KEY_LEN + 1 + 1 + wire::MAX_ADDRESS + 2;
/// QUIC reactor workers an inbound spreads its peers across.
#[cfg(unix)]
const MAX_SERVER_WORKERS: usize = 32;

#[cfg(test)]
std::thread_local! {
    static SHORT_LOOKUPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static SALT_COPIES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn lanes_for_burst() -> usize {
    static CORES: OnceLock<usize> = OnceLock::new();
    let cores =
        *CORES.get_or_init(|| thread::available_parallelism().map_or(1, std::num::NonZero::get));
    (cores / 2).clamp(1, LANES_PER_KEY)
}

fn juicity_bbr_params() -> quiche::BbrParams {
    quiche::BbrParams {
        startup_cwnd_gain: Some(8.0),
        startup_pacing_gain: Some(3.0),
        startup_full_bw_rounds: Some(8),
        drain_cwnd_gain: Some(8.0),
        drain_pacing_gain: Some(1.0 / 3.0),
        probe_bw_cwnd_gain: Some(8.0),
        probe_bw_up_cwnd_gain: Some(8.0),
        ..Default::default()
    }
}

fn quiche_cc(name: &str) -> &'static str {
    match name.trim().to_ascii_lowercase().as_str() {
        "cubic" => "cubic",
        "reno" | "new_reno" | "newreno" => "reno",
        _ => "bbr",
    }
}

fn is_wait(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
    )
}

fn parse_mark_u32(text: &str) -> Option<u32> {
    let text = text.trim();
    let (digits, radix) =
        if let Some(rest) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
            (rest, 16)
        } else if let Some(rest) = text.strip_prefix("0b").or_else(|| text.strip_prefix("0B")) {
            (rest, 2)
        } else if let Some(rest) = text.strip_prefix("0o").or_else(|| text.strip_prefix("0O")) {
            (rest, 8)
        } else if text.len() > 1 && text.starts_with('0') {
            (&text[1..], 8)
        } else {
            (text, 10)
        };
    let digits: String = digits.chars().filter(|byte| *byte != '_').collect();
    u32::from_str_radix(&digits, radix).ok()
}

fn parse_fwmark(value: Option<&Json>) -> Result<Option<i32>, String> {
    let Some(value) = value else {
        return Ok(None);
    };
    match value {
        Json::Null => Ok(None),
        Json::Str(text) => {
            let text = text.trim();
            if text.is_empty() {
                return Ok(None);
            }
            parse_mark_u32(text)
                .map(|mark| Some(i32::from_ne_bytes(mark.to_ne_bytes())))
                .ok_or_else(|| format!("fwmark `{text}` is not a uint32"))
        }
        _ => value
            .as_u32()
            .map(|mark| Some(i32::from_ne_bytes(mark.to_ne_bytes())))
            .ok_or_else(|| "fwmark is not a uint32".to_owned()),
    }
}

fn parse_native_source(value: Option<&Json>) -> Result<Option<proxy::SendThrough>, String> {
    let Some(value) = value else {
        return Ok(None);
    };
    if matches!(value, Json::Null) {
        return Ok(None);
    }
    let text = value.as_str().ok_or("send_through is not a string")?.trim();
    if text.is_empty() {
        return Ok(None);
    }
    proxy::parse_source_address(text)
        .map(Some)
        .map_err(|reason| format!("send_through {reason}"))
}

const NATIVE_CONFIG_KEYS: &[&str] = &[
    "server",
    "uuid",
    "password",
    "sni",
    "allow_insecure",
    "pinned_certchain_sha256",
    "protect_path",
    "forward",
    "users",
    "certificate",
    "private_key",
    "fwmark",
    "send_through",
    "dialer_link",
    "disable_outbound_udp443",
    "listen",
    "congestion_control",
    "log_level",
    "initial_rtt",
    "keep_alive_interval",
    "underlay_evict_timeout",
    "enable_0rtt",
];

fn native_object(pairs: Vec<(&str, Json)>) -> Json {
    Json::Obj(
        pairs
            .into_iter()
            .map(|(key, value)| (key.to_owned(), value))
            .collect(),
    )
}

fn native_nonempty<'a>(root: &'a Json, key: &str) -> Option<&'a str> {
    root.get(key)
        .and_then(Json::as_str)
        .filter(|text| !text.trim().is_empty())
}

fn native_endpoint(value: &str, field: &str) -> Result<(String, u16), String> {
    let value = value.trim();
    let (host, port) = split_endpoint(value);
    let port = port.ok_or_else(|| format!("juicity native {field} `{value}` has no port"))?;
    Ok((host.to_owned(), port))
}

fn native_listen_host(host: &str) -> String {
    if host.is_empty() {
        "::".to_owned()
    } else {
        host.to_owned()
    }
}

fn copy_native(root: &Json, key: &str, into: &mut Vec<(String, Json)>) {
    let Some(value) = root.get(key) else {
        return;
    };
    let keep = match value {
        Json::Null => false,
        Json::Str(text) => !text.trim().is_empty(),
        _ => true,
    };
    if keep {
        into.push((key.to_owned(), value.clone()));
    }
}

fn warn_native_unwired(root: &Json, client: bool) {
    if native_nonempty(root, "protect_path").is_none() {
        return;
    }
    if client {
        if !cfg!(any(target_os = "linux", target_os = "android")) {
            eprintln!(
                "juicity native protect_path is only wired on Linux and Android; sockets are not protected"
            );
        }
    } else {
        eprintln!(
            "juicity native protect_path is a client option; server sockets are not protected"
        );
    }
}

#[derive(Clone)]
struct DialerShare {
    userinfo: String,
    host: String,
    port: u16,
    params: HashMap<String, String>,
}

fn hex_pair(high: u8, low: u8) -> Option<u8> {
    if high == b'+' {
        return ferrox_core::hex::digit(low);
    }
    let high = ferrox_core::hex::digit(high)?;
    let low = ferrox_core::hex::digit(low)?;
    Some(high << 4 | low)
}

fn dialer_percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let ptr: *mut u8 = out.as_mut_ptr();
    let mut written = 0usize;
    let mut at = 0usize;
    while let Some(hit) = ferrox_core::foxy::octet_in(bytes, at, b'%') {
        let run = hit - at;
        // SAFETY: `written <= at` and `hit <= bytes.len()`, so both windows lie inside the input and the reserved output.
        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr().add(at), ptr.add(written), run);
        }
        written += run;
        if let Some(pair) = bytes.get(hit + 1..hit + 3)
            && let Some(byte) = hex_pair(pair[0], pair[1])
        {
            // SAFETY: `written <= hit < bytes.len()`, so the slot is inside the reserved window.
            unsafe { ptr.add(written).write(byte) };
            written += 1;
            at = hit + 3;
        } else {
            // SAFETY: `written <= hit < bytes.len()`, so the slot is inside the reserved window.
            unsafe { ptr.add(written).write(b'%') };
            written += 1;
            at = hit + 1;
        }
    }
    let tail = bytes.len() - at;
    // SAFETY: `written <= at` and `at + tail == bytes.len()`, so both windows lie inside the input and the reserved output.
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr().add(at), ptr.add(written), tail);
    }
    written += tail;
    // SAFETY: every written byte came from the input or a decoded escape, and the output reserves the input length.
    unsafe { out.set_len(written) };
    match String::from_utf8(out) {
        Ok(text) => text,
        Err(error) => String::from_utf8_lossy(error.as_bytes()).into_owned(),
    }
}

fn dialer_query_decode(value: &str) -> String {
    dialer_percent_decode(&value.replace('+', " "))
}

fn dialer_base64(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut buffer = 0u32;
    let mut bits = 0u32;
    for byte in text.bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' | b'\r' | b'\n' | b' ' | b'\t' => continue,
            _ => return None,
        };
        buffer = (buffer << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
        }
    }
    (bits < 6).then_some(out)
}

fn dialer_split_host_port(hostport: &str, default_port: u16) -> Result<(String, u16), String> {
    let parse_port = |text: &str| -> Result<u16, String> {
        let port: u16 = text
            .parse()
            .map_err(|_| format!("dialer_link `{text}` is not a port"))?;
        if port == 0 {
            return Err(format!("dialer_link `{text}` is not a port"));
        }
        Ok(port)
    };
    if let Some(rest) = hostport.strip_prefix('[') {
        return match rest.split_once(']') {
            Some((inside, "")) => Ok((inside.to_owned(), default_port)),
            Some((inside, after)) => match after.strip_prefix(':') {
                Some(text) => Ok((inside.to_owned(), parse_port(text)?)),
                None => Err(format!("dialer_link `{hostport}` is not a host:port")),
            },
            None => Err(format!("dialer_link `{hostport}` is not a host:port")),
        };
    }
    if hostport.matches(':').count() == 1 {
        let (host, text) = hostport.split_once(':').expect("one colon counted");
        return Ok((host.to_owned(), parse_port(text)?));
    }
    Ok((hostport.to_owned(), default_port))
}

fn dialer_share(link: &str) -> Result<(String, DialerShare), String> {
    let (scheme, rest) = link
        .split_once("://")
        .ok_or_else(|| format!("dialer_link `{link}` has no scheme"))?;
    let scheme = scheme.to_ascii_lowercase();
    let before_hash = rest.split_once('#').map_or(rest, |(body, _)| body);
    let (before_query, query) = before_hash.split_once('?').unwrap_or((before_hash, ""));
    let (userinfo, hostport) = before_query.rsplit_once('@').unwrap_or(("", before_query));
    let default_port = match scheme.as_str() {
        "ss" | "shadowsocks" | "ss2022" if !userinfo.is_empty() => 8388,
        "ss" | "shadowsocks" | "ss2022" => 0,
        "socks" | "socks5" => 1080,
        "http" => 80,
        _ => 443,
    };
    let (host, port) = dialer_split_host_port(hostport, default_port)?;
    let legacy = userinfo.is_empty()
        && matches!(scheme.as_str(), "ss" | "shadowsocks" | "ss2022")
        && port == 0;
    let (userinfo, host) = if legacy {
        (hostport.to_owned(), String::new())
    } else {
        (userinfo.to_owned(), host)
    };
    if host.is_empty() && !legacy {
        return Err(format!("dialer_link `{link}` has no host"));
    }
    let mut params = HashMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        params.insert(
            dialer_query_decode(key).to_ascii_lowercase(),
            dialer_query_decode(value),
        );
    }
    Ok((
        scheme,
        DialerShare {
            userinfo: dialer_percent_decode(&userinfo),
            host,
            port,
            params,
        },
    ))
}

fn dialer_get<'a>(share: &'a DialerShare, key: &str) -> Option<&'a str> {
    share
        .params
        .get(key)
        .map(String::as_str)
        .filter(|value| !value.is_empty())
}

fn dialer_truthy(value: Option<&str>) -> bool {
    matches!(value, Some("1" | "true" | "yes" | "on"))
}

fn dialer_userinfo(share: &DialerShare) -> (&str, Option<&str>) {
    match share.userinfo.split_once(':') {
        Some((user, pass)) => (user, Some(pass)),
        None => (share.userinfo.as_str(), None),
    }
}

#[allow(clippy::too_many_lines, clippy::cast_precision_loss)]
fn dialer_stream(share: &DialerShare) -> Json {
    let network = dialer_get(share, "type")
        .or_else(|| dialer_get(share, "network"))
        .unwrap_or("tcp")
        .to_ascii_lowercase();
    let security = dialer_get(share, "security").map_or_else(
        || {
            if dialer_get(share, "pbk").is_some() {
                "reality".to_owned()
            } else if dialer_truthy(dialer_get(share, "tls")) {
                "tls".to_owned()
            } else {
                "none".to_owned()
            }
        },
        str::to_ascii_lowercase,
    );
    let sni = dialer_get(share, "sni")
        .or_else(|| dialer_get(share, "host"))
        .unwrap_or(share.host.as_str());
    let mut stream = vec![
        ("network".to_owned(), Json::Str(network.clone())),
        ("security".to_owned(), Json::Str(security.clone())),
    ];
    match security.as_str() {
        "tls" => {
            let mut tls = vec![("serverName".to_owned(), Json::Str(sni.to_owned()))];
            if dialer_truthy(
                dialer_get(share, "allowinsecure").or_else(|| dialer_get(share, "insecure")),
            ) {
                tls.push(("allowInsecure".to_owned(), Json::Bool(true)));
            }
            if let Some(pin) =
                dialer_get(share, "pinnedpeercertsha256").or_else(|| dialer_get(share, "pcs"))
            {
                tls.push(("pinnedPeerCertSha256".to_owned(), Json::Str(pin.to_owned())));
            }
            if let Some(alpn) = dialer_get(share, "alpn") {
                tls.push((
                    "alpn".to_owned(),
                    Json::Arr(
                        alpn.split(',')
                            .map(|item| Json::Str(item.to_owned()))
                            .collect(),
                    ),
                ));
            }
            if let Some(fp) = dialer_get(share, "fp").or_else(|| dialer_get(share, "fingerprint")) {
                tls.push(("fingerprint".to_owned(), Json::Str(fp.to_owned())));
            }
            if let Some(cs) = dialer_get(share, "cs") {
                tls.push((
                    "cipherSuites".to_owned(),
                    Json::Arr(
                        cs.split(',')
                            .map(|item| Json::Str(item.to_owned()))
                            .collect(),
                    ),
                ));
            }
            if let Some(cp) = dialer_get(share, "cp") {
                tls.push((
                    "curvePreferences".to_owned(),
                    Json::Arr(
                        cp.split(',')
                            .map(|item| Json::Str(item.to_owned()))
                            .collect(),
                    ),
                ));
            }
            if dialer_truthy(dialer_get(share, "esr")) {
                tls.push(("enableSessionResumption".to_owned(), Json::Bool(true)));
            }
            if let Some(vcn) = dialer_get(share, "vcn") {
                tls.push(("verifyPeerCertByName".to_owned(), Json::Str(vcn.to_owned())));
            }
            if let Some(ech) = dialer_get(share, "ech") {
                tls.push(("echConfigList".to_owned(), Json::Str(ech.to_owned())));
            }
            stream.push(("tlsSettings".to_owned(), Json::Obj(tls)));
        }
        "reality" => {
            let mut reality = vec![("serverName".to_owned(), Json::Str(sni.to_owned()))];
            if let Some(pbk) = dialer_get(share, "pbk").or_else(|| dialer_get(share, "publickey")) {
                reality.push(("publicKey".to_owned(), Json::Str(pbk.to_owned())));
            }
            if let Some(sid) = dialer_get(share, "sid").or_else(|| dialer_get(share, "shortid")) {
                reality.push(("shortId".to_owned(), Json::Str(sid.to_owned())));
            }
            if let Some(spx) = dialer_get(share, "spx").or_else(|| dialer_get(share, "spiderx")) {
                reality.push(("spiderX".to_owned(), Json::Str(spx.to_owned())));
            }
            if let Some(fp) = dialer_get(share, "fp").or_else(|| dialer_get(share, "fingerprint")) {
                reality.push(("fingerprint".to_owned(), Json::Str(fp.to_owned())));
            }
            if let Some(pqv) = dialer_get(share, "pqv") {
                reality.push(("mldsa65Verify".to_owned(), Json::Str(pqv.to_owned())));
            }
            stream.push(("realitySettings".to_owned(), Json::Obj(reality)));
        }
        _ => {}
    }
    match network.as_str() {
        "ws" | "websocket" => {
            let mut path = dialer_get(share, "path").unwrap_or("/").to_owned();
            let mut ws = vec![("path".to_owned(), Json::Str(path.clone()))];
            if let Some(ed) = dialer_get(share, "ed").and_then(|ed| ed.parse::<u32>().ok()) {
                path.push(if path.contains('?') { '&' } else { '?' });
                path.push_str("ed=");
                path.push_str(&ed.to_string());
                ws[0].1 = Json::Str(path);
                ws.push(("maxEarlyData".to_owned(), Json::Num(f64::from(ed))));
            }
            if let Some(eh) = dialer_get(share, "eh") {
                ws.push(("earlyDataHeaderName".to_owned(), Json::Str(eh.to_owned())));
            }
            if let Some(host) = dialer_get(share, "host") {
                ws.push((
                    "headers".to_owned(),
                    Json::Obj(vec![("Host".to_owned(), Json::Str(host.to_owned()))]),
                ));
            }
            stream.push(("wsSettings".to_owned(), Json::Obj(ws)));
        }
        "grpc" => {
            let mut grpc = vec![(
                "serviceName".to_owned(),
                Json::Str(
                    dialer_get(share, "servicename")
                        .or_else(|| dialer_get(share, "path"))
                        .unwrap_or("")
                        .to_owned(),
                ),
            )];
            if let Some(authority) =
                dialer_get(share, "authority").or_else(|| dialer_get(share, "host"))
            {
                grpc.push(("authority".to_owned(), Json::Str(authority.to_owned())));
            }
            if dialer_get(share, "mode").is_some_and(|mode| mode.eq_ignore_ascii_case("multi")) {
                grpc.push(("multiMode".to_owned(), Json::Bool(true)));
            }
            stream.push(("grpcSettings".to_owned(), Json::Obj(grpc)));
        }
        "httpupgrade" => {
            stream.push((
                "httpupgradeSettings".to_owned(),
                Json::Obj(vec![
                    (
                        "path".to_owned(),
                        Json::Str(dialer_get(share, "path").unwrap_or("/").to_owned()),
                    ),
                    (
                        "host".to_owned(),
                        Json::Str(dialer_get(share, "host").unwrap_or("").to_owned()),
                    ),
                ]),
            ));
        }
        "xhttp" | "splithttp" => {
            stream.push((
                "xhttpSettings".to_owned(),
                Json::Obj(vec![
                    (
                        "path".to_owned(),
                        Json::Str(dialer_get(share, "path").unwrap_or("/").to_owned()),
                    ),
                    (
                        "host".to_owned(),
                        Json::Str(dialer_get(share, "host").unwrap_or("").to_owned()),
                    ),
                    (
                        "mode".to_owned(),
                        Json::Str(dialer_get(share, "mode").unwrap_or("auto").to_owned()),
                    ),
                ]),
            ));
        }
        "http" | "h2" | "h3" => {
            let mut http = vec![(
                "path".to_owned(),
                Json::Str(dialer_get(share, "path").unwrap_or("/").to_owned()),
            )];
            if let Some(host) = dialer_get(share, "host") {
                http.push((
                    "host".to_owned(),
                    Json::Arr(vec![Json::Str(host.to_owned())]),
                ));
            }
            stream.push(("httpSettings".to_owned(), Json::Obj(http)));
        }
        "kcp" | "mkcp" => {
            let mut kcp = vec![
                (
                    "header".to_owned(),
                    Json::Obj(vec![(
                        "type".to_owned(),
                        Json::Str(
                            dialer_get(share, "headertype")
                                .unwrap_or("none")
                                .to_ascii_lowercase(),
                        ),
                    )]),
                ),
                (
                    "seed".to_owned(),
                    Json::Str(
                        dialer_get(share, "seed")
                            .or_else(|| dialer_get(share, "path"))
                            .unwrap_or("")
                            .to_owned(),
                    ),
                ),
            ];
            for (key, target) in [
                ("mtu", "mtu"),
                ("tti", "tti"),
                ("uplinkcapacity", "uplinkCapacity"),
                ("downlinkcapacity", "downlinkCapacity"),
                ("congestion", "congestion"),
                ("readbuffersize", "readBufferSize"),
                ("writebuffersize", "writeBufferSize"),
            ] {
                if let Some(raw) = dialer_get(share, key).and_then(|raw| raw.parse::<u64>().ok()) {
                    kcp.push((target.to_owned(), Json::Num(raw as f64)));
                }
            }
            stream.push(("kcpSettings".to_owned(), Json::Obj(kcp)));
        }
        "quic" => {
            stream.push((
                "quicSettings".to_owned(),
                Json::Obj(vec![
                    (
                        "security".to_owned(),
                        Json::Str(
                            dialer_get(share, "quicsecurity")
                                .or_else(|| dialer_get(share, "host"))
                                .unwrap_or("none")
                                .to_ascii_lowercase(),
                        ),
                    ),
                    (
                        "key".to_owned(),
                        Json::Str(
                            dialer_get(share, "key")
                                .or_else(|| dialer_get(share, "path"))
                                .unwrap_or("")
                                .to_owned(),
                        ),
                    ),
                    (
                        "header".to_owned(),
                        Json::Obj(vec![(
                            "type".to_owned(),
                            Json::Str(
                                dialer_get(share, "headertype")
                                    .unwrap_or("none")
                                    .to_ascii_lowercase(),
                            ),
                        )]),
                    ),
                ]),
            ));
        }
        "tcp"
            if dialer_get(share, "headertype")
                .is_some_and(|kind| kind.eq_ignore_ascii_case("http")) =>
        {
            stream.push((
                "tcpSettings".to_owned(),
                Json::Obj(vec![(
                    "header".to_owned(),
                    Json::Obj(vec![
                        ("type".to_owned(), Json::Str("http".to_owned())),
                        (
                            "request".to_owned(),
                            Json::Obj(vec![
                                (
                                    "path".to_owned(),
                                    Json::Arr(vec![Json::Str(
                                        dialer_get(share, "path").unwrap_or("/").to_owned(),
                                    )]),
                                ),
                                (
                                    "headers".to_owned(),
                                    Json::Obj(vec![(
                                        "Host".to_owned(),
                                        Json::Arr(vec![Json::Str(
                                            dialer_get(share, "host")
                                                .unwrap_or(share.host.as_str())
                                                .to_owned(),
                                        )]),
                                    )]),
                                ),
                            ]),
                        ),
                    ]),
                )]),
            ));
        }
        _ => {}
    }
    Json::Obj(stream)
}

fn dialer_vless(share: &DialerShare) -> Json {
    let (uuid, _) = dialer_userinfo(share);
    let mut user = vec![
        ("id".to_owned(), Json::Str(uuid.to_owned())),
        (
            "encryption".to_owned(),
            Json::Str(dialer_get(share, "encryption").unwrap_or("none").to_owned()),
        ),
    ];
    if let Some(flow) = dialer_get(share, "flow") {
        user.push(("flow".to_owned(), Json::Str(flow.to_owned())));
    }
    native_object(vec![
        ("protocol", Json::Str("vless".to_owned())),
        (
            "settings",
            native_object(vec![(
                "vnext",
                Json::Arr(vec![native_object(vec![
                    ("address", Json::Str(share.host.clone())),
                    ("port", Json::Num(f64::from(share.port))),
                    ("users", Json::Arr(vec![Json::Obj(user)])),
                ])]),
            )]),
        ),
        ("streamSettings", dialer_stream(share)),
    ])
}

#[allow(clippy::cast_precision_loss)]
fn dialer_vmess_share(share: &DialerShare) -> Json {
    let alter_id = dialer_get(share, "aid")
        .and_then(|aid| aid.parse::<u64>().ok())
        .unwrap_or(0);
    let security = dialer_get(share, "encryption")
        .or_else(|| dialer_get(share, "scy"))
        .unwrap_or("auto");
    let user = native_object(vec![
        ("id", Json::Str(share.userinfo.clone())),
        ("alterId", Json::Num(alter_id as f64)),
        ("security", Json::Str(security.to_owned())),
    ]);
    native_object(vec![
        ("protocol", Json::Str("vmess".to_owned())),
        (
            "settings",
            native_object(vec![(
                "vnext",
                Json::Arr(vec![native_object(vec![
                    ("address", Json::Str(share.host.clone())),
                    ("port", Json::Num(f64::from(share.port))),
                    ("users", Json::Arr(vec![user])),
                ])]),
            )]),
        ),
        ("streamSettings", dialer_stream(share)),
    ])
}

fn dialer_vmess(link: &str) -> Result<Json, String> {
    let body = link.split_once("://").map_or(link, |(_, body)| body);
    let body = body.split('#').next().unwrap_or(body);
    if body.split('?').next().unwrap_or(body).contains('@') {
        let (_, share) = dialer_share(link)?;
        return Ok(dialer_vmess_share(&share));
    }
    let bytes = dialer_base64(body.trim())
        .ok_or_else(|| "a vmess dialer_link body is not base64".to_owned())?;
    let text =
        String::from_utf8(bytes).map_err(|_| "a vmess dialer_link body is not UTF-8".to_owned())?;
    let value = crate::json::parse(&text)
        .map_err(|error| format!("a vmess dialer_link body is not JSON: {error}"))?;
    let field = |key: &str| value.get(key).and_then(Json::as_str).unwrap_or("");
    let number_text = |key: &str| match value.get(key) {
        Some(Json::Num(number)) if number.fract() == 0.0 => Some(format!("{number}")),
        Some(Json::Str(text)) => Some(text.clone()),
        _ => None,
    };
    let port = number_text("port")
        .and_then(|port| port.parse::<u16>().ok())
        .filter(|port| *port != 0)
        .ok_or_else(|| "a vmess dialer_link port is not a port".to_owned())?;
    let mut params = HashMap::new();
    for key in ["host", "sni", "path", "alpn", "fp", "scy"] {
        let value = field(key);
        if !value.is_empty() {
            params.insert(key.to_owned(), value.to_owned());
        }
    }
    if let Some(aid) = number_text("aid").filter(|aid| !aid.is_empty()) {
        params.insert("aid".to_owned(), aid);
    }
    let network = field("net");
    if !network.is_empty() {
        params.insert("type".to_owned(), network.to_owned());
    }
    let header_type = field("type");
    if !header_type.is_empty() {
        params.insert("headertype".to_owned(), header_type.to_owned());
    }
    let tls = field("tls");
    if tls.eq_ignore_ascii_case("tls") {
        params.insert("tls".to_owned(), "1".to_owned());
        params.insert("security".to_owned(), "tls".to_owned());
    } else if tls.eq_ignore_ascii_case("reality") {
        params.insert("security".to_owned(), "reality".to_owned());
    }
    let share = DialerShare {
        userinfo: field("id").to_owned(),
        host: field("add").to_owned(),
        port,
        params,
    };
    if share.host.is_empty() {
        return Err("a vmess dialer_link body has no address".to_owned());
    }
    Ok(dialer_vmess_share(&share))
}

fn dialer_trojan(share: &DialerShare) -> Json {
    let mut owned = share.clone();
    if dialer_get(&owned, "security").is_some_and(|security| security.eq_ignore_ascii_case("none"))
    {
        eprintln!(
            "warning: trojan dialer_link asks for plaintext (security=none); the password-equivalent credential will be sniffable"
        );
    }
    if dialer_get(&owned, "security").is_none()
        && dialer_get(&owned, "tls").is_none()
        && dialer_get(&owned, "pbk").is_none()
    {
        owned.params.insert("security".to_owned(), "tls".to_owned());
    }
    native_object(vec![
        ("protocol", Json::Str("trojan".to_owned())),
        (
            "settings",
            native_object(vec![(
                "servers",
                Json::Arr(vec![native_object(vec![
                    ("address", Json::Str(share.host.clone())),
                    ("port", Json::Num(f64::from(share.port))),
                    ("password", Json::Str(share.userinfo.clone())),
                ])]),
            )]),
        ),
        ("streamSettings", dialer_stream(&owned)),
    ])
}

fn dialer_shadowsocks(share: &DialerShare) -> Result<Json, String> {
    let (credentials, host, port) = if share.host.is_empty() || share.port == 0 {
        let decoded = dialer_base64(share.userinfo.trim())
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .unwrap_or_default();
        let (credentials, hostport) = decoded.rsplit_once('@').unwrap_or(("", ""));
        let (host, port) = dialer_split_host_port(hostport, 8388)?;
        (credentials.to_owned(), host, port)
    } else {
        let decoded =
            dialer_base64(share.userinfo.trim()).and_then(|bytes| String::from_utf8(bytes).ok());
        (
            decoded.unwrap_or_else(|| share.userinfo.clone()),
            share.host.clone(),
            share.port,
        )
    };
    let host = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(&host);
    let (method, password) = credentials
        .split_once(':')
        .ok_or_else(|| "a shadowsocks dialer_link is ss://method:password@host:port".to_owned())?;
    Ok(native_object(vec![
        ("protocol", Json::Str("shadowsocks".to_owned())),
        (
            "settings",
            native_object(vec![(
                "servers",
                Json::Arr(vec![native_object(vec![
                    ("address", Json::Str(host.to_owned())),
                    ("port", Json::Num(f64::from(port))),
                    ("method", Json::Str(method.to_owned())),
                    ("password", Json::Str(password.to_owned())),
                ])]),
            )]),
        ),
        ("streamSettings", dialer_stream(share)),
    ]))
}

fn dialer_server(protocol: &str, share: &DialerShare) -> Json {
    let (user, pass) = dialer_userinfo(share);
    let mut server = vec![
        ("address".to_owned(), Json::Str(share.host.clone())),
        ("port".to_owned(), Json::Num(f64::from(share.port))),
    ];
    if !user.is_empty() {
        server.push((
            "users".to_owned(),
            Json::Arr(vec![Json::Obj(vec![
                ("user".to_owned(), Json::Str(user.to_owned())),
                ("pass".to_owned(), Json::Str(pass.unwrap_or("").to_owned())),
            ])]),
        ));
    }
    native_object(vec![
        ("protocol", Json::Str(protocol.to_owned())),
        (
            "settings",
            native_object(vec![("servers", Json::Arr(vec![Json::Obj(server)]))]),
        ),
        ("streamSettings", dialer_stream(share)),
    ])
}

fn dialer_hysteria2(share: &DialerShare) -> Json {
    let mut settings = vec![
        ("version".to_owned(), Json::Num(2.0)),
        ("address".to_owned(), Json::Str(share.host.clone())),
        ("port".to_owned(), Json::Num(f64::from(share.port))),
        ("auth".to_owned(), Json::Str(share.userinfo.clone())),
    ];
    if let Some(up) = dialer_get(share, "up") {
        settings.push(("up".to_owned(), Json::Str(up.to_owned())));
    }
    if let Some(down) = dialer_get(share, "down") {
        settings.push(("down".to_owned(), Json::Str(down.to_owned())));
    }
    let sni = dialer_get(share, "sni")
        .or_else(|| dialer_get(share, "peer"))
        .unwrap_or(share.host.as_str());
    let mut tls = vec![
        ("serverName".to_owned(), Json::Str(sni.to_owned())),
        (
            "alpn".to_owned(),
            Json::Arr(vec![Json::Str("h3".to_owned())]),
        ),
    ];
    if dialer_truthy(dialer_get(share, "insecure").or_else(|| dialer_get(share, "allowinsecure"))) {
        tls.push(("allowInsecure".to_owned(), Json::Bool(true)));
    }
    if let Some(ech) = dialer_get(share, "ech") {
        tls.push(("echConfigList".to_owned(), Json::Str(ech.to_owned())));
    }
    if let Some(obfs) = dialer_get(share, "obfs") {
        tls.push(("obfs".to_owned(), Json::Str(obfs.to_owned())));
    }
    if let Some(obfs_password) = dialer_get(share, "obfs-password") {
        tls.push((
            "obfs-password".to_owned(),
            Json::Str(obfs_password.to_owned()),
        ));
    }
    if let Some(pin) =
        dialer_get(share, "pinnedpeercertsha256").or_else(|| dialer_get(share, "pcs"))
    {
        tls.push(("pinnedPeerCertSha256".to_owned(), Json::Str(pin.to_owned())));
    }
    if let Some(vcn) = dialer_get(share, "vcn") {
        tls.push(("verifyPeerCertByName".to_owned(), Json::Str(vcn.to_owned())));
    }
    native_object(vec![
        ("protocol", Json::Str("hysteria".to_owned())),
        ("settings", Json::Obj(settings)),
        (
            "streamSettings",
            native_object(vec![
                ("network", Json::Str("hysteria".to_owned())),
                ("security", Json::Str("tls".to_owned())),
                ("tlsSettings", Json::Obj(tls)),
                (
                    "hysteriaSettings",
                    native_object(vec![("version", Json::Num(2.0))]),
                ),
            ]),
        ),
    ])
}

fn dialer_tuic(share: &DialerShare) -> Result<Json, String> {
    let (uuid, password) = dialer_userinfo(share);
    let password = password
        .filter(|password| !password.is_empty())
        .ok_or_else(|| "a tuic dialer_link is tuic://uuid:password@host:port".to_owned())?;
    let mut settings = vec![
        ("address".to_owned(), Json::Str(share.host.clone())),
        ("port".to_owned(), Json::Num(f64::from(share.port))),
        ("uuid".to_owned(), Json::Str(uuid.to_owned())),
        ("password".to_owned(), Json::Str(password.to_owned())),
    ];
    if let Some(mode) =
        dialer_get(share, "udp_relay_mode").or_else(|| dialer_get(share, "udp-relay-mode"))
    {
        settings.push(("udp_relay_mode".to_owned(), Json::Str(mode.to_owned())));
    }
    if let Some(congestion) =
        dialer_get(share, "congestion_control").or_else(|| dialer_get(share, "congestion"))
    {
        settings.push((
            "congestion_control".to_owned(),
            Json::Str(congestion.to_owned()),
        ));
    }
    if dialer_truthy(
        dialer_get(share, "zero_rtt_handshake").or_else(|| dialer_get(share, "zero-rtt")),
    ) {
        settings.push(("zero_rtt_handshake".to_owned(), Json::Bool(true)));
    }
    let sni = dialer_get(share, "sni").unwrap_or(share.host.as_str());
    let mut tls = vec![
        ("serverName".to_owned(), Json::Str(sni.to_owned())),
        (
            "alpn".to_owned(),
            Json::Arr(vec![Json::Str("h3".to_owned())]),
        ),
    ];
    if dialer_truthy(dialer_get(share, "allow_insecure").or_else(|| dialer_get(share, "insecure")))
    {
        tls.push(("allowInsecure".to_owned(), Json::Bool(true)));
    }
    if let Some(ech) = dialer_get(share, "ech") {
        tls.push(("echConfigList".to_owned(), Json::Str(ech.to_owned())));
    }
    if let Some(pin) =
        dialer_get(share, "pinnedpeercertsha256").or_else(|| dialer_get(share, "pcs"))
    {
        tls.push(("pinnedPeerCertSha256".to_owned(), Json::Str(pin.to_owned())));
    }
    if let Some(vcn) = dialer_get(share, "vcn") {
        tls.push(("verifyPeerCertByName".to_owned(), Json::Str(vcn.to_owned())));
    }
    Ok(native_object(vec![
        ("protocol", Json::Str("tuic".to_owned())),
        ("settings", Json::Obj(settings)),
        (
            "streamSettings",
            native_object(vec![
                ("security", Json::Str("tls".to_owned())),
                ("tlsSettings", Json::Obj(tls)),
            ]),
        ),
    ]))
}

#[allow(clippy::cast_precision_loss)]
fn dialer_juicity(share: &DialerShare) -> Json {
    let (uuid, password) = dialer_userinfo(share);
    let mut settings = vec![
        ("address".to_owned(), Json::Str(share.host.clone())),
        ("port".to_owned(), Json::Num(f64::from(share.port))),
        ("uuid".to_owned(), Json::Str(uuid.to_owned())),
        (
            "password".to_owned(),
            Json::Str(password.unwrap_or("").to_owned()),
        ),
    ];
    if let Some(congestion) =
        dialer_get(share, "congestion_control").or_else(|| dialer_get(share, "congestion"))
    {
        settings.push((
            "congestion_control".to_owned(),
            Json::Str(congestion.to_owned()),
        ));
    }
    if let Some(rtt) = dialer_get(share, "enable_0rtt").or_else(|| dialer_get(share, "zero-rtt")) {
        let rtt = rtt.trim().to_ascii_lowercase();
        settings.push((
            "enable_0rtt".to_owned(),
            Json::Bool(!matches!(rtt.as_str(), "0" | "f" | "false" | "no" | "off")),
        ));
    }
    if let Some(interval) = dialer_get(share, "keep_alive_interval")
        .or_else(|| dialer_get(share, "heartbeat"))
        .and_then(|value| value.parse::<u64>().ok())
    {
        settings.push(("keep_alive_interval".to_owned(), Json::Num(interval as f64)));
    }
    if let Some(pin) = dialer_get(share, "pinned_certchain_sha256")
        .or_else(|| dialer_get(share, "pinnedcertchainsha256"))
    {
        settings.push((
            "pinned_certchain_sha256".to_owned(),
            Json::Str(pin.to_owned()),
        ));
    }
    if dialer_truthy(dialer_get(share, "underlay")) {
        settings.push(("underlay".to_owned(), Json::Bool(true)));
    }
    let sni = dialer_get(share, "sni")
        .or_else(|| dialer_get(share, "peer"))
        .unwrap_or(share.host.as_str());
    let mut tls = vec![
        ("serverName".to_owned(), Json::Str(sni.to_owned())),
        (
            "alpn".to_owned(),
            Json::Arr(vec![Json::Str("h3".to_owned())]),
        ),
    ];
    if dialer_truthy(
        dialer_get(share, "allow_insecure")
            .or_else(|| dialer_get(share, "allowinsecure"))
            .or_else(|| dialer_get(share, "insecure"))
            .or_else(|| dialer_get(share, "skipverify")),
    ) {
        tls.push(("allowInsecure".to_owned(), Json::Bool(true)));
    }
    if let Some(ech) = dialer_get(share, "ech") {
        tls.push(("echConfigList".to_owned(), Json::Str(ech.to_owned())));
    }
    if let Some(pin) =
        dialer_get(share, "pinnedpeercertsha256").or_else(|| dialer_get(share, "pcs"))
    {
        tls.push(("pinnedPeerCertSha256".to_owned(), Json::Str(pin.to_owned())));
    }
    if let Some(vcn) = dialer_get(share, "vcn") {
        tls.push(("verifyPeerCertByName".to_owned(), Json::Str(vcn.to_owned())));
    }
    native_object(vec![
        ("protocol", Json::Str("juicity".to_owned())),
        ("settings", Json::Obj(settings)),
        (
            "streamSettings",
            native_object(vec![
                ("security", Json::Str("tls".to_owned())),
                ("tlsSettings", Json::Obj(tls)),
            ]),
        ),
    ])
}

fn dialer_anytls(share: &DialerShare) -> Json {
    let (user, rest) = dialer_userinfo(share);
    let password = rest.unwrap_or(user);
    let sni = dialer_get(share, "sni").unwrap_or(share.host.as_str());
    let mut tls = vec![("serverName".to_owned(), Json::Str(sni.to_owned()))];
    if dialer_truthy(dialer_get(share, "insecure").or_else(|| dialer_get(share, "allow_insecure")))
    {
        tls.push(("allowInsecure".to_owned(), Json::Bool(true)));
    }
    if let Some(ech) = dialer_get(share, "ech") {
        tls.push(("echConfigList".to_owned(), Json::Str(ech.to_owned())));
    }
    if let Some(pin) =
        dialer_get(share, "pinnedpeercertsha256").or_else(|| dialer_get(share, "pcs"))
    {
        tls.push(("pinnedPeerCertSha256".to_owned(), Json::Str(pin.to_owned())));
    }
    if let Some(vcn) = dialer_get(share, "vcn") {
        tls.push(("verifyPeerCertByName".to_owned(), Json::Str(vcn.to_owned())));
    }
    let server = vec![
        ("address".to_owned(), Json::Str(share.host.clone())),
        ("port".to_owned(), Json::Num(f64::from(share.port))),
        ("password".to_owned(), Json::Str(password.to_owned())),
    ];
    let mut settings = vec![("servers".to_owned(), Json::Arr(vec![Json::Obj(server)]))];
    if let Some(client) =
        dialer_get(share, "client").or_else(|| dialer_get(share, "client_metadata"))
    {
        settings.push(("client".to_owned(), Json::Str(client.to_owned())));
    }
    if let Some(padding) =
        dialer_get(share, "padding_scheme").or_else(|| dialer_get(share, "padding-scheme"))
    {
        settings.push(("padding_scheme".to_owned(), Json::Str(padding.to_owned())));
    }
    native_object(vec![
        ("protocol", Json::Str("anytls".to_owned())),
        ("settings", Json::Obj(settings)),
        (
            "streamSettings",
            native_object(vec![
                ("security", Json::Str("tls".to_owned())),
                ("tlsSettings", Json::Obj(tls)),
            ]),
        ),
    ])
}

fn dialer_outbound(link: &str) -> Result<Json, String> {
    let link = link.trim();
    let scheme = link
        .split_once("://")
        .map(|(scheme, _)| scheme.to_ascii_lowercase())
        .ok_or_else(|| format!("dialer_link `{link}` has no scheme"))?;
    if scheme == "vmess" {
        return dialer_vmess(link);
    }
    if matches!(scheme.as_str(), "ssr" | "shadowsocksr") {
        return Err("shadowsocksr (ssr) dialer_link is not carried by ferrox".to_owned());
    }
    let (_, mut share) = dialer_share(link)?;
    if matches!(
        scheme.as_str(),
        "vless" | "trojan" | "juicity" | "anytls" | "tuic"
    ) && share.userinfo.is_empty()
    {
        return Err(format!("dialer_link `{scheme}` needs credentials"));
    }
    match scheme.as_str() {
        "vless" => Ok(dialer_vless(&share)),
        "trojan" | "trojan-go" => Ok(dialer_trojan(&share)),
        "ss" | "shadowsocks" | "ss2022" => dialer_shadowsocks(&share),
        "hysteria2" | "hy2" => Ok(dialer_hysteria2(&share)),
        "tuic" => dialer_tuic(&share),
        "juicity" => Ok(dialer_juicity(&share)),
        "anytls" => Ok(dialer_anytls(&share)),
        "socks" | "socks5" => Ok(dialer_server("socks", &share)),
        "http" => Ok(dialer_server("http", &share)),
        "https" => {
            share.params.insert("security".to_owned(), "tls".to_owned());
            Ok(dialer_server("http", &share))
        }
        other => Err(format!(
            "`{other}://` is not a dialer_link scheme ferrox carries (socks, socks5, http, https, ss, shadowsocks, trojan, trojan-go, vless, vmess, hysteria2, hy2, tuic, juicity, anytls)"
        )),
    }
}

fn dialer_strip_tag(link: &str) -> &str {
    let Some(colon) = link.find(':') else {
        return link;
    };
    if link[colon..].starts_with("://") {
        return link;
    }
    &link[colon + 1..]
}

fn json_set(node: &mut Json, key: &str, value: Json) {
    if let Json::Obj(pairs) = node {
        if let Some(slot) = pairs.iter_mut().find(|(name, _)| name == key) {
            slot.1 = value;
        } else {
            pairs.push((key.to_owned(), value));
        }
    }
}

fn dialer_apply_direct(root: &Json, outbound: &mut Json) -> Result<(), String> {
    if let Some(send_through) = native_nonempty(root, "send_through") {
        let send_through = send_through.trim().to_owned();
        let _ = parse_native_source(root.get("send_through"))?;
        json_set(outbound, "sendThrough", Json::Str(send_through));
    }
    if let Some(mark) = parse_fwmark(root.get("fwmark"))? {
        let mut stream = outbound
            .get("streamSettings")
            .cloned()
            .unwrap_or_else(|| Json::Obj(Vec::new()));
        let mut sockopt = stream
            .get("sockopt")
            .cloned()
            .unwrap_or_else(|| Json::Obj(Vec::new()));
        json_set(&mut sockopt, "mark", Json::Num(f64::from(mark)));
        json_set(&mut stream, "sockopt", sockopt);
        json_set(outbound, "streamSettings", stream);
    }
    Ok(())
}

fn with_tag(mut outbound: Json, tag: String) -> Json {
    if let Json::Obj(pairs) = &mut outbound {
        pairs.insert(0, ("tag".to_owned(), Json::Str(tag)));
    }
    outbound
}

/// The xray outbounds a native `dialer_link` names, with the direct-most hop carrying the source and mark.
fn dialer_outbounds(root: &Json) -> Result<(Vec<Json>, String), String> {
    let raw = native_nonempty(root, "dialer_link")
        .ok_or_else(|| "juicity native config has no dialer_link".to_owned())?
        .trim();
    if raw.len() > 64 * 1024 {
        return Err("juicity native dialer_link above 64 KiB is refused".to_owned());
    }
    let linklike = dialer_strip_tag(raw);
    let hops: Vec<&str> = linklike.split("->").map(str::trim).collect();
    if hops.is_empty() || hops.iter().any(|hop| hop.is_empty()) {
        return Err("juicity native dialer_link has an empty hop".to_owned());
    }
    let chain_tag = "juicity-dialer".to_owned();
    let mut outbounds = Vec::with_capacity(hops.len() + 1);
    let mut hop_tags = Vec::with_capacity(hops.len());
    for (index, hop) in hops.iter().rev().enumerate() {
        let tag = if hops.len() == 1 {
            chain_tag.clone()
        } else {
            format!("juicity-dialer-hop-{index}")
        };
        let mut outbound = dialer_outbound(hop)?;
        if index == 0 {
            dialer_apply_direct(root, &mut outbound)?;
        }
        hop_tags.push(Json::Str(tag.clone()));
        outbounds.push(with_tag(outbound, tag));
    }
    if hops.len() > 1 {
        outbounds.push(native_object(vec![
            ("tag", Json::Str(chain_tag.clone())),
            ("protocol", Json::Str("chain".to_owned())),
            ("outbounds", Json::Arr(hop_tags)),
        ]));
    }
    Ok((outbounds, chain_tag))
}

fn native_server_config(root: &Json) -> Result<Json, String> {
    let listen = native_nonempty(root, "listen")
        .ok_or_else(|| "juicity native server config has no listen address".to_owned())?;
    let (host, port) = native_endpoint(listen, "listen")?;
    let certificate = native_nonempty(root, "certificate")
        .ok_or_else(|| "juicity native server config has no certificate".to_owned())?;
    let private_key = native_nonempty(root, "private_key")
        .ok_or_else(|| "juicity native server config has no private_key".to_owned())?;
    let dialer = native_nonempty(root, "dialer_link")
        .map(|_| dialer_outbounds(root))
        .transpose()?;
    warn_native_unwired(root, false);
    let mut settings = Vec::new();
    match root.get("users") {
        Some(users @ Json::Obj(_)) => settings.push(("users".to_owned(), users.clone())),
        None | Some(Json::Null) => {}
        Some(_) => return Err("juicity native users is not an object".to_owned()),
    }
    for key in [
        "congestion_control",
        "enable_0rtt",
        "initial_rtt",
        "keep_alive_interval",
        "underlay_evict_timeout",
        "fwmark",
        "send_through",
        "disable_outbound_udp443",
    ] {
        copy_native(root, key, &mut settings);
    }
    let tls = native_object(vec![
        ("security", Json::Str("tls".to_owned())),
        (
            "tlsSettings",
            native_object(vec![(
                "certificates",
                Json::Arr(vec![native_object(vec![
                    ("certificateFile", Json::Str(certificate.trim().to_owned())),
                    ("keyFile", Json::Str(private_key.trim().to_owned())),
                ])]),
            )]),
        ),
    ]);
    let inbound = native_object(vec![
        ("tag", Json::Str("juicity".to_owned())),
        ("protocol", Json::Str("juicity".to_owned())),
        ("listen", Json::Str(native_listen_host(&host))),
        ("port", Json::Num(f64::from(port))),
        ("settings", Json::Obj(settings)),
        ("streamSettings", tls),
    ]);
    let mut outbounds = Vec::new();
    if let Some((hops, chain_tag)) = &dialer {
        outbounds.push(native_object(vec![
            ("tag", Json::Str("direct".to_owned())),
            ("protocol", Json::Str("freedom".to_owned())),
            (
                "streamSettings",
                native_object(vec![(
                    "sockopt",
                    native_object(vec![("dialerProxy", Json::Str(chain_tag.clone()))]),
                )]),
            ),
        ]));
        outbounds.extend(hops.iter().cloned());
    } else {
        outbounds.push(native_object(vec![
            ("tag", Json::Str("direct".to_owned())),
            ("protocol", Json::Str("freedom".to_owned())),
        ]));
    }
    Ok(native_object(vec![
        ("inbounds", Json::Arr(vec![inbound])),
        ("outbounds", Json::Arr(outbounds)),
    ]))
}

fn native_mixed_inbound(listen: &str) -> Result<Json, String> {
    let (userinfo, address) = match listen.rsplit_once('@') {
        Some((userinfo, address)) => (Some(userinfo), address),
        None => (None, listen),
    };
    let (host, port) = native_endpoint(address, "listen")?;
    let mut settings = Vec::new();
    if let Some(raw) = userinfo {
        let (user, pass) = crate::conn::decode_userinfo_parts(raw)?;
        settings.push(("auth".to_owned(), Json::Str("password".to_owned())));
        settings.push((
            "accounts".to_owned(),
            Json::Arr(vec![native_object(vec![
                ("user", Json::Str(user)),
                ("pass", Json::Str(pass)),
            ])]),
        ));
    }
    Ok(native_object(vec![
        ("tag", Json::Str("juicity-mixed".to_owned())),
        ("protocol", Json::Str("mixed".to_owned())),
        ("listen", Json::Str(native_listen_host(&host))),
        ("port", Json::Num(f64::from(port))),
        ("settings", Json::Obj(settings)),
    ]))
}

fn native_forward_inbounds(value: Option<&Json>) -> Result<Vec<Json>, String> {
    let map = match value {
        None | Some(Json::Null) => return Ok(Vec::new()),
        Some(Json::Obj(pairs)) => pairs,
        Some(_) => return Err("juicity native forward is not an object".to_owned()),
    };
    let mut inbounds = Vec::with_capacity(map.len());
    for (index, (local, remote)) in map.iter().enumerate() {
        let mut fields = local.split('/');
        let local_address = fields.next().unwrap_or(local);
        let mut tcp = false;
        let mut udp = false;
        let mut listed = false;
        let mut unknown = false;
        for suffix in fields {
            listed = true;
            match suffix.to_ascii_lowercase().as_str() {
                "tcp" => tcp = true,
                "udp" => udp = true,
                "" => {}
                other => {
                    eprintln!(
                        "juicity native forward `{local}` names protocol `{other}`, which no listener carries"
                    );
                    unknown = true;
                }
            }
        }
        if !listed {
            tcp = true;
            udp = true;
        }
        let network = match (tcp, udp) {
            (true, true) => "tcp,udp",
            (true, false) => "tcp",
            (false, true) => "udp",
            (false, false) => {
                if unknown {
                    eprintln!(
                        "juicity native forward `{local}` carries no tcp or udp listener; skipped"
                    );
                }
                continue;
            }
        };
        let Some(remote) = remote.as_str().filter(|remote| !remote.trim().is_empty()) else {
            return Err(format!(
                "juicity native forward `{local}` has no remote address"
            ));
        };
        let (listen_host, listen_port) = native_endpoint(local_address, "forward local")?;
        let (target_host, target_port) = native_endpoint(remote, "forward remote")?;
        let target_host = if target_host.is_empty() {
            "localhost".to_owned()
        } else {
            target_host
        };
        let settings = native_object(vec![
            ("address", Json::Str(target_host)),
            ("port", Json::Num(f64::from(target_port))),
            ("network", Json::Str(network.to_owned())),
        ]);
        inbounds.push(native_object(vec![
            ("tag", Json::Str(format!("juicity-forward-{index}"))),
            ("protocol", Json::Str("dokodemo-door".to_owned())),
            ("listen", Json::Str(native_listen_host(&listen_host))),
            ("port", Json::Num(f64::from(listen_port))),
            ("settings", settings),
        ]));
    }
    Ok(inbounds)
}

fn native_client_config(root: &Json) -> Result<Json, String> {
    let server = native_nonempty(root, "server")
        .ok_or_else(|| "juicity native client config has no server".to_owned())?;
    let (address, port) = native_endpoint(server, "server")?;
    let address = if address.is_empty() {
        "localhost".to_owned()
    } else {
        address
    };
    let uuid = native_nonempty(root, "uuid")
        .ok_or_else(|| "juicity native client config has no uuid".to_owned())?;
    let password = match root.get("password") {
        None | Some(Json::Null) => "",
        Some(Json::Str(password)) => password.as_str(),
        Some(_) => return Err("juicity native password is not a string".to_owned()),
    };
    warn_native_unwired(root, true);
    let mut settings = vec![
        ("address".to_owned(), Json::Str(address)),
        ("port".to_owned(), Json::Num(f64::from(port))),
        ("uuid".to_owned(), Json::Str(uuid.trim().to_owned())),
        ("password".to_owned(), Json::Str(password.to_owned())),
    ];
    for key in [
        "congestion_control",
        "enable_0rtt",
        "initial_rtt",
        "keep_alive_interval",
        "fwmark",
        "protect_path",
        "pinned_certchain_sha256",
        "sni",
        "allow_insecure",
    ] {
        copy_native(root, key, &mut settings);
    }
    let mut tls_settings = Vec::new();
    if let Some(sni) = native_nonempty(root, "sni") {
        tls_settings.push(("serverName".to_owned(), Json::Str(sni.trim().to_owned())));
    }
    if let Some(insecure) = root.get("allow_insecure").and_then(Json::as_bool) {
        tls_settings.push(("allowInsecure".to_owned(), Json::Bool(insecure)));
    }
    let stream = native_object(vec![
        ("security", Json::Str("tls".to_owned())),
        ("tlsSettings", Json::Obj(tls_settings)),
    ]);
    let outbound = native_object(vec![
        ("tag", Json::Str("juicity".to_owned())),
        ("protocol", Json::Str("juicity".to_owned())),
        ("settings", Json::Obj(settings)),
        ("streamSettings", stream),
    ]);
    let mut inbounds = Vec::new();
    match root.get("listen") {
        None | Some(Json::Null) => {}
        Some(Json::Str(listen)) if listen.trim().is_empty() => {}
        Some(Json::Str(listen)) => inbounds.push(native_mixed_inbound(listen.trim())?),
        Some(_) => return Err("juicity native listen is not a string".to_owned()),
    }
    inbounds.extend(native_forward_inbounds(root.get("forward"))?);
    if inbounds.is_empty() {
        return Err("juicity native client config needs listen or forward".to_owned());
    }
    Ok(native_object(vec![
        ("inbounds", Json::Arr(inbounds)),
        ("outbounds", Json::Arr(vec![outbound])),
    ]))
}

/// Give a standalone Juicity JSON config the xray shape the rest of the tree reads.
///
/// A config that names neither `inbounds` nor `outbounds` and carries Juicity's native
/// fields is rewritten in place; every other config is left alone.
pub(crate) fn normalize_native(root: &mut Json) -> Result<bool, String> {
    let native = match root {
        Json::Obj(pairs) => {
            !pairs
                .iter()
                .any(|(key, _)| key == "inbounds" || key == "outbounds")
                && pairs
                    .iter()
                    .any(|(key, _)| NATIVE_CONFIG_KEYS.contains(&key.as_str()))
        }
        _ => false,
    };
    if !native {
        return Ok(false);
    }
    let text = |key: &str| {
        root.get(key)
            .and_then(Json::as_str)
            .is_some_and(|text| !text.trim().is_empty())
    };
    let client = text("server")
        || text("uuid")
        || text("password")
        || text("protect_path")
        || matches!(root.get("forward"), Some(Json::Obj(pairs)) if !pairs.is_empty());
    let next = if client {
        native_client_config(root)?
    } else {
        native_server_config(root)?
    };
    *root = next;
    Ok(true)
}

#[derive(Clone)]
struct User {
    uuid: [u8; 16],
    password: String,
}

impl std::fmt::Debug for User {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("User")
            .field("uuid", &self.uuid)
            .field("password", &"<redacted>")
            .finish()
    }
}

pub(crate) struct JuicityOut {
    address: String,
    port: u16,
    host: String,
    uuid: [u8; 16],
    password: String,
    zero_rtt: bool,
    cc: Option<String>,
    roots: Option<Anchors>,
    cert_pins: Arc<[[u8; 32]]>,
    chain_pin: Option<[u8; 32]>,
    verify_names: Arc<[String]>,
    ech: Option<Arc<[u8]>>,
    insecure: bool,
    heartbeat: Duration,
    initial_rtt: Option<Duration>,
    underlay: bool,
    fwmark: Option<i32>,
    protect_path: Option<Arc<str>>,
    config: Mutex<Option<Arc<Mutex<quiche::Config>>>>,
    lanes: Arc<Mutex<HashMap<LaneKey, Vec<Arc<Lane>>>>>,
    session: Arc<Mutex<Option<Vec<u8>>>>,
}

impl std::fmt::Debug for JuicityOut {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JuicityOut")
            .field("address", &self.address)
            .field("port", &self.port)
            .field("host", &self.host)
            .finish_non_exhaustive()
    }
}

type LaneKey = (
    Option<SocketAddr>,
    Option<Arc<crate::sockopt::SocketOptions>>,
);

struct LaneLease(Arc<Lane>);

impl std::ops::Deref for LaneLease {
    type Target = Lane;

    fn deref(&self) -> &Lane {
        &self.0
    }
}

impl Drop for LaneLease {
    fn drop(&mut self) {
        if !self.0.overflow {
            self.0.leases.fetch_sub(1, Ordering::AcqRel);
            return;
        }
        if let Some(pool) = self.0.pool.upgrade()
            && let Ok(mut held) = pool.lock()
        {
            if self.0.leases.fetch_sub(1, Ordering::AcqRel) == 1 {
                self.0.stop.store(true, Ordering::Relaxed);
                if let Some(lanes) = held.get_mut(&self.0.key) {
                    lanes.retain(|lane| !Arc::ptr_eq(lane, &self.0));
                }
            }
        } else {
            self.0.leases.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

struct Lane {
    conn: Arc<Mutex<QuicheConnection>>,
    sock: Arc<Datagram>,
    registry: Arc<quic::StreamRegistry>,
    leases: AtomicUsize,
    local: SocketAddr,
    next_bidi: Mutex<u64>,
    stop: Arc<AtomicBool>,
    session: Arc<Mutex<Option<Vec<u8>>>>,
    zero_rtt: bool,
    heartbeat: Duration,
    auth: Auth,
    authed: AtomicBool,
    early_since: Option<Instant>,
    establish_by: Option<Instant>,
    pool: Weak<Mutex<HashMap<LaneKey, Vec<Arc<Lane>>>>>,
    key: LaneKey,
    overflow: bool,
}

fn lane_established(conn: &QuicheConnection, lane: &Lane) -> bool {
    if conn.is_closed() || conn.is_draining() {
        return false;
    }
    if conn.is_established() {
        return true;
    }
    let Some(since) = lane.early_since else {
        return true;
    };
    Instant::now() < lane.establish_by.unwrap_or(since + quic::HANDSHAKE_TIMEOUT)
        && !(since.elapsed() >= quic::SILENT_HANDSHAKE && conn.stats().recv == 0)
}

struct Auth {
    uuid: [u8; 16],
    password: String,
    frame: OnceLock<Vec<u8>>,
    sent: AtomicUsize,
    write: Mutex<()>,
}

impl Lane {
    fn finish_handshake(&self) -> bool {
        if self.authed.load(Ordering::Relaxed) {
            return true;
        }
        let Ok(_guard) = self.auth.write.lock() else {
            return false;
        };
        if self.authed.load(Ordering::Relaxed) {
            return true;
        }
        self.ensure_auth()
    }

    fn ensure_auth(&self) -> bool {
        let Ok(mut conn) = self.conn.lock() else {
            return false;
        };
        if !conn.is_established() {
            return !conn.is_closed();
        }
        if self.auth.frame.get().is_none() {
            let Some(token) =
                quic::export_token(&mut conn, &self.auth.uuid, self.auth.password.as_bytes())
            else {
                let _ = conn.close(false, 0, b"authentication");
                quic::flush_egress(&mut conn, &self.sock);
                return false;
            };
            let mut auth = Vec::with_capacity(wire::AUTH_LEN);
            wire::encode_auth(&self.auth.uuid, &token, &mut auth);
            let _ = self.auth.frame.set(auth);
        }
        let Some(auth) = self.auth.frame.get() else {
            return false;
        };
        let mut at = self.auth.sent.load(Ordering::Relaxed);
        while at < auth.len() {
            match conn.stream_send(2, &auth[at..], false) {
                Ok(written) if written > 0 => {
                    at += written;
                    self.auth.sent.store(at, Ordering::Relaxed);
                }
                Ok(_) | Err(quiche::Error::Done | quiche::Error::StreamLimit) => {
                    quic::flush_egress(&mut conn, &self.sock);
                    return !conn.is_closed();
                }
                Err(_) => {
                    let _ = conn.close(false, 0, b"authentication");
                    quic::flush_egress(&mut conn, &self.sock);
                    return false;
                }
            }
        }
        quic::flush_egress(&mut conn, &self.sock);
        if self.zero_rtt {
            remember_session(&conn, &self.session);
        }
        self.authed.store(true, Ordering::Relaxed);
        true
    }

    fn send_underlay_auth(&self, record: &[u8]) -> bool {
        if !self.authed.load(Ordering::Relaxed) {
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                if !self.finish_handshake() {
                    return false;
                }
                if self.authed.load(Ordering::Relaxed) {
                    break;
                }
                if self.stop.load(Ordering::Relaxed) || Instant::now() >= deadline {
                    return false;
                }
                thread::sleep(Duration::from_millis(5));
            }
        }
        let Ok(_guard) = self.auth.write.lock() else {
            return false;
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut at = 0usize;
        while at < record.len() {
            let sent = match self.conn.lock() {
                Ok(mut conn) => match conn.stream_send(2, &record[at..], false) {
                    Ok(written) if written > 0 => {
                        quic::flush_egress(&mut conn, &self.sock);
                        Ok(written)
                    }
                    Ok(_) | Err(quiche::Error::Done | quiche::Error::StreamLimit) => {
                        quic::flush_egress(&mut conn, &self.sock);
                        Err(false)
                    }
                    Err(_) => {
                        let _ = conn.close(false, 0, b"underlay");
                        quic::flush_egress(&mut conn, &self.sock);
                        Err(true)
                    }
                },
                Err(_) => Err(true),
            };
            match sent {
                Ok(written) => at += written,
                Err(true) => return false,
                Err(false) => {
                    if Instant::now() >= deadline || self.stop.load(Ordering::Relaxed) {
                        if let Ok(mut conn) = self.conn.lock() {
                            let _ = conn.close(false, 0, b"underlay");
                            quic::flush_egress(&mut conn, &self.sock);
                        }
                        return false;
                    }
                    thread::sleep(Duration::from_millis(1));
                }
            }
        }
        true
    }

    fn open_stream(&self, single: bool, blocking: bool) -> Option<QuicStream> {
        let deadline = Instant::now() + crate::budgets::dial();
        let mut next = self.next_bidi.lock().ok()?;
        let id = loop {
            if Instant::now() >= deadline {
                return None;
            }
            let credit = match self.conn.lock() {
                Ok(conn) if !conn.is_closed() => conn.peer_streams_left_bidi(),
                _ => return None,
            };
            if credit > 0 {
                break *next;
            }
            thread::sleep(Duration::from_millis(5));
        };
        *next = next.wrapping_add(4);
        drop(next);
        let mut stream = QuicStream::new(
            Arc::clone(&self.conn),
            Arc::clone(&self.sock),
            id,
            proxy::flow_outbound_meter().unwrap_or_default(),
        )
        .with_stop(Arc::clone(&self.stop))
        .with_registry(&self.registry);
        if blocking {
            stream = stream.with_blocking_send().with_lone_lane(single);
        }
        Some(stream)
    }
}

impl Drop for Lane {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Ok(mut conn) = self.conn.lock() {
            let _ = conn.close(true, 0, b"closed");
            quic::flush_egress(&mut conn, &self.sock);
        }
    }
}

#[derive(Clone, Copy)]
enum LaneWant {
    Shared,
    Flow,
}

impl JuicityOut {
    pub(crate) fn edge(&self) -> Option<SocketAddr> {
        proxy::resolve_outbound(&self.address, self.port)
    }

    fn lane_shared(&self) -> Option<LaneLease> {
        self.lease(LaneWant::Shared)
    }

    fn lane_flow(&self) -> Option<LaneLease> {
        self.lease(LaneWant::Flow)
    }

    fn dial_options(&self) -> Option<Arc<crate::sockopt::SocketOptions>> {
        let base = proxy::dial_options();
        if self.fwmark.is_none() && self.protect_path.is_none() {
            return base;
        }
        let mut options = base.map_or_else(crate::sockopt::SocketOptions::default, |options| {
            (*options).clone()
        });
        if let Some(mark) = self.fwmark {
            options = options.with_fallback_mark(Some(mark));
        }
        if let Some(path) = &self.protect_path {
            options = options.with_protect_path(Some(Arc::clone(path)));
        }
        Some(Arc::new(options))
    }

    fn lease(&self, want: LaneWant) -> Option<LaneLease> {
        let options = self.dial_options();
        let source = proxy::flow_source().ok()?;
        let key = (source, options);
        loop {
            let mut held = self.lanes.lock().ok()?;
            for pool in held.values_mut() {
                pool.retain(|lane| {
                    lane.leases.load(Ordering::Acquire) > 0
                        || !(lane.stop.load(Ordering::Relaxed)
                            || lane.conn.lock().is_ok_and(|conn| conn.is_closed()))
                });
            }
            held.retain(|_, pool| !pool.is_empty());
            let live = |lane: &Arc<Lane>| {
                !lane.stop.load(Ordering::Relaxed)
                    && lane
                        .conn
                        .lock()
                        .is_ok_and(|conn| lane_established(&conn, lane))
            };
            while held.values().map(Vec::len).sum::<usize>() >= MAX_LANES {
                let (key, at) = held.iter().find_map(|(key, pool)| {
                    pool.iter()
                        .position(|lane| lane.leases.load(Ordering::Acquire) == 0)
                        .map(|at| (key.clone(), at))
                })?;
                if let Some(pool) = held.get_mut(&key) {
                    pool.remove(at);
                }
            }
            let pool = held.entry(key.clone()).or_default();
            let credit = |lane: &Arc<Lane>| {
                lane.conn.lock().map_or(0, |conn| {
                    if lane_established(&conn, lane) {
                        conn.peer_streams_left_bidi()
                    } else {
                        0
                    }
                })
            };
            let pick = match want {
                LaneWant::Shared => pool.iter().find(|lane| live(lane)).map(Arc::clone),
                LaneWant::Flow => {
                    let best = pool
                        .iter()
                        .filter(|lane| !lane.stop.load(Ordering::Relaxed) && credit(lane) > 0)
                        .min_by_key(|lane| lane.leases.load(Ordering::Acquire));
                    match best {
                        Some(lane)
                            if lane.leases.load(Ordering::Acquire) >= 1
                                && pool.len() < lanes_for_burst() =>
                        {
                            None
                        }
                        Some(lane) => Some(Arc::clone(lane)),
                        None => None,
                    }
                }
            };
            if let Some(lane) = pick {
                lane.leases.fetch_add(1, Ordering::AcqRel);
                return Some(LaneLease(lane));
            }
            let overflow = if pool.len() < LANES_PER_KEY {
                Some(false)
            } else if matches!(want, LaneWant::Flow) && pool.len() < MAX_LANES {
                Some(true)
            } else {
                None
            };
            if let Some(overflow) = overflow {
                drop(held);
                let lane = self.connect_lane(&key, overflow)?;
                let mut held = self.lanes.lock().ok()?;
                let total = held.values().map(Vec::len).sum::<usize>();
                let pool = held.entry(key.clone()).or_default();
                let limit = if overflow { MAX_LANES } else { LANES_PER_KEY };
                if total < MAX_LANES && pool.len() < limit {
                    lane.leases.fetch_add(1, Ordering::AcqRel);
                    pool.push(Arc::clone(&lane));
                    return Some(LaneLease(lane));
                }
                continue;
            }
            let lane = pool
                .iter()
                .filter(|lane| live(lane))
                .min_by_key(|lane| lane.leases.load(Ordering::Acquire))?;
            lane.leases.fetch_add(1, Ordering::AcqRel);
            return Some(LaneLease(Arc::clone(lane)));
        }
    }

    fn connect_lane(&self, key: &LaneKey, overflow: bool) -> Option<Arc<Lane>> {
        let (source, options) = (key.0, key.1.clone());
        let (socket, peer, local) =
            if let Some(tag) = options.as_deref().and_then(|o| o.dialer_proxy()) {
                let options = options.as_deref()?;
                let peer = options.resolve_addr(&self.address, self.port)?;
                let (sock, stop) = proxy::dial_udp_through_proxy(peer, tag, options)?;
                let local = sock.local_addr().ok()?;
                (quic::Datagram::proxied(sock, peer, stop), peer, local)
            } else {
                let (sock, peer, local) = quic::udp_to_server_with_source(
                    &self.address,
                    self.port,
                    options.as_deref(),
                    source,
                )?;
                (quic::Datagram::plain(sock), peer, local)
            };
        let socket = socket.with_options(options).with_source(source);
        let config = self.client_config()?;
        let mut config = config.lock().ok()?;
        let mut scid = [0u8; SCID_LEN];
        crate::entropy::fill(&mut scid)?;
        let cid = quiche::ConnectionId::from_ref(&scid);
        let mut conn = quiche::connect_with_buffer_factory::<crate::quic::BytesBufFactory>(
            Some(&self.host),
            &cid,
            local,
            peer,
            &mut config,
        )
        .ok()?;
        drop(config);
        if let Some(list) = self.ech.as_deref() {
            conn.as_mut().set_ech_config_list(list).ok()?;
        }
        if self.zero_rtt
            && let Ok(session) = self.session.lock()
            && let Some(blob) = session.as_deref()
        {
            let _ = conn.set_session(blob);
        }
        quic::flush_egress(&mut conn, &socket);
        let early = self.zero_rtt && self.verify_names.is_empty() && conn.is_in_early_data();
        if !early {
            quic::drive_handshake(&mut conn, &socket, local)?;
        }
        if !self.verify_names.is_empty() {
            let leaf = conn.peer_cert();
            if !leaf
                .as_ref()
                .is_some_and(|cert| ferrox_core::tls::cert_matches_names(cert, &self.verify_names))
            {
                return None;
            }
        }
        let socket = Arc::new(socket);
        let conn = Arc::new(Mutex::new(conn));
        let lane = Arc::new(Lane {
            conn,
            sock: socket,
            registry: Arc::new(quic::StreamRegistry::new()),
            leases: AtomicUsize::new(0),
            local,
            next_bidi: Mutex::new(0),
            stop: Arc::new(AtomicBool::new(false)),
            session: Arc::clone(&self.session),
            zero_rtt: self.zero_rtt,
            heartbeat: self.heartbeat,
            auth: Auth {
                uuid: self.uuid,
                password: self.password.clone(),
                frame: OnceLock::new(),
                sent: AtomicUsize::new(0),
                write: Mutex::new(()),
            },
            authed: AtomicBool::new(false),
            early_since: early.then(Instant::now),
            establish_by: early.then(|| Instant::now() + quic::HANDSHAKE_TIMEOUT),
            pool: Arc::downgrade(&self.lanes),
            key: key.clone(),
            overflow,
        });
        if !early && !lane.finish_handshake() {
            return None;
        }
        thread::spawn({
            let lane = Arc::downgrade(&lane);
            move || drive_client(&lane)
        });
        Some(lane)
    }

    fn client_config(&self) -> Option<Arc<Mutex<quiche::Config>>> {
        let mut cached = self.config.lock().ok()?;
        if let Some(config) = cached.as_ref() {
            return Some(Arc::clone(config));
        }
        let roots = self.roots.as_deref().unwrap_or(&[]);
        let mut config = if let Some(pin) = self.chain_pin {
            chain_pinned_config(pin)?
        } else if !self.cert_pins.is_empty() {
            pinned_config(Arc::clone(&self.cert_pins), self.host.clone())?
        } else if self.insecure {
            let mut config = quiche::Config::new(quiche::PROTOCOL_VERSION).ok()?;
            config.verify_peer(false);
            config
        } else {
            if roots.is_empty() {
                return None;
            }
            quic::quiche_config_alpn_without_early_data(roots, self.cc.as_deref(), &[wire::ALPN])?
        };
        config.set_application_protos(&[wire::ALPN]).ok()?;
        if let Some(name) = self.cc.as_deref() {
            config.set_cc_algorithm_name(name).ok()?;
        }
        if self.cc.as_deref() == Some("bbr") {
            config.set_custom_bbr_params(juicity_bbr_params());
        }
        if let Some(rtt) = self.initial_rtt {
            config.set_initial_rtt(rtt);
        }
        quic::tune_transport_without_early_data(&mut config);
        config.set_max_send_udp_payload_size(quic::WIRE_DATAGRAM);
        config.set_max_recv_udp_payload_size(quic::WIRE_DATAGRAM);
        if self.zero_rtt {
            config.enable_early_data();
        }
        let cell = Arc::new(Mutex::new(config));
        *cached = Some(Arc::clone(&cell));
        Some(cell)
    }

    pub(crate) fn dial(&self, client: &Connection, target: &Destination) {
        let Some(lane) = self.lane_flow() else {
            return;
        };
        let mut header = Vec::new();
        if encode_stream_header(wire::NETWORK_TCP, target, &mut header).is_err() {
            return;
        }
        let single = lane.leases.load(Ordering::Acquire) <= 1;
        let Some(mut stream) = lane.open_stream(single, true) else {
            return;
        };
        if stream.write_all(&header).is_err() {
            stream.close();
            return;
        }
        proxy::relay_quic_stream(
            client,
            stream,
            Some(Box::new(move || {
                drop(lane);
            })),
        );
    }

    fn open_underlay_flow(
        &self,
        lane: &Lane,
        destination: &Destination,
    ) -> Option<Arc<UnderlayFlow>> {
        let options = self.dial_options();
        let source = proxy::flow_source().ok()?;
        let (socket, server) = if let Some(tag) = options.as_deref().and_then(|o| o.dialer_proxy())
        {
            let options = options.as_deref()?;
            let server = options.resolve_addr(&self.address, self.port)?;
            let (sock, stop) = proxy::dial_udp_through_proxy(server, tag, options)?;
            (quic::Datagram::proxied(sock, server, stop), server)
        } else {
            let (sock, server, _) = quic::udp_to_server_with_source(
                &self.address,
                self.port,
                options.as_deref(),
                source,
            )?;
            (quic::Datagram::plain(sock), server)
        };
        let socket = socket.with_options(options).with_source(source);
        let mut salt = [0u8; 32];
        let mut psk = [0u8; 32];
        crate::entropy::fill(&mut salt[2..])?;
        crate::entropy::fill(&mut psk)?;
        let (address, port) = destination_wire(destination)?;
        let mut record = Vec::new();
        wire::encode_underlay_auth_at(&salt, &psk, address, port, &mut record).ok()?;
        if !lane.send_underlay_auth(&record) {
            return None;
        }
        socket.set_read_timeout(Some(POLL)).ok()?;
        Some(Arc::new(UnderlayFlow {
            socket: Arc::new(socket),
            psk,
            server,
            first_salt: salt,
            first_used: AtomicBool::new(false),
        }))
    }

    #[allow(clippy::too_many_lines)]
    pub(crate) fn serve_udp(
        &self,
        relay: &UdpSocket,
        associate: Option<&Connection>,
        peer: Option<IpAddr>,
        cancel: Option<&AtomicBool>,
    ) {
        if cancel.is_some_and(|cancel| cancel.load(Ordering::Relaxed)) {
            return;
        }
        let Some(lane) = self.lane_shared() else {
            return;
        };
        if let Some(associate) = associate {
            let _ = associate.set_read_timeout(Some(PEER_POLL));
        }
        let Ok(reply) = relay.try_clone() else {
            return;
        };
        let Ok(reply_reader) = reply.try_clone() else {
            return;
        };
        let clock = Arc::new(UdpClock {
            activity: Activity::new(),
            source: OnceLock::new(),
        });
        clock.activity.touch();
        let done = Arc::new(AtomicBool::new(false));
        let mut buf = proxy::udp_buffer();
        let mut head = Vec::new();
        let mut frame = Vec::new();
        let mut out = Vec::new();
        let mut sealed = Vec::new();
        let mut stream: Option<Arc<Mutex<QuicStream>>> = None;
        let mut reader: Option<thread::JoinHandle<()>> = None;
        let mut reply_reader = Some(reply_reader);
        let mut underlay_flows: Vec<(Destination, Arc<UnderlayFlow>)> = Vec::new();
        let mut underlay_readers: Vec<thread::JoinHandle<()>> = Vec::new();
        let underlay = self.underlay;
        let _ = relay.set_read_timeout(Some(POLL));
        loop {
            if lane.stop.load(Ordering::Relaxed)
                || done.load(Ordering::Relaxed)
                || cancel.is_some_and(|cancel| cancel.load(Ordering::Relaxed))
            {
                break;
            }
            match relay.recv_from(&mut buf) {
                Ok((n, client)) => {
                    if !proxy::source_ip_ok(peer, client) {
                        continue;
                    }
                    let Some((destination, payload)) = proxy::parse_socks_udp_dest(&buf[..n])
                    else {
                        continue;
                    };
                    let payload_at = payload.as_ptr() as usize - buf.as_ptr() as usize;
                    let payload_len = payload.len();
                    match clock.source.get() {
                        None => {
                            let _ = clock.source.set(client);
                        }
                        Some(pinned) if *pinned != client => continue,
                        Some(_) => {}
                    }
                    if underlay {
                        let flow = if let Some((_, flow)) =
                            underlay_flows.iter().find(|(held, _)| held == &destination)
                        {
                            Arc::clone(flow)
                        } else {
                            if underlay_flows.len() >= UNDERLAY_MAX_FLOWS {
                                continue;
                            }
                            let Some(flow) = self.open_underlay_flow(&lane, &destination) else {
                                break;
                            };
                            let Ok(copy) = reply.try_clone() else {
                                break;
                            };
                            let Some(handle) = spawn_underlay_reader(
                                Arc::clone(&flow),
                                copy,
                                client,
                                destination.clone(),
                                Arc::clone(&done),
                                Arc::clone(&clock),
                            ) else {
                                break;
                            };
                            underlay_flows.push((destination.clone(), Arc::clone(&flow)));
                            underlay_readers.push(handle);
                            flow
                        };
                        if !send_underlay(&flow, payload, &mut sealed) {
                            break;
                        }
                        clock.activity.touch();
                        continue;
                    }
                    let Some((address, port)) = destination_wire(&destination) else {
                        continue;
                    };
                    if let Some(stream) = stream.as_ref() {
                        if encode_udp_header(address, port, payload_len, &mut head).is_err() {
                            continue;
                        }
                        let Ok(mut writer) = stream.lock() else {
                            break;
                        };
                        match write_udp_frame_or_copy(
                            &mut *writer,
                            &mut buf,
                            payload_at,
                            payload_len,
                            &head,
                            &mut frame,
                        ) {
                            Ok(()) => {}
                            Err(UdpWriteError::Frame) => continue,
                            Err(UdpWriteError::Io) => break,
                        }
                    } else {
                        let single = lane.leases.load(Ordering::Acquire) <= 1;
                        let Some(opened) = lane.open_stream(single, true) else {
                            break;
                        };
                        let mut opened = opened.with_deferred_read_flush();
                        out.clear();
                        if encode_stream_header(wire::NETWORK_UDP, &destination, &mut out).is_err()
                            || wire::encode_udp_frame_at(
                                address,
                                port,
                                &buf[payload_at..payload_at + payload_len],
                                &mut out,
                            )
                            .is_err()
                        {
                            opened.close();
                            break;
                        }
                        if opened.write_all(&out).is_err() {
                            opened.close();
                            break;
                        }
                        let reader_stream = opened.clone();
                        let shared = Arc::new(Mutex::new(opened));
                        let clock_reader = Arc::clone(&clock);
                        let done_reader = Arc::clone(&done);
                        let stop_reader = Arc::clone(&lane.stop);
                        let Some(spare) = reply_reader.take() else {
                            break;
                        };
                        reader = thread::Builder::new()
                            .name("juicity-udp".into())
                            .spawn(move || {
                                serve_udp_replies(
                                    reader_stream,
                                    &spare,
                                    &clock_reader,
                                    &done_reader,
                                    &stop_reader,
                                );
                            })
                            .ok();
                        stream = Some(shared);
                    }
                    clock.activity.touch();
                }
                Err(error) if is_wait(&error) => {
                    if associate.is_some_and(proxy::peer_left)
                        || clock.activity.age() >= CLIENT_UDP_IDLE
                    {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        done.store(true, Ordering::Relaxed);
        for reader in underlay_readers {
            let _ = reader.join();
        }
        if let Some(stream) = stream.as_ref()
            && let Ok(writer) = stream.lock()
        {
            let _ = writer.fin();
        }
        if let Some(reader) = reader {
            let _ = reader.join();
        }
    }
}

struct UnderlayFlow {
    socket: Arc<Datagram>,
    psk: [u8; 32],
    server: SocketAddr,
    first_salt: [u8; 32],
    first_used: AtomicBool,
}

fn send_underlay(flow: &UnderlayFlow, payload: &[u8], sealed: &mut Vec<u8>) -> bool {
    let salt = if flow.first_used.swap(true, Ordering::AcqRel) {
        let mut salt = [0u8; 32];
        if crate::entropy::fill(&mut salt[2..]).is_none() {
            return false;
        }
        salt
    } else {
        flow.first_salt
    };
    sealed.clear();
    wire::seal_underlay(&flow.psk, &salt, payload, sealed);
    flow.socket
        .send_to(sealed, flow.server)
        .is_ok_and(|sent| sent == sealed.len())
}

fn spawn_underlay_reader(
    flow: Arc<UnderlayFlow>,
    reply: UdpSocket,
    client: SocketAddr,
    destination: Destination,
    done: Arc<AtomicBool>,
    clock: Arc<UdpClock>,
) -> Option<thread::JoinHandle<()>> {
    thread::Builder::new()
        .name("juicity-underlay".into())
        .spawn(move || {
            let mut buf = vec![0u8; UDP_BUFFER];
            let mut head = Vec::with_capacity(22);
            let mut resolved = match &destination {
                Destination::Address(address) => Some(*address),
                Destination::Name(..) => None,
            };
            while !done.load(Ordering::Relaxed) && clock.activity.age() < CLIENT_UDP_IDLE {
                match flow.socket.recv_from(&mut buf) {
                    Ok((n, _)) => {
                        let Some(payload) = wire::open_underlay(&flow.psk, &mut buf[..n]) else {
                            continue;
                        };
                        if payload.is_empty() {
                            continue;
                        }
                        if resolved.is_none()
                            && let Destination::Name(host, port) = &destination
                        {
                            resolved = proxy::resolve_outbound_with(None, host, *port);
                        }
                        let Some(target) = resolved else {
                            continue;
                        };
                        head.clear();
                        let (first, second) = proxy::socks_udp_parts(&mut head, &target, payload);
                        if proxy::send_to_two(&reply, first, second, client).is_ok() {
                            clock.activity.touch();
                        }
                    }
                    Err(error) if is_wait(&error) => {}
                    Err(_) => break,
                }
            }
        })
        .ok()
}

struct UdpClock {
    activity: Activity,
    source: OnceLock<SocketAddr>,
}

fn serve_udp_replies(
    mut stream: QuicStream,
    reply: &UdpSocket,
    clock: &UdpClock,
    done: &AtomicBool,
    stop: &AtomicBool,
) {
    let mut frames = UdpFrames::new();
    let mut chunk = [0u8; 4096];
    let mut head = Vec::with_capacity(22);
    let mut fresh = 0usize;
    loop {
        if done.load(Ordering::Relaxed)
            || stop.load(Ordering::Relaxed)
            || clock.activity.age() >= CLIENT_UDP_IDLE
        {
            break;
        }
        let parsed = frames.parse(&chunk[..fresh], |frame| {
            let destination = destination_of(frame.address, frame.port);
            let target = match destination {
                Destination::Address(target) => Some(target),
                Destination::Name(host, port) => proxy::resolve_outbound_with(None, &host, port),
            };
            if let Some(target) = target
                && let Some(source) = clock.source.get().copied()
            {
                let (head, payload) = proxy::socks_udp_parts(&mut head, &target, frame.payload);
                if proxy::send_to_two(reply, head, payload, source).is_ok() {
                    clock.activity.touch();
                }
            }
        });
        fresh = 0;
        if parsed.is_err() {
            done.store(true, Ordering::Relaxed);
            return;
        }
        if frames.pending.len() > MAX_FRAME {
            done.store(true, Ordering::Relaxed);
            break;
        }
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => fresh = n,
            Err(error) if is_wait(&error) => {}
            Err(_) => break,
        }
    }
}

fn chain_pinned_config(pin: [u8; 32]) -> Option<quiche::Config> {
    use boring::ssl::{SslAlert, SslMethod, SslVerifyError, SslVerifyMode};
    let mut builder = boring::ssl::SslContextBuilder::new(SslMethod::tls()).ok()?;
    builder.set_custom_verify_callback(SslVerifyMode::PEER, move |ssl| {
        let Some(chain) = ssl.peer_cert_chain() else {
            return Err(SslVerifyError::Invalid(SslAlert::BAD_CERTIFICATE));
        };
        let mut chain_der = Vec::with_capacity(chain.len());
        for cert in chain {
            let Ok(der) = cert.to_der() else {
                return Err(SslVerifyError::Invalid(SslAlert::BAD_CERTIFICATE));
            };
            chain_der.push(der);
        }
        if wire::cert_chain_hash(&chain_der) == Some(pin) {
            Ok(())
        } else {
            Err(SslVerifyError::Invalid(SslAlert::UNKNOWN_CA))
        }
    });
    quiche::Config::with_boring_ssl_ctx_builder(quiche::PROTOCOL_VERSION, builder).ok()
}

fn pinned_config(pins: Arc<[[u8; 32]]>, name: String) -> Option<quiche::Config> {
    use boring::ssl::{SslAlert, SslMethod, SslVerifyError, SslVerifyMode};
    let mut builder = boring::ssl::SslContextBuilder::new(SslMethod::tls()).ok()?;
    builder.set_custom_verify_callback(SslVerifyMode::PEER, move |ssl| {
        let Some(chain) = ssl.peer_cert_chain() else {
            return Err(SslVerifyError::Invalid(SslAlert::BAD_CERTIFICATE));
        };
        let mut chain_der = Vec::with_capacity(chain.len());
        for cert in chain {
            let Ok(der) = cert.to_der() else {
                return Err(SslVerifyError::Invalid(SslAlert::BAD_CERTIFICATE));
            };
            chain_der.push(der);
        }
        if ferrox_core::tls::verify_cert_pinned(&chain_der, &pins, &name) {
            Ok(())
        } else {
            Err(SslVerifyError::Invalid(SslAlert::UNKNOWN_CA))
        }
    });
    quiche::Config::with_boring_ssl_ctx_builder(quiche::PROTOCOL_VERSION, builder).ok()
}

fn remember_session(conn: &QuicheConnection, session: &Mutex<Option<Vec<u8>>>) -> bool {
    let Some(blob) = conn.session() else {
        return false;
    };
    if let Ok(mut held) = session.lock()
        && held.as_deref() != Some(blob)
    {
        *held = Some(blob.to_vec());
    }
    true
}

fn service_client(conn: &mut QuicheConnection, lane: &Lane, last_ping: &mut Instant) -> bool {
    if conn
        .timeout_instant()
        .is_some_and(|at| at <= Instant::now())
    {
        conn.on_timeout();
    }
    if conn.is_closed() {
        return false;
    }
    if lane.heartbeat != Duration::ZERO
        && conn.is_established()
        && last_ping.elapsed() >= lane.heartbeat
    {
        let _ = conn.send_ack_eliciting();
        *last_ping = Instant::now();
    }
    quic::flush_egress(conn, &lane.sock);
    !conn.is_closed()
}

fn drive_client_batch(lane: &Lane, batch: &mut quic::Batch, last_ping: &mut Instant) -> bool {
    let taken = batch.len();
    {
        let Ok(mut conn) = lane.conn.lock() else {
            return false;
        };
        for at in 0..taken {
            let Some((bytes, from)) = batch.at(at) else {
                continue;
            };
            let _ = conn.recv(
                bytes,
                quiche::RecvInfo {
                    from,
                    to: lane.local,
                },
            );
        }
        lane.registry.wake_ready(&mut conn);
        if lane.authed.load(Ordering::Relaxed) {
            let alive = service_client(&mut conn, lane, last_ping);
            drop(conn);
            quic::drained_lanes(&lane.sock);
            return alive;
        }
    }
    quic::drained_lanes(&lane.sock);
    lane.finish_handshake()
        && match lane.conn.lock() {
            Ok(mut conn) => service_client(&mut conn, lane, last_ping),
            Err(_) => false,
        }
}

fn drive_client_idle(lane: &Lane, last_ping: &mut Instant) -> bool {
    match lane.conn.lock() {
        Ok(mut conn) => {
            if lane.zero_rtt && conn.is_established() {
                remember_session(&conn, &lane.session);
            }
            service_client(&mut conn, lane, last_ping)
        }
        Err(_) => false,
    }
}

fn drive_client(weak: &std::sync::Weak<Lane>) {
    let Some(lane) = weak.upgrade() else {
        return;
    };
    if lane.sock.set_read_timeout(Some(ACK_POLL)).is_err() {
        lane.stop.store(true, Ordering::Relaxed);
        return;
    }
    drop(lane);
    let mut buf = proxy::udp_buffer();
    let mut batch = quic::Batch::with_slots(CLIENT_RECV_SLOTS);
    let mut last_ping = Instant::now();
    while let Some(lane) = weak.upgrade() {
        if lane.stop.load(Ordering::Relaxed) {
            break;
        }
        let alive = match quic::recv_batch(&lane.sock, &mut batch) {
            quic::Drain::Read => drive_client_batch(&lane, &mut batch, &mut last_ping),
            quic::Drain::Empty => {
                if !lane.finish_handshake() {
                    break;
                }
                drive_client_idle(&lane, &mut last_ping)
            }
            quic::Drain::Unbatchable => match lane.sock.recv_from(&mut buf) {
                Ok((n, from)) => {
                    {
                        let Ok(mut conn) = lane.conn.lock() else {
                            break;
                        };
                        let _ = conn.recv(
                            &mut buf[..n],
                            quiche::RecvInfo {
                                from,
                                to: lane.local,
                            },
                        );
                        lane.registry.wake_ready(&mut conn);
                    }
                    quic::drained_lanes(&lane.sock);
                    lane.finish_handshake()
                        && match lane.conn.lock() {
                            Ok(mut conn) => service_client(&mut conn, &lane, &mut last_ping),
                            Err(_) => false,
                        }
                }
                Err(error) if is_wait(&error) => {
                    if !lane.finish_handshake() {
                        break;
                    }
                    match lane.conn.lock() {
                        Ok(mut conn) => {
                            if lane.zero_rtt && conn.is_established() {
                                remember_session(&conn, &lane.session);
                            }
                            service_client(&mut conn, &lane, &mut last_ping)
                        }
                        Err(_) => false,
                    }
                }
                Err(_) => break,
            },
            quic::Drain::Unreadable => break,
        };
        if !alive {
            break;
        }
    }
    if let Some(lane) = weak.upgrade() {
        if lane.zero_rtt
            && let Ok(conn) = lane.conn.lock()
            && conn.is_established()
        {
            remember_session(&conn, &lane.session);
        }
        lane.stop.store(true, Ordering::Relaxed);
    }
}

fn destination_wire(destination: &Destination) -> Option<(wire::Address<'_>, u16)> {
    match destination {
        Destination::Name(host, port) => Some((wire::Address::of(host)?, *port)),
        Destination::Address(address) => {
            let port = address.port();
            match address.ip() {
                IpAddr::V4(ip) => Some((wire::Address::V4(ip.octets()), port)),
                IpAddr::V6(ip) => Some((wire::Address::V6(ip.octets()), port)),
            }
        }
    }
}

fn destination_of(address: wire::Address<'_>, port: u16) -> Destination {
    match address {
        wire::Address::V4(octets) => {
            Destination::Address(SocketAddr::new(IpAddr::V4(octets.into()), port))
        }
        wire::Address::V6(octets) => {
            Destination::Address(SocketAddr::new(IpAddr::V6(octets.into()), port))
        }
        wire::Address::Name(bytes) => {
            Destination::Name(String::from_utf8_lossy(bytes).into_owned(), port)
        }
    }
}

fn encode_stream_header(
    network: u8,
    target: &Destination,
    out: &mut Vec<u8>,
) -> Result<(), wire::FrameError> {
    let (address, port) = destination_wire(target).ok_or(wire::FrameError::EmptyName)?;
    wire::encode_proxy_header_at(network, address, port, out)
}

fn encode_udp_header(
    address: wire::Address<'_>,
    port: u16,
    payload_len: usize,
    out: &mut Vec<u8>,
) -> Result<(), wire::FrameError> {
    let len = u16::try_from(payload_len).map_err(|_| wire::FrameError::PayloadTooLong)?;
    out.clear();
    address.encode_metadata(port, out)?;
    out.extend_from_slice(&len.to_be_bytes());
    Ok(())
}

#[derive(Debug)]
enum UdpWriteError {
    Frame,
    Io,
}

fn write_encoded_udp_frame<W: Write + ?Sized>(
    out: &mut W,
    buf: &mut [u8],
    payload_at: usize,
    payload_len: usize,
    head: &[u8],
) -> Result<(), UdpWriteError> {
    let start = payload_at
        .checked_sub(head.len())
        .ok_or(UdpWriteError::Frame)?;
    let end = payload_at
        .checked_add(payload_len)
        .ok_or(UdpWriteError::Frame)?;
    let frame = buf.get_mut(start..end).ok_or(UdpWriteError::Frame)?;
    frame[..head.len()].copy_from_slice(head);
    out.write_all(frame).map_err(|_| UdpWriteError::Io)
}

fn write_udp_frame_or_copy<W: Write + ?Sized>(
    out: &mut W,
    buf: &mut [u8],
    payload_at: usize,
    payload_len: usize,
    head: &[u8],
    copy: &mut Vec<u8>,
) -> Result<(), UdpWriteError> {
    if payload_at >= head.len() {
        return write_encoded_udp_frame(out, buf, payload_at, payload_len, head);
    }
    let end = payload_at
        .checked_add(payload_len)
        .ok_or(UdpWriteError::Frame)?;
    let payload = buf.get(payload_at..end).ok_or(UdpWriteError::Frame)?;
    copy.clear();
    copy.extend_from_slice(head);
    copy.extend_from_slice(payload);
    out.write_all(copy).map_err(|_| UdpWriteError::Io)
}

#[cfg(test)]
fn write_udp_frame<W: Write + ?Sized>(
    out: &mut W,
    buf: &mut [u8],
    payload_at: usize,
    address: wire::Address<'_>,
    port: u16,
    payload_len: usize,
    head: &mut Vec<u8>,
) -> Result<(), UdpWriteError> {
    encode_udp_header(address, port, payload_len, head).map_err(|_| UdpWriteError::Frame)?;
    write_encoded_udp_frame(out, buf, payload_at, payload_len, head)
}

struct UdpFrames {
    pending: Vec<u8>,
}

impl UdpFrames {
    fn new() -> Self {
        Self {
            pending: Vec::new(),
        }
    }

    fn parse(
        &mut self,
        fresh: &[u8],
        each: impl FnMut(&wire::UdpFrame<'_>),
    ) -> Result<(), wire::FrameError> {
        if !self.pending.is_empty() {
            self.pending.extend_from_slice(fresh);
            let used = parse_udp_frames(&self.pending, each)?;
            if used == self.pending.len() {
                self.pending.clear();
            } else if used > 0 {
                self.pending.drain(..used);
            }
            return Ok(());
        }
        if fresh.is_empty() {
            return Ok(());
        }
        let used = parse_udp_frames(fresh, each)?;
        if used < fresh.len() {
            self.pending.extend_from_slice(&fresh[used..]);
        }
        Ok(())
    }
}

fn parse_udp_frames(
    data: &[u8],
    mut each: impl FnMut(&wire::UdpFrame<'_>),
) -> Result<usize, wire::FrameError> {
    let mut at = 0;
    loop {
        match wire::parse_udp_frame(&data[at..]) {
            Ok((frame, used)) => {
                each(&frame);
                at += used;
            }
            Err(wire::FrameError::Short) => return Ok(at),
            Err(error) => return Err(error),
        }
    }
}

fn chain_pin_value(value: &Json) -> Result<[u8; 32], String> {
    let text = value
        .as_str()
        .ok_or("juicity pinned_certchain_sha256 is not a string")?;
    wire::decode_chain_pin(text)
        .ok_or_else(|| format!("juicity pinned_certchain_sha256 `{text}` is not a 32-byte digest"))
}

fn with_tls_security(outbound: &Json, sni: Option<&str>, allow_insecure: Option<bool>) -> Json {
    let mut stream = match outbound.get("streamSettings") {
        Some(Json::Obj(fields)) => fields.clone(),
        _ => Vec::new(),
    };
    stream.retain(|(key, _)| key != "security");
    stream.push(("security".to_owned(), Json::Str("tls".to_owned())));
    let mut tls = match stream.iter().find(|(key, _)| key == "tlsSettings") {
        Some((_, Json::Obj(fields))) => fields.clone(),
        _ => Vec::new(),
    };
    let named = tls.iter().any(|(key, value)| {
        key == "serverName" && value.as_str().is_some_and(|name| !name.is_empty())
    });
    if !named && let Some(name) = sni.filter(|name| !name.is_empty()) {
        tls.push(("serverName".to_owned(), Json::Str(name.to_owned())));
    }
    if !tls.iter().any(|(key, _)| key == "allowInsecure")
        && let Some(insecure) = allow_insecure
    {
        tls.push(("allowInsecure".to_owned(), Json::Bool(insecure)));
    }
    stream.retain(|(key, _)| key != "tlsSettings");
    stream.push(("tlsSettings".to_owned(), Json::Obj(tls)));
    let mut root = match outbound {
        Json::Obj(fields) => fields.clone(),
        _ => return outbound.clone(),
    };
    root.retain(|(key, _)| key != "streamSettings");
    root.push(("streamSettings".to_owned(), Json::Obj(stream)));
    Json::Obj(root)
}

fn split_endpoint(value: &str) -> (&str, Option<u16>) {
    if let Some(rest) = value.strip_prefix('[')
        && let Some((host, tail)) = rest.split_once(']')
    {
        let port = tail.strip_prefix(':').and_then(|port| port.parse().ok());
        return (host, port);
    }
    if value.bytes().filter(|byte| *byte == b':').count() == 1
        && let Some((host, port)) = value.rsplit_once(':')
        && let Ok(port) = port.parse::<u16>()
    {
        return (host, Some(port));
    }
    (value, None)
}

#[allow(clippy::too_many_lines)]
pub(crate) fn outbound(root: &Json) -> Result<Option<JuicityOut>, String> {
    let Some(first) = root
        .get("outbounds")
        .and_then(Json::as_arr)
        .and_then(|list| list.first())
    else {
        return Ok(None);
    };
    if first.get("protocol").and_then(Json::as_str) != Some("juicity") {
        return Ok(None);
    }
    let settings = first
        .get("settings")
        .ok_or("juicity outbound has no settings")?;
    let server = settings
        .get("servers")
        .and_then(Json::as_arr)
        .and_then(|servers| servers.first())
        .unwrap_or(settings);
    let field = |name: &str| {
        server
            .get(name)
            .or_else(|| settings.get(name))
            .or_else(|| first.get(name))
    };
    let endpoint = field("address")
        .or_else(|| field("server"))
        .and_then(Json::as_str)
        .filter(|value| !value.is_empty())
        .ok_or("juicity outbound has no server address")?;
    let (address, endpoint_port) = split_endpoint(endpoint);
    if address.is_empty() {
        return Err("juicity outbound has no server address".to_owned());
    }
    let port = field("port")
        .or_else(|| field("server_port"))
        .and_then(Json::as_port)
        .or(endpoint_port)
        .ok_or("juicity outbound has no server port")?;
    let uuid = field("uuid")
        .or_else(|| field("id"))
        .and_then(Json::as_str)
        .and_then(uuid_bytes)
        .ok_or("juicity outbound has no uuid")?;
    let password = field("password")
        .or_else(|| field("pass"))
        .and_then(Json::as_str)
        .ok_or("juicity outbound has no password")?;
    let cc = field("congestion_control")
        .or_else(|| field("congestionControl"))
        .and_then(Json::as_str)
        .filter(|value| !value.is_empty())
        .map_or("bbr", quiche_cc);
    let zero_rtt = field("enable_0rtt")
        .or_else(|| field("enable0rtt"))
        .and_then(Json::as_bool)
        .unwrap_or(true);
    let heartbeat = field("keep_alive_interval")
        .or_else(|| field("keepAliveInterval"))
        .or_else(|| field("heartbeat"))
        .and_then(Json::as_u32)
        .map_or(DEFAULT_HEARTBEAT, |seconds| {
            Duration::from_secs(u64::from(seconds))
        });
    let initial_rtt = field("initial_rtt")
        .or_else(|| field("initialRtt"))
        .and_then(Json::as_u32)
        .filter(|millis| *millis > 0)
        .map(|millis| Duration::from_millis(u64::from(millis)));
    let underlay = field("underlay").and_then(Json::as_bool).unwrap_or(false);
    let fwmark = parse_fwmark(field("fwmark"))?;
    let protect_path = field("protect_path")
        .or_else(|| field("protectPath"))
        .and_then(Json::as_str)
        .map(str::trim)
        .filter(|path| !path.is_empty())
        .map(Arc::<str>::from);
    let tls_pin = first
        .get("streamSettings")
        .and_then(|stream| stream.get("tlsSettings"))
        .and_then(|tls| {
            tls.get("pinned_certchain_sha256")
                .or_else(|| tls.get("pinnedCertChainSha256"))
        });
    let chain_pin = [
        field("pinned_certchain_sha256"),
        field("pinnedCertChainSha256"),
        tls_pin,
    ]
    .into_iter()
    .flatten()
    .find(|value| !matches!(*value, Json::Str(text) if text.trim().is_empty()))
    .map(chain_pin_value)
    .transpose()?;
    let flat_sni = field("sni")
        .or_else(|| field("server_name"))
        .or_else(|| field("serverName"))
        .and_then(Json::as_str);
    let flat_insecure = field("allow_insecure")
        .or_else(|| field("insecure"))
        .or_else(|| field("allowInsecure"))
        .and_then(Json::as_bool);
    let is_tls = first
        .get("streamSettings")
        .and_then(|stream| stream.get("security"))
        .and_then(Json::as_str)
        == Some("tls");
    let normalized = (!is_tls || flat_sni.is_some() || flat_insecure.is_some())
        .then(|| with_tls_security(first, flat_sni, flat_insecure));
    let tls_outbound = normalized.as_ref().unwrap_or(first);
    let tls = if chain_pin.is_some() {
        crate::config::outbound_tls_chain_pinned(tls_outbound, address)?
    } else {
        crate::config::outbound_tls(tls_outbound, address)?
    };
    Ok(Some(JuicityOut {
        address: address.to_owned(),
        port,
        host: if tls.server_name.is_empty() {
            address.to_owned()
        } else {
            tls.server_name.clone()
        },
        uuid,
        password: password.to_owned(),
        zero_rtt,
        cc: Some(cc.to_owned()),
        roots: Some(tls.roots.clone()),
        cert_pins: Arc::clone(&tls.cert_pins),
        chain_pin,
        verify_names: Arc::clone(&tls.verify_names),
        ech: tls.ech_config_list.clone(),
        insecure: tls.insecure,
        heartbeat,
        initial_rtt,
        underlay,
        fwmark,
        protect_path,
        config: Mutex::new(None),
        lanes: Arc::new(Mutex::new(HashMap::new())),
        session: Arc::new(Mutex::new(None)),
    }))
}

fn uuid_bytes(text: &str) -> Option<[u8; 16]> {
    if !text.as_bytes().contains(&b'-') {
        return ferrox_core::hex::decode_into::<16>(text.as_bytes());
    }
    let mut out = [0u8; 16];
    let mut index = 0;
    let mut high = None;
    let mut digits = 0;
    for byte in text.bytes() {
        if byte == b'-' {
            continue;
        }
        digits += 1;
        if digits > 32 {
            return None;
        }
        let digit = ferrox_core::hex::digit(byte)?;
        match high.take() {
            Some(high) => {
                if index >= 16 {
                    return None;
                }
                out[index] = (high << 4) | digit;
                index += 1;
            }
            None => high = Some(digit),
        }
    }
    (digits == 32 && high.is_none()).then_some(out)
}

fn users(inbound: &Json) -> Vec<User> {
    let settings = inbound.get("settings");
    let field = |name: &str| {
        settings
            .and_then(|node| node.get(name))
            .or_else(|| inbound.get(name))
    };
    let mut users = Vec::new();
    if let Some(listed) = field("users")
        .or_else(|| field("clients"))
        .and_then(Json::as_arr)
    {
        for user in listed {
            let Some(uuid) = user
                .get("uuid")
                .or_else(|| user.get("id"))
                .and_then(Json::as_str)
                .and_then(uuid_bytes)
            else {
                continue;
            };
            let Some(password) = user
                .get("password")
                .or_else(|| user.get("pass"))
                .and_then(Json::as_str)
            else {
                continue;
            };
            users.push(User {
                uuid,
                password: password.to_owned(),
            });
        }
    }
    if users.is_empty()
        && let Some(mapped) =
            field("users")
                .or_else(|| field("clients"))
                .and_then(|node| match node {
                    Json::Obj(pairs) => Some(pairs.as_slice()),
                    _ => None,
                })
    {
        for (uuid_text, password) in mapped {
            let Some(uuid) = uuid_bytes(uuid_text) else {
                continue;
            };
            let Some(password) = password.as_str() else {
                continue;
            };
            users.push(User {
                uuid,
                password: password.to_owned(),
            });
        }
    }
    if users.is_empty()
        && let (Some(uuid), Some(password)) = (
            field("uuid")
                .or_else(|| field("id"))
                .and_then(Json::as_str)
                .and_then(uuid_bytes),
            field("password")
                .or_else(|| field("pass"))
                .and_then(Json::as_str),
        )
    {
        users.push(User {
            uuid,
            password: password.to_owned(),
        });
    }
    users
}

fn native_inbound_field<'a>(inbound: &'a Json, name: &str) -> Option<&'a str> {
    inbound
        .get(name)
        .or_else(|| {
            inbound
                .get("settings")
                .and_then(|settings| settings.get(name))
        })
        .and_then(Json::as_str)
        .map(str::trim)
        .filter(|text| !text.is_empty())
}

fn native_inbound_tls_stream(inbound: &Json) -> Option<Json> {
    let certificate = native_inbound_field(inbound, "certificate")?;
    let private_key = native_inbound_field(inbound, "private_key")?;
    Some(native_object(vec![
        ("security", Json::Str("tls".to_owned())),
        (
            "tlsSettings",
            native_object(vec![(
                "certificates",
                Json::Arr(vec![native_object(vec![
                    ("certificateFile", Json::Str(certificate.to_owned())),
                    ("keyFile", Json::Str(private_key.to_owned())),
                ])]),
            )]),
        ),
    ]))
}

#[allow(clippy::too_many_lines, clippy::needless_pass_by_value)]
pub(crate) fn serve_inbound(
    address: &str,
    inbound: &Json,
    path: &str,
    freedom: bool,
    stop: Option<Arc<proxy::Stop>>,
    plan: Option<Arc<proxy::RoutePlan>>,
) -> bool {
    let users = users(inbound);
    if users.is_empty() {
        eprintln!("juicity inbound in {path} names no user: serves nothing");
        return false;
    }
    let owned_stream;
    let stream = if let Some(stream) = inbound.get("streamSettings") {
        if crate::config::stream_security(inbound) != "tls" {
            eprintln!("juicity inbound in {path} is not on tls: serves nothing");
            return false;
        }
        stream
    } else {
        let Some(stream) = native_inbound_tls_stream(inbound) else {
            eprintln!("juicity inbound in {path} carries no tls settings: serves nothing");
            return false;
        };
        owned_stream = stream;
        &owned_stream
    };
    let Some(identity) = crate::config::tls_identity_from_settings(stream) else {
        eprintln!("unreadable juicity identity in {path}: serves nothing");
        return false;
    };
    #[cfg(unix)]
    let workers = thread::available_parallelism()
        .map_or(1, std::num::NonZero::get)
        .clamp(1, MAX_SERVER_WORKERS);
    #[cfg(not(unix))]
    let workers = 1;
    let Ok(socks) = quic::bind_datagram_workers(address, workers) else {
        eprintln!("juicity inbound in {path} cannot bind {address}: serves nothing");
        return false;
    };
    let Some(first) = socks.first() else {
        return false;
    };
    let Ok(local) = first.local_addr() else {
        return false;
    };
    let settings = inbound.get("settings");
    let native = |name: &str| {
        settings
            .and_then(|node| node.get(name))
            .or_else(|| inbound.get(name))
    };
    let setting = |name: &str| {
        native(name)
            .and_then(Json::as_u32)
            .filter(|seconds| *seconds > 0)
            .map(|seconds| Duration::from_secs(u64::from(seconds)))
    };
    let auth_timeout = setting("auth_timeout").unwrap_or(AUTH_TIMEOUT);
    let udp_timeout = setting("udp_timeout").unwrap_or(SERVER_UDP_IDLE);
    let setting_ms = |name: &str| {
        native(name)
            .and_then(Json::as_u32)
            .filter(|millis| *millis > 0)
            .map(|millis| Duration::from_millis(u64::from(millis)))
    };
    let initial_rtt = setting_ms("initial_rtt").or_else(|| setting_ms("initialRtt"));
    let keep_alive = native("keep_alive_interval")
        .or_else(|| native("keepAliveInterval"))
        .and_then(Json::as_u32)
        .map_or(Some(Duration::from_secs(10)), |seconds| {
            (seconds > 0).then(|| Duration::from_secs(u64::from(seconds)))
        });
    let underlay_evict_timeout = setting_ms("underlay_evict_timeout")
        .or_else(|| setting_ms("underlayEvictTimeout"))
        .unwrap_or(auth_timeout);
    let cc = native("congestion_control")
        .or_else(|| native("congestionControl"))
        .and_then(Json::as_str)
        .filter(|value| !value.is_empty())
        .map_or("bbr", quiche_cc);
    let source = match parse_native_source(native("send_through").or_else(|| native("sendThrough")))
    {
        Ok(source) => source,
        Err(reason) => {
            eprintln!("juicity inbound in {path}: {reason}: serves nothing");
            return false;
        }
    };
    let fwmark = match parse_fwmark(native("fwmark")) {
        Ok(mark) => mark,
        Err(reason) => {
            eprintln!("juicity inbound in {path}: {reason}: serves nothing");
            return false;
        }
    };
    let dial = proxy::FlowDial::native(source, fwmark);
    let disable_udp_443 = matches!(native("disable_outbound_udp443"), Some(Json::Bool(true)))
        || matches!(native("disableUdp443"), Some(Json::Bool(true)))
        || matches!(native("disableOutboundUdp443"), Some(Json::Bool(true)));
    let zero_rtt = native("enable_0rtt")
        .or_else(|| native("enable0rtt"))
        .or_else(|| native("zero_rtt_handshake"))
        .or_else(|| native("zeroRttHandshake"))
        .and_then(Json::as_bool)
        .unwrap_or(true);
    let build = || -> Option<quiche::Config> {
        let mut template = quic::tls_config(&identity)?;
        if !quic::tune_without_early_data(&mut template, wire::ALPN) {
            return None;
        }
        template.set_max_send_udp_payload_size(quic::WIRE_DATAGRAM);
        template.set_max_recv_udp_payload_size(quic::WIRE_DATAGRAM);
        if let Some(rtt) = initial_rtt {
            template.set_initial_rtt(rtt);
        }
        template.set_cc_algorithm_name(cc).ok()?;
        if zero_rtt {
            template.enable_early_data();
        }
        Some(template)
    };
    let stop_flag = stop
        .as_ref()
        .map_or_else(|| Arc::new(AtomicBool::new(false)), |stop| stop.shared());
    let meter = proxy::inbound_meter(inbound);
    let udp_sockets = Arc::new(AtomicUsize::new(0));
    let underlay = Arc::new(UnderlayHub::new(
        Arc::clone(&stop_flag),
        Arc::clone(&udp_sockets),
        underlay_evict_timeout,
        udp_timeout,
        freedom,
        disable_udp_443,
        plan.clone(),
        dial.clone(),
    ));
    let mut templates = Vec::with_capacity(socks.len());
    for _ in &socks {
        let Some(template) = build() else {
            eprintln!("juicity inbound in {path} cannot build its tls: serves nothing");
            return false;
        };
        templates.push(template);
    }
    let mut handles = Vec::with_capacity(socks.len());
    for (sock, template) in socks.into_iter().zip(templates) {
        let users = users.clone();
        let stop_flag = Arc::clone(&stop_flag);
        let meter = meter.clone();
        let plan = plan.clone();
        let underlay = Arc::clone(&underlay);
        let udp_sockets = Arc::clone(&udp_sockets);
        let dial = dial.clone();
        let sock = Arc::new(Datagram::plain(sock));
        handles.push(thread::spawn(move || {
            run(
                sock,
                local,
                users,
                template,
                freedom,
                auth_timeout,
                udp_timeout,
                keep_alive,
                disable_udp_443,
                meter,
                &stop_flag,
                plan,
                underlay,
                udp_sockets,
                dial,
            );
        }));
    }
    thread::spawn(move || {
        for handle in handles {
            let _ = handle.join();
        }
        underlay.close();
        if let Some(stop) = stop {
            stop.mark_closed();
        }
    });
    true
}

#[allow(clippy::too_many_arguments)]
fn run(
    sock: Arc<Datagram>,
    local: SocketAddr,
    users: Vec<User>,
    template: quiche::Config,
    freedom: bool,
    auth_timeout: Duration,
    udp_timeout: Duration,
    keep_alive: Option<Duration>,
    disable_udp_443: bool,
    meter: crate::stats::Meter,
    stop: &Arc<AtomicBool>,
    plan: Option<Arc<proxy::RoutePlan>>,
    underlay: Arc<UnderlayHub>,
    udp_sockets: Arc<AtomicUsize>,
    dial: proxy::FlowDial,
) {
    let mut server = Server {
        sock,
        local,
        users,
        template,
        freedom,
        auth_timeout,
        udp_timeout,
        keep_alive,
        disable_udp_443,
        meter,
        stop: Arc::clone(stop),
        live: Arc::new(AtomicUsize::new(0)),
        conns: HashMap::new(),
        next: None,
        sessions: 0,
        udp_sockets,
        plan,
        underlay,
        dial,
        groups: Vec::new(),
        group_ids: HashMap::new(),
        dead: HashSet::new(),
        seen: HashSet::new(),
    };
    let mut buf = proxy::udp_buffer();
    let mut last_tick = Instant::now();
    let mut batch = quic::Batch::new();
    while !stop.load(Ordering::Relaxed) {
        let wait = server
            .next_timeout()
            .map_or(POLL, |at| {
                at.saturating_duration_since(Instant::now()).min(POLL)
            })
            .max(Duration::from_millis(1));
        let _ = server.sock.refresh_read_timeout(wait);
        match quic::recv_batch(&server.sock, &mut batch) {
            quic::Drain::Read => {
                server.route_batch(&mut batch);
                quic::drained_lanes(&server.sock);
            }
            quic::Drain::Empty => {}
            quic::Drain::Unbatchable => match server.sock.recv_from(&mut buf) {
                Ok((n, from)) => {
                    server.route(&mut buf[..n], from);
                    quic::drained_lanes(&server.sock);
                }
                Err(error)
                    if is_wait(&error) || error.kind() == std::io::ErrorKind::ConnectionReset => {}
                Err(_) => break,
            },
            quic::Drain::Unreadable => break,
        }
        let due = last_tick.elapsed() >= POLL
            || server.next_timeout().is_some_and(|at| at <= Instant::now());
        if due {
            server.tick();
            last_tick = Instant::now();
        }
    }
    server.close();
}

struct Server {
    sock: Arc<Datagram>,
    local: SocketAddr,
    users: Vec<User>,
    template: quiche::Config,
    freedom: bool,
    auth_timeout: Duration,
    udp_timeout: Duration,
    keep_alive: Option<Duration>,
    disable_udp_443: bool,
    meter: crate::stats::Meter,
    stop: Arc<AtomicBool>,
    live: Arc<AtomicUsize>,
    conns: HashMap<Vec<u8>, Arc<Session>>,
    next: Option<Instant>,
    sessions: usize,
    udp_sockets: Arc<AtomicUsize>,
    plan: Option<Arc<proxy::RoutePlan>>,
    underlay: Arc<UnderlayHub>,
    dial: proxy::FlowDial,
    groups: Vec<SessionGroup>,
    group_ids: HashMap<usize, usize>,
    dead: HashSet<usize>,
    seen: HashSet<usize>,
}

struct LiveWorker(Arc<AtomicUsize>);

impl Drop for LiveWorker {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

struct SessionGroup {
    session: Option<Arc<Session>>,
    packets: Vec<usize>,
}

struct Session {
    conn: Arc<Mutex<QuicheConnection>>,
    registry: Arc<quic::StreamRegistry>,
    born: Instant,
    auth_from: Mutex<Option<Instant>>,
    last_ping: Mutex<Instant>,
    inner: Mutex<Inner>,
}

struct Inner {
    authed: bool,
    auth: Vec<u8>,
    auth_id: Option<u64>,
    underlay_auth: Vec<u8>,
    seen: HashSet<u64>,
    readable: Vec<u64>,
}

fn reserve_socket(sockets: &AtomicUsize) -> bool {
    let mut current = sockets.load(Ordering::Relaxed);
    loop {
        if current >= MAX_UDP_SOCKETS {
            return false;
        }
        match sockets.compare_exchange_weak(
            current,
            current + 1,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => return true,
            Err(actual) => current = actual,
        }
    }
}

impl Server {
    fn next_timeout(&self) -> Option<Instant> {
        self.next
    }

    fn note_timeout(&mut self, at: Option<Instant>) {
        if let Some(at) = at {
            self.next = Some(self.next.map_or(at, |cur| cur.min(at)));
        }
    }

    fn route(&mut self, bytes: &mut [u8], from: SocketAddr) {
        if bytes.first().is_some_and(|byte| byte & 0x40 == 0) {
            self.underlay
                .route_datagram(bytes, from, Arc::clone(&self.sock));
            return;
        }
        let Some(session) = self.session_for(bytes, from) else {
            return;
        };
        self.feed(&session, bytes, from);
        self.turn(&session);
    }

    fn route_batch(&mut self, batch: &mut quic::Batch) {
        let taken = batch.len();
        let mut groups = std::mem::take(&mut self.groups);
        let mut ids = std::mem::take(&mut self.group_ids);
        ids.clear();
        let mut count = 0;
        let mut last: Option<([u8; SCID_LEN], usize)> = None;
        for at in 0..taken {
            let Some((bytes, from)) = batch.at(at) else {
                continue;
            };
            let Some(&first) = bytes.first() else {
                continue;
            };
            if first & 0x40 == 0 {
                self.underlay
                    .route_datagram(bytes, from, Arc::clone(&self.sock));
                continue;
            }
            let mut short = None;
            if first & 0x80 == 0
                && let Some(dcid) = bytes.get(1..=SCID_LEN)
            {
                if let Some((cached, idx)) = last.as_ref()
                    && dcid == cached.as_slice()
                {
                    groups[*idx].packets.push(at);
                    continue;
                }
                let mut key = [0u8; SCID_LEN];
                key.copy_from_slice(dcid);
                short = Some(key);
            }
            let Some(session) = self.session_for(bytes, from) else {
                continue;
            };
            let key = Arc::as_ptr(&session) as usize;
            let idx = if let Some(&idx) = ids.get(&key) {
                idx
            } else {
                let idx = count;
                count += 1;
                if idx == groups.len() {
                    groups.push(SessionGroup {
                        session: None,
                        packets: Vec::new(),
                    });
                }
                groups[idx].packets.clear();
                groups[idx].session = Some(session);
                ids.insert(key, idx);
                idx
            };
            last = short.map(|key| (key, idx));
            groups[idx].packets.push(at);
        }
        for group in groups.iter_mut().take(count) {
            let Some(session) = group.session.take() else {
                continue;
            };
            self.feed_batch(&session, batch, &group.packets);
            self.turn(&session);
        }
        self.groups = groups;
        self.group_ids = ids;
    }

    fn session_for(&mut self, bytes: &mut [u8], from: SocketAddr) -> Option<Arc<Session>> {
        if bytes.len() < 1 + SCID_LEN {
            return None;
        }
        if bytes[0] & 0x80 == 0 {
            #[cfg(test)]
            SHORT_LOOKUPS.with(|lookups| lookups.set(lookups.get() + 1));
            return self.conns.get(&bytes[1..=SCID_LEN]).cloned();
        }
        let header = quiche::Header::from_slice(bytes, SCID_LEN).ok()?;
        if header.ty != quiche::Type::Short && header.version != quiche::PROTOCOL_VERSION {
            return None;
        }
        let initial = header.ty == quiche::Type::Initial;
        let found = self.conns.get(header.dcid.as_ref()).cloned();
        match found {
            Some(session) => Some(session),
            None if initial => self.accept(from, &header),
            None => None,
        }
    }

    fn accept(&mut self, from: SocketAddr, header: &quiche::Header) -> Option<Arc<Session>> {
        if self.sessions >= MAX_SESSIONS {
            return None;
        }
        let mut scid = [0u8; SCID_LEN];
        crate::entropy::fill(&mut scid)?;
        let cid = quiche::ConnectionId::from_ref(&scid);
        let conn: QuicheConnection =
            quiche::accept_with_buf_factory::<crate::quic::BytesBufFactory>(
                &cid,
                None,
                self.local,
                from,
                &mut self.template,
            )
            .ok()?;
        let timer = conn.timeout_instant();
        let session = Arc::new(Session {
            conn: Arc::new(Mutex::new(conn)),
            registry: Arc::new(quic::StreamRegistry::new()),
            born: Instant::now(),
            auth_from: Mutex::new(None),
            last_ping: Mutex::new(Instant::now()),
            inner: Mutex::new(Inner {
                authed: false,
                auth: Vec::new(),
                auth_id: None,
                underlay_auth: Vec::new(),
                seen: HashSet::new(),
                readable: Vec::new(),
            }),
        });
        self.conns.insert(scid.to_vec(), Arc::clone(&session));
        self.conns
            .entry(header.dcid.as_ref().to_vec())
            .or_insert_with(|| Arc::clone(&session));
        self.sessions += 1;
        self.note_timeout(timer);
        Some(session)
    }

    fn close(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let mut seen = std::mem::take(&mut self.seen);
        seen.clear();
        for session in self.conns.values() {
            if !seen.insert(Arc::as_ptr(session) as usize) {
                continue;
            }
            if let Ok(mut conn) = session.conn.lock() {
                let _ = conn.close(true, 0, b"closed");
                quic::flush_egress(&mut conn, &self.sock);
            }
        }
        self.seen = seen;
        self.conns.clear();
        self.sessions = 0;
        let deadline = Instant::now() + Duration::from_secs(5);
        while self.live.load(Ordering::SeqCst) != 0 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(1));
        }
        let left = self.live.load(Ordering::SeqCst);
        if left != 0 {
            eprintln!("juicity: {left} stream handlers still running at shutdown");
        }
    }

    fn feed(&mut self, session: &Arc<Session>, bytes: &mut [u8], from: SocketAddr) {
        let Ok(mut conn) = session.conn.lock() else {
            return;
        };
        let _ = conn.recv(
            bytes,
            quiche::RecvInfo {
                from,
                to: self.local,
            },
        );
        session.registry.wake_ready(&mut conn);
        for id in conn.source_ids() {
            if !self.conns.contains_key(id.as_ref()) {
                self.conns.insert(id.as_ref().to_vec(), Arc::clone(session));
            }
        }
    }

    fn feed_batch(&mut self, session: &Arc<Session>, batch: &mut quic::Batch, packets: &[usize]) {
        let Ok(mut conn) = session.conn.lock() else {
            return;
        };
        for &at in packets {
            let Some((bytes, from)) = batch.at(at) else {
                continue;
            };
            let _ = conn.recv(
                bytes,
                quiche::RecvInfo {
                    from,
                    to: self.local,
                },
            );
        }
        session.registry.wake_ready(&mut conn);
        for id in conn.source_ids() {
            if !self.conns.contains_key(id.as_ref()) {
                self.conns.insert(id.as_ref().to_vec(), Arc::clone(session));
            }
        }
    }

    fn turn(&mut self, session: &Arc<Session>) {
        let Ok(mut conn) = session.conn.lock() else {
            return;
        };
        if conn
            .timeout_instant()
            .is_some_and(|at| at <= Instant::now())
        {
            conn.on_timeout();
        }
        if !conn.is_established() || conn.is_closed() {
            quic::flush_egress(&mut conn, &self.sock);
            self.note_timeout(conn.timeout_instant());
            return;
        }
        self.note_timeout(conn.timeout_instant());
        let Ok(mut inner) = session.inner.lock() else {
            return;
        };
        if !inner.authed {
            if let Ok(mut from) = session.auth_from.lock() {
                from.get_or_insert_with(Instant::now);
            }
            if !authenticate(&mut conn, &mut inner, &self.users) {
                quic::flush_egress(&mut conn, &self.sock);
                self.note_timeout(conn.timeout_instant());
                return;
            }
        }
        let state = &mut *inner;
        state.readable.clear();
        state.readable.extend(conn.readable());
        let mut ids = std::mem::take(&mut state.readable);
        for &id in &ids {
            match id % 4 {
                0 => {
                    if state.seen.insert(id) {
                        let stream = QuicStream::new(
                            Arc::clone(&session.conn),
                            Arc::clone(&self.sock),
                            id,
                            crate::stats::Meter::default(),
                        )
                        .with_stop(Arc::clone(&self.stop))
                        .with_meter(self.meter.clone())
                        .with_registry(&session.registry);
                        let freedom = self.freedom;
                        let plan = self.plan.clone();
                        let udp_timeout = self.udp_timeout;
                        let disable_udp_443 = self.disable_udp_443;
                        let udp_sockets = Arc::clone(&self.udp_sockets);
                        let dial = self.dial.clone();
                        self.live.fetch_add(1, Ordering::SeqCst);
                        let worker = LiveWorker(Arc::clone(&self.live));
                        let _ =
                            thread::Builder::new()
                                .name("juicity-stream".into())
                                .spawn(move || {
                                    dial.run(|| {
                                        serve_stream(
                                            stream,
                                            freedom,
                                            worker,
                                            plan.as_ref(),
                                            udp_timeout,
                                            disable_udp_443,
                                            udp_sockets,
                                        );
                                    });
                                });
                    }
                }
                2 if state.auth_id == Some(id) => {
                    if !read_underlay_auths(&mut conn, state, &self.underlay) {
                        quic::flush_egress(&mut conn, &self.sock);
                        self.note_timeout(conn.timeout_instant());
                        return;
                    }
                }
                2 => discard_uni(&mut conn, state, id),
                _ => {}
            }
        }
        ids.clear();
        state.readable = ids;
        quic::flush_egress(&mut conn, &self.sock);
        self.note_timeout(conn.timeout_instant());
    }

    fn tick(&mut self) {
        self.underlay.expire();
        let now = Instant::now();
        let mut dead = std::mem::take(&mut self.dead);
        let mut seen = std::mem::take(&mut self.seen);
        let mut next = None;
        dead.clear();
        seen.clear();
        for session in self.conns.values() {
            if !seen.insert(Arc::as_ptr(session) as usize) {
                continue;
            }
            let Ok(mut conn) = session.conn.lock() else {
                continue;
            };
            let authed = session.inner.lock().is_ok_and(|inner| inner.authed);
            let auth_at = session
                .auth_from
                .lock()
                .ok()
                .and_then(|from| *from)
                .unwrap_or(session.born);
            if conn.is_closed() || (!authed && now.duration_since(auth_at) >= self.auth_timeout) {
                if !conn.is_closed() {
                    let _ = conn.close(true, 0, b"timeout");
                    quic::flush_egress(&mut conn, &self.sock);
                }
                dead.insert(Arc::as_ptr(session) as usize);
                continue;
            }
            if !conn.is_established() {
                if let Some(at) = conn.timeout_instant()
                    && at <= now
                {
                    conn.on_timeout();
                }
                quic::flush_egress(&mut conn, &self.sock);
                next = earliest(next, conn.timeout_instant());
                continue;
            }
            if let Some(at) = conn.timeout_instant()
                && at <= now
            {
                conn.on_timeout();
            }
            if let Some(interval) = self.keep_alive
                && let Ok(mut last) = session.last_ping.lock()
                && last.elapsed() >= interval
            {
                let _ = conn.send_ack_eliciting();
                *last = now;
            }
            quic::flush_egress(&mut conn, &self.sock);
            next = earliest(next, conn.timeout_instant());
            if let Ok(mut inner) = session.inner.lock() {
                inner.seen.retain(|id| !conn.stream_closed(*id));
            }
        }
        self.next = next;
        if !dead.is_empty() {
            self.conns
                .retain(|_, session| !dead.contains(&(Arc::as_ptr(session) as usize)));
            self.sessions = self.sessions.saturating_sub(dead.len());
        }
        dead.clear();
        seen.clear();
        self.dead = dead;
        self.seen = seen;
    }
}

fn earliest(current: Option<Instant>, at: Option<Instant>) -> Option<Instant> {
    match (current, at) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, at) => at,
    }
}

type UnderlaySalt = [u8; wire::UNDERLAY_SALT_LEN];

struct StoredUnderlayAuth {
    key: [u8; wire::UNDERLAY_KEY_LEN],
    destination: Destination,
}

struct PendingUnderlay {
    auth: Option<StoredUnderlayAuth>,
    deadline: Instant,
    working: bool,
}

struct QueuedUnderlay {
    salt: UnderlaySalt,
    from: SocketAddr,
    bytes: Vec<u8>,
    sock: Arc<Datagram>,
    deadline: Instant,
}

#[derive(Default)]
struct UnderlayState {
    pending: HashMap<UnderlaySalt, PendingUnderlay>,
    queued: VecDeque<QueuedUnderlay>,
    queued_bytes: usize,
    starting: HashMap<SocketAddr, UnderlaySalt>,
    sessions: HashMap<SocketAddr, Arc<UnderlaySession>>,
    adopting: usize,
}

enum UnderlaySocket {
    Direct(UdpSocket),
    Proxied(proxy::FlowDatagram),
}

impl UnderlaySocket {
    fn send(&self, payload: &[u8], target: SocketAddr) -> std::io::Result<usize> {
        match self {
            Self::Direct(socket) => socket.send_to(payload, target),
            Self::Proxied(socket) => socket.send(payload),
        }
    }

    fn recv(&self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Direct(socket) => socket.recv_from(buf).map(|(n, _)| n),
            Self::Proxied(socket) => socket.recv(buf),
        }
    }
}

struct UnderlaySession {
    key: [u8; wire::UNDERLAY_KEY_LEN],
    target: SocketAddr,
    source: SocketAddr,
    reply: Arc<Datagram>,
    socket: UnderlaySocket,
    activity: Arc<Activity>,
    stop: Arc<AtomicBool>,
    worker: Mutex<Option<thread::JoinHandle<()>>>,
    sockets: Arc<AtomicUsize>,
}

impl Drop for UnderlaySession {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        self.sockets.fetch_sub(1, Ordering::Relaxed);
    }
}

struct UnderlayHub {
    stop: Arc<AtomicBool>,
    sockets: Arc<AtomicUsize>,
    evict_timeout: Duration,
    udp_timeout: Duration,
    freedom: bool,
    disable_udp_443: bool,
    plan: Option<Arc<proxy::RoutePlan>>,
    dial: proxy::FlowDial,
    state: Mutex<UnderlayState>,
    adopters: Mutex<Vec<thread::JoinHandle<()>>>,
}

struct AdoptGuard(Arc<UnderlayHub>);

impl Drop for AdoptGuard {
    fn drop(&mut self) {
        let mut state = self.0.lock();
        state.adopting = state.adopting.saturating_sub(1);
    }
}

fn stop_underlay_session(session: &UnderlaySession) {
    session.stop.store(true, Ordering::Relaxed);
    let handle = session.worker.lock().ok().and_then(|mut slot| slot.take());
    if let Some(handle) = handle {
        let _ = handle.join();
    }
}

impl UnderlayHub {
    #[allow(clippy::too_many_arguments)]
    fn new(
        stop: Arc<AtomicBool>,
        sockets: Arc<AtomicUsize>,
        evict_timeout: Duration,
        udp_timeout: Duration,
        freedom: bool,
        disable_udp_443: bool,
        plan: Option<Arc<proxy::RoutePlan>>,
        dial: proxy::FlowDial,
    ) -> Self {
        Self {
            stop,
            sockets,
            evict_timeout,
            udp_timeout,
            freedom,
            disable_udp_443,
            plan,
            dial,
            state: Mutex::new(UnderlayState::default()),
            adopters: Mutex::new(Vec::new()),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, UnderlayState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn close(&self) {
        self.stop.store(true, Ordering::SeqCst);
        let adopters = {
            let mut held = self
                .adopters
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::mem::take(&mut *held)
        };
        for handle in adopters {
            let _ = handle.join();
        }
        let sessions: Vec<Arc<UnderlaySession>> = {
            let mut state = self.lock();
            state.pending.clear();
            state.queued.clear();
            state.queued_bytes = 0;
            state.starting.clear();
            state.sessions.drain().map(|(_, session)| session).collect()
        };
        let mut handles = Vec::with_capacity(sessions.len());
        for session in &sessions {
            session.stop.store(true, Ordering::Relaxed);
            if let Ok(mut slot) = session.worker.lock()
                && let Some(handle) = slot.take()
            {
                handles.push(handle);
            }
        }
        for handle in handles {
            let _ = handle.join();
        }
    }

    fn abandon(&self, salt: &UnderlaySalt) {
        let mut state = self.lock();
        state.pending.remove(salt);
        let source = state
            .starting
            .iter()
            .find_map(|(source, held)| (*held == *salt).then_some(*source));
        if let Some(source) = source {
            state.starting.remove(&source);
            drain_underlay_queue(&mut state, source);
        }
    }

    fn expire(&self) {
        let now = Instant::now();
        let mut dead_sessions = Vec::new();
        {
            let mut state = self.lock();
            let mut expired = HashSet::new();
            state.pending.retain(|salt, pending| {
                let live = pending.deadline > now;
                if !live {
                    expired.insert(*salt);
                }
                live
            });
            let mut expired_sources = HashSet::new();
            if !expired.is_empty() {
                let sources: Vec<SocketAddr> = state
                    .starting
                    .iter()
                    .filter(|(_, salt)| expired.contains(*salt))
                    .map(|(source, _)| *source)
                    .collect();
                for source in &sources {
                    state.starting.remove(source);
                }
                expired_sources.extend(sources);
            }
            let expired_sessions: Vec<SocketAddr> = state
                .sessions
                .iter()
                .filter(|(_, session)| {
                    session.stop.load(Ordering::Relaxed)
                        || session.activity.age() >= self.udp_timeout
                })
                .map(|(source, _)| *source)
                .collect();
            for source in expired_sessions {
                if let Some(session) = state.sessions.remove(&source) {
                    dead_sessions.push(session);
                }
                state.starting.remove(&source);
                expired_sources.insert(source);
            }
            let mut kept = VecDeque::with_capacity(state.queued.len());
            while let Some(item) = state.queued.pop_front() {
                if item.deadline <= now || expired_sources.contains(&item.from) {
                    state.queued_bytes = state.queued_bytes.saturating_sub(item.bytes.len());
                } else {
                    kept.push_back(item);
                }
            }
            state.queued = kept;
        }
        let mut handles = Vec::with_capacity(dead_sessions.len());
        for session in &dead_sessions {
            session.stop.store(true, Ordering::Relaxed);
            if let Ok(mut slot) = session.worker.lock()
                && let Some(handle) = slot.take()
            {
                handles.push(handle);
            }
        }
        for handle in handles {
            let _ = handle.join();
        }
    }

    fn route_datagram(self: &Arc<Self>, bytes: &mut [u8], from: SocketAddr, reply: Arc<Datagram>) {
        if self.stop.load(Ordering::Relaxed)
            || bytes.len() < wire::UNDERLAY_SALT_LEN + wire::UNDERLAY_TAG_LEN
        {
            return;
        }
        let mut start = None;
        {
            let mut state = self.lock();
            if self.stop.load(Ordering::Relaxed) {
                return;
            }
            let now = Instant::now();
            if state.starting.contains_key(&from) {
                let mut salt = [0u8; wire::UNDERLAY_SALT_LEN];
                salt.copy_from_slice(&bytes[..wire::UNDERLAY_SALT_LEN]);
                #[cfg(test)]
                SALT_COPIES.with(|copies| copies.set(copies.get() + 1));
                enqueue_underlay(
                    &mut state,
                    salt,
                    from,
                    bytes,
                    Arc::clone(&reply),
                    now + self.evict_timeout,
                    false,
                );
                return;
            }
            if let Some(session) = state.sessions.get(&from).cloned() {
                drop(state);
                self.deliver(&session, bytes);
                return;
            }
            let mut salt = [0u8; wire::UNDERLAY_SALT_LEN];
            salt.copy_from_slice(&bytes[..wire::UNDERLAY_SALT_LEN]);
            #[cfg(test)]
            SALT_COPIES.with(|copies| copies.set(copies.get() + 1));
            if let Some(pending) = state.pending.get_mut(&salt)
                && !pending.working
                && let Some(auth) = pending.auth.as_ref()
            {
                let key = auth.key;
                let mut probe = bytes.to_vec();
                if wire::open_underlay(&key, &mut probe).is_none() {
                    return;
                }
                let Some(auth) = pending.auth.take() else {
                    return;
                };
                pending.working = true;
                pending.deadline = now + self.evict_timeout;
                state.starting.insert(from, salt);
                start = Some((auth, salt));
            }
            enqueue_underlay(
                &mut state,
                salt,
                from,
                bytes,
                Arc::clone(&reply),
                now + self.evict_timeout,
                start.is_some(),
            );
        }
        if let Some((auth, salt)) = start {
            self.spawn_session(salt, auth, from, reply);
        }
    }

    fn deliver(&self, session: &UnderlaySession, bytes: &mut [u8]) {
        if self.stop.load(Ordering::Relaxed) || session.stop.load(Ordering::Relaxed) {
            return;
        }
        let Some(payload) = wire::open_underlay(&session.key, bytes) else {
            return;
        };
        self.deliver_payload(session, payload);
    }

    fn deliver_payload(&self, session: &UnderlaySession, payload: &[u8]) {
        if self.stop.load(Ordering::Relaxed)
            || session.stop.load(Ordering::Relaxed)
            || payload.is_empty()
        {
            return;
        }
        if session.socket.send(payload, session.target).is_ok() {
            session.activity.touch();
        }
    }

    fn store_auth(
        self: &Arc<Self>,
        salt: UnderlaySalt,
        key: [u8; wire::UNDERLAY_KEY_LEN],
        destination: Destination,
    ) {
        if self.stop.load(Ordering::Relaxed) {
            return;
        }
        let launch = {
            let mut state = self.lock();
            if self.stop.load(Ordering::Relaxed) {
                return;
            }
            let now = Instant::now();
            if !state.pending.contains_key(&salt)
                && state.pending.len() + state.sessions.len() >= UNDERLAY_MAX_SESSIONS
            {
                return;
            }
            {
                let pending = state
                    .pending
                    .entry(salt)
                    .or_insert_with(|| PendingUnderlay {
                        auth: None,
                        deadline: now + self.evict_timeout,
                        working: false,
                    });
                if pending.working {
                    return;
                }
                if pending.auth.is_none() {
                    pending.auth = Some(StoredUnderlayAuth { key, destination });
                }
            }
            let Some((source, reply)) = state
                .queued
                .iter()
                .find(|item| item.salt == salt)
                .map(|item| (item.from, Arc::clone(&item.sock)))
            else {
                return;
            };
            if state.starting.contains_key(&source) {
                return;
            }
            let Some(pending) = state.pending.get_mut(&salt) else {
                return;
            };
            let Some(auth) = pending.auth.take() else {
                return;
            };
            pending.working = true;
            pending.deadline = now + self.evict_timeout;
            state.starting.insert(source, salt);
            Some((auth, source, reply))
        };
        let Some((auth, source, reply)) = launch else {
            return;
        };
        self.spawn_session(salt, auth, source, reply);
    }

    fn spawn_session(
        self: &Arc<Self>,
        salt: UnderlaySalt,
        auth: StoredUnderlayAuth,
        source: SocketAddr,
        reply: Arc<Datagram>,
    ) {
        {
            let mut state = self.lock();
            if self.stop.load(Ordering::Relaxed) || state.adopting >= UNDERLAY_MAX_ADOPTING {
                drop(state);
                self.abandon(&salt);
                return;
            }
            state.adopting += 1;
        }
        let mut adopters = self
            .adopters
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for index in (0..adopters.len()).rev() {
            if adopters[index].is_finished() {
                let _ = adopters.swap_remove(index).join();
            }
        }
        if self.stop.load(Ordering::Relaxed) {
            drop(adopters);
            let mut state = self.lock();
            state.adopting = state.adopting.saturating_sub(1);
            drop(state);
            self.abandon(&salt);
            return;
        }
        let guard = AdoptGuard(Arc::clone(self));
        let hub = Arc::clone(self);
        let spawned = thread::Builder::new()
            .name("juicity-underlay-adopt".into())
            .spawn(move || {
                let _guard = guard;
                hub.start_session(salt, auth, source, reply);
            });
        if let Ok(handle) = spawned {
            adopters.push(handle);
        } else {
            drop(adopters);
            self.abandon(&salt);
        }
    }

    fn make_session(
        &self,
        auth: StoredUnderlayAuth,
        source: SocketAddr,
        reply: Arc<Datagram>,
    ) -> Option<Arc<UnderlaySession>> {
        if self.stop.load(Ordering::Relaxed) || !self.freedom {
            return None;
        }
        let StoredUnderlayAuth { key, destination } = auth;
        let port = match &destination {
            Destination::Address(address) => address.port(),
            Destination::Name(_, port) => *port,
        };
        if self.disable_udp_443 && port == 443 {
            return None;
        }
        let route_dial = match &self.plan {
            Some(plan) => Some(plan.freedom_dial(&destination, crate::router::Network::Udp)?),
            None => None,
        };
        let dial = route_dial.as_ref().unwrap_or(&self.dial);
        let target = dial.run(|| {
            let target = match destination {
                Destination::Address(address) => Some(address),
                Destination::Name(host, port) => {
                    proxy::direct_destination(&Destination::Name(host, port))
                }
            }?;
            (!proxy::direct_blocked(crate::router::Network::Udp, target)).then_some(target)
        })?;
        if !reserve_socket(&self.sockets) {
            return None;
        }
        let socket = if dial.dialer_proxy().is_some() {
            let Some(datagram) = dial.run(|| proxy::flow_datagram(target)) else {
                self.sockets.fetch_sub(1, Ordering::Relaxed);
                return None;
            };
            if datagram.set_read_timeout(Some(POLL)).is_err() {
                self.sockets.fetch_sub(1, Ordering::Relaxed);
                return None;
            }
            UnderlaySocket::Proxied(datagram)
        } else {
            let Some(socket) = dial.run(|| proxy::flow_udp_socket(target.is_ipv6())) else {
                self.sockets.fetch_sub(1, Ordering::Relaxed);
                return None;
            };
            if socket.set_read_timeout(Some(POLL)).is_err() {
                self.sockets.fetch_sub(1, Ordering::Relaxed);
                return None;
            }
            UnderlaySocket::Direct(socket)
        };
        let activity = Arc::new(Activity::new());
        activity.touch();
        Some(Arc::new(UnderlaySession {
            key,
            target,
            source,
            reply,
            socket,
            activity,
            stop: Arc::new(AtomicBool::new(false)),
            worker: Mutex::new(None),
            sockets: Arc::clone(&self.sockets),
        }))
    }

    fn start_session(
        self: &Arc<Self>,
        salt: UnderlaySalt,
        auth: StoredUnderlayAuth,
        source: SocketAddr,
        reply: Arc<Datagram>,
    ) {
        let Some(session) = self.make_session(auth, source, reply) else {
            self.abandon(&salt);
            return;
        };
        let worker_session = Arc::clone(&session);
        let stop = Arc::clone(&self.stop);
        let udp_timeout = self.udp_timeout;
        if let Ok(handle) = thread::Builder::new()
            .name("juicity-underlay-replies".into())
            .spawn(move || serve_underlay_replies(&worker_session, &stop, udp_timeout))
        {
            if let Ok(mut slot) = session.worker.lock() {
                *slot = Some(handle);
            }
        } else {
            session.stop.store(true, Ordering::Relaxed);
            self.abandon(&salt);
            return;
        }
        {
            let mut state = self.lock();
            if self.stop.load(Ordering::Relaxed) || !state.pending.contains_key(&salt) {
                state.pending.remove(&salt);
                if state.starting.get(&source) == Some(&salt) {
                    state.starting.remove(&source);
                }
                drain_underlay_queue(&mut state, source);
                drop(state);
                stop_underlay_session(&session);
                return;
            }
            if let Some(existing) = state.sessions.get(&source).cloned() {
                state.pending.remove(&salt);
                if state.starting.get(&source) == Some(&salt) {
                    state.starting.remove(&source);
                }
                let queued = drain_underlay_queue(&mut state, source);
                drop(state);
                stop_underlay_session(&session);
                for mut item in queued {
                    self.deliver(&existing, &mut item.bytes);
                }
                return;
            }
            if state.sessions.len() >= UNDERLAY_MAX_SESSIONS {
                state.pending.remove(&salt);
                if state.starting.get(&source) == Some(&salt) {
                    state.starting.remove(&source);
                }
                drain_underlay_queue(&mut state, source);
                drop(state);
                stop_underlay_session(&session);
                return;
            }
            state.sessions.insert(source, Arc::clone(&session));
            state.pending.remove(&salt);
            state.starting.entry(source).or_insert(salt);
        }
        loop {
            let queued = {
                let mut state = self.lock();
                let drained = drain_underlay_queue(&mut state, source);
                if drained.is_empty() {
                    if state.starting.get(&source) == Some(&salt) {
                        state.starting.remove(&source);
                    }
                    break;
                }
                drained
            };
            for mut item in queued {
                self.deliver(&session, &mut item.bytes);
            }
        }
    }
}

fn enqueue_underlay(
    state: &mut UnderlayState,
    salt: UnderlaySalt,
    from: SocketAddr,
    bytes: &[u8],
    sock: Arc<Datagram>,
    deadline: Instant,
    force: bool,
) {
    if force
        || (state.queued.len() < UNDERLAY_MAX_QUEUE
            && state.queued_bytes.saturating_add(bytes.len()) <= UNDERLAY_MAX_QUEUE_BYTES)
    {
        state.queued_bytes += bytes.len();
        state.queued.push_back(QueuedUnderlay {
            salt,
            from,
            bytes: bytes.to_vec(),
            sock,
            deadline,
        });
    }
}

fn drain_underlay_queue(state: &mut UnderlayState, source: SocketAddr) -> Vec<QueuedUnderlay> {
    let mut matched = Vec::new();
    let mut kept = VecDeque::with_capacity(state.queued.len());
    while let Some(item) = state.queued.pop_front() {
        if item.from == source {
            state.queued_bytes = state.queued_bytes.saturating_sub(item.bytes.len());
            matched.push(item);
        } else {
            kept.push_back(item);
        }
    }
    state.queued = kept;
    matched
}

fn serve_underlay_replies(
    session: &UnderlaySession,
    global_stop: &AtomicBool,
    udp_timeout: Duration,
) {
    let mut buf = vec![0u8; UDP_BUFFER];
    let mut sealed =
        Vec::with_capacity(UDP_BUFFER + wire::UNDERLAY_SALT_LEN + wire::UNDERLAY_TAG_LEN);
    let mut salt = [0u8; wire::UNDERLAY_SALT_LEN];
    while !session.stop.load(Ordering::Relaxed)
        && !global_stop.load(Ordering::Relaxed)
        && session.activity.age() < udp_timeout
    {
        match session.socket.recv(&mut buf) {
            Ok(n) => {
                if crate::entropy::fill(&mut salt[2..]).is_none() {
                    break;
                }
                sealed.clear();
                wire::seal_underlay(&session.key, &salt, &buf[..n], &mut sealed);
                if session
                    .reply
                    .send_to(&sealed, session.source)
                    .is_ok_and(|sent| sent == sealed.len())
                {
                    session.activity.touch();
                } else {
                    break;
                }
            }
            Err(error) if is_wait(&error) => {}
            Err(_) => break,
        }
    }
    session.stop.store(true, Ordering::Relaxed);
}

fn read_underlay_auths(
    conn: &mut QuicheConnection,
    state: &mut Inner,
    hub: &Arc<UnderlayHub>,
) -> bool {
    let Some(id) = state.auth_id else {
        return true;
    };
    let mut ended = false;
    loop {
        match conn.stream_recv_buf(id, (&mut state.underlay_auth).limit(UNDERLAY_AUTH_CHUNK)) {
            Ok((n, fin)) => {
                ended = fin;
                if n > 0 && !store_underlay_auths(&mut state.underlay_auth, hub) {
                    state.underlay_auth.clear();
                    let _ = conn.close(false, 0, b"underlay");
                    return false;
                }
                if n == 0 || fin {
                    break;
                }
            }
            Err(quiche::Error::Done) => break,
            Err(_) => {
                state.underlay_auth.clear();
                return true;
            }
        }
    }
    if ended {
        state.underlay_auth.clear();
        state.auth_id = None;
    }
    true
}

fn store_underlay_auths(buffer: &mut Vec<u8>, hub: &Arc<UnderlayHub>) -> bool {
    let mut at = 0usize;
    loop {
        match wire::parse_underlay_auth(&buffer[at..]) {
            Ok((auth, used)) => {
                let destination = destination_of(auth.address, auth.port);
                at += used;
                hub.store_auth(auth.salt, auth.psk, destination);
            }
            Err(wire::FrameError::Short) => {
                let too_large = buffer.len() - at >= MAX_UNDERLAY_AUTH;
                if at > 0 {
                    buffer.drain(..at);
                }
                return !too_large;
            }
            Err(_) => return false,
        }
    }
}

fn authenticate(conn: &mut QuicheConnection, inner: &mut Inner, users: &[User]) -> bool {
    if inner.auth.len() < wire::AUTH_LEN {
        if let Some(id) = inner.auth_id {
            if !read_auth(conn, id, &mut inner.auth) {
                return false;
            }
        } else {
            let ids: Vec<u64> = conn.readable().filter(|id| id % 4 == 2).collect();
            for id in ids {
                inner.auth_id = Some(id);
                if !read_auth(conn, id, &mut inner.auth) {
                    return false;
                }
                if !inner.auth.is_empty() {
                    break;
                }
            }
        }
    }
    if inner.auth.len() >= 2
        && (inner.auth[0] != wire::VERSION || inner.auth[1] != wire::AUTHENTICATE)
    {
        let _ = conn.close(false, 0, b"auth");
        return false;
    }
    if inner.auth.len() < wire::AUTH_LEN {
        if inner
            .auth_id
            .is_some_and(|id| conn.stream_finished(id) && !conn.stream_readable(id))
        {
            let _ = conn.close(false, 0, b"auth");
        }
        return false;
    }
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(&inner.auth[2..18]);
    let user = {
        let mut found = None;
        for candidate in users {
            if proxy::constant_time_eq(&candidate.uuid, &uuid) {
                found = Some(candidate);
            }
        }
        found
    };
    let password: &[u8] = user.map_or(&[][..], |user| user.password.as_bytes());
    let Some(token) = quic::export_token(conn, &uuid, password) else {
        let _ = conn.close(false, 0, b"auth");
        return false;
    };
    if user.is_none() || !proxy::constant_time_eq(&inner.auth[18..50], &token) {
        let _ = conn.close(false, 0, b"auth");
        return false;
    }
    inner.authed = true;
    inner.auth.clear();
    if inner
        .auth_id
        .is_some_and(|id| conn.stream_finished(id) && !conn.stream_readable(id))
    {
        inner.auth_id = None;
    }
    true
}

fn read_auth(conn: &mut QuicheConnection, id: u64, data: &mut Vec<u8>) -> bool {
    while data.len() < wire::AUTH_LEN {
        let room = wire::AUTH_LEN - data.len();
        match conn.stream_recv_buf(id, (&mut *data).limit(room)) {
            Ok((0, _)) | Err(_) => break,
            Ok((_, _)) => {}
        }
    }
    if data.len() >= 2 && (data[0] != wire::VERSION || data[1] != wire::AUTHENTICATE) {
        let _ = conn.close(false, 0, b"auth");
        return false;
    }
    true
}

fn discard_uni(conn: &mut QuicheConnection, inner: &mut Inner, id: u64) {
    while let Ok((n, fin)) = conn.stream_discard(id, usize::MAX) {
        if n == 0 || fin {
            break;
        }
    }
    if inner.auth_id == Some(id) && conn.stream_finished(id) {
        inner.auth_id = None;
    }
}

#[allow(clippy::too_many_arguments)]
fn serve_stream(
    mut stream: QuicStream,
    freedom: bool,
    worker: LiveWorker,
    plan: Option<&Arc<proxy::RoutePlan>>,
    udp_timeout: Duration,
    disable_udp_443: bool,
    udp_sockets: Arc<AtomicUsize>,
) {
    if !freedom {
        stream.close();
        drop(stream);
        return;
    }
    let deadline = Instant::now() + HEADER_TIMEOUT;
    let Some((network, host, port)) = read_header(&mut stream, deadline) else {
        stream.close();
        drop(stream);
        return;
    };
    match network {
        wire::NETWORK_TCP => serve_tcp(stream, host, port, worker, plan),
        wire::NETWORK_UDP => {
            if disable_udp_443 && port == 443 {
                stream.close();
                drop(stream);
                drop(worker);
                return;
            }
            serve_udp_stream(stream, worker, plan, udp_timeout, udp_sockets);
        }
        _ => {
            stream.close();
            drop(stream);
        }
    }
}

fn serve_tcp(
    stream: QuicStream,
    host: String,
    port: u16,
    worker: LiveWorker,
    plan: Option<&Arc<proxy::RoutePlan>>,
) {
    let destination = Destination::Name(host, port);
    let route_dial = if let Some(plan) = plan {
        let Some(dial) = plan.freedom_dial(&destination, crate::router::Network::Tcp) else {
            stream.close();
            drop(stream);
            return;
        };
        Some(dial)
    } else {
        None
    };
    let Some(target) = proxy::direct_destination(&destination)
        .filter(|address| !proxy::direct_blocked(crate::router::Network::Tcp, *address))
    else {
        stream.close();
        drop(stream);
        return;
    };
    crate::tun_route::bind_dial(target.ip());
    let upstream = match &route_dial {
        Some(dial) => dial.run(|| proxy::dial_or_report(&target)),
        None => proxy::dial_or_report(&target),
    };
    let Some(upstream) = upstream else {
        stream.close();
        drop(stream);
        return;
    };
    proxy::relay_quic_stream(
        &upstream,
        stream,
        Some(Box::new(move || {
            drop(worker);
        })),
    );
}

struct CachedUdpTarget {
    ip: IpAddr,
    fixed_port: Option<u16>,
}

struct UdpStreamSockets {
    v4: Option<Arc<UdpSocket>>,
    v6: Option<Arc<UdpSocket>>,
    proxied: HashMap<SocketAddr, proxy::FlowDatagram>,
    budget: Arc<AtomicUsize>,
    replies: Vec<thread::JoinHandle<()>>,
    domains: HashMap<String, CachedUdpTarget>,
}

impl Drop for UdpStreamSockets {
    fn drop(&mut self) {
        let held =
            usize::from(self.v4.is_some()) + usize::from(self.v6.is_some()) + self.proxied.len();
        if held > 0 {
            self.budget.fetch_sub(held, Ordering::Relaxed);
        }
    }
}

impl UdpStreamSockets {
    fn new(budget: Arc<AtomicUsize>) -> Self {
        Self {
            v4: None,
            v6: None,
            proxied: HashMap::new(),
            budget,
            replies: Vec::new(),
            domains: HashMap::new(),
        }
    }

    fn target_for(&mut self, destination: &Destination) -> Option<SocketAddr> {
        let (host, port) = match destination {
            Destination::Address(address) => return Some(*address),
            Destination::Name(host, port) => (host, *port),
        };
        if let Some(cached) = self.domains.get(host) {
            return Some(SocketAddr::new(
                cached.ip,
                cached.fixed_port.unwrap_or(port),
            ));
        }
        let resolved = proxy::direct_destination(destination)?;
        if self.domains.len() < MAX_UDP_DOMAIN_ENTRIES {
            self.domains.insert(
                host.clone(),
                CachedUdpTarget {
                    ip: resolved.ip(),
                    fixed_port: (resolved.port() != port).then_some(resolved.port()),
                },
            );
        }
        Some(resolved)
    }

    fn socket_for(
        &mut self,
        v6: bool,
        writer: &Arc<Mutex<QuicStream>>,
        done: &Arc<AtomicBool>,
        activity: &Arc<Activity>,
    ) -> Option<Arc<UdpSocket>> {
        let slot = if v6 { &mut self.v6 } else { &mut self.v4 };
        if slot.is_none() {
            if !reserve_socket(&self.budget) {
                return None;
            }
            let Some(socket) = proxy::flow_udp_socket(v6) else {
                self.budget.fetch_sub(1, Ordering::Relaxed);
                return None;
            };
            if socket.set_read_timeout(Some(POLL)).is_err() {
                self.budget.fetch_sub(1, Ordering::Relaxed);
                return None;
            }
            let socket = Arc::new(socket);
            let reader = Arc::clone(&socket);
            let writer = Arc::clone(writer);
            let done = Arc::clone(done);
            let activity = Arc::clone(activity);
            match thread::Builder::new()
                .name("juicity-udp-reply".into())
                .spawn(move || serve_udp_stream_replies(&reader, &writer, &done, &activity))
            {
                Ok(handle) => {
                    self.replies.push(handle);
                    *slot = Some(Arc::clone(&socket));
                }
                Err(_) => {
                    self.budget.fetch_sub(1, Ordering::Relaxed);
                }
            }
        }
        slot.clone()
    }

    fn send_proxied(
        &mut self,
        target: SocketAddr,
        dial: &proxy::FlowDial,
        payload: &[u8],
        writer: &Arc<Mutex<QuicStream>>,
        done: &Arc<AtomicBool>,
        activity: &Arc<Activity>,
    ) -> bool {
        if !self.proxied.contains_key(&target) {
            if !reserve_socket(&self.budget) {
                return false;
            }
            let Some(datagram) = dial.run(|| proxy::flow_datagram(target)) else {
                self.budget.fetch_sub(1, Ordering::Relaxed);
                return false;
            };
            if datagram.set_read_timeout(Some(POLL)).is_err() {
                self.budget.fetch_sub(1, Ordering::Relaxed);
                return false;
            }
            let Ok(reader) = datagram.try_clone() else {
                self.budget.fetch_sub(1, Ordering::Relaxed);
                return false;
            };
            let writer = Arc::clone(writer);
            let done = Arc::clone(done);
            let activity = Arc::clone(activity);
            if let Ok(handle) = thread::Builder::new()
                .name("juicity-udp-proxy-reply".into())
                .spawn(move || {
                    serve_udp_proxied_replies(&reader, target, &writer, &done, &activity);
                })
            {
                self.replies.push(handle);
                self.proxied.insert(target, datagram);
            } else {
                self.budget.fetch_sub(1, Ordering::Relaxed);
                return false;
            }
        }
        self.proxied
            .get(&target)
            .is_some_and(|socket| socket.send(payload).is_ok())
    }

    fn finish(&mut self) {
        for handle in self.replies.drain(..) {
            let _ = handle.join();
        }
    }
}

fn serve_udp_proxied_replies(
    sock: &proxy::FlowDatagram,
    target: SocketAddr,
    writer: &Mutex<QuicStream>,
    done: &AtomicBool,
    activity: &Activity,
) {
    let mut buf = vec![0u8; UDP_FRAME_HEADER_MAX + UDP_BUFFER];
    let mut head = Vec::new();
    let address = match target.ip() {
        IpAddr::V4(ip) => wire::Address::V4(ip.octets()),
        IpAddr::V6(ip) => {
            if let Some(v4) = ip.to_ipv4_mapped() {
                wire::Address::V4(v4.octets())
            } else {
                wire::Address::V6(ip.octets())
            }
        }
    };
    while !done.load(Ordering::Relaxed) {
        match sock.recv(&mut buf[UDP_FRAME_HEADER_MAX..]) {
            Ok(n) => {
                if encode_udp_header(address, target.port(), n, &mut head).is_err() {
                    continue;
                }
                let Ok(mut stream) = writer.lock() else {
                    done.store(true, Ordering::Relaxed);
                    break;
                };
                match write_encoded_udp_frame(
                    &mut *stream,
                    &mut buf,
                    UDP_FRAME_HEADER_MAX,
                    n,
                    &head,
                ) {
                    Ok(()) => activity.touch(),
                    Err(UdpWriteError::Frame) => {}
                    Err(UdpWriteError::Io) => {
                        done.store(true, Ordering::Relaxed);
                        break;
                    }
                }
            }
            Err(error) if is_wait(&error) => {}
            Err(_) => {
                done.store(true, Ordering::Relaxed);
                break;
            }
        }
    }
}

fn serve_udp_stream_replies(
    sock: &UdpSocket,
    writer: &Mutex<QuicStream>,
    done: &AtomicBool,
    activity: &Activity,
) {
    let mut buf = vec![0u8; UDP_FRAME_HEADER_MAX + UDP_BUFFER];
    let mut head = Vec::new();
    while !done.load(Ordering::Relaxed) {
        match sock.recv_from(&mut buf[UDP_FRAME_HEADER_MAX..]) {
            Ok((n, from)) => {
                let address = match from.ip() {
                    IpAddr::V4(ip) => wire::Address::V4(ip.octets()),
                    IpAddr::V6(ip) => {
                        if let Some(v4) = ip.to_ipv4_mapped() {
                            wire::Address::V4(v4.octets())
                        } else {
                            wire::Address::V6(ip.octets())
                        }
                    }
                };
                if encode_udp_header(address, from.port(), n, &mut head).is_err() {
                    continue;
                }
                let Ok(mut stream) = writer.lock() else {
                    done.store(true, Ordering::Relaxed);
                    break;
                };
                match write_encoded_udp_frame(
                    &mut *stream,
                    &mut buf,
                    UDP_FRAME_HEADER_MAX,
                    n,
                    &head,
                ) {
                    Ok(()) => activity.touch(),
                    Err(UdpWriteError::Frame) => {}
                    Err(UdpWriteError::Io) => {
                        done.store(true, Ordering::Relaxed);
                        break;
                    }
                }
            }
            Err(error) if is_wait(&error) => {}
            Err(_) => {
                done.store(true, Ordering::Relaxed);
                break;
            }
        }
    }
}

fn serve_udp_stream(
    mut stream: QuicStream,
    worker: LiveWorker,
    plan: Option<&Arc<proxy::RoutePlan>>,
    udp_timeout: Duration,
    udp_sockets: Arc<AtomicUsize>,
) {
    let activity = Arc::new(Activity::new());
    activity.touch();
    let done = Arc::new(AtomicBool::new(false));
    let writer = Arc::new(Mutex::new(stream.clone().with_blocking_send()));
    let mut sockets = UdpStreamSockets::new(udp_sockets);
    let mut frames = UdpFrames::new();
    let mut chunk = [0u8; 4096];
    let mut fresh = 0usize;
    let mut broken = false;
    let mut read_done = false;
    let mut drain_until = None;
    'read: loop {
        if done.load(Ordering::Relaxed) {
            break;
        }
        let parsed = frames.parse(&chunk[..fresh], |frame| {
            handle_udp_frame(frame, &mut sockets, &writer, &done, &activity, plan);
        });
        fresh = 0;
        if parsed.is_err() {
            broken = true;
            break 'read;
        }
        if activity.age() >= udp_timeout {
            break;
        }
        if frames.pending.len() > MAX_FRAME {
            broken = true;
            break;
        }
        if read_done {
            if drain_until.is_some_and(|until| Instant::now() >= until) {
                break;
            }
            thread::sleep(POLL);
            continue;
        }
        match stream.read(&mut chunk) {
            Ok(0) => {
                read_done = true;
                drain_until = Some(Instant::now() + UDP_DRAIN_TIMEOUT);
            }
            Ok(n) => fresh = n,
            Err(error) if is_wait(&error) => {
                if activity.age() >= udp_timeout {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    done.store(true, Ordering::Relaxed);
    sockets.finish();
    if broken {
        stream.close();
    } else if let Ok(writer) = writer.lock() {
        let _ = writer.fin();
    }
    drop(writer);
    drop(stream);
    drop(worker);
}

#[allow(clippy::too_many_arguments)]
fn handle_udp_frame(
    frame: &wire::UdpFrame<'_>,
    sockets: &mut UdpStreamSockets,
    writer: &Arc<Mutex<QuicStream>>,
    done: &Arc<AtomicBool>,
    activity: &Arc<Activity>,
    plan: Option<&Arc<proxy::RoutePlan>>,
) {
    let destination = destination_of(frame.address, frame.port);
    let route_dial = match plan {
        Some(plan) => match plan.freedom_dial(&destination, crate::router::Network::Udp) {
            Some(dial) => Some(dial),
            None => return,
        },
        None => None,
    };
    let target = sockets
        .target_for(&destination)
        .filter(|address| !proxy::direct_blocked(crate::router::Network::Udp, *address));
    let Some(target) = target else {
        return;
    };
    if let Some(dial) = route_dial
        .as_ref()
        .filter(|dial| dial.dialer_proxy().is_some())
    {
        if sockets.send_proxied(target, dial, frame.payload, writer, done, activity) {
            activity.touch();
        }
        return;
    }
    let Some(socket) = sockets.socket_for(target.is_ipv6(), writer, done, activity) else {
        return;
    };
    if socket.send_to(frame.payload, target).is_ok() {
        activity.touch();
    }
}

fn read_header(stream: &mut QuicStream, deadline: Instant) -> Option<(u8, String, u16)> {
    let mut network = [0u8; 1];
    read_exact(stream, &mut network, deadline).ok()?;
    if network[0] != wire::NETWORK_TCP && network[0] != wire::NETWORK_UDP {
        return None;
    }
    let (host, port) = read_stream_address(stream, deadline)?;
    Some((network[0], host, port))
}

fn read_exact(stream: &mut QuicStream, buf: &mut [u8], deadline: Instant) -> std::io::Result<()> {
    let mut at = 0;
    while at < buf.len() {
        if Instant::now() >= deadline {
            return Err(std::io::Error::from(std::io::ErrorKind::TimedOut));
        }
        match stream.read(&mut buf[at..]) {
            Ok(0) => return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof)),
            Ok(n) => {
                if Instant::now() >= deadline {
                    return Err(std::io::Error::from(std::io::ErrorKind::TimedOut));
                }
                at += n;
            }
            Err(error) if is_wait(&error) => {
                if Instant::now() >= deadline {
                    return Err(std::io::Error::from(std::io::ErrorKind::TimedOut));
                }
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn host_string(name: Vec<u8>) -> String {
    match String::from_utf8(name) {
        Ok(text) => text,
        Err(error) => String::from_utf8_lossy(error.as_bytes()).into_owned(),
    }
}

fn read_stream_address(stream: &mut QuicStream, deadline: Instant) -> Option<(String, u16)> {
    let mut kind = [0u8; 1];
    read_exact(stream, &mut kind, deadline).ok()?;
    let host = match kind[0] {
        1 => {
            let mut octets = [0u8; 4];
            read_exact(stream, &mut octets, deadline).ok()?;
            Ipv4Addr::from(octets).to_string()
        }
        3 => {
            let mut len = [0u8; 1];
            read_exact(stream, &mut len, deadline).ok()?;
            if len[0] == 0 {
                return None;
            }
            let mut name = vec![0u8; usize::from(len[0])];
            read_exact(stream, &mut name, deadline).ok()?;
            host_string(name)
        }
        4 => {
            let mut octets = [0u8; 16];
            read_exact(stream, &mut octets, deadline).ok()?;
            Ipv6Addr::from(octets).to_string()
        }
        _ => return None,
    };
    let mut port = [0u8; 2];
    read_exact(stream, &mut port, deadline).ok()?;
    Some((host, u16::from_be_bytes(port)))
}

#[cfg(test)]
mod dialer_percent_cost {
    fn old_decode(value: &str) -> String {
        let bytes = value.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut index = 0;
        while index < bytes.len() {
            if bytes[index] == b'%' && index + 2 < bytes.len() {
                let hex = std::str::from_utf8(&bytes[index + 1..index + 3]).ok();
                if let Some(byte) = hex.and_then(|hex| u8::from_str_radix(hex, 16).ok()) {
                    out.push(byte);
                    index += 3;
                    continue;
                }
            }
            out.push(bytes[index]);
            index += 1;
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    fn before_decode(value: &str) -> String {
        let bytes = value.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut index = 0;
        while index < bytes.len() {
            if bytes[index] == b'%' && index + 2 < bytes.len() {
                let hex = std::str::from_utf8(&bytes[index + 1..index + 3]).ok();
                if let Some(byte) = hex.and_then(|hex| u8::from_str_radix(hex, 16).ok()) {
                    out.push(byte);
                    index += 3;
                    continue;
                }
            }
            out.push(bytes[index]);
            index += 1;
        }
        match String::from_utf8(out) {
            Ok(text) => text,
            Err(error) => String::from_utf8_lossy(error.as_bytes()).into_owned(),
        }
    }

    #[inline(never)]
    fn dialer_fast(value: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total =
                total.wrapping_add(super::dialer_percent_decode(std::hint::black_box(value)).len());
        }
        total
    }

    #[inline(never)]
    fn dialer_before(value: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(before_decode(std::hint::black_box(value)).len());
        }
        total
    }

    #[inline(never)]
    fn dialer_old(value: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(old_decode(std::hint::black_box(value)).len());
        }
        total
    }

    #[test]
    fn the_dialer_percent_decode_costs_one_buffer() {
        let escaped = "user%40host%3A443%2Fpath".repeat(16);
        let fast = dialer_fast(&escaped, 4);
        assert_eq!(fast, dialer_old(&escaped, 4));
        assert_eq!(fast, dialer_before(&escaped, 4));
        for value in ["", "%", "%2", "%2G", "%2f", "a+b", "%E2%82%AC", "%FF", "é"] {
            assert_eq!(
                super::dialer_percent_decode(value),
                old_decode(value),
                "{value:?}"
            );
        }
        let alphabet = ['%', '2', 'f', 'F', 'G', '+', 'a'];
        let mut buf = String::new();
        for len in 0..=4usize {
            let count = alphabet.len().pow(u32::try_from(len).expect("fits"));
            for code in 0..count {
                let mut rest = code;
                buf.clear();
                for _ in 0..len {
                    buf.push(alphabet[rest % alphabet.len()]);
                    rest /= alphabet.len();
                }
                assert_eq!(
                    super::dialer_percent_decode(&buf),
                    old_decode(&buf),
                    "{buf:?}"
                );
            }
        }
        let (decoded, counts) =
            ferrox_core::alloc_count::measure(|| super::dialer_percent_decode(&escaped));
        assert_eq!(decoded, old_decode(&escaped));
        assert_eq!(
            counts.allocs, 1,
            "one buffer moves into the string: {counts:?}"
        );
        assert_eq!(
            decoded.capacity(),
            escaped.len(),
            "the input-sized buffer is kept"
        );
        let (_, old_counts) = ferrox_core::alloc_count::measure(|| old_decode(&escaped));
        assert_eq!(
            old_counts.allocs, 2,
            "the old lossy copy allocated twice: {old_counts:?}"
        );
    }
}

#[cfg(test)]
mod host_cost {
    use super::host_string;

    const HOST: &str = "a-long-quic-destination-hostname-for-a-juicity-stream.example.com";

    #[allow(clippy::needless_pass_by_value)]
    fn old_host(host: Vec<u8>) -> String {
        String::from_utf8_lossy(&host).into_owned()
    }

    #[inline(never)]
    fn host_fast(rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let host = std::hint::black_box(HOST.as_bytes().to_vec());
            total = total.wrapping_add(host_string(host).len());
        }
        total
    }

    #[inline(never)]
    fn host_old(rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let host = std::hint::black_box(HOST.as_bytes().to_vec());
            total = total.wrapping_add(old_host(host).len());
        }
        total
    }

    #[test]
    fn the_stream_host_costs_one_buffer() {
        assert_eq!(host_fast(4), host_old(4));
        let want = old_host(HOST.as_bytes().to_vec());
        let (host, counts) =
            ferrox_core::alloc_count::measure(|| host_string(HOST.as_bytes().to_vec()));
        assert_eq!(host, want);
        assert_eq!(
            counts.allocs, 1,
            "only the caller's buffer is allocated; it moves into the host string: {counts:?}"
        );
        assert_eq!(
            host.capacity(),
            HOST.len(),
            "the input-sized buffer is kept"
        );
        let (_, old_counts) =
            ferrox_core::alloc_count::measure(|| old_host(HOST.as_bytes().to_vec()));
        assert_eq!(
            old_counts.allocs, 2,
            "the old lossy copy allocated twice: {old_counts:?}"
        );
        for value in [
            b"".as_slice(),
            b"host.example",
            b"\xFF",
            b"h\xE2\x82\xAC",
            b"broken\xE2\x82",
        ] {
            let value = value.to_vec();
            assert_eq!(host_string(value.clone()), old_host(value));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn free_udp_port() -> u16 {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("binds");
        socket.local_addr().expect("address").port()
    }

    fn pem_lines(pem: &str) -> String {
        pem.lines()
            .map(|line| format!("\"{line}\""))
            .collect::<Vec<_>>()
            .join(",")
    }

    fn quic_identity(name: &str) -> ferrox_core::tls::TlsServerConfig {
        let minted = rcgen::generate_simple_self_signed(vec![name.to_owned()]).expect("mints");
        let roots = crate::quic::parse_ca_pem(minted.cert.pem().as_bytes());
        assert_ne!(roots, Vec::<Vec<u8>>::new());
        ferrox_core::tls::TlsServerConfig {
            certs: vec![ferrox_core::tls::CertEntry {
                cert_chain: roots,
                key_der: minted.signing_key.serialize_der(),
                key_kind: ferrox_core::tls::ServerKeyKind::Pkcs8,
                reload: None,
                ocsp: None,
            }],
            alpn: Vec::new(),
            min_version: None,
            max_version: None,
            cipher_suites: Vec::new(),
            curves: Vec::new(),
            send_tickets: true,
            reject_unknown_sni: false,
            server_config_cache: std::sync::Arc::default(),
            issuer: None,
            ech_server_keys: None,
            master_key_log: None,
            kernel_tx: false,
            kernel_rx: false,
        }
    }

    fn pass_flight(from: &mut QuicheConnection, to: &mut QuicheConnection) {
        let mut out = [0u8; 2048];
        while let Ok((written, info)) = from.send(&mut out) {
            let _ = to.recv(
                &mut out[..written],
                quiche::RecvInfo {
                    from: info.from,
                    to: info.to,
                },
            );
        }
    }

    fn handshaken_pair(
        identity: &ferrox_core::tls::TlsServerConfig,
    ) -> (QuicheConnection, QuicheConnection) {
        let client_addr: SocketAddr = "127.0.0.1:40001".parse().expect("address");
        let server_addr: SocketAddr = "127.0.0.1:40002".parse().expect("address");
        let mut server_config = crate::quic::serve_config(identity).expect("serves");
        let mut client_config = crate::quic::quiche_config_insecure(None).expect("trusts");
        let mut server_cid = [0u8; SCID_LEN];
        crate::entropy::fill(&mut server_cid).expect("entropy");
        let server_cid = quiche::ConnectionId::from_ref(&server_cid);
        let mut server = quiche::accept_with_buf_factory::<crate::quic::BytesBufFactory>(
            &server_cid,
            None,
            server_addr,
            client_addr,
            &mut server_config,
        )
        .expect("accepts");
        let mut client_cid = [0u8; SCID_LEN];
        crate::entropy::fill(&mut client_cid).expect("entropy");
        let client_cid = quiche::ConnectionId::from_ref(&client_cid);
        let mut client = quiche::connect_with_buffer_factory::<crate::quic::BytesBufFactory>(
            Some("juicity.test"),
            &client_cid,
            client_addr,
            server_addr,
            &mut client_config,
        )
        .expect("connects");
        for _ in 0..64 {
            pass_flight(&mut client, &mut server);
            pass_flight(&mut server, &mut client);
            if client.is_established() && server.is_established() {
                break;
            }
        }
        assert!(
            client.is_established() && server.is_established(),
            "the test pair handshakes"
        );
        (client, server)
    }

    fn test_server(sock: Arc<Datagram>, local: SocketAddr, template: quiche::Config) -> Server {
        let stop = Arc::new(AtomicBool::new(false));
        Server {
            sock,
            local,
            users: Vec::new(),
            template,
            freedom: false,
            auth_timeout: Duration::from_secs(10),
            udp_timeout: Duration::from_secs(60),
            keep_alive: None,
            disable_udp_443: false,
            meter: crate::stats::Meter::default(),
            stop: Arc::clone(&stop),
            live: Arc::new(AtomicUsize::new(0)),
            conns: HashMap::new(),
            next: None,
            sessions: 0,
            udp_sockets: Arc::new(AtomicUsize::new(0)),
            plan: None,
            underlay: Arc::new(UnderlayHub::new(
                Arc::clone(&stop),
                Arc::new(AtomicUsize::new(0)),
                Duration::from_secs(10),
                Duration::from_secs(60),
                false,
                false,
                None,
                proxy::FlowDial::native(None, None),
            )),
            dial: proxy::FlowDial::native(None, None),
            groups: Vec::new(),
            group_ids: HashMap::new(),
            dead: HashSet::new(),
            seen: HashSet::new(),
        }
    }

    #[test]
    fn a_turn_leaves_the_closed_stream_sweep_to_the_tick() {
        let identity = quic_identity("juicity.test");
        let (mut client, mut server_conn) = handshaken_pair(&identity);
        client
            .stream_send(2, b"x", true)
            .expect("opens a unidirectional stream");
        pass_flight(&mut client, &mut server_conn);
        let mut room = [0u8; 16];
        let _ = server_conn.stream_recv(2, &mut room);
        let _ = server_conn.stream_shutdown(2, quiche::Shutdown::Read, 0);
        assert!(
            server_conn.stream_closed(2),
            "the peer finished its unidirectional stream"
        );
        let mut seen = HashSet::new();
        seen.insert(2);
        let session = Arc::new(Session {
            conn: Arc::new(Mutex::new(server_conn)),
            registry: Arc::new(quic::StreamRegistry::new()),
            born: Instant::now(),
            auth_from: Mutex::new(None),
            last_ping: Mutex::new(Instant::now()),
            inner: Mutex::new(Inner {
                authed: true,
                auth: Vec::new(),
                auth_id: None,
                underlay_auth: Vec::new(),
                seen,
                readable: Vec::new(),
            }),
        });
        let sock = Arc::new(Datagram::plain(
            UdpSocket::bind("127.0.0.1:0").expect("binds"),
        ));
        let local = sock.local_addr().expect("address");
        let template = crate::quic::serve_config(&identity).expect("template");
        let mut server = test_server(Arc::clone(&sock), local, template);
        server
            .conns
            .insert(vec![7u8; SCID_LEN], Arc::clone(&session));
        server.turn(&session);
        assert!(
            session.inner.lock().expect("inner").seen.contains(&2),
            "a turn leaves the closed stream cleanup to the tick"
        );
        server.tick();
        assert!(
            !session.inner.lock().expect("inner").seen.contains(&2),
            "the periodic tick sweeps the closed stream"
        );
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn a_run_for_one_short_header_dcid_looks_up_its_session_once() {
        let identity = quic_identity("juicity.test");
        let sock = Arc::new(Datagram::plain(
            UdpSocket::bind("127.0.0.1:0").expect("binds"),
        ));
        let local = sock.local_addr().expect("address");
        let mut template = crate::quic::serve_config(&identity).expect("template");
        let dcid = [0x33u8; SCID_LEN];
        let cid = quiche::ConnectionId::from_ref(&dcid);
        let conn = quiche::accept_with_buf_factory::<crate::quic::BytesBufFactory>(
            &cid,
            None,
            local,
            "127.0.0.1:40001".parse().expect("peer"),
            &mut template,
        )
        .expect("accepts");
        let session = Arc::new(Session {
            conn: Arc::new(Mutex::new(conn)),
            registry: Arc::new(quic::StreamRegistry::new()),
            born: Instant::now(),
            auth_from: Mutex::new(None),
            last_ping: Mutex::new(Instant::now()),
            inner: Mutex::new(Inner {
                authed: true,
                auth: Vec::new(),
                auth_id: None,
                underlay_auth: Vec::new(),
                seen: HashSet::new(),
                readable: Vec::new(),
            }),
        });
        let mut server = test_server(Arc::clone(&sock), local, template);
        server.conns.insert(dcid.to_vec(), session);
        let sender = UdpSocket::bind("127.0.0.1:0").expect("sender binds");
        let mut packet = vec![0x40u8];
        packet.extend_from_slice(&dcid);
        packet.push(0);
        for _ in 0..4 {
            sender.send_to(&packet, local).expect("sends");
        }
        let mut batch = quic::Batch::new();
        assert_eq!(quic::recv_batch(&sock, &mut batch), quic::Drain::Read);
        assert_eq!(
            batch.len(),
            4,
            "the four short-header packets arrive together"
        );
        SHORT_LOOKUPS.with(|lookups| lookups.set(0));
        server.route_batch(&mut batch);
        assert_eq!(
            SHORT_LOOKUPS.with(std::cell::Cell::get),
            1,
            "one run of packets for one DCID costs one session lookup"
        );
    }

    struct ProbeWriter {
        bytes: Vec<u8>,
        slices: Vec<(usize, usize)>,
    }

    impl std::io::Write for ProbeWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.write_vectored(&[std::io::IoSlice::new(buf)])
        }

        fn write_vectored(&mut self, bufs: &[std::io::IoSlice<'_>]) -> std::io::Result<usize> {
            let mut total = 0;
            for buf in bufs {
                if buf.is_empty() {
                    continue;
                }
                self.slices.push((buf.as_ptr() as usize, buf.len()));
                self.bytes.extend_from_slice(buf);
                total += buf.len();
            }
            Ok(total)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn check_udp_frame_write(
        buf: &mut Vec<u8>,
        payload_at: usize,
        payload: &[u8],
        address: wire::Address<'_>,
        port: u16,
        head: &mut Vec<u8>,
    ) {
        let buf_base = buf.as_ptr() as usize;
        let buf_len = buf.len();
        let buf_capacity = buf.capacity();
        let payload_ptr = buf[payload_at..].as_ptr() as usize;
        let mut reference = Vec::new();
        wire::encode_udp_frame_at(address, port, payload, &mut reference).unwrap();
        let header_len = reference.len() - payload.len();
        let mut writer = ProbeWriter {
            bytes: Vec::new(),
            slices: Vec::new(),
        };
        write_udp_frame(
            &mut writer,
            buf.as_mut_slice(),
            payload_at,
            address,
            port,
            payload.len(),
            head,
        )
        .unwrap();
        assert_eq!(writer.bytes, reference, "the wire bytes are identical");
        assert_eq!(
            writer.slices.len(),
            1,
            "the header and payload leave in one contiguous write"
        );
        let (start, len) = writer.slices[0];
        assert_eq!(start, payload_ptr - header_len);
        assert!(
            start >= buf_base && start + len == payload_ptr + payload.len(),
            "the written frame starts before the payload inside the caller's buffer"
        );
        assert_eq!(len, reference.len());
        let head_ptr = head.as_ptr();
        let head_capacity = head.capacity();
        assert_eq!(head.len(), header_len);
        if !payload.is_empty() {
            assert!(
                head.capacity() < payload.len(),
                "the reused header buffer holds only the header"
            );
        }
        assert_eq!(
            buf.as_ptr() as usize,
            buf_base,
            "the frame buffer does not move"
        );
        assert_eq!(
            buf.capacity(),
            buf_capacity,
            "the frame buffer keeps its capacity"
        );
        assert_eq!(buf.len(), buf_len);
        assert_eq!(
            &buf[payload_at..payload_at + payload.len()],
            payload,
            "the received payload stays where it is"
        );
        for _ in 0..2 {
            writer.bytes.clear();
            writer.slices.clear();
            write_udp_frame(
                &mut writer,
                buf.as_mut_slice(),
                payload_at,
                address,
                port,
                payload.len(),
                head,
            )
            .unwrap();
            assert_eq!(writer.bytes, reference, "the wire bytes are identical");
            assert_eq!(writer.slices, vec![(start, len)]);
            assert_eq!(head.as_ptr(), head_ptr, "the header buffer does not move");
            assert_eq!(
                head.capacity(),
                head_capacity,
                "the reused header buffer keeps its capacity"
            );
            assert_eq!(head.len(), header_len);
            assert_eq!(&buf[payload_at..payload_at + payload.len()], payload);
        }
    }

    #[test]
    fn a_udp_frame_writes_header_and_payload_by_pointer() {
        let long_name = vec![b'a'; wire::MAX_ADDRESS];
        let addresses = [
            (wire::Address::V4([127, 0, 0, 1]), 53u16),
            (
                wire::Address::V6([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
                443,
            ),
            (wire::Address::Name(b"example.com"), 8443),
            (wire::Address::Name(&long_name), 9),
        ];
        let mut payload = vec![0u8; 1200];
        for (index, byte) in payload.iter_mut().enumerate() {
            *byte = (index % 251) as u8;
        }
        let payload_at = UDP_FRAME_HEADER_MAX;
        let mut buf = vec![0u8; payload_at + payload.len()];
        buf[payload_at..].copy_from_slice(&payload);
        let mut head = Vec::new();
        for (address, port) in addresses {
            check_udp_frame_write(&mut buf, payload_at, &payload, address, port, &mut head);
        }
        check_udp_frame_write(
            &mut buf,
            payload_at,
            &[],
            wire::Address::V4([127, 0, 0, 1]),
            53,
            &mut head,
        );
        let mut sink = ProbeWriter {
            bytes: Vec::new(),
            slices: Vec::new(),
        };
        assert!(matches!(
            write_udp_frame(
                &mut sink,
                &mut buf,
                payload_at,
                wire::Address::V4([127, 0, 0, 1]),
                53,
                usize::from(u16::MAX) + 1,
                &mut head,
            ),
            Err(UdpWriteError::Frame)
        ));
        assert!(sink.slices.is_empty(), "a refused frame writes nothing");
        assert!(matches!(
            write_udp_frame(
                &mut sink,
                &mut buf,
                payload_at,
                wire::Address::Name(b""),
                53,
                payload.len(),
                &mut head,
            ),
            Err(UdpWriteError::Frame)
        ));
        assert!(sink.slices.is_empty(), "a refused frame writes nothing");
        let overlong = vec![b'b'; wire::MAX_ADDRESS + 1];
        assert!(matches!(
            write_udp_frame(
                &mut sink,
                &mut buf,
                payload_at,
                wire::Address::Name(&overlong),
                53,
                payload.len(),
                &mut head,
            ),
            Err(UdpWriteError::Frame)
        ));
        assert!(sink.slices.is_empty(), "a refused frame writes nothing");
        let mut tight = vec![0xA5u8; UDP_FRAME_HEADER_MAX - 1];
        let tight_at = tight.len();
        let tight_before = tight.clone();
        assert!(matches!(
            write_udp_frame(
                &mut sink,
                &mut tight,
                tight_at,
                wire::Address::Name(&long_name),
                9,
                0,
                &mut head,
            ),
            Err(UdpWriteError::Frame)
        ));
        assert!(sink.slices.is_empty(), "a refused frame writes nothing");
        assert_eq!(
            tight, tight_before,
            "a frame without header room is untouched"
        );
        assert_eq!(&buf[payload_at..], &payload[..]);
    }

    #[test]
    fn a_udp_frame_fits_the_maximum_header_and_payload_exactly() {
        let long_name = vec![b'a'; wire::MAX_ADDRESS];
        let payload = vec![0x5Au8; usize::from(u16::MAX)];
        let payload_at = UDP_FRAME_HEADER_MAX;
        let mut buf = vec![0u8; payload_at + payload.len()];
        buf[payload_at..].copy_from_slice(&payload);
        let mut head = Vec::new();
        check_udp_frame_write(
            &mut buf,
            payload_at,
            &payload,
            wire::Address::Name(&long_name),
            9,
            &mut head,
        );
        let mut sink = ProbeWriter {
            bytes: Vec::new(),
            slices: Vec::new(),
        };
        assert!(matches!(
            write_udp_frame(
                &mut sink,
                &mut buf,
                payload_at,
                wire::Address::Name(&long_name),
                9,
                payload.len() + 1,
                &mut head,
            ),
            Err(UdpWriteError::Frame)
        ));
        assert!(sink.slices.is_empty(), "a refused frame writes nothing");
    }

    #[test]
    fn a_narrow_socks_header_stages_only_when_the_frame_does_not_fit() {
        let long_name = vec![b'a'; wire::MAX_ADDRESS];
        let mut head = Vec::new();
        encode_udp_header(wire::Address::Name(&long_name), 9, 4, &mut head).unwrap();
        let payload = [1u8, 2, 3, 4];
        let mut buf = vec![0xA5u8; 12];
        buf[8..].copy_from_slice(&payload);
        let before = buf.clone();
        let mut reference = Vec::new();
        wire::encode_udp_frame_at(wire::Address::Name(&long_name), 9, &payload, &mut reference)
            .unwrap();
        let mut writer = ProbeWriter {
            bytes: Vec::new(),
            slices: Vec::new(),
        };
        let mut copy = Vec::new();
        write_udp_frame_or_copy(&mut writer, &mut buf, 8, payload.len(), &head, &mut copy).unwrap();
        assert_eq!(writer.bytes, reference, "the staged bytes are identical");
        assert_eq!(writer.slices.len(), 1);
        let copy_base = copy.as_ptr() as usize;
        let copy_capacity = copy.capacity();
        let buf_base = buf.as_ptr() as usize;
        assert!(
            copy_base < buf_base || copy_base >= buf_base + buf.len(),
            "the staged frame lives outside the receive buffer"
        );
        assert_eq!(writer.slices[0], (copy_base, reference.len()));
        assert_eq!(buf[..8], before[..8], "staging leaves the prefix untouched");
        assert_eq!(&buf[8..], payload);
        for _ in 0..2 {
            writer.bytes.clear();
            writer.slices.clear();
            write_udp_frame_or_copy(&mut writer, &mut buf, 8, payload.len(), &head, &mut copy)
                .unwrap();
            assert_eq!(writer.bytes, reference);
            assert_eq!(copy.as_ptr() as usize, copy_base);
            assert_eq!(copy.capacity(), copy_capacity);
            assert_eq!(buf[..8], before[..8]);
            assert_eq!(&buf[8..], payload);
        }

        let mut fits = vec![0x5Au8; 32];
        fits[30..].copy_from_slice(b"hi");
        let fits_base = fits.as_ptr() as usize;
        let mut head = Vec::new();
        encode_udp_header(wire::Address::V4([127, 0, 0, 1]), 53, 2, &mut head).unwrap();
        let mut reference = Vec::new();
        wire::encode_udp_frame_at(wire::Address::V4([127, 0, 0, 1]), 53, b"hi", &mut reference)
            .unwrap();
        writer.bytes.clear();
        writer.slices.clear();
        let mut copy = Vec::new();
        write_udp_frame_or_copy(&mut writer, &mut fits, 30, 2, &head, &mut copy).unwrap();
        assert_eq!(writer.bytes, reference);
        assert_eq!(
            writer.slices,
            vec![(fits_base + 30 - head.len(), reference.len())],
            "a fitting header writes inside the receive buffer"
        );
        assert!(copy.capacity() == 0, "the common case stages nothing");
        assert_eq!(&fits[30..], b"hi");
    }

    #[test]
    fn complete_udp_frames_stay_in_the_read_buffer_without_copying() {
        let mut encoded = Vec::new();
        wire::encode_udp_frame("192.0.2.7", 53, b"first", &mut encoded).unwrap();
        wire::encode_udp_frame("example.com", 443, b"second", &mut encoded).unwrap();
        let fresh = encoded;
        let fresh_base = fresh.as_ptr() as usize;
        let fresh_end = fresh_base + fresh.len();
        let fresh_capacity = fresh.capacity();
        let mut frames = UdpFrames::new();
        let mut seen = Vec::new();
        frames
            .parse(&fresh, |frame| {
                let start = frame.payload.as_ptr() as usize;
                assert!(
                    start >= fresh_base && start + frame.payload.len() <= fresh_end,
                    "the payload slice lies inside the read buffer"
                );
                seen.push((frame.port, frame.payload.to_vec()));
            })
            .unwrap();
        assert_eq!(
            seen,
            vec![(53, b"first".to_vec()), (443, b"second".to_vec())]
        );
        assert_eq!(fresh.as_ptr() as usize, fresh_base);
        assert_eq!(fresh.capacity(), fresh_capacity);
        assert_eq!(frames.pending, [] as [u8; 0]);
        assert_eq!(
            frames.pending.capacity(),
            0,
            "complete frames spill nothing into pending"
        );
        let mut split = Vec::new();
        let mut second = Vec::new();
        wire::encode_udp_frame("198.51.100.9", 53, b"third", &mut split).unwrap();
        wire::encode_udp_frame("example.com", 443, b"fourth", &mut second).unwrap();
        let cut = second.len() / 2;
        split.extend_from_slice(&second[..cut]);
        let split_base = split.as_ptr() as usize;
        let split_end = split_base + split.len();
        let mut mixed = Vec::new();
        frames
            .parse(&split, |frame| {
                let start = frame.payload.as_ptr() as usize;
                assert!(
                    start >= split_base && start + frame.payload.len() <= split_end,
                    "a complete frame before a partial tail stays in the read buffer"
                );
                mixed.push(frame.payload.to_vec());
            })
            .unwrap();
        assert_eq!(mixed, vec![b"third".to_vec()]);
        assert_eq!(
            frames.pending,
            second[..cut],
            "only the partial tail is kept"
        );
        frames
            .parse(&second[cut..], |frame| mixed.push(frame.payload.to_vec()))
            .unwrap();
        assert_eq!(mixed, vec![b"third".to_vec(), b"fourth".to_vec()]);
        assert_eq!(frames.pending, [] as [u8; 0]);
    }

    #[test]
    fn a_split_udp_frame_assembles_once_and_reuses_pending() {
        let mut encoded = Vec::new();
        wire::encode_udp_frame_at(
            wire::Address::V4([127, 0, 0, 1]),
            53,
            b"split-payload",
            &mut encoded,
        )
        .unwrap();
        let split = encoded.len() - 5;
        let mut frames = UdpFrames::new();
        let mut seen = Vec::new();
        for _ in 0..2 {
            frames
                .parse(&encoded[..split], |_| {
                    panic!("an incomplete frame delivers nothing")
                })
                .unwrap();
            frames
                .parse(&encoded[split..], |frame| seen.push(frame.payload.to_vec()))
                .unwrap();
            assert_eq!(frames.pending, [] as [u8; 0]);
        }
        assert_eq!(
            seen,
            vec![b"split-payload".to_vec(), b"split-payload".to_vec()]
        );
        let capacity = frames.pending.capacity();
        let ptr = frames.pending.as_ptr();
        frames.parse(&encoded[..split], |_| {}).unwrap();
        assert_eq!(frames.pending.capacity(), capacity);
        assert_eq!(frames.pending.as_ptr(), ptr);
        frames.parse(&encoded[split..], |_| {}).unwrap();
        assert_eq!(frames.pending.capacity(), capacity);
        assert_eq!(frames.pending.as_ptr(), ptr);
        assert_eq!(
            frames.parse(&[9, 0], |_| {}),
            Err(wire::FrameError::BadAddress(9))
        );
    }

    #[test]
    fn a_juicity_outbound_reads_the_reference_spellings() {
        let root = crate::json::parse(
            r#"{"outbounds":[{"protocol":"juicity","settings":{"servers":[{"address":"juicity.test","server_port":443,"uuid":"00112233-4455-6677-8899-aabbccddeeff","password":"secret","congestion_control":"new_reno","heartbeat":20,"underlay":true,"pinned_certchain_sha256":"y6a_I2P07FuA8XjUdFWfxZFoPSVK4V63XiVdRX2LseA="}]},"streamSettings":{"security":"tls","tlsSettings":{"allowInsecure":true}}}]}"#,
        )
        .expect("parses");
        let out = outbound(&root)
            .expect("the outbound is read")
            .expect("a juicity outbound");
        assert_eq!(
            (out.address.as_str(), out.port, out.host.as_str()),
            ("juicity.test", 443, "juicity.test")
        );
        assert_eq!(out.cc.as_deref(), Some("reno"));
        assert_eq!(out.heartbeat, Duration::from_secs(20));
        assert!(out.zero_rtt, "reference 0-RTT is on unless disabled");
        assert!(out.underlay);
        assert_eq!(
            out.chain_pin,
            wire::decode_chain_pin("y6a_I2P07FuA8XjUdFWfxZFoPSVK4V63XiVdRX2LseA=")
        );
    }

    #[test]
    fn a_juicity_outbound_reads_native_fwmark_spellings() {
        let parse_mark = |value: &str| {
            let root = crate::json::parse(&format!(
                r#"{{"outbounds":[{{"protocol":"juicity","settings":{{"address":"juicity.test","port":443,"uuid":"00112233445566778899aabbccddeeff","password":"secret","fwmark":{value}}},"streamSettings":{{"security":"tls","tlsSettings":{{"allowInsecure":true}}}}}}]}}"#
            ))
            .expect("parses");
            outbound(&root).map(|out| out.expect("a juicity outbound").fwmark)
        };
        assert_eq!(parse_mark("100").expect("reads"), Some(100));
        assert_eq!(parse_mark(r#""0x64""#).expect("reads"), Some(100));
        assert_eq!(parse_mark(r#""0144""#).expect("reads"), Some(100));
        assert!(parse_mark(r#""not-a-mark""#).is_err());
        assert!(parse_mark("4294967296").is_err());
    }

    #[test]
    fn juicity_native_server_dial_settings_are_read() {
        let inbound =
            crate::json::parse(r#"{"settings":{"send_through":"127.0.0.2","fwmark":"0x20"}}"#)
                .expect("parses");
        let settings = inbound.get("settings");
        assert_eq!(
            parse_native_source(settings.and_then(|node| node.get("send_through"))).expect("reads"),
            Some(proxy::SendThrough::Address(
                "127.0.0.2".parse::<IpAddr>().expect("address")
            ))
        );
        assert_eq!(
            parse_native_source(Some(&Json::Str("fe80::1%1".into()))).expect("reads"),
            Some(proxy::SendThrough::Scoped {
                ip: "fe80::1".parse::<IpAddr>().expect("address"),
                scope: 1,
            })
        );
        assert_eq!(
            parse_fwmark(settings.and_then(|node| node.get("fwmark"))).expect("reads"),
            Some(32)
        );
        assert!(parse_native_source(Some(&Json::Str("not-an-ip".into()))).is_err());
        assert!(parse_fwmark(Some(&Json::Str("not-a-mark".into()))).is_err());
    }

    #[test]
    fn native_server_config_becomes_a_juicity_inbound_and_freedom() {
        let mut root = crate::json::parse(
            r#"{"listen":":443","users":{"00112233-4455-6677-8899-aabbccddeeff":"secret"},"certificate":"/cert.pem","private_key":"/key.pem","congestion_control":"new_reno","fwmark":"0x20","send_through":"127.0.0.2","disable_outbound_udp443":true,"initial_rtt":100,"keep_alive_interval":3,"underlay_evict_timeout":200,"enable_0rtt":false}"#,
        )
        .expect("parses");
        assert!(normalize_native(&mut root).expect("normalizes"));
        let inbound = root
            .get("inbounds")
            .and_then(Json::as_arr)
            .and_then(|list| list.first())
            .expect("an inbound");
        assert_eq!(
            inbound.get("protocol").and_then(Json::as_str),
            Some("juicity")
        );
        assert_eq!(inbound.get("listen").and_then(Json::as_str), Some("::"));
        assert_eq!(inbound.get("port").and_then(Json::as_port), Some(443));
        let settings = inbound.get("settings").expect("settings");
        assert_eq!(
            settings
                .get("users")
                .and_then(|users| users.get("00112233-4455-6677-8899-aabbccddeeff"))
                .and_then(Json::as_str),
            Some("secret")
        );
        assert_eq!(
            settings.get("send_through").and_then(Json::as_str),
            Some("127.0.0.2")
        );
        assert_eq!(settings.get("fwmark").and_then(Json::as_str), Some("0x20"));
        assert_eq!(
            settings
                .get("disable_outbound_udp443")
                .and_then(Json::as_bool),
            Some(true)
        );
        assert_eq!(
            settings.get("initial_rtt").and_then(Json::as_u32),
            Some(100)
        );
        assert_eq!(
            settings.get("keep_alive_interval").and_then(Json::as_u32),
            Some(3)
        );
        assert_eq!(
            settings
                .get("underlay_evict_timeout")
                .and_then(Json::as_u32),
            Some(200)
        );
        assert_eq!(
            settings.get("enable_0rtt").and_then(Json::as_bool),
            Some(false)
        );
        let tls = inbound
            .get("streamSettings")
            .and_then(|stream| stream.get("tlsSettings"))
            .expect("tls settings");
        let cert = tls
            .get("certificates")
            .and_then(Json::as_arr)
            .and_then(|list| list.first())
            .expect("a certificate");
        assert_eq!(
            cert.get("certificateFile").and_then(Json::as_str),
            Some("/cert.pem")
        );
        assert_eq!(cert.get("keyFile").and_then(Json::as_str), Some("/key.pem"));
        let outbound = root
            .get("outbounds")
            .and_then(Json::as_arr)
            .and_then(|list| list.first())
            .expect("an outbound");
        assert_eq!(
            outbound.get("protocol").and_then(Json::as_str),
            Some("freedom")
        );
    }

    #[test]
    fn native_client_config_becomes_mixed_forward_and_juicity_outbound() {
        let mut root = crate::json::parse(
            r#"{"server":"example.com:443","uuid":"00112233-4455-6677-8899-aabbccddeeff","password":"secret","sni":"sni.test","allow_insecure":true,"pinned_certchain_sha256":"y6a_I2P07FuA8XjUdFWfxZFoPSVK4V63XiVdRX2LseA=","listen":"user:p%40ss@:1080","forward":{"127.0.0.1:8080/tcp":"example.com:80","0.0.0.0:5353/udp":"192.0.2.53:53"},"initial_rtt":100,"keep_alive_interval":3,"enable_0rtt":false,"fwmark":"0x64","congestion_control":"cubic","protect_path":"/tmp/protect"}"#,
        )
        .expect("parses");
        assert!(normalize_native(&mut root).expect("normalizes"));
        let inbounds = root
            .get("inbounds")
            .and_then(Json::as_arr)
            .expect("inbounds");
        assert_eq!(inbounds.len(), 3);
        assert_eq!(
            inbounds[0].get("protocol").and_then(Json::as_str),
            Some("mixed")
        );
        let mixed = inbounds[0].get("settings").expect("mixed settings");
        assert_eq!(mixed.get("auth").and_then(Json::as_str), Some("password"));
        let account = mixed
            .get("accounts")
            .and_then(Json::as_arr)
            .and_then(|list| list.first())
            .expect("an account");
        assert_eq!(account.get("user").and_then(Json::as_str), Some("user"));
        assert_eq!(account.get("pass").and_then(Json::as_str), Some("p@ss"));
        assert_eq!(
            inbounds[1].get("protocol").and_then(Json::as_str),
            Some("dokodemo-door")
        );
        let tcp = inbounds[1].get("settings").expect("tcp forward settings");
        assert_eq!(
            tcp.get("address").and_then(Json::as_str),
            Some("example.com")
        );
        assert_eq!(tcp.get("port").and_then(Json::as_port), Some(80));
        assert_eq!(tcp.get("network").and_then(Json::as_str), Some("tcp"));
        let udp = inbounds[2].get("settings").expect("udp forward settings");
        assert_eq!(
            udp.get("address").and_then(Json::as_str),
            Some("192.0.2.53")
        );
        assert_eq!(udp.get("port").and_then(Json::as_port), Some(53));
        assert_eq!(udp.get("network").and_then(Json::as_str), Some("udp"));
        let out = outbound(&root).expect("reads").expect("a juicity outbound");
        assert_eq!(
            (out.address.as_str(), out.port, out.host.as_str()),
            ("example.com", 443, "sni.test")
        );
        assert!(out.insecure);
        assert_eq!(out.cc.as_deref(), Some("cubic"));
        assert!(!out.zero_rtt);
        assert_eq!(out.initial_rtt, Some(Duration::from_millis(100)));
        assert_eq!(out.heartbeat, Duration::from_secs(3));
        assert_eq!(out.fwmark, Some(100));
        assert_eq!(out.protect_path.as_deref(), Some("/tmp/protect"));
        assert_eq!(
            out.chain_pin,
            wire::decode_chain_pin("y6a_I2P07FuA8XjUdFWfxZFoPSVK4V63XiVdRX2LseA=")
        );
    }

    #[test]
    fn native_client_config_accepts_an_empty_password() {
        let mut root = crate::json::parse(
            r#"{"server":"example.com:443","uuid":"00112233-4455-6677-8899-aabbccddeeff","password":"","listen":"127.0.0.1:1080"}"#,
        )
        .expect("parses");
        assert!(normalize_native(&mut root).expect("normalizes"));
        let out = outbound(&root).expect("reads").expect("a juicity outbound");
        assert_eq!(out.password, "");
    }

    #[test]
    fn native_forward_combines_network_suffixes() {
        let forward = crate::json::parse(
            r#"{"127.0.0.1:9090/tcp/udp":"example.com:443","127.0.0.1:9091/udp":"192.0.2.53:53","127.0.0.1:9092":"example.com:80"}"#,
        )
        .expect("parses");
        let inbounds = native_forward_inbounds(Some(&forward)).expect("maps");
        assert_eq!(inbounds.len(), 3);
        let networks: Vec<_> = inbounds
            .iter()
            .map(|inbound| {
                inbound
                    .get("settings")
                    .and_then(|settings| settings.get("network"))
                    .and_then(Json::as_str)
                    .expect("a network")
            })
            .collect();
        assert_eq!(networks, ["tcp,udp", "udp", "tcp,udp"]);
    }

    #[test]
    fn an_xray_config_is_not_rewritten_as_native() {
        let original =
            crate::json::parse(r#"{"inbounds":[],"outbounds":[],"server":"x"}"#).expect("parses");
        let mut root = original.clone();
        assert!(!normalize_native(&mut root).expect("leaves alone"));
        assert_eq!(root, original);
    }

    #[test]
    fn a_juicity_outbound_refuses_a_bad_chain_pin() {
        let root = crate::json::parse(
            r#"{"outbounds":[{"protocol":"juicity","settings":{"address":"juicity.test","port":443,"uuid":"00112233445566778899aabbccddeeff","password":"secret","pinned_certchain_sha256":"not-a-digest"},"streamSettings":{"security":"tls","tlsSettings":{"allowInsecure":true}}}]}"#,
        )
        .expect("parses");
        assert!(outbound(&root).is_err());
    }

    #[test]
    fn a_juicity_outbound_reads_an_empty_chain_pin_as_unset() {
        let root = crate::json::parse(
            r#"{"outbounds":[{"protocol":"juicity","settings":{"address":"juicity.test","port":443,"uuid":"00112233445566778899aabbccddeeff","password":"secret","pinned_certchain_sha256":""},"streamSettings":{"security":"tls","tlsSettings":{"allowInsecure":true}}}]}"#,
        )
        .expect("parses");
        let out = outbound(&root).expect("reads").expect("a juicity outbound");
        assert_eq!(out.chain_pin, None);
    }

    #[test]
    fn a_juicity_outbound_maps_congestion_control_like_the_references() {
        let root = crate::json::parse(
            r#"{"outbounds":[{"protocol":"juicity","settings":{"address":"juicity.test","port":443,"uuid":"00112233-4455-6677-8899-aabbccddeeff","password":"secret","congestionControl":"BBR2"},"streamSettings":{"security":"tls","tlsSettings":{"allowInsecure":true}}}]}"#,
        )
        .expect("parses");
        let out = outbound(&root).expect("reads").expect("a juicity outbound");
        assert_eq!(out.cc.as_deref(), Some("bbr"));
    }

    #[test]
    fn a_juicity_outbound_reads_flat_tls_and_endpoint_fields() {
        let root = crate::json::parse(
            r#"{"outbounds":[{"protocol":"juicity","settings":{"server":"juicity.test:8443","uuid":"00112233-4455-6677-8899-aabbccddeeff","password":"secret","sni":"sni.test","insecure":true,"initial_rtt":125}}]}"#,
        )
        .expect("parses");
        let out = outbound(&root).expect("reads").expect("a juicity outbound");
        assert_eq!(
            (out.address.as_str(), out.port, out.host.as_str()),
            ("juicity.test", 8443, "sni.test")
        );
        assert!(out.insecure);
        assert_eq!(out.initial_rtt, Some(Duration::from_millis(125)));
        assert_eq!(
            split_endpoint("[2001:db8::1]:443"),
            ("2001:db8::1", Some(443))
        );
        assert_eq!(split_endpoint("2001:db8::1"), ("2001:db8::1", None));
    }

    #[test]
    fn a_juicity_outbound_keeps_tls_on_when_stream_security_is_not_tls() {
        let root = crate::json::parse(
            r#"{"outbounds":[{"protocol":"juicity","settings":{"address":"juicity.test","port":443,"uuid":"00112233445566778899aabbccddeeff","password":"secret"},"streamSettings":{"security":"none","tlsSettings":{"allowInsecure":true}}}]}"#,
        )
        .expect("parses");
        let out = outbound(&root).expect("reads").expect("a juicity outbound");
        assert!(out.insecure);
        assert_eq!(out.host, "juicity.test");
    }

    #[test]
    fn a_juicity_chain_pin_does_not_load_named_anchors() {
        let root = crate::json::parse(
            r#"{"outbounds":[{"protocol":"juicity","settings":{"address":"juicity.test","port":443,"uuid":"00112233445566778899aabbccddeeff","password":"secret","pinned_certchain_sha256":"0000000000000000000000000000000000000000000000000000000000000000"},"streamSettings":{"security":"none","tlsSettings":{"caCertFile":"/no/such/juicity-ca.pem"}}}]}"#,
        )
        .expect("parses");
        let out = outbound(&root).expect("reads").expect("a juicity outbound");
        assert_eq!(out.chain_pin, Some([0u8; 32]));
    }

    #[test]
    fn native_inbound_flat_tls_fields_build_stream_settings() {
        let inbound = crate::json::parse(r#"{"certificate":"/cert.pem","private_key":"/key.pem"}"#)
            .expect("parses");
        let stream = native_inbound_tls_stream(&inbound).expect("builds");
        assert_eq!(stream.get("security").and_then(Json::as_str), Some("tls"));
        let cert = stream
            .get("tlsSettings")
            .and_then(|tls| tls.get("certificates"))
            .and_then(Json::as_arr)
            .and_then(|list| list.first())
            .expect("a certificate");
        assert_eq!(
            cert.get("certificateFile").and_then(Json::as_str),
            Some("/cert.pem")
        );
        assert_eq!(cert.get("keyFile").and_then(Json::as_str), Some("/key.pem"));
        let nested = crate::json::parse(
            r#"{"settings":{"certificate":"/cert.pem","private_key":"/key.pem"}}"#,
        )
        .expect("parses");
        assert!(native_inbound_tls_stream(&nested).is_some());
        let partial = crate::json::parse(r#"{"certificate":"/cert.pem"}"#).expect("parses");
        assert!(native_inbound_tls_stream(&partial).is_none());
    }

    #[test]
    fn juicity_users_are_read_from_each_reference_shape() {
        let list = crate::json::parse(
            r#"{"settings":{"users":[{"uuid":"00112233-4455-6677-8899-aabbccddeeff","password":"one"}]}}"#,
        )
        .expect("parses");
        assert_eq!(users(&list).len(), 1);
        let mapped = crate::json::parse(
            r#"{"settings":{"clients":{"00112233445566778899aabbccddeeff":"two"}}}"#,
        )
        .expect("parses");
        let parsed = users(&mapped);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].password, "two");
        let mapped = crate::json::parse(
            r#"{"settings":{"users":{"00112233445566778899aabbccddeeff":"two"}}}"#,
        )
        .expect("parses");
        let parsed = users(&mapped);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].password, "two");
        let single = crate::json::parse(
            r#"{"settings":{"uuid":"00112233445566778899aabbccddeeff","password":"three"}}"#,
        )
        .expect("parses");
        assert_eq!(users(&single).len(), 1);
        let aliases = crate::json::parse(
            r#"{"settings":{"users":[{"id":"00112233-4455-6677-8899-aabbccddeeff","pass":"four"}]}}"#,
        )
        .expect("parses");
        let parsed = users(&aliases);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].password, "four");
        let flat = crate::json::parse(
            r#"{"settings":{"id":"00112233445566778899aabbccddeeff","pass":"five"}}"#,
        )
        .expect("parses");
        assert_eq!(users(&flat).len(), 1);
        let native = crate::json::parse(r#"{"users":{"00112233445566778899aabbccddeeff":"six"}}"#)
            .expect("parses");
        let parsed = users(&native);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].password, "six");
    }

    fn server_config(port: u16, underlay: bool, chain_pin: bool) -> (crate::json::Json, String) {
        let minted =
            rcgen::generate_simple_self_signed(vec!["juicity.test".to_owned()]).expect("mints");
        let certificate = pem_lines(&minted.cert.pem());
        let key = pem_lines(&minted.signing_key.serialize_pem());
        let pin = if chain_pin {
            let hash = wire::cert_chain_hash(&[minted.cert.der().to_vec()]).expect("a chain hash");
            format!(
                r#","pinned_certchain_sha256":"{}""#,
                ferrox_core::realm::hex_encode(&hash)
            )
        } else {
            String::new()
        };
        let insecure = if chain_pin {
            ""
        } else {
            r#","allowInsecure":true"#
        };
        let inbound = format!(
            r#"{{"tag":"juicity","protocol":"juicity","listen":"127.0.0.1","port":{port},"settings":{{"users":[{{"uuid":"00112233-4455-6677-8899-aabbccddeeff","password":"secret"}}]}},"streamSettings":{{"security":"tls","tlsSettings":{{"alpn":["h3"],"certificates":[{{"certificate":[{certificate}],"key":[{key}]}}]}}}}}}"#
        );
        let config = crate::json::parse(&format!(
            r#"{{"outbounds":[{{"tag":"default","protocol":"freedom"}}],"routing":{{}},"inbounds":[{inbound}]}}"#
        ))
        .expect("parses");
        let outbound = format!(
            r#"{{"outbounds":[{{"protocol":"juicity","settings":{{"servers":[{{"address":"127.0.0.1","server_port":{port},"uuid":"00112233-4455-6677-8899-aabbccddeeff","password":"secret","underlay":{underlay}}}]}},"streamSettings":{{"security":"tls","tlsSettings":{{"serverName":"juicity.test"{insecure}{pin}}}}}}}]}}"#
        );
        (config, outbound)
    }

    fn tcp_round_trip(chain_pin: bool) {
        let port = free_udp_port();
        let (config, outbound_json) = server_config(port, false, chain_pin);
        let inbound = config
            .get("inbounds")
            .and_then(Json::as_arr)
            .and_then(|list| list.first())
            .expect("an inbound");
        let stop = Arc::new(proxy::Stop::new());
        assert!(serve_inbound(
            &format!("127.0.0.1:{port}"),
            inbound,
            "juicity-test",
            true,
            Some(Arc::clone(&stop)),
            None,
        ));
        let out_root = crate::json::parse(&outbound_json).expect("parses");
        let out = outbound(&out_root)
            .expect("reads")
            .expect("a juicity outbound");

        let target = std::net::TcpListener::bind("127.0.0.1:0").expect("binds");
        let target_addr = target.local_addr().expect("address");
        let echo = thread::spawn(move || {
            let (mut stream, _) = target.accept().expect("accepts");
            let mut buf = [0u8; 32];
            let read = stream.read(&mut buf).expect("reads");
            stream.write_all(&buf[..read]).expect("writes");
        });
        let front = std::net::TcpListener::bind("127.0.0.1:0").expect("binds");
        let mut client =
            std::net::TcpStream::connect(front.local_addr().expect("address")).expect("connects");
        let (accepted, _) = front.accept().expect("accepts");
        let relay = thread::spawn(move || {
            out.dial(
                &Connection::Tcp(accepted),
                &Destination::Address(target_addr),
            );
        });
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        client.write_all(b"ping").expect("writes");
        let mut received = [0u8; 4];
        client
            .read_exact(&mut received)
            .expect("reads the relayed bytes");
        assert_eq!(&received, b"ping");
        drop(client);
        stop.stop();
        let _ = relay.join();
        let _ = echo.join();
    }

    #[test]
    fn a_juicity_stream_authenticates_and_relays_tcp() {
        tcp_round_trip(false);
    }

    #[test]
    fn a_juicity_chain_pin_verifies_a_self_signed_server() {
        tcp_round_trip(true);
    }

    fn udp_association_round_trips(underlay: bool) {
        let port = free_udp_port();
        let (config, outbound_json) = server_config(port, underlay, false);
        let inbound = config
            .get("inbounds")
            .and_then(Json::as_arr)
            .and_then(|list| list.first())
            .expect("an inbound");
        let stop = Arc::new(proxy::Stop::new());
        assert!(serve_inbound(
            &format!("127.0.0.1:{port}"),
            inbound,
            "juicity-udp-test",
            true,
            Some(Arc::clone(&stop)),
            None,
        ));
        let out_root = crate::json::parse(&outbound_json).expect("parses");
        let out = outbound(&out_root)
            .expect("reads")
            .expect("a juicity outbound");
        let relay_sock = UdpSocket::bind("127.0.0.1:0").expect("binds");
        let relay_addr = relay_sock.local_addr().expect("address");
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_thread = Arc::clone(&cancel);
        let worker = thread::spawn(move || {
            out.serve_udp(&relay_sock, None, None, Some(cancel_thread.as_ref()));
        });
        let target = UdpSocket::bind("127.0.0.1:0").expect("binds");
        let target_addr = target.local_addr().expect("address");
        let echo = thread::spawn(move || {
            let mut buf = [0u8; 128];
            let (n, from) = target.recv_from(&mut buf).expect("receives");
            target.send_to(&buf[..n], from).expect("replies");
        });
        let client = UdpSocket::bind("127.0.0.1:0").expect("binds");
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        let mut head = Vec::new();
        let (header, payload) = proxy::socks_udp_parts(&mut head, &target_addr, b"pong");
        let mut packet = Vec::new();
        packet.extend_from_slice(header);
        packet.extend_from_slice(payload);
        client.send_to(&packet, relay_addr).expect("sends");
        let mut buf = [0u8; 256];
        let (n, _) = client
            .recv_from(&mut buf)
            .expect("receives the relayed reply");
        let (_, payload) = proxy::parse_socks_udp_dest(&buf[..n]).expect("a socks reply");
        assert_eq!(payload, b"pong");
        cancel.store(true, Ordering::Relaxed);
        let _ = worker.join();
        let _ = echo.join();
        stop.stop();
    }

    #[test]
    fn a_juicity_udp_association_relays_datagrams() {
        udp_association_round_trips(false);
    }

    #[test]
    fn a_juicity_underlay_association_relays_datagrams() {
        udp_association_round_trips(true);
    }

    #[test]
    fn an_invalid_underlay_packet_leaves_the_auth_available() {
        let hub = Arc::new(UnderlayHub::new(
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicUsize::new(0)),
            Duration::from_secs(10),
            Duration::from_secs(60),
            false,
            false,
            None,
            proxy::FlowDial::native(None, None),
        ));
        let salt = [7u8; wire::UNDERLAY_SALT_LEN];
        let psk = [9u8; wire::UNDERLAY_KEY_LEN];
        let destination = Destination::Address("127.0.0.1:53".parse().expect("address"));
        hub.store_auth(salt, psk, destination);
        let reply = Arc::new(Datagram::plain(
            UdpSocket::bind("127.0.0.1:0").expect("binds"),
        ));
        let from: SocketAddr = "127.0.0.1:40000".parse().expect("address");
        let mut forged = vec![0u8; wire::UNDERLAY_SALT_LEN + wire::UNDERLAY_TAG_LEN + 1];
        forged[..wire::UNDERLAY_SALT_LEN].copy_from_slice(&salt);
        hub.route_datagram(&mut forged, from, reply);
        let state = hub.lock();
        let pending = state.pending.get(&salt).expect("pending auth");
        assert!(pending.auth.is_some());
        assert!(!pending.working);
    }

    #[test]
    fn an_established_underlay_session_routes_without_copying_the_salt() {
        let (hub, target, target_addr, reply) = underlay_hub();
        let psk = [9u8; wire::UNDERLAY_KEY_LEN];
        let salt = [7u8; wire::UNDERLAY_SALT_LEN];
        let from: SocketAddr = "127.0.0.1:40000".parse().expect("address");
        hub.sockets.fetch_add(1, Ordering::Relaxed);
        let session = Arc::new(UnderlaySession {
            key: psk,
            target: target_addr,
            source: from,
            reply: Arc::clone(&reply),
            socket: UnderlaySocket::Direct(UdpSocket::bind("127.0.0.1:0").expect("binds")),
            activity: Arc::new(Activity::new()),
            stop: Arc::new(AtomicBool::new(false)),
            worker: Mutex::new(None),
            sockets: Arc::clone(&hub.sockets),
        });
        hub.lock().sessions.insert(from, session);
        let mut established = underlay_packet(&psk, &salt, b"one");
        SALT_COPIES.with(|copies| copies.set(0));
        hub.route_datagram(&mut established, from, Arc::clone(&reply));
        let mut buf = [0u8; 64];
        let (n, _) = target.recv_from(&mut buf).expect("delivered");
        assert_eq!(&buf[..n], b"one");
        assert_eq!(
            SALT_COPIES.with(std::cell::Cell::get),
            0,
            "an established session routes without copying salt"
        );
        let queued_from: SocketAddr = "127.0.0.1:40003".parse().expect("address");
        let queued_salt = [8u8; wire::UNDERLAY_SALT_LEN];
        let mut queued = underlay_packet(&[4u8; wire::UNDERLAY_KEY_LEN], &queued_salt, b"two");
        SALT_COPIES.with(|copies| copies.set(0));
        hub.route_datagram(&mut queued, queued_from, Arc::clone(&reply));
        assert_eq!(
            SALT_COPIES.with(std::cell::Cell::get),
            1,
            "a queued datagram reads its salt once"
        );
        hub.close();
    }

    fn underlay_packet(
        psk: &[u8; wire::UNDERLAY_KEY_LEN],
        salt: &[u8; wire::UNDERLAY_SALT_LEN],
        payload: &[u8],
    ) -> Vec<u8> {
        let mut packet = Vec::new();
        wire::seal_underlay(psk, salt, payload, &mut packet);
        packet
    }

    fn underlay_hub() -> (Arc<UnderlayHub>, UdpSocket, SocketAddr, Arc<Datagram>) {
        let hub = Arc::new(UnderlayHub::new(
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicUsize::new(0)),
            Duration::from_secs(10),
            Duration::from_secs(60),
            true,
            false,
            None,
            proxy::FlowDial::native(None, None),
        ));
        let target = UdpSocket::bind("127.0.0.1:0").expect("binds");
        target
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        let target_addr = target.local_addr().expect("address");
        let reply = Arc::new(Datagram::plain(
            UdpSocket::bind("127.0.0.1:0").expect("binds"),
        ));
        (hub, target, target_addr, reply)
    }

    #[test]
    fn underlay_packets_queued_before_auth_drain_in_order() {
        let (hub, target, target_addr, reply) = underlay_hub();
        let psk = [9u8; wire::UNDERLAY_KEY_LEN];
        let salt0 = [1u8; wire::UNDERLAY_SALT_LEN];
        let salt1 = [2u8; wire::UNDERLAY_SALT_LEN];
        let salt2 = [3u8; wire::UNDERLAY_SALT_LEN];
        let from: SocketAddr = "127.0.0.1:40000".parse().expect("address");
        let mut first = underlay_packet(&psk, &salt0, b"one");
        let mut second = underlay_packet(&psk, &salt1, b"two");
        hub.route_datagram(&mut first, from, Arc::clone(&reply));
        hub.route_datagram(&mut second, from, Arc::clone(&reply));
        hub.store_auth(salt0, psk, Destination::Address(target_addr));
        let mut buf = [0u8; 64];
        let (n, _) = target.recv_from(&mut buf).expect("first");
        assert_eq!(&buf[..n], b"one");
        let (n, _) = target.recv_from(&mut buf).expect("second");
        assert_eq!(&buf[..n], b"two");
        let mut third = underlay_packet(&psk, &salt2, b"three");
        hub.route_datagram(&mut third, from, Arc::clone(&reply));
        let (n, _) = target.recv_from(&mut buf).expect("third");
        assert_eq!(&buf[..n], b"three");
        hub.close();
    }

    #[test]
    fn underlay_start_packet_survives_a_full_queue() {
        let (hub, target, target_addr, reply) = underlay_hub();
        let psk = [9u8; wire::UNDERLAY_KEY_LEN];
        let filler_salt = [3u8; wire::UNDERLAY_SALT_LEN];
        let filler_from: SocketAddr = "127.0.0.1:40002".parse().expect("address");
        let mut filler = underlay_packet(&[4u8; wire::UNDERLAY_KEY_LEN], &filler_salt, b"x");
        for _ in 0..UNDERLAY_MAX_QUEUE {
            hub.route_datagram(&mut filler, filler_from, Arc::clone(&reply));
        }
        assert_eq!(hub.lock().queued.len(), UNDERLAY_MAX_QUEUE);
        let salt = [6u8; wire::UNDERLAY_SALT_LEN];
        let from: SocketAddr = "127.0.0.1:40003".parse().expect("address");
        hub.store_auth(salt, psk, Destination::Address(target_addr));
        let mut first = underlay_packet(&psk, &salt, b"one");
        hub.route_datagram(&mut first, from, Arc::clone(&reply));
        let mut buf = [0u8; 64];
        let (n, _) = target.recv_from(&mut buf).expect("start");
        assert_eq!(&buf[..n], b"one");
        hub.close();
    }

    #[test]
    fn underlay_auth_before_packets_keeps_arrival_order() {
        let (hub, target, target_addr, reply) = underlay_hub();
        let psk = [9u8; wire::UNDERLAY_KEY_LEN];
        let salt0 = [4u8; wire::UNDERLAY_SALT_LEN];
        let salt1 = [5u8; wire::UNDERLAY_SALT_LEN];
        let from: SocketAddr = "127.0.0.1:40001".parse().expect("address");
        hub.store_auth(salt0, psk, Destination::Address(target_addr));
        let mut first = underlay_packet(&psk, &salt0, b"one");
        let mut second = underlay_packet(&psk, &salt1, b"two");
        hub.route_datagram(&mut first, from, Arc::clone(&reply));
        hub.route_datagram(&mut second, from, Arc::clone(&reply));
        let mut buf = [0u8; 64];
        let (n, _) = target.recv_from(&mut buf).expect("first");
        assert_eq!(&buf[..n], b"one");
        let (n, _) = target.recv_from(&mut buf).expect("second");
        assert_eq!(&buf[..n], b"two");
        hub.close();
    }

    #[test]
    fn native_dialer_link_builds_a_direct_first_chain() {
        let mut root = crate::json::parse(
            r#"{"listen":":443","users":{"00112233-4455-6677-8899-aabbccddeeff":"secret"},"certificate":"/cert.pem","private_key":"/key.pem","send_through":"127.0.0.2","fwmark":"0x20","dialer_link":"exit:vless://00112233-4455-6677-8899-aabbccddeeff@a.test:443?security=tls&sni=edge.test->socks5://user:pass@b.test:1080"}"#,
        )
        .expect("parses");
        assert!(normalize_native(&mut root).expect("normalizes"));
        let outbounds = root
            .get("outbounds")
            .and_then(Json::as_arr)
            .expect("outbounds");
        assert_eq!(outbounds.len(), 4);
        let freedom = &outbounds[0];
        assert_eq!(
            freedom.get("protocol").and_then(Json::as_str),
            Some("freedom")
        );
        assert_eq!(
            freedom
                .get("streamSettings")
                .and_then(|stream| stream.get("sockopt"))
                .and_then(|sockopt| sockopt.get("dialerProxy"))
                .and_then(Json::as_str),
            Some("juicity-dialer")
        );
        let direct_hop = &outbounds[1];
        assert_eq!(
            direct_hop.get("tag").and_then(Json::as_str),
            Some("juicity-dialer-hop-0")
        );
        assert_eq!(
            direct_hop.get("protocol").and_then(Json::as_str),
            Some("socks")
        );
        assert_eq!(
            direct_hop.get("sendThrough").and_then(Json::as_str),
            Some("127.0.0.2")
        );
        assert_eq!(
            direct_hop
                .get("streamSettings")
                .and_then(|stream| stream.get("sockopt"))
                .and_then(|sockopt| sockopt.get("mark"))
                .and_then(Json::as_u32),
            Some(32)
        );
        let target_hop = &outbounds[2];
        assert_eq!(
            target_hop.get("tag").and_then(Json::as_str),
            Some("juicity-dialer-hop-1")
        );
        assert_eq!(
            target_hop.get("protocol").and_then(Json::as_str),
            Some("vless")
        );
        assert!(target_hop.get("sendThrough").is_none());
        assert_eq!(
            target_hop
                .get("streamSettings")
                .and_then(|stream| stream.get("tlsSettings"))
                .and_then(|tls| tls.get("serverName"))
                .and_then(Json::as_str),
            Some("edge.test")
        );
        let chain = &outbounds[3];
        assert_eq!(
            chain.get("tag").and_then(Json::as_str),
            Some("juicity-dialer")
        );
        assert_eq!(chain.get("protocol").and_then(Json::as_str), Some("chain"));
        let hops = chain
            .get("outbounds")
            .and_then(Json::as_arr)
            .expect("chain hops");
        let tags: Vec<&str> = hops.iter().filter_map(Json::as_str).collect();
        assert_eq!(tags, ["juicity-dialer-hop-0", "juicity-dialer-hop-1"]);
    }

    #[test]
    fn dialer_links_refuse_ssr_and_alias_trojan_go() {
        assert!(dialer_outbound("ssr://abc").is_err());
        let out = dialer_outbound("trojan-go://secret@t.test:443").expect("trojan-go");
        assert_eq!(out.get("protocol").and_then(Json::as_str), Some("trojan"));
        let options = crate::sockopt::parse_outbound(Some(
            &crate::json::parse(r#"{"dialerProxy":"juicity-dialer"}"#).expect("parses"),
        ))
        .expect("parses")
        .expect("options");
        assert!(options.only_dialer_proxy());
        let marked = crate::sockopt::parse_outbound(Some(
            &crate::json::parse(r#"{"dialerProxy":"juicity-dialer","mark":7}"#).expect("parses"),
        ))
        .expect("parses")
        .expect("options");
        assert!(!marked.only_dialer_proxy());
    }
}
