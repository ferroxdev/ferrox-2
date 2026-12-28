#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::sync::RwLock;
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TryRecvError};
use std::time::{Duration, Instant};

use crate::json::Json;
use crate::proxy::FrameWrite;
use crate::psiphon_box::CryptoBox;

use super::control::{self, PrefixReader};
use super::keys::KeyPair;
use super::relay::RelayServer;
use super::relay_client::PeerRelayClient;

pub(super) const FRAME_SERVER_KEY: u8 = 0x01;
pub(super) const FRAME_CLIENT_INFO: u8 = 0x02;
pub(super) const FRAME_SERVER_INFO: u8 = 0x03;
pub(super) const FRAME_SEND_PACKET: u8 = 0x04;
pub(super) const FRAME_RECV_PACKET: u8 = 0x05;
pub(super) const FRAME_KEEP_ALIVE: u8 = 0x06;
pub(super) const FRAME_NOTE_PREFERRED: u8 = 0x07;
pub(super) const FRAME_PEER_GONE: u8 = 0x08;
pub(super) const FRAME_PEER_PRESENT: u8 = 0x09;
pub(super) const FRAME_FORWARD_PACKET: u8 = 0x0a;
pub(super) const FRAME_WATCH_CONNS: u8 = 0x10;
pub(super) const FRAME_CLOSE_PEER: u8 = 0x11;
pub(super) const FRAME_PING: u8 = 0x12;
pub(super) const FRAME_PONG: u8 = 0x13;
const FRAME_HEALTH: u8 = 0x14;
const FRAME_RESTARTING: u8 = 0x15;

pub(super) const HEADER_LEN: usize = 5;
pub(super) const MAX_FRAME_BODY: usize = (1 << 20) + 64;
pub(super) const MAX_PACKET_SIZE: usize = 64 << 10;
pub(super) const PROTOCOL_VERSION: u32 = 2;
pub(super) const RELAY_DEPTH: usize = 1024;
const SERVER_INFO_DEFAULT_PORT: u16 = 443;
pub(super) const DERP_MAGIC: [u8; 8] = [0x44, 0x45, 0x52, 0x50, 0xf0, 0x9f, 0x94, 0x91];
fn client_info_body(mesh_key: Option<[u8; 32]>) -> Vec<u8> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut body = String::from(r#"{"can_ack_pings":false,"is_prober":false"#);
    if let Some(key) = mesh_key {
        body.push_str(",\"meshKey\":\"");
        for &byte in &key {
            body.push(char::from(HEX[usize::from(byte >> 4)]));
            body.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
        body.push('"');
    }
    body.push_str(",\"version\":2}");
    body.into_bytes()
}

pub(crate) fn relay_endpoint(key: &[u8; 32]) -> SocketAddr {
    let ip = Ipv4Addr::new(0xc6, 0x12 | (key[0] & 1), key[1], key[2]);
    let port = u16::from_be_bytes([key[3], key[4]]) | 0x8000;
    SocketAddr::V4(SocketAddrV4::new(ip, port))
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct DerpMap {
    pub(crate) regions: BTreeMap<u32, DerpRegion>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DerpRegion {
    pub(crate) id: u32,
    pub(crate) code: String,
    pub(crate) name: String,
    pub(crate) nodes: Vec<DerpNode>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DerpNode {
    pub(crate) name: String,
    pub(crate) region_id: u32,
    pub(crate) host_name: String,
    pub(crate) cert_name: String,
    pub(crate) ipv4: Option<Ipv4Addr>,
    pub(crate) ipv6: Option<Ipv6Addr>,
    pub(crate) port: u16,
    pub(crate) stun_port: Option<u16>,
    pub(crate) stun_only: bool,
    pub(crate) can_port_80: bool,
}

#[derive(Debug)]
pub(crate) enum DerpEvent {
    Packet {
        src: [u8; 32],
        payload: Vec<u8>,
    },
    PeerGone {
        key: [u8; 32],
        reason: u8,
    },
    PeerPresent {
        key: [u8; 32],
        addr: SocketAddr,
        flags: u8,
    },
    Health(String),
    Restarting {
        reconnect: u32,
        total: u32,
    },
    Closed,
}

pub(super) struct Frame {
    pub(super) kind: u8,
    pub(super) body: Vec<u8>,
}

fn field_str(value: &Json, key: &str, what: &str) -> Result<Option<String>, String> {
    match value.get(key) {
        None | Some(Json::Null) => Ok(None),
        Some(Json::Str(text)) => Ok(Some(text.clone())),
        Some(_) => Err(format!("tailscale: DERP {what} `{key}` is not a string")),
    }
}

fn field_bool(value: &Json, key: &str, what: &str) -> Result<bool, String> {
    match value.get(key) {
        None | Some(Json::Null) => Ok(false),
        Some(Json::Bool(flag)) => Ok(*flag),
        Some(_) => Err(format!("tailscale: DERP {what} `{key}` is not a boolean")),
    }
}

fn field_port(value: &Json, key: &str, what: &str) -> Result<Option<u16>, String> {
    match value.get(key) {
        None | Some(Json::Null) => Ok(None),
        Some(item) => item
            .as_port()
            .map(Some)
            .ok_or_else(|| format!("tailscale: DERP {what} `{key}` is not a port")),
    }
}

fn field_ipv4(value: &Json, key: &str, what: &str) -> Result<Option<Ipv4Addr>, String> {
    let Some(text) = field_str(value, key, what)? else {
        return Ok(None);
    };
    if text.is_empty() {
        return Ok(None);
    }
    text.parse()
        .map(Some)
        .map_err(|_| format!("tailscale: DERP {what} `{key}` is not an IPv4 address"))
}

fn field_ipv6(value: &Json, key: &str, what: &str) -> Result<Option<Ipv6Addr>, String> {
    let Some(text) = field_str(value, key, what)? else {
        return Ok(None);
    };
    if text.is_empty() {
        return Ok(None);
    }
    text.parse()
        .map(Some)
        .map_err(|_| format!("tailscale: DERP {what} `{key}` is not an IPv6 address"))
}

fn parse_node(value: &Json, region_id: u32) -> Result<DerpNode, String> {
    if !matches!(value, Json::Obj(_)) {
        return Err("tailscale: DERP node is not an object".to_owned());
    }
    let port = field_port(value, "DERPPort", "node")?
        .filter(|port| *port != 0)
        .unwrap_or(SERVER_INFO_DEFAULT_PORT);
    let stun_port = field_port(value, "STUNPort", "node")?.filter(|port| *port != 0);
    Ok(DerpNode {
        name: field_str(value, "Name", "node")?.unwrap_or_default(),
        region_id,
        host_name: field_str(value, "HostName", "node")?.unwrap_or_default(),
        cert_name: field_str(value, "CertName", "node")?.unwrap_or_default(),
        ipv4: field_ipv4(value, "IPv4", "node")?,
        ipv6: field_ipv6(value, "IPv6", "node")?,
        port,
        stun_port,
        stun_only: field_bool(value, "STUNOnly", "node")?,
        can_port_80: field_bool(value, "CanPort80", "node")?,
    })
}

fn parse_region(key: &str, value: &Json) -> Result<Option<DerpRegion>, String> {
    if matches!(value, Json::Null) {
        return Ok(None);
    }
    if !matches!(value, Json::Obj(_)) {
        return Err("tailscale: DERP region is not an object".to_owned());
    }
    let id = match value.get("RegionID") {
        None | Some(Json::Null) => key
            .parse::<u32>()
            .map_err(|_| format!("tailscale: DERP region `{key}` has no numeric id"))?,
        Some(item) => item
            .as_u32()
            .ok_or_else(|| format!("tailscale: DERP region `{key}` has a non-integer id"))?,
    };
    if id == 0 {
        return Err("tailscale: DERP region id must be positive".to_owned());
    }
    let mut nodes = Vec::new();
    match value.get("Nodes") {
        None | Some(Json::Null) => {}
        Some(Json::Arr(items)) => {
            for item in items {
                nodes.push(parse_node(item, id)?);
            }
        }
        Some(_) => return Err("tailscale: DERP region `Nodes` is not an array".to_owned()),
    }
    Ok(Some(DerpRegion {
        id,
        code: field_str(value, "RegionCode", "region")?.unwrap_or_default(),
        name: field_str(value, "RegionName", "region")?.unwrap_or_default(),
        nodes,
    }))
}

impl DerpMap {
    pub(crate) fn parse(value: &Json) -> Result<Self, String> {
        if !matches!(value, Json::Obj(_)) {
            return Err("tailscale: DERPMap is not an object".to_owned());
        }
        let Some(regions) = value.get("Regions") else {
            return Ok(Self::default());
        };
        if matches!(regions, Json::Null) {
            return Ok(Self::default());
        }
        let Json::Obj(entries) = regions else {
            return Err("tailscale: DERPMap `Regions` is not an object".to_owned());
        };
        let mut map = Self::default();
        for (key, region) in entries {
            let Some(region) = parse_region(key, region)? else {
                continue;
            };
            map.regions.insert(region.id, region);
        }
        Ok(map)
    }

    pub(crate) fn nodes(&self, region: u32) -> Vec<&DerpNode> {
        self.regions.get(&region).map_or_default(|region| {
            region
                .nodes
                .iter()
                .filter(|node| {
                    !node.stun_only
                        && (!node.host_name.is_empty()
                            || node.ipv4.is_some()
                            || node.ipv6.is_some())
                })
                .collect()
        })
    }

    pub(crate) fn node(&self, region: u32) -> Option<&DerpNode> {
        self.nodes(region).into_iter().next()
    }
}

pub(crate) struct DerpClient {
    reader: Box<dyn Read + Send>,
    writer: Box<dyn FrameWrite + Send>,
    pub(crate) server_key: [u8; 32],
    pub(crate) node_key: [u8; 32],
}

fn tls_config(node: &DerpNode, host: &str) -> Result<ferrox_core::tls::TlsConfig, String> {
    let mut server_name = host;
    let mut cert_pins: Arc<[[u8; 32]]> = Arc::default();
    if let Some(hex) = node.cert_name.strip_prefix("sha256-raw:") {
        let bytes = hex
            .as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| {
                let text = std::str::from_utf8(pair).ok()?;
                u8::from_str_radix(text, 16).ok()
            })
            .collect::<Option<Vec<_>>>()
            .filter(|bytes| bytes.len() == 32)
            .ok_or_else(|| "tailscale: DERP CertName pin is not 32 hex bytes".to_owned())?;
        let mut pin = [0u8; 32];
        pin.copy_from_slice(&bytes);
        cert_pins = Arc::from(vec![pin]);
    } else if !node.cert_name.is_empty() {
        server_name = &node.cert_name;
    }
    Ok(ferrox_core::tls::TlsConfig {
        server_name: server_name.to_owned(),
        roots: crate::quic::system_roots(),
        alpn: Arc::from(vec![b"http/1.1".to_vec()]),
        cert_pins,
        ..Default::default()
    })
}

fn resolve(node: &DerpNode) -> Result<(String, SocketAddr), String> {
    let host = if node.host_name.is_empty() {
        node.ipv4
            .map(|ip| ip.to_string())
            .or_else(|| node.ipv6.map(|ip| ip.to_string()))
            .ok_or_else(|| "tailscale: DERP node has no hostname or address".to_owned())?
    } else {
        node.host_name.clone()
    };
    let address = if let Some(ip) = node.ipv4 {
        SocketAddr::new(std::net::IpAddr::V4(ip), node.port)
    } else if let Some(ip) = node.ipv6 {
        SocketAddr::new(std::net::IpAddr::V6(ip), node.port)
    } else {
        crate::proxy::resolve_outbound(&host, node.port)
            .ok_or_else(|| format!("tailscale: cannot resolve DERP host `{host}`"))?
    };
    Ok((host, address))
}

fn is_wait(error: &io::Error) -> bool {
    control::is_retryable(error)
        || matches!(
            error.kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
        )
}

enum ReadStatus {
    Complete,
    Eof,
    Timeout,
}

fn read_exact_until<R: Read + ?Sized>(
    reader: &mut R,
    buf: &mut [u8],
    deadline: Instant,
) -> Result<ReadStatus, String> {
    let mut pump = || -> Result<bool, String> { Ok(true) };
    read_exact_until_pumped(reader, buf, deadline, &mut pump)?
        .ok_or_else(|| "tailscale: DERP read stopped unexpectedly".to_owned())
}

fn read_exact_until_pumped<R: Read + ?Sized>(
    reader: &mut R,
    mut buf: &mut [u8],
    deadline: Instant,
    pump: &mut dyn FnMut() -> Result<bool, String>,
) -> Result<Option<ReadStatus>, String> {
    let total = buf.len();
    while !buf.is_empty() {
        let at = total - buf.len();
        match reader.read(buf) {
            Ok(0) if at == 0 => return Ok(Some(ReadStatus::Eof)),
            Ok(0) => return Err("tailscale: DERP stream ended mid-frame".to_owned()),
            Ok(count) => buf = &mut buf[count..],
            Err(error) if is_wait(&error) => {
                if !pump()? {
                    return Ok(None);
                }
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    if at == 0 {
                        return Ok(Some(ReadStatus::Timeout));
                    }
                    return Err("tailscale: DERP read timed out mid-frame".to_owned());
                }
                std::thread::sleep(left.min(crate::budgets::RELAY_POLL));
            }
            Err(error) => return Err(format!("tailscale: DERP read: {error}")),
        }
    }
    Ok(Some(ReadStatus::Complete))
}

fn write_all_until<W: Write + ?Sized>(
    writer: &mut W,
    mut buf: &[u8],
    deadline: Instant,
) -> Result<(), String> {
    while !buf.is_empty() {
        match writer.write(buf) {
            Ok(0) => return Err("tailscale: DERP write stalled".to_owned()),
            Ok(count) => buf = &buf[count..],
            Err(error) if is_wait(&error) => {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Err("tailscale: DERP write timed out".to_owned());
                }
                std::thread::sleep(left.min(crate::budgets::RELAY_POLL));
            }
            Err(error) => return Err(format!("tailscale: DERP write: {error}")),
        }
    }
    Ok(())
}

pub(super) fn write_frame<W: Write + ?Sized>(
    writer: &mut W,
    kind: u8,
    parts: &[&[u8]],
    deadline: Instant,
) -> Result<(), String> {
    let frame = encode_frame(kind, parts)?;
    write_all_until(writer, &frame, deadline)?;
    writer
        .flush()
        .map_err(|error| format!("tailscale: DERP flush: {error}"))
}

pub(super) fn encode_frame(kind: u8, parts: &[&[u8]]) -> Result<Vec<u8>, String> {
    let length: usize = parts.iter().map(|part| part.len()).sum();
    if length > MAX_FRAME_BODY {
        return Err("tailscale: DERP frame is too large".to_owned());
    }
    let length =
        u32::try_from(length).map_err(|_| "tailscale: DERP frame is too large".to_owned())?;
    let mut out = Vec::with_capacity(HEADER_LEN + length as usize);
    out.push(kind);
    out.extend_from_slice(&length.to_be_bytes());
    for part in parts {
        out.extend_from_slice(part);
    }
    Ok(out)
}

pub(super) enum FrameRead {
    Frame(Frame),
    Eof,
    Timeout,
}

pub(super) fn read_frame<R: Read + ?Sized>(
    reader: &mut R,
    deadline: Instant,
) -> Result<FrameRead, String> {
    let mut pump = || -> Result<bool, String> { Ok(true) };
    read_frame_pumped(reader, deadline, &mut pump)?
        .ok_or_else(|| "tailscale: DERP read stopped unexpectedly".to_owned())
}

pub(super) fn read_frame_pumped<R: Read + ?Sized>(
    reader: &mut R,
    deadline: Instant,
    pump: &mut dyn FnMut() -> Result<bool, String>,
) -> Result<Option<FrameRead>, String> {
    let mut header = [0u8; HEADER_LEN];
    let Some(status) = read_exact_until_pumped(reader, &mut header, deadline, pump)? else {
        return Ok(None);
    };
    match status {
        ReadStatus::Eof => return Ok(Some(FrameRead::Eof)),
        ReadStatus::Timeout => return Ok(Some(FrameRead::Timeout)),
        ReadStatus::Complete => {}
    }
    let length = u32::from_be_bytes([header[1], header[2], header[3], header[4]]);
    let length = usize::try_from(length).map_err(|_| "tailscale: DERP frame length".to_owned())?;
    if length > MAX_FRAME_BODY {
        return Err("tailscale: DERP frame is too large".to_owned());
    }
    let mut body = vec![0u8; length];
    if length != 0 {
        let Some(status) = read_exact_until_pumped(reader, &mut body, deadline, pump)? else {
            return Ok(None);
        };
        if !matches!(status, ReadStatus::Complete) {
            return Err("tailscale: DERP stream ended mid-frame".to_owned());
        }
    }
    Ok(Some(FrameRead::Frame(Frame {
        kind: header[0],
        body,
    })))
}

pub(super) fn parse_public(bytes: &[u8]) -> Result<[u8; 32], String> {
    bytes
        .try_into()
        .map_err(|_| "tailscale: DERP key has the wrong length".to_owned())
}

fn be_u32(bytes: &[u8]) -> u32 {
    u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

fn handshake_frame<R: Read + ?Sized>(
    reader: &mut R,
    deadline: Instant,
    what: &str,
) -> Result<Frame, String> {
    match read_frame(reader, deadline)? {
        FrameRead::Frame(frame) => Ok(frame),
        FrameRead::Eof | FrameRead::Timeout => {
            Err(format!("tailscale: DERP stream ended before the {what}"))
        }
    }
}

fn handshake<R: Read + ?Sized, W: Write + ?Sized>(
    reader: &mut R,
    writer: &mut W,
    node: &KeyPair,
    deadline: Instant,
) -> Result<[u8; 32], String> {
    handshake_with_mesh(reader, writer, node, None, deadline)
}

fn handshake_with_mesh<R: Read + ?Sized, W: Write + ?Sized>(
    reader: &mut R,
    writer: &mut W,
    node: &KeyPair,
    mesh_key: Option<[u8; 32]>,
    deadline: Instant,
) -> Result<[u8; 32], String> {
    let server_key = handshake_frame(reader, deadline, "server key")?;
    if server_key.kind != FRAME_SERVER_KEY || server_key.body.len() != 40 {
        return Err("tailscale: DERP server did not send a server key".to_owned());
    }
    if server_key.body[..8] != DERP_MAGIC {
        return Err("tailscale: DERP server sent the wrong magic".to_owned());
    }
    let server_key = parse_public(&server_key.body[8..40])?;
    let server = x25519_dalek::PublicKey::from(server_key);
    let secret = x25519_dalek::StaticSecret::from(node.private);
    let cipher = CryptoBox::new(&server, &secret);
    let mut nonce = [0u8; 24];
    getrandom::fill(&mut nonce).map_err(|error| format!("tailscale: DERP nonce: {error}"))?;
    let encrypted = cipher
        .encrypt(&nonce, &client_info_body(mesh_key))
        .ok_or_else(|| "tailscale: DERP client info encryption failed".to_owned())?;
    write_frame(
        writer,
        FRAME_CLIENT_INFO,
        &[&node.public, &nonce, &encrypted],
        deadline,
    )?;
    let server_info = handshake_frame(reader, deadline, "server info")?;
    if server_info.kind != FRAME_SERVER_INFO || server_info.body.len() < 24 {
        return Err("tailscale: DERP server did not send server info".to_owned());
    }
    let mut server_nonce = [0u8; 24];
    server_nonce.copy_from_slice(&server_info.body[..24]);
    let plain = cipher
        .decrypt(&server_nonce, &server_info.body[24..])
        .ok_or_else(|| "tailscale: DERP server info decryption failed".to_owned())?;
    let text = std::str::from_utf8(&plain)
        .map_err(|_| "tailscale: DERP server info is not utf-8".to_owned())?;
    let info = crate::json::parse_expanded(text, false)
        .map_err(|error| format!("tailscale: parse DERP server info: {error}"))?;
    let version = info
        .get("version")
        .and_then(Json::as_u32)
        .ok_or_else(|| "tailscale: DERP server info has no version".to_owned())?;
    if version != PROTOCOL_VERSION {
        return Err(format!(
            "tailscale: DERP server uses protocol version {version}"
        ));
    }
    Ok(server_key)
}

impl DerpClient {
    pub(crate) fn connect(
        node: &DerpNode,
        key: &KeyPair,
        deadline: Instant,
    ) -> Result<Self, String> {
        let (host, address) = resolve(node)?;
        let config = Arc::new(tls_config(node, &host)?);
        Self::connect_to(&host, address, node.port, Some(config), key, None, deadline)
    }

    pub(crate) fn connect_to(
        host: &str,
        address: SocketAddr,
        port: u16,
        tls: Option<Arc<ferrox_core::tls::TlsConfig>>,
        key: &KeyPair,
        mesh_key: Option<[u8; 32]>,
        deadline: Instant,
    ) -> Result<Self, String> {
        let authority = if port == 443 {
            host.to_owned()
        } else if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        let request = format!(
            "GET /derp HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: ferrox\r\nConnection: Upgrade\r\nUpgrade: DERP\r\nContent-Length: 0\r\n\r\n"
        );
        let (mut reader, mut writer): (Box<dyn Read + Send>, Box<dyn FrameWrite + Send>) =
            if let Some(config) = tls {
                let Some(mut session) =
                    crate::proxy::dial_tls_session_until(&address, &config, None, Some(deadline))
                else {
                    return Err(format!("tailscale: DERP TLS handshake to `{host}` failed"));
                };
                session
                    .write_all(request.as_bytes())
                    .map_err(|error| format!("tailscale: DERP upgrade request: {error}"))?;
                session
                    .flush()
                    .map_err(|error| format!("tailscale: DERP upgrade flush: {error}"))?;
                let Some((reader, writer)) = crate::proxy::tls_client_halves(session) else {
                    return Err("tailscale: DERP TLS split failed".to_owned());
                };
                (reader, writer)
            } else {
                let stream = std::net::TcpStream::connect_timeout(
                    &address,
                    deadline.saturating_duration_since(Instant::now()),
                )
                .map_err(|error| format!("tailscale: DERP connect to `{host}`: {error}"))?;
                let _ = stream.set_nodelay(true);
                let _ = stream.set_read_timeout(Some(crate::budgets::RELAY_POLL));
                let write_stream = stream
                    .try_clone()
                    .map_err(|error| format!("tailscale: DERP clone socket: {error}"))?;
                let mut writer = crate::conn::Connection::Tcp(write_stream);
                writer
                    .write_all(request.as_bytes())
                    .map_err(|error| format!("tailscale: DERP upgrade request: {error}"))?;
                writer
                    .flush()
                    .map_err(|error| format!("tailscale: DERP upgrade flush: {error}"))?;
                (Box::new(stream), Box::new(writer))
            };
        writer.arm_write(crate::budgets::RELAY_POLL);
        let (status, _headers, rest) = control::read_head(&mut *reader, deadline)?;
        if status != 101 {
            return Err(format!("tailscale: DERP upgrade returned {status}"));
        }
        let mut reader = PrefixReader::new(rest, reader);
        let server_key = handshake_with_mesh(&mut reader, &mut *writer, key, mesh_key, deadline)?;
        Ok(Self {
            reader: Box::new(reader),
            writer,
            server_key,
            node_key: key.public,
        })
    }

    pub(crate) fn watch_connections(&mut self, deadline: Instant) -> Result<(), String> {
        self.writer.arm_write(crate::budgets::RELAY_POLL);
        write_frame(&mut *self.writer, FRAME_WATCH_CONNS, &[], deadline)
    }

    pub(crate) fn forward_packet(
        &mut self,
        src: [u8; 32],
        dst: [u8; 32],
        payload: &[u8],
        deadline: Instant,
    ) -> Result<(), String> {
        if payload.len() > MAX_PACKET_SIZE {
            return Err("tailscale: DERP packet is too large".to_owned());
        }
        self.writer.arm_write(crate::budgets::RELAY_POLL);
        write_frame(
            &mut *self.writer,
            FRAME_FORWARD_PACKET,
            &[&src, &dst, payload],
            deadline,
        )
    }

    pub(crate) fn close_peer(&mut self, target: [u8; 32], deadline: Instant) -> Result<(), String> {
        self.writer.arm_write(crate::budgets::RELAY_POLL);
        write_frame(&mut *self.writer, FRAME_CLOSE_PEER, &[&target], deadline)
    }

    pub(crate) fn send_packet(
        &mut self,
        dest: [u8; 32],
        payload: &[u8],
        deadline: Instant,
    ) -> Result<(), String> {
        if payload.len() > MAX_PACKET_SIZE {
            return Err("tailscale: DERP packet is too large".to_owned());
        }
        self.writer.arm_write(crate::budgets::RELAY_POLL);
        write_frame(
            &mut *self.writer,
            FRAME_SEND_PACKET,
            &[&dest, payload],
            deadline,
        )
    }

    fn send_pong(&mut self, payload: [u8; 8], deadline: Instant) -> Result<(), String> {
        self.writer.arm_write(crate::budgets::RELAY_POLL);
        write_frame(&mut *self.writer, FRAME_PONG, &[&payload], deadline)
    }

    pub(crate) fn receive(&mut self, deadline: Instant) -> Result<DerpEvent, String> {
        self.receive_step(deadline)?
            .ok_or_else(|| "tailscale: DERP read timed out".to_owned())
    }

    pub(crate) fn receive_step(&mut self, deadline: Instant) -> Result<Option<DerpEvent>, String> {
        loop {
            let mut frame = match read_frame(&mut *self.reader, deadline)? {
                FrameRead::Frame(frame) => frame,
                FrameRead::Eof => return Ok(Some(DerpEvent::Closed)),
                FrameRead::Timeout => return Ok(None),
            };
            match frame.kind {
                FRAME_KEEP_ALIVE | FRAME_NOTE_PREFERRED => {}
                FRAME_PING => {
                    if frame.body.len() != 8 {
                        return Err("tailscale: DERP ping has the wrong length".to_owned());
                    }
                    let mut payload = [0u8; 8];
                    payload.copy_from_slice(&frame.body);
                    self.send_pong(payload, deadline)?;
                }
                FRAME_RECV_PACKET => {
                    if frame.body.len() < 32 {
                        return Err("tailscale: DERP recv packet has no source".to_owned());
                    }
                    let src = parse_public(&frame.body[..32])?;
                    let length = frame.body.len() - 32;
                    if length > MAX_PACKET_SIZE {
                        return Err("tailscale: DERP packet is too large".to_owned());
                    }
                    frame.body.copy_within(32.., 0);
                    frame.body.truncate(length);
                    return Ok(Some(DerpEvent::Packet {
                        src,
                        payload: frame.body,
                    }));
                }
                FRAME_PEER_GONE => {
                    if frame.body.len() < 33 {
                        return Err("tailscale: DERP peer gone has the wrong length".to_owned());
                    }
                    return Ok(Some(DerpEvent::PeerGone {
                        key: parse_public(&frame.body[..32])?,
                        reason: frame.body[32],
                    }));
                }
                FRAME_PEER_PRESENT => {
                    if frame.body.len() < 50 {
                        return Err("tailscale: DERP peer present has the wrong length".to_owned());
                    }
                    let key = parse_public(&frame.body[..32])?;
                    let mut bytes = [0u8; 16];
                    bytes.copy_from_slice(&frame.body[32..48]);
                    let ip = if bytes[..12] == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff] {
                        IpAddr::V4(Ipv4Addr::new(bytes[12], bytes[13], bytes[14], bytes[15]))
                    } else {
                        IpAddr::V6(Ipv6Addr::from(bytes))
                    };
                    let port = u16::from_be_bytes([frame.body[48], frame.body[49]]);
                    let flags = frame.body.get(50).copied().unwrap_or(1);
                    return Ok(Some(DerpEvent::PeerPresent {
                        key,
                        addr: SocketAddr::new(ip, port),
                        flags,
                    }));
                }
                FRAME_HEALTH => {
                    let text = String::from_utf8_lossy(&frame.body).into_owned();
                    return Ok(Some(DerpEvent::Health(text)));
                }
                FRAME_RESTARTING => {
                    if frame.body.len() != 8 {
                        return Err("tailscale: DERP restart has the wrong length".to_owned());
                    }
                    return Ok(Some(DerpEvent::Restarting {
                        reconnect: be_u32(&frame.body[..4]),
                        total: be_u32(&frame.body[4..]),
                    }));
                }
                kind => {
                    return Err(format!(
                        "tailscale: DERP server sent unexpected frame 0x{kind:02x}"
                    ));
                }
            }
        }
    }
}

pub(crate) fn relay_probes(map: &DerpMap) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    for region in map.regions.values() {
        for node in &region.nodes {
            if let Some(ip) = node.ipv4 {
                let address = SocketAddr::new(std::net::IpAddr::V4(ip), node.port);
                if !out.contains(&address) {
                    out.push(address);
                }
            }
            if let Some(ip) = node.ipv6 {
                let address = SocketAddr::new(std::net::IpAddr::V6(ip), node.port);
                if !out.contains(&address) {
                    out.push(address);
                }
            }
            if node.ipv4.is_none()
                && node.ipv6.is_none()
                && let Ok((_, address)) = resolve(node)
                && !out.contains(&address)
            {
                out.push(address);
            }
        }
    }
    out
}

pub(crate) fn stun_probes(map: &DerpMap) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    for region in map.regions.values() {
        for node in &region.nodes {
            let port = node.stun_port.unwrap_or(3478);
            for ip in [node.ipv4.map(IpAddr::V4), node.ipv6.map(IpAddr::V6)]
                .into_iter()
                .flatten()
            {
                let address = SocketAddr::new(ip, port);
                if !out.contains(&address) {
                    out.push(address);
                }
            }
            if node.ipv4.is_none()
                && node.ipv6.is_none()
                && let Ok((_, address)) = resolve(node)
            {
                let address = SocketAddr::new(address.ip(), port);
                if !out.contains(&address) {
                    out.push(address);
                }
            }
        }
    }
    out
}

pub(crate) enum RelayAction {
    Drop,
    Deliver,
    Reply(Vec<u8>),
}

pub(crate) trait RelayHook: Send + Sync {
    fn incoming(&self, region: u32, source: [u8; 32], packet: &[u8]) -> RelayAction {
        let _ = (region, source, packet);
        RelayAction::Deliver
    }

    fn outgoing(&self, region: u32) -> Option<([u8; 32], Vec<u8>)> {
        let _ = region;
        None
    }
}

pub(crate) struct RelayDirectory {
    targets: RwLock<HashMap<SocketAddr, (u32, [u8; 32])>>,
    reverse: RwLock<HashMap<[u8; 32], SocketAddr>>,
}

impl RelayDirectory {
    pub(crate) fn new(targets: HashMap<SocketAddr, (u32, [u8; 32])>) -> Self {
        let reverse = targets
            .iter()
            .map(|(endpoint, (_, node_key))| (*node_key, *endpoint))
            .collect();
        Self {
            targets: RwLock::new(targets),
            reverse: RwLock::new(reverse),
        }
    }

    pub(crate) fn add(&self, endpoint: SocketAddr, region: u32, node_key: [u8; 32]) {
        self.targets
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(endpoint, (region, node_key));
        self.reverse
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(node_key, endpoint);
    }

    fn target(&self, endpoint: SocketAddr) -> Option<(u32, [u8; 32])> {
        self.targets
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&endpoint)
            .copied()
    }

    fn endpoint(&self, node_key: [u8; 32]) -> Option<SocketAddr> {
        self.reverse
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&node_key)
            .copied()
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn_relay(
    uplink: Receiver<(SocketAddr, Vec<u8>)>,
    downlink: &SyncSender<(SocketAddr, Vec<u8>)>,
    targets: HashMap<SocketAddr, (u32, [u8; 32])>,
    map: &DerpMap,
    key: &KeyPair,
    relay: Option<&Arc<RelayServer>>,
    relay_client: Option<&Arc<PeerRelayClient>>,
    hook: Option<Arc<dyn RelayHook>>,
) {
    let regions: BTreeSet<u32> = targets.values().map(|(region, _)| *region).collect();
    let directory = Arc::new(RelayDirectory::new(targets));
    spawn_relay_directory(
        uplink,
        downlink,
        directory,
        regions,
        map,
        key,
        relay,
        relay_client,
        hook,
    );
}

#[allow(clippy::too_many_arguments, clippy::needless_pass_by_value)]
pub(crate) fn spawn_relay_directory(
    uplink: Receiver<(SocketAddr, Vec<u8>)>,
    downlink: &SyncSender<(SocketAddr, Vec<u8>)>,
    directory: Arc<RelayDirectory>,
    regions: BTreeSet<u32>,
    map: &DerpMap,
    key: &KeyPair,
    relay: Option<&Arc<RelayServer>>,
    relay_client: Option<&Arc<PeerRelayClient>>,
    hook: Option<Arc<dyn RelayHook>>,
) {
    let active: Vec<(u32, Vec<DerpNode>)> = regions
        .into_iter()
        .filter_map(|region| {
            let nodes: Vec<DerpNode> = map.nodes(region).into_iter().cloned().collect();
            (!nodes.is_empty()).then_some((region, nodes))
        })
        .collect();
    if active.is_empty() {
        return;
    }
    if active.len() == 1 {
        let (region, nodes) = active.into_iter().next().expect("one active region");
        let node_key = key.clone();
        let downlink = downlink.clone();
        let directory = Arc::clone(&directory);
        let relay = relay.cloned();
        let relay_client = relay_client.cloned();
        let hook = hook.clone();
        if std::thread::Builder::new()
            .name(format!("ferrox-derp-{region}"))
            .spawn(move || {
                relay_region(
                    region,
                    &nodes,
                    &node_key,
                    &RegionInbox::Direct(uplink),
                    &downlink,
                    &directory,
                    relay.as_ref(),
                    relay_client.as_ref(),
                    hook.as_ref(),
                );
            })
            .is_err()
        {
            eprintln!("tailscale: cannot start the DERP relay thread");
        }
        return;
    }
    let mut senders = HashMap::new();
    for (region, nodes) in active {
        let (tx, rx) = std::sync::mpsc::sync_channel(RELAY_DEPTH);
        let node_key = key.clone();
        let out = downlink.clone();
        let directory = Arc::clone(&directory);
        let relay = relay.cloned();
        let relay_client = relay_client.cloned();
        let hook = hook.clone();
        let spawned = std::thread::Builder::new()
            .name(format!("ferrox-derp-{region}"))
            .spawn(move || {
                relay_region(
                    region,
                    &nodes,
                    &node_key,
                    &RegionInbox::Packets(rx),
                    &out,
                    &directory,
                    relay.as_ref(),
                    relay_client.as_ref(),
                    hook.as_ref(),
                );
            });
        if spawned.is_ok() {
            senders.insert(region, tx);
        }
    }
    if senders.is_empty() {
        return;
    }
    let spawned = std::thread::Builder::new()
        .name("ferrox-derp".to_owned())
        .spawn(move || {
            loop {
                match uplink.recv_timeout(Duration::from_millis(50)) {
                    Ok((endpoint, payload)) => {
                        let Some((region, node_key)) = directory.target(endpoint) else {
                            continue;
                        };
                        if let Some(sender) = senders.get(&region) {
                            let _ = sender.send((node_key, payload));
                        }
                    }
                    Err(RecvTimeoutError::Timeout) => {}
                    Err(RecvTimeoutError::Disconnected) => break,
                }
            }
        });
    if spawned.is_err() {
        eprintln!("tailscale: cannot start the DERP relay dispatcher");
    }
}

type RelayPacket = ([u8; 32], Vec<u8>);

enum RegionInbox {
    Direct(Receiver<(SocketAddr, Vec<u8>)>),
    Packets(Receiver<RelayPacket>),
}

impl RegionInbox {
    fn try_recv(&self, region: u32, directory: &RelayDirectory) -> Result<Option<RelayPacket>, ()> {
        match self {
            Self::Packets(rx) => match rx.try_recv() {
                Ok(packet) => Ok(Some(packet)),
                Err(TryRecvError::Empty) => Ok(None),
                Err(TryRecvError::Disconnected) => Err(()),
            },
            Self::Direct(rx) => loop {
                match rx.try_recv() {
                    Ok((endpoint, payload)) => {
                        if let Some((target_region, node_key)) = directory.target(endpoint)
                            && target_region == region
                        {
                            return Ok(Some((node_key, payload)));
                        }
                    }
                    Err(TryRecvError::Empty) => return Ok(None),
                    Err(TryRecvError::Disconnected) => return Err(()),
                }
            },
        }
    }
}

fn send_relay_packet(
    client: &mut DerpClient,
    pending: &mut VecDeque<([u8; 32], Vec<u8>)>,
    packet: ([u8; 32], Vec<u8>),
) -> Option<String> {
    let (dest, payload) = packet;
    if let Err(error) = client.send_packet(dest, &payload, Instant::now() + Duration::from_secs(5))
    {
        pending.push_front((dest, payload));
        return Some(error);
    }
    None
}

#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
fn relay_region(
    region: u32,
    nodes: &[DerpNode],
    key: &KeyPair,
    out: &RegionInbox,
    downlink: &SyncSender<(SocketAddr, Vec<u8>)>,
    directory: &RelayDirectory,
    relay: Option<&Arc<RelayServer>>,
    relay_client: Option<&Arc<PeerRelayClient>>,
    hook: Option<&Arc<dyn RelayHook>>,
) {
    let mut client: Option<DerpClient> = None;
    let mut preferred = 0usize;
    let mut warned = false;
    let mut pending = VecDeque::new();
    loop {
        if client.is_none() {
            if pending.is_empty() {
                match out.try_recv(region, directory) {
                    Ok(Some(packet)) => pending.push_back(packet),
                    Ok(None) => {}
                    Err(()) => return,
                }
            }
            let mut connected = None;
            for offset in 0..nodes.len() {
                let index = (preferred + offset) % nodes.len();
                let node = &nodes[index];
                match DerpClient::connect(node, key, Instant::now() + Duration::from_secs(10)) {
                    Ok(connected_client) => {
                        connected = Some((index, connected_client));
                        break;
                    }
                    Err(error) => {
                        if !warned {
                            eprintln!("tailscale: cannot connect to DERP `{}`: {error}", node.name);
                        }
                    }
                }
            }
            if let Some((index, connected_client)) = connected {
                preferred = index;
                warned = false;
                client = Some(connected_client);
            } else {
                warned = true;
                std::thread::sleep(Duration::from_millis(500));
                continue;
            }
        }
        let mut send_error = None;
        if let Some(packet) = hook.and_then(|hook| hook.outgoing(region)) {
            pending.push_back(packet);
        }
        if let Some(current) = client.as_mut() {
            while let Some(packet) = pending.pop_front() {
                send_error = send_relay_packet(current, &mut pending, packet);
                if send_error.is_some() {
                    break;
                }
            }
            if send_error.is_none() {
                loop {
                    match out.try_recv(region, directory) {
                        Ok(Some(packet)) => {
                            send_error = send_relay_packet(current, &mut pending, packet);
                            if send_error.is_some() {
                                break;
                            }
                        }
                        Ok(None) => break,
                        Err(()) => return,
                    }
                }
            }
        }
        if let Some(error) = send_error {
            eprintln!("tailscale: DERP send failed: {error}");
            client = None;
            preferred = (preferred + 1) % nodes.len();
            std::thread::sleep(Duration::from_millis(100));
            continue;
        }
        let Some(current) = client.as_mut() else {
            continue;
        };
        match current.receive_step(Instant::now() + Duration::from_millis(5)) {
            Ok(Some(DerpEvent::Packet { src, payload })) => {
                match hook.map(|hook| hook.incoming(region, src, &payload)) {
                    Some(RelayAction::Drop) => continue,
                    Some(RelayAction::Reply(reply)) => {
                        if let Some(error) = send_relay_packet(current, &mut pending, (src, reply))
                        {
                            eprintln!("tailscale: DERP send failed: {error}");
                            client = None;
                            preferred = (preferred + 1) % nodes.len();
                            std::thread::sleep(Duration::from_millis(100));
                        }
                        continue;
                    }
                    Some(RelayAction::Deliver) | None => {}
                }
                if relay_client.is_some_and(|client| client.handle_derp(src, &payload)) {
                    continue;
                }
                if let Some(reply) = relay.and_then(|relay| relay.handle_derp(src, &payload)) {
                    if let Some(error) = send_relay_packet(current, &mut pending, (src, reply)) {
                        eprintln!("tailscale: DERP send failed: {error}");
                        client = None;
                        preferred = (preferred + 1) % nodes.len();
                        std::thread::sleep(Duration::from_millis(100));
                    }
                    continue;
                }
                if let Some(endpoint) = directory.endpoint(src)
                    && downlink.send((endpoint, payload)).is_err()
                {
                    return;
                }
            }
            Ok(Some(DerpEvent::Closed | DerpEvent::Restarting { .. })) => {
                client = None;
                preferred = (preferred + 1) % nodes.len();
                std::thread::sleep(Duration::from_millis(100));
            }
            Ok(Some(DerpEvent::Health(text))) => {
                eprintln!("tailscale: DERP health: {text}");
            }
            Ok(Some(DerpEvent::PeerGone { .. } | DerpEvent::PeerPresent { .. }) | None) => {}
            Err(error) => {
                eprintln!("tailscale: DERP receive failed: {error}");
                client = None;
                preferred = (preferred + 1) % nodes.len();
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::time::Duration;

    fn node_key(seed: u8) -> KeyPair {
        let mut private = [0u8; 32];
        private[0] = seed;
        private[31] = seed.wrapping_mul(17);
        KeyPair::from_private(private)
    }

    #[test]
    fn relay_endpoints_are_stable_virtual_addresses() {
        let first = [7u8; 32];
        let second = [11u8; 32];
        let one = relay_endpoint(&first);
        assert_eq!(one, relay_endpoint(&first));
        assert_ne!(one, relay_endpoint(&second));
        assert!(one.is_ipv4());
        assert!(one.port() >= 0x8000);
        let ip = match one.ip() {
            std::net::IpAddr::V4(ip) => ip,
            std::net::IpAddr::V6(_) => panic!("relay endpoint must be IPv4"),
        };
        assert_eq!(ip.octets()[..2], [0xc6, 0x12 | (first[0] & 1)]);
    }

    #[test]
    fn parses_derp_regions_and_nodes() {
        let value = crate::json::parse(
            r#"{
                "Regions": {
                    "1": {
                        "RegionID": 1,
                        "RegionCode": "nyc",
                        "RegionName": "New York",
                        "Nodes": [
                            {"Name": "1a", "HostName": "derp1.example.com", "IPv4": "192.0.2.10", "DERPPort": 8443, "STUNPort": 3478},
                            {"Name": "1b", "HostName": "stun.example.com", "STUNOnly": true}
                        ]
                    }
                }
            }"#,
        )
        .unwrap();
        let map = DerpMap::parse(&value).unwrap();
        let region = map.regions.get(&1).unwrap();
        assert_eq!(region.code, "nyc");
        assert_eq!(region.nodes.len(), 2);
        let node = map.node(1).unwrap();
        assert_eq!(node.host_name, "derp1.example.com");
        assert_eq!(node.port, 8443);
        assert_eq!(node.stun_port, Some(3478));
        assert_eq!(node.ipv4, Some(Ipv4Addr::new(192, 0, 2, 10)));
        let usable: Vec<&str> = map
            .nodes(1)
            .into_iter()
            .map(|node| node.name.as_str())
            .collect();
        assert_eq!(usable, ["1a"]);
        assert_eq!(map.nodes(2), Vec::<&DerpNode>::new());
    }

    #[test]
    fn handshake_encrypts_client_info_and_reads_server_version() {
        let server = node_key(7);
        let client = node_key(11);
        let server_secret = x25519_dalek::StaticSecret::from(server.private);
        let client_public = x25519_dalek::PublicKey::from(client.public);
        let cipher = CryptoBox::new(&client_public, &server_secret);
        let server_nonce = [3u8; 24];
        let encrypted = cipher.encrypt(&server_nonce, br#"{"version":2}"#).unwrap();
        let mut input = Vec::new();
        write_frame(
            &mut input,
            FRAME_SERVER_KEY,
            &[&DERP_MAGIC, &server.public],
            Instant::now() + Duration::from_secs(1),
        )
        .unwrap();
        write_frame(
            &mut input,
            FRAME_SERVER_INFO,
            &[&server_nonce, &encrypted],
            Instant::now() + Duration::from_secs(1),
        )
        .unwrap();
        let mut reader = Cursor::new(input);
        let mut output = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(1);
        let server_key = handshake(&mut reader, &mut output, &client, deadline).unwrap();
        assert_eq!(server_key, server.public);
        let mut output = Cursor::new(output);
        let FrameRead::Frame(frame) = read_frame(&mut output, deadline).unwrap() else {
            panic!("expected the client info frame");
        };
        assert_eq!(frame.kind, FRAME_CLIENT_INFO);
        assert_eq!(&frame.body[..32], &client.public);
        let mut nonce = [0u8; 24];
        nonce.copy_from_slice(&frame.body[32..56]);
        let server_cipher = CryptoBox::new(
            &x25519_dalek::PublicKey::from(client.public),
            &x25519_dalek::StaticSecret::from(server.private),
        );
        let plain = server_cipher.decrypt(&nonce, &frame.body[56..]).unwrap();
        assert!(
            std::str::from_utf8(&plain)
                .unwrap()
                .contains("\"version\":2")
        );
    }

    #[test]
    fn echoes_ping_and_returns_packets() {
        let deadline = Instant::now() + Duration::from_secs(1);
        let mut input = Vec::new();
        let ping = [1u8, 2, 3, 4, 5, 6, 7, 8];
        write_frame(&mut input, FRAME_PING, &[&ping], deadline).unwrap();
        let dest = [9u8; 32];
        write_frame(&mut input, FRAME_RECV_PACKET, &[&dest, b"hello"], deadline).unwrap();
        let capture = CaptureWriter {
            bytes: Arc::new(std::sync::Mutex::new(Vec::new())),
        };
        let written = Arc::clone(&capture.bytes);
        let mut client = DerpClient {
            reader: Box::new(Cursor::new(input)),
            writer: Box::new(capture),
            server_key: [0; 32],
            node_key: [0; 32],
        };
        match client.receive(deadline).unwrap() {
            DerpEvent::Packet { src, payload } => {
                assert_eq!(src, dest);
                assert_eq!(payload, b"hello");
            }
            other => panic!("unexpected event: {other:?}"),
        }
        let written = written.lock().unwrap().clone();
        let mut written = Cursor::new(written);
        let FrameRead::Frame(frame) = read_frame(&mut written, deadline).unwrap() else {
            panic!("expected the pong frame");
        };
        assert_eq!(frame.kind, FRAME_PONG);
        assert_eq!(frame.body, vec![1, 2, 3, 4, 5, 6, 7, 8]);
    }

    struct CaptureWriter {
        bytes: Arc<std::sync::Mutex<Vec<u8>>>,
    }

    impl Write for CaptureWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.bytes.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl FrameWrite for CaptureWriter {
        fn write_slices(&mut self, parts: &[&[u8]]) -> bool {
            for part in parts {
                self.bytes.lock().unwrap().extend_from_slice(part);
            }
            true
        }
    }
}
