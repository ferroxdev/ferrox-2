#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TryRecvError, TrySendError};
use std::time::{Duration, Instant};

use crate::json::Json;
use crate::proxy::FrameWrite;
use crate::psiphon_box::CryptoBox;

use super::control::{self, PrefixReader};
use super::keys::KeyPair;

const FRAME_SERVER_KEY: u8 = 0x01;
const FRAME_CLIENT_INFO: u8 = 0x02;
const FRAME_SERVER_INFO: u8 = 0x03;
const FRAME_SEND_PACKET: u8 = 0x04;
const FRAME_RECV_PACKET: u8 = 0x05;
const FRAME_KEEP_ALIVE: u8 = 0x06;
const FRAME_NOTE_PREFERRED: u8 = 0x07;
const FRAME_PEER_GONE: u8 = 0x08;
const FRAME_PING: u8 = 0x12;
const FRAME_PONG: u8 = 0x13;
const FRAME_HEALTH: u8 = 0x14;
const FRAME_RESTARTING: u8 = 0x15;

const HEADER_LEN: usize = 5;
const MAX_FRAME_BODY: usize = (1 << 20) + 64;
const MAX_PACKET_SIZE: usize = 64 << 10;
const PROTOCOL_VERSION: u32 = 2;
const SERVER_INFO_DEFAULT_PORT: u16 = 443;
const DERP_MAGIC: [u8; 8] = [0x44, 0x45, 0x52, 0x50, 0xf0, 0x9f, 0x94, 0x91];
const CLIENT_INFO_BODY: &[u8] =
    br#"{"can_ack_pings":false,"is_prober":false,"mesh_key":"none","version":2}"#;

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
    pub(crate) ipv4: Option<Ipv4Addr>,
    pub(crate) ipv6: Option<Ipv6Addr>,
    pub(crate) port: u16,
    pub(crate) stun_port: Option<u16>,
    pub(crate) stun_only: bool,
    pub(crate) can_port_80: bool,
}

#[derive(Debug)]
pub(crate) enum DerpEvent {
    Packet { src: [u8; 32], payload: Vec<u8> },
    PeerGone { key: [u8; 32], reason: u8 },
    Health(String),
    Restarting { reconnect: u32, total: u32 },
    Closed,
}

struct Frame {
    kind: u8,
    body: Vec<u8>,
}

fn health_string(body: Vec<u8>) -> String {
    match String::from_utf8(body) {
        Ok(text) => text,
        Err(error) => String::from_utf8_lossy(error.as_bytes()).into_owned(),
    }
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

fn tls_config(server_name: &str) -> ferrox_core::tls::TlsConfig {
    ferrox_core::tls::TlsConfig {
        server_name: server_name.to_owned(),
        roots: crate::quic::system_roots(),
        alpn: Arc::from(vec![b"http/1.1".to_vec()]),
        ..Default::default()
    }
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
    mut buf: &mut [u8],
    deadline: Instant,
) -> Result<ReadStatus, String> {
    let total = buf.len();
    while !buf.is_empty() {
        let at = total - buf.len();
        match reader.read(buf) {
            Ok(0) if at == 0 => return Ok(ReadStatus::Eof),
            Ok(0) => return Err("tailscale: DERP stream ended mid-frame".to_owned()),
            Ok(count) => buf = &mut buf[count..],
            Err(error) if is_wait(&error) => {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    if at == 0 {
                        return Ok(ReadStatus::Timeout);
                    }
                    return Err("tailscale: DERP read timed out mid-frame".to_owned());
                }
                std::thread::sleep(left.min(crate::budgets::RELAY_POLL));
            }
            Err(error) => return Err(format!("tailscale: DERP read: {error}")),
        }
    }
    Ok(ReadStatus::Complete)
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

fn write_frame<W: Write + ?Sized>(
    writer: &mut W,
    kind: u8,
    parts: &[&[u8]],
    deadline: Instant,
) -> Result<(), String> {
    let length: usize = parts.iter().map(|part| part.len()).sum();
    if length > MAX_FRAME_BODY {
        return Err("tailscale: DERP frame is too large".to_owned());
    }
    let length =
        u32::try_from(length).map_err(|_| "tailscale: DERP frame is too large".to_owned())?;
    let mut header = [0u8; HEADER_LEN];
    header[0] = kind;
    header[1..].copy_from_slice(&length.to_be_bytes());
    write_all_until(writer, &header, deadline)?;
    for part in parts {
        write_all_until(writer, part, deadline)?;
    }
    writer
        .flush()
        .map_err(|error| format!("tailscale: DERP flush: {error}"))
}

enum FrameRead {
    Frame(Frame),
    Eof,
    Timeout,
}

fn read_frame<R: Read + ?Sized>(reader: &mut R, deadline: Instant) -> Result<FrameRead, String> {
    let mut header = [0u8; HEADER_LEN];
    match read_exact_until(reader, &mut header, deadline)? {
        ReadStatus::Eof => return Ok(FrameRead::Eof),
        ReadStatus::Timeout => return Ok(FrameRead::Timeout),
        ReadStatus::Complete => {}
    }
    let length = u32::from_be_bytes([header[1], header[2], header[3], header[4]]);
    let length = usize::try_from(length).map_err(|_| "tailscale: DERP frame length".to_owned())?;
    if length > MAX_FRAME_BODY {
        return Err("tailscale: DERP frame is too large".to_owned());
    }
    let mut body = vec![0u8; length];
    if length != 0
        && !matches!(
            read_exact_until(reader, &mut body, deadline)?,
            ReadStatus::Complete
        )
    {
        return Err("tailscale: DERP stream ended mid-frame".to_owned());
    }
    Ok(FrameRead::Frame(Frame {
        kind: header[0],
        body,
    }))
}

fn parse_public(bytes: &[u8]) -> Result<[u8; 32], String> {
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
        .encrypt(&nonce, CLIENT_INFO_BODY)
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
        let config = tls_config(&host);
        let Some(mut session) =
            crate::proxy::dial_tls_session_until(&address, &config, None, Some(deadline))
        else {
            return Err(format!("tailscale: DERP TLS handshake to `{host}` failed"));
        };
        let authority = if node.port == 443 {
            host.clone()
        } else {
            format!("{host}:{}", node.port)
        };
        let request = format!(
            "GET /derp HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: ferrox\r\nConnection: Upgrade\r\nUpgrade: DERP\r\nContent-Length: 0\r\n\r\n"
        );
        session
            .write_all(request.as_bytes())
            .map_err(|error| format!("tailscale: DERP upgrade request: {error}"))?;
        session
            .flush()
            .map_err(|error| format!("tailscale: DERP upgrade flush: {error}"))?;
        let Some((mut reader, mut writer)) = crate::proxy::tls_client_halves(session) else {
            return Err("tailscale: DERP TLS split failed".to_owned());
        };
        writer.arm_write(crate::budgets::RELAY_POLL);
        let (status, _headers, rest) = control::read_head(&mut *reader, deadline)?;
        if status != 101 {
            return Err(format!("tailscale: DERP upgrade returned {status}"));
        }
        let mut reader = PrefixReader::new(rest, reader);
        let server_key = handshake(&mut reader, &mut *writer, key, deadline)?;
        Ok(Self {
            reader: Box::new(reader),
            writer,
            server_key,
            node_key: key.public,
        })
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

    fn receive_step(&mut self, deadline: Instant) -> Result<Option<DerpEvent>, String> {
        loop {
            let frame = match read_frame(&mut *self.reader, deadline)? {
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
                    let payload = frame.body[32..].to_vec();
                    if payload.len() > MAX_PACKET_SIZE {
                        return Err("tailscale: DERP packet is too large".to_owned());
                    }
                    return Ok(Some(DerpEvent::Packet { src, payload }));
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
                FRAME_HEALTH => {
                    return Ok(Some(DerpEvent::Health(health_string(frame.body))));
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

pub(crate) fn spawn_relay(
    uplink: Receiver<(SocketAddr, Vec<u8>)>,
    downlink: &SyncSender<(SocketAddr, Vec<u8>)>,
    targets: HashMap<SocketAddr, (u32, [u8; 32])>,
    map: &DerpMap,
    key: &KeyPair,
) {
    let mut regions = BTreeSet::new();
    let mut reverse = HashMap::new();
    for (endpoint, (region, node_key)) in &targets {
        regions.insert(*region);
        reverse.insert(*node_key, *endpoint);
    }
    let reverse = Arc::new(reverse);
    let mut senders = HashMap::new();
    for region in regions {
        let nodes: Vec<DerpNode> = map.nodes(region).into_iter().cloned().collect();
        if nodes.is_empty() {
            continue;
        }
        let (tx, rx) = std::sync::mpsc::sync_channel(256);
        let node_key = key.clone();
        let out = downlink.clone();
        let reverse = Arc::clone(&reverse);
        let spawned = std::thread::Builder::new()
            .name(format!("ferrox-derp-{region}"))
            .spawn(move || relay_region(&nodes, &node_key, &rx, &out, &reverse));
        if spawned.is_ok() {
            senders.insert(region, tx);
        }
    }
    if senders.is_empty() {
        return;
    }
    let targets = Arc::new(targets);
    let spawned = std::thread::Builder::new()
        .name("ferrox-derp".to_owned())
        .spawn(move || {
            loop {
                match uplink.recv_timeout(Duration::from_millis(50)) {
                    Ok((endpoint, payload)) => {
                        let Some((region, node_key)) = targets.get(&endpoint) else {
                            continue;
                        };
                        if let Some(sender) = senders.get(region) {
                            let _ = sender.try_send((*node_key, payload));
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

fn relay_region(
    nodes: &[DerpNode],
    key: &KeyPair,
    out: &Receiver<([u8; 32], Vec<u8>)>,
    downlink: &SyncSender<(SocketAddr, Vec<u8>)>,
    reverse: &HashMap<[u8; 32], SocketAddr>,
) {
    let mut client: Option<DerpClient> = None;
    let mut preferred = 0usize;
    let mut warned = false;
    let mut pending = VecDeque::new();
    loop {
        if client.is_none() {
            if pending.is_empty() {
                match out.try_recv() {
                    Ok(packet) => pending.push_back(packet),
                    Err(TryRecvError::Empty) => {}
                    Err(TryRecvError::Disconnected) => return,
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
        if let Some(current) = client.as_mut() {
            while let Some(packet) = pending.pop_front() {
                send_error = send_relay_packet(current, &mut pending, packet);
                if send_error.is_some() {
                    break;
                }
            }
            if send_error.is_none() {
                loop {
                    match out.try_recv() {
                        Ok(packet) => {
                            send_error = send_relay_packet(current, &mut pending, packet);
                            if send_error.is_some() {
                                break;
                            }
                        }
                        Err(TryRecvError::Empty) => break,
                        Err(TryRecvError::Disconnected) => return,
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
                if let Some(endpoint) = reverse.get(&src) {
                    match downlink.try_send((*endpoint, payload)) {
                        Ok(()) | Err(TrySendError::Full(_)) => {}
                        Err(TrySendError::Disconnected(_)) => return,
                    }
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
            Ok(Some(DerpEvent::PeerGone { .. }) | None) => {}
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

#[cfg(test)]
mod health_cost {
    use super::health_string;

    const HEALTH: &str =
        "{\"health\":\"ok\",\"detail\":\"the relay is reachable and serving peers\"}";

    #[allow(clippy::needless_pass_by_value)]
    fn old_health(body: Vec<u8>) -> String {
        String::from_utf8_lossy(&body).into_owned()
    }

    #[inline(never)]
    fn health_fast(rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let body = std::hint::black_box(HEALTH.as_bytes().to_vec());
            total = total.wrapping_add(health_string(body).len());
        }
        total
    }

    #[inline(never)]
    fn health_old(rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let body = std::hint::black_box(HEALTH.as_bytes().to_vec());
            total = total.wrapping_add(old_health(body).len());
        }
        total
    }

    #[test]
    fn the_derp_health_body_costs_one_buffer() {
        assert_eq!(health_fast(4), health_old(4));
        let want = old_health(HEALTH.as_bytes().to_vec());
        let (text, counts) =
            ferrox_core::alloc_count::measure(|| health_string(HEALTH.as_bytes().to_vec()));
        assert_eq!(text, want);
        assert_eq!(
            counts.allocs, 1,
            "only the caller's buffer is allocated; it moves into the health string: {counts:?}"
        );
        assert_eq!(
            text.capacity(),
            HEALTH.len(),
            "the input-sized buffer is kept"
        );
        let (_, old_counts) =
            ferrox_core::alloc_count::measure(|| old_health(HEALTH.as_bytes().to_vec()));
        assert_eq!(
            old_counts.allocs, 2,
            "the old lossy copy allocated twice: {old_counts:?}"
        );
        for value in [
            b"".as_slice(),
            b"ok",
            b"\xFF",
            b"health\xE2\x82\xAC",
            b"broken\xE2\x82",
        ] {
            let value = value.to_vec();
            assert_eq!(health_string(value.clone()), old_health(value));
        }
    }
}
