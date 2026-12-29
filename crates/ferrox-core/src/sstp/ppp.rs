use std::time::{Duration, Instant};

use sha1::{Digest as _, Sha1};

use super::auth::{AuthConfig, AuthResult, Exchange};

pub const IPV4: u16 = 0x0021;
pub const IPV6: u16 = 0x0057;
pub const COMPRESSED: u16 = 0x00fd;
pub const IPCP: u16 = 0x8021;
pub const IPV6CP: u16 = 0x8057;
pub const CCP: u16 = 0x80fd;
pub const LCP: u16 = 0xc021;
pub const PAP: u16 = 0xc023;
pub const CHAP: u16 = 0xc223;
pub const EAP: u16 = 0xc227;

const CONFIGURE_REQUEST: u8 = 1;
const CONFIGURE_ACK: u8 = 2;
const CONFIGURE_NAK: u8 = 3;
const CONFIGURE_REJECT: u8 = 4;
const TERMINATE_REQUEST: u8 = 5;
const TERMINATE_ACK: u8 = 6;
const CODE_REJECT: u8 = 7;
const PROTOCOL_REJECT: u8 = 8;
const ECHO_REQUEST: u8 = 9;
const ECHO_REPLY: u8 = 10;
const DISCARD_REQUEST: u8 = 11;
const IDENTIFICATION: u8 = 12;
const TIME_REMAINING: u8 = 13;
const RESET_REQUEST: u8 = 14;
const RESET_ACK: u8 = 15;

const RESTART_INTERVAL: Duration = Duration::from_secs(3);
const MAX_CONFIGURE: u8 = 10;

const OPTION_MRU: u8 = 1;
const OPTION_ASYNC_MAP: u8 = 2;
const OPTION_AUTHENTICATION: u8 = 3;
const OPTION_MAGIC: u8 = 5;
const OPTION_PFC: u8 = 7;
const OPTION_ACFC: u8 = 8;
const DEFAULT_MRU: u16 = 1500;
const IPV4_MIN_MTU: u16 = 68;
const IPV6_MIN_MTU: u16 = 1280;

const OPTION_IP_ADDRESSES: u8 = 1;
const OPTION_IP_ADDRESS: u8 = 3;
const OPTION_PRIMARY_DNS: u8 = 129;
const OPTION_SECONDARY_DNS: u8 = 131;
const OPTION_SECONDARY_WINS: u8 = 132;
const OPTION_INTERFACE_ID: u8 = 1;

const OPTION_MPPE: u8 = 18;
const MPPE_STATELESS: u32 = 1 << 24;
const MPPE_56: u32 = 1 << 7;
const MPPE_128: u32 = 1 << 6;
const MPPE_40: u32 = 1 << 5;
const MPPE_FLUSHED: u16 = 0x8000;
const MPPE_ENCRYPTED: u16 = 0x1000;
const MPPE_COUNT_MASK: u16 = 0x0fff;
pub const MPPE_OVERHEAD: u32 = 4;

#[derive(Clone, Copy, Debug, Default)]
pub struct Framing {
    pfc: bool,
    acfc: bool,
}

impl Framing {
    /// Writes the protocol header into a four-byte stack buffer and returns how many bytes it used.
    pub fn header(self, protocol: u16) -> ([u8; 4], usize) {
        if protocol != LCP {
            if self.pfc && protocol < 256 {
                if self.acfc {
                    return ([protocol as u8, 0, 0, 0], 1);
                }
                return ([0xff, 3, protocol as u8, 0], 3);
            }
            if self.acfc {
                return ([(protocol >> 8) as u8, protocol as u8, 0, 0], 2);
            }
        }
        ([0xff, 3, (protocol >> 8) as u8, protocol as u8], 4)
    }
}

pub(crate) fn encode_packet_frame(framing: Framing, protocol: u16, payload: &[u8]) -> Vec<u8> {
    let (header, len) = framing.header(protocol);
    let mut frame = Vec::with_capacity(len + payload.len());
    frame.extend_from_slice(&header[..len]);
    frame.extend_from_slice(payload);
    frame
}

pub(crate) fn append_packet_frame(
    framing: Framing,
    protocol: u16,
    payload: &[u8],
    out: &mut Vec<u8>,
) {
    let (header, len) = framing.header(protocol);
    out.reserve(len + payload.len());
    out.extend_from_slice(&header[..len]);
    out.extend_from_slice(payload);
}

fn frame_valid(frame: &[u8]) -> bool {
    let frame = if frame.len() >= 2 && frame[0] == 0xff && frame[1] == 3 {
        &frame[2..]
    } else {
        frame
    };
    if frame.first().is_some_and(|byte| byte & 1 != 0) {
        return true;
    }
    frame.len() >= 2
}

pub fn parse_frame(frame: &[u8]) -> (u16, &[u8]) {
    let frame = if frame.len() >= 2 && frame[0] == 0xff && frame[1] == 3 {
        &frame[2..]
    } else {
        frame
    };
    if frame.first().is_some_and(|byte| byte & 1 != 0) {
        return (u16::from(frame[0]), &frame[1..]);
    }
    if frame.len() < 2 {
        return (0, &[]);
    }
    (u16::from_be_bytes([frame[0], frame[1]]), &frame[2..])
}

fn frame_prefix(frame: &[u8]) -> (u16, usize) {
    let (protocol, payload) = parse_frame(frame);
    (protocol, frame.len() - payload.len())
}

pub(super) fn decode_uncompressed_owned(
    mut frame: Vec<u8>,
    protocol: u16,
    header: usize,
) -> (u16, Vec<u8>) {
    frame.drain(..header);
    (protocol, frame)
}

#[derive(Clone)]
struct PppOption {
    kind: u8,
    value: Vec<u8>,
    raw: Vec<u8>,
}

fn parse_options(mut data: &[u8]) -> Option<Vec<PppOption>> {
    let mut options = Vec::new();
    while !data.is_empty() {
        if data.len() < 2 || data[1] < 2 || usize::from(data[1]) > data.len() {
            return None;
        }
        let size = usize::from(data[1]);
        options.push(PppOption {
            kind: data[0],
            value: data[2..size].to_vec(),
            raw: data[..size].to_vec(),
        });
        data = &data[size..];
    }
    Some(options)
}

fn append_option(dst: &mut Vec<u8>, kind: u8, value: &[u8]) {
    dst.push(kind);
    dst.push((value.len() + 2) as u8);
    dst.extend_from_slice(value);
}

#[derive(Default)]
struct Response {
    nak: Vec<u8>,
    reject: Vec<u8>,
}

impl Response {
    fn reply(self) -> (u8, Vec<u8>) {
        if !self.reject.is_empty() {
            (CONFIGURE_REJECT, self.reject)
        } else if !self.nak.is_empty() {
            (CONFIGURE_NAK, self.nak)
        } else {
            (CONFIGURE_ACK, Vec::new())
        }
    }
}

#[derive(Debug)]
pub struct NetworkOptions {
    pub ipv4: bool,
    pub ipv6: bool,
    pub mppe: bool,
    pub local4: [u8; 4],
    pub peer4: [u8; 4],
    pub local6: Option<[u8; 16]>,
    pub peer6: Option<[u8; 16]>,
    pub dns: Vec<[u8; 4]>,
    pub wins: Vec<[u8; 4]>,
    pub routes: Vec<([u8; 4], u8)>,
}

#[derive(Clone, Debug, Default)]
pub struct Configuration {
    pub mtu: u32,
    pub ipv4_pending: bool,
    pub ipv6_pending: bool,
    pub local4: [u8; 4],
    pub peer4: [u8; 4],
    pub local6: Option<[u8; 16]>,
    pub peer6: Option<[u8; 16]>,
    pub dns: Vec<[u8; 4]>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ControlKind {
    Lcp,
    Ipcp,
    Ipv6cp,
    Ccp,
}

impl ControlKind {
    fn protocol(self) -> u16 {
        match self {
            Self::Lcp => LCP,
            Self::Ipcp => IPCP,
            Self::Ipv6cp => IPV6CP,
            Self::Ccp => CCP,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Stopped,
    Waiting,
    RequestSent,
    AckReceived,
    AckSent,
    Opened,
    Closing,
}

struct Control {
    kind: ControlKind,
    state: State,
    id: u8,
    request_id: u8,
    request_data: Vec<u8>,
    peer_id: u8,
    peer_data: Vec<u8>,
    attempts: u8,
    deadline: Option<Instant>,
}

impl Control {
    fn new(kind: ControlKind) -> Self {
        Self {
            kind,
            state: State::Stopped,
            id: 0,
            request_id: 0,
            request_data: Vec::new(),
            peer_id: 0,
            peer_data: Vec::new(),
            attempts: 0,
            deadline: None,
        }
    }

    fn next_id(&mut self) -> u8 {
        self.id = self.id.wrapping_add(1);
        self.id
    }

    fn opened(&self) -> bool {
        self.state == State::Opened
    }
}

struct LcpOptions {
    server: bool,
    methods: Vec<Vec<u8>>,
    authentication: Option<Vec<u8>>,
    max_mtu: u16,
    local_mru: u16,
    peer_mru: u16,
    magic: [u8; 4],
    local_framing: Framing,
    peer_framing: Framing,
}

impl LcpOptions {
    fn init(config: &AuthConfig, mtu: u32) -> Self {
        let methods = config.options().to_vec();
        let authentication = if config.server {
            methods.first().cloned()
        } else {
            None
        };
        Self {
            server: config.server,
            methods,
            authentication,
            max_mtu: mtu.min(u32::from(u16::MAX)) as u16,
            local_mru: mtu.min(u32::from(u16::MAX)) as u16,
            peer_mru: DEFAULT_MRU,
            magic: random_magic(),
            local_framing: Framing {
                pfc: true,
                acfc: true,
            },
            peer_framing: Framing::default(),
        }
    }

    fn mtu(&self) -> u16 {
        let mru = if self.local_mru == 0 {
            DEFAULT_MRU
        } else {
            self.local_mru
        };
        self.max_mtu.min(mru).min(self.peer_mru)
    }

    fn transmit_mru(&self) -> u16 {
        self.peer_mru.min(DEFAULT_MRU.max(self.max_mtu))
    }

    fn request(&self) -> Vec<u8> {
        let mut data = Vec::new();
        if self.local_mru != 0 {
            append_option(&mut data, OPTION_MRU, &self.local_mru.to_be_bytes());
        }
        if self.server
            && let Some(authentication) = &self.authentication
        {
            append_option(&mut data, OPTION_AUTHENTICATION, authentication);
        }
        if self.magic != [0; 4] {
            append_option(&mut data, OPTION_MAGIC, &self.magic);
        }
        if self.local_framing.pfc {
            append_option(&mut data, OPTION_PFC, &[]);
        }
        if self.local_framing.acfc {
            append_option(&mut data, OPTION_ACFC, &[]);
        }
        data
    }

    fn check(&mut self, options: &[PppOption]) -> (u8, Vec<u8>) {
        let mut reply = Response::default();
        let mut framing = Framing::default();
        let mut authentication = None;
        let mut mru = DEFAULT_MRU;
        for option in options {
            match (option.kind, option.value.len()) {
                (OPTION_MRU, 2) => {
                    mru = u16::from_be_bytes([option.value[0], option.value[1]]);
                    if mru < IPV4_MIN_MTU {
                        append_option(&mut reply.nak, OPTION_MRU, &self.max_mtu.to_be_bytes());
                    }
                }
                (OPTION_ASYNC_MAP, 4) => {}
                (OPTION_AUTHENTICATION, _)
                    if !self.server && !self.methods.is_empty() && authentication.is_none() =>
                {
                    if self.methods.contains(&option.value) {
                        authentication = Some(option.value.clone());
                    } else {
                        append_option(&mut reply.nak, OPTION_AUTHENTICATION, &self.methods[0]);
                    }
                }
                (OPTION_MAGIC, 4) => {
                    let magic: [u8; 4] = option.value[..4].try_into().unwrap_or([0; 4]);
                    if magic == self.magic || magic == [0; 4] {
                        append_option(&mut reply.nak, OPTION_MAGIC, &random_magic());
                    }
                }
                (OPTION_PFC, 0) => framing.pfc = true,
                (OPTION_ACFC, 0) => framing.acfc = true,
                _ => reply.reject.extend_from_slice(&option.raw),
            }
        }
        if reply.nak.is_empty() && reply.reject.is_empty() {
            self.peer_framing = framing;
            self.peer_mru = mru;
            if !self.server {
                self.authentication = authentication;
            }
        }
        reply.reply()
    }

    fn adjust(&mut self, code: u8, options: &[PppOption]) -> Result<(), String> {
        for option in options {
            match option.kind {
                OPTION_MRU => {
                    if code == CONFIGURE_REJECT {
                        self.local_mru = 0;
                    } else if option.value.len() == 2 {
                        let suggestion = u16::from_be_bytes([option.value[0], option.value[1]]);
                        if suggestion >= IPV4_MIN_MTU && suggestion <= self.max_mtu.max(DEFAULT_MRU)
                        {
                            self.local_mru = suggestion;
                        }
                    }
                }
                OPTION_AUTHENTICATION => {
                    if !self.server || self.authentication.is_none() {
                        continue;
                    }
                    let Some(current) = self.authentication.clone() else {
                        continue;
                    };
                    self.methods.retain(|method| method != &current);
                    if self.methods.is_empty() {
                        return Err("no common authentication method".to_owned());
                    }
                    self.authentication = self.methods.first().cloned();
                    if code == CONFIGURE_NAK
                        && self.methods.iter().any(|method| method == &option.value)
                    {
                        self.authentication = Some(option.value.clone());
                    }
                }
                OPTION_MAGIC => {
                    if code == CONFIGURE_REJECT {
                        self.magic = [0; 4];
                    } else {
                        self.magic = random_magic();
                    }
                }
                OPTION_PFC => self.local_framing.pfc = false,
                OPTION_ACFC => self.local_framing.acfc = false,
                _ => {}
            }
        }
        Ok(())
    }
}

struct IpcpOptions {
    server: bool,
    local: [u8; 4],
    peer: [u8; 4],
    address_option: u8,
    servers: [[u8; 4]; 4],
    servers_valid: [bool; 4],
    suggested: bool,
}

impl IpcpOptions {
    fn init(options: &NetworkOptions, server: bool) -> Self {
        let mut servers = [[0; 4]; 4];
        let mut servers_valid = [false; 4];
        if server {
            for (index, address) in options.dns.iter().take(2).enumerate() {
                if *address != [0; 4] {
                    servers[index * 2] = *address;
                    servers_valid[index * 2] = true;
                }
            }
            for (index, address) in options.wins.iter().take(2).enumerate() {
                if *address != [0; 4] {
                    servers[index * 2 + 1] = *address;
                    servers_valid[index * 2 + 1] = true;
                }
            }
        } else {
            servers_valid[0] = true;
            servers_valid[2] = true;
        }
        Self {
            server,
            local: if server { options.local4 } else { [0; 4] },
            peer: if server { options.peer4 } else { [0; 4] },
            address_option: OPTION_IP_ADDRESS,
            servers,
            servers_valid,
            suggested: false,
        }
    }

    fn request(&self) -> Vec<u8> {
        let mut data = Vec::new();
        match self.address_option {
            OPTION_IP_ADDRESS => append_option(&mut data, OPTION_IP_ADDRESS, &self.local),
            OPTION_IP_ADDRESSES => {
                let mut value = self.local.to_vec();
                value.extend_from_slice(&self.peer);
                append_option(&mut data, OPTION_IP_ADDRESSES, &value);
            }
            _ => {}
        }
        if !self.server {
            for (index, address) in self.servers.iter().enumerate() {
                if self.servers_valid[index] {
                    append_option(&mut data, OPTION_PRIMARY_DNS + (index as u8), address);
                }
            }
        }
        data
    }

    fn check(&mut self, options: &[PppOption]) -> (u8, Vec<u8>) {
        let mut reply = Response::default();
        let mut peer: Option<[u8; 4]> = None;
        let mut local = self.local;
        for option in options {
            match (option.kind, option.value.len()) {
                (OPTION_IP_ADDRESS, 4) => {
                    let address: [u8; 4] = option.value[..4].try_into().unwrap_or([0; 4]);
                    peer = Some(address);
                    if self.server && address != self.peer {
                        append_option(&mut reply.nak, OPTION_IP_ADDRESS, &self.peer);
                    } else if address == [0; 4] {
                        if self.peer == [0; 4] {
                            reply.reject.extend_from_slice(&option.raw);
                        } else {
                            append_option(&mut reply.nak, OPTION_IP_ADDRESS, &self.peer);
                        }
                    }
                }
                (OPTION_IP_ADDRESSES, 8) => {
                    let first: [u8; 4] = option.value[..4].try_into().unwrap_or([0; 4]);
                    let target: [u8; 4] = option.value[4..8].try_into().unwrap_or([0; 4]);
                    peer = Some(first);
                    if self.server {
                        if first != self.peer || target != local {
                            let mut value = self.peer.to_vec();
                            value.extend_from_slice(&local);
                            append_option(&mut reply.nak, OPTION_IP_ADDRESSES, &value);
                        }
                    } else if first == [0; 4] || target == [0; 4] {
                        reply.reject.extend_from_slice(&option.raw);
                    } else {
                        local = target;
                    }
                }
                (OPTION_PRIMARY_DNS..=OPTION_SECONDARY_WINS, 4) if self.server => {
                    let index = usize::from(option.kind - OPTION_PRIMARY_DNS);
                    let address = self.servers[index];
                    if !self.servers_valid[index] {
                        reply.reject.extend_from_slice(&option.raw);
                    } else if option.value[..4] != address {
                        append_option(&mut reply.nak, option.kind, &address);
                    }
                }
                _ => reply.reject.extend_from_slice(&option.raw),
            }
        }
        if self.server && peer.is_none() && reply.reject.is_empty() && !self.suggested {
            append_option(&mut reply.nak, OPTION_IP_ADDRESS, &self.peer);
            self.suggested = true;
        }
        if reply.reject.is_empty() && reply.nak.is_empty() && !self.server {
            self.local = local;
            if let Some(peer) = peer {
                self.peer = peer;
            }
        }
        reply.reply()
    }

    fn adjust(&mut self, code: u8, options: &[PppOption]) -> Result<(), String> {
        for option in options {
            match option.kind {
                OPTION_IP_ADDRESS | OPTION_IP_ADDRESSES => {
                    if code == CONFIGURE_REJECT {
                        if self.local != [0; 4] {
                            self.address_option = 0;
                        } else if option.kind == OPTION_IP_ADDRESS {
                            self.address_option = OPTION_IP_ADDRESSES;
                        } else {
                            return Err("peer rejected IPv4 address negotiation".to_owned());
                        }
                    } else if !self.server && option.value.len() == 4 {
                        self.local.copy_from_slice(&option.value[..4]);
                        self.address_option = OPTION_IP_ADDRESS;
                    } else if !self.server && option.value.len() == 8 {
                        self.local.copy_from_slice(&option.value[..4]);
                        self.peer.copy_from_slice(&option.value[4..8]);
                        self.address_option = OPTION_IP_ADDRESSES;
                    }
                }
                OPTION_PRIMARY_DNS | OPTION_SECONDARY_DNS if !self.server => {
                    let index = usize::from(option.kind - OPTION_PRIMARY_DNS);
                    if code == CONFIGURE_REJECT
                        || option.value.len() != 4
                        || option.value[..4] == [0; 4]
                    {
                        self.servers[index] = [0; 4];
                        self.servers_valid[index] = false;
                    } else {
                        self.servers[index].copy_from_slice(&option.value[..4]);
                        self.servers_valid[index] = true;
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn configure(&self, config: &mut Configuration) {
        config.local4 = self.local;
        config.peer4 = self.peer;
        for kind in [OPTION_PRIMARY_DNS, OPTION_SECONDARY_DNS] {
            let index = usize::from(kind - OPTION_PRIMARY_DNS);
            let address = self.servers[index];
            if self.servers_valid[index] && address != [0; 4] && !config.dns.contains(&address) {
                config.dns.push(address);
            }
        }
    }
}

struct Ipv6cpOptions {
    local: [u8; 8],
    peer: [u8; 8],
    suggestion: [u8; 8],
}

impl Ipv6cpOptions {
    fn request(&self) -> Vec<u8> {
        let mut data = Vec::new();
        append_option(&mut data, OPTION_INTERFACE_ID, &self.local);
        data
    }

    fn check(&mut self, options: &[PppOption]) -> (u8, Vec<u8>) {
        let mut reply = Response::default();
        let mut peer = [0u8; 8];
        let mut present = false;
        for option in options {
            if option.kind != OPTION_INTERFACE_ID || option.value.len() != 8 || present {
                reply.reject.extend_from_slice(&option.raw);
                continue;
            }
            peer.copy_from_slice(&option.value);
            present = true;
        }
        if !reply.reject.is_empty() {
            return reply.reply();
        }
        if peer == [0; 8] || peer == self.local {
            if !present && self.suggestion != [0; 8] {
                return (CONFIGURE_ACK, Vec::new());
            }
            if present && peer == [0; 8] && self.local == [0; 8] {
                let mut value = Vec::new();
                append_option(&mut value, OPTION_INTERFACE_ID, &peer);
                return (CONFIGURE_REJECT, value);
            }
            self.suggestion = self.peer;
            if self.suggestion == [0; 8] || self.suggestion == self.local {
                self.suggestion = random_interface_id();
            }
            let mut value = Vec::new();
            append_option(&mut value, OPTION_INTERFACE_ID, &self.suggestion);
            return (CONFIGURE_NAK, value);
        }
        self.peer = peer;
        (CONFIGURE_ACK, Vec::new())
    }

    fn adjust(&mut self, code: u8, options: &[PppOption]) -> Result<(), String> {
        for option in options {
            if option.kind != OPTION_INTERFACE_ID {
                continue;
            }
            if code == CONFIGURE_REJECT {
                return Err("peer rejected IPv6 interface identifier".to_owned());
            }
            if option.value.len() == 8 {
                self.local.copy_from_slice(&option.value);
                if self.local == [0; 8] || self.local == self.suggestion || self.local == self.peer
                {
                    self.local = random_interface_id();
                }
            }
        }
        Ok(())
    }
}

struct Rc4 {
    s: [u8; 256],
    i: u8,
    j: u8,
}

impl Rc4 {
    fn new(key: &[u8]) -> Self {
        let mut s = [0u8; 256];
        for (index, byte) in s.iter_mut().enumerate() {
            *byte = index as u8;
        }
        let mut j = 0u8;
        for i in 0..256 {
            j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
            s.swap(i, usize::from(j));
        }
        Self { s, i: 0, j: 0 }
    }

    fn apply(&mut self, data: &mut [u8]) {
        for byte in data {
            self.i = self.i.wrapping_add(1);
            self.j = self.j.wrapping_add(self.s[usize::from(self.i)]);
            self.s.swap(usize::from(self.i), usize::from(self.j));
            let index = self.s[usize::from(self.i)].wrapping_add(self.s[usize::from(self.j)]);
            *byte ^= self.s[usize::from(index)];
        }
    }
}

struct MppeCipher {
    bits: u32,
    count: u16,
    key: Vec<u8>,
    material: Vec<u8>,
    stream: Rc4,
}

impl MppeCipher {
    fn new(bits: u32, start_key: &[u8], lm_key: &[u8]) -> Self {
        let size = if bits & MPPE_128 != 0 { 16 } else { 8 };
        let key_start = if bits & MPPE_128 == 0 && !lm_key.is_empty() {
            lm_key
        } else {
            start_key
        };
        let mut material = vec![0u8; 2 * size + 80];
        let copy = key_start.len().min(size);
        material[..copy].copy_from_slice(&key_start[..copy]);
        material[size + 40..size + 40 + copy].copy_from_slice(&key_start[..copy]);
        for byte in &mut material[2 * size + 40..] {
            *byte = 0xf2;
        }
        let mut cipher = Self {
            bits,
            count: 0,
            key: vec![0u8; size],
            material,
            stream: Rc4::new(&[0]),
        };
        cipher.rekey(true);
        cipher
    }

    fn rekey(&mut self, initial: bool) {
        let mut hash = Sha1::new();
        hash.update(&self.material);
        let digest = hash.finalize();
        let size = self.key.len();
        self.key.copy_from_slice(&digest[..size]);
        if !initial {
            let mut interim = Rc4::new(&self.key);
            interim.apply(&mut self.key);
        }
        if self.bits & MPPE_40 != 0 {
            self.key[..3].copy_from_slice(&[0xd1, 0x26, 0x9e]);
        } else if self.bits & MPPE_56 != 0 {
            self.key[0] = 0xd1;
        }
        self.material[size + 40..size + 40 + size].copy_from_slice(&self.key);
        self.stream = Rc4::new(&self.key);
    }
}

struct Mppe {
    cipher: Option<MppeCipher>,
    reset: bool,
}

impl Mppe {
    fn encrypt(&mut self, protocol: u16, payload: &[u8]) -> Vec<u8> {
        let Some(cipher) = &mut self.cipher else {
            return payload.to_vec();
        };
        let mut flags = cipher.count | MPPE_ENCRYPTED;
        if cipher.bits & MPPE_STATELESS != 0 || self.reset || cipher.count & 0xff == 0xff {
            cipher.rekey(false);
            flags |= MPPE_FLUSHED;
        }
        self.reset = false;
        let mut packet = vec![0u8; MPPE_OVERHEAD as usize + payload.len()];
        packet[..2].copy_from_slice(&flags.to_be_bytes());
        packet[2..4].copy_from_slice(&protocol.to_be_bytes());
        packet[4..].copy_from_slice(payload);
        cipher.stream.apply(&mut packet[2..]);
        cipher.count = (cipher.count + 1) & MPPE_COUNT_MASK;
        packet
    }
}

struct Ccp {
    send_key: Vec<u8>,
    receive_key: Vec<u8>,
    lm_key: Vec<u8>,
    send_bits: u32,
    receive_bits: u32,
    sender: Option<Mppe>,
    receiver: Option<MppeCipher>,
    discard: bool,
}

impl Ccp {
    fn available(&self) -> bool {
        !self.send_key.is_empty() && !self.receive_key.is_empty()
    }

    fn requested(&self) -> bool {
        self.receive_bits != 0 || self.send_bits != 0
    }

    fn select(bits: u32) -> u32 {
        let stateless = bits & MPPE_STATELESS;
        if bits & MPPE_128 != 0 {
            stateless | MPPE_128
        } else if bits & MPPE_56 != 0 {
            stateless | MPPE_56
        } else if bits & MPPE_40 != 0 {
            stateless | MPPE_40
        } else {
            0
        }
    }

    fn prepare(&mut self, options: &[PppOption], active: bool) {
        self.receive_bits = 0;
        if !self.available() {
            return;
        }
        if active {
            self.receive_bits = MPPE_STATELESS | MPPE_128;
            return;
        }
        for option in options {
            if option.kind == OPTION_MPPE && option.value.len() == 4 {
                self.receive_bits = Self::select(u32::from_be_bytes(
                    option.value[..4].try_into().unwrap_or([0; 4]),
                ));
                return;
            }
        }
    }

    fn request(&self) -> Vec<u8> {
        if self.receive_bits == 0 {
            return Vec::new();
        }
        let mut data = Vec::new();
        append_option(&mut data, OPTION_MPPE, &self.receive_bits.to_be_bytes());
        data
    }

    fn check(&mut self, options: &[PppOption]) -> (u8, Vec<u8>) {
        let mut reply = Response::default();
        self.send_bits = 0;
        for option in options {
            if option.kind != OPTION_MPPE
                || option.value.len() != 4
                || !self.available()
                || self.send_bits != 0
            {
                reply.reject.extend_from_slice(&option.raw);
                continue;
            }
            let bits = u32::from_be_bytes(option.value[..4].try_into().unwrap_or([0; 4]));
            self.send_bits = Self::select(bits);
            if bits != self.send_bits {
                append_option(&mut reply.nak, OPTION_MPPE, &self.send_bits.to_be_bytes());
            }
        }
        reply.reply()
    }

    fn adjust(&mut self, code: u8, options: &[PppOption]) {
        if code == CONFIGURE_NAK {
            self.prepare(options, false);
        } else {
            self.receive_bits = 0;
        }
    }

    fn open(&mut self) {
        if self.send_bits != 0 {
            self.sender = Some(Mppe {
                cipher: Some(MppeCipher::new(
                    self.send_bits,
                    &self.send_key,
                    &self.lm_key,
                )),
                reset: false,
            });
        }
        if self.receive_bits != 0 {
            self.receiver = Some(MppeCipher::new(
                self.receive_bits,
                &self.receive_key,
                &self.lm_key,
            ));
        }
    }

    fn close(&mut self) {
        self.sender = None;
        self.receiver = None;
        self.discard = false;
    }
}

pub struct Link {
    now: Instant,
    outbox: Vec<Vec<u8>>,
    controls: [Control; 4],
    lcp_options: LcpOptions,
    ipcp_options: Option<IpcpOptions>,
    ipv6cp_options: Option<Ipv6cpOptions>,
    ccp: Ccp,
    authentication: AuthConfig,
    auth_protocol: u16,
    exchange: Option<Exchange>,
    auth_retry_packet: Vec<u8>,
    auth_retry_attempts: u8,
    auth_retry_deadline: Option<Instant>,
    result: Option<AuthResult>,
    network: bool,
    pending_protocol: u16,
    pending_request: Vec<u8>,
}

impl std::fmt::Debug for Link {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Link")
            .field("authentication", &self.authentication)
            .field("auth_protocol", &self.auth_protocol)
            .field("network", &self.network)
            .field("mtu", &self.lcp_options.mtu())
            .finish_non_exhaustive()
    }
}

const LCP_INDEX: usize = 0;
const IPCP_INDEX: usize = 1;
const IPV6CP_INDEX: usize = 2;
const CCP_INDEX: usize = 3;

impl Link {
    pub fn new(authentication: AuthConfig, mtu: u32, now: Instant) -> Self {
        let lcp_options = LcpOptions::init(&authentication, mtu);
        let mut controls = [
            Control::new(ControlKind::Lcp),
            Control::new(ControlKind::Ipcp),
            Control::new(ControlKind::Ipv6cp),
            Control::new(ControlKind::Ccp),
        ];
        controls[LCP_INDEX].state = State::Stopped;
        Self {
            now,
            outbox: Vec::new(),
            controls,
            lcp_options,
            ipcp_options: None,
            ipv6cp_options: None,
            ccp: Ccp {
                send_key: Vec::new(),
                receive_key: Vec::new(),
                lm_key: Vec::new(),
                send_bits: 0,
                receive_bits: 0,
                sender: None,
                receiver: None,
                discard: false,
            },
            authentication,
            auth_protocol: 0,
            exchange: None,
            auth_retry_packet: Vec::new(),
            auth_retry_attempts: 0,
            auth_retry_deadline: None,
            result: None,
            network: false,
            pending_protocol: 0,
            pending_request: Vec::new(),
        }
    }

    pub fn start(&mut self) -> Result<(), String> {
        self.request(LCP_INDEX)
    }

    pub fn start_network(&mut self, options: &NetworkOptions) -> Result<(), String> {
        let ipv6 = options.ipv6 && self.lcp_options.mtu() >= IPV6_MIN_MTU;
        if !options.ipv4 && !ipv6 {
            return Err(format!(
                "no usable PPP network protocol for MTU {}",
                self.lcp_options.mtu()
            ));
        }
        self.network = true;
        if let Some(result) = &self.result {
            self.ccp.send_key.clone_from(&result.send_key);
            self.ccp.receive_key.clone_from(&result.receive_key);
            self.ccp.lm_key.clone_from(&result.lm_key);
        }
        if options.mppe && self.ccp.available() {
            self.ccp.prepare(&[], true);
            self.request(CCP_INDEX)?;
        }
        if options.ipv4 {
            self.ipcp_options = Some(IpcpOptions::init(options, self.authentication.server));
            self.request(IPCP_INDEX)?;
        }
        if ipv6 {
            let mut local = options
                .local6
                .map(|address| address[8..].try_into().unwrap_or([0; 8]));
            let peer = options
                .peer6
                .map(|address| address[8..].try_into().unwrap_or([0; 8]));
            if self.authentication.server && local.is_none() {
                local = Some(random_interface_id());
            }
            self.ipv6cp_options = Some(Ipv6cpOptions {
                local: local.unwrap_or([0; 8]),
                peer: peer.unwrap_or([0; 8]),
                suggestion: [0; 8],
            });
            self.request(IPV6CP_INDEX)?;
        }
        if self.pending_protocol != 0 {
            let protocol = self.pending_protocol;
            let request = std::mem::take(&mut self.pending_request);
            self.pending_protocol = 0;
            return self.handle(protocol, &request, self.now);
        }
        Ok(())
    }

    pub fn framing(&self) -> Framing {
        self.lcp_options.peer_framing
    }

    pub fn authenticated(&self) -> Option<&AuthResult> {
        self.result.as_ref()
    }

    pub fn mtu(&self) -> u32 {
        u32::from(self.lcp_options.mtu())
    }

    pub fn configuration(&self) -> Configuration {
        let mut config = Configuration {
            mtu: u32::from(self.lcp_options.mtu()),
            ipv4_pending: self.controls[IPCP_INDEX].deadline.is_some(),
            ipv6_pending: self.controls[IPV6CP_INDEX].deadline.is_some(),
            ..Configuration::default()
        };
        if self.ccp.requested() && self.controls[CCP_INDEX].deadline.is_some() {
            config.ipv4_pending = self.controls[IPCP_INDEX].state != State::Stopped;
            config.ipv6_pending = self.controls[IPV6CP_INDEX].state != State::Stopped;
            return config;
        }
        if self.ccp.sender.is_some() {
            config.mtu = config.mtu.saturating_sub(MPPE_OVERHEAD);
        }
        if self.controls[IPCP_INDEX].opened()
            && let Some(options) = &self.ipcp_options
        {
            options.configure(&mut config);
        }
        if self.controls[IPV6CP_INDEX].opened()
            && let Some(options) = &self.ipv6cp_options
        {
            config.local6 = Some(link_local(options.local));
            config.peer6 = Some(link_local(options.peer));
        }
        config
    }

    pub fn deadline(&self) -> Option<Instant> {
        let mut next = self.auth_retry_deadline;
        for control in &self.controls {
            if let Some(deadline) = control.deadline {
                next = Some(next.map_or(deadline, |current| current.min(deadline)));
            }
        }
        next
    }

    pub fn tick(&mut self, now: Instant) -> Result<(), String> {
        self.now = now;
        for index in 0..4 {
            if self.controls[index]
                .deadline
                .is_some_and(|deadline| deadline <= now)
            {
                self.request(index)?;
            }
        }
        if self
            .auth_retry_deadline
            .is_some_and(|deadline| deadline <= now)
        {
            if self.auth_retry_attempts >= MAX_CONFIGURE {
                return Err("PPP authentication timed out".to_owned());
            }
            self.auth_retry_attempts += 1;
            self.auth_retry_deadline = Some(now + RESTART_INTERVAL);
            let packet = self.auth_retry_packet.clone();
            self.send(self.auth_protocol, &packet)?;
        }
        Ok(())
    }

    pub fn terminate(&mut self) -> Result<(), String> {
        self.controls[LCP_INDEX].state = State::Closing;
        self.controls[LCP_INDEX].deadline = None;
        let id = self.controls[LCP_INDEX].next_id();
        self.send_control(LCP, TERMINATE_REQUEST, id, &[])
    }

    pub fn close(&mut self) {
        self.auth_retry_packet.clear();
        self.auth_retry_attempts = 0;
        self.auth_retry_deadline = None;
        self.exchange = None;
    }

    fn send(&mut self, protocol: u16, payload: &[u8]) -> Result<(), String> {
        if payload.len() > usize::from(self.lcp_options.transmit_mru()) {
            return Err(format!(
                "PPP packet exceeds transmit MRU: {} > {}",
                payload.len(),
                self.lcp_options.transmit_mru()
            ));
        }
        let (header, len) = self.lcp_options.peer_framing.header(protocol);
        let mut frame = Vec::with_capacity(len + payload.len());
        frame.extend_from_slice(&header[..len]);
        frame.extend_from_slice(payload);
        self.outbox.push(frame);
        Ok(())
    }

    pub fn poll_output(&mut self) -> Option<Vec<u8>> {
        if self.outbox.is_empty() {
            None
        } else {
            Some(self.outbox.remove(0))
        }
    }

    pub fn encode_packet(&mut self, protocol: u16, payload: &[u8]) -> Vec<u8> {
        let (protocol, encrypted) = if self.ccp.sender.is_some() {
            (COMPRESSED, Some(self.ccp.encrypt(protocol, payload)))
        } else {
            (protocol, None)
        };
        let data = encrypted.as_deref().unwrap_or(payload);
        encode_packet_frame(self.lcp_options.peer_framing, protocol, data)
    }

    /// Appends one framed PPP packet to the caller's window.
    pub fn encode_packet_into(&mut self, protocol: u16, payload: &[u8], out: &mut Vec<u8>) {
        let (protocol, encrypted) = if self.ccp.sender.is_some() {
            (COMPRESSED, Some(self.ccp.encrypt(protocol, payload)))
        } else {
            (protocol, None)
        };
        let data = encrypted.as_deref().unwrap_or(payload);
        append_packet_frame(self.lcp_options.peer_framing, protocol, data, out);
    }

    fn send_control(&mut self, protocol: u16, code: u8, id: u8, data: &[u8]) -> Result<(), String> {
        let mut packet = vec![0u8; 4 + data.len()];
        packet[0] = code;
        packet[1] = id;
        packet[2..4].copy_from_slice(&((4 + data.len()) as u16).to_be_bytes());
        packet[4..].copy_from_slice(data);
        self.send(protocol, &packet)
    }

    fn request(&mut self, index: usize) -> Result<(), String> {
        if self.controls[index].attempts >= MAX_CONFIGURE {
            return self.stop(index, "PPP configuration did not converge");
        }
        if self.controls[index].state != State::AckSent {
            self.controls[index].state = State::RequestSent;
        }
        let id = self.controls[index].next_id();
        self.controls[index].request_id = id;
        let data = match self.controls[index].kind {
            ControlKind::Lcp => self.lcp_options.request(),
            ControlKind::Ipcp => self
                .ipcp_options
                .as_ref()
                .map_or_else(Vec::new, IpcpOptions::request),
            ControlKind::Ipv6cp => self
                .ipv6cp_options
                .as_ref()
                .map_or_else(Vec::new, Ipv6cpOptions::request),
            ControlKind::Ccp => self.ccp.request(),
        };
        self.controls[index].request_data.clone_from(&data);
        self.controls[index].attempts += 1;
        self.controls[index].deadline = Some(self.now + RESTART_INTERVAL);
        let protocol = self.controls[index].kind.protocol();
        self.send_control(protocol, CONFIGURE_REQUEST, id, &data)
    }

    fn stop(&mut self, index: usize, cause: &str) -> Result<(), String> {
        let kind = self.controls[index].kind;
        self.controls[index].state = State::Stopped;
        self.controls[index].deadline = None;
        self.controls[index].attempts = 0;
        match kind {
            ControlKind::Lcp => Err(format!("LCP: {cause}")),
            ControlKind::Ccp => {
                self.ccp.close();
                Ok(())
            }
            ControlKind::Ipcp | ControlKind::Ipv6cp => {
                if self.controls[IPCP_INDEX].state == State::Stopped
                    && self.controls[IPV6CP_INDEX].state == State::Stopped
                {
                    Err(format!("PPP network: {cause}"))
                } else {
                    Ok(())
                }
            }
        }
    }

    fn open(&mut self, index: usize) -> Result<(), String> {
        self.controls[index].state = State::Opened;
        self.controls[index].deadline = None;
        self.controls[index].attempts = 0;
        match self.controls[index].kind {
            ControlKind::Lcp => self.start_authentication(),
            ControlKind::Ccp => {
                self.ccp.open();
                if self.ccp.sender.is_some()
                    && self.lcp_options.mtu().saturating_sub(MPPE_OVERHEAD as u16) < IPV6_MIN_MTU
                    && self.ipv6cp_options.is_some()
                {
                    let id = self.controls[IPV6CP_INDEX].next_id();
                    self.send_control(IPV6CP, TERMINATE_REQUEST, id, &[])?;
                    self.ipv6cp_options = None;
                    return self.stop(IPV6CP_INDEX, "MPPE MTU too small for IPv6");
                }
                Ok(())
            }
            ControlKind::Ipcp => {
                if self
                    .ipcp_options
                    .as_ref()
                    .is_none_or(|options| options.local == [0; 4])
                {
                    return self.stop(IPCP_INDEX, "peer did not assign an IPv4 address");
                }
                Ok(())
            }
            ControlKind::Ipv6cp => {
                if self
                    .ipv6cp_options
                    .as_ref()
                    .is_some_and(|options| options.local == [0; 8])
                {
                    if let Some(options) = &mut self.ipv6cp_options {
                        options.local = random_interface_id();
                    }
                    self.controls[IPV6CP_INDEX].state = State::AckSent;
                    return self.request(IPV6CP_INDEX);
                }
                Ok(())
            }
        }
    }

    pub fn handle(&mut self, protocol: u16, payload: &[u8], now: Instant) -> Result<(), String> {
        self.now = now;
        if protocol == LCP {
            return self.handle_control(LCP_INDEX, payload);
        }
        if !self.controls[LCP_INDEX].opened() {
            return Ok(());
        }
        if self.auth_protocol != 0 && protocol == self.auth_protocol {
            return self.handle_authentication(payload);
        }
        if !self.network {
            if self.exchange.is_some()
                && matches!(protocol, IPCP | IPV6CP | CCP)
                && payload.len() >= 4
                && payload[0] == CONFIGURE_REQUEST
                && let Some(result) = self.exchange.as_ref().and_then(Exchange::network_started)
            {
                self.pending_protocol = protocol;
                self.pending_request = payload.to_vec();
                self.finish_authentication(result);
                return Ok(());
            }
            return Ok(());
        }
        match protocol {
            IPCP if self.ipcp_options.is_some() => self.handle_control(IPCP_INDEX, payload),
            IPV6CP if self.ipv6cp_options.is_some() => self.handle_control(IPV6CP_INDEX, payload),
            CCP => self.handle_control(CCP_INDEX, payload),
            _ => self.reject_protocol(protocol, payload),
        }
    }

    pub fn decode(&mut self, frame: &[u8]) -> Result<(u16, Vec<u8>), String> {
        Ok(self.decode_frame(frame)?.unwrap_or((0, Vec::new())))
    }

    pub(super) fn decode_frame(&mut self, frame: &[u8]) -> Result<Option<(u16, Vec<u8>)>, String> {
        if !frame_valid(frame) {
            return Ok(None);
        }
        let (protocol, payload) = parse_frame(frame);
        if protocol == COMPRESSED {
            let decrypted = self.decrypt(payload)?;
            if !frame_valid(&decrypted) {
                return Ok(None);
            }
            let (protocol, payload) = parse_frame(&decrypted);
            return Ok(Some((protocol, payload.to_vec())));
        }
        Ok(Some((protocol, payload.to_vec())))
    }

    pub(super) fn decode_frame_owned(
        &mut self,
        frame: Vec<u8>,
    ) -> Result<Option<(u16, Vec<u8>)>, String> {
        if !frame_valid(&frame) {
            return Ok(None);
        }
        let (protocol, header) = frame_prefix(&frame);
        if protocol == COMPRESSED {
            let decrypted = self.decrypt(&frame[header..])?;
            if !frame_valid(&decrypted) {
                return Ok(None);
            }
            let (protocol, payload) = parse_frame(&decrypted);
            return Ok(Some((protocol, payload.to_vec())));
        }
        Ok(Some(decode_uncompressed_owned(frame, protocol, header)))
    }

    fn reject_protocol(&mut self, protocol: u16, payload: &[u8]) -> Result<(), String> {
        let limit = usize::from(self.lcp_options.transmit_mru()).saturating_sub(4);
        let size = payload.len().min(limit.saturating_sub(2));
        let mut data = Vec::with_capacity(2 + size);
        data.extend_from_slice(&protocol.to_be_bytes());
        data.extend_from_slice(&payload[..size]);
        let id = self.controls[LCP_INDEX].next_id();
        self.send_control(LCP, PROTOCOL_REJECT, id, &data)
    }

    fn reject_code(&mut self, index: usize, packet: &[u8], length: usize) -> Result<(), String> {
        let protocol = self.controls[index].kind.protocol();
        let limit = usize::from(self.lcp_options.transmit_mru()).saturating_sub(4);
        let data = &packet[..length.min(limit)];
        let id = self.controls[index].next_id();
        self.send_control(protocol, CODE_REJECT, id, data)
    }

    #[allow(clippy::too_many_lines)]
    fn handle_control(&mut self, index: usize, packet: &[u8]) -> Result<(), String> {
        if packet.len() < 4 {
            return Ok(());
        }
        let length = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
        if length < 4 || length > packet.len() {
            return Ok(());
        }
        let code = packet[0];
        let id = packet[1];
        let data = &packet[4..length];
        let kind = self.controls[index].kind;
        match code {
            CONFIGURE_REQUEST => {
                if self.controls[index].state == State::Closing {
                    return Ok(());
                }
                if self.controls[index].opened()
                    && (self.controls[index].peer_id == id || kind == ControlKind::Lcp)
                    && self.controls[index].peer_data == data
                {
                    let protocol = kind.protocol();
                    return self.send_control(protocol, CONFIGURE_ACK, id, data);
                }
                let Some(options) = parse_options(data) else {
                    return Ok(());
                };
                if self.controls[index].opened()
                    || matches!(self.controls[index].state, State::Stopped | State::Waiting)
                {
                    match kind {
                        ControlKind::Lcp => {
                            if self.result.is_some() {
                                return Err(
                                    "peer restarted LCP after SSTP authentication".to_owned()
                                );
                            }
                            self.close();
                        }
                        ControlKind::Ccp => {
                            self.ccp.close();
                            self.ccp.prepare(&options, false);
                        }
                        _ => {}
                    }
                    self.request(index)?;
                }
                let (reply, value) = match kind {
                    ControlKind::Lcp => self.lcp_options.check(&options),
                    ControlKind::Ipcp => match self.ipcp_options.as_mut() {
                        Some(ipcp) => ipcp.check(&options),
                        None => return Ok(()),
                    },
                    ControlKind::Ipv6cp => match self.ipv6cp_options.as_mut() {
                        Some(ipv6cp) => ipv6cp.check(&options),
                        None => return Ok(()),
                    },
                    ControlKind::Ccp => self.ccp.check(&options),
                };
                let value = if reply == CONFIGURE_ACK {
                    self.controls[index].peer_id = id;
                    self.controls[index].peer_data = data.to_vec();
                    data.to_vec()
                } else {
                    value
                };
                self.send_control(kind.protocol(), reply, id, &value)?;
                if reply == CONFIGURE_ACK {
                    if self.controls[index].state == State::AckReceived {
                        self.open(index)?;
                    } else {
                        self.controls[index].state = State::AckSent;
                    }
                } else if self.controls[index].state == State::AckSent {
                    self.controls[index].state = State::RequestSent;
                }
                Ok(())
            }
            CONFIGURE_ACK | CONFIGURE_NAK | CONFIGURE_REJECT => {
                if id != self.controls[index].request_id
                    || !matches!(
                        self.controls[index].state,
                        State::RequestSent | State::AckSent
                    )
                {
                    return Ok(());
                }
                if code == CONFIGURE_ACK {
                    if self.controls[index].request_data != data {
                        return Ok(());
                    }
                    if self.controls[index].state == State::AckSent {
                        return self.open(index);
                    }
                    self.controls[index].state = State::AckReceived;
                    return Ok(());
                }
                let Some(options) = parse_options(data) else {
                    return Ok(());
                };
                if code == CONFIGURE_REJECT
                    && !matches_request(&self.controls[index].request_data, &options)
                {
                    return Ok(());
                }
                let result = match kind {
                    ControlKind::Lcp => self.lcp_options.adjust(code, &options),
                    ControlKind::Ipcp => self
                        .ipcp_options
                        .as_mut()
                        .map_or(Ok(()), |ipcp| ipcp.adjust(code, &options)),
                    ControlKind::Ipv6cp => self
                        .ipv6cp_options
                        .as_mut()
                        .map_or(Ok(()), |ipv6cp| ipv6cp.adjust(code, &options)),
                    ControlKind::Ccp => {
                        self.ccp.adjust(code, &options);
                        Ok(())
                    }
                };
                if let Err(error) = result {
                    return self.stop(index, &error);
                }
                self.request(index)
            }
            TERMINATE_REQUEST => {
                self.send_control(kind.protocol(), TERMINATE_ACK, id, &[])?;
                if kind == ControlKind::Lcp {
                    return Err("PPP link terminated".to_owned());
                }
                self.stop(index, "PPP link terminated")
            }
            TERMINATE_ACK => match self.controls[index].state {
                State::Closing => Err("PPP link terminated".to_owned()),
                State::RequestSent | State::AckReceived => {
                    if kind == ControlKind::Ccp {
                        return self.stop(index, "peer declined CCP");
                    }
                    self.controls[index].state = State::Waiting;
                    Ok(())
                }
                _ => Ok(()),
            },
            CODE_REJECT => {
                if data
                    .first()
                    .is_some_and(|code| (CONFIGURE_REQUEST..=CODE_REJECT).contains(code))
                {
                    return self.stop(
                        index,
                        &format!("peer rejected PPP control code {}", data[0]),
                    );
                }
                Ok(())
            }
            PROTOCOL_REJECT => {
                if kind != ControlKind::Lcp {
                    return self.reject_code(index, packet, length);
                }
                if data.len() < 2 || !self.controls[index].opened() {
                    return Ok(());
                }
                self.handle_protocol_reject(u16::from_be_bytes([data[0], data[1]]))
            }
            ECHO_REQUEST => {
                if kind != ControlKind::Lcp {
                    return self.reject_code(index, packet, length);
                }
                if !self.controls[index].opened() {
                    return Ok(());
                }
                let mut value = self.lcp_options.magic.to_vec();
                if data.len() > 4 {
                    let limit = usize::from(self.lcp_options.transmit_mru()).saturating_sub(4);
                    value.extend_from_slice(&data[4..data.len().min(limit)]);
                }
                self.send_control(LCP, ECHO_REPLY, id, &value)
            }
            ECHO_REPLY | DISCARD_REQUEST | IDENTIFICATION | TIME_REMAINING => {
                if kind == ControlKind::Lcp {
                    Ok(())
                } else {
                    self.reject_code(index, packet, length)
                }
            }
            RESET_REQUEST | RESET_ACK if kind == ControlKind::Ccp => {
                if code == RESET_REQUEST && self.ccp.sender.is_some() {
                    if let Some(sender) = &mut self.ccp.sender {
                        sender.reset = true;
                    }
                    return self.send_control(CCP, RESET_ACK, id, &[]);
                }
                Ok(())
            }
            _ => self.reject_code(index, packet, length),
        }
    }

    fn handle_protocol_reject(&mut self, protocol: u16) -> Result<(), String> {
        match protocol {
            LCP => Err("peer rejected LCP".to_owned()),
            PAP | CHAP | EAP if protocol == self.auth_protocol => {
                Err("peer rejected PPP authentication protocol".to_owned())
            }
            IPCP | IPV4 => self.stop(IPCP_INDEX, "peer rejected IPCP"),
            IPV6CP | IPV6 => self.stop(IPV6CP_INDEX, "peer rejected IPv6CP"),
            CCP | COMPRESSED => self.stop(CCP_INDEX, "peer rejected CCP"),
            _ => Ok(()),
        }
    }

    fn start_authentication(&mut self) -> Result<(), String> {
        self.auth_retry_packet.clear();
        self.auth_retry_deadline = None;
        self.auth_retry_attempts = 0;
        let Some(option) = self.lcp_options.authentication.clone() else {
            self.auth_protocol = 0;
            self.result = Some(AuthResult::default());
            return Ok(());
        };
        if !(2..=3).contains(&option.len()) {
            return Err("invalid LCP authentication option".to_owned());
        }
        self.auth_protocol = u16::from_be_bytes([option[0], option[1]]);
        let (exchange, initial) = self
            .authentication
            .start(&option, self.lcp_options.transmit_mru())?;
        self.exchange = Some(exchange);
        if let Some(initial) = initial {
            self.auth_retry_packet.clone_from(&initial);
            self.auth_retry_attempts = 1;
            self.auth_retry_deadline = Some(self.now + RESTART_INTERVAL);
            self.send(self.auth_protocol, &initial)?;
        }
        Ok(())
    }

    fn handle_authentication(&mut self, payload: &[u8]) -> Result<(), String> {
        if self.exchange.is_none() {
            if self.authentication.server
                || self.auth_protocol != CHAP
                || payload.first() != Some(&1)
            {
                return Ok(());
            }
            self.start_authentication()?;
        }
        let outcome = {
            let Some(exchange) = &mut self.exchange else {
                return Ok(());
            };
            exchange.process(payload)
        };
        let (response, result, error) = match outcome {
            Ok((response, result)) => (response, result, None),
            Err(mut error) => (error.response.take(), None, Some(error)),
        };
        if let Some(response) = &response {
            if let Err(send_error) = self.send(self.auth_protocol, response) {
                if let Some(error) = error {
                    return Err(format!("{}: {send_error}", error.message));
                }
                return Err(send_error);
            }
            if result.is_none() && self.authentication.server && response[0] == 1 {
                self.auth_retry_packet.clone_from(response);
                self.auth_retry_attempts = 1;
                self.auth_retry_deadline = Some(self.now + RESTART_INTERVAL);
            }
        }
        if let Some(error) = error {
            return Err(error.message);
        }
        if let Some(result) = result {
            self.finish_authentication(result);
        }
        Ok(())
    }

    fn finish_authentication(&mut self, result: AuthResult) {
        if self.result.is_none() {
            self.result = Some(result);
        }
        self.close();
    }

    fn decrypt(&mut self, payload: &[u8]) -> Result<Vec<u8>, String> {
        if payload.len() < 3 || self.ccp.receiver.is_none() {
            return Ok(Vec::new());
        }
        let mut cipher = self.ccp.receiver.take().expect("receiver checked");
        let header = u16::from_be_bytes([payload[0], payload[1]]);
        let count = header & MPPE_COUNT_MASK;
        let delta = count.wrapping_sub(cipher.count) & MPPE_COUNT_MASK;
        if cipher.bits & MPPE_STATELESS != 0 {
            for _ in 0..=delta {
                cipher.rekey(false);
            }
        } else {
            let flushed = header & MPPE_FLUSHED != 0;
            let mut changes = (u32::from(cipher.count & 0xff) + u32::from(delta) + 1) >> 8;
            if self.ccp.discard {
                if !flushed {
                    self.ccp.receiver = Some(cipher);
                    return Ok(Vec::new());
                }
                if count & 0xff != 0xff {
                    changes += 1;
                }
                self.ccp.discard = false;
            } else if delta != 0 {
                self.ccp.discard = true;
                self.ccp.receiver = Some(cipher);
                let id = self.controls[CCP_INDEX].next_id();
                self.send_control(CCP, RESET_REQUEST, id, &[])?;
                return Ok(Vec::new());
            }
            for _ in 0..changes {
                cipher.rekey(false);
            }
            if flushed && changes == 0 {
                cipher.stream = Rc4::new(&cipher.key);
            }
        }
        cipher.count = (count + 1) & MPPE_COUNT_MASK;
        let mut data = payload[2..].to_vec();
        if header & MPPE_ENCRYPTED != 0 {
            cipher.stream.apply(&mut data);
        }
        self.ccp.receiver = Some(cipher);
        Ok(data)
    }
}

impl Ccp {
    fn encrypt(&mut self, protocol: u16, payload: &[u8]) -> Vec<u8> {
        if let Some(sender) = &mut self.sender {
            sender.encrypt(protocol, payload)
        } else {
            payload.to_vec()
        }
    }
}

fn link_local(iid: [u8; 8]) -> [u8; 16] {
    let mut address = [0u8; 16];
    address[0] = 0xfe;
    address[1] = 0x80;
    address[8..].copy_from_slice(&iid);
    address
}

fn matches_request(mut request: &[u8], rejected: &[PppOption]) -> bool {
    for option in rejected {
        while !request.starts_with(&option.raw) {
            if request.is_empty() {
                return false;
            }
            if request.len() < 2 || request[1] < 2 || usize::from(request[1]) > request.len() {
                return false;
            }
            request = &request[usize::from(request[1])..];
        }
        request = &request[option.raw.len()..];
    }
    true
}

fn random_magic() -> [u8; 4] {
    loop {
        let mut magic = [0u8; 4];
        let _ = getrandom::fill(&mut magic);
        if magic != [0; 4] {
            return magic;
        }
    }
}

fn random_interface_id() -> [u8; 8] {
    loop {
        let mut id = [0u8; 8];
        let _ = getrandom::fill(&mut id);
        id[0] &= !2;
        if id != [0; 8] {
            return id;
        }
    }
}

pub fn local_ipv6_link_local(iid: [u8; 8]) -> [u8; 16] {
    link_local(iid)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn framings() -> [Framing; 4] {
        [
            Framing {
                pfc: false,
                acfc: false,
            },
            Framing {
                pfc: true,
                acfc: false,
            },
            Framing {
                pfc: false,
                acfc: true,
            },
            Framing {
                pfc: true,
                acfc: true,
            },
        ]
    }

    fn protocols() -> [u16; 14] {
        [
            LCP, IPV4, IPV6, COMPRESSED, IPCP, IPV6CP, CCP, PAP, CHAP, EAP, 0x0000, 0x00ff, 0x0100,
            0xffff,
        ]
    }

    #[inline]
    fn framing_encode_old(framing: Framing, protocol: u16) -> Vec<u8> {
        if protocol != LCP {
            if framing.pfc && protocol < 256 {
                if framing.acfc {
                    return vec![protocol as u8];
                }
                return vec![0xff, 3, protocol as u8];
            }
            if framing.acfc {
                return vec![(protocol >> 8) as u8, protocol as u8];
            }
        }
        vec![0xff, 3, (protocol >> 8) as u8, protocol as u8]
    }

    #[inline]
    fn packet_encode_old(framing: Framing, protocol: u16, payload: &[u8]) -> Vec<u8> {
        let data = payload.to_vec();
        let header = framing_encode_old(framing, protocol);
        let mut frame = Vec::with_capacity(header.len() + data.len());
        frame.extend_from_slice(&header);
        frame.extend_from_slice(&data);
        frame
    }

    #[inline(never)]
    fn framing_old(framing: Framing, protocol: u16, out: &mut Vec<u8>) {
        out.extend_from_slice(&framing_encode_old(framing, protocol));
    }

    #[inline(never)]
    fn framing_new(framing: Framing, protocol: u16, out: &mut Vec<u8>) {
        let (header, len) = framing.header(protocol);
        out.extend_from_slice(&header[..len]);
    }

    #[inline(never)]
    fn packet_old(framing: Framing, protocol: u16, payload: &[u8]) -> Vec<u8> {
        packet_encode_old(framing, protocol, payload)
    }

    #[inline(never)]
    fn packet_new(framing: Framing, protocol: u16, payload: &[u8]) -> Vec<u8> {
        encode_packet_frame(framing, protocol, payload)
    }

    #[test]
    fn the_ppp_packet_frame_is_written_once() {
        for framing in framings() {
            for protocol in protocols() {
                let mut old = Vec::new();
                let mut new = Vec::new();
                framing_old(framing, protocol, &mut old);
                framing_new(framing, protocol, &mut new);
                assert_eq!(old, new, "framing protocol {protocol:#06x}");
                for len in [0usize, 1, 2, 7, 64, 256, 1500] {
                    let payload: Vec<u8> = (0..len)
                        .map(|i| (i as u8).wrapping_mul(37).wrapping_add(11))
                        .collect();
                    assert_eq!(
                        packet_old(framing, protocol, &payload),
                        packet_new(framing, protocol, &payload),
                        "framing protocol {protocol:#06x} len {len}"
                    );
                }
            }
        }
        let framing = Framing {
            pfc: true,
            acfc: true,
        };
        let payload = vec![0xabu8; 256];
        let (new, new_counts) =
            crate::alloc_count::measure(|| encode_packet_frame(framing, IPV4, &payload));
        let (old, old_counts) = crate::alloc_count::measure(|| packet_old(framing, IPV4, &payload));
        assert_eq!(new, old);
        assert_eq!(old_counts.allocs, 3, "{old_counts:?}");
        assert_eq!(new_counts.allocs, 1, "{new_counts:?}");
        assert_eq!(new_counts.bytes, new.len(), "{new_counts:?}");
        assert_eq!(new_counts.zeroed, 0, "{new_counts:?}");
        let small = [0x5au8; 64];
        let big = [0xa5u8; 1500];
        let mut old_fold = 0usize;
        let mut new_fold = 0usize;
        let mut old_header = Vec::new();
        let mut new_header = Vec::new();
        for _ in 0..4096 {
            for protocol in [IPV4, IPV6] {
                old_header.clear();
                framing_old(framing, std::hint::black_box(protocol), &mut old_header);
                old_fold = old_fold.wrapping_add(std::hint::black_box(old_header.len()));
                new_header.clear();
                framing_new(framing, std::hint::black_box(protocol), &mut new_header);
                new_fold = new_fold.wrapping_add(std::hint::black_box(new_header.len()));
                for payload in [b"query".as_slice(), small.as_slice(), big.as_slice()] {
                    old_fold = old_fold.wrapping_add(std::hint::black_box(
                        packet_old(framing, protocol, std::hint::black_box(payload)).len(),
                    ));
                    new_fold = new_fold.wrapping_add(std::hint::black_box(
                        packet_new(framing, protocol, std::hint::black_box(payload)).len(),
                    ));
                }
            }
        }
        assert_eq!(old_fold, new_fold);
    }

    #[test]
    fn the_uncompressed_payload_keeps_the_inbound_buffer() {
        for framing in framings() {
            for protocol in [LCP, IPV4, IPV6, 0x00fd, 0x00ff] {
                for len in [0usize, 1, 63, 64, 1500] {
                    let payload: Vec<u8> = (0..len)
                        .map(|i| (i as u8).wrapping_mul(29).wrapping_add(7))
                        .collect();
                    let mut frame = framing_encode_old(framing, protocol);
                    frame.extend_from_slice(&payload);
                    let (expected_protocol, header) = frame_prefix(&frame);
                    let expected = parse_frame(&frame).1.to_vec();
                    let base = frame.as_ptr();
                    let capacity = frame.capacity();
                    let (got_protocol, got) = decode_uncompressed_owned(
                        std::hint::black_box(frame),
                        std::hint::black_box(expected_protocol),
                        std::hint::black_box(header),
                    );
                    assert_eq!(got_protocol, expected_protocol);
                    assert_eq!(got, expected);
                    assert_eq!(
                        got.as_ptr(),
                        base,
                        "the payload moved out of the frame buffer"
                    );
                    assert_eq!(
                        got.capacity(),
                        capacity,
                        "the frame allocation was replaced"
                    );
                }
            }
        }
        let mut frame = Vec::with_capacity(2048);
        frame.extend_from_slice(&[0xff, 3, 0x00, 0x21]);
        frame.extend_from_slice(&[0x5au8; 1200]);
        let (protocol, header) = frame_prefix(&frame);
        let base = frame.as_ptr();
        let capacity = frame.capacity();
        let ((protocol, payload), counts) =
            crate::alloc_count::measure(|| decode_uncompressed_owned(frame, protocol, header));
        assert_eq!(protocol, IPV4);
        assert_eq!(payload, [0x5au8; 1200]);
        assert_eq!(payload.as_ptr(), base);
        assert_eq!(payload.capacity(), capacity);
        assert_eq!(counts.allocs, 0, "{counts:?}");
        assert_eq!(counts.zeroed, 0, "{counts:?}");
    }
}
