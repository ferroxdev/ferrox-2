//! SSH transport framing and key exchange: AES-CTR with HMAC or encrypt-then-MAC, AES-GCM,
//! the binary packet protocol, curve25519 KEX, and the negotiated algorithms both sides share.

use std::io::{self, Read, Write};
use std::sync::{Arc, Mutex};

use crate::json::Json;
use base64::Engine as _;
use ctr::cipher::{KeyIvInit, StreamCipher as _};
use ferrox_core::aesgcm::{Aes128Gcm, Aes256Gcm};
use ring::hmac;
use sha2::{Digest, Sha256};
use x25519_dalek::{X25519_BASEPOINT_BYTES, x25519};

use super::keys::verify_host_key;
use super::wire::{mpint, put_str, take_bool, take_str, take_u32, truncated};

pub(super) const MSG_DISCONNECT: u8 = 1;
pub(super) const MSG_IGNORE: u8 = 2;
pub(super) const MSG_DEBUG: u8 = 4;
pub(super) const MSG_SERVICE_REQUEST: u8 = 5;
pub(super) const MSG_SERVICE_ACCEPT: u8 = 6;
pub(super) const MSG_EXT_INFO: u8 = 7;
pub(super) const MSG_KEXINIT: u8 = 20;
pub(super) const MSG_NEWKEYS: u8 = 21;
pub(super) const MSG_KEX_ECDH_INIT: u8 = 30;
pub(super) const MSG_KEX_ECDH_REPLY: u8 = 31;
pub(super) const MSG_USERAUTH_REQUEST: u8 = 50;
pub(super) const MSG_USERAUTH_FAILURE: u8 = 51;
pub(super) const MSG_USERAUTH_SUCCESS: u8 = 52;
pub(super) const MSG_USERAUTH_BANNER: u8 = 53;
pub(super) const MSG_USERAUTH_PK_OK: u8 = 60;
pub(super) const MSG_GLOBAL_REQUEST: u8 = 80;
pub(super) const MSG_REQUEST_FAILURE: u8 = 82;
pub(super) const MSG_CHANNEL_OPEN: u8 = 90;
pub(super) const MSG_CHANNEL_OPEN_CONFIRMATION: u8 = 91;
pub(super) const MSG_CHANNEL_OPEN_FAILURE: u8 = 92;
pub(super) const MSG_CHANNEL_WINDOW_ADJUST: u8 = 93;
pub(super) const MSG_CHANNEL_DATA: u8 = 94;
pub(super) const MSG_CHANNEL_EOF: u8 = 96;
pub(super) const MSG_CHANNEL_CLOSE: u8 = 97;
pub(super) const MSG_CHANNEL_REQUEST: u8 = 98;
pub(super) const MSG_CHANNEL_FAILURE: u8 = 100;

const MAX_PACKET: usize = 256 * 1024;
const MAX_BANNER: usize = 1024 * 256;
const MAX_VERSION_LINE: usize = 255;

/// The lists this client offers, in preference order.
pub(super) struct Algorithms {
    kex: Vec<String>,
    ciphers: Vec<String>,
    macs: Vec<String>,
    host_keys: Vec<String>,
}

impl Algorithms {
    pub(super) fn from_config(
        server: &Json,
        settings: &Json,
        host_key_algorithms: Option<&[String]>,
    ) -> io::Result<Self> {
        let field = |name: &str| {
            [server.get(name), settings.get(name)]
                .into_iter()
                .flatten()
                .find(|value| !matches!(**value, Json::Null))
        };
        let mut kex = supported_list(
            "kex_algorithm",
            field("kex_algorithm"),
            &["curve25519-sha256", "curve25519-sha256@libssh.org"],
        )?;
        if kex.iter().any(|name| name == "curve25519-sha256")
            && !kex
                .iter()
                .any(|name| name == "curve25519-sha256@libssh.org")
        {
            kex.push("curve25519-sha256@libssh.org".to_owned());
        }
        let ciphers = supported_list(
            "cipher",
            field("cipher"),
            &[
                "aes128-gcm@openssh.com",
                "aes256-gcm@openssh.com",
                "aes128-ctr",
                "aes192-ctr",
                "aes256-ctr",
            ],
        )?;
        let macs = supported_list(
            "mac",
            field("mac"),
            &[
                "hmac-sha2-256-etm@openssh.com",
                "hmac-sha2-512-etm@openssh.com",
                "hmac-sha1-etm@openssh.com",
                "hmac-sha2-256",
                "hmac-sha2-512",
                "hmac-sha1",
            ],
        )?;
        let host_keys = match host_key_algorithms {
            None | Some([]) => default_host_keys(),
            Some(listed) => {
                let mut keys = Vec::new();
                for name in listed {
                    if matches!(
                        name.as_str(),
                        "ssh-ed25519"
                            | "rsa-sha2-512"
                            | "rsa-sha2-256"
                            | "ssh-rsa"
                            | "ecdsa-sha2-nistp256"
                    ) {
                        keys.push(name.clone());
                    } else {
                        eprintln!(
                            "ssh host_key_algorithms names {name}, which is not carried: skipped"
                        );
                    }
                }
                if keys.is_empty() {
                    return Err(unsupported(
                        "host_key_algorithms names no carried algorithm".to_owned(),
                    ));
                }
                keys
            }
        };
        Ok(Self {
            kex,
            ciphers,
            macs,
            host_keys,
        })
    }

    pub(super) fn server() -> Self {
        Self {
            kex: vec!["curve25519-sha256".to_owned()],
            ciphers: vec![
                "aes128-gcm@openssh.com".to_owned(),
                "aes256-gcm@openssh.com".to_owned(),
                "aes128-ctr".to_owned(),
                "aes192-ctr".to_owned(),
                "aes256-ctr".to_owned(),
            ],
            macs: vec![
                "hmac-sha2-256-etm@openssh.com".to_owned(),
                "hmac-sha2-512-etm@openssh.com".to_owned(),
                "hmac-sha1-etm@openssh.com".to_owned(),
                "hmac-sha2-256".to_owned(),
                "hmac-sha2-512".to_owned(),
                "hmac-sha1".to_owned(),
            ],
            host_keys: vec!["ssh-ed25519".to_owned()],
        }
    }

    fn kexinit(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(MSG_KEXINIT);
        out.extend_from_slice(&random::<16>().unwrap_or_default());
        let kex = self.kex.join(",");
        let ciphers = self.ciphers.join(",");
        let macs = self.macs.join(",");
        let host = self.host_keys.join(",");
        put_str(&mut out, kex.as_bytes());
        put_str(&mut out, host.as_bytes());
        put_str(&mut out, ciphers.as_bytes());
        put_str(&mut out, ciphers.as_bytes());
        put_str(&mut out, macs.as_bytes());
        put_str(&mut out, macs.as_bytes());
        put_str(&mut out, b"none");
        put_str(&mut out, b"none");
        put_str(&mut out, b"");
        put_str(&mut out, b"");
        out.push(0);
        out.extend_from_slice(&[0u8; 4]);
        out
    }
}

fn default_host_keys() -> Vec<String> {
    [
        "ecdsa-sha2-nistp256",
        "rsa-sha2-256",
        "rsa-sha2-512",
        "ssh-rsa",
        "ssh-ed25519",
    ]
    .iter()
    .map(|name| (*name).to_owned())
    .collect()
}

fn supported_list(name: &str, value: Option<&Json>, fallback: &[&str]) -> io::Result<Vec<String>> {
    let Some(value) = value.filter(|value| !matches!(**value, Json::Null)) else {
        return Ok(fallback.iter().map(|name| (*name).to_owned()).collect());
    };
    let listed: Vec<String> = match value {
        Json::Str(text) => text
            .split(',')
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .map(str::to_owned)
            .collect(),
        Json::Arr(items) => items
            .iter()
            .filter_map(Json::as_str)
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .map(str::to_owned)
            .collect(),
        _ => return Err(unsupported(format!("{name} is not a list"))),
    };
    if listed.is_empty() {
        return Ok(fallback.iter().map(|name| (*name).to_owned()).collect());
    }
    let mut kept = Vec::new();
    for entry in listed {
        let supported = match name {
            "kex_algorithm" => {
                matches!(
                    entry.as_str(),
                    "curve25519-sha256" | "curve25519-sha256@libssh.org"
                )
            }
            "cipher" => matches!(
                entry.as_str(),
                "aes128-gcm@openssh.com"
                    | "aes256-gcm@openssh.com"
                    | "aes128-ctr"
                    | "aes192-ctr"
                    | "aes256-ctr"
            ),
            "mac" => matches!(
                entry.as_str(),
                "hmac-sha2-256-etm@openssh.com"
                    | "hmac-sha2-512-etm@openssh.com"
                    | "hmac-sha1-etm@openssh.com"
                    | "hmac-sha2-256"
                    | "hmac-sha2-512"
                    | "hmac-sha1"
            ),
            _ => true,
        };
        if supported {
            kept.push(entry);
        } else {
            eprintln!("ssh {name} names {entry}, which is not carried: skipped");
        }
    }
    if kept.is_empty() {
        return Err(unsupported(format!("{name} names no carried algorithm")));
    }
    Ok(kept)
}

fn unsupported(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, message)
}

pub(super) fn truncated_owned(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

enum Cipher {
    Aes128(ctr::Ctr128BE<aes::Aes128>),
    Aes192(ctr::Ctr128BE<aes::Aes192>),
    Aes256(ctr::Ctr128BE<aes::Aes256>),
}

impl Cipher {
    fn new(name: &str, key: &[u8], iv: &[u8]) -> io::Result<Self> {
        let cipher = match name {
            "aes128-ctr" => Self::Aes128(
                ctr::Ctr128BE::new_from_slices(key, iv)
                    .map_err(|_| truncated("aes128-ctr key is short"))?,
            ),
            "aes192-ctr" => Self::Aes192(
                ctr::Ctr128BE::new_from_slices(key, iv)
                    .map_err(|_| truncated("aes192-ctr key is short"))?,
            ),
            "aes256-ctr" => Self::Aes256(
                ctr::Ctr128BE::new_from_slices(key, iv)
                    .map_err(|_| truncated("aes256-ctr key is short"))?,
            ),
            other => return Err(unsupported(format!("the cipher {other} is not carried"))),
        };
        Ok(cipher)
    }

    fn apply(&mut self, buffer: &mut [u8]) {
        match self {
            Self::Aes128(cipher) => cipher.apply_keystream(buffer),
            Self::Aes192(cipher) => cipher.apply_keystream(buffer),
            Self::Aes256(cipher) => cipher.apply_keystream(buffer),
        }
    }
}

#[derive(Clone)]
struct MacKey {
    context: hmac::Context,
    len: usize,
    etm: bool,
}

impl MacKey {
    fn new(name: &str, key: &[u8]) -> io::Result<Self> {
        let (base, etm) = match name.strip_suffix("-etm@openssh.com") {
            Some(base) => (base, true),
            None => (name, false),
        };
        let (algorithm, len) = match base {
            "hmac-sha2-256" => (hmac::HMAC_SHA256, 32),
            "hmac-sha2-512" => (hmac::HMAC_SHA512, 64),
            "hmac-sha1" => (hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, 20),
            other => return Err(unsupported(format!("the MAC {other} is not carried"))),
        };
        Ok(Self {
            context: hmac::Context::with_key(&hmac::Key::new(algorithm, key)),
            len,
            etm,
        })
    }

    fn tag(&self, sequence: u32, parts: &[&[u8]], out: &mut [u8]) {
        let mut context = self.context.clone();
        context.update(&sequence.to_be_bytes());
        for part in parts {
            context.update(part);
        }
        out[..self.len].copy_from_slice(context.sign().as_ref());
    }
}

enum GcmAes {
    Aes128(Aes128Gcm),
    Aes256(Aes256Gcm),
}

struct Gcm {
    cipher: GcmAes,
    iv: [u8; 12],
}

impl Gcm {
    fn new(name: &str, key: &[u8], iv: &[u8]) -> io::Result<Self> {
        let iv: [u8; 12] = iv
            .try_into()
            .map_err(|_| truncated("aes-gcm iv is short"))?;
        let cipher = match name {
            "aes128-gcm@openssh.com" => {
                let key: [u8; 16] = key
                    .try_into()
                    .map_err(|_| truncated("aes128-gcm key is short"))?;
                GcmAes::Aes128(Aes128Gcm::new(&key))
            }
            "aes256-gcm@openssh.com" => {
                let key: [u8; 32] = key
                    .try_into()
                    .map_err(|_| truncated("aes256-gcm key is short"))?;
                GcmAes::Aes256(Aes256Gcm::new(&key))
            }
            other => return Err(unsupported(format!("the cipher {other} is not carried"))),
        };
        Ok(Self { cipher, iv })
    }

    fn seal(&mut self, length: [u8; 4], body: &mut [u8]) -> [u8; 16] {
        let tag = match &self.cipher {
            GcmAes::Aes128(cipher) => cipher.seal_in_place(&self.iv, &length, body),
            GcmAes::Aes256(cipher) => cipher.seal_in_place(&self.iv, &length, body),
        };
        self.advance();
        tag
    }

    fn open(&mut self, length: [u8; 4], body: &mut [u8], tag: &[u8; 16]) -> bool {
        let opened = match &self.cipher {
            GcmAes::Aes128(cipher) => cipher.open_in_place(&self.iv, &length, body, tag).is_some(),
            GcmAes::Aes256(cipher) => cipher.open_in_place(&self.iv, &length, body, tag).is_some(),
        };
        self.advance();
        opened
    }

    fn advance(&mut self) {
        let mut counter = [0u8; 8];
        counter.copy_from_slice(&self.iv[4..]);
        let counter = u64::from_be_bytes(counter).wrapping_add(1);
        self.iv[4..].copy_from_slice(&counter.to_be_bytes());
    }
}

struct Keys {
    cipher: Option<Cipher>,
    mac: Option<MacKey>,
    gcm: Option<Gcm>,
}

fn is_aead(name: &str) -> bool {
    matches!(name, "aes128-gcm@openssh.com" | "aes256-gcm@openssh.com")
}

fn cipher_key_len(name: &str) -> usize {
    match name {
        "aes256-ctr" | "aes256-gcm@openssh.com" => 32,
        "aes192-ctr" => 24,
        _ => 16,
    }
}

fn mac_key_len(name: &str) -> usize {
    match name.strip_suffix("-etm@openssh.com").unwrap_or(name) {
        "hmac-sha2-512" => 64,
        "hmac-sha1" => 20,
        _ => 32,
    }
}

fn derive(
    encoded_k: &[u8],
    exchange: &[u8; 32],
    session_id: &[u8; 32],
    letter: u8,
    length: usize,
) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(encoded_k);
    hasher.update(exchange);
    hasher.update([letter]);
    hasher.update(session_id);
    let mut seed = hasher.finalize().to_vec();
    let mut out = seed.clone();
    while out.len() < length {
        let mut hasher = Sha256::new();
        hasher.update(encoded_k);
        hasher.update(exchange);
        hasher.update(&seed);
        let block = hasher.finalize().to_vec();
        out.extend_from_slice(&block);
        seed.extend_from_slice(&block);
    }
    out.truncate(length);
    out
}

fn keys_for(
    letters: [u8; 3],
    cipher_name: &str,
    mac_name: &str,
    encoded_k: &[u8],
    exchange: &[u8; 32],
    session_id: &[u8; 32],
) -> io::Result<Keys> {
    let key = derive(
        encoded_k,
        exchange,
        session_id,
        letters[1],
        cipher_key_len(cipher_name),
    );
    if is_aead(cipher_name) {
        let iv = derive(encoded_k, exchange, session_id, letters[0], 12);
        return Ok(Keys {
            cipher: None,
            mac: None,
            gcm: Some(Gcm::new(cipher_name, &key, &iv)?),
        });
    }
    let iv = derive(encoded_k, exchange, session_id, letters[0], 16);
    let mac = derive(
        encoded_k,
        exchange,
        session_id,
        letters[2],
        mac_key_len(mac_name),
    );
    Ok(Keys {
        cipher: Some(Cipher::new(cipher_name, &key, &iv)?),
        mac: Some(MacKey::new(mac_name, &mac)?),
        gcm: None,
    })
}

pub(super) struct PacketWriter {
    io: crate::conn::Connection,
    cipher: Option<Cipher>,
    mac: Option<MacKey>,
    gcm: Option<Gcm>,
    sequence: u32,
    block: usize,
    packet_len: usize,
    scratch: Vec<u8>,
}

impl PacketWriter {
    pub(super) fn new(io: crate::conn::Connection) -> Self {
        Self {
            io,
            cipher: None,
            mac: None,
            gcm: None,
            sequence: 0,
            block: 8,
            packet_len: 0,
            scratch: Vec::new(),
        }
    }

    fn activate(&mut self, keys: Keys) {
        self.cipher = keys.cipher;
        self.mac = keys.mac;
        self.gcm = keys.gcm;
        self.block = 16;
    }

    pub(super) fn send_identification(&mut self, version: &[u8]) -> io::Result<()> {
        self.scratch.clear();
        self.scratch.extend_from_slice(version);
        self.scratch.extend_from_slice(b"\r\n");
        self.io.write_all(&self.scratch)
    }

    pub(super) fn send(&mut self, payload: &[u8]) -> io::Result<()> {
        self.scratch.clear();
        self.begin(payload.len());
        self.scratch.extend_from_slice(payload);
        self.finish()
    }

    pub(super) fn send_channel_data(&mut self, remote: u32, data: &[u8]) -> io::Result<()> {
        self.scratch.clear();
        let payload = 9 + data.len();
        self.begin(payload);
        self.scratch.push(MSG_CHANNEL_DATA);
        self.scratch.extend_from_slice(&remote.to_be_bytes());
        self.scratch
            .extend_from_slice(&u32::try_from(data.len()).unwrap_or(0).to_be_bytes());
        self.scratch.extend_from_slice(data);
        self.finish()
    }

    fn cleartext_length(&self) -> bool {
        self.gcm.is_some() || self.mac.as_ref().is_some_and(|mac| mac.etm)
    }

    fn begin(&mut self, payload: usize) {
        let padding = if self.cleartext_length() {
            padding_len_clear(payload, self.block)
        } else {
            padding_len(payload, self.block)
        };
        self.packet_len = 5 + payload + padding;
        self.scratch.reserve(self.packet_len + 32);
        self.scratch.extend_from_slice(
            &u32::try_from(self.packet_len - 4)
                .unwrap_or(0)
                .to_be_bytes(),
        );
        self.scratch.push(u8::try_from(padding).unwrap_or(0));
    }

    fn finish(&mut self) -> io::Result<()> {
        let pad_start = self.scratch.len();
        self.scratch.resize(self.packet_len, 0);
        random_fill(&mut self.scratch[pad_start..])?;
        if let Some(gcm) = self.gcm.as_mut() {
            let (length, body) = self.scratch[..self.packet_len].split_at_mut(4);
            let mut length_bytes = [0u8; 4];
            length_bytes.copy_from_slice(length);
            let tag = gcm.seal(length_bytes, body);
            self.sequence = self.sequence.wrapping_add(1);
            self.scratch.extend_from_slice(&tag);
            return self.io.write_all(&self.scratch);
        }
        let etm = self.mac.as_ref().is_some_and(|mac| mac.etm);
        let mut tag = [0u8; 64];
        let tag_len = if let Some(mac) = self.mac.as_ref() {
            if etm {
                if let Some(cipher) = self.cipher.as_mut() {
                    cipher.apply(&mut self.scratch[4..self.packet_len]);
                }
                mac.tag(self.sequence, &[&self.scratch[..self.packet_len]], &mut tag);
            } else {
                mac.tag(self.sequence, &[&self.scratch[..self.packet_len]], &mut tag);
                if let Some(cipher) = self.cipher.as_mut() {
                    cipher.apply(&mut self.scratch[..self.packet_len]);
                }
            }
            mac.len
        } else {
            if let Some(cipher) = self.cipher.as_mut() {
                cipher.apply(&mut self.scratch[..self.packet_len]);
            }
            0
        };
        self.sequence = self.sequence.wrapping_add(1);
        self.scratch.extend_from_slice(&tag[..tag_len]);
        self.io.write_all(&self.scratch)
    }
}

const fn padding_len(payload: usize, block: usize) -> usize {
    let mut padding = block - ((payload + 5) % block);
    if padding < 4 {
        padding += block;
    }
    padding
}

const fn padding_len_clear(payload: usize, block: usize) -> usize {
    let mut padding = block - ((payload + 1) % block);
    if padding < 4 {
        padding += block;
    }
    padding
}

pub(super) struct Packet {
    buffer: Vec<u8>,
    start: usize,
    end: usize,
}

impl Packet {
    pub(super) fn kind(&self) -> Option<u8> {
        (self.start < self.end).then(|| self.buffer[self.start])
    }

    pub(super) fn raw(&self) -> &[u8] {
        &self.buffer[self.start..self.end]
    }

    pub(super) fn body(&self) -> &[u8] {
        let start = (self.start + 1).min(self.end);
        &self.buffer[start..self.end]
    }

    pub(super) fn into_buffer(self) -> Vec<u8> {
        self.buffer
    }

    /// The whole allocation and the payload range of a `CHANNEL_DATA` body, so the queue
    /// can keep the buffer without copying the payload out.
    pub(super) fn into_channel_data(self, length: usize) -> (Vec<u8>, usize, usize) {
        let start = self.start + 9;
        (self.buffer, start, start + length)
    }
}

pub(super) struct PacketReader {
    io: crate::conn::Connection,
    cipher: Option<Cipher>,
    mac: Option<MacKey>,
    gcm: Option<Gcm>,
    sequence: u32,
    block: usize,
    spare: Option<Vec<u8>>,
    pending: Vec<u8>,
    recycle: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl PacketReader {
    pub(super) fn new(io: crate::conn::Connection, recycle: Arc<Mutex<Vec<Vec<u8>>>>) -> Self {
        Self {
            io,
            cipher: None,
            mac: None,
            gcm: None,
            sequence: 0,
            block: 8,
            spare: None,
            pending: Vec::new(),
            recycle,
        }
    }

    fn activate(&mut self, keys: Keys) {
        self.cipher = keys.cipher;
        self.mac = keys.mac;
        self.gcm = keys.gcm;
        self.block = 16;
    }

    pub(super) fn recycle(&mut self, buffer: Vec<u8>) {
        if self.spare.is_none() {
            self.spare = Some(buffer);
        }
    }

    fn take_buffer(&mut self) -> Vec<u8> {
        self.spare
            .take()
            .or_else(|| self.recycle.lock().ok().and_then(|mut pool| pool.pop()))
            .unwrap_or_default()
    }

    fn take_pending(&mut self, out: &mut [u8]) -> usize {
        let taken = self.pending.len().min(out.len());
        out[..taken].copy_from_slice(&self.pending[..taken]);
        self.pending.drain(..taken);
        taken
    }

    pub(super) fn recv(&mut self) -> io::Result<Packet> {
        if self.gcm.is_some() {
            return self.recv_gcm();
        }
        let etm = self.mac.as_ref().is_some_and(|mac| mac.etm);
        let mut buffer = self.take_buffer();
        if buffer.len() < self.block {
            buffer.resize(self.block, 0);
        }
        let taken = self.take_pending(&mut buffer[..self.block]);
        if taken < self.block {
            self.io.read_exact(&mut buffer[taken..self.block])?;
        }
        if !etm && let Some(cipher) = self.cipher.as_mut() {
            cipher.apply(&mut buffer[..self.block]);
        }
        let length = u32::from_be_bytes(
            buffer[..4]
                .try_into()
                .map_err(|_| truncated("short packet"))?,
        );
        let length = usize::try_from(length).map_err(|_| truncated("packet too long"))?;
        let total = length
            .checked_add(4)
            .ok_or_else(|| truncated("packet too long"))?;
        if length < 5 || total < self.block || total > MAX_PACKET {
            return Err(truncated("invalid ssh packet length"));
        }
        let tag_len = self.mac.as_ref().map_or(0, |mac| mac.len);
        let framed = total + tag_len;
        if buffer.len() < framed {
            buffer.resize(framed, 0);
        }
        let taken = self.take_pending(&mut buffer[self.block..framed]);
        if taken < framed - self.block {
            self.io
                .read_exact(&mut buffer[self.block + taken..framed])?;
        }
        if etm {
            if let Some(mac) = self.mac.as_ref() {
                let mut tag = [0u8; 64];
                mac.tag(self.sequence, &[&buffer[..total]], &mut tag);
                if !crate::proxy::constant_time_eq(&tag[..mac.len], &buffer[total..framed]) {
                    return Err(truncated("ssh packet mac mismatch"));
                }
            }
            if let Some(cipher) = self.cipher.as_mut() {
                cipher.apply(&mut buffer[4..total]);
            }
        } else {
            if let Some(cipher) = self.cipher.as_mut() {
                cipher.apply(&mut buffer[self.block..total]);
            }
            if let Some(mac) = self.mac.as_ref() {
                let mut tag = [0u8; 64];
                mac.tag(self.sequence, &[&buffer[..total]], &mut tag);
                if !crate::proxy::constant_time_eq(&tag[..mac.len], &buffer[total..framed]) {
                    return Err(truncated("ssh packet mac mismatch"));
                }
            }
        }
        self.sequence = self.sequence.wrapping_add(1);
        let padding = usize::from(buffer[4]);
        if padding < 4 || padding + 5 >= total {
            return Err(truncated("invalid ssh padding"));
        }
        Ok(Packet {
            buffer,
            start: 5,
            end: total - padding,
        })
    }

    fn recv_gcm(&mut self) -> io::Result<Packet> {
        let mut buffer = self.take_buffer();
        if buffer.len() < 4 {
            buffer.resize(4, 0);
        }
        let taken = self.take_pending(&mut buffer[..4]);
        if taken < 4 {
            self.io.read_exact(&mut buffer[taken..4])?;
        }
        let length = u32::from_be_bytes(
            buffer[..4]
                .try_into()
                .map_err(|_| truncated("short packet"))?,
        );
        let length = usize::try_from(length).map_err(|_| truncated("packet too long"))?;
        let total = length
            .checked_add(4)
            .ok_or_else(|| truncated("packet too long"))?;
        if length < 5 || !(16..=MAX_PACKET).contains(&total) {
            return Err(truncated("invalid ssh packet length"));
        }
        let framed = total + 16;
        if buffer.len() < framed {
            buffer.resize(framed, 0);
        }
        let taken = self.take_pending(&mut buffer[4..framed]);
        if taken < framed - 4 {
            self.io.read_exact(&mut buffer[4 + taken..framed])?;
        }
        let mut length_bytes = [0u8; 4];
        length_bytes.copy_from_slice(&buffer[..4]);
        let (head, tail) = buffer.split_at_mut(total);
        let tag: [u8; 16] = tail[..16]
            .try_into()
            .map_err(|_| truncated("short packet tag"))?;
        let opened = self
            .gcm
            .as_mut()
            .ok_or_else(|| truncated("the ssh cipher is not active"))?
            .open(length_bytes, &mut head[4..], &tag);
        if !opened {
            return Err(truncated("ssh packet mac mismatch"));
        }
        self.sequence = self.sequence.wrapping_add(1);
        let padding = usize::from(buffer[4]);
        if padding < 4 || padding + 5 >= total {
            return Err(truncated("invalid ssh padding"));
        }
        Ok(Packet {
            buffer,
            start: 5,
            end: total - padding,
        })
    }
}

pub(super) fn read_until(reader: &mut PacketReader, want: u8) -> io::Result<Packet> {
    loop {
        let packet = reader.recv()?;
        match packet.kind() {
            Some(kind) if kind == want => return Ok(packet),
            Some(MSG_DISCONNECT) => {
                return Err(truncated("the server disconnected during key exchange"));
            }
            Some(MSG_IGNORE | MSG_DEBUG | MSG_EXT_INFO) => reader.recycle(packet.buffer),
            Some(other) => {
                return Err(truncated_owned(format!(
                    "the server sent message {other} where {want} was expected"
                )));
            }
            None => return Err(truncated("the server sent an empty packet")),
        }
    }
}

pub(super) fn read_banner(reader: &mut PacketReader) -> io::Result<Vec<u8>> {
    let mut chunk = [0u8; 512];
    let mut seen = 0usize;
    loop {
        let read = match reader.io.read(&mut chunk) {
            Ok(0) => return Err(truncated("the server closed before its banner")),
            Ok(read) => read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        reader.pending.extend_from_slice(&chunk[..read]);
        seen += read;
        if seen > MAX_BANNER {
            return Err(truncated("the server banner is too long"));
        }
        let mut start = 0;
        while let Some(end) = reader.pending[start..]
            .iter()
            .position(|byte| *byte == b'\n')
            .map(|offset| start + offset)
        {
            let line = &reader.pending[start..end];
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if line.starts_with(b"SSH-") {
                if line.len() > MAX_VERSION_LINE {
                    return Err(truncated("the server version line is too long"));
                }
                let version = line.to_vec();
                reader.pending.drain(..=end);
                return Ok(version);
            }
            start = end + 1;
        }
    }
}

#[derive(Debug)]
struct Negotiated {
    host_key: String,
    write_cipher: String,
    read_cipher: String,
    write_mac: String,
    read_mac: String,
    discard_guess: bool,
}

fn negotiate(packet: &[u8], algorithms: &Algorithms) -> io::Result<Negotiated> {
    let mut at = 17;
    let kex = take_str(packet, &mut at)?;
    let host_key = take_str(packet, &mut at)?;
    let cipher_c2s = take_str(packet, &mut at)?;
    let cipher_s2c = take_str(packet, &mut at)?;
    let mac_c2s = take_str(packet, &mut at)?;
    let mac_s2c = take_str(packet, &mut at)?;
    let compress_c2s = take_str(packet, &mut at)?;
    let compress_s2c = take_str(packet, &mut at)?;
    let _language_c2s = take_str(packet, &mut at)?;
    let _language_s2c = take_str(packet, &mut at)?;
    let first_follows = take_bool(packet, &mut at)?;
    let _reserved = take_u32(packet, &mut at)?;
    let pick = |client: &[String], server: &[u8]| -> Option<String> {
        client
            .iter()
            .find(|name| {
                server
                    .split(|byte| *byte == b',')
                    .any(|offered| offered == name.as_bytes())
            })
            .cloned()
    };
    pick(&algorithms.kex, kex)
        .ok_or_else(|| unsupported("the server offers no carried key exchange".to_owned()))?;
    let host_key_name = pick(&algorithms.host_keys, host_key)
        .ok_or_else(|| unsupported("the server offers no carried host key".to_owned()))?;
    let write_cipher = pick(&algorithms.ciphers, cipher_c2s)
        .ok_or_else(|| unsupported("the server offers no carried cipher".to_owned()))?;
    let read_cipher = pick(&algorithms.ciphers, cipher_s2c)
        .ok_or_else(|| unsupported("the server offers no carried cipher".to_owned()))?;
    let write_mac = if is_aead(&write_cipher) {
        String::new()
    } else {
        pick(&algorithms.macs, mac_c2s)
            .ok_or_else(|| unsupported("the server offers no carried MAC".to_owned()))?
    };
    let read_mac = if is_aead(&read_cipher) {
        String::new()
    } else {
        pick(&algorithms.macs, mac_s2c)
            .ok_or_else(|| unsupported("the server offers no carried MAC".to_owned()))?
    };
    if !has_name(compress_c2s, "none") || !has_name(compress_s2c, "none") {
        return Err(unsupported("the server requires compression".to_owned()));
    }
    let server_first_kex = kex.split(|byte| *byte == b',').next().unwrap_or(&[]);
    let server_first_host = host_key.split(|byte| *byte == b',').next().unwrap_or(&[]);
    let client_first_kex = algorithms.kex.first().map_or(&[][..], String::as_bytes);
    let client_first_host = algorithms
        .host_keys
        .first()
        .map_or(&[][..], String::as_bytes);
    let discard_guess = first_follows
        && (server_first_kex != client_first_kex || server_first_host != client_first_host);
    Ok(Negotiated {
        host_key: host_key_name,
        write_cipher,
        read_cipher,
        write_mac,
        read_mac,
        discard_guess,
    })
}

fn has_name(list: &[u8], name: &str) -> bool {
    list.split(|byte| *byte == b',')
        .any(|item| item == name.as_bytes())
}

pub(super) struct KexContext<'a> {
    pub algorithms: &'a Algorithms,
    pub client_version: &'a [u8],
    pub server_version: &'a [u8],
    pub pins: &'a [Vec<u8>],
    pub session_id: Option<[u8; 32]>,
    pub server_init: Option<&'a [u8]>,
}

pub(super) fn kex(
    writer: &mut PacketWriter,
    reader: &mut PacketReader,
    context: &KexContext<'_>,
) -> io::Result<[u8; 32]> {
    let ours = context.algorithms.kexinit();
    let theirs = if let Some(raw) = context.server_init {
        raw.to_vec()
    } else {
        writer.send(&ours)?;
        let packet = read_until(reader, MSG_KEXINIT)?;
        let raw = packet.raw().to_vec();
        reader.recycle(packet.buffer);
        raw
    };
    if context.server_init.is_some() {
        writer.send(&ours)?;
    }
    let negotiated = negotiate(&theirs, context.algorithms)?;
    if negotiated.discard_guess {
        let packet = reader.recv()?;
        reader.recycle(packet.buffer);
    }

    let secret = random::<32>()?;
    let public = x25519(secret, X25519_BASEPOINT_BYTES);
    let mut init = vec![MSG_KEX_ECDH_INIT];
    put_str(&mut init, &public);
    writer.send(&init)?;

    let packet = read_until(reader, MSG_KEX_ECDH_REPLY)?;
    let raw = packet.raw();
    let mut at = 1;
    let host_key = take_str(raw, &mut at)?.to_vec();
    let server_public = take_str(raw, &mut at)?.to_vec();
    let signature = take_str(raw, &mut at)?.to_vec();
    reader.recycle(packet.buffer);
    if server_public.len() != 32 {
        return Err(truncated("the server key is not curve25519"));
    }
    let server_public: [u8; 32] = server_public
        .try_into()
        .map_err(|_| truncated("the server key is not curve25519"))?;
    let shared = x25519(secret, server_public);
    if shared.iter().all(|byte| *byte == 0) {
        return Err(truncated("the server key has the wrong order"));
    }
    if !context.pins.is_empty() && !context.pins.iter().any(|pin| pin == &host_key) {
        let seen = base64::engine::general_purpose::STANDARD.encode(&host_key);
        return Err(truncated_owned(format!(
            "the server host key does not match host_key (got {seen})"
        )));
    }
    let shared = mpint(&shared);
    let mut encoded_k = Vec::new();
    put_str(&mut encoded_k, &shared);

    let mut transcript = Vec::new();
    put_str(&mut transcript, context.client_version);
    put_str(&mut transcript, context.server_version);
    put_str(&mut transcript, &ours);
    put_str(&mut transcript, &theirs);
    put_str(&mut transcript, &host_key);
    put_str(&mut transcript, &public);
    put_str(&mut transcript, &server_public);
    put_str(&mut transcript, &shared);
    let mut exchange = [0u8; 32];
    exchange.copy_from_slice(&Sha256::digest(&transcript));

    verify_host_key(&host_key, &negotiated.host_key, &signature, &exchange)?;

    let session_id = context.session_id.unwrap_or(exchange);
    let client = keys_for(
        *b"ACE",
        &negotiated.write_cipher,
        &negotiated.write_mac,
        &encoded_k,
        &exchange,
        &session_id,
    )?;
    let server = keys_for(
        *b"BDF",
        &negotiated.read_cipher,
        &negotiated.read_mac,
        &encoded_k,
        &exchange,
        &session_id,
    )?;
    writer.send(&[MSG_NEWKEYS])?;
    writer.activate(client);
    let packet = read_until(reader, MSG_NEWKEYS)?;
    reader.recycle(packet.buffer);
    reader.activate(server);
    Ok(session_id)
}

fn parse_kexinit(packet: &[u8]) -> io::Result<(Vec<String>, bool)> {
    if packet.first() != Some(&MSG_KEXINIT) || packet.len() < 17 {
        return Err(truncated("invalid ssh kexinit"));
    }
    let mut at = 17;
    let mut lists = Vec::new();
    for _ in 0..10 {
        let value = take_str(packet, &mut at)?;
        lists.push(
            std::str::from_utf8(value)
                .map_err(|_| truncated("ssh kexinit is not utf-8"))?
                .to_owned(),
        );
    }
    let first_follows = take_bool(packet, &mut at)?;
    Ok((lists, first_follows))
}

fn pick_server(client: &str, server: &[String]) -> Option<String> {
    client
        .split(',')
        .find(|name| server.iter().any(|offered| offered == name))
        .map(str::to_owned)
}

fn negotiate_server(their: &[u8], algorithms: &Algorithms) -> io::Result<Negotiated> {
    let (lists, first_follows) = parse_kexinit(their)?;
    pick_server(&lists[0], &algorithms.kex)
        .ok_or_else(|| unsupported("the client offers no carried key exchange".to_owned()))?;
    let host_key = pick_server(&lists[1], &algorithms.host_keys)
        .ok_or_else(|| unsupported("the client offers no carried host key".to_owned()))?;
    let read_cipher = pick_server(&lists[2], &algorithms.ciphers)
        .ok_or_else(|| unsupported("the client offers no carried cipher".to_owned()))?;
    let write_cipher = pick_server(&lists[3], &algorithms.ciphers)
        .ok_or_else(|| unsupported("the client offers no carried cipher".to_owned()))?;
    let read_mac = if is_aead(&read_cipher) {
        String::new()
    } else {
        pick_server(&lists[4], &algorithms.macs)
            .ok_or_else(|| unsupported("the client offers no carried MAC".to_owned()))?
    };
    let write_mac = if is_aead(&write_cipher) {
        String::new()
    } else {
        pick_server(&lists[5], &algorithms.macs)
            .ok_or_else(|| unsupported("the client offers no carried MAC".to_owned()))?
    };
    if !has_name(lists[6].as_bytes(), "none") || !has_name(lists[7].as_bytes(), "none") {
        return Err(unsupported("the client requires compression".to_owned()));
    }
    let client_first_kex = lists[0].split(',').next().unwrap_or("");
    let client_first_host = lists[1].split(',').next().unwrap_or("");
    let server_first_kex = algorithms.kex.first().map_or("", String::as_str);
    let server_first_host = algorithms.host_keys.first().map_or("", String::as_str);
    let discard_guess = first_follows
        && (client_first_kex != server_first_kex || client_first_host != server_first_host);
    Ok(Negotiated {
        host_key,
        write_cipher,
        read_cipher,
        write_mac,
        read_mac,
        discard_guess,
    })
}

pub(super) struct ServerKexContext<'a> {
    pub algorithms: &'a Algorithms,
    pub client_version: &'a [u8],
    pub server_version: &'a [u8],
    pub host_key: &'a super::keys::PrivateKey,
}

pub(super) fn server_kex(
    writer: &mut PacketWriter,
    reader: &mut PacketReader,
    context: &ServerKexContext<'_>,
) -> io::Result<[u8; 32]> {
    let ours = context.algorithms.kexinit();
    writer.send(&ours)?;
    let packet = read_until(reader, MSG_KEXINIT)?;
    let theirs = packet.raw().to_vec();
    reader.recycle(packet.into_buffer());
    let negotiated = negotiate_server(&theirs, context.algorithms)?;
    if negotiated.discard_guess {
        let packet = reader.recv()?;
        reader.recycle(packet.into_buffer());
    }
    let packet = read_until(reader, MSG_KEX_ECDH_INIT)?;
    let raw = packet.raw();
    let mut at = 1;
    let client_public = take_str(raw, &mut at)?.to_vec();
    reader.recycle(packet.into_buffer());
    if client_public.len() != 32 {
        return Err(truncated("the client key is not curve25519"));
    }
    let client_public: [u8; 32] = client_public
        .try_into()
        .map_err(|_| truncated("the client key is not curve25519"))?;
    let secret = random::<32>()?;
    let server_public = x25519(secret, X25519_BASEPOINT_BYTES);
    let shared = x25519(secret, client_public);
    if shared.iter().all(|byte| *byte == 0) {
        return Err(truncated("the client key has the wrong order"));
    }
    let shared = mpint(&shared);
    let mut encoded_k = Vec::new();
    put_str(&mut encoded_k, &shared);
    let host_key = context.host_key.blob();
    let mut transcript = Vec::new();
    put_str(&mut transcript, context.client_version);
    put_str(&mut transcript, context.server_version);
    put_str(&mut transcript, &theirs);
    put_str(&mut transcript, &ours);
    put_str(&mut transcript, &host_key);
    put_str(&mut transcript, &client_public);
    put_str(&mut transcript, &server_public);
    put_str(&mut transcript, &shared);
    let mut exchange = [0u8; 32];
    exchange.copy_from_slice(&Sha256::digest(&transcript));
    let signature = context.host_key.sign(&negotiated.host_key, &exchange)?;
    let mut reply = vec![MSG_KEX_ECDH_REPLY];
    put_str(&mut reply, &host_key);
    put_str(&mut reply, &server_public);
    put_str(&mut reply, &signature);
    writer.send(&reply)?;
    let session_id = exchange;
    let read_keys = keys_for(
        *b"ACE",
        &negotiated.read_cipher,
        &negotiated.read_mac,
        &encoded_k,
        &exchange,
        &session_id,
    )?;
    let write_keys = keys_for(
        *b"BDF",
        &negotiated.write_cipher,
        &negotiated.write_mac,
        &encoded_k,
        &exchange,
        &session_id,
    )?;
    writer.send(&[MSG_NEWKEYS])?;
    writer.activate(write_keys);
    let packet = read_until(reader, MSG_NEWKEYS)?;
    reader.recycle(packet.into_buffer());
    reader.activate(read_keys);
    Ok(session_id)
}

pub(super) fn random<const N: usize>() -> io::Result<[u8; N]> {
    let mut out = [0u8; N];
    random_fill(&mut out)?;
    Ok(out)
}

fn random_fill(out: &mut [u8]) -> io::Result<()> {
    getrandom::fill(out).map_err(|error| io::Error::other(error.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;

    #[test]
    fn a_channel_data_packet_hands_its_own_buffer_to_the_queue() {
        let payload: Vec<u8> = (0u8..32).collect();
        let mut buffer = vec![0u8; 14 + payload.len()];
        buffer[5] = MSG_CHANNEL_DATA;
        buffer[6..10].copy_from_slice(&7u32.to_be_bytes());
        buffer[10..14].copy_from_slice(&32u32.to_be_bytes());
        buffer[14..].copy_from_slice(&payload);
        let base = buffer.as_ptr();
        let capacity = buffer.capacity();
        let packet = Packet {
            buffer,
            start: 5,
            end: 14 + payload.len(),
        };
        let (buffer, start, end) = packet.into_channel_data(payload.len());
        assert_eq!(buffer.as_ptr(), base);
        assert_eq!(buffer.capacity(), capacity);
        assert_eq!((start, end), (14, 14 + payload.len()));
        assert_eq!(&buffer[start..end], payload.as_slice());
    }

    fn algorithms() -> Algorithms {
        Algorithms {
            kex: vec![
                "curve25519-sha256".to_owned(),
                "curve25519-sha256@libssh.org".to_owned(),
            ],
            ciphers: vec![
                "aes128-gcm@openssh.com".to_owned(),
                "aes128-ctr".to_owned(),
                "aes256-ctr".to_owned(),
            ],
            macs: vec![
                "hmac-sha2-256-etm@openssh.com".to_owned(),
                "hmac-sha2-256".to_owned(),
                "hmac-sha1".to_owned(),
            ],
            host_keys: vec!["ecdsa-sha2-nistp256".to_owned(), "ssh-ed25519".to_owned()],
        }
    }

    fn server_kex(
        kex: &str,
        host: &str,
        c2s: &str,
        s2c: &str,
        mac_c2s: &str,
        mac_s2c: &str,
        first_follows: bool,
    ) -> Vec<u8> {
        let mut out = vec![MSG_KEXINIT];
        out.extend_from_slice(&[0u8; 16]);
        for list in [
            kex, host, c2s, s2c, mac_c2s, mac_s2c, "none", "none", "", "",
        ] {
            put_str(&mut out, list.as_bytes());
        }
        out.push(u8::from(first_follows));
        out.extend_from_slice(&[0u8; 4]);
        out
    }

    #[test]
    fn padding_keeps_the_packet_on_a_block_and_above_four() {
        assert_eq!(padding_len(0, 8), 11);
        assert_eq!(padding_len(3, 8), 8);
        assert_eq!(padding_len(7, 8), 4);
        assert_eq!(padding_len(11, 16), 16);
        assert_eq!(padding_len(15, 16), 12);
    }

    #[test]
    fn cleartext_length_packets_pad_the_encrypted_body_only() {
        assert_eq!(padding_len_clear(0, 16), 15);
        assert_eq!(padding_len_clear(3, 16), 12);
        assert_eq!(padding_len_clear(10, 16), 5);
        assert_eq!(padding_len_clear(11, 16), 4);
        assert_eq!(padding_len_clear(12, 16), 19);
        for payload in 0..64 {
            assert_eq!((payload + 1 + padding_len_clear(payload, 16)) % 16, 0);
        }
    }

    #[test]
    fn kexinit_names_the_lists_in_preference_order() {
        let message = algorithms().kexinit();
        assert_eq!(message[0], MSG_KEXINIT);
        let mut at = 17;
        assert_eq!(
            take_str(&message, &mut at).unwrap(),
            b"curve25519-sha256,curve25519-sha256@libssh.org"
        );
        assert_eq!(
            take_str(&message, &mut at).unwrap(),
            b"ecdsa-sha2-nistp256,ssh-ed25519"
        );
        assert_eq!(
            take_str(&message, &mut at).unwrap(),
            b"aes128-gcm@openssh.com,aes128-ctr,aes256-ctr"
        );
        assert_eq!(
            take_str(&message, &mut at).unwrap(),
            b"aes128-gcm@openssh.com,aes128-ctr,aes256-ctr"
        );
        assert_eq!(
            take_str(&message, &mut at).unwrap(),
            b"hmac-sha2-256-etm@openssh.com,hmac-sha2-256,hmac-sha1"
        );
        assert_eq!(
            take_str(&message, &mut at).unwrap(),
            b"hmac-sha2-256-etm@openssh.com,hmac-sha2-256,hmac-sha1"
        );
        assert_eq!(take_str(&message, &mut at).unwrap(), b"none");
        assert_eq!(take_str(&message, &mut at).unwrap(), b"none");
        assert_eq!(take_str(&message, &mut at).unwrap(), b"");
        assert_eq!(take_str(&message, &mut at).unwrap(), b"");
        assert_eq!(at, message.len() - 5);
    }

    #[test]
    fn each_direction_negotiates_its_own_cipher() {
        let server = server_kex(
            "curve25519-sha256",
            "ssh-ed25519",
            "aes256-ctr",
            "aes128-ctr",
            "hmac-sha1",
            "hmac-sha2-256",
            false,
        );
        let negotiated = negotiate(&server, &algorithms()).expect("negotiates");
        assert_eq!(negotiated.host_key, "ssh-ed25519");
        assert_eq!(negotiated.write_cipher, "aes256-ctr");
        assert_eq!(negotiated.read_cipher, "aes128-ctr");
        assert_eq!(negotiated.write_mac, "hmac-sha1");
        assert_eq!(negotiated.read_mac, "hmac-sha2-256");
        assert!(!negotiated.discard_guess);
    }

    #[test]
    fn a_mismatched_guess_is_discarded() {
        let server = server_kex(
            "curve25519-sha256@libssh.org",
            "ssh-ed25519",
            "aes128-ctr",
            "aes128-ctr",
            "hmac-sha2-256",
            "hmac-sha2-256",
            true,
        );
        assert!(negotiate(&server, &algorithms()).unwrap().discard_guess);
        let agreed = server_kex(
            "curve25519-sha256",
            "ecdsa-sha2-nistp256",
            "aes128-ctr",
            "aes128-ctr",
            "hmac-sha2-256",
            "hmac-sha2-256",
            true,
        );
        assert!(!negotiate(&agreed, &algorithms()).unwrap().discard_guess);
    }

    #[test]
    fn a_server_without_a_carried_cipher_is_refused() {
        let server = server_kex(
            "curve25519-sha256",
            "ssh-ed25519",
            "chacha20-poly1305@openssh.com",
            "chacha20-poly1305@openssh.com",
            "hmac-sha2-256",
            "hmac-sha2-256",
            false,
        );
        let error = negotiate(&server, &algorithms()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    }

    #[test]
    fn etm_macs_are_carried() {
        let mac = MacKey::new("hmac-sha2-256-etm@openssh.com", &[7u8; 32]).expect("carries");
        assert!(mac.etm);
        assert_eq!(mac.len, 32);
        assert!(!MacKey::new("hmac-sha2-256", &[7u8; 32]).unwrap().etm);
    }

    #[test]
    fn an_aead_cipher_negotiates_without_a_common_mac() {
        let server = server_kex(
            "curve25519-sha256",
            "ssh-ed25519",
            "aes128-gcm@openssh.com",
            "aes128-gcm@openssh.com",
            "",
            "",
            false,
        );
        let negotiated = negotiate(&server, &algorithms()).expect("negotiates");
        assert_eq!(negotiated.write_cipher, "aes128-gcm@openssh.com");
        assert_eq!(negotiated.read_cipher, "aes128-gcm@openssh.com");
        assert_eq!(negotiated.write_mac, "");
        assert_eq!(negotiated.read_mac, "");
    }
}

#[cfg(test)]
mod math_order14_eq_cost {

    fn constant_time_eq_old(left: &[u8], right: &[u8]) -> bool {
        if left.len() != right.len() {
            return false;
        }
        let mut difference = 0u8;
        for (a, b) in left.iter().zip(right) {
            difference |= a ^ b;
        }
        difference == 0
    }

    #[inline(never)]
    fn eq_fast(rounds: usize) -> usize {
        let left = [0x5au8; 40];
        let right = [0x5au8; 40];
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(usize::from(crate::proxy::constant_time_eq(
                std::hint::black_box(&left),
                std::hint::black_box(&right),
            )));
        }
        total
    }

    #[inline(never)]
    fn eq_old(rounds: usize) -> usize {
        let left = [0x5au8; 40];
        let right = [0x5au8; 40];
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(usize::from(constant_time_eq_old(
                std::hint::black_box(&left),
                std::hint::black_box(&right),
            )));
        }
        total
    }

    #[test]
    fn the_packet_mac_compare_is_the_same_verdict_for_every_width() {
        for left in [
            b"".as_slice(),
            b"a",
            b"same",
            b"a-thirty-two-byte-secret-value!!",
        ] {
            for right in [
                b"".as_slice(),
                b"b",
                b"same",
                b"a-thirty-two-byte-secret-value??",
            ] {
                assert_eq!(
                    crate::proxy::constant_time_eq(left, right),
                    constant_time_eq_old(left, right)
                );
            }
        }
        assert_eq!(eq_fast(64), eq_old(64));
    }
}
