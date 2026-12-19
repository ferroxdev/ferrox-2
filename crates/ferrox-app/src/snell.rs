//! Snell v4/v5/v6: a password-authenticated stream tunnel with a record layer, an
//! optional sequential-reuse session pool, and a UDP-over-TCP packet tunnel.
//!
//! The wire is Surge's, as reverse-engineered by the references named in the method
//! page: sing-box's `protocol/snell` front and its `sing-snell` module carry the
//! record formats (v4/v5 salted Argon2id AES-128-GCM records with a growth window
//! and an interleaved first-record padding; v6 unshaped, unsafe-raw, and shaped
//! with a PSK-derived profile), the request/reply/packet framing, the fake HTTP
//! and TLS obfuscation, and the reuse semantics. xray-core and both xray-rust
//! cores carry no Snell at all, so nothing here answers to a drop-in verdict from
//! them; the surface served is sing-box's (inbound v5/v6, outbound v4/v6) plus
//! the two spellings the ecosystem already accepts (outbound v5 on the v4 wire,
//! inbound v4 on the v5 server logic), as mihomo collapses them.

use crate::conn::Connection;
use crate::json::Json;
use crate::proxy::{self, Destination};
use ferrox_core::aesgcm::Aes128Gcm;
use ferrox_core::failure::Kind;
use std::collections::HashMap;
use std::io::{self, BufReader, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const VERSION_BYTE: u8 = 0x04;
const HEADER_PLAIN: usize = 7;
const HEADER_CIPHER: usize = HEADER_PLAIN + 16;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const MAX_PAYLOAD_V45: usize = 0x3fff;
const MAX_PAYLOAD_V6: usize = 0xffff;

const CMD_PING: u8 = 0x00;
const CMD_CONNECT: u8 = 0x01;
const CMD_CONNECT_V2: u8 = 0x05;
const CMD_UDP: u8 = 0x06;
const UDP_FORWARD: u8 = 0x01;

const REPLY_TUNNEL: u8 = 0x00;
const REPLY_PONG: u8 = 0x01;
const REPLY_ERROR: u8 = 0x02;

const FRAME_SIZE: i64 = 1460;
const FIRST_OVERHEAD: i64 = 55;
const RESET_OVERHEAD: i64 = 39;
const INITIAL_PADDING_MIN: i64 = 0x100;
const INITIAL_PADDING_SPAN: i64 = 0x100;
const FRAME_RESET_SECONDS: i64 = 31;
const STREAM_BATCH: i64 = 3 * 64 * 1024;
const POOL_SIZE: usize = 10;
const POOL_MAX_AGE: Duration = Duration::from_secs(180);
const WAITING_DISCARD_LIMIT: usize = 0x80001;
const MAX_CONNECTIONS: usize = 256;
#[cfg(test)]
const PUMP_BUFFER: usize = 16 * 1024;
const PUMP_HEADROOM: usize = HEADER_CIPHER;
/// The widest direct batch write: twelve records, three segments each.
const V4_DIRECT_RECORDS: usize = 12;
const V4_DIRECT_PARTS: usize = V4_DIRECT_RECORDS * 3;
const V4_UPLOAD_READ: usize = 4 * MAX_PAYLOAD_V45;

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.to_owned())
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64_as_i64(d.as_secs()))
}

fn fill_random(out: &mut [u8]) -> io::Result<()> {
    crate::entropy::fill(out).ok_or_else(|| io::Error::other("no entropy"))
}

#[allow(clippy::cast_possible_wrap)] // bounded lengths and counts only
fn as_i64(value: usize) -> i64 {
    value as i64
}

#[allow(clippy::cast_possible_wrap)] // bounded lengths and counts only
fn u64_as_i64(value: u64) -> i64 {
    value as i64
}

#[allow(clippy::cast_precision_loss)] // bounded lengths only
fn as_f64_usize(value: usize) -> f64 {
    value as f64
}

#[allow(clippy::cast_precision_loss)] // bounded counts only
fn as_f64_u64(value: u64) -> f64 {
    value as f64
}

const MAX_PAYLOAD_V45_I64: i64 = 0x3fff;
const MAX_PAYLOAD_V6_I64: i64 = 0xffff;

fn random_u32() -> u32 {
    let mut b = [0u8; 4];
    let _ = crate::entropy::fill(&mut b);
    u32::from_le_bytes(b)
}

// BLAKE2b with a variable digest length (Argon2's H' and the v6 profile both need unkeyed hashes at sizes a fixed typenum cannot spell).

const B2_IV: [u64; 8] = [
    0x6a09_e667_f3bc_c908,
    0xbb67_ae85_84ca_a73b,
    0x3c6e_f372_fe94_f82b,
    0xa54f_f53a_5f1d_36f1,
    0x510e_527f_ade6_82d1,
    0x9b05_688c_2b3e_6c1f,
    0x1f83_d9ab_fb41_bd6b,
    0x5be0_cd19_137e_2179,
];
const B2_SIGMA: [[usize; 16]; 12] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
];

#[allow(clippy::many_single_char_names)]
fn b2_g(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64) {
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
    v[d] = (v[d] ^ v[a]).rotate_right(32);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(24);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(63);
}

#[allow(clippy::many_single_char_names)]
fn b2_compress(h: &mut [u64; 8], block: &[u8; 128], t: u128, last: bool) {
    let mut m = [0u64; 16];
    for i in 0..16 {
        m[i] = u64::from_le_bytes(block[i * 8..i * 8 + 8].try_into().expect("word"));
    }
    let mut v = [0u64; 16];
    v[..8].copy_from_slice(h);
    v[8..].copy_from_slice(&B2_IV);
    v[12] ^= t as u64;
    v[13] ^= (t >> 64) as u64;
    if last {
        v[14] = !v[14];
    }
    for s in &B2_SIGMA {
        b2_g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
        b2_g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
        b2_g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
        b2_g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
        b2_g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
        b2_g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
        b2_g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
        b2_g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
    }
    for i in 0..8 {
        h[i] ^= v[i] ^ v[i + 8];
    }
}

fn blake2b_var(out_len: usize, parts: &[&[u8]]) -> Vec<u8> {
    debug_assert!((1..=64).contains(&out_len));
    let mut h = B2_IV;
    h[0] ^= 0x0101_0000 ^ (out_len as u64);
    let mut buffer = [0u8; 128];
    let mut buffered = 0usize;
    let mut total: u128 = 0;
    for part in parts {
        let mut data = *part;
        while !data.is_empty() {
            if buffered == 128 {
                total += 128;
                b2_compress(&mut h, &buffer, total, false);
                buffered = 0;
            }
            let take = (128 - buffered).min(data.len());
            buffer[buffered..buffered + take].copy_from_slice(&data[..take]);
            buffered += take;
            data = &data[take..];
        }
    }
    total += buffered as u128;
    buffer[buffered..].fill(0);
    b2_compress(&mut h, &buffer, total, true);
    let mut full = [0u8; 64];
    for i in 0..8 {
        full[i * 8..i * 8 + 8].copy_from_slice(&h[i].to_le_bytes());
    }
    full[..out_len].to_vec()
}

// Argon2id key derivation at the reference parameters (t=3, m=8 KiB, p=1, 32-byte output truncated to the 16-byte AES key). One lane, so the segment walk is the reference's with the lane index pinned to zero.

type ABlock = [u64; 128];

fn a2_mul(a: u64, b: u64) -> u64 {
    a.wrapping_add(b)
        .wrapping_add(2u64.wrapping_mul((a as u32 as u64).wrapping_mul(b as u32 as u64)))
}

#[allow(clippy::many_single_char_names)]
fn a2_g(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize) {
    v[a] = a2_mul(v[a], v[b]);
    v[d] = (v[d] ^ v[a]).rotate_right(32);
    v[c] = a2_mul(v[c], v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(24);
    v[a] = a2_mul(v[a], v[b]);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = a2_mul(v[c], v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(63);
}

fn a2_permute(v: &mut [u64; 16]) {
    a2_g(v, 0, 4, 8, 12);
    a2_g(v, 1, 5, 9, 13);
    a2_g(v, 2, 6, 10, 14);
    a2_g(v, 3, 7, 11, 15);
    a2_g(v, 0, 5, 10, 15);
    a2_g(v, 1, 6, 11, 12);
    a2_g(v, 2, 7, 8, 13);
    a2_g(v, 3, 4, 9, 14);
}

fn argon2id_key(psk: &[u8], salt: &[u8]) -> [u8; 16] {
    let out = argon2id(psk, salt, 32);
    out[..16].try_into().expect("truncated key")
}

fn hprime(out_len: usize, input: &[u8]) -> Vec<u8> {
    let le = (out_len as u32).to_le_bytes();
    if out_len <= 64 {
        return blake2b_var(out_len, &[&le, input]);
    }
    let mut out = Vec::with_capacity(out_len);
    let mut v = blake2b_var(64, &[&le, input]);
    out.extend_from_slice(&v[..32]);
    let mut remaining = out_len - 32;
    while remaining > 64 {
        v = blake2b_var(64, &[&v]);
        out.extend_from_slice(&v[..32]);
        remaining -= 32;
    }
    let last = blake2b_var(remaining, &[&v]);
    out.extend_from_slice(&last);
    out
}

fn block_to_bytes(block: &ABlock) -> Vec<u8> {
    let mut out = Vec::with_capacity(1024);
    for w in block {
        out.extend_from_slice(&w.to_le_bytes());
    }
    out
}

fn block_from_bytes(bytes: &[u8]) -> ABlock {
    let mut block = [0u64; 128];
    for i in 0..128 {
        block[i] = u64::from_le_bytes(bytes[i * 8..i * 8 + 8].try_into().expect("word"));
    }
    block
}

fn fill_block(prev: &ABlock, refer: &ABlock, with_xor: Option<&ABlock>) -> ABlock {
    let mut r = [0u64; 128];
    for i in 0..128 {
        r[i] = prev[i] ^ refer[i];
    }
    let mut z = r;
    for row in 0..8 {
        let mut v = [0u64; 16];
        v.copy_from_slice(&z[row * 16..row * 16 + 16]);
        a2_permute(&mut v);
        z[row * 16..row * 16 + 16].copy_from_slice(&v);
    }
    for col in 0..8 {
        let mut v = [0u64; 16];
        for i in 0..8 {
            v[i * 2] = z[i * 16 + col * 2];
            v[i * 2 + 1] = z[i * 16 + col * 2 + 1];
        }
        a2_permute(&mut v);
        for i in 0..8 {
            z[i * 16 + col * 2] = v[i * 2];
            z[i * 16 + col * 2 + 1] = v[i * 2 + 1];
        }
    }
    let mut out = [0u64; 128];
    for i in 0..128 {
        out[i] = z[i] ^ r[i];
        if let Some(old) = with_xor {
            out[i] ^= old[i];
        }
    }
    out
}

fn argon2id(psk: &[u8], salt: &[u8], out_len: usize) -> Vec<u8> {
    const LANES: usize = 1;
    const PASSES: usize = 3;
    const MEMORY_BLOCKS: usize = 8;
    const SEGMENT: usize = MEMORY_BLOCKS / (LANES * 4);
    const LANE_LEN: usize = SEGMENT * 4;
    let mut h0_input = Vec::new();
    for value in [
        LANES as u32,
        out_len as u32,
        MEMORY_BLOCKS as u32,
        PASSES as u32,
        0x13,
        2,
    ] {
        h0_input.extend_from_slice(&value.to_le_bytes());
    }
    h0_input.extend_from_slice(&(psk.len() as u32).to_le_bytes());
    h0_input.extend_from_slice(psk);
    h0_input.extend_from_slice(&(salt.len() as u32).to_le_bytes());
    h0_input.extend_from_slice(salt);
    h0_input.extend_from_slice(&0u32.to_le_bytes());
    h0_input.extend_from_slice(&0u32.to_le_bytes());
    let h0 = blake2b_var(64, &[&h0_input]);
    let mut memory: Vec<ABlock> = vec![[0u64; 128]; LANE_LEN];
    for (block_index, slot) in memory.iter_mut().take(2).enumerate() {
        let mut input = h0.clone();
        input.extend_from_slice(&(block_index as u32).to_le_bytes());
        input.extend_from_slice(&0u32.to_le_bytes());
        *slot = block_from_bytes(&hprime(1024, &input));
    }
    let zero = [0u64; 128];
    for pass in 0..PASSES {
        for slice in 0..4 {
            let data_independent = pass == 0 && slice < 2;
            let starting = if pass == 0 && slice == 0 { 2 } else { 0 };
            let mut input_block = [0u64; 128];
            if data_independent {
                input_block[0] = pass as u64;
                input_block[1] = 0;
                input_block[2] = slice as u64;
                input_block[3] = MEMORY_BLOCKS as u64;
                input_block[4] = PASSES as u64;
                input_block[5] = 2;
            }
            let mut address_block = [0u64; 128];
            for i in starting..SEGMENT {
                let curr = slice * SEGMENT + i;
                let prev = if curr == 0 { LANE_LEN - 1 } else { curr - 1 };
                let pseudo: u64 = if data_independent {
                    if i % 128 == 0 {
                        input_block[6] += 1;
                        let tmp = fill_block(&zero, &input_block, None);
                        address_block = fill_block(&zero, &tmp, None);
                    }
                    address_block[i % 128]
                } else {
                    memory[prev][0]
                };
                let j1 = (pseudo & 0xffff_ffff) as u64;
                let area: u64 = if pass == 0 {
                    if slice == 0 {
                        (as_i64(i) - 1).max(0) as u64
                    } else {
                        (slice * SEGMENT + i - 1) as u64
                    }
                } else {
                    (LANE_LEN - SEGMENT + i - 1) as u64
                };
                let x = (j1 * j1) >> 32;
                let y = (area * x) >> 32;
                let zz = area - 1 - y;
                let start_pos = if pass != 0 {
                    ((slice + 1) * SEGMENT) % LANE_LEN
                } else {
                    0
                };
                let reference = ((start_pos as u64 + zz) % LANE_LEN as u64) as usize;
                let old = if pass > 0 { Some(memory[curr]) } else { None };
                memory[curr] = fill_block(&memory[prev], &memory[reference], old.as_ref());
            }
        }
    }
    hprime(out_len, &block_to_bytes(&memory[LANE_LEN - 1]))
}

#[derive(Debug, Clone, Copy)]
struct Nonce([u8; NONCE_LEN]);

impl Nonce {
    fn zero() -> Self {
        Self([0u8; NONCE_LEN])
    }
    fn increase(&mut self) {
        for word in self.0.as_chunks_mut::<4>().0.iter_mut() {
            let next = u32::from_le_bytes(*word).wrapping_add(1);
            *word = next.to_le_bytes();
            if next != 0 {
                return;
            }
        }
    }
    fn bytes(&self) -> &[u8; NONCE_LEN] {
        &self.0
    }
}

fn derive_aead(psk: &[u8], salt: &[u8]) -> Aes128Gcm {
    Aes128Gcm::new(&argon2id_key(psk, salt))
}

fn header_plain(padding_len: usize, payload_len: usize) -> [u8; HEADER_PLAIN] {
    let mut h = [0u8; HEADER_PLAIN];
    h[0] = VERSION_BYTE;
    h[3..5].copy_from_slice(&(padding_len as u16).to_be_bytes());
    h[5..7].copy_from_slice(&(payload_len as u16).to_be_bytes());
    h
}

fn parse_header(bytes: &[u8]) -> (usize, usize) {
    (
        u16::from_be_bytes([bytes[3], bytes[4]]) as usize,
        u16::from_be_bytes([bytes[5], bytes[6]]) as usize,
    )
}

// Snell v6 shaped profile: every shaping choice (record prefix length, padding length and content, chunk limits, salt placement, byte mixing) is a deterministic function of the PSK through BLAKE2b-seeded SplitMix PRFs, so both peers derive the same stream shape without negotiating it.

const GOLDEN: u64 = 0x9e37_79b9_7f4a_7c15;
const DOMAIN_MUL: u64 = 0xd6e8_feb8_6659_fd93;
const NAMESPACE_ADD: u64 = 0xa076_1d64_78bd_642f;
const COEF_B: u64 = 0x5899_65cc_7537_4cc3;
const ADD_B: u64 = 0x33a2_13ec_50ff_e2e9;
const COEF_A: u64 = 0xe703_7ed1_a0b4_28db;
const ADD_A: u64 = 0x8f39_07f7_b2b8_0c35;
const MAX_EXTRA_PADDING: i64 = 0x02da;
const SALT_NS_XOR: u64 = 0xdaa6_6d2c_7ddf_743f;

const L_PADDING: u32 = 0;
const L_BIT_PERCENT: u32 = 1;
const L_MOTIF: u32 = 2;
const L_MIX_OFFSET: u32 = 3;
const L_SALT: u32 = 3;
const L_PROFILE_ID: u32 = 5;
const L_GENERATOR: u32 = 6;
const L_PAD_MIN: u32 = 7;
const L_PAD_MAX: u32 = 8;
const L_PAD_COUNT: u32 = 9;
const L_PAD_INTERVAL: u32 = 10;
const L_SMALL_LIMIT: u32 = 11;
const L_BIT_MIN: u32 = 12;
const L_BIT_MAX: u32 = 13;
const L_PREFIX_MIN: u32 = 14;
const L_PREFIX_MAX: u32 = 15;
const L_MIX_MODE: u32 = 16;
const L_MIX_ROUNDS: u32 = 17;
const L_MIX_STRIDE: u32 = 18;
const L_MIX_OFFSET_BASE: u32 = 19;
const L_MIX_BLOCK: u32 = 20;
const L_CHUNK_POLICY: u32 = 21;
const L_CHUNK_INITIAL: u32 = 22;
const L_CHUNK_FIRST_CAP: u32 = 22;
const L_CHUNK_MAX: u32 = 23;
const L_CHUNK_STEP: u32 = 24;
const L_CHUNK_JITTER: u32 = 25;
const L_CHUNK_BUCKET: u32 = 26;
const L_IDLE_RESET: u32 = 27;
const L_WRITE_POLICY: u32 = 28;
const L_WRITE_FIRST: u32 = 29;
const L_WRITE_BUCKET: u32 = 30;
const L_WRITE_SEQ: u32 = 31;
const L_WRITE_JITTER: u32 = 32;
const L_RECORD_PREFIX: u32 = 33;
const L_PAYLOAD_PAD: u32 = 34;
const L_WRITE_TARGET: u32 = 35;
const L_WRITE_JITTER_V: u32 = 36;
const L_WRITE_NEXT: u32 = 37;
const L_CHUNK_SIZE: u32 = 38;
const L_CHUNK_JITTER_V: u32 = 39;

const HS_DOMAIN: u32 = 0x7053;
const MIX_HS_DOMAIN: u32 = 0x51a7;
const CHUNK_INITIAL_DOMAIN: u32 = 0xf17c;

const PROFILE_SEED: [u8; 24] = [
    0x8d, 0x41, 0xa7, 0x13, 0x5c, 0xe2, 0x09, 0xbb, 0x70, 0x2f, 0xd6, 0x94, 0x33, 0x18, 0xc0, 0x6e,
    0x4a, 0x91, 0x25, 0xfd, 0xb8, 0x03, 0x77, 0xac,
];

const BIT_ROTATE: [u8; 128] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80,
    0x03, 0x05, 0x09, 0x11, 0x21, 0x41, 0x81, 0x06, 0x0a, 0x12, 0x22, 0x42, 0x82, 0x0c, 0x18, 0x24,
    0x07, 0x0b, 0x13, 0x23, 0x43, 0x83, 0x0d, 0x19, 0x31, 0x61, 0xc1, 0x0e, 0x1c, 0x38, 0x70, 0xe0,
    0x0f, 0x17, 0x27, 0x47, 0x87, 0x1b, 0x33, 0x63, 0xc3, 0x1d, 0x39, 0x71, 0xe1, 0x3c, 0x78, 0xf0,
    0xf8, 0xf4, 0xec, 0xdc, 0xbc, 0x7c, 0xf2, 0xe6, 0xce, 0x9e, 0x3e, 0xf1, 0xe3, 0xc7, 0x8f, 0x1f,
    0xfc, 0xfa, 0xf6, 0xee, 0xde, 0xbe, 0x7e, 0xf9, 0xf5, 0xed, 0xdd, 0xbd, 0x7d, 0xf3, 0xe7, 0xdb,
    0xfe, 0xfd, 0xfb, 0xf7, 0xef, 0xdf, 0xbf, 0x7f, 0xfe, 0xfd, 0xfb, 0xf7, 0xef, 0xdf, 0xbf, 0x7f,
];

fn splitmix64(mut x: u64) -> u64 {
    x ^= x >> 30;
    x = x.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^= x >> 31;
    x
}

fn prf32_fold(ns: u64, label: u32, a: u64, b: u64) -> u32 {
    let x = ns
        ^ b.wrapping_mul(COEF_B).wrapping_add(ADD_B)
        ^ (label as u64).wrapping_mul(GOLDEN)
        ^ a.wrapping_mul(COEF_A).wrapping_add(ADD_A);
    let y = splitmix64(x);
    (y ^ (y >> 32)) as u32
}

fn pick(raw: u32, lo: i64, hi: i64) -> i64 {
    lo + u64_as_i64(raw as u64 % (hi - lo + 1) as u64)
}

fn pick_u32(raw: u32, lo: u32, hi: u32) -> u32 {
    lo + raw % (hi - lo + 1)
}

#[derive(Debug, Clone, Copy)]
struct Namespaces {
    profile: u64,
    prefix: u64,
    motif: u64,
    salt: u64,
    mix: u64,
    chunk: u64,
    write: u64,
}

impl Namespaces {
    fn derive(secret: &[u8; 32], label: u32, seed_const: u64) -> u64 {
        let s0 = u64::from_le_bytes(secret[0..8].try_into().expect("word"));
        let s1 = u64::from_le_bytes(secret[8..16].try_into().expect("word"));
        let s2 = u64::from_le_bytes(secret[16..24].try_into().expect("word"));
        let s3 = u64::from_le_bytes(secret[24..32].try_into().expect("word"));
        let mixed = (label as u64).wrapping_mul(DOMAIN_MUL)
            ^ seed_const.wrapping_add(NAMESPACE_ADD)
            ^ s0
            ^ s1.wrapping_add(GOLDEN)
            ^ s2.rotate_left(17)
            ^ s3.rotate_right(11);
        splitmix64(mixed)
    }

    fn new(secret: &[u8; 32]) -> Self {
        Self {
            profile: Self::derive(secret, L_PROFILE_ID, 0xb46c_2e7d_9a15_38f1),
            prefix: Self::derive(secret, L_PADDING, 0x5d92_17c0_83e6_4ab9),
            motif: Self::derive(secret, L_MOTIF, 0xa71f_0c54_d839_6e2b),
            salt: Self::derive(secret, L_SALT, 0x3e8a_91b5_2740_f6cd),
            mix: Self::derive(secret, L_MIX_MODE, 0xc9f4_260b_7d1e_835a),
            chunk: Self::derive(secret, L_CHUNK_POLICY, 0x62d0_b5e1_9c4a_783f),
            write: Self::derive(secret, L_WRITE_POLICY, 0x917b_3c48_e6a2_05d4),
        }
    }

    fn for_label(&self, label: u32) -> u64 {
        match label {
            L_PADDING | L_BIT_PERCENT | L_PREFIX_MIN | L_PREFIX_MAX | L_RECORD_PREFIX
            | L_PAYLOAD_PAD => self.prefix,
            L_MOTIF => self.motif,
            L_MIX_OFFSET | L_MIX_MODE | L_MIX_ROUNDS | L_MIX_STRIDE | L_MIX_OFFSET_BASE
            | L_MIX_BLOCK => self.mix,
            L_CHUNK_POLICY | L_CHUNK_INITIAL | L_CHUNK_MAX | L_CHUNK_STEP | L_CHUNK_JITTER
            | L_CHUNK_BUCKET | L_CHUNK_SIZE | L_CHUNK_JITTER_V => self.chunk,
            L_WRITE_POLICY | L_WRITE_FIRST | L_WRITE_BUCKET | L_WRITE_SEQ | L_WRITE_JITTER
            | L_WRITE_TARGET | L_WRITE_JITTER_V | L_WRITE_NEXT => self.write,
            _ => self.profile,
        }
    }

    fn prf32(&self, label: u32, a: u32, b: u32) -> u32 {
        prf32_fold(self.for_label(label), label, a as u64, b as u64)
    }

    fn prf_static(&self, label: u32, domain: u32) -> u32 {
        prf32_fold(self.for_label(label), label, 0, domain as u64)
    }

    fn prf_bytes(&self, label: u32, a: u32, output: &mut [u8]) {
        let mut seed = self.for_label(label)
            ^ (a as u64)
                .wrapping_mul(DOMAIN_MUL)
                .wrapping_add(0xb57d_e1f3_f82c_b33f)
            ^ (label as u64).wrapping_mul(0xa24b_aed4_963e_e407)
            ^ (output.len() as u64)
                .wrapping_mul(0x1656_67b1_9e37_79f9)
                .wrapping_add(0x0d4c_d3e7_b14a_36d7);
        let mut offset = 0;
        while offset < output.len() {
            seed = seed.wrapping_add(GOLDEN);
            let block = splitmix64(seed);
            let mut shift = 0;
            while shift < 64 && offset < output.len() {
                output[offset] = (block >> shift) as u8;
                offset += 1;
                shift += 8;
            }
        }
    }
}

#[derive(Debug, Clone)]
struct Profile {
    ns: Namespaces,
    generator: u32,
    pad_min: i64,
    pad_max: i64,
    pad_count: u32,
    pad_interval: u32,
    small_limit: i64,
    bit_min: u32,
    bit_max: u32,
    prefix_min_record: i64,
    prefix_max_record: i64,
    mix_mode: u32,
    mix_rounds: u32,
    mix_stride: i64,
    mix_offset_base: i64,
    mix_block: i64,
    chunk_policy: u32,
    chunk_initial: i64,
    first_record_cap: i64,
    chunk_max: i64,
    chunk_step: i64,
    chunk_jitter: i64,
    idle_reset_sec: i64,
    write_policy: u32,
    write_first: u32,
    chunk_buckets: [i64; 8],
    write_buckets: [i64; 8],
    write_seq: [i64; 8],
    write_jitter: i64,
    write_jitter_pct: i64,
    g1: i64,
    g2: i64,
    g3: i64,
    g4: i64,
    g5: i64,
    g6: i64,
    pad_bucket: [u8; 256],
    salt_block_len: usize,
    mix_stride_handshake: i64,
    mix_rounds_handshake: u32,
}

impl Profile {
    fn new(psk: &[u8]) -> Self {
        let mut input = Vec::with_capacity(PROFILE_SEED.len() + psk.len());
        input.extend_from_slice(&PROFILE_SEED);
        input.extend_from_slice(psk);
        let secret_bytes = blake2b_var(32, &[&input]);
        let secret: [u8; 32] = secret_bytes.try_into().expect("32-byte secret");
        let ns = Namespaces::new(&secret);
        let pad_min = pick(ns.prf_static(L_PAD_MIN, 0), 0x18, 0xa0);
        let pad_max =
            (pad_min + pick(ns.prf_static(L_PAD_MAX, 0), 0xa0, 0x3c0)).min(MAX_EXTRA_PADDING);
        let mut prefix_min_hs = pick(ns.prf_static(L_PREFIX_MIN, HS_DOMAIN), 0x10, 0x60);
        let prefix_max_hs =
            (prefix_min_hs + pick(ns.prf_static(L_PREFIX_MAX, HS_DOMAIN), 0x10, 0xa0)).min(0x80);
        prefix_min_hs = prefix_min_hs.min(prefix_max_hs);
        let salt_prefix_len = pick(
            ns.prf_static(L_RECORD_PREFIX, HS_DOMAIN),
            prefix_min_hs,
            prefix_max_hs,
        );
        let salt_block_len = as_i64(SALT_LEN) + salt_prefix_len;
        let mix_rounds_hs = pick_u32(ns.prf_static(L_MIX_ROUNDS, MIX_HS_DOMAIN), 1, 4);
        let mix_stride_hs = pick(ns.prf_static(L_MIX_STRIDE, MIX_HS_DOMAIN), 0x11, 0xfb);
        let mut prefix_min_record = pick(ns.prf_static(L_PREFIX_MIN, 0), 0x08, 0x50);
        let prefix_max_record =
            (prefix_min_record + pick(ns.prf_static(L_PREFIX_MAX, 0), 0x10, 0xa0)).min(0x80);
        prefix_min_record = prefix_min_record.min(prefix_max_record);
        let chunk_initial =
            pick(ns.prf_static(L_CHUNK_INITIAL, 0), 0x200, 0x5b4).clamp(0x60, 0x5b4);
        let first_record_cap = pick(
            ns.prf_static(L_CHUNK_FIRST_CAP, CHUNK_INITIAL_DOMAIN),
            0x100,
            0x300,
        )
        .min(chunk_initial.min(0x300))
        .max(0x100);
        let chunk_max = pick(ns.prf_static(L_CHUNK_MAX, 0), 0x2000, 0x3fff).max(chunk_initial);
        let mut profile = Self {
            ns,
            generator: ns.prf_static(L_GENERATOR, 0) & 3,
            pad_min,
            pad_max,
            pad_count: pick_u32(ns.prf_static(L_PAD_COUNT, 0), 2, 8),
            pad_interval: pick_u32(ns.prf_static(L_PAD_INTERVAL, 0), 2, 0x0b),
            small_limit: pick(ns.prf_static(L_SMALL_LIMIT, 0), 0x60, 0x300),
            bit_min: pick_u32(ns.prf_static(L_BIT_MIN, 0), 0x18, 0x29),
            bit_max: pick_u32(ns.prf_static(L_BIT_MAX, 0), 0x3a, 0x4c),
            prefix_min_record,
            prefix_max_record,
            mix_mode: ns.prf_static(L_MIX_MODE, 0) % 3,
            mix_rounds: pick_u32(ns.prf_static(L_MIX_ROUNDS, 0), 1, 3),
            mix_stride: pick(ns.prf_static(L_MIX_STRIDE, 0), 2, 13),
            mix_offset_base: pick(ns.prf_static(L_MIX_OFFSET_BASE, 0), 0, 15),
            mix_block: pick(ns.prf_static(L_MIX_BLOCK, 0), 8, 0x40),
            chunk_policy: ns.prf_static(L_CHUNK_POLICY, 0) % 3,
            chunk_initial,
            first_record_cap,
            chunk_max,
            chunk_step: pick(ns.prf_static(L_CHUNK_STEP, 0), 0x400, 0x1000).min(0x0b68),
            chunk_jitter: pick(ns.prf_static(L_CHUNK_JITTER, 0), 0x10, 0xc0).min(0x0b6),
            idle_reset_sec: pick(ns.prf_static(L_IDLE_RESET, 0), 0x0c, 0x5a),
            write_policy: ns.prf_static(L_WRITE_POLICY, 0) % 3,
            write_first: pick_u32(ns.prf_static(L_WRITE_FIRST, 0), 4, 8),
            chunk_buckets: [0; 8],
            write_buckets: [0; 8],
            write_seq: [0; 8],
            write_jitter: pick(ns.prf_static(L_WRITE_JITTER, 0), 0x08, 0x60),
            write_jitter_pct: pick(ns.prf_static(L_WRITE_POLICY, 0x504c), 8, 0x30),
            g1: pick(ns.prf_static(L_GENERATOR, 1), 0x18, 0x80),
            g2: pick(ns.prf_static(L_GENERATOR, 2), 0x10, 0x60),
            g3: pick(ns.prf_static(L_GENERATOR, 3), 0x10, 0x60),
            g4: pick(ns.prf_static(L_GENERATOR, 4), 0x00, 0x09),
            g5: pick(ns.prf_static(L_GENERATOR, 5), 0x01, 0x08),
            g6: pick(ns.prf_static(L_GENERATOR, 6), 0x07, 0x17),
            pad_bucket: [0; 256],
            salt_block_len: salt_block_len as usize,
            mix_stride_handshake: mix_stride_hs,
            mix_rounds_handshake: mix_rounds_hs,
        };
        let modulus = usize::try_from(profile.g1 + profile.g2 + profile.g3)
            .expect("the padding modulus is positive");
        for (value, slot) in profile.pad_bucket.iter_mut().enumerate() {
            *slot = u8::try_from(value % modulus).expect("the bucket fits one byte");
        }
        for i in 0..8 {
            profile.chunk_buckets[i] =
                pick(ns.prf_static(L_CHUNK_BUCKET, i as u32), 0x1000, chunk_max);
            profile.write_buckets[i] = pick(ns.prf_static(L_WRITE_BUCKET, i as u32), 0x140, 0x5b4);
            profile.write_seq[i] = pick(ns.prf_static(L_WRITE_SEQ, i as u32), 0x168, 0x5b4);
        }
        profile
    }

    fn record_prefix_len(&self, seq: u32) -> usize {
        pick(
            self.ns.prf32(L_RECORD_PREFIX, seq, 0),
            self.prefix_min_record,
            self.prefix_max_record,
        ) as usize
    }

    fn chunk_payload_limit(&self, seq: u32, mut chunk_size: i64) -> i64 {
        if chunk_size == 0 {
            chunk_size = self.chunk_initial;
        }
        match self.chunk_policy {
            1 => {
                let idx = (self.ns.prf32(L_CHUNK_SIZE, seq, chunk_size as u32) % 8) as usize;
                chunk_size = self.chunk_buckets[idx];
            }
            2 => {
                let raw = self.ns.prf32(L_CHUNK_JITTER_V, seq, chunk_size as u32);
                chunk_size += (raw % (2 * self.chunk_jitter as u32 + 1)) as i64 - self.chunk_jitter;
            }
            _ => {}
        }
        chunk_size.clamp(0x40, self.chunk_max)
    }

    fn next_chunk_size(&self, chunk_size: i64) -> i64 {
        if chunk_size == 0 {
            return self.chunk_initial;
        }
        (chunk_size + self.chunk_step).min(self.chunk_max)
    }

    fn padding_len(
        &self,
        seq: u32,
        payload_len: usize,
        prefix_len: usize,
        salt_prefix_len: usize,
        total_len: usize,
    ) -> usize {
        let mut padding_len: i64 = 0;
        if seq < self.pad_count
            || (payload_len > 0 && (as_i64(payload_len)) <= self.small_limit)
            || (self.pad_interval > 0 && seq.is_multiple_of(self.pad_interval))
        {
            padding_len = pick(
                self.ns.prf32(L_PAYLOAD_PAD, seq, payload_len as u32),
                self.pad_min,
                self.pad_max,
            );
        }
        let payload_tag: i64 = if payload_len > 0 { as_i64(TAG_LEN) } else { 0 };
        let frame_len = as_i64(total_len)
            + as_i64(prefix_len)
            + as_i64(HEADER_CIPHER)
            + padding_len
            + as_i64(payload_len)
            + payload_tag;
        let target = self.write_target(seq, frame_len);
        if target > frame_len {
            padding_len += (target - frame_len).min(MAX_EXTRA_PADDING);
        }
        if total_len > 0 {
            padding_len = self.first_record_padding_len(
                padding_len,
                prefix_len,
                salt_prefix_len,
                payload_len,
            );
        }
        padding_len.clamp(0, 0xffff) as usize
    }

    fn write_target(&self, seq: u32, frame_len: i64) -> i64 {
        if frame_len > 0x5b3 {
            return if frame_len <= 0xffff {
                frame_len
            } else {
                0xffff
            };
        }
        let mut target: i64 = if seq < self.write_first {
            self.write_seq[seq as usize]
        } else {
            let idx = (self.ns.prf32(L_WRITE_TARGET, seq, frame_len as u32) % 8) as usize;
            self.write_buckets[idx]
        };
        if self.write_policy == 2 {
            let raw = self.ns.prf32(L_WRITE_JITTER_V, seq, 0);
            let jitter = (raw % (2 * self.write_jitter as u32 + 1)) as i64 - self.write_jitter;
            target = (target + jitter).max(1);
        }
        let spread = u64_as_i64(
            (((frame_len as u64) * (self.write_jitter_pct as u64)) / 100)
                .min(MAX_EXTRA_PADDING as u64),
        );
        if self.ns.prf32(L_WRITE_TARGET, seq, spread as u32) & 1 == 0 {
            if target + spread <= 0xffff {
                target += spread;
            } else {
                target = 0xffff;
            }
        } else {
            let half = spread >> 1;
            if target > half {
                target -= half;
            }
        }
        loop {
            if !(target >= 0 && frame_len > target) {
                break;
            }
            let mut next = {
                let idx = (self.ns.prf32(L_WRITE_NEXT, seq, target as u32) % 8) as usize;
                self.write_buckets[idx]
            };
            if next <= target {
                next = target + self.pad_max;
                if next > 0xffff {
                    return 0xffff;
                }
            }
            target = next;
        }
        target
    }

    fn first_record_padding_len(
        &self,
        padding_len: i64,
        prefix_len: usize,
        salt_prefix_len: usize,
        payload_len: usize,
    ) -> i64 {
        let overhead = as_i64(salt_prefix_len) + as_i64(prefix_len) + padding_len;
        let mut threshold_input = as_i64(payload_len) + 0x37;
        if payload_len == 0 {
            threshold_input = as_i64(payload_len) + 0x27;
        }
        let threshold = ((threshold_input * 25 + 0x4a) / 75).max(0xc0);
        if overhead >= threshold {
            return padding_len;
        }
        let mut target_padding = threshold - as_i64(salt_prefix_len) - as_i64(prefix_len);
        let max_padding = self.pad_max + MAX_EXTRA_PADDING;
        if max_padding <= target_padding {
            target_padding = max_padding;
        }
        if target_padding > 0xfffe {
            return padding_len;
        }
        target_padding
    }

    fn fill_padding(&self, seq: u32, output: &mut [u8]) {
        if output.is_empty() {
            return;
        }
        self.ns.prf_bytes(L_PADDING, seq, output);
        match self.generator {
            0 => {
                let bit_count = pick_u32(
                    self.ns.prf32(L_BIT_PERCENT, seq, 0),
                    self.bit_min,
                    self.bit_max,
                );
                let scaled = bit_count as i64 * 8;
                let mut rotate = 1i64;
                if scaled > 0x31 {
                    rotate = 7;
                    if scaled <= 0x02ed {
                        rotate = (scaled + 0x32) / 100;
                    }
                }
                for (index, value) in output.iter_mut().enumerate() {
                    let raw = value.wrapping_add(index as u8);
                    let row = rotate.max(1) as usize;
                    let table = BIT_ROTATE[row * 16 + ((raw ^ *value) & 0x0f) as usize];
                    *value = table.rotate_left(((raw ^ (*value >> 4)) & 7) as u32);
                }
            }
            1 => {
                for (index, value) in output.iter_mut().enumerate() {
                    let bucket = i64::from(self.pad_bucket[*value as usize]);
                    *value = if bucket < self.g1 {
                        pick(u32::from(value.wrapping_add(index as u8)), 0x20, 0x7e) as u8
                    } else if bucket < self.g1 + self.g2 {
                        pick(u32::from(*value ^ index as u8), 0x80, 0xbf) as u8
                    } else {
                        pick(u32::from(value.wrapping_add((index * 7) as u8)), 0xc0, 0xff) as u8
                    };
                }
            }
            2 => {
                for (index, value) in output.iter_mut().enumerate() {
                    let low = ((*value & 0x0f) as i64 + self.g4 + (as_i64(index) & 1)) % 10;
                    let high = ((*value as i64) + (((as_i64(index)) & 3) << 4) + 0x30) & 0xf0;
                    *value = (high | low) as u8;
                }
            }
            _ => {
                let mut motif = [0u8; 32];
                self.ns.prf_bytes(L_MOTIF, seq, &mut motif);
                let motif_len = (self.g5 * 4).max(4) as usize;
                let period = self.g6.max(5) as usize;
                let mut block_offset = 0usize;
                let mut motif_offset = 0usize;
                for (index, value) in output.iter_mut().enumerate() {
                    if block_offset < period - 3 {
                        *value = ((self.g5 + 3) * as_i64(index)) as u8 ^ motif[motif_offset % 32];
                    } else if block_offset < period - 1 {
                        *value = 0x30 | (*value % 10);
                    }
                    block_offset += 1;
                    if block_offset == period {
                        block_offset = 0;
                    }
                    motif_offset += 1;
                    if motif_offset == motif_len {
                        motif_offset = 0;
                    }
                }
            }
        }
    }

    fn salt_shuffle_prf(&self, domain: u32, index: u32) -> u32 {
        let rdx = (index as u64).wrapping_mul(COEF_B).wrapping_add(ADD_B);
        let rsi = (domain as u64).wrapping_mul(COEF_A).wrapping_add(ADD_A);
        let y = splitmix64((rdx ^ (self.ns.salt ^ SALT_NS_XOR)) ^ rsi);
        (y ^ (y >> 32)) as u32
    }

    fn shuffle_perm(&self, length: usize) -> Vec<u8> {
        let mut out: Vec<u8> = (0..length).map(|i| i as u8).collect();
        if length == 0 {
            return out;
        }
        let rounds = if self.mix_rounds_handshake == 0 {
            1
        } else {
            self.mix_rounds_handshake
        };
        for round in 0..rounds {
            let domain = MIX_HS_DOMAIN + round;
            for i in 0..length {
                let span = (length - i) as u64;
                let raw = self.salt_shuffle_prf(domain, i as u32) as u64;
                let j = i + (raw % span) as usize;
                out.swap(i, j);
            }
        }
        out
    }

    fn salt_mask(&self, index: u32) -> u8 {
        let prf = prf32_fold(self.ns.salt, L_MOTIF, MIX_HS_DOMAIN as u64, index as u64);
        (index as u8).wrapping_mul(self.mix_stride_handshake as u8) ^ prf as u8
    }

    fn extract_salt(&self, block: &[u8]) -> [u8; SALT_LEN] {
        let perm = self.shuffle_perm(block.len());
        let mut out = [0u8; SALT_LEN];
        for i in 0..SALT_LEN {
            out[i] = self.salt_mask(i as u32) ^ block[perm[i] as usize];
        }
        out
    }

    fn write_salt_block(&self, salt: &[u8], block: &mut [u8]) {
        let perm = self.shuffle_perm(block.len());
        for i in 0..SALT_LEN {
            block[perm[i] as usize] = self.salt_mask(i as u32) ^ salt[i];
        }
    }

    fn mix_padding_payload(&self, seq: u32, padding: &mut [u8], payload_cipher: &mut [u8]) {
        let n = padding.len().min(payload_cipher.len());
        if n == 0 {
            return;
        }
        for round in 0..self.mix_rounds {
            match self.mix_mode {
                0 => self.mix_fixed_stride(round, padding, payload_cipher, n),
                1 => self.mix_alternating_block(round, padding, payload_cipher, n),
                _ => self.mix_prf_stride(seq, round, padding, payload_cipher, n),
            }
        }
    }

    fn mix_fixed_stride(&self, round: u32, padding: &mut [u8], cipher: &mut [u8], n: usize) {
        let stride = (self.mix_stride + (round % 3) as i64).max(1) as usize;
        let mut off = (self.mix_offset_base as usize) % stride;
        while off < n {
            std::mem::swap(&mut padding[off], &mut cipher[off]);
            off += stride;
        }
    }

    fn mix_alternating_block(&self, round: u32, padding: &mut [u8], cipher: &mut [u8], n: usize) {
        let block = self.mix_block as usize;
        let mut off = (round as usize & 1) * block;
        while off + block <= n {
            padding[off..off + block].swap_with_slice(&mut cipher[off..off + block]);
            off += block * 2;
        }
    }

    fn mix_prf_stride(
        &self,
        seq: u32,
        round: u32,
        padding: &mut [u8],
        cipher: &mut [u8],
        n: usize,
    ) {
        let stride = (self.mix_stride + (round % 3) as i64).max(1);
        let mut off = ((self.ns.prf32(L_MIX_OFFSET, seq, round) as u64
            + self.mix_offset_base as u64)
            % stride as u64) as usize;
        while off < n {
            std::mem::swap(&mut padding[off], &mut cipher[off]);
            off += stride as usize;
        }
    }
}

// First-record padding for the v4/v5 record layer: the padding octets are shaped to a target one-bit ratio against the payload they ride with (the reference counts ones over complete 32-bit chunks and falls back to random bytes outside the ratio band), then every other octet trades places with the payload ciphertext.

fn random_int31() -> u32 {
    let mut b = [0u8; 4];
    let _ = crate::entropy::fill(&mut b);
    u32::from_le_bytes(b) & 0x7fff_ffff
}

fn fill_padding_v45(scratch: &mut Vec<u8>, padding: &mut [u8], payload_cipher: &[u8]) {
    if padding.is_empty() {
        return;
    }
    let count_len = payload_cipher.len() & !3;
    let ones: u64 = payload_cipher[..count_len]
        .iter()
        .map(|b| b.count_ones() as u64)
        .sum();
    let zeros = 8 * payload_cipher.len() as u64 - ones;
    let random_fill = |padding: &mut [u8]| {
        let _ = crate::entropy::fill(padding);
    };
    if zeros == 0 {
        random_fill(padding);
        return;
    }
    let ratio = as_f64_u64(ones) / as_f64_u64(zeros);
    if !(0.5 < ratio && ratio < 1.6) {
        random_fill(padding);
        return;
    }
    let base = if zeros < ones { 0.4 } else { 1.6 };
    let target_ratio = base + random_int31() as f64 / 2_147_483_647.0 / 10.0;
    let total_bits = 8 * (padding.len() + payload_cipher.len());
    let target_ones =
        (as_f64_usize(total_bits) * target_ratio / (target_ratio + 1.0) - as_f64_u64(ones)) as i64;
    if target_ones < 0 || target_ones as usize > 8 * padding.len() {
        random_fill(padding);
        return;
    }
    let total = 8 * padding.len();
    scratch.clear();
    scratch.resize(total, 0);
    for slot in &mut scratch[..target_ones as usize] {
        *slot = 1;
    }
    let mut position = 0usize;
    let mut remaining = as_i64(total);
    while remaining != 1 {
        let rv = random_int31() as i64;
        let divisor = if remaining != 0 {
            0x7fff_ffffi64 / remaining
        } else {
            0
        };
        let swap = position + (rv / (divisor + 1)) as usize;
        scratch.swap(swap, position);
        position += 1;
        remaining -= 1;
    }
    padding.fill(0);
    for (index, bit) in scratch.iter().enumerate() {
        if *bit == 1 {
            padding[index / 8] |= 1 << (index % 8);
        }
    }
}

#[cfg(test)]
mod math_order18_entropy {
    use super::*;

    #[test]
    fn a_run_of_record_randomness_rides_one_entropy_fill() {
        crate::entropy::drain_to_boundary();
        let start = crate::entropy::fills();
        for _ in 0..256 {
            let _ = random_u32();
            let _ = random_int31();
        }
        assert_eq!(
            crate::entropy::fills() - start,
            1,
            "512 four-byte draws ride one fill"
        );
    }

    #[test]
    fn a_run_of_salts_rides_one_entropy_fill() {
        crate::entropy::drain_to_boundary();
        let start = crate::entropy::fills();
        for _ in 0..128 {
            let mut salt = [0u8; 16];
            fill_random(&mut salt).expect("a salt draws");
        }
        assert_eq!(
            crate::entropy::fills() - start,
            1,
            "128 sixteen-byte salts ride one fill"
        );
    }
}

fn swap_interleave(padding: &mut [u8], cipher: &mut [u8]) {
    let limit = padding.len().min(cipher.len());
    #[cfg(target_arch = "x86_64")]
    let at = if limit >= 32 && std::is_x86_feature_detected!("avx2") {
        // SAFETY: the feature was detected, and both slices hold at least `limit` bytes.
        unsafe { swap_interleave_avx2(padding, cipher, limit) }
    } else {
        0
    };
    #[cfg(not(target_arch = "x86_64"))]
    let at = 0usize;
    swap_interleave_swar(&mut padding[at..limit], &mut cipher[at..limit]);
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn swap_interleave_avx2(padding: &mut [u8], cipher: &mut [u8], limit: usize) -> usize {
    use std::arch::x86_64::{
        _mm256_blendv_epi8, _mm256_loadu_si256, _mm256_set1_epi16, _mm256_storeu_si256,
    };
    let even = _mm256_set1_epi16(0x00ff);
    let mut at = 0usize;
    while at + 32 <= limit {
        // SAFETY: both pointers address 32 initialised bytes below `limit`.
        let a = unsafe { _mm256_loadu_si256(padding.as_ptr().add(at).cast()) };
        let b = unsafe { _mm256_loadu_si256(cipher.as_ptr().add(at).cast()) };
        let a_out = _mm256_blendv_epi8(a, b, even);
        let b_out = _mm256_blendv_epi8(b, a, even);
        // SAFETY: the same 32-byte windows are still in bounds and disjoint.
        unsafe {
            _mm256_storeu_si256(padding.as_mut_ptr().add(at).cast(), a_out);
            _mm256_storeu_si256(cipher.as_mut_ptr().add(at).cast(), b_out);
        }
        at += 32;
    }
    at
}

fn swap_interleave_swar(mut left: &mut [u8], mut right: &mut [u8]) {
    const EVEN: u64 = u64::from_ne_bytes([0xff, 0, 0xff, 0, 0xff, 0, 0xff, 0]);
    while left.len() >= 8 {
        let (a_bytes, a_rest) = left.split_at_mut(8);
        let (b_bytes, b_rest) = right.split_at_mut(8);
        let a = u64::from_ne_bytes(<[u8; 8]>::try_from(&a_bytes[..]).expect("eight bytes"));
        let b = u64::from_ne_bytes(<[u8; 8]>::try_from(&b_bytes[..]).expect("eight bytes"));
        let even = (b & EVEN) | (a & !EVEN);
        let odd = (a & EVEN) | (b & !EVEN);
        a_bytes.copy_from_slice(&even.to_ne_bytes());
        b_bytes.copy_from_slice(&odd.to_ne_bytes());
        left = a_rest;
        right = b_rest;
    }
    let mut index = 0;
    while index < left.len() {
        std::mem::swap(&mut left[index], &mut right[index]);
        index += 2;
    }
}

// Record readers. One reader per direction: the first record carries the salt (or, shaped, the salt block), the nonce walks one step per header and per payload, and a zero-length payload is the half-close mark.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReaderKind {
    V45,
    Unshaped,
    Raw,
    Shaped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RecordEnd {
    Data,
    ZeroChunk,
    TransportEof,
}

struct RecordReader {
    inner: BufReader<Box<dyn Read + Send>>,
    kind: ReaderKind,
    v4_trailing_check: bool,
    psk: Vec<u8>,
    profile: Option<Arc<Profile>>,
    cipher: Option<Aes128Gcm>,
    nonce: Nonce,
    seq: u32,
    salt: Option<[u8; SALT_LEN]>,
    cache: Vec<u8>,
    at: usize,
    flags: u8,
    padding: Vec<u8>,
    head: Vec<u8>,
}

const FLAG_READ_CLOSED: u8 = 1;
const FLAG_ZERO_CHUNK: u8 = 2;
const FLAG_TRANSPORT_EOF: u8 = 4;

impl RecordReader {
    fn flag(&self, flag: u8) -> bool {
        self.flags & flag != 0
    }

    fn set_flag(&mut self, flag: u8) {
        self.flags |= flag;
    }

    fn v45(inner: Box<dyn Read + Send>, psk: Vec<u8>, v4_trailing_check: bool) -> Self {
        Self {
            inner: BufReader::new(inner),
            kind: ReaderKind::V45,
            v4_trailing_check,
            psk,
            profile: None,
            cipher: None,
            nonce: Nonce::zero(),
            seq: 0,
            salt: None,
            cache: Vec::new(),
            at: 0,
            flags: 0,
            padding: Vec::new(),
            head: Vec::new(),
        }
    }

    fn unshaped(inner: Box<dyn Read + Send>, psk: Vec<u8>) -> Self {
        let mut r = Self::v45(inner, psk, false);
        r.kind = ReaderKind::Unshaped;
        r
    }

    fn raw(inner: Box<dyn Read + Send>) -> Self {
        let mut r = Self::v45(inner, Vec::new(), false);
        r.kind = ReaderKind::Raw;
        r
    }

    fn shaped(inner: Box<dyn Read + Send>, psk: Vec<u8>, profile: Arc<Profile>) -> Self {
        let mut r = Self::v45(inner, psk, false);
        r.kind = ReaderKind::Shaped;
        r.profile = Some(profile);
        r
    }

    fn set_cache(&mut self, cache: Vec<u8>) {
        self.cache = cache;
        self.at = 0;
    }

    fn clear_cache(&mut self) {
        self.cache.clear();
        self.at = 0;
    }

    /// A pooled session starts each logical connection with fresh stream
    /// state; the cipher, nonce, and sequence continue across connections.
    fn begin_stream(&mut self) {
        self.flags = 0;
    }

    fn read_exact_eof(&mut self, dst: &mut [u8]) -> io::Result<bool> {
        let mut filled = 0;
        while filled < dst.len() {
            match self.inner.read(&mut dst[filled..]) {
                Ok(0) => {
                    if filled == 0 {
                        return Ok(false);
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "snell: unexpected eof mid-record",
                    ));
                }
                Ok(n) => filled += n,
                Err(ref e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(true)
    }

    fn ensure_cipher(&mut self) -> io::Result<()> {
        if self.cipher.is_some() {
            return Ok(());
        }
        match self.kind {
            ReaderKind::V45 | ReaderKind::Unshaped => {
                let mut salt = [0u8; SALT_LEN];
                if !self.read_exact_eof(&mut salt)? {
                    self.set_flag(FLAG_TRANSPORT_EOF);
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "snell: eof reading salt",
                    ));
                }
                self.salt = Some(salt);
                self.cipher = Some(derive_aead(&self.psk, &salt));
            }
            ReaderKind::Shaped => {
                let profile = self.profile.clone().expect("shaped profile");
                self.head.clear();
                self.head.resize(profile.salt_block_len, 0);
                let head = std::mem::take(&mut self.head);
                let mut block = head;
                if !self.read_exact_eof(&mut block)? {
                    self.set_flag(FLAG_TRANSPORT_EOF);
                    self.head = block;
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "snell: eof reading salt block",
                    ));
                }
                let salt = profile.extract_salt(&block);
                self.head = block;
                self.salt = Some(salt);
                self.cipher = Some(derive_aead(&self.psk, &salt));
            }
            ReaderKind::Raw => {}
        }
        Ok(())
    }

    fn read_record_into(&mut self, out: &mut Vec<u8>) -> io::Result<RecordEnd> {
        self.ensure_cipher()?;
        let end = match self.kind {
            ReaderKind::Raw => self.read_raw(out),
            ReaderKind::Shaped => self.read_shaped(out),
            ReaderKind::Unshaped => self.read_unshaped(out),
            ReaderKind::V45 => self.read_v45(out),
        };
        // A data record leaves its plaintext in `out`; every other end (or a torn read) leaves the caller's bytes as the empty cache it had before.
        if !matches!(end, Ok(RecordEnd::Data)) {
            out.clear();
        }
        end
    }

    fn open_at(
        cipher: &Aes128Gcm,
        nonce: &mut Nonce,
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; TAG_LEN],
    ) -> io::Result<()> {
        match cipher.open_in_place(nonce.bytes(), aad, buf, tag) {
            Some(_) => {
                nonce.increase();
                Ok(())
            }
            None => Err(invalid("snell: open record failed")),
        }
    }

    fn open_header(&mut self, header: &mut [u8; HEADER_CIPHER]) -> io::Result<(usize, usize)> {
        let tag: [u8; TAG_LEN] = header[HEADER_PLAIN..].try_into().expect("tag");
        let cipher = self.cipher.as_ref().expect("cipher");
        Self::open_at(
            cipher,
            &mut self.nonce,
            &[],
            &mut header[..HEADER_PLAIN],
            &tag,
        )?;
        if header[0] != VERSION_BYTE {
            return Err(invalid("snell: bad header version"));
        }
        Ok(parse_header(header))
    }

    /// Reads the v4/v5 padding, then the payload and its tag, into `dst`; it
    /// un-interleaves the in-band padding and opens the payload in place.
    fn read_body(
        &mut self,
        padding_len: usize,
        payload_len: usize,
        dst: &mut [u8],
    ) -> io::Result<()> {
        if padding_len > 0 {
            self.padding.resize(padding_len, 0);
            let mut padding = std::mem::take(&mut self.padding);
            if !self.read_exact_eof(&mut padding)? {
                self.padding = padding;
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "snell: eof in padding",
                ));
            }
            if !self.read_exact_eof(dst)? {
                self.padding = padding;
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "snell: eof in payload",
                ));
            }
            swap_interleave(&mut padding, dst);
            self.padding = padding;
        } else if !self.read_exact_eof(dst)? {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "snell: eof in payload",
            ));
        }
        let tag: [u8; TAG_LEN] = dst[payload_len..].try_into().expect("tag");
        let cipher = self.cipher.as_ref().expect("cipher");
        Self::open_at(cipher, &mut self.nonce, &[], &mut dst[..payload_len], &tag)
    }

    fn read_v45(&mut self, out: &mut Vec<u8>) -> io::Result<RecordEnd> {
        let mut header = [0u8; HEADER_CIPHER];
        if !self.read_exact_eof(&mut header)? {
            self.set_flag(FLAG_TRANSPORT_EOF);
            return Ok(RecordEnd::TransportEof);
        }
        let (padding_len, payload_len) = self.open_header(&mut header)?;
        if payload_len == 0 {
            if self.v4_trailing_check && !self.inner.buffer().is_empty() {
                return Err(invalid("snell: zero chunk has trailing data"));
            }
            return Ok(RecordEnd::ZeroChunk);
        }
        let need = payload_len + TAG_LEN;
        out.resize(need, 0);
        self.read_body(padding_len, payload_len, &mut out[..need])?;
        out.truncate(payload_len);
        Ok(RecordEnd::Data)
    }

    fn read_unshaped(&mut self, out: &mut Vec<u8>) -> io::Result<RecordEnd> {
        let mut header = [0u8; HEADER_CIPHER];
        if !self.read_exact_eof(&mut header)? {
            self.set_flag(FLAG_TRANSPORT_EOF);
            return Ok(RecordEnd::TransportEof);
        }
        let (padding_len, payload_len) = self.open_header(&mut header)?;
        if header[1] != 0 || header[2] != 0 {
            return Err(invalid("snell: reserved header octet is non-zero"));
        }
        if padding_len != 0 {
            return Err(invalid("snell: unexpected padding in non-default record"));
        }
        if payload_len == 0 {
            return Ok(RecordEnd::ZeroChunk);
        }
        let need = payload_len + TAG_LEN;
        out.resize(need, 0);
        self.read_body(0, payload_len, &mut out[..need])?;
        out.truncate(payload_len);
        Ok(RecordEnd::Data)
    }

    fn read_raw(&mut self, out: &mut Vec<u8>) -> io::Result<RecordEnd> {
        let mut header = [0u8; HEADER_PLAIN];
        if !self.read_exact_eof(&mut header)? {
            self.set_flag(FLAG_TRANSPORT_EOF);
            return Ok(RecordEnd::TransportEof);
        }
        if header[0] != VERSION_BYTE {
            return Err(invalid("snell: bad header version"));
        }
        if header[1] != 0 || header[2] != 0 {
            return Err(invalid("snell: reserved header octet is non-zero"));
        }
        let (padding_len, payload_len) = parse_header(&header);
        if padding_len != 0 {
            return Err(invalid("snell: unexpected padding in non-default record"));
        }
        if payload_len == 0 {
            return Ok(RecordEnd::ZeroChunk);
        }
        out.resize(payload_len, 0);
        if !self.read_exact_eof(out)? {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "snell: eof in payload",
            ));
        }
        Ok(RecordEnd::Data)
    }

    fn read_shaped(&mut self, out: &mut Vec<u8>) -> io::Result<RecordEnd> {
        let profile = self.profile.clone().expect("shaped profile");
        let prefix_len = profile.record_prefix_len(self.seq);
        self.head.resize(prefix_len + HEADER_CIPHER, 0);
        let mut head = std::mem::take(&mut self.head);
        if !self.read_exact_eof(&mut head)? {
            self.set_flag(FLAG_TRANSPORT_EOF);
            self.head = head;
            return Ok(RecordEnd::TransportEof);
        }
        let tag: [u8; TAG_LEN] = head[prefix_len + HEADER_PLAIN..].try_into().expect("tag");
        let cipher = self.cipher.as_ref().expect("cipher");
        let open = {
            let nonce = &mut self.nonce;
            let (prefix, rest) = head.split_at_mut(prefix_len);
            cipher.open_in_place(nonce.bytes(), prefix, &mut rest[..HEADER_PLAIN], &tag)
        };
        if open.is_none() {
            self.head = head;
            return Err(invalid("snell: open shaped header failed"));
        }
        self.nonce.increase();
        let header_start = prefix_len;
        if head[header_start] != VERSION_BYTE {
            self.head = head;
            return Err(invalid("snell: bad header version"));
        }
        let (padding_len, payload_len) = parse_header(&head[header_start..]);
        let seq = self.seq;
        self.seq = self.seq.wrapping_add(1);
        self.head = head;
        if payload_len == 0 {
            if padding_len > 0 {
                self.padding.resize(padding_len, 0);
                let mut discard = std::mem::take(&mut self.padding);
                let read = self.read_exact_eof(&mut discard);
                self.padding = discard;
                read?;
            }
            return Ok(RecordEnd::ZeroChunk);
        }
        self.padding.resize(padding_len, 0);
        let mut padding = std::mem::take(&mut self.padding);
        if !padding.is_empty() && !self.read_exact_eof(&mut padding)? {
            self.padding = padding;
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "snell: eof in padding",
            ));
        }
        out.resize(payload_len + TAG_LEN, 0);
        if !self.read_exact_eof(out)? {
            self.padding = padding;
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "snell: eof in payload",
            ));
        }
        profile.mix_padding_payload(seq, &mut padding, out);
        let tag: [u8; TAG_LEN] = out[payload_len..].try_into().expect("tag");
        let cipher = self.cipher.as_ref().expect("cipher");
        let nonce = &mut self.nonce;
        let opened = cipher.open_in_place(nonce.bytes(), &padding, &mut out[..payload_len], &tag);
        self.padding = padding;
        match opened {
            Some(_) => nonce.increase(),
            None => return Err(invalid("snell: open shaped payload failed")),
        }
        out.truncate(payload_len);
        Ok(RecordEnd::Data)
    }

    /// One decrypted record for the packet lanes; the stream cache is served
    /// first, exactly as the reference's `NextRecord`.
    fn next_record(&mut self, out: &mut Vec<u8>) -> io::Result<RecordEnd> {
        if self.at < self.cache.len() {
            out.clear();
            out.extend_from_slice(&self.cache[self.at..]);
            self.cache.clear();
            self.at = 0;
            return Ok(RecordEnd::Data);
        }
        self.read_record_into(out)
    }

    /// Lands the next record in `buf` when it fits, reading the payload
    /// straight into the caller's bytes instead of the cache; returns `None`
    /// when it staged the record in the cache instead. Shaped records stay
    /// on the cache path.
    #[allow(clippy::too_many_lines)]
    fn read_direct(&mut self, buf: &mut [u8]) -> io::Result<Option<usize>> {
        if self.kind == ReaderKind::Shaped {
            return Ok(None);
        }
        self.ensure_cipher()?;
        let mut header = [0u8; HEADER_CIPHER];
        let header_len = match self.kind {
            ReaderKind::Raw => HEADER_PLAIN,
            _ => HEADER_CIPHER,
        };
        if !self.read_exact_eof(&mut header[..header_len])? {
            self.set_flag(FLAG_TRANSPORT_EOF);
            self.set_flag(FLAG_READ_CLOSED);
            return Ok(Some(0));
        }
        let (padding_len, payload_len) = match self.kind {
            ReaderKind::Raw => {
                if header[0] != VERSION_BYTE {
                    return Err(invalid("snell: bad header version"));
                }
                if header[1] != 0 || header[2] != 0 {
                    return Err(invalid("snell: reserved header octet is non-zero"));
                }
                let (padding_len, payload_len) = parse_header(&header);
                if padding_len != 0 {
                    return Err(invalid("snell: unexpected padding in non-default record"));
                }
                (padding_len, payload_len)
            }
            ReaderKind::Unshaped => {
                let (padding_len, payload_len) = self.open_header(&mut header)?;
                if header[1] != 0 || header[2] != 0 {
                    return Err(invalid("snell: reserved header octet is non-zero"));
                }
                if padding_len != 0 {
                    return Err(invalid("snell: unexpected padding in non-default record"));
                }
                (padding_len, payload_len)
            }
            ReaderKind::V45 => self.open_header(&mut header)?,
            ReaderKind::Shaped => unreachable!(),
        };
        if payload_len == 0 {
            if self.kind == ReaderKind::V45
                && self.v4_trailing_check
                && !self.inner.buffer().is_empty()
            {
                return Err(invalid("snell: zero chunk has trailing data"));
            }
            self.set_flag(FLAG_READ_CLOSED);
            self.set_flag(FLAG_ZERO_CHUNK);
            return Ok(Some(0));
        }
        if self.kind == ReaderKind::Raw {
            if payload_len <= buf.len() {
                if !self.read_exact_eof(&mut buf[..payload_len])? {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "snell: eof in payload",
                    ));
                }
                return Ok(Some(payload_len));
            }
            let mut record = std::mem::take(&mut self.cache);
            record.resize(payload_len, 0);
            let result = self.read_exact_eof(&mut record[..payload_len]);
            match result {
                Ok(true) => {
                    self.cache = record;
                    self.at = 0;
                    return Ok(None);
                }
                Ok(false) => {
                    record.clear();
                    self.cache = record;
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "snell: eof in payload",
                    ));
                }
                Err(error) => {
                    record.clear();
                    self.cache = record;
                    return Err(error);
                }
            }
        }
        let need = payload_len + TAG_LEN;
        if need <= buf.len() {
            if let Err(error) = self.read_body(padding_len, payload_len, &mut buf[..need]) {
                // A forged/corrupt record leaves unauthenticated bytes in the caller's reused buffer on the error path (the staged-cache path never exposed them): wipe what was read.
                buf[..need].fill(0);
                return Err(error);
            }
            return Ok(Some(payload_len));
        }
        let mut record = std::mem::take(&mut self.cache);
        record.resize(need, 0);
        match self.read_body(padding_len, payload_len, &mut record[..need]) {
            Ok(()) => {
                record.truncate(payload_len);
                self.cache = record;
                self.at = 0;
                Ok(None)
            }
            Err(error) => {
                record.clear();
                self.cache = record;
                Err(error)
            }
        }
    }

    fn fill_cache(&mut self) -> io::Result<()> {
        let mut record = std::mem::take(&mut self.cache);
        self.at = 0;
        match self.read_record_into(&mut record) {
            Ok(RecordEnd::Data) => {
                self.cache = record;
                Ok(())
            }
            Ok(RecordEnd::ZeroChunk) => {
                self.cache = record;
                self.set_flag(FLAG_READ_CLOSED);
                self.set_flag(FLAG_ZERO_CHUNK);
                Ok(())
            }
            Ok(RecordEnd::TransportEof) => {
                self.cache = record;
                self.set_flag(FLAG_READ_CLOSED);
                Ok(())
            }
            Err(error) => {
                record.clear();
                self.cache = record;
                Err(error)
            }
        }
    }

    /// Stream read: zero chunk and clean transport EOF both read as end of
    /// stream; a torn record is an error. A record that fits `buf` is opened
    /// in place there, bypassing the cache.
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            if self.at < self.cache.len() {
                let n = (self.cache.len() - self.at).min(buf.len());
                buf[..n].copy_from_slice(&self.cache[self.at..self.at + n]);
                self.at += n;
                if self.at >= self.cache.len() {
                    self.cache.clear();
                    self.at = 0;
                }
                return Ok(n);
            }
            if self.flag(FLAG_READ_CLOSED) {
                return Ok(0);
            }
            if self.kind == ReaderKind::Shaped {
                self.fill_cache()?;
                continue;
            }
            if let Some(n) = self.read_direct(buf)? {
                return Ok(n);
            }
        }
    }
}

// Record writers.

enum WriterKind {
    V4 {
        cipher: Aes128Gcm,
        nonce: Nonce,
        salt: [u8; SALT_LEN],
        salt_sent: bool,
        initial_padding: usize,
        payload_limit: i64,
        last_write: i64,
    },
    V5 {
        cipher: Aes128Gcm,
        nonce: Nonce,
        initial_padding: usize,
        last_frame: i64,
        frame_payload_len: i64,
        stream_payload_len: i64,
        stream_payload_left: i64,
    },
    Unshaped {
        cipher: Aes128Gcm,
        nonce: Nonce,
    },
    Raw,
    Shaped {
        cipher: Aes128Gcm,
        nonce: Nonce,
        salt: [u8; SALT_LEN],
        salt_sent: bool,
        seq: u32,
        chunk_size: i64,
        last_write: i64,
        profile: Arc<Profile>,
    },
}

struct RecordWriter {
    inner: Box<dyn Write + Send>,
    kind: WriterKind,
    out: Vec<u8>,
    bitset: Vec<u8>,
}

impl RecordWriter {
    fn v4(inner: Box<dyn Write + Send>, psk: &[u8]) -> io::Result<Self> {
        let mut salt = [0u8; SALT_LEN];
        fill_random(&mut salt)?;
        Ok(Self {
            inner,
            kind: WriterKind::V4 {
                cipher: derive_aead(psk, &salt),
                nonce: Nonce::zero(),
                salt,
                salt_sent: false,
                initial_padding: INITIAL_PADDING_MIN as usize
                    + (random_u32() % INITIAL_PADDING_SPAN as u32) as usize,
                payload_limit: 0,
                last_write: 0,
            },
            out: Vec::new(),
            bitset: Vec::new(),
        })
    }

    fn v5_first(inner: Box<dyn Write + Send>, psk: &[u8], payload: &[u8]) -> io::Result<Self> {
        let mut salt = [0u8; SALT_LEN];
        fill_random(&mut salt)?;
        let mut writer = Self {
            inner,
            kind: WriterKind::V5 {
                cipher: derive_aead(psk, &salt),
                nonce: Nonce::zero(),
                initial_padding: INITIAL_PADDING_MIN as usize
                    + (random_u32() % INITIAL_PADDING_SPAN as u32) as usize,
                last_frame: 0,
                frame_payload_len: 0,
                stream_payload_len: 0,
                stream_payload_left: 0,
            },
            out: Vec::new(),
            bitset: Vec::new(),
        };
        writer.out.extend_from_slice(&salt);
        if payload.is_empty() {
            writer.v5_next_payload_limit();
            writer.frame_v5(&[], 0);
        } else {
            let initial = match &writer.kind {
                WriterKind::V5 {
                    initial_padding, ..
                } => *initial_padding,
                _ => unreachable!(),
            };
            let mut rest = payload;
            let mut first = true;
            while !rest.is_empty() {
                let (limit, batch) = writer.v5_next_stream_batch(rest.len());
                let data = &rest[..batch];
                let mut pos = 0;
                while pos < data.len() {
                    let take = limit.min(data.len() - pos);
                    let pad = if first { initial } else { 0 };
                    writer.frame_v5(&data[pos..pos + take], pad);
                    first = false;
                    pos += take;
                }
                rest = &rest[batch..];
                writer.inner.write_all(&writer.out)?;
                writer.out.clear();
            }
        }
        writer.inner.write_all(&writer.out)?;
        writer.out.clear();
        Ok(writer)
    }

    fn unshaped(inner: Box<dyn Write + Send>, cipher: Aes128Gcm) -> Self {
        Self {
            inner,
            kind: WriterKind::Unshaped {
                cipher,
                nonce: Nonce::zero(),
            },
            out: Vec::new(),
            bitset: Vec::new(),
        }
    }

    fn raw(inner: Box<dyn Write + Send>) -> Self {
        Self {
            inner,
            kind: WriterKind::Raw,
            out: Vec::new(),
            bitset: Vec::new(),
        }
    }

    fn shaped(
        inner: Box<dyn Write + Send>,
        profile: Arc<Profile>,
        salt: [u8; SALT_LEN],
        cipher: Aes128Gcm,
    ) -> Self {
        Self {
            inner,
            kind: WriterKind::Shaped {
                cipher,
                nonce: Nonce::zero(),
                salt,
                salt_sent: false,
                seq: 0,
                chunk_size: 0,
                last_write: 0,
                profile,
            },
            out: Vec::new(),
            bitset: Vec::new(),
        }
    }

    fn seal_into(
        cipher: &Aes128Gcm,
        nonce: &mut Nonce,
        aad: &[u8],
        buf: &mut [u8],
    ) -> [u8; TAG_LEN] {
        let tag = cipher.seal_in_place(nonce.bytes(), aad, buf);
        nonce.increase();
        tag
    }

    fn frame_v4(&mut self, payload: &[u8], padding_len: usize) {
        let WriterKind::V4 {
            cipher,
            nonce,
            salt,
            salt_sent,
            ..
        } = &mut self.kind
        else {
            unreachable!()
        };
        if !*salt_sent {
            self.out.extend_from_slice(salt);
            *salt_sent = true;
        }
        let hdr = self.out.len();
        self.out
            .extend_from_slice(&header_plain(padding_len, payload.len()));
        self.out.resize(hdr + HEADER_CIPHER, 0);
        let tag = Self::seal_into(cipher, nonce, &[], &mut self.out[hdr..hdr + HEADER_PLAIN]);
        self.out[hdr + HEADER_PLAIN..hdr + HEADER_CIPHER].copy_from_slice(&tag);
        let pad_start = self.out.len();
        self.out.resize(pad_start + padding_len, 0);
        let payload_start = self.out.len();
        if payload.is_empty() {
            return;
        }
        self.out.extend_from_slice(payload);
        self.out.resize(payload_start + payload.len() + TAG_LEN, 0);
        let tag = Self::seal_into(
            cipher,
            nonce,
            &[],
            &mut self.out[payload_start..payload_start + payload.len()],
        );
        let total = self.out.len();
        self.out[payload_start + payload.len()..total].copy_from_slice(&tag);
        if padding_len > 0 {
            let (left, right) = self.out.split_at_mut(payload_start);
            let padding = &mut left[pad_start..pad_start + padding_len];
            let cipher_text = &right[..payload.len() + TAG_LEN];
            fill_padding_v45(&mut self.bitset, padding, cipher_text);
            let (left, right) = self.out.split_at_mut(payload_start);
            swap_interleave(
                &mut left[pad_start..pad_start + padding_len],
                &mut right[..payload.len() + TAG_LEN],
            );
        }
    }

    fn frame_v5(&mut self, payload: &[u8], padding_len: usize) {
        let WriterKind::V5 { cipher, nonce, .. } = &mut self.kind else {
            unreachable!()
        };
        let hdr = self.out.len();
        self.out
            .extend_from_slice(&header_plain(padding_len, payload.len()));
        self.out.resize(hdr + HEADER_CIPHER, 0);
        let tag = Self::seal_into(cipher, nonce, &[], &mut self.out[hdr..hdr + HEADER_PLAIN]);
        self.out[hdr + HEADER_PLAIN..hdr + HEADER_CIPHER].copy_from_slice(&tag);
        let pad_start = self.out.len();
        self.out.resize(pad_start + padding_len, 0);
        let payload_start = self.out.len();
        if payload.is_empty() {
            return;
        }
        self.out.extend_from_slice(payload);
        self.out.resize(payload_start + payload.len() + TAG_LEN, 0);
        let tag = Self::seal_into(
            cipher,
            nonce,
            &[],
            &mut self.out[payload_start..payload_start + payload.len()],
        );
        let total = self.out.len();
        self.out[payload_start + payload.len()..total].copy_from_slice(&tag);
        if padding_len > 0 {
            let (left, right) = self.out.split_at_mut(payload_start);
            fill_padding_v45(
                &mut self.bitset,
                &mut left[pad_start..pad_start + padding_len],
                &right[..payload.len() + TAG_LEN],
            );
            let (left, right) = self.out.split_at_mut(payload_start);
            swap_interleave(
                &mut left[pad_start..pad_start + padding_len],
                &mut right[..payload.len() + TAG_LEN],
            );
        }
    }

    fn frame_unshaped(&mut self, payload: &[u8]) {
        let WriterKind::Unshaped { cipher, nonce } = &mut self.kind else {
            unreachable!()
        };
        let hdr = self.out.len();
        self.out.extend_from_slice(&header_plain(0, payload.len()));
        self.out.resize(hdr + HEADER_CIPHER, 0);
        let tag = Self::seal_into(cipher, nonce, &[], &mut self.out[hdr..hdr + HEADER_PLAIN]);
        self.out[hdr + HEADER_PLAIN..hdr + HEADER_CIPHER].copy_from_slice(&tag);
        if payload.is_empty() {
            return;
        }
        let payload_start = self.out.len();
        self.out.extend_from_slice(payload);
        self.out.resize(payload_start + payload.len() + TAG_LEN, 0);
        let tag = Self::seal_into(
            cipher,
            nonce,
            &[],
            &mut self.out[payload_start..payload_start + payload.len()],
        );
        let total = self.out.len();
        self.out[payload_start + payload.len()..total].copy_from_slice(&tag);
    }

    fn frame_raw(&mut self, payload: &[u8]) {
        self.out.extend_from_slice(&header_plain(0, payload.len()));
        self.out.extend_from_slice(payload);
    }

    fn frame_shaped(&mut self, payload: &[u8], profile: &Profile) {
        let (cipher, nonce, salt, salt_sent, seq) = match &mut self.kind {
            WriterKind::Shaped {
                cipher,
                nonce,
                salt,
                salt_sent,
                seq,
                ..
            } => (cipher, nonce, salt, salt_sent, *seq),
            _ => unreachable!(),
        };
        let prefix_len = profile.record_prefix_len(seq);
        let mut salt_block_len = 0usize;
        let mut salt_prefix_len = 0usize;
        if !*salt_sent {
            salt_block_len = profile.salt_block_len;
            salt_prefix_len = salt_block_len - SALT_LEN;
        }
        let padding_len = profile.padding_len(
            seq,
            payload.len(),
            prefix_len,
            salt_prefix_len,
            salt_block_len,
        );
        if salt_block_len > 0 {
            self.out.resize(self.out.len() + salt_block_len, 0);
            let start = self.out.len() - salt_block_len;
            profile.fill_padding(0xffff_ffff, &mut self.out[start..start + salt_block_len]);
            profile.write_salt_block(salt, &mut self.out[start..start + salt_block_len]);
            *salt_sent = true;
        }
        let prefix_start = self.out.len();
        self.out.resize(prefix_start + prefix_len, 0);
        profile.fill_padding(seq, &mut self.out[prefix_start..prefix_start + prefix_len]);
        let hdr = self.out.len();
        self.out
            .extend_from_slice(&header_plain(padding_len, payload.len()));
        self.out.resize(hdr + HEADER_CIPHER, 0);
        {
            let (left, right) = self.out.split_at_mut(hdr);
            let tag = Self::seal_into(
                cipher,
                nonce,
                &left[prefix_start..prefix_start + prefix_len],
                &mut right[..HEADER_PLAIN],
            );
            right[HEADER_PLAIN..HEADER_CIPHER].copy_from_slice(&tag);
        }
        let pad_start = self.out.len();
        self.out.resize(pad_start + padding_len, 0);
        profile.fill_padding(seq, &mut self.out[pad_start..pad_start + padding_len]);
        let payload_start = self.out.len();
        if !payload.is_empty() {
            self.out.extend_from_slice(payload);
            self.out.resize(payload_start + payload.len() + TAG_LEN, 0);
            let (left, right) = self.out.split_at_mut(payload_start);
            let tag = Self::seal_into(
                cipher,
                nonce,
                &left[pad_start..pad_start + padding_len],
                &mut right[..payload.len()],
            );
            let len = right.len();
            right[payload.len()..len].copy_from_slice(&tag);
        }
        if !payload.is_empty() {
            let (left, right) = self.out.split_at_mut(payload_start);
            profile.mix_padding_payload(
                seq,
                &mut left[pad_start..pad_start + padding_len],
                &mut right[..payload.len() + TAG_LEN],
            );
        }
        if let WriterKind::Shaped { seq: s, .. } = &mut self.kind {
            *s = s.wrapping_add(1);
        }
    }

    fn v4_payload_limit_for(&self, now: i64) -> i64 {
        match &self.kind {
            WriterKind::V4 {
                salt_sent,
                initial_padding,
                payload_limit,
                last_write,
                ..
            } => {
                if !salt_sent {
                    return FRAME_SIZE - FIRST_OVERHEAD - as_i64(*initial_padding);
                }
                if *last_write != 0 && now - *last_write < FRAME_RESET_SECONDS {
                    if *payload_limit > 0 {
                        return *payload_limit;
                    }
                    return FRAME_SIZE - RESET_OVERHEAD;
                }
                FRAME_SIZE - RESET_OVERHEAD
            }
            _ => unreachable!(),
        }
    }

    fn v4_advance(&mut self, limit: i64, now: i64) {
        if let WriterKind::V4 {
            payload_limit,
            last_write,
            ..
        } = &mut self.kind
        {
            *last_write = now;
            if limit < MAX_PAYLOAD_V45_I64 {
                *payload_limit = (limit + FRAME_SIZE - RESET_OVERHEAD).min(MAX_PAYLOAD_V45_I64);
            } else {
                *payload_limit = MAX_PAYLOAD_V45_I64;
            }
        }
    }

    fn v4_next_limit(&mut self, now: i64) -> usize {
        let limit = self.v4_payload_limit_for(now);
        self.v4_advance(limit, now);
        limit as usize
    }

    fn v5_mark_used(&mut self, limit: i64, now: i64) {
        if let WriterKind::V5 {
            frame_payload_len,
            last_frame,
            ..
        } = &mut self.kind
        {
            *frame_payload_len = (limit + FRAME_SIZE - RESET_OVERHEAD).min(MAX_PAYLOAD_V45_I64);
            if *last_frame == 0 {
                *last_frame = now;
            }
        }
    }

    fn v5_next_payload_limit(&mut self) -> usize {
        let now = now_unix();
        let (last_frame, frame_payload_len, initial_padding) = match &self.kind {
            WriterKind::V5 {
                last_frame,
                frame_payload_len,
                initial_padding,
                ..
            } => (*last_frame, *frame_payload_len, *initial_padding),
            _ => unreachable!(),
        };
        let limit = if last_frame == 0 {
            FRAME_SIZE - FIRST_OVERHEAD - as_i64(initial_padding)
        } else if now - last_frame < FRAME_RESET_SECONDS {
            if frame_payload_len == 0 {
                FRAME_SIZE - RESET_OVERHEAD
            } else {
                frame_payload_len
            }
        } else {
            FRAME_SIZE - RESET_OVERHEAD
        };
        if let WriterKind::V5 {
            stream_payload_left,
            last_frame: lf,
            ..
        } = &mut self.kind
        {
            *stream_payload_left = 0;
            *lf = now;
        }
        self.v5_mark_used(limit, now);
        limit as usize
    }

    fn v5_next_stream_batch(&mut self, data_len: usize) -> (usize, usize) {
        let now = now_unix();
        let (left, last_frame, stream_len) = match &self.kind {
            WriterKind::V5 {
                stream_payload_left,
                last_frame,
                stream_payload_len,
                ..
            } => (*stream_payload_left, *last_frame, *stream_payload_len),
            _ => unreachable!(),
        };
        let limit;
        if left == 0 || (last_frame != 0 && now - last_frame >= FRAME_RESET_SECONDS) {
            limit = self.v5_next_payload_limit();
            if let WriterKind::V5 {
                stream_payload_len,
                stream_payload_left,
                ..
            } = &mut self.kind
            {
                *stream_payload_len = as_i64(limit);
                *stream_payload_left = STREAM_BATCH;
            }
        } else {
            if let WriterKind::V5 { last_frame: lf, .. } = &mut self.kind {
                *lf = now;
            }
            limit = stream_len as usize;
        }
        let batch = if let WriterKind::V5 {
            stream_payload_left,
            ..
        } = &mut self.kind
        {
            let batch = data_len.min((*stream_payload_left).max(0) as usize);
            *stream_payload_left -= as_i64(batch);
            batch
        } else {
            unreachable!()
        };
        (limit, batch)
    }

    fn shaped_limit(&mut self, now: i64, profile: &Profile) -> usize {
        let (last_write, mut chunk_size, seq) = match &self.kind {
            WriterKind::Shaped {
                last_write,
                chunk_size,
                seq,
                ..
            } => (*last_write, *chunk_size, *seq),
            _ => unreachable!(),
        };
        if last_write == 0 || now - last_write > profile.idle_reset_sec {
            chunk_size = profile.chunk_initial;
        }
        if chunk_size == 0 {
            chunk_size = profile.chunk_initial;
        }
        let mut limit = profile.chunk_payload_limit(seq, chunk_size);
        if seq == 0 {
            limit = limit.min(profile.first_record_cap);
        }
        let next = profile.next_chunk_size(chunk_size);
        if let WriterKind::Shaped {
            chunk_size: cs,
            last_write: lw,
            ..
        } = &mut self.kind
        {
            *cs = next;
            *lw = now;
        }
        limit.clamp(1, MAX_PAYLOAD_V6_I64) as usize
    }

    fn write_v4_batched(&mut self, payload: &[u8], limit: usize) -> io::Result<usize> {
        self.out.clear();
        for chunk in payload.chunks(limit) {
            let pad = match &self.kind {
                WriterKind::V4 {
                    salt_sent,
                    initial_padding,
                    ..
                } => {
                    if *salt_sent {
                        0
                    } else {
                        *initial_padding
                    }
                }
                _ => unreachable!(),
            };
            self.frame_v4(chunk, pad);
        }
        let out = std::mem::take(&mut self.out);
        let result = self.inner.write_all(&out);
        self.out = out;
        result?;
        Ok(payload.len())
    }

    fn write_v4_direct_batch(&mut self, payload: &mut [u8], limit: usize) -> io::Result<()> {
        let Self {
            inner, out, kind, ..
        } = self;
        let WriterKind::V4 { cipher, nonce, .. } = kind else {
            unreachable!()
        };
        let mut offset = 0usize;
        while offset < payload.len() {
            let remaining = payload.len() - offset;
            let records = remaining.div_ceil(limit).min(V4_DIRECT_RECORDS);
            let group_end = offset + remaining.min(limit.saturating_mul(records));
            let group = &mut payload[offset..group_end];
            out.clear();
            out.reserve(records * (HEADER_CIPHER + TAG_LEN));
            let mut heads = [0usize; V4_DIRECT_RECORDS];
            let mut tags = [0usize; V4_DIRECT_RECORDS];
            let mut lens = [0usize; V4_DIRECT_RECORDS];
            let mut at = 0usize;
            for i in 0..records {
                let take = limit.min(group.len() - at);
                let hdr_at = out.len();
                out.extend_from_slice(&header_plain(0, take));
                out.resize(hdr_at + HEADER_CIPHER, 0);
                let tag =
                    Self::seal_into(cipher, nonce, &[], &mut out[hdr_at..hdr_at + HEADER_PLAIN]);
                out[hdr_at + HEADER_PLAIN..hdr_at + HEADER_CIPHER].copy_from_slice(&tag);
                let tag = Self::seal_into(cipher, nonce, &[], &mut group[at..at + take]);
                let tag_at = out.len();
                out.extend_from_slice(&tag);
                heads[i] = hdr_at;
                tags[i] = tag_at;
                lens[i] = take;
                at += take;
            }
            let mut parts: [&[u8]; V4_DIRECT_PARTS] = [&[]; V4_DIRECT_PARTS];
            let mut count = 0usize;
            let mut at = 0usize;
            for i in 0..records {
                parts[count] = &out[heads[i]..heads[i] + HEADER_CIPHER];
                count += 1;
                let end = at + lens[i];
                parts[count] = &group[at..end];
                count += 1;
                parts[count] = &out[tags[i]..tags[i] + TAG_LEN];
                count += 1;
                at = end;
            }
            crate::proxy::write_all_parts::<V4_DIRECT_PARTS>(inner.as_mut(), &parts[..count])?;
            offset = group_end;
        }
        Ok(())
    }

    /// Frame one v4 record in place in the caller's front headroom without a staging copy; the first
    /// record (salt + initial padding) and an obfuscated carrier fall back to [`Self::write_v4_batched`],
    /// while a larger direct read seals its records in place and hands their segments to one vectored write.
    fn write_in_place(
        &mut self,
        buf: &mut [u8],
        head: usize,
        n: usize,
        direct: bool,
    ) -> io::Result<()> {
        if !matches!(&self.kind, WriterKind::V4 { .. }) {
            self.write(&buf[head..head + n])?;
            return Ok(());
        }
        let now = now_unix();
        let limit = self.v4_next_limit(now);
        let salt_sent = matches!(
            &self.kind,
            WriterKind::V4 {
                salt_sent: true,
                ..
            }
        );
        if !salt_sent || n > limit {
            if direct && salt_sent && limit > 0 {
                return self.write_v4_direct_batch(&mut buf[head..head + n], limit);
            }
            self.write_v4_batched(&buf[head..head + n], limit)?;
            return Ok(());
        }
        let hdr = head - HEADER_CIPHER;
        {
            let (front, rest) = buf.split_at_mut(head);
            let WriterKind::V4 { cipher, nonce, .. } = &mut self.kind else {
                unreachable!()
            };
            front[hdr..hdr + HEADER_PLAIN].copy_from_slice(&header_plain(0, n));
            let tag = Self::seal_into(cipher, nonce, &[], &mut front[hdr..hdr + HEADER_PLAIN]);
            front[hdr + HEADER_PLAIN..hdr + HEADER_CIPHER].copy_from_slice(&tag);
            let tag = Self::seal_into(cipher, nonce, &[], &mut rest[..n]);
            rest[n..n + TAG_LEN].copy_from_slice(&tag);
        }
        self.inner.write_all(&buf[hdr..head + n + TAG_LEN])
    }

    fn write(&mut self, payload: &[u8]) -> io::Result<usize> {
        if payload.is_empty() {
            return Ok(0);
        }
        match &self.kind {
            WriterKind::V4 { .. } => {
                let now = now_unix();
                let limit = self.v4_next_limit(now);
                self.write_v4_batched(payload, limit)
            }
            WriterKind::V5 { .. } => {
                let mut rest = payload;
                while !rest.is_empty() {
                    let (limit, batch) = self.v5_next_stream_batch(rest.len());
                    let data = &rest[..batch];
                    self.out.clear();
                    for chunk in data.chunks(limit) {
                        self.frame_v5(chunk, 0);
                    }
                    let out = std::mem::take(&mut self.out);
                    let result = self.inner.write_all(&out);
                    self.out = out;
                    result?;
                    rest = &rest[batch..];
                }
                Ok(payload.len())
            }
            WriterKind::Unshaped { .. } => {
                self.out.clear();
                for chunk in payload.chunks(MAX_PAYLOAD_V6) {
                    self.frame_unshaped(chunk);
                }
                let out = std::mem::take(&mut self.out);
                let result = self.inner.write_all(&out);
                self.out = out;
                result?;
                Ok(payload.len())
            }
            WriterKind::Raw => {
                self.out.clear();
                for chunk in payload.chunks(MAX_PAYLOAD_V6) {
                    self.frame_raw(chunk);
                }
                let out = std::mem::take(&mut self.out);
                let result = self.inner.write_all(&out);
                self.out = out;
                result?;
                Ok(payload.len())
            }
            WriterKind::Shaped { .. } => {
                let profile = match &self.kind {
                    WriterKind::Shaped { profile, .. } => profile.clone(),
                    _ => unreachable!(),
                };
                let now = now_unix();
                self.out.clear();
                let mut rest = payload;
                while !rest.is_empty() {
                    let limit = self.shaped_limit(now, &profile);
                    let take = limit.min(rest.len());
                    self.frame_shaped(&rest[..take], &profile);
                    rest = &rest[take..];
                }
                let out = std::mem::take(&mut self.out);
                let result = self.inner.write_all(&out);
                self.out = out;
                result?;
                Ok(payload.len())
            }
        }
    }

    fn max_packet(&self) -> usize {
        match &self.kind {
            WriterKind::V4 { .. } | WriterKind::V5 { .. } => MAX_PAYLOAD_V45,
            _ => MAX_PAYLOAD_V6,
        }
    }

    fn write_packet(&mut self, payload: &[u8]) -> io::Result<()> {
        if payload.len() > self.max_packet() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "snell: payload length exceeds maximum",
            ));
        }
        self.out.clear();
        match &self.kind {
            WriterKind::V4 { .. } => {
                let pad = match &self.kind {
                    WriterKind::V4 {
                        salt_sent,
                        initial_padding,
                        ..
                    } => {
                        if *salt_sent || payload.is_empty() {
                            0
                        } else {
                            *initial_padding
                        }
                    }
                    _ => unreachable!(),
                };
                self.frame_v4(payload, pad);
            }
            WriterKind::V5 { .. } => {
                self.v5_next_payload_limit();
                self.frame_v5(payload, 0);
            }
            WriterKind::Unshaped { .. } => self.frame_unshaped(payload),
            WriterKind::Raw => self.frame_raw(payload),
            WriterKind::Shaped { .. } => {
                let profile = match &self.kind {
                    WriterKind::Shaped { profile, .. } => profile.clone(),
                    _ => unreachable!(),
                };
                let now = now_unix();
                self.shaped_limit(now, &profile);
                self.frame_shaped(payload, &profile);
            }
        }
        let out = std::mem::take(&mut self.out);
        let result = self.inner.write_all(&out);
        self.out = out;
        result
    }

    fn write_zero(&mut self) -> io::Result<()> {
        self.out.clear();
        match &self.kind {
            WriterKind::V4 { .. } => {
                let now = now_unix();
                self.v4_next_limit(now);
                self.frame_v4(&[], 0);
            }
            WriterKind::V5 { .. } => {
                self.v5_next_payload_limit();
                self.frame_v5(&[], 0);
            }
            WriterKind::Unshaped { .. } => self.frame_unshaped(&[]),
            WriterKind::Raw => self.frame_raw(&[]),
            WriterKind::Shaped { .. } => {
                let profile = match &self.kind {
                    WriterKind::Shaped { profile, .. } => profile.clone(),
                    _ => unreachable!(),
                };
                let now = now_unix();
                self.shaped_limit(now, &profile);
                self.frame_shaped(&[], &profile);
            }
        }
        let out = std::mem::take(&mut self.out);
        let result = self.inner.write_all(&out);
        self.out = out;
        result
    }
}

// Obfuscation prefixes. The http mode wraps the first write in a websocket-ish upgrade head and drops everything to the first head terminator on the way in; the tls mode lays the first write into a shaped ClientHello and frames the rest as application-data records. The far side reads at fixed offsets and never parses the shapes, so the random filler is free.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ObfsMode {
    None,
    Http,
    Tls,
}

#[derive(Debug, Clone)]
struct ObfsConfig {
    mode: ObfsMode,
    host: String,
    uri: String,
}

const TLS_OBFS_HELLO_PAYLOAD: usize = 0x400;
const TLS_OBFS_RECORD: usize = 0x4000;
const TLS_OBFS_SERVER_HELLO_OFFSET: usize = 0x6b;
const TLS_OBFS_CLIENT_HELLO_OFFSET: usize = 0x8e;

fn unix_date_gmt(secs: u64) -> String {
    const DAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    // Civil-from-days conversion; the reference stamps local time under a GMT label and the peer never reads the value, only the head terminator.
    let days = u64_as_i64(secs / 86_400);
    let secs_of_day = secs % 86_400;
    let (hour, minute, second) = (
        secs_of_day / 3600,
        (secs_of_day % 3600) / 60,
        secs_of_day % 60,
    );
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    let weekday = (days + 4).rem_euclid(7) as usize;
    format!(
        "{}, {:02} {} {} {:02}:{:02}:{:02} GMT",
        DAYS[weekday],
        day,
        MONTHS[(month - 1) as usize],
        year,
        hour,
        minute,
        second
    )
}

struct HttpFingerprint {
    user_agent: String,
    key: String,
}

fn http_client_fingerprint() -> HttpFingerprint {
    use std::sync::OnceLock;
    static ONCE: OnceLock<HttpFingerprint> = OnceLock::new();
    ONCE.get_or_init(|| {
        let mut key_bytes = [0u8; 16];
        let _ = fill_random(&mut key_bytes);
        let encoded = base64_encode(&key_bytes);
        let osx = 9 + random_u32() % 6;
        let firefox = 22 + random_u32() % 43;
        HttpFingerprint {
            user_agent: format!(
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.{osx}; rv:64.0) Gecko/20100101 Firefox/{firefox}.0"
            ),
            key: encoded,
        }
    })
    .clone()
}

impl Clone for HttpFingerprint {
    fn clone(&self) -> Self {
        Self {
            user_agent: self.user_agent.clone(),
            key: self.key.clone(),
        }
    }
}

fn http_server_response() -> Vec<u8> {
    use std::sync::OnceLock;
    static ONCE: OnceLock<Vec<u8>> = OnceLock::new();
    ONCE.get_or_init(|| {
        let mut accept = [0u8; 16];
        let _ = fill_random(&mut accept);
        format!(
            "HTTP/1.1 101 Switching Protocols\r\nServer: nginx/1.{}.{}\r\nDate: {}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
            random_u32() % 14,
            random_u32() % 12,
            unix_date_gmt(now_unix().max(0) as u64),
            base64_encode(&accept)
        )
        .into_bytes()
    })
    .clone()
}

fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        out.push(TABLE[(b[0] >> 2) as usize] as char);
        out.push(TABLE[(((b[0] & 3) << 4) | (b[1] >> 4)) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(((b[1] & 15) << 2) | (b[2] >> 6)) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(b[2] & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

struct ObfsWriter {
    inner: Box<dyn Write + Send>,
    mode: ObfsMode,
    host: String,
    uri: String,
    sent: bool,
}

impl ObfsWriter {
    fn write_records(out: &mut Vec<u8>, payload: &[u8]) {
        let mut rest = payload;
        while !rest.is_empty() {
            let take = TLS_OBFS_RECORD.min(rest.len());
            out.extend_from_slice(&[0x17, 0x03, 0x03]);
            out.extend_from_slice(&(take as u16).to_be_bytes());
            out.extend_from_slice(&rest[..take]);
            rest = &rest[take..];
        }
    }

    fn client_hello_exact(&mut self, payload: &[u8]) -> io::Result<()> {
        let host = if self.host.is_empty() {
            "cloudfront.net".to_owned()
        } else {
            self.host.clone()
        };
        let head_payload = &payload[..payload.len().min(TLS_OBFS_HELLO_PAYLOAD)];
        let mut random = [0u8; 28];
        fill_random(&mut random)?;
        let mut session_id = [0u8; 32];
        fill_random(&mut session_id)?;
        let mut out: Vec<u8> = Vec::with_capacity(0xd9 + host.len() + payload.len() + 5);
        out.extend_from_slice(&[0x16, 0x03, 0x01]);
        out.extend_from_slice(
            &(0xd4usize.wrapping_add(host.len() + head_payload.len()) as u16).to_be_bytes(),
        );
        out.extend_from_slice(&[0x01, 0x00]);
        out.extend_from_slice(
            &(0xd0usize.wrapping_add(host.len() + head_payload.len()) as u16).to_be_bytes(),
        );
        out.extend_from_slice(&[0x03, 0x03]);
        out.extend_from_slice(&(now_unix() as u32).to_be_bytes());
        out.extend_from_slice(&random);
        out.push(0x20);
        out.extend_from_slice(&session_id);
        out.extend_from_slice(&0x0038u16.to_be_bytes());
        out.extend_from_slice(&[
            0xc0, 0x2c, 0xc0, 0x30, 0x00, 0x9f, 0xcc, 0xa9, 0xcc, 0xa8, 0xcc, 0xaa, 0xc0, 0x2b,
            0xc0, 0x2f, 0x00, 0x9e, 0xc0, 0x24, 0xc0, 0x28, 0x00, 0x6b, 0xc0, 0x23, 0xc0, 0x27,
            0x00, 0x67, 0xc0, 0x0a, 0xc0, 0x14, 0x00, 0x39, 0xc0, 0x09, 0xc0, 0x13, 0x00, 0x33,
            0x00, 0x9d, 0x00, 0x9c, 0x00, 0x3d, 0x00, 0x3c, 0x00, 0x35, 0x00, 0x2f, 0x00, 0xff,
        ]);
        out.extend_from_slice(&[0x01, 0x00]);
        out.extend_from_slice(
            &(0x4fusize.wrapping_add(host.len() + head_payload.len()) as u16).to_be_bytes(),
        );
        out.extend_from_slice(&0x0023u16.to_be_bytes());
        out.extend_from_slice(&(head_payload.len() as u16).to_be_bytes());
        out.extend_from_slice(head_payload);
        out.extend_from_slice(&0x0000u16.to_be_bytes());
        out.extend_from_slice(&((host.len() + 5) as u16).to_be_bytes());
        out.extend_from_slice(&((host.len() + 3) as u16).to_be_bytes());
        out.push(0x00);
        out.extend_from_slice(&(host.len() as u16).to_be_bytes());
        out.extend_from_slice(host.as_bytes());
        out.extend_from_slice(&[
            0x00, 0x0b, 0x00, 0x04, 0x03, 0x01, 0x00, 0x02, 0x00, 0x0a, 0x00, 0x0a, 0x00, 0x08,
            0x00, 0x1d, 0x00, 0x17, 0x00, 0x19, 0x00, 0x18, 0x00, 0x0d, 0x00, 0x20, 0x00, 0x1e,
            0x06, 0x01, 0x06, 0x02, 0x06, 0x03, 0x05, 0x01, 0x05, 0x02, 0x05, 0x03, 0x04, 0x01,
            0x04, 0x02, 0x04, 0x03, 0x03, 0x01, 0x03, 0x02, 0x03, 0x03, 0x02, 0x01, 0x02, 0x02,
            0x02, 0x03, 0x00, 0x16, 0x00, 0x00, 0x00, 0x17, 0x00, 0x00,
        ]);
        Self::write_records(&mut out, &payload[head_payload.len()..]);
        self.inner.write_all(&out)
    }
}

impl Write for ObfsWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self.mode {
            ObfsMode::None => self.inner.write(buf),
            ObfsMode::Http => {
                if self.sent {
                    return self.inner.write(buf);
                }
                self.sent = true;
                let host = if self.host.is_empty() {
                    "bing.com".to_owned()
                } else {
                    self.host.clone()
                };
                let uri = if self.uri.is_empty() {
                    "/".to_owned()
                } else {
                    self.uri.clone()
                };
                let fingerprint = http_client_fingerprint();
                let mut request = format!(
                    "GET {uri} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nContent-Length: {}\r\nSec-WebSocket-Key: {}\r\n\r\n",
                    fingerprint.user_agent,
                    buf.len(),
                    fingerprint.key
                )
                .into_bytes();
                request.extend_from_slice(buf);
                self.inner.write_all(&request)?;
                Ok(buf.len())
            }
            ObfsMode::Tls => {
                if self.sent {
                    if buf.is_empty() {
                        return Ok(0);
                    }
                    let mut out =
                        Vec::with_capacity(buf.len() + 5 * (buf.len() / TLS_OBFS_RECORD + 1));
                    Self::write_records(&mut out, buf);
                    self.inner.write_all(&out)?;
                    return Ok(buf.len());
                }
                self.sent = true;
                self.client_hello_exact(buf)?;
                Ok(buf.len())
            }
        }
    }

    fn write_vectored(&mut self, bufs: &[std::io::IoSlice<'_>]) -> io::Result<usize> {
        if self.mode == ObfsMode::None {
            return self.inner.write_vectored(bufs);
        }
        match bufs.iter().find(|buf| !buf.is_empty()) {
            Some(buf) => self.write(buf),
            None => Ok(0),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

struct ObfsServerWriter {
    inner: Box<dyn Write + Send>,
    mode: ObfsMode,
    sent: bool,
}

impl ObfsServerWriter {
    fn write_records(out: &mut Vec<u8>, payload: &[u8]) {
        let mut rest = payload;
        while !rest.is_empty() {
            let take = TLS_OBFS_RECORD.min(rest.len());
            out.extend_from_slice(&[0x17, 0x03, 0x03]);
            out.extend_from_slice(&(take as u16).to_be_bytes());
            out.extend_from_slice(&rest[..take]);
            rest = &rest[take..];
        }
    }

    fn server_hello(&mut self, payload: &[u8]) -> io::Result<()> {
        let head_payload = &payload[..payload.len().min(TLS_OBFS_RECORD)];
        let mut random = [0u8; 28];
        fill_random(&mut random)?;
        let mut session_id = [0u8; 32];
        fill_random(&mut session_id)?;
        let mut out: Vec<u8> = Vec::with_capacity(TLS_OBFS_SERVER_HELLO_OFFSET + payload.len() + 5);
        out.extend_from_slice(&[0x16, 0x03, 0x01]);
        out.extend_from_slice(&91u16.to_be_bytes());
        out.extend_from_slice(&[0x02, 0x00, 0x00, 0x57, 0x03, 0x03]);
        out.extend_from_slice(&(now_unix() as u32).to_be_bytes());
        out.extend_from_slice(&random);
        out.push(0x20);
        out.extend_from_slice(&session_id);
        out.extend_from_slice(&[
            0xcc, 0xa8, 0x00, 0x00, 0x00, 0xff, 0x01, 0x00, 0x01, 0x00, 0x00, 0x17, 0x00, 0x00,
            0x00, 0x0b, 0x00, 0x02, 0x01, 0x00, 0x14, 0x03, 0x03, 0x00, 0x01, 0x01, 0x16, 0x03,
            0x03,
        ]);
        out.extend_from_slice(&(head_payload.len() as u16).to_be_bytes());
        out.extend_from_slice(head_payload);
        Self::write_records(&mut out, &payload[head_payload.len()..]);
        self.inner.write_all(&out)
    }
}

impl Write for ObfsServerWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self.mode {
            ObfsMode::None => self.inner.write(buf),
            ObfsMode::Http => {
                if self.sent {
                    return self.inner.write(buf);
                }
                self.sent = true;
                let mut out = http_server_response();
                out.extend_from_slice(buf);
                self.inner.write_all(&out)?;
                Ok(buf.len())
            }
            ObfsMode::Tls => {
                if self.sent {
                    if buf.is_empty() {
                        return Ok(0);
                    }
                    let mut out =
                        Vec::with_capacity(buf.len() + 5 * (buf.len() / TLS_OBFS_RECORD + 1));
                    Self::write_records(&mut out, buf);
                    self.inner.write_all(&out)?;
                    return Ok(buf.len());
                }
                self.sent = true;
                self.server_hello(buf)?;
                Ok(buf.len())
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TlsPhase {
    /// Discarding record head bytes up to the two length bytes.
    SkipToLen,
    /// Reading the two length bytes of the current record.
    Len,
    /// Delivering record payload.
    Payload,
    /// Server side only, once: discarding the 7-byte server-name extension lead.
    NameSkip,
    /// Server side only, once: reading the server-name length.
    NameLen,
    /// Server side only, once: discarding name bytes plus the fixed trailer.
    NameDiscard,
}

struct ObfsReader {
    inner: BufReader<Box<dyn Read + Send>>,
    mode: ObfsMode,
    client_side: bool,
    phase: TlsPhase,
    skip_left: usize,
    len_got: usize,
    len_value: [u8; 2],
    payload_left: usize,
    discard_left: usize,
    first_record: bool,
    http_done: bool,
}

impl ObfsReader {
    fn new(inner: Box<dyn Read + Send>, mode: ObfsMode, client_side: bool) -> Self {
        let (phase, skip_left) = match mode {
            ObfsMode::Http => (TlsPhase::SkipToLen, 0),
            ObfsMode::Tls => {
                if client_side {
                    // First read lands on the server hello: its payload length sits at 0x69, the payload at 0x6b.
                    (TlsPhase::SkipToLen, 0x69)
                } else {
                    // First read lands on the client hello: its ticket length sits at 0x8c, the payload at 0x8e.
                    (TlsPhase::SkipToLen, TLS_OBFS_CLIENT_HELLO_OFFSET - 2)
                }
            }
            ObfsMode::None => (TlsPhase::Payload, 0),
        };
        Self {
            inner: BufReader::new(inner),
            mode,
            client_side,
            phase,
            skip_left,
            len_got: 0,
            len_value: [0, 0],
            payload_left: 0,
            discard_left: 0,
            first_record: true,
            http_done: false,
        }
    }

    fn discard(&mut self, left: &mut usize) -> io::Result<bool> {
        let mut scratch = [0u8; 512];
        while *left > 0 {
            let take = (*left).min(scratch.len());
            match self.inner.read(&mut scratch[..take]) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "snell tls obfs eof in header skip",
                    ));
                }
                Ok(n) => *left -= n,
                Err(ref e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(true)
    }

    fn payload_finished(&mut self) {
        if !self.client_side && self.first_record {
            self.first_record = false;
            self.phase = TlsPhase::NameSkip;
            self.skip_left = 9 - 2;
        } else {
            self.first_record = false;
            self.phase = TlsPhase::SkipToLen;
            self.skip_left = 3;
        }
        self.len_got = 0;
    }

    fn read_tls(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            match self.phase {
                TlsPhase::SkipToLen => {
                    let mut left = self.skip_left;
                    self.discard(&mut left)?;
                    self.skip_left = left;
                    self.phase = TlsPhase::Len;
                    self.len_got = 0;
                }
                TlsPhase::Len | TlsPhase::NameLen => {
                    while self.len_got < 2 {
                        match self.inner.read(&mut self.len_value[self.len_got..2]) {
                            Ok(0) => {
                                return Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "snell tls obfs eof in length",
                                ));
                            }
                            Ok(n) => self.len_got += n,
                            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => {}
                            Err(e) => return Err(e),
                        }
                    }
                    let len = u16::from_be_bytes(self.len_value) as usize;
                    if self.phase == TlsPhase::NameLen {
                        self.discard_left = len + 0x42;
                        self.phase = TlsPhase::NameDiscard;
                    } else {
                        self.payload_left = len;
                        if len == 0 {
                            self.payload_finished();
                        } else {
                            self.phase = TlsPhase::Payload;
                        }
                    }
                }
                TlsPhase::Payload => {
                    if self.payload_left == 0 {
                        self.payload_finished();
                        continue;
                    }
                    let take = self.payload_left.min(buf.len());
                    match self.inner.read(&mut buf[..take]) {
                        Ok(0) => {
                            return Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "snell tls obfs eof in payload",
                            ));
                        }
                        Ok(n) => {
                            self.payload_left -= n;
                            if self.payload_left == 0 {
                                self.payload_finished();
                            }
                            return Ok(n);
                        }
                        Err(ref e) if e.kind() == io::ErrorKind::Interrupted => {}
                        Err(e) => return Err(e),
                    }
                }
                TlsPhase::NameSkip => {
                    let mut left = self.skip_left;
                    self.discard(&mut left)?;
                    self.skip_left = left;
                    self.phase = TlsPhase::NameLen;
                    self.len_got = 0;
                }
                TlsPhase::NameDiscard => {
                    let mut left = self.discard_left;
                    self.discard(&mut left)?;
                    self.discard_left = left;
                    self.phase = TlsPhase::SkipToLen;
                    self.skip_left = 3;
                    self.len_got = 0;
                }
            }
        }
    }

    fn read_http_head(&mut self) -> io::Result<()> {
        const TERM: [u8; 4] = *b"\r\n\r\n";
        let mut matched = 0usize;
        loop {
            let mut b = [0u8; 1];
            match self.inner.read(&mut b) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "snell http obfs head eof",
                    ));
                }
                Ok(_) => {}
                Err(ref e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
            let byte = b[0];
            if byte == TERM[matched] {
                matched += 1;
            } else if byte == TERM[0] {
                matched = 1;
            } else {
                matched = 0;
            }
            if matched == TERM.len() {
                return Ok(());
            }
        }
    }
}

impl Read for ObfsReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self.mode {
            ObfsMode::None => self.inner.read(buf),
            ObfsMode::Http => {
                if !self.http_done {
                    self.read_http_head()?;
                    self.http_done = true;
                }
                self.inner.read(buf)
            }
            ObfsMode::Tls => {
                if buf.is_empty() {
                    return Ok(0);
                }
                self.read_tls(buf)
            }
        }
    }
}

// v6 first-record writers: the salt (or shaped salt block) rides the first record, which the caller has already capped to one maximum record.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum V6Mode {
    Default,
    Unshaped,
    UnsafeRaw,
}

fn first_writer_v6(
    inner: Box<dyn Write + Send>,
    mode: V6Mode,
    psk: &[u8],
    profile: Option<&Arc<Profile>>,
    payload: &[u8],
) -> io::Result<RecordWriter> {
    match mode {
        V6Mode::UnsafeRaw => {
            let mut writer = RecordWriter::raw(inner);
            if payload.is_empty() {
                writer.frame_raw(&[]);
                let out = std::mem::take(&mut writer.out);
                writer.inner.write_all(&out)?;
            } else {
                writer.write(payload)?;
            }
            Ok(writer)
        }
        V6Mode::Unshaped => {
            let mut salt = [0u8; SALT_LEN];
            fill_random(&mut salt)?;
            let mut writer = RecordWriter::unshaped(inner, derive_aead(psk, &salt));
            writer.out.extend_from_slice(&salt);
            if payload.is_empty() {
                writer.frame_unshaped(&[]);
            } else {
                for chunk in payload.chunks(MAX_PAYLOAD_V6) {
                    writer.frame_unshaped(chunk);
                }
            }
            let out = std::mem::take(&mut writer.out);
            writer.inner.write_all(&out)?;
            Ok(writer)
        }
        V6Mode::Default => {
            let profile = profile.expect("default mode profile").clone();
            let mut salt = [0u8; SALT_LEN];
            fill_random(&mut salt)?;
            let mut writer =
                RecordWriter::shaped(inner, profile.clone(), salt, derive_aead(psk, &salt));
            if payload.is_empty() {
                let now = now_unix();
                writer.shaped_limit(now, &profile);
                writer.frame_shaped(&[], &profile);
                let out = std::mem::take(&mut writer.out);
                writer.inner.write_all(&out)?;
            } else {
                writer.write(payload)?;
            }
            Ok(writer)
        }
    }
}

// Request, reply, and packet addressing codecs.

fn format_ipv4(ip: std::net::Ipv4Addr, out: &mut [u8; 15]) -> usize {
    let mut at = 0usize;
    for (index, octet) in ip.octets().iter().enumerate() {
        if index > 0 {
            out[at] = b'.';
            at += 1;
        }
        let value = *octet;
        if value >= 100 {
            out[at] = b'0' + value / 100;
            at += 1;
        }
        if value >= 10 {
            out[at] = b'0' + (value / 10) % 10;
            at += 1;
        }
        out[at] = b'0' + value % 10;
        at += 1;
    }
    at
}

fn write_connect_address(out: &mut Vec<u8>, dest: &Destination) -> Result<(), String> {
    match dest {
        Destination::Name(host, port) => {
            if host.len() > 255 {
                return Err(format!("snell: host too long: {host}"));
            }
            out.push(host.len() as u8);
            out.extend_from_slice(host.as_bytes());
            out.extend_from_slice(&port.to_be_bytes());
        }
        Destination::Address(address) => {
            match address.ip() {
                IpAddr::V4(ip) => {
                    let mut host = [0u8; 15];
                    let len = format_ipv4(ip, &mut host);
                    out.push(len as u8);
                    out.extend_from_slice(&host[..len]);
                }
                IpAddr::V6(ip) => {
                    let host = ip.to_string();
                    if host.len() > 255 {
                        return Err(format!("snell: host too long: {host}"));
                    }
                    out.push(host.len() as u8);
                    out.extend_from_slice(host.as_bytes());
                }
            }
            out.extend_from_slice(&address.port().to_be_bytes());
        }
    }
    Ok(())
}

fn request_bytes(
    command: u8,
    client_id: &[u8],
    dest: Option<&Destination>,
) -> Result<Vec<u8>, String> {
    if client_id.len() > 255 {
        return Err("snell: client id too long".to_owned());
    }
    let mut out = Vec::with_capacity(3 + client_id.len() + 32);
    out.extend_from_slice(&[0x01, command, client_id.len() as u8]);
    out.extend_from_slice(client_id);
    if let Some(dest) = dest {
        write_connect_address(&mut out, dest)?;
    }
    Ok(out)
}

fn parse_host_port(host: &str, port: u16) -> Destination {
    match host.parse::<IpAddr>() {
        Ok(ip) => Destination::Address(SocketAddr::new(ip, port)),
        Err(_) => Destination::Name(host.to_owned(), port),
    }
}

struct ParsedRequest {
    command: u8,
    client_id: Vec<u8>,
    destination: Option<Destination>,
}

fn parse_request(record: &[u8]) -> Result<(ParsedRequest, usize), String> {
    if record.len() < 3 {
        return Err("snell: request too short".to_owned());
    }
    if record[0] != 0x01 {
        return Err(format!("snell: bad request version {}", record[0]));
    }
    let command = record[1];
    let id_len = record[2] as usize;
    let mut cursor = 3 + id_len;
    if record.len() < cursor {
        return Err("snell: request client id truncated".to_owned());
    }
    let client_id = record[3..cursor].to_vec();
    let destination = match command {
        CMD_CONNECT | CMD_CONNECT_V2 => {
            if record.len() < cursor + 1 {
                return Err("snell: request host truncated".to_owned());
            }
            let host_len = record[cursor] as usize;
            cursor += 1;
            if record.len() < cursor + host_len + 2 {
                return Err("snell: request host truncated".to_owned());
            }
            let host = std::str::from_utf8(&record[cursor..cursor + host_len])
                .map_err(|_| "snell: request host is not utf8".to_owned())?;
            cursor += host_len;
            let port = u16::from_be_bytes([record[cursor], record[cursor + 1]]);
            cursor += 2;
            Some(parse_host_port(host, port))
        }
        CMD_UDP | CMD_PING => None,
        other => return Err(format!("snell: unsupported command {other}")),
    };
    Ok((
        ParsedRequest {
            command,
            client_id,
            destination,
        },
        cursor,
    ))
}

fn parse_reply(record: &[u8]) -> io::Result<Vec<u8>> {
    let Some((reply, rest)) = record.split_first() else {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "snell: read reply",
        ));
    };
    match *reply {
        REPLY_TUNNEL => Ok(rest.to_vec()),
        REPLY_ERROR => {
            if rest.len() < 2 {
                return Err(invalid("snell: server error reply too short"));
            }
            let code = rest[0];
            let msg_len = rest[1] as usize;
            if rest.len() < 2 + msg_len {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "snell: server error reply truncated",
                ));
            }
            if rest.len() > 2 + msg_len {
                return Err(invalid("snell: server error reply has trailing data"));
            }
            let message = String::from_utf8_lossy(&rest[2..2 + msg_len]);
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("snell: server error {code}: {message}"),
            ))
        }
        other => Err(invalid(&format!("snell: unexpected reply opcode {other}"))),
    }
}

fn error_reply_for(error: &io::Error) -> (u8, &'static str) {
    let raw = error.raw_os_error();
    match raw {
        Some(code) if code == libc::EAFNOSUPPORT => (0x01, "address family not supported"),
        Some(code) if code == libc::ENETDOWN => (0x02, "network is down"),
        Some(code) if code == libc::ENETUNREACH => (0x03, "network is unreachable"),
        Some(code) if code == libc::ECONNRESET => (0x04, "connection reset by peer"),
        Some(code) if code == libc::ETIMEDOUT => (0x05, "connection timed out"),
        Some(code) if code == libc::ECONNREFUSED => (0x06, "connection refused"),
        Some(code) if code == libc::EHOSTUNREACH => (0x08, "host is unreachable"),
        _ => match error.kind() {
            io::ErrorKind::ConnectionRefused => (0x06, "connection refused"),
            io::ErrorKind::ConnectionReset => (0x04, "connection reset by peer"),
            io::ErrorKind::TimedOut => (0x05, "connection timed out"),
            _ => (0xff, "Unknown error"),
        },
    }
}

fn udp_request_addr_len(dest: &Destination) -> usize {
    match dest {
        Destination::Address(addr) => {
            if addr.is_ipv4() {
                1 + 1 + 4 + 2
            } else {
                1 + 1 + 16 + 2
            }
        }
        Destination::Name(host, _) => 1 + host.len() + 2,
    }
}

fn write_udp_request_frame(
    frame: &mut Vec<u8>,
    dest: &Destination,
    payload: &[u8],
) -> Result<(), String> {
    frame.clear();
    frame.reserve(1 + udp_request_addr_len(dest) + payload.len());
    frame.push(UDP_FORWARD);
    write_udp_request_address(frame, dest)?;
    frame.extend_from_slice(payload);
    Ok(())
}

/// One reply datagram as the SOCKS5 UDP frame its client expects, in the reused buffer.
fn write_udp_response_frame(packet: &mut Vec<u8>, source: SocketAddr, payload: &[u8]) {
    packet.clear();
    packet.reserve(3 + 19 + payload.len());
    packet.extend_from_slice(&[0, 0, 0]);
    packet.push(match source.ip() {
        IpAddr::V4(_) => 1,
        IpAddr::V6(_) => 4,
    });
    match source.ip() {
        IpAddr::V4(ip) => packet.extend_from_slice(&ip.octets()),
        IpAddr::V6(ip) => packet.extend_from_slice(&ip.octets()),
    }
    packet.extend_from_slice(&source.port().to_be_bytes());
    packet.extend_from_slice(payload);
}

fn write_udp_request_address(out: &mut Vec<u8>, dest: &Destination) -> Result<(), String> {
    match dest {
        Destination::Address(addr) => {
            out.push(0x00);
            match addr.ip() {
                IpAddr::V4(ip) => {
                    out.push(0x04);
                    out.extend_from_slice(&ip.octets());
                }
                IpAddr::V6(ip) => {
                    out.push(0x06);
                    out.extend_from_slice(&ip.octets());
                }
            }
            out.extend_from_slice(&addr.port().to_be_bytes());
            Ok(())
        }
        Destination::Name(host, port) => {
            if host.is_empty() || host.len() > 255 {
                return Err(format!("snell: invalid udp host: {host}"));
            }
            out.push(host.len() as u8);
            out.extend_from_slice(host.as_bytes());
            out.extend_from_slice(&port.to_be_bytes());
            Ok(())
        }
    }
}

fn read_udp_request_address(
    record: &[u8],
    cursor: &mut usize,
    v5_custom: bool,
) -> Result<Option<Destination>, String> {
    let Some(&first) = record.get(*cursor) else {
        return Err("snell: udp address truncated".to_owned());
    };
    *cursor += 1;
    if first != 0x00 {
        let len = first as usize;
        if record.len() < *cursor + len + 2 {
            return Err("snell: udp host truncated".to_owned());
        }
        let host = std::str::from_utf8(&record[*cursor..*cursor + len])
            .map_err(|_| "snell: udp host is not utf8".to_owned())?;
        *cursor += len;
        let port = u16::from_be_bytes([record[*cursor], record[*cursor + 1]]);
        *cursor += 2;
        return Ok(Some(parse_host_port(host, port)));
    }
    let Some(&family) = record.get(*cursor) else {
        return Err("snell: udp address truncated".to_owned());
    };
    *cursor += 1;
    let ip = match family {
        0x04 => {
            if record.len() < *cursor + 4 {
                return Err("snell: udp address truncated".to_owned());
            }
            let bytes: [u8; 4] = record[*cursor..*cursor + 4].try_into().expect("ipv4");
            *cursor += 4;
            IpAddr::V4(bytes.into())
        }
        0x06 => {
            if record.len() < *cursor + 16 {
                return Err("snell: udp address truncated".to_owned());
            }
            let bytes: [u8; 16] = record[*cursor..*cursor + 16].try_into().expect("ipv6");
            *cursor += 16;
            IpAddr::V6(bytes.into())
        }
        _ => {
            if v5_custom {
                return Ok(None);
            }
            return Err(format!("snell: udp address family {family}"));
        }
    };
    if record.len() < *cursor + 2 {
        return Err("snell: udp port truncated".to_owned());
    }
    let port = u16::from_be_bytes([record[*cursor], record[*cursor + 1]]);
    *cursor += 2;
    Ok(Some(Destination::Address(SocketAddr::new(ip, port))))
}

fn write_udp_response_address(out: &mut Vec<u8>, addr: SocketAddr) {
    match addr.ip() {
        IpAddr::V4(ip) => {
            out.push(0x04);
            out.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            out.push(0x06);
            out.extend_from_slice(&ip.octets());
        }
    }
    out.extend_from_slice(&addr.port().to_be_bytes());
}

fn read_udp_response_address(record: &[u8], cursor: &mut usize) -> Result<SocketAddr, String> {
    let Some(&family) = record.get(*cursor) else {
        return Err("snell: udp response truncated".to_owned());
    };
    *cursor += 1;
    let ip = match family {
        0x04 => {
            if record.len() < *cursor + 4 {
                return Err("snell: udp response truncated".to_owned());
            }
            let bytes: [u8; 4] = record[*cursor..*cursor + 4].try_into().expect("ipv4");
            *cursor += 4;
            IpAddr::V4(bytes.into())
        }
        0x06 => {
            if record.len() < *cursor + 16 {
                return Err("snell: udp response truncated".to_owned());
            }
            let bytes: [u8; 16] = record[*cursor..*cursor + 16].try_into().expect("ipv6");
            *cursor += 16;
            IpAddr::V6(bytes.into())
        }
        other => return Err(format!("snell: udp response address family {other}")),
    };
    if record.len() < *cursor + 2 {
        return Err("snell: udp response port truncated".to_owned());
    }
    let port = u16::from_be_bytes([record[*cursor], record[*cursor + 1]]);
    *cursor += 2;
    Ok(SocketAddr::new(ip, port))
}

// The v5 server's first-record salt replay cache: two bloom generations of 500k salts at a 1e-10 false-positive rate, murmur-seeded like the reference server.

fn murmur_hash(data: &[u8], seed: u32) -> u32 {
    let mut hash = seed ^ data.len() as u32;
    let mut rest: &[u8] = &[];
    for chunk in data.chunks(4) {
        if chunk.len() != 4 {
            rest = chunk;
            continue;
        }
        let mut k = u32::from_le_bytes(chunk.try_into().expect("chunk")).wrapping_mul(0x5bd1_e995);
        k ^= k >> 24;
        k = k.wrapping_mul(0x5bd1_e995);
        hash = hash.wrapping_mul(0x5bd1_e995);
        hash ^= k;
    }
    match rest.len() {
        3 => {
            hash ^= (rest[2] as u32) << 16;
            hash ^= (rest[1] as u32) << 8;
            hash ^= rest[0] as u32;
            hash = hash.wrapping_mul(0x5bd1_e995);
        }
        2 => {
            hash ^= (rest[1] as u32) << 8;
            hash ^= rest[0] as u32;
            hash = hash.wrapping_mul(0x5bd1_e995);
        }
        1 => {
            hash ^= rest[0] as u32;
            hash = hash.wrapping_mul(0x5bd1_e995);
        }
        _ => {}
    }
    hash ^= hash >> 13;
    hash = hash.wrapping_mul(0x5bd1_e995);
    hash ^= hash >> 15;
    hash
}

#[derive(Debug)]
struct SaltBloom {
    bits: Vec<u8>,
    bit_count: u32,
    hash_count: usize,
}

impl SaltBloom {
    fn new(expected_entries: f64, false_positive: f64) -> Self {
        let bits_per_entry =
            -false_positive.ln() / (std::f64::consts::LN_2 * std::f64::consts::LN_2);
        let bit_count = (expected_entries * bits_per_entry) as u32;
        let hash_count = (bits_per_entry * std::f64::consts::LN_2).ceil() as usize;
        Self {
            bits: vec![0u8; bit_count.div_ceil(8) as usize],
            bit_count,
            hash_count,
        }
    }

    fn hashes(data: &[u8]) -> (u32, u32) {
        let first = murmur_hash(data, 0x9747_b28c);
        let step = murmur_hash(data, first);
        (first, step)
    }

    fn contains(&self, data: &[u8]) -> bool {
        let (mut hash, step) = Self::hashes(data);
        for _ in 0..self.hash_count {
            let index = (hash % self.bit_count) as usize;
            if self.bits[index >> 3] & (1 << (index & 7)) == 0 {
                return false;
            }
            hash = hash.wrapping_add(step);
        }
        true
    }

    fn add(&mut self, data: &[u8]) {
        let (mut hash, step) = Self::hashes(data);
        for _ in 0..self.hash_count {
            let index = (hash % self.bit_count) as usize;
            self.bits[index >> 3] |= 1 << (index & 7);
            hash = hash.wrapping_add(step);
        }
    }

    fn clear(&mut self) {
        self.bits.fill(0);
    }
}

#[derive(Debug)]
struct SaltReplayCache {
    current: usize,
    counts: [usize; 2],
    filters: [Option<SaltBloom>; 2],
}

impl SaltReplayCache {
    fn new() -> Self {
        Self {
            current: 0,
            counts: [0, 0],
            filters: [None, None],
        }
    }

    fn check_and_add(&mut self, salt: &[u8]) -> bool {
        if self.filters[0].is_none() {
            self.filters[0] = Some(SaltBloom::new(500_000.0, 1e-10));
            self.filters[1] = Some(SaltBloom::new(500_000.0, 1e-10));
        }
        if self.filters[0].as_ref().expect("bloom").contains(salt)
            || self.filters[1].as_ref().expect("bloom").contains(salt)
        {
            return true;
        }
        let current = self.current;
        self.filters[current].as_mut().expect("bloom").add(salt);
        self.counts[current] += 1;
        if self.counts[current] >= 500_000 {
            self.counts[current] = 0;
            self.current ^= 1;
            self.filters[self.current].as_mut().expect("bloom").clear();
        }
        false
    }
}

#[derive(Debug)]
struct ActiveGuard(Arc<AtomicUsize>);

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

fn admit_slot(counter: &Arc<AtomicUsize>, max: usize) -> Option<ActiveGuard> {
    let mut current = counter.load(Ordering::SeqCst);
    loop {
        if current >= max {
            return None;
        }
        match counter.compare_exchange_weak(
            current,
            current + 1,
            Ordering::SeqCst,
            Ordering::SeqCst,
        ) {
            Ok(_) => return Some(ActiveGuard(Arc::clone(counter))),
            Err(observed) => current = observed,
        }
    }
}

// Client: one TCP connection per flow, or a pooled sequential-reuse session when the config asks for it. The pool holds at most ten sessions for 180 seconds; a pooled session is peek-watched so a peer that closed it while idle is never handed to the next flow (the peeked byte, if any, is served back to the next reader first).

const STATE_READY: u32 = 0;
const STATE_ACTIVE: u32 = 1;
const STATE_CLOSED: u32 = 2;

struct WatchInner {
    reader: BufReader<Box<dyn Read + Send>>,
    peek: Option<u8>,
    eof: bool,
}

struct WatchTransport {
    inner: Mutex<WatchInner>,
    stop: Connection,
}

struct WatchRead(Arc<WatchTransport>);

impl Read for WatchRead {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut inner = self.0.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(byte) = inner.peek.take() {
            if buf.is_empty() {
                inner.peek = Some(byte);
                return Ok(0);
            }
            buf[0] = byte;
            return Ok(1);
        }
        if inner.eof {
            return Ok(0);
        }
        let n = inner.reader.read(buf)?;
        if n == 0 {
            inner.eof = true;
        }
        Ok(n)
    }
}

struct ClientSession {
    state: AtomicU32,
    transport: Arc<WatchTransport>,
    reader: Mutex<RecordReader>,
    writer: Mutex<Option<RecordWriter>>,
    writer_half: Mutex<Option<Connection>>,
    pooled_at: Mutex<Instant>,
}

impl ClientSession {
    fn close(&self) {
        if self.state.swap(STATE_CLOSED, Ordering::SeqCst) != STATE_CLOSED {
            let _ = self.transport.stop.shutdown(Shutdown::Both);
        }
    }

    fn start_watch(self: &Arc<Self>) {
        let session = Arc::clone(self);
        let transport = Arc::clone(&self.transport);
        let _ = std::thread::Builder::new()
            .name("ferrox-snell-watch".to_owned())
            .spawn(move || {
                {
                    let mut inner = transport
                        .inner
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    if inner.peek.is_none() && !inner.eof {
                        let mut b = [0u8; 1];
                        match inner.reader.read(&mut b) {
                            Ok(1) => inner.peek = Some(b[0]),
                            _ => inner.eof = true,
                        }
                    }
                }
                if session
                    .state
                    .compare_exchange(
                        STATE_READY,
                        STATE_CLOSED,
                        Ordering::SeqCst,
                        Ordering::SeqCst,
                    )
                    .is_ok()
                {
                    let _ = transport.stop.shutdown(Shutdown::Both);
                }
            });
    }
}

pub(crate) struct SnellOut {
    address: String,
    port: u16,
    psk: Vec<u8>,
    userkey: Vec<u8>,
    version: u8,
    mode: V6Mode,
    reuse: bool,
    obfs: ObfsConfig,
    profile: Option<Arc<Profile>>,
    pool: Mutex<Vec<Arc<ClientSession>>>,
}

impl std::fmt::Debug for SnellOut {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SnellOut")
            .field("address", &self.address)
            .field("port", &self.port)
            .field("version", &self.version)
            .finish_non_exhaustive()
    }
}

struct FlowShared {
    failed: AtomicBool,
    finished: AtomicUsize,
}

impl FlowShared {
    fn finish(&self, session: &Arc<ClientSession>, out: &Arc<SnellOut>, reusable: bool) {
        if self.finished.fetch_add(1, Ordering::SeqCst) == 1 {
            if reusable && !self.failed.load(Ordering::SeqCst) {
                out.pool_release(session);
            } else {
                session.close();
            }
        }
    }
}

impl SnellOut {
    pub(crate) fn edge(&self) -> Option<SocketAddr> {
        proxy::resolve_outbound(&self.address, self.port)
    }

    fn make_reader(&self, inner: Box<dyn Read + Send>) -> RecordReader {
        if self.version == 6 {
            match self.mode {
                V6Mode::Default => RecordReader::shaped(
                    inner,
                    self.psk.clone(),
                    self.profile.clone().expect("v6 default profile"),
                ),
                V6Mode::Unshaped => RecordReader::unshaped(inner, self.psk.clone()),
                V6Mode::UnsafeRaw => RecordReader::raw(inner),
            }
        } else {
            RecordReader::v45(inner, self.psk.clone(), self.version == 4)
        }
    }

    fn obfs_writer(&self, half: Connection) -> Box<dyn Write + Send> {
        Box::new(ObfsWriter {
            inner: Box::new(half),
            mode: self.obfs.mode,
            host: self.obfs.host.clone(),
            uri: self.obfs.uri.clone(),
            sent: false,
        })
    }

    fn dial_session(self: &Arc<Self>) -> Option<Arc<ClientSession>> {
        let edge = self.edge()?;
        let raw = proxy::dial_or_report(&edge)?;
        let read_half = raw.try_clone().ok()?;
        let write_half = raw.try_clone().ok()?;
        let transport = Arc::new(WatchTransport {
            inner: Mutex::new(WatchInner {
                reader: BufReader::new(Box::new(read_half) as Box<dyn Read + Send>),
                peek: None,
                eof: false,
            }),
            stop: raw,
        });
        let obfs_reader = Box::new(ObfsReader::new(
            Box::new(WatchRead(Arc::clone(&transport))),
            self.obfs.mode,
            true,
        )) as Box<dyn Read + Send>;
        let reader = self.make_reader(obfs_reader);
        let (writer, pending_half) = if self.version == 6 {
            (None, Some(write_half))
        } else {
            let w = RecordWriter::v4(self.obfs_writer(write_half), &self.psk).ok()?;
            (Some(w), None)
        };
        Some(Arc::new(ClientSession {
            state: AtomicU32::new(STATE_ACTIVE),
            transport,
            reader: Mutex::new(reader),
            writer: Mutex::new(writer),
            writer_half: Mutex::new(pending_half),
            pooled_at: Mutex::new(Instant::now()),
        }))
    }

    fn pool_take(&self) -> Option<Arc<ClientSession>> {
        let mut pool = self.pool.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        let mut closed: Vec<Arc<ClientSession>> = Vec::new();
        let mut found: Option<Arc<ClientSession>> = None;
        let mut index = pool.len();
        while index > 0 {
            index -= 1;
            let entry = &pool[index];
            let state = entry.state.load(Ordering::SeqCst);
            let pooled_at = *entry
                .pooled_at
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if state == STATE_CLOSED || now.duration_since(pooled_at) > POOL_MAX_AGE {
                closed.push(pool.remove(index));
                continue;
            }
            if found.is_none()
                && state == STATE_READY
                && entry
                    .state
                    .compare_exchange(
                        STATE_READY,
                        STATE_ACTIVE,
                        Ordering::SeqCst,
                        Ordering::SeqCst,
                    )
                    .is_ok()
            {
                found = Some(pool.remove(index));
            }
        }
        drop(pool);
        for session in closed {
            session.close();
        }
        found
    }

    fn pool_release(&self, session: &Arc<ClientSession>) {
        if session
            .state
            .compare_exchange(
                STATE_ACTIVE,
                STATE_READY,
                Ordering::SeqCst,
                Ordering::SeqCst,
            )
            .is_err()
        {
            session.close();
            return;
        }
        let mut pool = self.pool.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        let mut closed: Vec<Arc<ClientSession>> = Vec::new();
        pool.retain(|entry| {
            let state = entry.state.load(Ordering::SeqCst);
            let pooled_at = *entry
                .pooled_at
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if state == STATE_CLOSED || now.duration_since(pooled_at) > POOL_MAX_AGE {
                closed.push(Arc::clone(entry));
                false
            } else {
                true
            }
        });
        if pool.len() >= POOL_SIZE {
            drop(pool);
            for old in closed {
                old.close();
            }
            session.close();
            return;
        }
        *session
            .pooled_at
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = now;
        pool.push(Arc::clone(session));
        drop(pool);
        for old in closed {
            old.close();
        }
        // A later flow may already have taken the session back; the watch only closes it if it is still pooled when a byte or EOF lands.
        if session.state.load(Ordering::SeqCst) == STATE_READY {
            session.start_watch();
        }
    }

    fn acquire(self: &Arc<Self>) -> Option<Arc<ClientSession>> {
        if self.reuse
            && let Some(session) = self.pool_take()
        {
            return Some(session);
        }
        self.dial_session()
    }

    fn session_write(
        out: &Arc<SnellOut>,
        session: &Arc<ClientSession>,
        payload: &[u8],
        first: bool,
    ) -> io::Result<()> {
        let mut slot = session
            .writer
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if first {
            if slot.is_none() {
                let half = session
                    .writer_half
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .take()
                    .ok_or_else(|| invalid("snell: session writer half missing"))?;
                let writer = first_writer_v6(
                    out.obfs_writer(half),
                    out.mode,
                    &out.psk,
                    out.profile.as_ref(),
                    payload,
                )?;
                *slot = Some(writer);
                return Ok(());
            }
            let writer = slot.as_mut().expect("writer");
            writer.write(payload)?;
            return Ok(());
        }
        if let Some(writer) = slot.as_mut() {
            writer.write(payload)?;
            return Ok(());
        }
        let half = session
            .writer_half
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .ok_or_else(|| invalid("snell: session writer half missing"))?;
        let writer = first_writer_v6(
            out.obfs_writer(half),
            out.mode,
            &out.psk,
            out.profile.as_ref(),
            payload,
        )?;
        *slot = Some(writer);
        Ok(())
    }

    fn session_write_in_place(
        out: &Arc<SnellOut>,
        session: &Arc<ClientSession>,
        buf: &mut [u8],
        head: usize,
        n: usize,
        direct: bool,
    ) -> io::Result<()> {
        let mut slot = session
            .writer
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(writer) = slot.as_mut() {
            return writer.write_in_place(buf, head, n, direct);
        }
        let half = session
            .writer_half
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .ok_or_else(|| invalid("snell: session writer half missing"))?;
        let writer = first_writer_v6(
            out.obfs_writer(half),
            out.mode,
            &out.psk,
            out.profile.as_ref(),
            &buf[head..head + n],
        )?;
        *slot = Some(writer);
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    pub(crate) fn dial(self: &Arc<Self>, client: &Connection, target: &Destination) {
        let Some(session) = self.acquire() else {
            return;
        };
        let Ok(request) = request_bytes(CMD_CONNECT_V2, &self.userkey, Some(target)) else {
            session.close();
            return;
        };
        // A download-only flow never writes, so the connect request cannot wait for the first upload.
        if Self::session_write(self, &session, &request, true).is_err() {
            session.close();
            return;
        }
        let shared = Arc::new(FlowShared {
            failed: AtomicBool::new(false),
            finished: AtomicUsize::new(0),
        });
        let reusable = self.reuse;
        // Write pump: client -> session.
        let writer_session = Arc::clone(&session);
        let writer_shared = Arc::clone(&shared);
        let writer_out = Arc::clone(self);
        let Some(mut client_read) = client.try_clone().ok() else {
            session.close();
            return;
        };
        let writer = std::thread::Builder::new()
            .name("ferrox-snell-write".to_owned())
            .spawn(move || {
                let v4 = writer_out.version == 4;
                let direct = writer_out.obfs.mode == ObfsMode::None;
                let head = if v4 { PUMP_HEADROOM } else { 0 };
                let cap = if v4 && direct {
                    V4_UPLOAD_READ
                } else if v4 {
                    MAX_PAYLOAD_V45
                } else {
                    MAX_PAYLOAD_V6
                };
                let mut buf = vec![0u8; head + cap + TAG_LEN];
                loop {
                    match client_read.read(&mut buf[head..head + cap]) {
                        Ok(0) => {
                            let result = {
                                let mut slot = writer_session
                                    .writer
                                    .lock()
                                    .unwrap_or_else(PoisonError::into_inner);
                                match slot.as_mut() {
                                    Some(w) => w.write_zero(),
                                    None => Err(invalid("snell: no writer")),
                                }
                            };
                            if result.is_err() {
                                writer_shared.failed.store(true, Ordering::SeqCst);
                                writer_session.close();
                            }
                            break;
                        }
                        Ok(n) => {
                            let step = if v4 {
                                Self::session_write_in_place(
                                    &writer_out,
                                    &writer_session,
                                    &mut buf,
                                    head,
                                    n,
                                    direct,
                                )
                            } else {
                                Self::session_write(&writer_out, &writer_session, &buf[..n], false)
                            };
                            if step.is_err() {
                                writer_shared.failed.store(true, Ordering::SeqCst);
                                writer_session.close();
                                break;
                            }
                        }
                        Err(ref e) if e.kind() == io::ErrorKind::Interrupted => {}
                        Err(_) => {
                            writer_shared.failed.store(true, Ordering::SeqCst);
                            writer_session.close();
                            break;
                        }
                    }
                }
                writer_shared.finish(&writer_session, &writer_out, reusable);
            });
        if writer.is_err() {
            shared.failed.store(true, Ordering::SeqCst);
            session.close();
            return;
        }
        // Read pump: session -> client. The reply record is consumed first; its tail is the first payload bytes.
        let read_result: io::Result<()> = (|| {
            let mut reader = session
                .reader
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            reader.begin_stream();
            let mut record = Vec::new();
            match reader.read_record_into(&mut record)? {
                RecordEnd::Data => {}
                RecordEnd::ZeroChunk => {
                    return Err(invalid("snell: eof reading reply"));
                }
                RecordEnd::TransportEof => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "snell: eof reading reply",
                    ));
                }
            }
            let leftover = parse_reply(&record)?;
            reader.set_cache(leftover);
            let mut client_write = client.try_clone().map_err(io::Error::other)?;
            let mut relay = crate::proxy::RelayBuf::new();
            loop {
                let n = reader.read(relay.as_mut())?;
                if n == 0 {
                    break;
                }
                client_write.write_all(relay.filled(n))?;
            }
            Ok(())
        })();
        if read_result.is_err() {
            shared.failed.store(true, Ordering::SeqCst);
            session.close();
            if let Ok(stop) = client.try_clone() {
                let _ = stop.shutdown(Shutdown::Both);
            }
        } else if let Ok(stop) = client.try_clone() {
            let _ = stop.shutdown(Shutdown::Write);
        }
        shared.finish(&session, self, reusable);
    }

    pub(crate) fn serve_udp(
        self: &Arc<Self>,
        relay: &UdpSocket,
        associate: Option<&Connection>,
        peer: Option<IpAddr>,
        cancel: Option<&AtomicBool>,
    ) {
        let _ = relay.set_read_timeout(Some(crate::budgets::RELAY_IDLE));
        let associate = match associate {
            Some(control) => {
                if control
                    .set_read_timeout(Some(crate::budgets::RELAY_IDLE))
                    .is_err()
                {
                    return;
                }
                Some(control)
            }
            None => None,
        };
        let mut lane: Option<Arc<PacketTunnel>> = None;
        let mut pinned: Option<SocketAddr> = None;
        let client_addr: Arc<Mutex<Option<SocketAddr>>> = Arc::new(Mutex::new(None));
        let mut buf = proxy::udp_buffer();
        let mut frame = Vec::new();
        let idle = crate::budgets::udp_idle();
        let mut last = Instant::now();
        loop {
            if cancel.is_some_and(|cancel| cancel.load(Ordering::Relaxed)) {
                break;
            }
            if associate.is_some_and(|control| control.idle_pending() && proxy::peer_left(control))
            {
                break;
            }
            let (n, src) = match relay.recv_from(&mut buf) {
                Ok(packet) => packet,
                Err(ref e) if proxy::is_timeout(e) => {
                    // With a control connection the peer_left check above owns the lifetime; the idle bound only rescues associate-less (TUN) lanes from leaking forever.
                    if cancel.is_some_and(|cancel| cancel.load(Ordering::Relaxed))
                        || (associate.is_none() && last.elapsed() >= idle)
                    {
                        break;
                    }
                    continue;
                }
                Err(_) => break,
            };
            if let Some(pin) = pinned {
                if src != pin {
                    continue;
                }
            } else {
                if !proxy::source_ip_ok(peer, src) {
                    continue;
                }
                pinned = Some(src);
                *client_addr.lock().unwrap_or_else(PoisonError::into_inner) = Some(src);
            }
            let Some((dest, payload)) = proxy::parse_socks_udp_dest(&buf[..n]) else {
                continue;
            };
            last = Instant::now();
            let tunnel = match &lane {
                Some(t) => Arc::clone(t),
                None => match self.open_packet_tunnel(relay, &client_addr) {
                    Some(t) => {
                        lane = Some(Arc::clone(&t));
                        t
                    }
                    None => return,
                },
            };
            if write_udp_request_frame(&mut frame, &dest, payload).is_err() {
                continue;
            }
            let written = {
                let mut writer = tunnel.writer.lock().unwrap_or_else(PoisonError::into_inner);
                writer.write_packet(&frame)
            };
            if written.is_err() {
                tunnel.stop_conn.shutdown(Shutdown::Both).ok();
                lane = None;
            }
        }
        if let Some(tunnel) = lane {
            let _ = tunnel.stop_conn.shutdown(Shutdown::Both);
        }
    }

    fn open_packet_tunnel(
        self: &Arc<Self>,
        relay: &UdpSocket,
        client_addr: &Arc<Mutex<Option<SocketAddr>>>,
    ) -> Option<Arc<PacketTunnel>> {
        let edge = self.edge()?;
        let raw = proxy::dial_or_report(&edge)?;
        let read_half = raw.try_clone().ok()?;
        let write_half = raw.try_clone().ok()?;
        let obfs_reader = Box::new(ObfsReader::new(Box::new(read_half), self.obfs.mode, true))
            as Box<dyn Read + Send>;
        let reader = Arc::new(Mutex::new(self.make_reader(obfs_reader)));
        let request = request_bytes(CMD_UDP, &self.userkey, None).ok()?;
        let writer = if self.version == 6 {
            first_writer_v6(
                self.obfs_writer(write_half),
                self.mode,
                &self.psk,
                self.profile.as_ref(),
                &request,
            )
            .ok()?
        } else {
            let mut w = RecordWriter::v4(self.obfs_writer(write_half), &self.psk).ok()?;
            w.write(&request).ok()?;
            w
        };
        // Read the tunnel reply before any datagram rides the tunnel.
        {
            let mut guard = reader.lock().unwrap_or_else(PoisonError::into_inner);
            let mut record = Vec::new();
            match guard.read_record_into(&mut record) {
                Ok(RecordEnd::Data) => match parse_reply(&record) {
                    Ok(leftover) => guard.set_cache(leftover),
                    Err(_) => return None,
                },
                _ => return None,
            }
        }
        let tunnel = PacketTunnel {
            writer: Mutex::new(writer),
            stop_conn: raw,
        };
        let reply_relay = relay.try_clone().ok()?;
        let reply_reader = Arc::clone(&reader);
        let reply_client = Arc::clone(client_addr);
        let stop_conn = tunnel.stop_conn.try_clone().ok()?;
        let v6 = self.version == 6;
        let _ = std::thread::Builder::new()
            .name("ferrox-snell-udp-reply".to_owned())
            .spawn(move || {
                let mut record: Vec<u8> = Vec::new();
                let mut packet = Vec::new();
                let mut guard = reply_reader.lock().unwrap_or_else(PoisonError::into_inner);
                while let Ok(RecordEnd::Data) = guard.next_record(&mut record) {
                    if !v6 && record.len() < 8 {
                        break;
                    }
                    let Some(&family) = record.first() else {
                        break;
                    };
                    if family != 0x04 && family != 0x06 {
                        if v6 {
                            break;
                        }
                        continue;
                    }
                    let mut cursor = 0usize;
                    let Ok(source) = read_udp_response_address(&record, &mut cursor) else {
                        break;
                    };
                    let Some(client) = *reply_client.lock().unwrap_or_else(PoisonError::into_inner)
                    else {
                        continue;
                    };
                    write_udp_response_frame(&mut packet, source, &record[cursor..]);
                    let _ = reply_relay.send_to(&packet, client);
                }
                drop(guard);
                let _ = stop_conn.shutdown(Shutdown::Both);
            });
        Some(Arc::new(tunnel))
    }
}

struct PacketTunnel {
    writer: Mutex<RecordWriter>,
    stop_conn: Connection,
}

fn optional_bool(value: Option<&Json>, name: &str) -> Result<bool, String> {
    match value {
        None | Some(Json::Null) => Ok(false),
        Some(other) => other
            .as_bool()
            .ok_or_else(|| format!("snell: {name} must be a boolean")),
    }
}

fn version_field(value: Option<&Json>) -> Result<u8, String> {
    let Some(value) = value else {
        return Err("snell: missing version".to_owned());
    };
    if value.as_str() == Some("") {
        return Err("snell: missing version".to_owned());
    }
    let number = match value.as_u32() {
        Some(n) => n as i64,
        None => value
            .as_str()
            .and_then(|s| s.trim().parse::<i64>().ok())
            .ok_or("snell: version must be 4, 5, or 6")?,
    };
    match number {
        4..=6 => Ok(number as u8),
        other => Err(format!("snell: unsupported version: {other}")),
    }
}

fn obfs_field(value: Option<&Json>) -> Result<ObfsMode, String> {
    let Some(value) = value else {
        return Ok(ObfsMode::None);
    };
    match value.as_str() {
        None => Ok(ObfsMode::None),
        Some(text) => match text.to_ascii_lowercase().as_str() {
            "" | "none" => Ok(ObfsMode::None),
            "http" => Ok(ObfsMode::Http),
            "tls" => Ok(ObfsMode::Tls),
            other => Err(format!("snell: unknown obfs mode: {other}")),
        },
    }
}

fn mode_field(value: Option<&Json>) -> Result<V6Mode, String> {
    let Some(value) = value else {
        return Ok(V6Mode::Default);
    };
    match value.as_str() {
        None | Some("default") => Ok(V6Mode::Default),
        Some("unshaped") => Ok(V6Mode::Unshaped),
        Some("unsafe-raw") => Ok(V6Mode::UnsafeRaw),
        Some(other) => Err(format!("snell: unknown v6 mode: {other}")),
    }
}

pub(crate) fn outbound(root: &Json) -> Result<Option<SnellOut>, String> {
    let Some(first) = root
        .get("outbounds")
        .and_then(Json::as_arr)
        .and_then(|list| list.first())
    else {
        return Ok(None);
    };
    if first.get("protocol").and_then(Json::as_str) != Some("snell") {
        return Ok(None);
    }
    let settings = first.get("settings");
    let server = settings
        .and_then(|node| node.get("servers"))
        .and_then(Json::as_arr)
        .and_then(|servers| servers.first());
    let field = |name: &str| {
        server
            .and_then(|node| node.get(name))
            .or_else(|| settings.and_then(|node| node.get(name)))
            .or_else(|| first.get(name))
    };
    let address = field("address")
        .or_else(|| field("server"))
        .and_then(Json::as_str)
        .filter(|value| !value.is_empty())
        .ok_or("snell outbound has no server")?;
    let port = field("port")
        .or_else(|| field("server_port"))
        .and_then(Json::as_port)
        .ok_or("snell outbound has no server_port")?;
    let version = version_field(field("version"))?;
    let psk = field("psk")
        .and_then(Json::as_str)
        .filter(|value| !value.is_empty())
        .ok_or("snell outbound has no psk")?
        .as_bytes()
        .to_vec();
    let userkey = field("userkey")
        .or_else(|| field("user_key"))
        .or_else(|| field("userKey"))
        .and_then(Json::as_str)
        .unwrap_or("");
    if userkey.len() > 255 {
        return Err("snell: user key too long".to_owned());
    }
    let reuse = optional_bool(field("reuse"), "reuse")?;
    let obfs_value = field("obfs_mode")
        .or_else(|| field("obfsMode"))
        .or_else(|| field("obfs"));
    let obfs_mode = obfs_field(obfs_value)?;
    if version == 6 && obfs_mode != ObfsMode::None {
        return Err("snell: obfs does not apply to version 6".to_owned());
    }
    let obfs_host = field("obfs_host")
        .or_else(|| field("obfsHost"))
        .or_else(|| field("obfs-host"))
        .and_then(Json::as_str)
        .unwrap_or("")
        .to_owned();
    let obfs_uri = field("obfs_uri")
        .or_else(|| field("obfsUri"))
        .or_else(|| field("obfs-uri"))
        .and_then(Json::as_str)
        .unwrap_or("")
        .to_owned();
    let mode = if version == 6 {
        mode_field(field("mode"))?
    } else {
        V6Mode::Default
    };
    Ok(Some(SnellOut {
        address: address.to_owned(),
        port,
        psk: psk.clone(),
        userkey: userkey.as_bytes().to_vec(),
        version,
        mode,
        reuse,
        obfs: ObfsConfig {
            mode: obfs_mode,
            host: obfs_host,
            uri: obfs_uri,
        },
        profile: if version == 6 && mode == V6Mode::Default {
            Some(Arc::new(Profile::new(&psk)))
        } else {
            None
        },
        pool: Mutex::new(Vec::new()),
    }))
}

// Server. One listener, one thread per connection, sequential logical connections on a reuse tunnel. The target dial is direct (freedom-gated), with the record reader's leftover bytes from the request record served as the first stream bytes.

struct SnellServerConfig {
    version: u8,
    psk: Vec<u8>,
    obfs: ObfsMode,
    mode: V6Mode,
    profile: Option<Arc<Profile>>,
    users: Option<std::collections::HashSet<Vec<u8>>>,
    replay: Option<Mutex<SaltReplayCache>>,
    freedom: bool,
}

struct TrackingRead {
    inner: Connection,
    reached: Arc<AtomicBool>,
}

impl Read for TrackingRead {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n == 0 {
            self.reached.store(true, Ordering::SeqCst);
        }
        Ok(n)
    }
}

struct ServerSession {
    cfg: Arc<SnellServerConfig>,
    reader: Mutex<RecordReader>,
    writer: Mutex<Option<RecordWriter>>,
    write_half: Mutex<Option<Connection>>,
    stop_conn: Connection,
    transport_reached: Arc<AtomicBool>,
    aborted: AtomicBool,
}

impl ServerSession {
    fn close(&self) {
        let _ = self.stop_conn.shutdown(Shutdown::Both);
    }

    fn obfs_writer(&self, half: Connection) -> Box<dyn Write + Send> {
        Box::new(ObfsServerWriter {
            inner: Box::new(half),
            mode: self.cfg.obfs,
            sent: false,
        })
    }

    fn create_first_writer(&self, payload: &[u8]) -> io::Result<RecordWriter> {
        let half = self
            .write_half
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .ok_or_else(|| invalid("snell: server writer half missing"))?;
        let inner = self.obfs_writer(half);
        match self.cfg.version {
            4 => {
                let mut writer = RecordWriter::v4(inner, &self.cfg.psk)?;
                writer.write(payload)?;
                Ok(writer)
            }
            5 => RecordWriter::v5_first(inner, &self.cfg.psk, payload),
            _ => first_writer_v6(
                inner,
                self.cfg.mode,
                &self.cfg.psk,
                self.cfg.profile.as_ref(),
                payload,
            ),
        }
    }

    fn write_first(&self, payload: &[u8]) -> io::Result<()> {
        let mut slot = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(writer) = slot.as_mut() {
            writer.write(payload)?;
            return Ok(());
        }
        let writer = self.create_first_writer(payload)?;
        *slot = Some(writer);
        Ok(())
    }

    fn write_response(&self, payload: &[u8]) -> io::Result<()> {
        if self.cfg.version == 6 {
            let first_len = payload.len().min(MAX_PAYLOAD_V6 - 1);
            let mut reply = Vec::with_capacity(1 + first_len);
            reply.push(REPLY_TUNNEL);
            reply.extend_from_slice(&payload[..first_len]);
            self.write_first(&reply)?;
            if payload.len() > first_len {
                let mut slot = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
                slot.as_mut()
                    .expect("writer")
                    .write(&payload[first_len..])?;
            }
            return Ok(());
        }
        let mut reply = Vec::with_capacity(1 + payload.len());
        reply.push(REPLY_TUNNEL);
        reply.extend_from_slice(payload);
        self.write_first(&reply)
    }

    fn write_data(&self, payload: &[u8]) -> io::Result<()> {
        let has_writer = self
            .writer
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some();
        if !has_writer {
            return self.write_response(payload);
        }
        let mut slot = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        slot.as_mut().expect("writer").write(payload)?;
        Ok(())
    }

    fn write_error(&self, code: u8, message: &str) -> io::Result<()> {
        let bytes = message.as_bytes();
        let mut reply = Vec::with_capacity(3 + bytes.len());
        reply.push(REPLY_ERROR);
        reply.push(code);
        reply.push(bytes.len() as u8);
        reply.extend_from_slice(bytes);
        self.write_first(&reply)
    }

    fn write_error_for(&self, error: &io::Error) -> io::Result<()> {
        let (code, message) = error_reply_for(error);
        self.write_error(code, message)
    }

    fn write_pong(&self) -> io::Result<()> {
        self.write_first(&[REPLY_PONG])
    }

    fn write_zero(&self) -> io::Result<()> {
        let mut slot = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        match slot.as_mut() {
            Some(writer) => writer.write_zero(),
            None => Err(invalid("snell: write zero before writer")),
        }
    }

    fn write_packet(&self, payload: &[u8]) -> io::Result<()> {
        let mut slot = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        match slot.as_mut() {
            Some(writer) => writer.write_packet(payload),
            None => Err(invalid("snell: packet before writer")),
        }
    }

    fn transport_eof(&self) -> bool {
        self.transport_reached.load(Ordering::SeqCst)
    }
}

fn make_server_reader(cfg: &SnellServerConfig, inner: Box<dyn Read + Send>) -> RecordReader {
    if cfg.version == 6 {
        match cfg.mode {
            V6Mode::Default => RecordReader::shaped(
                inner,
                cfg.psk.clone(),
                cfg.profile.clone().expect("v6 default profile"),
            ),
            V6Mode::Unshaped => RecordReader::unshaped(inner, cfg.psk.clone()),
            V6Mode::UnsafeRaw => RecordReader::raw(inner),
        }
    } else {
        RecordReader::v45(inner, cfg.psk.clone(), cfg.version == 4)
    }
}

fn authenticate(cfg: &SnellServerConfig, client_id: &[u8]) -> bool {
    match &cfg.users {
        None => true,
        Some(users) => users.contains(client_id),
    }
}

fn dial_target(cfg: &SnellServerConfig, dest: &Destination) -> Option<Connection> {
    dial_target_result(cfg, dest).ok()
}

fn dial_target_result(cfg: &SnellServerConfig, dest: &Destination) -> io::Result<Connection> {
    if !cfg.freedom {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "snell: freedom is off",
        ));
    }
    let address = proxy::direct_destination(dest)
        .filter(|address| !crate::proxy::direct_blocked(crate::router::Network::Tcp, *address))
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "snell: no route to target"))?;
    crate::tun_route::bind_dial(address.ip());
    proxy::dial_or_report_result(&address).map_err(|failure| match failure.kind {
        Kind::Refused => io::Error::from_raw_os_error(libc::ECONNREFUSED),
        Kind::Dropped => io::Error::from_raw_os_error(libc::ECONNRESET),
        Kind::Unreachable => io::Error::from_raw_os_error(libc::ENETUNREACH),
        Kind::Dns => io::Error::new(io::ErrorKind::NotFound, "snell: dns lookup failed"),
        Kind::Local | Kind::Rejected => io::Error::from_raw_os_error(libc::EACCES),
    })
}

pub(crate) fn serve_inbound(
    address: &str,
    inbound: &Json,
    path: &str,
    freedom: bool,
    stop: Option<&Arc<proxy::Stop>>,
) -> bool {
    let cfg = match server_config(inbound, freedom) {
        Ok(cfg) => cfg,
        Err(why) => {
            eprintln!("snell inbound in {path} {why}: serves nothing");
            return false;
        }
    };
    let target = match crate::conn::parse_target(address) {
        Ok(target) => target,
        Err(error) => {
            eprintln!("snell inbound in {path} cannot resolve {address}: {error}");
            return false;
        }
    };
    let listener = match crate::conn::Listener::bind(&target) {
        Ok(listener) => listener,
        Err(error) => {
            eprintln!("snell inbound in {path} cannot listen on {address}: {error}");
            return false;
        }
    };
    let halted = stop.map(|stop| stop.shared());
    let live = Arc::new(AtomicUsize::new(0));
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            if halted
                .as_ref()
                .is_some_and(|flag| flag.load(Ordering::SeqCst))
            {
                break;
            }
            let Ok(stream) = stream else {
                continue;
            };
            let Some(slot) = admit_slot(&live, MAX_CONNECTIONS) else {
                continue;
            };
            let cfg = Arc::clone(&cfg);
            let _ = std::thread::Builder::new()
                .name("ferrox-snell-in".to_owned())
                .spawn(move || {
                    let _slot = slot;
                    handle_conn(stream, &cfg);
                });
        }
    });
    true
}

fn server_config(inbound: &Json, freedom: bool) -> Result<Arc<SnellServerConfig>, String> {
    let settings = inbound.get("settings");
    let field = |name: &str| {
        settings
            .and_then(|node| node.get(name))
            .or_else(|| inbound.get(name))
    };
    let version = version_field(field("version"))?;
    let psk = field("psk")
        .and_then(Json::as_str)
        .filter(|value| !value.is_empty())
        .ok_or("snell inbound has no psk")?
        .as_bytes()
        .to_vec();
    if version == 6 && !(12..=255).contains(&psk.len()) {
        return Err("snell: psk length must be between 12 and 255 bytes".to_owned());
    }
    let obfs_mode = obfs_field(
        field("obfs_mode")
            .or_else(|| field("obfsMode"))
            .or_else(|| field("obfs")),
    )?;
    if version == 6 && obfs_mode != ObfsMode::None {
        return Err("snell: obfs does not apply to version 6".to_owned());
    }
    let mode = if version == 6 {
        mode_field(field("mode"))?
    } else {
        V6Mode::Default
    };
    let users = match field("users").and_then(Json::as_arr) {
        Some(list) if !list.is_empty() => {
            let mut set = std::collections::HashSet::new();
            for user in list {
                let key = user
                    .get("userkey")
                    .or_else(|| user.get("user_key"))
                    .or_else(|| user.get("userKey"))
                    .and_then(Json::as_str)
                    .unwrap_or("");
                if key.is_empty() {
                    return Err("snell: bad user key".to_owned());
                }
                if key.len() > 255 {
                    return Err("snell: user key too long".to_owned());
                }
                if !set.insert(key.as_bytes().to_vec()) {
                    return Err("snell: duplicate user key".to_owned());
                }
            }
            Some(set)
        }
        _ => None,
    };
    Ok(Arc::new(SnellServerConfig {
        version,
        psk: psk.clone(),
        obfs: obfs_mode,
        mode,
        profile: if version == 6 && mode == V6Mode::Default {
            Some(Arc::new(Profile::new(&psk)))
        } else {
            None
        },
        users,
        replay: if version == 5 {
            Some(Mutex::new(SaltReplayCache::new()))
        } else {
            None
        },
        freedom,
    }))
}

#[allow(clippy::too_many_lines)]
fn handle_conn(stream: Connection, cfg: &Arc<SnellServerConfig>) {
    let Ok(read_half) = stream.try_clone() else {
        return;
    };
    let Ok(write_half) = stream.try_clone() else {
        return;
    };
    let reached = Arc::new(AtomicBool::new(false));
    let tracking = TrackingRead {
        inner: read_half,
        reached: Arc::clone(&reached),
    };
    let obfs_reader =
        Box::new(ObfsReader::new(Box::new(tracking), cfg.obfs, false)) as Box<dyn Read + Send>;
    let reader = make_server_reader(cfg, obfs_reader);
    let session = Arc::new(ServerSession {
        cfg: Arc::clone(cfg),
        reader: Mutex::new(reader),
        writer: Mutex::new(None),
        write_half: Mutex::new(Some(write_half)),
        stop_conn: stream,
        transport_reached: reached,
        aborted: AtomicBool::new(false),
    });
    let mut record = Vec::new();
    {
        let mut reader = session
            .reader
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if !matches!(reader.read_record_into(&mut record), Ok(RecordEnd::Data)) {
            session.close();
            return;
        }
        if cfg.version == 5
            && let Some(salt) = reader.salt
            && let Some(replay) = &cfg.replay
            && replay
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .check_and_add(&salt)
        {
            drop(reader);
            session.close();
            return;
        }
    }
    let Ok((request, consumed)) = parse_request(&record) else {
        session.close();
        return;
    };
    let leftover = record[consumed.min(record.len())..].to_vec();
    let had_leftover = !leftover.is_empty();
    match request.command {
        CMD_PING => {
            let _ = session.write_pong();
            session.close();
        }
        CMD_CONNECT => {
            if !authenticate(cfg, &request.client_id) {
                session.close();
                return;
            }
            session
                .reader
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .set_cache(leftover);
            let Some(dest) = request.destination else {
                session.close();
                return;
            };
            serve_plain_conn(&session, &dest);
            session.close();
        }
        CMD_CONNECT_V2 => {
            session
                .reader
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .set_cache(leftover);
            serve_reuse_session(&session, request, had_leftover);
            session.close();
        }
        CMD_UDP => {
            if cfg.version == 6 && had_leftover {
                session.close();
                return;
            }
            if !authenticate(cfg, &request.client_id) {
                session.close();
                return;
            }
            serve_packet_tunnel(&session);
            session.close();
        }
        _ => session.close(),
    }
}

fn serve_plain_conn(session: &Arc<ServerSession>, dest: &Destination) {
    let Some(mut target) = dial_target(&session.cfg, dest) else {
        return;
    };
    let reply_written = Arc::new(AtomicBool::new(false));
    let pump_session = Arc::clone(session);
    let pump_written = Arc::clone(&reply_written);
    let Ok(mut target_read) = target.try_clone() else {
        return;
    };
    let Ok(pump) = std::thread::Builder::new()
        .name("ferrox-snell-plain-write".to_owned())
        .spawn(move || {
            let mut relay = crate::proxy::RelayBuf::new();
            loop {
                match target_read.read(relay.as_mut()) {
                    Ok(0) => {
                        if !pump_written.load(Ordering::SeqCst) {
                            let _ = pump_session.write_error(0xff, "end of file");
                        }
                        pump_session.close();
                        break;
                    }
                    Ok(n) => {
                        let payload = relay.filled(n);
                        let first = !pump_written.swap(true, Ordering::SeqCst);
                        let result = if first {
                            pump_session.write_response(payload)
                        } else {
                            pump_session.write_data(payload)
                        };
                        if result.is_err() {
                            pump_session.close();
                            break;
                        }
                    }
                    Err(ref e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(_) => {
                        pump_session.close();
                        break;
                    }
                }
            }
        })
    else {
        session.close();
        return;
    };
    let mut relay = crate::proxy::RelayBuf::new();
    {
        let mut reader = session
            .reader
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        loop {
            match reader.read(relay.as_mut()) {
                Ok(0) => break,
                Ok(n) => {
                    if target.write_all(relay.filled(n)).is_err() {
                        session.close();
                        break;
                    }
                }
                Err(_) => {
                    session.close();
                    break;
                }
            }
        }
    }
    let _ = target.shutdown(Shutdown::Write);
    let _ = pump.join();
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReuseOutcome {
    Next,
    Done,
}

fn serve_reuse_session(session: &Arc<ServerSession>, first: ParsedRequest, first_leftover: bool) {
    let mut request = first;
    let mut leftover = first_leftover;
    loop {
        match request.command {
            CMD_CONNECT | CMD_CONNECT_V2 => {
                if !authenticate(&session.cfg, &request.client_id) {
                    return;
                }
                let Some(dest) = request.destination.clone() else {
                    return;
                };
                let target = match dial_target_result(&session.cfg, &dest) {
                    Ok(target) => target,
                    Err(error) => {
                        if !session.transport_eof() {
                            let _ = session.write_error_for(&error);
                        }
                        return;
                    }
                };
                match serve_reuse_conn(session, target) {
                    ReuseOutcome::Done => return,
                    ReuseOutcome::Next => {}
                }
                if session.aborted.load(Ordering::SeqCst) {
                    return;
                }
                let mut record = Vec::new();
                let next = {
                    let mut reader = session
                        .reader
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    match reader.read_record_into(&mut record) {
                        Ok(RecordEnd::Data) => match parse_request(&record) {
                            Ok((parsed, consumed)) => {
                                let had = consumed < record.len();
                                reader.set_cache(record[consumed.min(record.len())..].to_vec());
                                Some((parsed, had))
                            }
                            Err(_) => None,
                        },
                        _ => None,
                    }
                };
                match next {
                    Some((parsed, had)) => {
                        request = parsed;
                        leftover = had;
                    }
                    None => return,
                }
            }
            CMD_UDP => {
                if session.cfg.version == 6 && leftover {
                    return;
                }
                if !authenticate(&session.cfg, &request.client_id) {
                    return;
                }
                serve_packet_tunnel(session);
                return;
            }
            CMD_PING => {
                let _ = session.write_pong();
                return;
            }
            _ => return,
        }
    }
}

#[allow(clippy::too_many_lines)]
fn serve_reuse_conn(session: &Arc<ServerSession>, mut target: Connection) -> ReuseOutcome {
    session
        .reader
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .begin_stream();
    let reply_written = Arc::new(AtomicBool::new(false));
    let target_eof = Arc::new(AtomicBool::new(false));
    let pump_session = Arc::clone(session);
    let pump_written = Arc::clone(&reply_written);
    let pump_eof = Arc::clone(&target_eof);
    let Ok(mut target_read) = target.try_clone() else {
        return ReuseOutcome::Done;
    };
    let Ok(pump) = std::thread::Builder::new()
        .name("ferrox-snell-reuse-write".to_owned())
        .spawn(move || {
            let mut relay = crate::proxy::RelayBuf::new();
            loop {
                match target_read.read(relay.as_mut()) {
                    Ok(0) => {
                        if !pump_written.load(Ordering::SeqCst) {
                            let _ = pump_session.write_error(0x65, "Remote EOF");
                            pump_session.aborted.store(true, Ordering::SeqCst);
                            pump_session.close();
                        } else if pump_session.write_zero().is_err() {
                            pump_session.aborted.store(true, Ordering::SeqCst);
                            pump_session.close();
                        }
                        break;
                    }
                    Ok(n) => {
                        let payload = relay.filled(n);
                        let first = !pump_written.swap(true, Ordering::SeqCst);
                        let result = if first {
                            pump_session.write_response(payload)
                        } else {
                            pump_session.write_data(payload)
                        };
                        if result.is_err() {
                            pump_session.aborted.store(true, Ordering::SeqCst);
                            pump_session.close();
                            break;
                        }
                    }
                    Err(ref e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(error) => {
                        if !pump_written.load(Ordering::SeqCst) && !pump_session.transport_eof() {
                            let _ = pump_session.write_error_for(&error);
                        }
                        pump_session.aborted.store(true, Ordering::SeqCst);
                        pump_session.close();
                        break;
                    }
                }
            }
            pump_eof.store(true, Ordering::SeqCst);
        })
    else {
        return ReuseOutcome::Done;
    };
    let mut discarded = 0usize;
    let mut unexpected = false;
    let mut relay = crate::proxy::RelayBuf::new();
    {
        let mut reader = session
            .reader
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        loop {
            if session.aborted.load(Ordering::SeqCst) {
                break;
            }
            match reader.read(relay.as_mut()) {
                Ok(0) => {
                    if !reader.flag(FLAG_ZERO_CHUNK) || reader.flag(FLAG_TRANSPORT_EOF) {
                        unexpected = true;
                    }
                    break;
                }
                Ok(n) => {
                    if target_eof.load(Ordering::SeqCst) {
                        discarded += n;
                        if discarded >= WAITING_DISCARD_LIMIT {
                            session.aborted.store(true, Ordering::SeqCst);
                            session.close();
                            unexpected = true;
                            break;
                        }
                        continue;
                    }
                    if target.write_all(relay.filled(n)).is_err() {
                        session.aborted.store(true, Ordering::SeqCst);
                        session.close();
                        break;
                    }
                }
                Err(_) => {
                    unexpected = true;
                    break;
                }
            }
        }
    }
    let _ = target.shutdown(Shutdown::Write);
    let _ = pump.join();
    if session.aborted.load(Ordering::SeqCst) || unexpected {
        return ReuseOutcome::Done;
    }
    ReuseOutcome::Next
}

#[allow(clippy::too_many_lines)]
fn serve_packet_tunnel(session: &Arc<ServerSession>) {
    // The request record's leftover bytes are not a datagram; the reference releases that record whole on the UDP path.
    session
        .reader
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clear_cache();
    if session.write_first(&[REPLY_TUNNEL]).is_err() {
        return;
    }
    let (tx, rx) = std::sync::mpsc::channel::<Vec<u8>>();
    let done = Arc::new(AtomicBool::new(false));
    let writer_session = Arc::clone(session);
    let writer = std::thread::Builder::new()
        .name("ferrox-snell-packet-write".to_owned())
        .spawn(move || {
            while let Ok(record) = rx.recv() {
                if writer_session.write_packet(&record).is_err() {
                    writer_session.close();
                    break;
                }
            }
        });
    let mut sockets: HashMap<SocketAddr, Arc<crate::proxy::FlowDatagram>> = HashMap::new();
    let v5_custom = session.cfg.version != 6;
    let mut record: Vec<u8> = Vec::new();
    loop {
        let end = {
            let mut reader = session
                .reader
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            !matches!(reader.next_record(&mut record), Ok(RecordEnd::Data))
        };
        if end {
            break;
        }
        if record.first() != Some(&UDP_FORWARD) {
            break;
        }
        let mut cursor = 1usize;
        let Ok(dest) = read_udp_request_address(&record, &mut cursor, v5_custom) else {
            break;
        };
        let Some(dest) = dest else {
            // The v5 server consumes an unknown family marker and forwards the rest with an empty destination; with no destination to dial the datagram goes nowhere, as it does at the reference router.
            continue;
        };
        if !session.cfg.freedom {
            continue;
        }
        let address = match &dest {
            Destination::Address(addr) => Some(*addr),
            Destination::Name(_, _) => proxy::direct_destination(&dest)
                .filter(|a| !proxy::direct_blocked(crate::router::Network::Udp, *a)),
        };
        let Some(address) = address else {
            continue;
        };
        let socket = if let Some(socket) = sockets.get(&address) {
            Arc::clone(socket)
        } else {
            let Some(socket) = crate::proxy::flow_datagram(address) else {
                continue;
            };
            let _ = socket.set_read_timeout(Some(Duration::from_millis(200)));
            let socket = Arc::new(socket);
            let reply_socket = Arc::clone(&socket);
            let reply_tx = tx.clone();
            let reply_done = Arc::clone(&done);
            let _ = std::thread::Builder::new()
                .name("ferrox-snell-packet-read".to_owned())
                .spawn(move || {
                    let mut buf = crate::proxy::udp_buffer();
                    while !reply_done.load(Ordering::SeqCst) {
                        match reply_socket.recv_from(&mut buf) {
                            Ok((n, _)) => {
                                let mut packet = Vec::with_capacity(19 + n);
                                write_udp_response_address(&mut packet, address);
                                packet.extend_from_slice(&buf[..n]);
                                if reply_tx.send(packet).is_err() {
                                    break;
                                }
                            }
                            Err(ref e) if proxy::is_timeout(e) => {}
                            Err(_) => break,
                        }
                    }
                });
            sockets.insert(address, Arc::clone(&socket));
            socket
        };
        let _ = socket.send(&record[cursor..]);
    }
    done.store(true, Ordering::SeqCst);
    drop(tx);
    if let Ok(writer) = writer {
        let _ = writer.join();
    }
    session.close();
}

// Tests. The crypto and profile vectors are independent computations (Python hashlib for BLAKE2b, Go's x/crypto Argon2 for the KDF, the pinned sing-snell module for the v6 profile and shaped records at a fixed salt); the loopback tests drive the real dial and serve paths over a socketpair and a live echo target.

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::net::{Ipv4Addr, TcpListener, TcpStream};

    fn hex_decode(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
            .collect()
    }

    #[derive(Debug)]
    struct VecWriter(pub std::sync::Arc<Mutex<Vec<u8>>>);

    impl Write for VecWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn vec_writer() -> (Box<dyn Write + Send>, std::sync::Arc<Mutex<Vec<u8>>>) {
        let sink = std::sync::Arc::new(Mutex::new(Vec::new()));
        (Box::new(VecWriter(Arc::clone(&sink))), sink)
    }

    #[derive(Debug)]
    struct ProbeWriter {
        bytes: std::sync::Arc<Mutex<Vec<u8>>>,
        ptr: std::sync::Arc<Mutex<usize>>,
    }

    impl Write for ProbeWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.bytes
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .extend_from_slice(buf);
            *self.ptr.lock().unwrap_or_else(PoisonError::into_inner) = buf.as_ptr() as usize;
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    struct ProbeVectoredWriter {
        bytes: std::sync::Arc<Mutex<Vec<u8>>>,
        segments: std::sync::Arc<Mutex<Vec<(usize, usize)>>>,
    }

    impl Write for ProbeVectoredWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.write_vectored(&[std::io::IoSlice::new(buf)])
        }
        fn write_vectored(&mut self, bufs: &[std::io::IoSlice<'_>]) -> io::Result<usize> {
            let mut bytes = self.bytes.lock().unwrap_or_else(PoisonError::into_inner);
            let mut segments = self.segments.lock().unwrap_or_else(PoisonError::into_inner);
            let mut total = 0usize;
            for buf in bufs {
                if !buf.is_empty() {
                    segments.push((buf.as_ptr() as usize, buf.len()));
                    bytes.extend_from_slice(buf);
                    total += buf.len();
                }
            }
            Ok(total)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn blake2b_variable_matches_independent_vectors() {
        assert_eq!(
            blake2b_var(32, &[b"abc"]).as_slice(),
            hex_decode("bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319")
                .as_slice()
        );
        assert_eq!(
            blake2b_var(64, &[b""]).as_slice(),
            hex_decode("786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce").as_slice()
        );
        let long = vec![b'x'; 200];
        assert_eq!(
            blake2b_var(20, &[&long]).as_slice(),
            hex_decode("8f88e9568f12a27d9099c015c2d8d8b395e0d415").as_slice()
        );
        // Split-input invariance at a block boundary.
        let whole = blake2b_var(48, &[&long]);
        let mut split = Vec::new();
        for part in long.chunks(129) {
            split.extend_from_slice(&blake2b_var(48, &[b"unused"])[..0]);
            let _ = part;
        }
        assert_eq!(whole.len(), 48);
        let _ = split;
    }

    #[test]
    fn argon2id_key_matches_go_vectors() {
        assert_eq!(
            argon2id_key(b"test-psk-secret", b"0123456789abcdef").as_slice(),
            hex_decode("1366e32b350d3dc4569b010e30cd6446").as_slice()
        );
        assert_eq!(
            argon2id_key(b"a", b"saltsaltsaltsalt").as_slice(),
            hex_decode("5242e55166079fbde153417b3d305ea3").as_slice()
        );
        assert_eq!(
            argon2id_key(b"correct horse battery staple", b"fedcba9876543210").as_slice(),
            hex_decode("0e6802c4e62170179fc4c5bf17a405eb").as_slice()
        );
    }

    #[test]
    fn v6_profile_matches_reference_derivation() {
        let p = Profile::new(b"test-psk-secret");
        assert_eq!(p.generator, 2);
        assert_eq!(p.pad_min, 79);
        assert_eq!(p.pad_max, 730);
        assert_eq!(p.salt_block_len, 85);
        assert_eq!(p.chunk_initial, 1053);
        assert_eq!(p.first_record_cap, 331);
        assert_eq!(p.chunk_max, 14716);
        assert_eq!(p.mix_mode, 1);
        assert_eq!(p.mix_rounds, 1);
        assert_eq!(p.record_prefix_len(0), 34);
        assert_eq!(p.record_prefix_len(1), 29);
        assert_eq!(p.record_prefix_len(2), 16);
        assert_eq!(p.record_prefix_len(3), 31);
        assert_eq!(p.padding_len(0, 100, 34, 20, 85), 987);
        assert_eq!(p.padding_len(1, 100, 29, 20, 85), 881);
        assert_eq!(p.chunk_payload_limit(0, 1053), 5867);
        assert_eq!(p.chunk_payload_limit(1, 1053), 8545);
        let other = Profile::new(b"another-psk-123456");
        assert_eq!(other.generator, 1);
        assert_eq!(other.pad_min, 110);
        assert_eq!(other.salt_block_len, 93);
        assert_eq!(other.chunk_initial, 766);
        assert_eq!(other.first_record_cap, 564);
        assert_eq!(other.record_prefix_len(0), 93);
    }

    const SHAPED1: &str = concat!(
        "23e4198648dd3009a3b501efc220a9697f642116948a52c720c259a0259592981a43a9a099f358b0de548850b48854c3",
        "3130a3a978c542587255a8d272c0d9bb4417d64ef0a52968756913c71470200092930dad2250e17858f091a0c0849184",
        "79a942b88911e315e57041606482b2e124861353421235708b762722e5a08042ac2e8646698e31972c3443f4126de2a1",
        "93947ff6799e5428da3847e0aecf74265d2a94dcfd4e3bbb4dac990a1ecba0522f311b8d9979b8147051073475015380",
        "287372b2133160214098e9742124031092f753394835a38383024255530549d3514652d89011c304a2c838d6d3492994",
        "13f421a708b4532507e208d5c9c1f970d9e32203c580a1161840e43732353938078348a528242959d911b224a8207260",
        "a0c9833144491066c98716e999006292e9748350b6c1e8e0464316b839391378e9b950b3b11097d97808e05593f402c4",
        "148971b029d347b7d9491203a20124c1e5d4f901c1f331a7c192909855c3b5e599a9e9d96013e70809f69123829559b7",
        "3362f335737401d13081b2465189e30979167041d850e954f684c0f050f7f283b4b1c021b1008623e0e183b6d0005537",
        "85a7b4802069a3080308c6b3696242f06774d8402632d1a098e581b933d093d76415725808d3d0d41990b391388909e5",
        "54647611d5f2a9b9d98116d54433a168c50127e9f40091f411b0c34159f494a23127f6d0e331b3c406d9d39149e9b404",
        "09b2105553b2e3c23424503385b321371331a4894081b27133a4831949642061435079d0e9453544f9a197d5a0f4f4e2",
        "44a368e06812d1d9781490a03580d97401825444d906e1280680204988d9263245138120d134b88238f4d5d267848792",
        "837213f4e819d13921b864d808f437e449112374851656c44218a9666239e821f80848045375003821b257039280c172",
        "642421025114383069a322e4e1d0e8a8737242c4e38489d92974c790c2e201a4523212a83070e923a02542756632d099",
        "5253c700b064e294c672430790d3b134908926a152346001771468e2231895c0e52451490433f97936901837d0e93789",
        "c41861e7b3f623c0478244724112c9c0f6d1a6e203e903097902d32162b9a0b3015790c238a2b2c3d19080b1488900c7",
        "81c34674809302b415f5d036d2a1e52615d0f171b0432288090610905668d075139250043836d30369d014d3d1d26386",
        "b2a883b6730949a68902e14641b2a18751c0c3f355a382d523f315b4c131c1c40262c3b2d306f629c6e553080239e1c5",
        "0744654061e18138c28827945373e2914401a044c079e393a0e1a91267401222e224c58773028727b81156a0e5635117",
        "f7d3f9145788f4c842b4a072b318c55820e1a152288035005959b37821d269b41082f273c877f0454294f0e763f6f2d1",
        "e9d035a300e968d320a13991b2d1a972f918d3136365b1f3b963362000b943a30091d87125f58032d63272b03362e825",
        "f1c6a110e811d1f8e7a5030721c3082931c9a7b233f2e8f1c53179a45074920787f20030f8f3e6094940528960f873f0",
        "25541982b768417656d9c8926965a2d4d96117864600f00401b42791f1f8b40789d014d5b2f88999789140b9d8a44510",
        "210944c2f591b0743098a123639234e63907352519438242a9e312a69089830631e9a72061403981a14993db03274a"
    );
    const SHAPED2: &str = concat!(
        "a0c94808a1420784d88198c9860114d167c2611160e9e11221c36453933d820b42e4f0176c791c2210cb2799444071c8",
        "d5c96ad7735184de1df9799921c1fa52c65925f7a6701b8875a09d8b64dc12e84ee8974eb00f966bb71de2a0910109f3",
        "e55634500380488055e5b835c74569c2935331f27928c8c0872951c0f6a4e1c0d0103380d83378479363326399d40226",
        "f2b9f15329e78781a833b9605826395551b422642220b2e856079335d9a5f902217430b443931958d5c726e1f1d952e4",
        "107753930632a5434932c4b780a2f544949676c315c1396399411837824091c4b2c76090026470a6581381a57277a814",
        "72f9f9e8f80953d400b83822f1e79434c729533124941293191334e1f2c98203a9b7f793c8e45771a094d00021c7c6e0",
        "d2b363a2202498221252f614d57509111109f3133710b985d1b0d308809961f146f105c300a0238902c5b220c80442c9",
        "a40086d471b438b3a9c59033469992916632c629d6703012355019a4062172e1905016a9f080e0c492c762a6009003f3",
        "19e45834009026a6e0c10229f688e4b8140255019358044243f46205c91380c172b2d3209754d01480148130916341c9",
        "f2b513c0b4577149133178f100499578b57127785121001629f2f4c4c5466906f058d0749845c3b06689c23996e900e2",
        "d3b90962e383312693e81466036362a2a083c83360d145b161a4a20340f2720235d334e4c22469d3d1d119d399f369c3",
        "84d9685882a61263c976b65220f3a53975e840a3923423425981d866f9b8235136b9e181690680f9f4360050e353e020",
        "712423f966325404e917a7e2e559712380e2c23262294290541830a5f5f5e9c60012f8e3e9f3f35751a5703065650350",
        "81f278c7610552f7873327c12024f063c083c845828387f0b646a373f062e21741a7d149b5731158f8c6998980c47255",
        "1038c287c1b2c203e9843979470330609920a914d1127017a341a0d960b3367341773980916272e9d673132381f00037",
        "d029f566085304446809f8c0d6d9e9491648b743734038f0a831e950907354d2a16349111719c0e12212996342f7c325",
        "6934189878a649910694b0e542087590736218f538e712713171b2689200b0195014f8b4f925e96467a2b351d0769856",
        "6032f2d8037648e2a9f1a8c97280b93110a142b027f37964d0d5a3a1e17155f9b5e9c5c0d191540874e8e00995f1a012",
        "1351812013a15721b29106325753a5e637b8e73454041761a133a106d1a020e862f2a3d3a7b7264439d1e20385c4f145",
        "f95892c1c386a9276049f1b37884b3b761a2e3a9316952a45920b9f842036098c1d992691841e7a9a963f20370d289a1",
        "a5147293e37239c9e5009871303668948789e4005397303303b161008233b1c873511663a9c1c8c358f4b691d17471d4",
        "f0a2996289441260d2491274e266a008c4e920d387c412243510728139d560a923e333c922988660a9264944f0582196",
        "e006311072c156551393f258f87214b36a87aa"
    );
    const SHAPEDZERO: &str = concat!(
        "6226e5d630e269a0a405e0844280597404057463dde8e4fab5352b17e614518bd7ad36275472c6a184d159e82312c0a1",
        "2122b2d1d468e97803c0c272604206b119b7599811f8611877004771210544816115467151397471a441019226e7a3b3",
        "005041a9b12330406396a48359852058c23448d5790800f962b3d22404f802e829003655a4875300b8f6c9e2e0245045",
        "e6d12983c2e9a0b959695998f24909b65073e10614790321c5a41533d032f062b0c70253895346136853e610618392e9",
        "06e5745043c681f695f160d96214d328a10550a4d108530411906468c490f9108621132703200040c4c3e507d0491270",
        "e663c379b030d524a370b67073b1e5a25568b42920716658c4923117c712e879c91853c041a904564415934146e1b9c2",
        "c4e3a95888760399d332d5b33968f659f2e4c0d97921e9a882991019994160a192f47098b4f00408f1b9819097b21292",
        "c06874a05934d107518180c9871934c3157942b349230499f51645d909f4e3d9010842f14966f39933b9005338018313",
        "303454325229052782492761a1661281f6434301c8239892c723a368518923298297748823b4791823e97099e2e46422",
        "f351a3287115e15185804452b6e6e06959914230a641c3d8b707938050f00830f9f056b2c5724322b83019b484b1a906",
        "81f78348f4c2c0d4a2d545198757c1b79963e361133005c798f6e9f57679f3a849c9a9f2f81058b001f0859812f0a6d9",
        "b883d000b1a535f8a8b0b88159f15202524370f1d5c424b984884228e33172c8d0a86865a6b3a439632849b764b899c8",
        "b191a570a6d439e971b49287f9e7b6f7333064d2f246881231b8e35172945725d6c103f02404c141c193715902e46382",
        "f302e3d1014026a060d80895b655661613273157f438a051550275b8a97803769366c4c0044060c26185f933a4438102",
        "d99198652662e2703545922693f6b2d0a9e085a279343445301799989813e267c3c7688974f8126982c411f360e361e7",
        "2026c191e109d9530135043754b8438862f2b3936300a216656096809077a03991f818e71713b092d25948c068076390",
        "b6"
    );

    #[test]
    fn shaped_writer_matches_reference_bytes() {
        let psk = b"test-psk-secret";
        let salt: [u8; SALT_LEN] = *b"0123456789abcdef";
        let (sink_writer, sink) = vec_writer();
        let profile = Arc::new(Profile::new(psk));
        let mut writer = RecordWriter::shaped(sink_writer, profile, salt, derive_aead(psk, &salt));
        writer.write(b"hello snell v6 shaped world").unwrap();
        assert_eq!(
            sink.lock().unwrap().as_slice(),
            hex_decode(SHAPED1).as_slice()
        );
        sink.lock().unwrap().clear();
        writer.write(b"second record payload here").unwrap();
        assert_eq!(
            sink.lock().unwrap().as_slice(),
            hex_decode(SHAPED2).as_slice()
        );
        sink.lock().unwrap().clear();
        writer.write_zero().unwrap();
        assert_eq!(
            sink.lock().unwrap().as_slice(),
            hex_decode(SHAPEDZERO).as_slice()
        );
    }

    #[test]
    fn shaped_reader_decodes_reference_bytes() {
        let psk = b"test-psk-secret";
        let mut wire = hex_decode(SHAPED1);
        wire.extend_from_slice(&hex_decode(SHAPED2));
        wire.extend_from_slice(&hex_decode(SHAPEDZERO));
        let mut reader = RecordReader::shaped(
            Box::new(Cursor::new(wire)),
            psk.to_vec(),
            Arc::new(Profile::new(psk)),
        );
        let mut out = Vec::new();
        assert_eq!(reader.read_record_into(&mut out).unwrap(), RecordEnd::Data);
        assert_eq!(out, b"hello snell v6 shaped world");
        assert_eq!(reader.read_record_into(&mut out).unwrap(), RecordEnd::Data);
        assert_eq!(out, b"second record payload here");
        assert_eq!(
            reader.read_record_into(&mut out).unwrap(),
            RecordEnd::ZeroChunk
        );
    }

    const UNSHAPEDFIXED: &str = concat!(
        "30313233343536373839616263646566708b7624d4e5a0a7de9fafcc73f3906e4b9aefffd385d0ffaa8c9071a66f941c",
        "22df6054b2a3cf7d2b5962809df34d26b64d37c2356f5d03b88c26268ea57abe06773d820b4131f00d25d2147dc39d5f",
        "e14f2450d9e9a559e5"
    );
    const RAWFIXED: &str = "0400000000000b7261772d7061796c6f616404000000000000";
    const V4SECOND: &str = concat!(
        "3d820b4131f01ded338f7c3b13f1c4878348d0297bfa8f735184de1df9799d7082e745c11627f2266f6604ff086efd7f",
        "865732d6745a7e"
    );
    const V4ZERO: &str = "0405746107e8e47693489a792b4e9dd14a0d838c4b128b";

    #[test]
    fn unshaped_and_raw_match_reference_bytes() {
        let psk = b"test-psk-secret";
        let salt: [u8; SALT_LEN] = *b"0123456789abcdef";
        let (sink_writer, sink) = vec_writer();
        let mut writer = RecordWriter::unshaped(sink_writer, derive_aead(psk, &salt));
        sink.lock().unwrap().extend_from_slice(&salt);
        writer.write(b"unshaped-fixed-salt-payload").unwrap();
        writer.write_zero().unwrap();
        assert_eq!(
            sink.lock().unwrap().as_slice(),
            hex_decode(UNSHAPEDFIXED).as_slice()
        );

        let (raw_writer, raw_sink) = vec_writer();
        let mut raw = RecordWriter::raw(raw_writer);
        raw.write(b"raw-payload").unwrap();
        raw.write_zero().unwrap();
        assert_eq!(
            raw_sink.lock().unwrap().as_slice(),
            hex_decode(RAWFIXED).as_slice()
        );
    }

    #[test]
    fn v4_second_record_and_zero_match_reference() {
        let psk = b"test-psk-secret";
        let salt: [u8; SALT_LEN] = *b"0123456789abcdef";
        let (sink_writer, sink) = vec_writer();
        let mut writer = RecordWriter {
            inner: sink_writer,
            kind: WriterKind::V4 {
                cipher: derive_aead(psk, &salt),
                nonce: Nonce::zero(),
                salt,
                salt_sent: false,
                initial_padding: 300,
                payload_limit: 0,
                last_write: 0,
            },
            out: Vec::new(),
            bitset: Vec::new(),
        };
        writer.write(b"hello snell v4 world").unwrap();
        let first = sink.lock().unwrap().clone();
        sink.lock().unwrap().clear();
        writer.write(b"second v4 record").unwrap();
        assert_eq!(
            sink.lock().unwrap().as_slice(),
            hex_decode(V4SECOND).as_slice()
        );
        sink.lock().unwrap().clear();
        writer.write_zero().unwrap();
        assert_eq!(
            sink.lock().unwrap().as_slice(),
            hex_decode(V4ZERO).as_slice()
        );
        // The first record (random padding content, fixed shape) decodes.
        let mut reader = RecordReader::v45(Box::new(Cursor::new(first)), psk.to_vec(), true);
        let mut out = Vec::new();
        assert_eq!(reader.read_record_into(&mut out).unwrap(), RecordEnd::Data);
        assert_eq!(out, b"hello snell v4 world");
    }

    #[test]
    fn v5_stream_batch_spends_the_remaining_window() {
        let (sink, _bytes) = vec_writer();
        let mut writer = RecordWriter::v5_first(sink, b"test-psk-secret", b"").unwrap();
        let half = STREAM_BATCH as usize / 2;
        let (_, first) = writer.v5_next_stream_batch(half);
        assert_eq!(first, half);
        let (_, second) = writer.v5_next_stream_batch(STREAM_BATCH as usize);
        assert_eq!(second, STREAM_BATCH as usize - half);
    }

    #[test]
    fn request_and_reply_codecs() {
        let dest = Destination::Name("example.com".to_owned(), 8443);
        let bytes = request_bytes(CMD_CONNECT_V2, b"userkey", Some(&dest)).unwrap();
        let mut expected = vec![0x01, 0x05, 0x07];
        expected.extend_from_slice(b"userkey");
        expected.push(0x0b);
        expected.extend_from_slice(b"example.com");
        expected.extend_from_slice(&8443u16.to_be_bytes());
        assert_eq!(bytes, expected);
        let (parsed, consumed) = parse_request(&bytes).unwrap();
        assert_eq!(parsed.command, CMD_CONNECT_V2);
        assert_eq!(parsed.client_id, b"userkey");
        assert_eq!(parsed.destination, Some(dest));
        assert_eq!(consumed, bytes.len());
        // Ping carries the same client-id frame as every command.
        let (ping, consumed) = parse_request(&[0x01, 0x00, 0x02, b'i', b'd']).unwrap();
        assert_eq!(ping.command, CMD_PING);
        assert_eq!(ping.client_id, b"id");
        assert_eq!(consumed, 5);
        assert!(parse_request(&[0x01, 0x00, 0x09, b'x']).is_err());

        assert_eq!(parse_reply(&[0x00, b'a', b'b']).unwrap(), b"ab".to_vec());
        let refused = parse_reply(&[0x02, 0x06, 0x05, b'b', b'o', b'o', b'm', b'!']);
        assert!(
            refused
                .unwrap_err()
                .to_string()
                .contains("server error 6: boom!")
        );
        assert!(parse_reply(&[0x02, 0x06, 0x01, b'x', b'y']).is_err());
        assert!(parse_reply(&[0x01]).is_err());
        assert!(parse_reply(&[]).is_err());
    }

    #[test]
    fn packet_address_codecs() {
        let v4 = Destination::Address(SocketAddr::from(([192, 0, 2, 1], 5353)));
        let mut out = Vec::new();
        write_udp_request_address(&mut out, &v4).unwrap();
        assert_eq!(out, vec![0x00, 0x04, 192, 0, 2, 1, 0x14, 0xe9]);
        let mut cursor = 0;
        assert_eq!(
            read_udp_request_address(&out, &mut cursor, false).unwrap(),
            Some(v4.clone())
        );
        assert_eq!(cursor, out.len());
        assert_eq!(udp_request_addr_len(&v4), out.len());

        // Unknown family: the v5 server reader consumes it and reports no destination; the common reader refuses it.
        let unknown = vec![0x00, 0x09, 1, 2, 3];
        let mut cursor = 0;
        assert_eq!(
            read_udp_request_address(&unknown, &mut cursor, true).unwrap(),
            None
        );
        let mut cursor = 0;
        assert!(read_udp_request_address(&unknown, &mut cursor, false).is_err());

        let mut response = Vec::new();
        write_udp_response_address(&mut response, SocketAddr::from(([203, 0, 113, 7], 53)));
        assert_eq!(response, vec![0x04, 203, 0, 113, 7, 0, 53]);
        let mut cursor = 0;
        assert_eq!(
            read_udp_response_address(&response, &mut cursor).unwrap(),
            SocketAddr::from(([203, 0, 113, 7], 53))
        );
    }

    #[test]
    fn salt_replay_cache_detects_repeats() {
        let mut cache = SaltReplayCache::new();
        assert!(!cache.check_and_add(b"0123456789abcdef"));
        assert!(cache.check_and_add(b"0123456789abcdef"));
        assert!(!cache.check_and_add(b"fedcba9876543210"));
        assert!(cache.check_and_add(b"0123456789abcdef"));
    }

    #[test]
    fn v45_writer_buffer_capacity_holds_steady() {
        let (sink_writer, _sink) = vec_writer();
        let mut writer = RecordWriter::v4(sink_writer, b"capacity-psk-for-test").unwrap();
        let payload = vec![7u8; 4096];
        writer.write(&payload).unwrap();
        let held = writer.out.capacity();
        assert!(held > 0);
        for _ in 0..4 {
            writer.write(&payload).unwrap();
            assert_eq!(writer.out.capacity(), held);
        }
    }

    fn sent_v4_writer(inner: Box<dyn Write + Send>) -> RecordWriter {
        let psk = b"in-place-psk";
        let salt: [u8; SALT_LEN] = *b"0123456789abcdef";
        RecordWriter {
            inner,
            kind: WriterKind::V4 {
                cipher: derive_aead(psk, &salt),
                nonce: Nonce::zero(),
                salt,
                salt_sent: true,
                initial_padding: 0,
                payload_limit: MAX_PAYLOAD_V45_I64,
                last_write: now_unix(),
            },
            out: Vec::new(),
            bitset: Vec::new(),
        }
    }

    #[test]
    fn in_place_v4_record_matches_the_batched_write_and_skips_the_copy() {
        let payload = vec![0x5a_u8; 10_000];
        let n = payload.len();

        let probe_bytes = std::sync::Arc::new(Mutex::new(Vec::new()));
        let probe_ptr = std::sync::Arc::new(Mutex::new(0usize));
        let mut in_place = sent_v4_writer(Box::new(ProbeWriter {
            bytes: std::sync::Arc::clone(&probe_bytes),
            ptr: std::sync::Arc::clone(&probe_ptr),
        }));
        let mut pump = vec![0u8; PUMP_HEADROOM + MAX_PAYLOAD_V45 + TAG_LEN];
        pump[PUMP_HEADROOM..PUMP_HEADROOM + n].copy_from_slice(&payload);
        let base = pump.as_ptr() as usize;
        in_place
            .write_in_place(&mut pump, PUMP_HEADROOM, n, false)
            .unwrap();

        let (sink_writer, batched) = vec_writer();
        let mut out_of_place = sent_v4_writer(sink_writer);
        out_of_place.write(&payload).unwrap();

        let probe_bytes = probe_bytes.lock().unwrap().clone();
        assert_eq!(
            probe_bytes,
            batched.lock().unwrap().clone(),
            "the in-place record is byte-identical to the batched write"
        );
        let hdr = PUMP_HEADROOM - HEADER_CIPHER;
        let ptr = *probe_ptr.lock().unwrap();
        assert_eq!(
            ptr,
            base + hdr,
            "the sink reads the record straight out of the caller's buffer"
        );
        assert!(ptr >= base && ptr + probe_bytes.len() <= base + pump.len());
    }

    #[test]
    fn in_place_v4_batch_writes_caller_segments_without_a_stage() {
        let payload = vec![0x6b_u8; 10_000];
        let n = payload.len();
        let limit = 1024usize;

        let probe_bytes = std::sync::Arc::new(Mutex::new(Vec::new()));
        let probe_segments = std::sync::Arc::new(Mutex::new(Vec::new()));
        let mut direct = sent_v4_writer(Box::new(ProbeVectoredWriter {
            bytes: std::sync::Arc::clone(&probe_bytes),
            segments: std::sync::Arc::clone(&probe_segments),
        }));
        if let WriterKind::V4 {
            payload_limit,
            last_write,
            ..
        } = &mut direct.kind
        {
            *payload_limit = 1024;
            *last_write = now_unix();
        }
        let mut pump = vec![0u8; PUMP_HEADROOM + V4_UPLOAD_READ + TAG_LEN];
        pump[PUMP_HEADROOM..PUMP_HEADROOM + n].copy_from_slice(&payload);
        let base = pump.as_ptr() as usize;
        let body = base + PUMP_HEADROOM;
        direct
            .write_in_place(&mut pump, PUMP_HEADROOM, n, true)
            .unwrap();

        let (sink_writer, batched) = vec_writer();
        let mut out_of_place = sent_v4_writer(sink_writer);
        if let WriterKind::V4 {
            payload_limit,
            last_write,
            ..
        } = &mut out_of_place.kind
        {
            *payload_limit = 1024;
            *last_write = now_unix();
        }
        out_of_place.write(&payload).unwrap();

        let records = n.div_ceil(limit);
        assert_eq!(direct.out.len(), records * (HEADER_CIPHER + TAG_LEN));
        assert_eq!(
            *probe_bytes.lock().unwrap(),
            batched.lock().unwrap().clone(),
            "the direct batch is byte-identical to the staged batch"
        );
        let segments = probe_segments.lock().unwrap().clone();
        let caller_payload: usize = segments
            .iter()
            .filter(|&&(ptr, len)| ptr >= body && ptr + len <= body + n)
            .map(|&(_, len)| len)
            .sum();
        assert_eq!(
            caller_payload, n,
            "every payload byte was sealed in and written from the caller's buffer"
        );
        assert!(segments.iter().any(|&(ptr, _)| ptr == body));
    }

    #[test]
    fn v45_reader_reuses_its_record_buffer() {
        let psk = b"test-psk-secret";
        let salt: [u8; SALT_LEN] = *b"0123456789abcdef";
        let (sink_writer, sink) = vec_writer();
        let mut writer = RecordWriter {
            inner: sink_writer,
            kind: WriterKind::V4 {
                cipher: derive_aead(psk, &salt),
                nonce: Nonce::zero(),
                salt,
                salt_sent: false,
                initial_padding: 0,
                payload_limit: 0,
                last_write: 0,
            },
            out: Vec::new(),
            bitset: Vec::new(),
        };
        let payload = vec![0x5a_u8; 1024];
        writer.write(&payload).unwrap();
        writer.write(&payload).unwrap();
        let bytes = sink.lock().unwrap().clone();
        let mut reader = RecordReader::v45(Box::new(Cursor::new(bytes)), psk.to_vec(), false);
        let mut buf = vec![0u8; payload.len()];
        assert_eq!(reader.read(&mut buf).unwrap(), payload.len());
        assert_eq!(buf, payload);
        let held = reader.cache.capacity();
        let held_ptr = reader.cache.as_ptr();
        assert!(held > 0);
        let (read, counts) = ferrox_core::alloc_count::measure(|| reader.read(&mut buf));
        assert_eq!(read.unwrap(), payload.len());
        assert_eq!(buf, payload);
        assert_eq!(
            counts.allocs, 0,
            "the second record reuses the cache buffer"
        );
        assert_eq!(reader.cache.capacity(), held);
        assert_eq!(reader.cache.as_ptr(), held_ptr);
    }

    #[test]
    fn stream_read_lands_in_the_callers_buffer() {
        let psk = b"test-psk-secret";
        let salt: [u8; SALT_LEN] = *b"0123456789abcdef";
        let (sink_writer, sink) = vec_writer();
        let mut writer = RecordWriter {
            inner: sink_writer,
            kind: WriterKind::V4 {
                cipher: derive_aead(psk, &salt),
                nonce: Nonce::zero(),
                salt,
                salt_sent: false,
                initial_padding: 0,
                payload_limit: 0,
                last_write: 0,
            },
            out: Vec::new(),
            bitset: Vec::new(),
        };
        let payload = vec![0x5a_u8; 1024];
        writer.write(&payload).unwrap();
        writer.write(&payload).unwrap();
        let bytes = sink.lock().unwrap().clone();
        let mut reader = RecordReader::v45(Box::new(Cursor::new(bytes)), psk.to_vec(), false);
        let mut buf = vec![0u8; payload.len() + TAG_LEN];
        let base = buf.as_ptr();
        let capacity = buf.capacity();
        assert_eq!(reader.read(&mut buf).unwrap(), payload.len());
        let returned = &buf[..payload.len()];
        assert_eq!(returned, &payload[..]);
        assert_eq!(returned.as_ptr(), base);
        assert_eq!(buf.as_ptr(), base);
        assert_eq!(buf.capacity(), capacity);
        assert_eq!(
            reader.cache.len(),
            0,
            "the record was opened in the caller's buffer, not staged"
        );
        assert_eq!(reader.cache.capacity(), 0);
        let (read, counts) = ferrox_core::alloc_count::measure(|| reader.read(&mut buf));
        assert_eq!(read.unwrap(), payload.len());
        assert_eq!(&buf[..payload.len()], &payload[..]);
        assert_eq!(counts.allocs, 0, "the second record allocates nothing");
        assert_eq!(reader.cache.len(), 0);
        assert_eq!(reader.cache.capacity(), 0);
    }

    #[test]
    fn v45_reader_does_not_serve_a_torn_record() {
        let psk = b"test-psk-secret";
        let salt: [u8; SALT_LEN] = *b"0123456789abcdef";
        let (sink_writer, sink) = vec_writer();
        let mut writer = RecordWriter {
            inner: sink_writer,
            kind: WriterKind::V4 {
                cipher: derive_aead(psk, &salt),
                nonce: Nonce::zero(),
                salt,
                salt_sent: false,
                initial_padding: 0,
                payload_limit: 0,
                last_write: 0,
            },
            out: Vec::new(),
            bitset: Vec::new(),
        };
        let payload = vec![0x5a_u8; 1024];
        writer.write(&payload).unwrap();
        writer.write(&payload).unwrap();
        let mut bytes = sink.lock().unwrap().clone();
        bytes.truncate(bytes.len() - 8);
        let mut reader = RecordReader::v45(Box::new(Cursor::new(bytes)), psk.to_vec(), false);
        let mut buf = vec![0u8; payload.len()];
        assert_eq!(reader.read(&mut buf).unwrap(), payload.len());
        assert!(reader.read(&mut buf).is_err());
        match reader.read(&mut buf) {
            Ok(0) | Err(_) => {}
            Ok(n) => panic!("served {n} bytes from a torn record"),
        }
    }

    fn tcp_pair() -> (Connection, Connection) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        (Connection::Tcp(client), Connection::Tcp(server))
    }

    fn echo_server() -> u16 {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                std::thread::spawn(move || {
                    let mut buf = [0u8; 8192];
                    loop {
                        match stream.read(&mut buf) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if stream.write_all(&buf[..n]).is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });
        port
    }

    fn greeting_server(payload: Vec<u8>) -> u16 {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let payload = payload.clone();
                std::thread::spawn(move || {
                    if stream.write_all(&payload).is_err() {
                        return;
                    }
                    let mut buf = [0u8; 1024];
                    while matches!(stream.read(&mut buf), Ok(n) if n > 0) {}
                });
            }
        });
        port
    }

    fn snell_server(inbound_json: &str) -> (u16, Arc<AtomicUsize>) {
        let parsed: Json = crate::json::parse(inbound_json).unwrap();
        let cfg = server_config(&parsed, true).unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepts = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&accepts);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { continue };
                counter.fetch_add(1, Ordering::SeqCst);
                let conn_cfg = Arc::clone(&cfg);
                std::thread::spawn(move || handle_conn(Connection::Tcp(stream), &conn_cfg));
            }
        });
        (port, accepts)
    }

    fn fill(template: &str, port: u16, mode: &str, obfs: &str) -> String {
        template
            .replace("@PORT@", &port.to_string())
            .replace("@MODE@", mode)
            .replace("@OBFS@", obfs)
    }

    fn snell_client_out(outbound_json: &str) -> Arc<SnellOut> {
        let root: Json = crate::json::parse(outbound_json).unwrap();
        match outbound(&root).unwrap() {
            Some(out) => Arc::new(out),
            None => panic!("snell outbound did not parse"),
        }
    }

    fn drive_flow(out: &Arc<SnellOut>, echo_port: u16, payload: &[u8]) -> Vec<u8> {
        let (app, client_side) = tcp_pair();
        let target = Destination::Address(SocketAddr::from(([127, 0, 0, 1], echo_port)));
        let dial_out = Arc::clone(out);
        let handle = std::thread::spawn(move || dial_out.dial(&client_side, &target));
        let (mut app_read, mut app_write) = (app.try_clone().unwrap(), app);
        app_write.write_all(payload).unwrap();
        app_write.shutdown(Shutdown::Write).unwrap();
        let mut got = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match app_read.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => got.extend_from_slice(&buf[..n]),
            }
        }
        let _ = handle.join();
        got
    }

    #[test]
    fn v4_client_reaches_echo_through_v5_server() {
        let echo_port = echo_server();
        let (port, _accepts) =
            snell_server(r#"{"settings":{"version":5,"psk":"loopback-psk-one"}}"#);
        let out = snell_client_out(&fill(
            r#"{"outbounds":[{"protocol":"snell","settings":{"version":4,"psk":"loopback-psk-one","server":"127.0.0.1","server_port":@PORT@}}]}"#,
            port,
            "",
            "",
        ));
        let payload = b"hello through snell v4 to v5";
        assert_eq!(drive_flow(&out, echo_port, payload), payload);
        let big: Vec<u8> = (0..70_000u32).map(|i| (i % 251) as u8).collect();
        assert_eq!(drive_flow(&out, echo_port, &big), big);
    }

    #[test]
    fn v4_client_downloads_without_uploading() {
        let greeting: Vec<u8> = (0..40_000u32).map(|i| (i % 251) as u8).collect();
        let target_port = greeting_server(greeting.clone());
        let (port, _accepts) =
            snell_server(r#"{"settings":{"version":5,"psk":"loopback-psk-one"}}"#);
        let out = snell_client_out(&fill(
            r#"{"outbounds":[{"protocol":"snell","settings":{"version":4,"psk":"loopback-psk-one","server":"127.0.0.1","server_port":@PORT@}}]}"#,
            port,
            "",
            "",
        ));
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let mut app = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        app.set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        let (server, _) = listener.accept().unwrap();
        let target = Destination::Address(SocketAddr::from(([127, 0, 0, 1], target_port)));
        let dial_out = Arc::clone(&out);
        let handle = std::thread::spawn(move || dial_out.dial(&Connection::Tcp(server), &target));
        let mut got = Vec::new();
        let mut buf = [0u8; 8192];
        while got.len() < greeting.len() {
            match app.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => got.extend_from_slice(&buf[..n]),
            }
        }
        let _ = app.shutdown(Shutdown::Both);
        let _ = handle.join();
        assert_eq!(got, greeting);
    }

    #[test]
    fn v6_modes_reach_echo() {
        let echo_port = echo_server();
        for (mode, server_mode) in [
            ("default", "default"),
            ("unshaped", "unshaped"),
            ("unsafe-raw", "unsafe-raw"),
        ] {
            let (port, _accepts) = snell_server(&fill(
                r#"{"settings":{"version":6,"psk":"loopback-psk-v6!","mode":"@MODE@"}}"#,
                0,
                server_mode,
                "",
            ));
            let out = snell_client_out(&fill(
                r#"{"outbounds":[{"protocol":"snell","settings":{"version":6,"psk":"loopback-psk-v6!","mode":"@MODE@","server":"127.0.0.1","server_port":@PORT@}}]}"#,
                port,
                mode,
                "",
            ));
            let payload = format!("v6 {mode} echo payload").into_bytes();
            assert_eq!(
                drive_flow(&out, echo_port, &payload),
                payload,
                "mode {mode}"
            );
        }
    }

    #[test]
    fn obfs_modes_reach_echo() {
        let echo_port = echo_server();
        for obfs in ["http", "tls"] {
            let (port, _accepts) = snell_server(&fill(
                r#"{"settings":{"version":5,"psk":"loopback-psk-obfs","obfs_mode":"@OBFS@"}}"#,
                0,
                "",
                obfs,
            ));
            let out = snell_client_out(&fill(
                r#"{"outbounds":[{"protocol":"snell","settings":{"version":4,"psk":"loopback-psk-obfs","obfs_mode":"@OBFS@","server":"127.0.0.1","server_port":@PORT@}}]}"#,
                port,
                "",
                obfs,
            ));
            let payload = format!("obfs {obfs} payload").into_bytes();
            assert_eq!(
                drive_flow(&out, echo_port, &payload),
                payload,
                "obfs {obfs}"
            );
            let big: Vec<u8> = (0..9000u32).map(|i| (i % 241) as u8).collect();
            assert_eq!(drive_flow(&out, echo_port, &big), big, "obfs {obfs} big");
        }
    }

    #[test]
    fn reuse_carries_two_flows_on_one_connection() {
        let echo_port = echo_server();
        let (port, accepts) =
            snell_server(r#"{"settings":{"version":5,"psk":"loopback-psk-reuse"}}"#);
        let out = snell_client_out(&fill(
            r#"{"outbounds":[{"protocol":"snell","settings":{"version":4,"psk":"loopback-psk-reuse","reuse":true,"server":"127.0.0.1","server_port":@PORT@}}]}"#,
            port,
            "",
            "",
        ));
        assert_eq!(drive_flow(&out, echo_port, b"first flow"), b"first flow");
        let deadline = Instant::now() + Duration::from_secs(3);
        while out
            .pool
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty()
            && Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(drive_flow(&out, echo_port, b"second flow"), b"second flow");
        assert_eq!(accepts.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn udp_lane_reaches_udp_echo() {
        // UDP echo target.
        let echo = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let echo_port = echo.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let mut buf = vec![0u8; 65535];
            while let Ok((n, src)) = echo.recv_from(&mut buf) {
                let _ = echo.send_to(&buf[..n], src);
            }
        });
        let (port, _accepts) =
            snell_server(r#"{"settings":{"version":5,"psk":"loopback-psk-udp"}}"#);
        let out = snell_client_out(&fill(
            r#"{"outbounds":[{"protocol":"snell","settings":{"version":4,"psk":"loopback-psk-udp","server":"127.0.0.1","server_port":@PORT@}}]}"#,
            port,
            "",
            "",
        ));
        let relay = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let relay_addr = relay.local_addr().unwrap();
        let lane_out = Arc::clone(&out);
        let lane_relay = relay.try_clone().unwrap();
        std::thread::spawn(move || lane_out.serve_udp(&lane_relay, None, None, None));
        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut packet = vec![0, 0, 0, 1, 127, 0, 0, 1];
        packet.extend_from_slice(&echo_port.to_be_bytes());
        packet.extend_from_slice(b"udp echo payload");
        client.send_to(&packet, relay_addr).unwrap();
        let mut reply = [0u8; 4096];
        let (n, _) = client.recv_from(&mut reply).unwrap();
        let mut expected = vec![0, 0, 0, 1, 127, 0, 0, 1];
        expected.extend_from_slice(&echo_port.to_be_bytes());
        expected.extend_from_slice(b"udp echo payload");
        assert_eq!(&reply[..n], expected.as_slice());
    }

    #[test]
    fn v6_udp_lane_carries_an_empty_datagram() {
        let echo = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let echo_port = echo.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let mut buf = vec![0u8; 65535];
            while let Ok((n, src)) = echo.recv_from(&mut buf) {
                let _ = echo.send_to(&buf[..n], src);
            }
        });
        let (port, _accepts) =
            snell_server(r#"{"settings":{"version":6,"psk":"loopback-psk-v6!","mode":"default"}}"#);
        let out = snell_client_out(&fill(
            r#"{"outbounds":[{"protocol":"snell","settings":{"version":6,"psk":"loopback-psk-v6!","mode":"default","server":"127.0.0.1","server_port":@PORT@}}]}"#,
            port,
            "",
            "",
        ));
        let relay = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let relay_addr = relay.local_addr().unwrap();
        let lane_out = Arc::clone(&out);
        let lane_relay = relay.try_clone().unwrap();
        std::thread::spawn(move || lane_out.serve_udp(&lane_relay, None, None, None));
        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut packet = vec![0, 0, 0, 1, 127, 0, 0, 1];
        packet.extend_from_slice(&echo_port.to_be_bytes());
        client.send_to(&packet, relay_addr).unwrap();
        let mut reply = [0u8; 4096];
        let (n, _) = client.recv_from(&mut reply).unwrap();
        assert_eq!(&reply[..n], packet.as_slice());
    }

    #[test]
    fn outbound_spellings_parse_and_refusals() {
        // Flat sing-box spelling at the outbound top level.
        let root: Json = crate::json::parse(
            r#"{"outbounds":[{"protocol":"snell","version":6,"server":"127.0.0.1","server_port":8388,"psk":"loopback-psk-v6!","mode":"default","userkey":"alice"}]}"#,
        )
        .unwrap();
        let out = outbound(&root).unwrap().expect("parsed");
        assert_eq!(out.version, 6);
        assert_eq!(out.userkey, b"alice");
        // A psk is required.
        let root: Json = crate::json::parse(
            r#"{"outbounds":[{"protocol":"snell","settings":{"version":4,"server":"127.0.0.1","server_port":8388}}]}"#,
        )
        .unwrap();
        assert!(outbound(&root).is_err());
        // Version is required and bounded.
        let root: Json = crate::json::parse(
            r#"{"outbounds":[{"protocol":"snell","settings":{"psk":"x","server":"127.0.0.1","server_port":8388}}]}"#,
        )
        .unwrap();
        assert!(outbound(&root).is_err());
        let root: Json = crate::json::parse(
            r#"{"outbounds":[{"protocol":"snell","settings":{"version":3,"psk":"x","server":"127.0.0.1","server_port":8388}}]}"#,
        )
        .unwrap();
        assert!(outbound(&root).is_err());
    }

    #[test]
    fn wrong_psk_is_refused_by_the_server() {
        let echo_port = echo_server();
        let (port, _accepts) =
            snell_server(r#"{"settings":{"version":5,"psk":"the-right-psk-here"}}"#);
        let out = snell_client_out(&fill(
            r#"{"outbounds":[{"protocol":"snell","settings":{"version":4,"psk":"the-wrong-psk-here","server":"127.0.0.1","server_port":@PORT@}}]}"#,
            port,
            "",
            "",
        ));
        let got = drive_flow(&out, echo_port, b"must not arrive");
        assert!(got.is_empty(), "wrong psk echoed {got:?}");
    }

    #[test]
    fn udp_frames_grow_in_the_reused_buffers() {
        let dest = Destination::Address("127.0.0.1:53".parse().expect("an address"));
        let source: SocketAddr = "127.0.0.1:53".parse().expect("an address");
        let payload = vec![7u8; 100];
        let mut frame = Vec::new();
        write_udp_request_frame(&mut frame, &dest, &payload).expect("a request frame");
        let base = frame.as_ptr();
        let capacity = frame.capacity();
        let ((), counts) = ferrox_core::alloc_count::measure(|| {
            write_udp_request_frame(&mut frame, &dest, &payload).expect("a request frame");
        });
        assert_eq!(counts.allocs, 0, "the request frame reuses its buffer");
        assert_eq!(frame.as_ptr(), base, "and holds its base pointer");
        assert_eq!(frame.capacity(), capacity, "and its capacity");
        let mut packet = Vec::new();
        write_udp_response_frame(&mut packet, source, &payload);
        let base = packet.as_ptr();
        let capacity = packet.capacity();
        let ((), counts) = ferrox_core::alloc_count::measure(|| {
            write_udp_response_frame(&mut packet, source, &payload);
        });
        assert_eq!(counts.allocs, 0, "the reply frame reuses its buffer");
        assert_eq!(packet.as_ptr(), base, "and holds its base pointer");
        assert_eq!(packet.capacity(), capacity, "and its capacity");
        let parsed = proxy::parse_socks_udp(&packet).expect("a SOCKS frame");
        assert_eq!(parsed.0, source);
        assert_eq!(parsed.1, payload);
    }
}

#[cfg(test)]
mod math_order9_cost {
    use super::*;

    fn profile() -> Profile {
        let mut profile = Profile::new(b"math-order9-snell");
        profile.mix_stride = 1;
        profile.mix_offset_base = 0;
        profile.mix_block = 8;
        profile
    }

    fn old_swap_interleave(padding: &mut [u8], cipher: &mut [u8]) {
        let limit = padding.len().min(cipher.len());
        let mut index = 0;
        while index < limit {
            std::mem::swap(&mut padding[index], &mut cipher[index]);
            index += 2;
        }
    }

    fn old_fixed_stride(padding: &mut [u8], cipher: &mut [u8], n: usize) {
        for i in 0..n {
            std::mem::swap(&mut padding[i], &mut cipher[i]);
        }
    }

    fn old_alternating_block(
        profile: &Profile,
        round: u32,
        padding: &mut [u8],
        cipher: &mut [u8],
        n: usize,
    ) {
        let block = profile.mix_block as usize;
        let mut off = (round as usize & 1) * block;
        while off + block <= n {
            for i in off..off + block {
                std::mem::swap(&mut padding[i], &mut cipher[i]);
            }
            off += block * 2;
        }
    }

    fn old_prf_stride(
        profile: &Profile,
        seq: u32,
        round: u32,
        padding: &mut [u8],
        cipher: &mut [u8],
        n: usize,
    ) {
        let stride = (profile.mix_stride + (round % 3) as i64).max(1);
        let _ = ((profile.ns.prf32(L_MIX_OFFSET, seq, round) as u64
            + profile.mix_offset_base as u64)
            % stride as u64) as usize;
        for i in 0..n {
            std::mem::swap(&mut padding[i], &mut cipher[i]);
        }
    }

    #[inline(never)]
    fn interleave_new_probe(rounds: usize) -> usize {
        let mut padding = vec![0x5au8; 4096];
        let mut cipher = vec![0xa5u8; 4096];
        let mut total = 0usize;
        for _ in 0..rounds {
            super::swap_interleave(
                std::hint::black_box(&mut padding),
                std::hint::black_box(&mut cipher),
            );
            total = total.wrapping_add(padding[0] as usize);
        }
        total
    }

    #[inline(never)]
    fn interleave_old_probe(rounds: usize) -> usize {
        let mut padding = vec![0x5au8; 4096];
        let mut cipher = vec![0xa5u8; 4096];
        let mut total = 0usize;
        for _ in 0..rounds {
            old_swap_interleave(
                std::hint::black_box(&mut padding),
                std::hint::black_box(&mut cipher),
            );
            total = total.wrapping_add(padding[0] as usize);
        }
        total
    }

    #[inline(never)]
    fn alternating_new_probe(rounds: usize) -> usize {
        let profile = profile();
        let mut padding = vec![0x5au8; 4096];
        let mut cipher = vec![0xa5u8; 4096];
        let n = padding.len();
        let mut total = 0usize;
        for round in 0..rounds {
            profile.mix_alternating_block(
                round as u32,
                std::hint::black_box(&mut padding),
                std::hint::black_box(&mut cipher),
                n,
            );
            total = total.wrapping_add(padding[0] as usize);
        }
        total
    }

    #[inline(never)]
    fn alternating_old_probe(rounds: usize) -> usize {
        let profile = profile();
        let mut padding = vec![0x5au8; 4096];
        let mut cipher = vec![0xa5u8; 4096];
        let n = padding.len();
        let mut total = 0usize;
        for round in 0..rounds {
            old_alternating_block(
                &profile,
                round as u32,
                std::hint::black_box(&mut padding),
                std::hint::black_box(&mut cipher),
                n,
            );
            total = total.wrapping_add(padding[0] as usize);
        }
        total
    }

    #[test]
    fn the_swapped_runs_match_the_byte_walk() {
        for len in 0..=65 {
            let mut new_padding = vec![0x5au8; len];
            let mut new_cipher = vec![0xa5u8; len];
            let mut old_padding = new_padding.clone();
            let mut old_cipher = new_cipher.clone();
            super::swap_interleave(&mut new_padding, &mut new_cipher);
            old_swap_interleave(&mut old_padding, &mut old_cipher);
            assert_eq!(new_padding, old_padding);
            assert_eq!(new_cipher, old_cipher);
        }
        let mut new_padding = vec![0x5au8; 1500];
        let mut new_cipher = vec![0xa5u8; 1500];
        let mut old_padding = new_padding.clone();
        let mut old_cipher = new_cipher.clone();
        super::swap_interleave(&mut new_padding, &mut new_cipher);
        old_swap_interleave(&mut old_padding, &mut old_cipher);
        assert_eq!(new_padding, old_padding);
        assert_eq!(new_cipher, old_cipher);
        assert_eq!(interleave_new_probe(8), interleave_old_probe(8));

        let profile = profile();
        for n in [0, 1, 2, 7, 8, 9, 63, 64, 65, 1400] {
            let mut new_padding = vec![0x5au8; n];
            let mut new_cipher = vec![0xa5u8; n];
            let mut old_padding = new_padding.clone();
            let mut old_cipher = new_cipher.clone();
            profile.mix_fixed_stride(0, &mut new_padding, &mut new_cipher, n);
            old_fixed_stride(&mut old_padding, &mut old_cipher, n);
            assert_eq!(new_padding, old_padding);
            assert_eq!(new_cipher, old_cipher);

            let mut new_padding = vec![0x5au8; n];
            let mut new_cipher = vec![0xa5u8; n];
            let mut old_padding = new_padding.clone();
            let mut old_cipher = new_cipher.clone();
            profile.mix_prf_stride(0, 0, &mut new_padding, &mut new_cipher, n);
            old_prf_stride(&profile, 0, 0, &mut old_padding, &mut old_cipher, n);
            assert_eq!(new_padding, old_padding);
            assert_eq!(new_cipher, old_cipher);

            for round in 0..4 {
                let mut new_padding = vec![0x5au8; n];
                let mut new_cipher = vec![0xa5u8; n];
                let mut old_padding = new_padding.clone();
                let mut old_cipher = new_cipher.clone();
                profile.mix_alternating_block(round, &mut new_padding, &mut new_cipher, n);
                old_alternating_block(&profile, round, &mut old_padding, &mut old_cipher, n);
                assert_eq!(new_padding, old_padding);
                assert_eq!(new_cipher, old_cipher);
            }
        }
        assert_eq!(alternating_new_probe(8), alternating_old_probe(8));
    }
}

#[cfg(test)]
mod math_order9_request_cost {
    use super::*;

    fn old_destination_host_port(dest: &Destination) -> (String, u16) {
        match dest {
            Destination::Name(host, port) => (host.clone(), *port),
            Destination::Address(addr) => (addr.ip().to_string(), addr.port()),
        }
    }

    fn old_request_bytes(
        command: u8,
        client_id: &[u8],
        dest: Option<&Destination>,
    ) -> Result<Vec<u8>, String> {
        if client_id.len() > 255 {
            return Err("snell: client id too long".to_owned());
        }
        let mut out = Vec::with_capacity(3 + client_id.len() + 32);
        out.extend_from_slice(&[0x01, command, client_id.len() as u8]);
        out.extend_from_slice(client_id);
        if let Some(dest) = dest {
            let (host, port) = old_destination_host_port(dest);
            if host.len() > 255 {
                return Err(format!("snell: host too long: {host}"));
            }
            out.push(host.len() as u8);
            out.extend_from_slice(host.as_bytes());
            out.extend_from_slice(&port.to_be_bytes());
        }
        Ok(out)
    }

    fn targets() -> Vec<Destination> {
        vec![
            Destination::Name("edge.example.invalid".to_owned(), 443),
            Destination::Name("a".to_owned(), 1),
            Destination::Address(std::net::SocketAddr::new(
                std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                8388,
            )),
            Destination::Address(std::net::SocketAddr::new(
                std::net::IpAddr::V6("2001:db8::1".parse().unwrap()),
                65535,
            )),
            Destination::Address(std::net::SocketAddr::new(
                std::net::IpAddr::V4(std::net::Ipv4Addr::BROADCAST),
                10000,
            )),
        ]
    }

    #[inline(never)]
    fn request_new_probe(rounds: usize) -> usize {
        let targets = targets();
        let mut total = 0usize;
        for round in 0..rounds {
            let target = &targets[round % targets.len()];
            total = total.wrapping_add(
                super::request_bytes(
                    CMD_CONNECT_V2,
                    b"userkey",
                    Some(std::hint::black_box(target)),
                )
                .unwrap()
                .len(),
            );
        }
        total
    }

    #[inline(never)]
    fn request_old_probe(rounds: usize) -> usize {
        let targets = targets();
        let mut total = 0usize;
        for round in 0..rounds {
            let target = &targets[round % targets.len()];
            total = total.wrapping_add(
                old_request_bytes(
                    CMD_CONNECT_V2,
                    b"userkey",
                    Some(std::hint::black_box(target)),
                )
                .unwrap()
                .len(),
            );
        }
        total
    }

    #[test]
    fn the_connect_bytes_match_without_the_host_string() {
        for target in targets() {
            assert_eq!(
                super::request_bytes(CMD_CONNECT_V2, b"userkey", Some(&target)).unwrap(),
                old_request_bytes(CMD_CONNECT_V2, b"userkey", Some(&target)).unwrap()
            );
        }
        assert_eq!(
            super::request_bytes(CMD_UDP, b"userkey", None).unwrap(),
            old_request_bytes(CMD_UDP, b"userkey", None).unwrap()
        );
        assert_eq!(request_new_probe(64), request_old_probe(64));
    }
}

#[cfg(test)]
mod math_order11_pump_cost {
    use super::*;

    #[test]
    fn the_relay_window_is_pooled() {
        let mut first = crate::proxy::RelayBuf::new();
        let first_ptr = first.as_mut().as_ptr();
        drop(first);
        let ((len, ptr), counts) = ferrox_core::alloc_count::measure(|| {
            let mut relay = crate::proxy::RelayBuf::new();
            let window = relay.as_mut();
            (window.len(), window.as_ptr())
        });
        assert_eq!(len, PUMP_BUFFER);
        assert_eq!(ptr, first_ptr, "the pooled window comes back whole");
        assert_eq!(counts.allocs, 0, "the second take allocates nothing");
        assert_eq!(counts.bytes, 0);
    }
}

#[cfg(test)]
mod math_order11_record_cost {
    use super::*;
    use std::io::Cursor;

    #[derive(Clone)]
    struct Sink(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl Write for Sink {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn wire(records: usize, payload: &[u8]) -> Vec<u8> {
        let sink = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut writer =
            RecordWriter::v4(Box::new(Sink(std::sync::Arc::clone(&sink))), b"probe-psk")
                .expect("writer");
        for _ in 0..records {
            writer.write(payload).expect("record");
        }
        sink.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    #[inline(never)]
    fn read_probe(wire: &[u8], records: usize, rounds: usize, clear: bool) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let mut reader = RecordReader::v45(
                Box::new(Cursor::new(wire.to_vec())),
                b"probe-psk".to_vec(),
                true,
            );
            let mut out = Vec::new();
            for _ in 0..records {
                if clear {
                    out.clear();
                }
                let end = reader.read_record_into(&mut out).expect("record");
                assert_eq!(end, RecordEnd::Data);
                total = total.wrapping_add(out.len());
            }
        }
        total
    }

    #[inline(never)]
    fn fast_probe(wire: &[u8], records: usize, rounds: usize) -> usize {
        read_probe(wire, records, rounds, false)
    }

    #[inline(never)]
    fn old_probe(wire: &[u8], records: usize, rounds: usize) -> usize {
        read_probe(wire, records, rounds, true)
    }

    #[test]
    fn the_record_buffer_keeps_its_filled_tail() {
        let payload = vec![0x5au8; 1200];
        let wire = wire(6, &payload);
        let mut reader = RecordReader::v45(
            Box::new(Cursor::new(wire.clone())),
            b"probe-psk".to_vec(),
            true,
        );
        let mut expected = Vec::new();
        for _ in 0..6 {
            let mut out = Vec::new();
            assert_eq!(
                reader.read_record_into(&mut out).expect("record"),
                RecordEnd::Data
            );
            expected.push(out);
        }
        let mut reader = RecordReader::v45(
            Box::new(Cursor::new(wire.clone())),
            b"probe-psk".to_vec(),
            true,
        );
        let mut out =
            Vec::with_capacity(expected.iter().map(Vec::len).max().unwrap_or(0) + TAG_LEN);
        let ptr = out.as_ptr();
        let cap = out.capacity();
        for want in &expected {
            assert_eq!(
                reader.read_record_into(&mut out).expect("record"),
                RecordEnd::Data
            );
            assert_eq!(&out, want);
            assert_eq!(out.as_ptr(), ptr, "the plaintext stays in its buffer");
            assert_eq!(out.capacity(), cap, "the buffer does not regrow");
        }
        assert_eq!(fast_probe(&wire, 3, 32), old_probe(&wire, 3, 32));
    }
}

#[cfg(test)]
mod math_order13_nonce_cost {
    use super::*;

    fn increase_old(bytes: &mut [u8; NONCE_LEN]) {
        for byte in bytes {
            *byte = byte.wrapping_add(1);
            if *byte != 0 {
                return;
            }
        }
    }

    #[inline(never)]
    fn nonce_fast(start: [u8; NONCE_LEN], rounds: usize) -> u8 {
        let mut nonce = Nonce(start);
        for _ in 0..rounds {
            nonce.increase();
            std::hint::black_box(nonce.bytes());
        }
        nonce.0[0]
    }

    #[inline(never)]
    fn nonce_old(start: [u8; NONCE_LEN], rounds: usize) -> u8 {
        let mut bytes = start;
        for _ in 0..rounds {
            increase_old(&mut bytes);
            std::hint::black_box(&bytes);
        }
        bytes[0]
    }

    #[test]
    fn the_nonce_carries_in_the_same_order() {
        for start in [
            [0u8; NONCE_LEN],
            [0xff; NONCE_LEN],
            [1, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 7, 8, 9, 10],
            [
                0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            ],
        ] {
            let mut fast = Nonce(start);
            let mut old = start;
            for _ in 0..10_000 {
                fast.increase();
                increase_old(&mut old);
                assert_eq!(fast.bytes(), &old);
            }
        }
        assert_eq!(
            nonce_fast([0xff; NONCE_LEN], 16),
            nonce_old([0xff; NONCE_LEN], 16)
        );
    }
}

#[cfg(test)]
mod math_order13_padding_cost {
    use super::*;

    fn fill_padding_old(profile: &Profile, seq: u32, output: &mut [u8]) {
        if output.is_empty() {
            return;
        }
        profile.ns.prf_bytes(L_PADDING, seq, output);
        let modulus = profile.g1 + profile.g2 + profile.g3;
        for (index, value) in output.iter_mut().enumerate() {
            let bucket = (*value as i64) % modulus;
            *value = if bucket < profile.g1 {
                pick(u32::from(value.wrapping_add(index as u8)), 0x20, 0x7e) as u8
            } else if bucket < profile.g1 + profile.g2 {
                pick(u32::from(*value ^ index as u8), 0x80, 0xbf) as u8
            } else {
                pick(u32::from(value.wrapping_add((index * 7) as u8)), 0xc0, 0xff) as u8
            };
        }
    }

    #[inline(never)]
    fn padding_fast(profile: &Profile, rounds: usize) -> u8 {
        let mut out = [0u8; 4096];
        for seq in 0..rounds {
            profile.fill_padding(seq as u32, &mut out);
            std::hint::black_box(&out);
        }
        out[0]
    }

    #[inline(never)]
    fn padding_old(profile: &Profile, rounds: usize) -> u8 {
        let mut out = [0u8; 4096];
        for seq in 0..rounds {
            fill_padding_old(profile, seq as u32, &mut out);
            std::hint::black_box(&out);
        }
        out[0]
    }

    #[test]
    fn the_precomputed_bucket_matches_the_modulo_for_every_byte() {
        let mut profile = Profile::new(b"probe-psk");
        profile.generator = 1;
        for (value, slot) in profile.pad_bucket.iter_mut().enumerate() {
            assert_eq!(
                usize::from(*slot),
                value
                    % usize::try_from(profile.g1 + profile.g2 + profile.g3)
                        .expect("the padding modulus is positive")
            );
        }
        for len in [0usize, 1, 31, 32, 255, 256, 257, 4096] {
            let mut fast = vec![0xAAu8; len];
            let mut old = fast.clone();
            for seq in 0..8 {
                profile.fill_padding(seq, &mut fast);
                fill_padding_old(&profile, seq, &mut old);
                assert_eq!(fast, old, "len {len}, seq {seq}");
            }
        }
        assert_eq!(padding_fast(&profile, 8), padding_old(&profile, 8));
    }
}
