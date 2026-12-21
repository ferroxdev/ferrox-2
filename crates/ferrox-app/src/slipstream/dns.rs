//! DNS carrier: a QUIC packet rides in the query name and returns in TXT records.

use super::Res;

const TYPE_TXT: u16 = 16;
const TYPE_SOA: u16 = 6;
const TYPE_OPT: u16 = 41;
const CLASS_IN: u16 = 1;
const HDR: usize = 12;
const OPT_LEN: usize = 11;
const MAX_LABEL: usize = 63;
const MAX_NAME: usize = 255;
const INLINE_DOTS: usize = 57;
const EDNS_PAYLOAD: u16 = 1232;
const EDNS_LARGE: u16 = 4096;
const RCODE_FORMAT: u8 = 1;
const RCODE_SERVER: u8 = 2;
const RCODE_NAME: u8 = 3;
const BASE32_BATCH_PREFIX: u8 = b'0';
const BASE64_CI_PREFIX: u8 = b'8';
const BASE64_CI_BATCH_PREFIX: u8 = b'1';
const BASE64_CI_TCP_BATCH_PREFIX: u8 = b'!';
const COBS255_BATCH_PREFIX: u8 = b'_';
const COBS255_TCP_BATCH_PREFIX: u8 = b'~';
const COBS_DELIM: u8 = b'.';

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Encoding {
    #[default]
    Base32,
    Base64Ci,
    Cobs255,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct QueryFormat {
    pub(super) encoding: Encoding,
    pub(super) batch: bool,
    pub(super) tcp_batch: bool,
}

impl Default for QueryFormat {
    fn default() -> Self {
        Self {
            encoding: Encoding::Base32,
            batch: false,
            tcp_batch: false,
        }
    }
}

pub(super) const BASE64_CI_ALPHABET: &[u8; 64] =
    b"abcdefghijklmnopqrstuvwxyz0123456789-_!#$%&()*+,/:;<=>?@[]^{|}~`";

const BASE64_CI_DECODE: [u8; 256] = {
    let mut table = [0xffu8; 256];
    let mut index = 0usize;
    while index < 64 {
        let byte = BASE64_CI_ALPHABET[index];
        table[byte as usize] = index as u8;
        if byte >= b'a' && byte <= b'z' {
            table[(byte - b'a' + b'A') as usize] = index as u8;
        }
        index += 1;
    }
    table
};

pub(super) struct Zone {
    labels: Vec<Vec<u8>>,
    wire_len: usize,
}

impl Zone {
    pub(super) fn parse(input: &str) -> Res<Self> {
        let text = input.trim().trim_end_matches('.').to_ascii_lowercase();
        if text.is_empty() {
            return Err("slipstream: empty zone".to_owned());
        }
        if !text.bytes().all(|b| (b'!'..=b'~').contains(&b)) {
            return Err("slipstream: zone must be printable ASCII".to_owned());
        }
        let mut labels = Vec::new();
        for label in text.split('.') {
            if label.is_empty() || label.len() > MAX_LABEL {
                return Err("slipstream: bad zone".to_owned());
            }
            labels.push(label.as_bytes().to_vec());
        }
        let wire_len = labels.iter().map(|label| label.len() + 1).sum::<usize>() + 1;
        let zone = Zone { labels, wire_len };
        if zone.max_packet() < super::engine::MIN_INITIAL_DATAGRAM {
            return Err("slipstream: zone too long to carry a QUIC packet".to_owned());
        }
        Ok(zone)
    }

    pub(super) fn parse_list(input: &str) -> Res<Vec<Self>> {
        let mut zones = Vec::new();
        for part in input.split(',') {
            let zone = Self::parse(part)?;
            if !zones
                .iter()
                .any(|existing: &Zone| existing.labels == zone.labels)
            {
                zones.push(zone);
            }
        }
        if zones.is_empty() {
            return Err("slipstream: empty zone".to_owned());
        }
        Ok(zones)
    }

    pub(super) fn max_packet(&self) -> usize {
        let mut low = 0usize;
        let mut high = 1024usize;
        while low < high {
            let mid = (low + high).div_ceil(2);
            let encoded = (mid * 8).div_ceil(5);
            let labels = if encoded == 0 {
                0
            } else {
                (encoded - 1) / INLINE_DOTS + 1
            };
            if encoded + labels + self.wire_len <= MAX_NAME {
                low = mid;
            } else {
                high = mid - 1;
            }
        }
        low
    }

    pub(super) fn max_packet_for(&self, format: QueryFormat) -> usize {
        if format.encoding == Encoding::Base32 && !format.batch {
            return self.max_packet();
        }
        let mut low = 0usize;
        let mut high = 1024usize;
        while low < high {
            let mid = (low + high).div_ceil(2);
            let chars = match format.encoding {
                Encoding::Base32 => (mid * 8).div_ceil(5) + 1,
                Encoding::Base64Ci => (mid * 8).div_ceil(6) + 1,
                Encoding::Cobs255 => mid + mid.div_ceil(254) + 2,
            };
            let labels = if chars == 0 {
                0
            } else {
                (chars - 1) / INLINE_DOTS + 1
            };
            if chars + labels + self.wire_len <= MAX_NAME {
                low = mid;
            } else {
                high = mid - 1;
            }
        }
        low
    }

    fn append(&self, wire: &mut Vec<u8>) {
        for label in &self.labels {
            wire.push(label.len() as u8);
            wire.extend_from_slice(label);
        }
        wire.push(0);
    }
}

fn append_opt(buf: &mut Vec<u8>, size: u16) {
    buf.push(0);
    buf.extend_from_slice(&TYPE_OPT.to_be_bytes());
    buf.extend_from_slice(&size.to_be_bytes());
    buf.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
}

const BASE32: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

const fn base32_table() -> [u8; 256] {
    let mut table = [0xffu8; 256];
    let mut index = 0usize;
    while index < 26 {
        table[b'a' as usize + index] = index as u8;
        table[b'A' as usize + index] = index as u8;
        index += 1;
    }
    index = 0;
    while index < 6 {
        table[b'2' as usize + index] = (26 + index) as u8;
        index += 1;
    }
    table[b'.' as usize] = 0xfe;
    table
}

const BASE32_DECODE: [u8; 256] = base32_table();

#[inline]
fn encode_block(bits: u64) -> [u8; 8] {
    [
        BASE32[((bits >> 35) & 31) as usize],
        BASE32[((bits >> 30) & 31) as usize],
        BASE32[((bits >> 25) & 31) as usize],
        BASE32[((bits >> 20) & 31) as usize],
        BASE32[((bits >> 15) & 31) as usize],
        BASE32[((bits >> 10) & 31) as usize],
        BASE32[((bits >> 5) & 31) as usize],
        BASE32[(bits & 31) as usize],
    ]
}

fn base32_encode(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity((payload.len() * 8).div_ceil(5));
    let (chunks, rest) = payload.as_chunks::<5>();
    for chunk in chunks {
        let bits = u64::from(chunk[0]) << 32
            | u64::from(chunk[1]) << 24
            | u64::from(chunk[2]) << 16
            | u64::from(chunk[3]) << 8
            | u64::from(chunk[4]);
        out.extend_from_slice(&encode_block(bits));
    }
    if !rest.is_empty() {
        let mut block = [0u8; 5];
        block[..rest.len()].copy_from_slice(rest);
        let bits = u64::from(block[0]) << 32
            | u64::from(block[1]) << 24
            | u64::from(block[2]) << 16
            | u64::from(block[3]) << 8
            | u64::from(block[4]);
        for index in 0..(rest.len() * 8).div_ceil(5) {
            out.push(BASE32[((bits >> (35 - index * 5)) & 31) as usize]);
        }
    }
    out
}

fn base32_decode(encoded: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(encoded.len() * 5 / 8);
    let mut acc = 0u64;
    let mut bits = 0u32;
    for &byte in encoded {
        let value = BASE32_DECODE[byte as usize];
        if value == 0xfe {
            continue;
        }
        if value == 0xff {
            return None;
        }
        acc = (acc << 5) | u64::from(value);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

fn base32_decode_labels(labels: &[&[u8]]) -> Option<Vec<u8>> {
    let chars = labels.iter().map(|label| label.len()).sum::<usize>();
    let mut out = Vec::with_capacity(chars * 5 / 8);
    let mut acc = 0u64;
    let mut bits = 0u32;
    for label in labels {
        let mut i = 0usize;
        while i < label.len() {
            if bits == 0 && i + 8 <= label.len() {
                let block = &label[i..i + 8];
                let a = u64::from(BASE32_DECODE[block[0] as usize]);
                let b = u64::from(BASE32_DECODE[block[1] as usize]);
                let c = u64::from(BASE32_DECODE[block[2] as usize]);
                let d = u64::from(BASE32_DECODE[block[3] as usize]);
                let e = u64::from(BASE32_DECODE[block[4] as usize]);
                let f = u64::from(BASE32_DECODE[block[5] as usize]);
                let g = u64::from(BASE32_DECODE[block[6] as usize]);
                let h = u64::from(BASE32_DECODE[block[7] as usize]);
                if (a | b | c | d | e | f | g | h) < 32 {
                    out.extend_from_slice(&[
                        ((a << 3) | (b >> 2)) as u8,
                        ((b << 6) | (c << 1) | (d >> 4)) as u8,
                        ((d << 4) | (e >> 1)) as u8,
                        ((e << 7) | (f << 2) | (g >> 3)) as u8,
                        ((g << 5) | h) as u8,
                    ]);
                    i += 8;
                    continue;
                }
            }
            let value = BASE32_DECODE[label[i] as usize];
            i += 1;
            if value == 0xfe {
                continue;
            }
            if value == 0xff {
                return None;
            }
            acc = (acc << 5) | u64::from(value);
            bits += 5;
            if bits >= 8 {
                bits -= 8;
                out.push((acc >> bits) as u8);
            }
        }
    }
    Some(out)
}

fn base64_ci_encode(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity((payload.len() * 8).div_ceil(6));
    let mut acc = 0u32;
    let mut bits = 0u32;
    for &byte in payload {
        acc = (acc << 8) | u32::from(byte);
        bits += 8;
        while bits >= 6 {
            bits -= 6;
            out.push(BASE64_CI_ALPHABET[((acc >> bits) & 0x3f) as usize]);
        }
    }
    if bits > 0 {
        out.push(BASE64_CI_ALPHABET[((acc << (6 - bits)) & 0x3f) as usize]);
    }
    out
}

fn base64_ci_decode(encoded: &[u8]) -> Option<Vec<u8>> {
    if encoded.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(encoded.len() * 6 / 8);
    let mut acc = 0u32;
    let mut bits = 0u32;
    for &byte in encoded {
        let value = BASE64_CI_DECODE[byte as usize];
        if value == 0xff {
            return None;
        }
        acc = (acc << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

fn cobs255_encode(payload: &[u8]) -> Vec<u8> {
    if payload.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(payload.len() + payload.len() / 254 + 2);
    let mut code_at = 0usize;
    out.push(0);
    let mut code = 1u8;
    for &raw in payload {
        let byte = raw ^ COBS_DELIM;
        if byte == 0 {
            out[code_at] = code ^ COBS_DELIM;
            code_at = out.len();
            out.push(0);
            code = 1;
        } else {
            out.push(raw);
            code = code.wrapping_add(1);
            if code == 0xff {
                out[code_at] = code ^ COBS_DELIM;
                code_at = out.len();
                out.push(0);
                code = 1;
            }
        }
    }
    out[code_at] = code ^ COBS_DELIM;
    out
}

fn cobs255_decode(encoded: &[u8]) -> Option<Vec<u8>> {
    if encoded.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(encoded.len());
    let mut index = 0usize;
    while index < encoded.len() {
        let code = encoded[index] ^ COBS_DELIM;
        if code == 0 {
            return None;
        }
        index += 1;
        let run = usize::from(code - 1);
        if index + run > encoded.len() {
            return None;
        }
        for &raw in &encoded[index..index + run] {
            if raw == COBS_DELIM {
                return None;
            }
            out.push(raw);
        }
        index += run;
        if code < 0xff && index < encoded.len() {
            out.push(COBS_DELIM);
        }
    }
    Some(out)
}

pub(super) fn append_query(txn: u16, payload: &[u8], zone: &Zone) -> Res<Vec<u8>> {
    let mut wire = Vec::new();
    append_query_into(txn, payload, zone, &mut wire)?;
    Ok(wire)
}

#[inline]
fn push_label_char(wire: &mut Vec<u8>, label_pos: &mut usize, label_chars: &mut usize, byte: u8) {
    wire.push(byte);
    *label_chars += 1;
    if *label_chars == INLINE_DOTS {
        wire[*label_pos] = *label_chars as u8;
        *label_pos = wire.len();
        wire.push(0);
        *label_chars = 0;
    }
}

pub(super) fn append_query_into(
    txn: u16,
    payload: &[u8],
    zone: &Zone,
    wire: &mut Vec<u8>,
) -> Res<()> {
    append_query_with(txn, payload, zone, QueryFormat::default(), wire)
}

pub(super) fn append_query_with(
    txn: u16,
    payload: &[u8],
    zone: &Zone,
    format: QueryFormat,
    wire: &mut Vec<u8>,
) -> Res<()> {
    if format.encoding == Encoding::Base32 && !format.batch {
        return append_base32_legacy(txn, payload, zone, wire);
    }
    let (prefix, encoded) = match format.encoding {
        Encoding::Base32 => (Some(BASE32_BATCH_PREFIX), base32_encode(payload)),
        Encoding::Base64Ci => {
            let prefix = if format.batch {
                if format.tcp_batch {
                    BASE64_CI_TCP_BATCH_PREFIX
                } else {
                    BASE64_CI_BATCH_PREFIX
                }
            } else {
                BASE64_CI_PREFIX
            };
            (Some(prefix), base64_ci_encode(payload))
        }
        Encoding::Cobs255 => (
            Some(if format.tcp_batch {
                COBS255_TCP_BATCH_PREFIX
            } else {
                COBS255_BATCH_PREFIX
            }),
            cobs255_encode(payload),
        ),
    };
    let chars_len = encoded.len() + usize::from(prefix.is_some());
    let labels = if chars_len == 0 {
        0
    } else {
        (chars_len - 1) / INLINE_DOTS + 1
    };
    let wire_name = chars_len + labels + zone.wire_len;
    if wire_name > MAX_NAME {
        return Err("slipstream: query name is too long".to_owned());
    }
    wire.clear();
    wire.reserve(HDR + wire_name + 4 + OPT_LEN);
    wire.extend_from_slice(&txn.to_be_bytes());
    wire.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 1]);
    let mut chars = Vec::with_capacity(chars_len);
    if let Some(prefix) = prefix {
        chars.push(prefix);
    }
    chars.extend_from_slice(&encoded);
    for chunk in chars.chunks(INLINE_DOTS) {
        wire.push(chunk.len() as u8);
        wire.extend_from_slice(chunk);
    }
    zone.append(wire);
    wire.extend_from_slice(&TYPE_TXT.to_be_bytes());
    wire.extend_from_slice(&CLASS_IN.to_be_bytes());
    append_opt(
        wire,
        if format.batch {
            EDNS_LARGE
        } else {
            EDNS_PAYLOAD
        },
    );
    Ok(())
}

fn append_base32_legacy(txn: u16, payload: &[u8], zone: &Zone, wire: &mut Vec<u8>) -> Res<()> {
    let encoded_len = (payload.len() * 8).div_ceil(5);
    let encoded_labels = if encoded_len == 0 {
        0
    } else {
        (encoded_len - 1) / INLINE_DOTS + 1
    };
    let wire_name = encoded_len + encoded_labels + zone.wire_len;
    if wire_name > MAX_NAME {
        return Err("slipstream: query name is too long".to_owned());
    }
    wire.clear();
    wire.reserve(HDR + wire_name + 4 + OPT_LEN);
    wire.extend_from_slice(&txn.to_be_bytes());
    wire.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 1]);
    if encoded_len > 0 {
        let mut label_pos = wire.len();
        wire.push(0);
        let mut label_chars = 0usize;
        let (chunks, rest) = payload.as_chunks::<5>();
        for chunk in chunks {
            let bits = u64::from(chunk[0]) << 32
                | u64::from(chunk[1]) << 24
                | u64::from(chunk[2]) << 16
                | u64::from(chunk[3]) << 8
                | u64::from(chunk[4]);
            let block = encode_block(bits);
            if label_chars + 8 <= INLINE_DOTS {
                wire.extend_from_slice(&block);
                label_chars += 8;
                if label_chars == INLINE_DOTS {
                    wire[label_pos] = label_chars as u8;
                    label_pos = wire.len();
                    wire.push(0);
                    label_chars = 0;
                }
            } else {
                for &byte in &block {
                    push_label_char(wire, &mut label_pos, &mut label_chars, byte);
                }
            }
        }
        if !rest.is_empty() {
            let mut block = [0u8; 5];
            block[..rest.len()].copy_from_slice(rest);
            let bits = u64::from(block[0]) << 32
                | u64::from(block[1]) << 24
                | u64::from(block[2]) << 16
                | u64::from(block[3]) << 8
                | u64::from(block[4]);
            for index in 0..(rest.len() * 8).div_ceil(5) {
                let byte = BASE32[((bits >> (35 - index * 5)) & 31) as usize];
                push_label_char(wire, &mut label_pos, &mut label_chars, byte);
            }
        }
        if label_chars == 0 {
            wire.pop();
        } else {
            wire[label_pos] = label_chars as u8;
        }
    }
    zone.append(wire);
    wire.extend_from_slice(&TYPE_TXT.to_be_bytes());
    wire.extend_from_slice(&CLASS_IN.to_be_bytes());
    append_opt(wire, EDNS_PAYLOAD);
    Ok(())
}

pub(super) struct Query<'a> {
    pub(super) txn: u16,
    pub(super) question: &'a [u8],
    pub(super) payload: Vec<u8>,
    pub(super) rd: bool,
    pub(super) cd: bool,
    pub(super) udp_size: usize,
    pub(super) batch: bool,
    pub(super) tcp_batch: bool,
}

pub(super) struct Rejected<'a> {
    pub(super) txn: u16,
    pub(super) question: &'a [u8],
    pub(super) rd: bool,
    pub(super) cd: bool,
    pub(super) rcode: u8,
}

pub(super) struct Probe<'a> {
    pub(super) txn: u16,
    pub(super) question: &'a [u8],
    pub(super) payload: Vec<u8>,
    pub(super) rd: bool,
    pub(super) cd: bool,
    pub(super) udp_size: usize,
    pub(super) size: usize,
}

pub(super) enum Incoming<'a> {
    Query(Query<'a>),
    Rejected(Rejected<'a>),
    Probe(Probe<'a>),
}

pub(super) fn parse_query<'a>(message: &'a [u8], zone: &Zone) -> Option<Incoming<'a>> {
    parse_query_zones(message, std::slice::from_ref(zone))
}

pub(super) fn parse_query_zones<'a>(message: &'a [u8], zones: &[Zone]) -> Option<Incoming<'a>> {
    if message.len() < HDR || message[2] & 0x80 != 0 {
        return None;
    }
    let txn = u16::from_be_bytes([message[0], message[1]]);
    let rd = message[2] & 0x01 != 0;
    let cd = message[3] & 0x10 != 0;
    let qdcount = u16::from_be_bytes([message[4], message[5]]);
    if qdcount == 0 {
        return Some(Incoming::Rejected(Rejected {
            txn,
            question: &[],
            rd,
            cd,
            rcode: RCODE_FORMAT,
        }));
    }
    let question_start = HDR;
    let mut at = HDR;
    let mut labels: [&[u8]; 128] = [&[]; 128];
    let mut label_count = 0usize;
    loop {
        let len = usize::from(*message.get(at)?);
        at += 1;
        if len == 0 {
            break;
        }
        if len > MAX_LABEL || at + len > message.len() || label_count >= labels.len() {
            return None;
        }
        labels[label_count] = &message[at..at + len];
        label_count += 1;
        at += len;
    }
    let labels = &labels[..label_count];
    if at + 4 > message.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([message[at], message[at + 1]]);
    let qclass = u16::from_be_bytes([message[at + 2], message[at + 3]]);
    at += 4;
    let question = &message[question_start..at];
    if qdcount != 1 {
        return Some(Incoming::Rejected(Rejected {
            txn,
            question,
            rd,
            cd,
            rcode: RCODE_FORMAT,
        }));
    }
    if qtype != TYPE_TXT || qclass != CLASS_IN {
        return Some(Incoming::Rejected(Rejected {
            txn,
            question,
            rd,
            cd,
            rcode: RCODE_NAME,
        }));
    }
    let mut zone_match: Option<&Zone> = None;
    for zone in zones {
        if labels.len() <= zone.labels.len() {
            continue;
        }
        let count = zone.labels.len();
        if labels[labels.len() - count..]
            .iter()
            .zip(zone.labels.iter())
            .all(|(got, want)| got.eq_ignore_ascii_case(want))
            && zone_match.is_none_or(|current| zone.labels.len() > current.labels.len())
        {
            zone_match = Some(zone);
        }
    }
    let Some(zone) = zone_match else {
        return Some(Incoming::Rejected(Rejected {
            txn,
            question,
            rd,
            cd,
            rcode: RCODE_NAME,
        }));
    };
    let sub_labels = &labels[..labels.len() - zone.labels.len()];
    let udp_size = if at + OPT_LEN <= message.len() {
        let opt_type = u16::from_be_bytes([message[at + 1], message[at + 2]]);
        if opt_type == TYPE_OPT {
            usize::from(u16::from_be_bytes([message[at + 3], message[at + 4]])).clamp(512, 4096)
        } else {
            512
        }
    } else {
        512
    };
    let first = sub_labels[0].first().copied().unwrap_or(0);
    if first == b'9'
        && let Some(probe) = parse_probe(sub_labels, txn, question, rd, cd)
    {
        return Some(Incoming::Probe(probe));
    }
    let (decoded, batch, tcp_batch) = match first {
        COBS255_TCP_BATCH_PREFIX => {
            let flat = flatten_labels(sub_labels);
            (cobs255_decode(&flat[1..]), true, true)
        }
        BASE64_CI_TCP_BATCH_PREFIX => {
            let flat = flatten_labels(sub_labels);
            (base64_ci_decode(&flat[1..]), true, true)
        }
        COBS255_BATCH_PREFIX => {
            let flat = flatten_labels(sub_labels);
            (cobs255_decode(&flat[1..]), true, false)
        }
        BASE64_CI_BATCH_PREFIX => {
            let flat = flatten_labels(sub_labels);
            (base64_ci_decode(&flat[1..]), true, false)
        }
        BASE32_BATCH_PREFIX => {
            let flat = flatten_labels(sub_labels);
            (base32_decode(&flat[1..]), true, false)
        }
        BASE64_CI_PREFIX => {
            let flat = flatten_labels(sub_labels);
            (base64_ci_decode(&flat[1..]), false, false)
        }
        _ => (base32_decode_labels(sub_labels), false, false),
    };
    let Some(payload) = decoded else {
        return Some(Incoming::Rejected(Rejected {
            txn,
            question,
            rd,
            cd,
            rcode: RCODE_SERVER,
        }));
    };
    Some(Incoming::Query(Query {
        txn,
        question,
        payload,
        rd,
        cd,
        udp_size,
        batch,
        tcp_batch,
    }))
}

fn flatten_labels(labels: &[&[u8]]) -> Vec<u8> {
    let mut flat = Vec::with_capacity(labels.iter().map(|label| label.len()).sum());
    for label in labels {
        flat.extend_from_slice(label);
    }
    flat
}

fn parse_probe<'a>(
    sub_labels: &[&[u8]],
    txn: u16,
    question: &'a [u8],
    rd: bool,
    cd: bool,
) -> Option<Probe<'a>> {
    let first_label = sub_labels.first()?;
    if first_label.eq_ignore_ascii_case(b"9r8") {
        let end = if sub_labels.len() >= 3 {
            sub_labels.len() - 1
        } else {
            sub_labels.len()
        };
        let mut payload = Vec::with_capacity(256);
        payload.extend_from_slice(b"SLIP8OK:");
        for label in &sub_labels[1..end] {
            payload.extend_from_slice(label);
        }
        return Some(Probe {
            txn,
            question,
            payload,
            rd,
            cd,
            udp_size: usize::from(EDNS_LARGE),
            size: 0,
        });
    }
    if first_label.len() >= 5 && first_label[..4].eq_ignore_ascii_case(b"9big") {
        let size = std::str::from_utf8(&first_label[4..])
            .ok()
            .and_then(|text| text.parse::<usize>().ok())
            .unwrap_or(1200)
            .clamp(16, 3950);
        let mut payload = Vec::with_capacity(size);
        payload.extend_from_slice(b"SLIPBIG:");
        payload.resize(size, b'B');
        return Some(Probe {
            txn,
            question,
            payload,
            rd,
            cd,
            udp_size: usize::from(EDNS_LARGE),
            size: 0,
        });
    }
    if first_label.len() >= 5 && first_label[..4].eq_ignore_ascii_case(b"9tcp") {
        let size = std::str::from_utf8(&first_label[4..])
            .ok()
            .and_then(|text| text.parse::<usize>().ok())
            .unwrap_or(32000)
            .clamp(16, 60000);
        return Some(Probe {
            txn,
            question,
            payload: Vec::new(),
            rd,
            cd,
            udp_size: usize::from(EDNS_LARGE),
            size,
        });
    }
    let flat = flatten_labels(sub_labels);
    if flat.len() >= 6 && flat[..6].eq_ignore_ascii_case(b"9probe") {
        let mut payload = Vec::with_capacity(900);
        payload.extend_from_slice(b"SLIPOK9:");
        payload.resize(900, b'P');
        return Some(Probe {
            txn,
            question,
            payload,
            rd,
            cd,
            udp_size: usize::from(EDNS_PAYLOAD),
            size: 0,
        });
    }
    if flat.len() >= 4 && flat[..4].eq_ignore_ascii_case(b"9c64") {
        let matched = flat.len() >= 68
            && flat[4..68]
                .iter()
                .zip(BASE64_CI_ALPHABET.iter())
                .all(|(&got, &want)| got.to_ascii_lowercase() == want);
        let payload = if matched {
            b"SLIP64OK".to_vec()
        } else {
            b"SLIP64NO".to_vec()
        };
        return Some(Probe {
            txn,
            question,
            payload,
            rd,
            cd,
            udp_size: usize::from(EDNS_PAYLOAD),
            size: 0,
        });
    }
    None
}

pub(super) fn batch_payload(packets: &[&[u8]]) -> Vec<u8> {
    let mut payload =
        Vec::with_capacity(3 + packets.iter().map(|packet| packet.len() + 2).sum::<usize>());
    payload.extend_from_slice(b"SB");
    payload.push(packets.len() as u8);
    for packet in packets {
        payload.extend_from_slice(&(packet.len() as u16).to_be_bytes());
        payload.extend_from_slice(packet);
    }
    payload
}

pub(super) fn parse_batch(payload: &[u8]) -> Option<Vec<&[u8]>> {
    let ranges = parse_batch_ranges(payload)?;
    Some(
        ranges
            .into_iter()
            .map(|(start, end)| &payload[start..end])
            .collect(),
    )
}

pub(super) fn parse_batch_ranges(payload: &[u8]) -> Option<Vec<(usize, usize)>> {
    if payload.len() < 3 || &payload[..2] != b"SB" {
        return None;
    }
    let count = usize::from(payload[2]);
    let mut packets = Vec::with_capacity(count);
    let mut at = 3usize;
    for _ in 0..count {
        let len = usize::from(u16::from_be_bytes([
            *payload.get(at)?,
            *payload.get(at + 1)?,
        ]));
        at += 2;
        let end = at.checked_add(len)?;
        if end > payload.len() {
            return None;
        }
        packets.push((at, end));
        at = end;
    }
    (at == payload.len()).then_some(packets)
}

pub(super) fn response_capacity(question_len: usize, max: usize) -> usize {
    let room = max.saturating_sub(HDR + question_len + 12 + OPT_LEN);
    let records = room.div_ceil(256);
    records
        .saturating_mul(255)
        .min(room.saturating_sub(records))
}

pub(super) fn response_budget(
    batch: bool,
    tcp_batch: bool,
    udp_size: usize,
    is_v6: bool,
) -> (usize, usize) {
    if !batch {
        (1232, 1)
    } else if is_v6 {
        (1224, 1)
    } else if !tcp_batch {
        (1224, 2)
    } else if udp_size >= 3950 {
        (3920, 3)
    } else if udp_size >= 1450 {
        (1440, 3)
    } else {
        (1224, 3)
    }
}

pub(super) fn append_response(
    txn: u16,
    question: &[u8],
    rd: bool,
    cd: bool,
    rcode: u8,
    payload: &[u8],
    max: usize,
) -> Vec<u8> {
    let mut response = Vec::new();
    let flags = u8::from(rd) | (u8::from(cd) << 1);
    append_response_into(txn, question, flags, rcode, payload, max, &mut response);
    response
}

pub(super) fn append_response_into(
    txn: u16,
    question: &[u8],
    flags: u8,
    rcode: u8,
    payload: &[u8],
    max: usize,
    response: &mut Vec<u8>,
) {
    append_response_inner(txn, question, flags, rcode, payload, max, false, response);
}

pub(super) fn append_truncated_response_into(
    txn: u16,
    question: &[u8],
    flags: u8,
    response: &mut Vec<u8>,
) {
    append_response_inner(txn, question, flags, 0, &[], 1232, true, response);
}

#[allow(clippy::too_many_arguments)]
fn append_response_inner(
    txn: u16,
    question: &[u8],
    flags: u8,
    rcode: u8,
    payload: &[u8],
    max: usize,
    tc: bool,
    response: &mut Vec<u8>,
) {
    response.clear();
    let payload: &[u8] = if tc || rcode != 0 { &[] } else { payload };
    let fixed = HDR + question.len() + 12 + OPT_LEN;
    let mut take = payload
        .len()
        .min(max.saturating_sub(fixed + payload.len().div_ceil(255)));
    while take > 0 && fixed + take + take.div_ceil(255) > max {
        take -= 1;
    }
    let include_soa = !tc && take == 0 && (rcode == 0 || rcode == RCODE_NAME);
    response.reserve(fixed + take + take.div_ceil(255) + if include_soa { 128 } else { 0 });
    response.extend_from_slice(&txn.to_be_bytes());
    response.push(0x84 | (u8::from(tc) << 1) | (flags & 1));
    response.push(((flags & 2) << 3) | (rcode & 0x0f));
    response.extend_from_slice(&((!question.is_empty()) as u16).to_be_bytes());
    response.extend_from_slice(&((take > 0) as u16).to_be_bytes());
    response.extend_from_slice(&(include_soa as u16).to_be_bytes());
    response.extend_from_slice(&1u16.to_be_bytes());
    response.extend_from_slice(question);
    if take > 0 {
        response.extend_from_slice(&[0xc0, 0x0c]);
        response.extend_from_slice(&TYPE_TXT.to_be_bytes());
        response.extend_from_slice(&CLASS_IN.to_be_bytes());
        response.extend_from_slice(&60u32.to_be_bytes());
        let rdlen = take + take.div_ceil(255);
        response.extend_from_slice(&(rdlen as u16).to_be_bytes());
        for chunk in payload[..take].chunks(255) {
            response.push(chunk.len() as u8);
            response.extend_from_slice(chunk);
        }
    } else if include_soa {
        append_soa(question, response);
    }
    append_opt(response, EDNS_PAYLOAD);
}

fn append_soa(question: &[u8], response: &mut Vec<u8>) {
    let mut labels = Vec::new();
    let mut at = 0usize;
    while let Some(&len) = question.get(at) {
        at += 1;
        if len == 0 {
            break;
        }
        let len = usize::from(len);
        let Some(label) = question.get(at..at + len) else {
            break;
        };
        labels.push(label);
        at += len;
    }
    let zone: Vec<&[u8]> = if labels.len() >= 3 {
        labels[labels.len() - 3..].to_vec()
    } else {
        labels.clone()
    };
    let suffix: Vec<&[u8]> = if labels.len() >= 2 {
        labels[labels.len() - 2..].to_vec()
    } else {
        Vec::new()
    };
    let mname: Vec<&[u8]> = if suffix.is_empty() {
        zone.clone()
    } else {
        let mut name = vec![b"ns1".as_slice()];
        name.extend_from_slice(&suffix);
        name
    };
    let rname: Vec<&[u8]> = if suffix.is_empty() {
        zone.clone()
    } else {
        let mut name = vec![b"a".as_slice()];
        name.extend_from_slice(&suffix);
        name
    };
    let mut rdata = Vec::with_capacity(64);
    append_name(&mname, &mut rdata);
    append_name(&rname, &mut rdata);
    rdata.extend_from_slice(&1u32.to_be_bytes());
    rdata.extend_from_slice(&3600u32.to_be_bytes());
    rdata.extend_from_slice(&600u32.to_be_bytes());
    rdata.extend_from_slice(&86400u32.to_be_bytes());
    rdata.extend_from_slice(&0u32.to_be_bytes());
    append_name(&zone, response);
    response.extend_from_slice(&TYPE_SOA.to_be_bytes());
    response.extend_from_slice(&CLASS_IN.to_be_bytes());
    response.extend_from_slice(&0u32.to_be_bytes());
    response.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    response.extend_from_slice(&rdata);
}

fn append_name(labels: &[&[u8]], out: &mut Vec<u8>) {
    for label in labels {
        out.push(label.len() as u8);
        out.extend_from_slice(label);
    }
    out.push(0);
}

pub(super) fn parse_response(message: &[u8], txn: u16) -> Option<Vec<u8>> {
    let mut compact = message.to_vec();
    let len = parse_response_in_place(&mut compact, txn)?;
    compact.truncate(len);
    Some(compact)
}

pub(super) fn parse_response_in_place(message: &mut [u8], txn: u16) -> Option<usize> {
    if message.len() < HDR + OPT_LEN || u16::from_be_bytes([message[0], message[1]]) != txn {
        return None;
    }
    if message[2] & 0x80 == 0 || message[3] & 0x0f != 0 {
        return None;
    }
    let qd = u16::from_be_bytes([message[4], message[5]]);
    let an = u16::from_be_bytes([message[6], message[7]]);
    if qd != 1 || an > 4 {
        return None;
    }
    let mut at = HDR;
    while *message.get(at)? != 0 {
        let len = usize::from(*message.get(at)?);
        at += 1;
        if at + len > message.len() {
            return None;
        }
        at += len;
    }
    at += 1 + 4;
    let mut write = 0usize;
    for _ in 0..an {
        if *message.get(at)? & 0xc0 == 0xc0 {
            at += 2;
        } else {
            while *message.get(at)? != 0 {
                let len = usize::from(*message.get(at)?);
                at += 1;
                if at + len > message.len() {
                    return None;
                }
                at += len;
            }
            at += 1;
        }
        let rtype = u16::from_be_bytes([*message.get(at)?, *message.get(at + 1)?]);
        let class = u16::from_be_bytes([*message.get(at + 2)?, *message.get(at + 3)?]);
        let rdlen = usize::from(u16::from_be_bytes([
            *message.get(at + 8)?,
            *message.get(at + 9)?,
        ]));
        at += 10;
        if at + rdlen > message.len() {
            return None;
        }
        if rtype == TYPE_TXT && class == CLASS_IN {
            let mut pos = at;
            let end = at + rdlen;
            while pos < end {
                let len = usize::from(*message.get(pos)?);
                pos += 1;
                if pos + len > end {
                    return None;
                }
                message.copy_within(pos..pos + len, write);
                write += len;
                pos += len;
            }
        }
        at += rdlen;
    }
    (write > 0).then_some(write)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base32_roundtrips_every_length() {
        for length in 0..64 {
            let input: Vec<u8> = (0..length).map(|index| (index * 37 + 11) as u8).collect();
            let encoded = base32_encode(&input);
            assert_eq!(base32_decode(&encoded).as_deref(), Some(input.as_slice()));
        }
    }

    #[test]
    fn decoder_ignores_inline_dots_and_case() {
        assert_eq!(base32_decode(b"mzxw6.ytboI"), base32_decode(b"mzxw6ytboi"));
        assert_eq!(base32_decode(b"mzxw6ytboi"), Some(b"foobar".to_vec()));
    }

    #[test]
    fn turbo_codecs_roundtrip_all_bytes() {
        let input: Vec<u8> = (0..=255u8).collect();
        assert_eq!(
            base64_ci_decode(&base64_ci_encode(&input)),
            Some(input.clone())
        );
        assert_eq!(cobs255_decode(&cobs255_encode(&input)), Some(input.clone()));
        let mut dots = vec![b'.'; 64];
        assert_eq!(cobs255_decode(&cobs255_encode(&dots)), Some(dots.clone()));
        dots.clear();
        for length in 1..=254usize {
            let data = vec![0x2eu8; length];
            let encoded = cobs255_encode(&data);
            assert!(!encoded.contains(&b'.'));
            assert_eq!(cobs255_decode(&encoded), Some(data));
        }
    }

    fn parsed_query<'a>(message: &'a [u8], zone: &Zone) -> Query<'a> {
        match parse_query(message, zone).expect("parsed query") {
            Incoming::Query(query) => query,
            Incoming::Rejected(_) => panic!("expected a query"),
            Incoming::Probe(_) => panic!("expected a query"),
        }
    }

    #[test]
    fn query_and_txt_response_roundtrip() {
        let zone = Zone::parse("Example.COM.").expect("zone");
        let payload = b"slipstream payload";
        let query = append_query(0x4321, payload, &zone).expect("query");
        let parsed = parsed_query(&query, &zone);
        assert_eq!(parsed.txn, 0x4321);
        assert_eq!(parsed.payload, payload);
        let answer = vec![0x5au8; 300];
        let response = append_response(
            0x4321,
            parsed.question,
            parsed.rd,
            parsed.cd,
            0,
            &answer,
            1232,
        );
        assert_eq!(
            parse_response(&response, 0x4321).as_deref(),
            Some(answer.as_slice())
        );
    }

    #[test]
    fn query_formats_roundtrip_through_zone() {
        let zone = Zone::parse("example.com").expect("zone");
        let payload: Vec<u8> = (0..120).map(|i| (i * 73 + 9) as u8).collect();
        for format in [
            QueryFormat {
                encoding: Encoding::Base32,
                batch: true,
                tcp_batch: false,
            },
            QueryFormat {
                encoding: Encoding::Base64Ci,
                batch: false,
                tcp_batch: false,
            },
            QueryFormat {
                encoding: Encoding::Base64Ci,
                batch: true,
                tcp_batch: false,
            },
            QueryFormat {
                encoding: Encoding::Base64Ci,
                batch: true,
                tcp_batch: true,
            },
            QueryFormat {
                encoding: Encoding::Cobs255,
                batch: true,
                tcp_batch: false,
            },
            QueryFormat {
                encoding: Encoding::Cobs255,
                batch: true,
                tcp_batch: true,
            },
        ] {
            let mut query = Vec::new();
            append_query_with(0x2233, &payload, &zone, format, &mut query).expect("query");
            let parsed = parsed_query(&query, &zone);
            assert_eq!(parsed.payload, payload);
            assert_eq!(parsed.batch, format.batch);
            assert_eq!(parsed.tcp_batch, format.tcp_batch);
        }
    }

    #[test]
    fn probes_answer_before_payload_decode() {
        let zone = Zone::parse("example.com").expect("zone");
        let mut name = Vec::new();
        for label in [b"9probe".as_slice(), b"nonce".as_slice()] {
            name.push(label.len() as u8);
            name.extend_from_slice(label);
        }
        name.push(7);
        name.extend_from_slice(b"example");
        name.push(3);
        name.extend_from_slice(b"com");
        name.push(0);
        let mut query = Vec::new();
        query.extend_from_slice(&0x3344u16.to_be_bytes());
        query.extend_from_slice(&[1, 0, 0, 1, 0, 0, 0, 0, 0, 1]);
        query.extend_from_slice(&name);
        query.extend_from_slice(&TYPE_TXT.to_be_bytes());
        query.extend_from_slice(&CLASS_IN.to_be_bytes());
        match parse_query(&query, &zone).expect("incoming") {
            Incoming::Probe(probe) => {
                assert_eq!(probe.payload.len(), 900);
                assert!(probe.payload.starts_with(b"SLIPOK9:"));
            }
            _ => panic!("expected probe"),
        }
    }

    #[test]
    fn batch_payload_roundtrips() {
        let packets: [&[u8]; 2] = [b"one", b"two"];
        let encoded = batch_payload(&packets);
        assert_eq!(parse_batch(&encoded), Some(packets.to_vec()));
        assert_eq!(parse_batch(b"XX\0"), None);
    }

    #[test]
    fn response_copies_rd_and_cd_flags() {
        let zone = Zone::parse("example").expect("zone");
        let mut query = append_query(0x1234, b"x", &zone).expect("query");
        query[3] |= 0x10;
        let parsed = parsed_query(&query, &zone);
        assert!(parsed.rd);
        assert!(parsed.cd);
        let response = append_response(
            0x1234,
            parsed.question,
            parsed.rd,
            parsed.cd,
            0,
            b"ok",
            1232,
        );
        assert_eq!(response[2] & 0x01, 0x01);
        assert_eq!(response[3] & 0x10, 0x10);
        assert_eq!(
            parse_response(&response, 0x1234).as_deref(),
            Some(b"ok".as_slice())
        );
    }

    #[test]
    fn empty_and_name_error_responses_expose_soa_with_zero_ttl() {
        let zone = Zone::parse("example.com").expect("zone");
        let query = append_query(9, b"x", &zone).expect("query");
        let parsed = parsed_query(&query, &zone);
        let response = append_response(9, parsed.question, parsed.rd, parsed.cd, 0, &[], 1232);
        assert_eq!(u16::from_be_bytes([response[8], response[9]]), 1);
        assert_eq!(u16::from_be_bytes([response[6], response[7]]), 0);
        assert!(parse_response(&response, 9).is_none());
    }

    #[test]
    fn wrong_type_and_bad_base32_are_rejected() {
        let zone = Zone::parse("example").expect("zone");
        let mut wrong_type = append_query(7, b"x", &zone).expect("query");
        let qtype = wrong_type.len() - OPT_LEN - 4;
        wrong_type[qtype..qtype + 2].copy_from_slice(&1u16.to_be_bytes());
        match parse_query(&wrong_type, &zone).expect("incoming") {
            Incoming::Rejected(rejected) => assert_eq!(rejected.rcode, RCODE_NAME),
            Incoming::Query(_) | Incoming::Probe(_) => panic!("expected name error"),
        }
        let mut bad_base32 = append_query(8, b"x", &zone).expect("query");
        bad_base32[HDR + 1] = 0x7f;
        match parse_query(&bad_base32, &zone).expect("incoming") {
            Incoming::Rejected(rejected) => assert_eq!(rejected.rcode, RCODE_SERVER),
            Incoming::Query(_) | Incoming::Probe(_) => panic!("expected server failure"),
        }
    }

    #[test]
    fn zone_reserves_room_for_the_largest_query() {
        let zone = Zone::parse("t.example").expect("zone");
        let payload = vec![0u8; zone.max_packet()];
        let query = append_query(1, &payload, &zone).expect("largest packet fits");
        let parsed = parsed_query(&query, &zone);
        assert_eq!(parsed.payload, payload);
    }

    #[test]
    fn zone_must_fit_a_padded_initial_packet() {
        let accepted = Zone::parse(&"a".repeat(42)).expect("129 byte initial fits");
        assert_eq!(accepted.max_packet(), 129);
        assert!(append_query(1, &[0u8; 129], &accepted).is_ok());
        assert!(
            Zone::parse(&"a".repeat(43)).is_err(),
            "a zone that cannot carry the padded initial packet must be refused"
        );
    }
}
