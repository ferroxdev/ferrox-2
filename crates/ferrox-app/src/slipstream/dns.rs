//! DNS carrier: a QUIC packet rides in the query name and returns in TXT records.

use super::Res;

const TYPE_TXT: u16 = 16;
const TYPE_OPT: u16 = 41;
const CLASS_IN: u16 = 1;
const HDR: usize = 12;
const OPT_LEN: usize = 11;
const MAX_LABEL: usize = 63;
const MAX_NAME: usize = 255;
const INLINE_DOTS: usize = 57;
const EDNS_PAYLOAD: u16 = 1232;
const RCODE_FORMAT: u8 = 1;
const RCODE_SERVER: u8 = 2;
const RCODE_NAME: u8 = 3;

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
        if zone.max_packet() < 64 {
            return Err("slipstream: zone too long to carry a QUIC packet".to_owned());
        }
        Ok(zone)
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
    let mut chunks = payload.chunks_exact(5);
    for chunk in &mut chunks {
        let bits = u64::from(chunk[0]) << 32
            | u64::from(chunk[1]) << 24
            | u64::from(chunk[2]) << 16
            | u64::from(chunk[3]) << 8
            | u64::from(chunk[4]);
        out.extend_from_slice(&encode_block(bits));
    }
    let rest = chunks.remainder();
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
        let mut chunks = payload.chunks_exact(5);
        for chunk in &mut chunks {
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
        let rest = chunks.remainder();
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

pub(super) struct Query {
    pub(super) txn: u16,
    pub(super) question: Vec<u8>,
    pub(super) payload: Vec<u8>,
    pub(super) rd: bool,
    pub(super) cd: bool,
    pub(super) udp_size: usize,
}

pub(super) struct Rejected {
    pub(super) txn: u16,
    pub(super) question: Vec<u8>,
    pub(super) rd: bool,
    pub(super) cd: bool,
    pub(super) rcode: u8,
}

pub(super) enum Incoming {
    Query(Query),
    Rejected(Rejected),
}

pub(super) fn parse_query(message: &[u8], zone: &Zone) -> Option<Incoming> {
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
            question: Vec::new(),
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
    let question = message[question_start..at].to_vec();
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
    let zone_count = zone.labels.len();
    if labels.len() <= zone_count {
        return Some(Incoming::Rejected(Rejected {
            txn,
            question,
            rd,
            cd,
            rcode: RCODE_NAME,
        }));
    }
    if labels[labels.len() - zone_count..]
        .iter()
        .zip(zone.labels.iter())
        .any(|(a, b)| a.to_ascii_lowercase() != b[..])
    {
        return Some(Incoming::Rejected(Rejected {
            txn,
            question,
            rd,
            cd,
            rcode: RCODE_NAME,
        }));
    }
    let Some(payload) = base32_decode_labels(&labels[..labels.len() - zone_count]) else {
        return Some(Incoming::Rejected(Rejected {
            txn,
            question,
            rd,
            cd,
            rcode: RCODE_SERVER,
        }));
    };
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
    Some(Incoming::Query(Query {
        txn,
        question,
        payload,
        rd,
        cd,
        udp_size,
    }))
}

pub(super) fn response_capacity(question_len: usize, max: usize) -> usize {
    let fixed = HDR + question_len + 12 + OPT_LEN;
    let room = max.saturating_sub(fixed);
    let (mut low, mut high) = (0usize, room);
    while low < high {
        let mid = (low + high).div_ceil(2);
        if mid + mid.div_ceil(255) <= room {
            low = mid;
        } else {
            high = mid - 1;
        }
    }
    low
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
    response.clear();
    let payload: &[u8] = if rcode == 0 { payload } else { &[] };
    let fixed = HDR + question.len() + 12 + OPT_LEN;
    let mut take = payload
        .len()
        .min(max.saturating_sub(fixed + payload.len().div_ceil(255)));
    while take > 0 && fixed + take + take.div_ceil(255) > max {
        take -= 1;
    }
    response.reserve(fixed + take + take.div_ceil(255));
    response.extend_from_slice(&txn.to_be_bytes());
    response.push(0x84 | (flags & 1));
    response.push(((flags & 2) << 3) | (rcode & 0x0f));
    response.extend_from_slice(&((!question.is_empty()) as u16).to_be_bytes());
    response.extend_from_slice(&((take > 0) as u16).to_be_bytes());
    response.extend_from_slice(&0u16.to_be_bytes());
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
    }
    append_opt(response, EDNS_PAYLOAD);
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

    fn parsed_query(message: &[u8], zone: &Zone) -> Query {
        match parse_query(message, zone).expect("parsed query") {
            Incoming::Query(query) => query,
            Incoming::Rejected(_) => panic!("expected a query"),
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
            &parsed.question,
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
    fn response_copies_rd_and_cd_flags() {
        let zone = Zone::parse("example").expect("zone");
        let mut query = append_query(0x1234, b"x", &zone).expect("query");
        query[3] |= 0x10;
        let parsed = parsed_query(&query, &zone);
        assert!(parsed.rd);
        assert!(parsed.cd);
        let response = append_response(
            0x1234,
            &parsed.question,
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
    fn wrong_type_and_bad_base32_are_rejected() {
        let zone = Zone::parse("example").expect("zone");
        let mut wrong_type = append_query(7, b"x", &zone).expect("query");
        let qtype = wrong_type.len() - OPT_LEN - 4;
        wrong_type[qtype..qtype + 2].copy_from_slice(&1u16.to_be_bytes());
        match parse_query(&wrong_type, &zone).expect("incoming") {
            Incoming::Rejected(rejected) => assert_eq!(rejected.rcode, RCODE_NAME),
            Incoming::Query(_) => panic!("expected name error"),
        }
        let mut bad_base32 = append_query(8, b"x", &zone).expect("query");
        bad_base32[HDR + 1] = b'1';
        match parse_query(&bad_base32, &zone).expect("incoming") {
            Incoming::Rejected(rejected) => assert_eq!(rejected.rcode, RCODE_SERVER),
            Incoming::Query(_) => panic!("expected server failure"),
        }
    }

    #[test]
    fn zone_reserves_room_for_the_largest_query() {
        let zone = Zone::parse("t.example").expect("zone");
        assert!(zone.max_packet() >= 64);
        let payload = vec![0u8; zone.max_packet()];
        let query = append_query(1, &payload, &zone).expect("largest packet fits");
        let parsed = parsed_query(&query, &zone);
        assert_eq!(parsed.payload, payload);
    }
}
