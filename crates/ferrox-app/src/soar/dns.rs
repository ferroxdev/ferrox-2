//! The DNS carrier: payloads ride in the query name under a zone and return in TXT
//! (or AAAA) records.

use super::{PUB, Res, base32};

pub(super) const TYPE_TXT: u16 = 16;
pub(super) const TYPE_AAAA: u16 = 28;
pub(super) const TYPE_SOA: u16 = 6;
pub(super) const TYPE_OPT: u16 = 41;
const CLASS_IN: u16 = 1;
const HDR: usize = 12;
const MAX_LABEL: usize = 63;
const MAX_NAME: usize = 253;
const AAAA_CHUNK: usize = 15;
const AAAA_RR: usize = 2 + 10 + 16;
const AAAA_MAX_RECS: usize = 255;

pub(super) struct Zone {
    wire: Vec<u8>,
    text: String,
    labels: usize,
}

impl Zone {
    pub(super) fn parse(input: &str) -> Res<Self> {
        let s = input.trim();
        let s = s.strip_suffix('.').unwrap_or(s);
        if s.is_empty() {
            return Err("soar: empty zone".to_owned());
        }
        if !s.bytes().all(|b| (b'!'..=b'~').contains(&b)) {
            return Err("soar: zone must be printable ASCII".to_owned());
        }
        let text = s.to_ascii_lowercase();
        let mut wire = Vec::new();
        let mut labels = 0;
        for label in text.split('.') {
            if label.is_empty() || label.len() > MAX_LABEL {
                return Err("soar: bad zone".to_owned());
            }
            labels += 1;
            wire.push(label.len() as u8);
            wire.extend_from_slice(label.as_bytes());
        }
        let zone = Zone { wire, text, labels };
        if zone.max_payload(MAX_NAME) < 2 + PUB {
            return Err("soar: zone too long to carry a handshake".to_owned());
        }
        Ok(zone)
    }

    pub(super) fn wire(&self) -> &[u8] {
        &self.wire
    }

    pub(super) fn max_payload(&self, name_len: usize) -> usize {
        let avail = name_len.min(MAX_NAME).saturating_sub(self.text.len() + 1);
        let mut c = avail;
        while c > 0 && c + (c - 1) / MAX_LABEL > avail {
            c -= 1;
        }
        c * 5 / 8
    }
}

fn append_opt(b: &mut Vec<u8>, size: u16) {
    b.push(0);
    b.extend_from_slice(&TYPE_OPT.to_be_bytes());
    b.extend_from_slice(&size.to_be_bytes());
    b.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
}

pub(super) fn append_query(
    txn: u16,
    payload: &[u8],
    zone: &Zone,
    qtype: u16,
    edns: u16,
) -> Vec<u8> {
    let encoded = (payload.len() * 8).div_ceil(5);
    let labels = encoded.div_ceil(MAX_LABEL);
    let mut b = Vec::with_capacity(12 + labels + encoded + zone.wire().len() + 16);
    b.extend_from_slice(&txn.to_be_bytes());
    b.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 1]);
    base32::encode_labeled(payload, &mut b, MAX_LABEL);
    b.extend_from_slice(zone.wire());
    b.push(0);
    b.extend_from_slice(&qtype.to_be_bytes());
    b.extend_from_slice(&CLASS_IN.to_be_bytes());
    append_opt(&mut b, edns);
    b
}

pub(super) fn question(message: &[u8]) -> Option<Vec<u8>> {
    if message.len() < HDR || u16::from_be_bytes([message[4], message[5]]) != 1 {
        return None;
    }
    let mut i = HDR;
    loop {
        let n = *message.get(i)? as usize;
        if n == 0 {
            i += 1;
            break;
        }
        if n > MAX_LABEL || i + 1 + n > message.len() {
            return None;
        }
        i += 1 + n;
    }
    if i + 4 > message.len() {
        return None;
    }
    Some(message[HDR..i + 4].to_vec())
}

pub(super) struct Query {
    pub(super) txn: u16,
    pub(super) rd: bool,
    pub(super) question: Vec<u8>,
    pub(super) qtype: u16,
    pub(super) payload: Option<Vec<u8>>,
    pub(super) edns: usize,
    pub(super) has_opt: bool,
    pub(super) size: usize,
    pub(super) in_zone: bool,
    pub(super) apex: bool,
}

pub(super) fn parse_query(msg: &[u8], zone: &Zone) -> Res<Query> {
    if msg.len() < HDR || msg[2] & 0x80 != 0 || u16::from_be_bytes([msg[4], msg[5]]) != 1 {
        return Err("soar: malformed DNS message".to_owned());
    }
    let mut q = Query {
        txn: u16::from_be_bytes([msg[0], msg[1]]),
        rd: msg[2] & 0x01 != 0,
        question: Vec::new(),
        qtype: 0,
        payload: None,
        edns: 512,
        has_opt: false,
        size: msg.len(),
        in_zone: false,
        apex: false,
    };
    let mut labels_small: [&[u8]; 16] = [&[]; 16];
    let mut labels_large: Vec<&[u8]> = Vec::new();
    let mut nlabels = 0usize;
    let mut i = HDR;
    loop {
        let n = *msg
            .get(i)
            .ok_or_else(|| "soar: malformed DNS message".to_owned())? as usize;
        if n == 0 {
            i += 1;
            break;
        }
        if n > MAX_LABEL || i + 1 + n > msg.len() {
            return Err("soar: malformed DNS message".to_owned());
        }
        let label = &msg[i + 1..i + 1 + n];
        if labels_large.is_empty() && nlabels < labels_small.len() {
            labels_small[nlabels] = label;
        } else {
            if labels_large.is_empty() {
                labels_large.extend_from_slice(&labels_small);
            }
            labels_large.push(label);
        }
        nlabels += 1;
        i += 1 + n;
    }
    let labels: &[&[u8]] = if labels_large.is_empty() {
        &labels_small[..nlabels]
    } else {
        &labels_large
    };
    if i + 4 > msg.len() {
        return Err("soar: malformed DNS message".to_owned());
    }
    q.qtype = u16::from_be_bytes([msg[i], msg[i + 1]]);
    q.question = msg[HDR..i + 4].to_vec();
    i += 4;
    if u16::from_be_bytes([msg[10], msg[11]]) > 0
        && i + 11 <= msg.len()
        && msg[i] == 0
        && u16::from_be_bytes([msg[i + 1], msg[i + 2]]) == TYPE_OPT
    {
        q.has_opt = true;
        q.edns = 512.max(usize::from(u16::from_be_bytes([msg[i + 3], msg[i + 4]])));
    }
    let zl = zone.labels;
    if labels.len() < zl {
        return Ok(q);
    }
    let mut w = 0;
    for label in &labels[labels.len() - zl..] {
        let size = zone.wire[w] as usize;
        if size != label.len() || !zone.wire[w + 1..w + 1 + size].eq_ignore_ascii_case(label) {
            return Ok(q);
        }
        w += 1 + size;
    }
    q.in_zone = true;
    q.apex = labels.len() == zl;
    if q.apex {
        return Ok(q);
    }
    let prefix = &labels[..labels.len() - zl];
    let encoded_len: usize = prefix.iter().map(|label| label.len()).sum();
    let mut enc = Vec::with_capacity(encoded_len);
    for label in prefix {
        enc.extend_from_slice(label);
    }
    q.payload = base32::decode_in_place(enc);
    Ok(q)
}

fn answer_overhead(q: &Query) -> usize {
    let mut n = HDR + q.question.len() + 2 + 2 + 2 + 4 + 2;
    if q.has_opt {
        n += 11;
    }
    n
}

pub(super) fn capacity(q: &Query, limit: usize) -> usize {
    if q.qtype == TYPE_AAAA {
        let overhead = answer_overhead(q);
        let recs = ((limit.saturating_sub(overhead) + 12) / AAAA_RR).min(AAAA_MAX_RECS);
        return recs.saturating_mul(AAAA_CHUNK).saturating_sub(2);
    }
    let room = limit.saturating_sub(answer_overhead(q));
    if room <= 1 {
        return 0;
    }
    room - room.div_ceil(256)
}

fn answer_header(b: &mut Vec<u8>, q: &Query, rcode: u8, an: u16) {
    b.extend_from_slice(&q.txn.to_be_bytes());
    let mut flags = 0x84u8;
    if q.rd {
        flags |= 0x01;
    }
    b.push(flags);
    b.push(rcode);
    b.extend_from_slice(&1u16.to_be_bytes());
    b.extend_from_slice(&an.to_be_bytes());
    b.extend_from_slice(&0u16.to_be_bytes());
    b.extend_from_slice(&u16::from(q.has_opt).to_be_bytes());
    b.extend_from_slice(&q.question);
}

pub(super) fn append_answer(b: &mut Vec<u8>, q: &Query, rcode: u8, payload: Option<&[u8]>) {
    if q.qtype == TYPE_AAAA
        && let Some(payload) = payload
    {
        append_aaaa(b, q, rcode, payload);
        return;
    }
    answer_header(b, q, rcode, u16::from(payload.is_some()));
    if let Some(mut payload) = payload {
        b.extend_from_slice(&[0xC0, HDR as u8]);
        b.extend_from_slice(&TYPE_TXT.to_be_bytes());
        b.extend_from_slice(&CLASS_IN.to_be_bytes());
        b.extend_from_slice(&[0, 0, 0, 0]);
        let rdlen = if payload.is_empty() {
            1
        } else {
            payload.len() + payload.len().div_ceil(255)
        };
        b.extend_from_slice(&(rdlen as u16).to_be_bytes());
        if payload.is_empty() {
            b.push(0);
        }
        while !payload.is_empty() {
            let n = payload.len().min(255);
            b.push(n as u8);
            b.extend_from_slice(&payload[..n]);
            payload = &payload[n..];
        }
    }
    if q.has_opt {
        append_opt(b, 1232);
    }
}

fn append_aaaa(b: &mut Vec<u8>, q: &Query, rcode: u8, payload: &[u8]) {
    let mut data = Vec::with_capacity(2 + payload.len());
    data.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    data.extend_from_slice(payload);
    let recs = data.len().div_ceil(AAAA_CHUNK);
    answer_header(b, q, rcode, recs as u16);
    for index in 0..recs {
        b.extend_from_slice(&[0xC0, HDR as u8]);
        b.extend_from_slice(&TYPE_AAAA.to_be_bytes());
        b.extend_from_slice(&CLASS_IN.to_be_bytes());
        b.extend_from_slice(&[0, 0, 0, 0, 0, 16, index as u8]);
        let start = index * AAAA_CHUNK;
        let chunk = &data[start..(start + AAAA_CHUNK).min(data.len())];
        b.extend_from_slice(chunk);
        b.extend(std::iter::repeat_n(0u8, AAAA_CHUNK - chunk.len()));
    }
    if q.has_opt {
        append_opt(b, 1232);
    }
}

pub(super) fn append_no_data(b: &mut Vec<u8>, q: &Query, zone: &Zone) {
    let soa = q.apex && q.qtype == TYPE_SOA;
    let mut flags = 0x84u8;
    if q.rd {
        flags |= 0x01;
    }
    b.extend_from_slice(&q.txn.to_be_bytes());
    b.push(flags);
    b.push(0);
    b.extend_from_slice(&1u16.to_be_bytes());
    b.extend_from_slice(&u16::from(soa).to_be_bytes());
    b.extend_from_slice(&u16::from(!soa).to_be_bytes());
    b.extend_from_slice(&u16::from(q.has_opt).to_be_bytes());
    b.extend_from_slice(&q.question);
    b.extend_from_slice(zone.wire());
    b.push(0);
    b.extend_from_slice(&TYPE_SOA.to_be_bytes());
    b.extend_from_slice(&CLASS_IN.to_be_bytes());
    b.extend_from_slice(&[0, 0, 0, 60]);
    let mut rd = Vec::new();
    rd.extend_from_slice(zone.wire());
    rd.push(0);
    rd.extend_from_slice(zone.wire());
    rd.push(0);
    for value in [1u32, 3600, 600, 86400, 60] {
        rd.extend_from_slice(&value.to_be_bytes());
    }
    b.extend_from_slice(&(rd.len() as u16).to_be_bytes());
    b.extend_from_slice(&rd);
    if q.has_opt {
        append_opt(b, 1232);
    }
}

pub(super) struct Answer {
    pub(super) txn: u16,
    pub(super) question: Vec<u8>,
    pub(super) truncated: bool,
    pub(super) rcode: u8,
    pub(super) txt: Vec<u8>,
    pub(super) has_txt: bool,
}

pub(super) fn parse_answer(msg: &[u8]) -> Res<Answer> {
    if msg.len() < HDR || msg[2] & 0x80 == 0 {
        return Err("soar: malformed DNS message".to_owned());
    }
    let mut a = Answer {
        txn: u16::from_be_bytes([msg[0], msg[1]]),
        question: Vec::new(),
        truncated: msg[2] & 0x02 != 0,
        rcode: msg[3] & 0x0F,
        txt: Vec::new(),
        has_txt: false,
    };
    if u16::from_be_bytes([msg[4], msg[5]]) != 1 {
        return Err("soar: malformed DNS message".to_owned());
    }
    let an = usize::from(u16::from_be_bytes([msg[6], msg[7]]));
    let mut i = skip_name(msg, HDR)?;
    if i + 4 > msg.len() {
        return Err("soar: malformed DNS message".to_owned());
    }
    a.question = msg[HDR..i + 4].to_vec();
    i += 4;
    let mut aaaa: Vec<&[u8]> = Vec::new();
    for _ in 0..an {
        i = skip_name(msg, i)?;
        if i + 10 > msg.len() {
            return Err("soar: malformed DNS message".to_owned());
        }
        let typ = u16::from_be_bytes([msg[i], msg[i + 1]]);
        let rdlen = usize::from(u16::from_be_bytes([msg[i + 8], msg[i + 9]]));
        i += 10;
        if i + rdlen > msg.len() {
            return Err("soar: malformed DNS message".to_owned());
        }
        if typ == TYPE_AAAA && rdlen == 16 {
            aaaa.push(&msg[i..i + 16]);
        }
        if typ == TYPE_TXT {
            a.has_txt = true;
            a.txt.reserve(rdlen);
            let mut rd = &msg[i..i + rdlen];
            while !rd.is_empty() {
                let n = rd[0] as usize;
                if 1 + n > rd.len() {
                    return Err("soar: malformed DNS message".to_owned());
                }
                a.txt.extend_from_slice(&rd[1..1 + n]);
                rd = &rd[1 + n..];
            }
        }
        i += rdlen;
    }
    if !aaaa.is_empty() && !a.has_txt {
        let mut data = vec![0u8; aaaa.len() * AAAA_CHUNK];
        let mut seen = vec![false; aaaa.len()];
        for rr in aaaa {
            let k = rr[0] as usize;
            if k >= seen.len() || seen[k] {
                return Err("soar: malformed DNS message".to_owned());
            }
            seen[k] = true;
            let start = k * AAAA_CHUNK;
            data[start..start + AAAA_CHUNK].copy_from_slice(&rr[1..]);
        }
        let n = usize::from(u16::from_be_bytes([data[0], data[1]]));
        if 2 + n > data.len() {
            return Err("soar: malformed DNS message".to_owned());
        }
        a.txt = data[2..2 + n].to_vec();
        a.has_txt = true;
    }
    Ok(a)
}

fn skip_name(msg: &[u8], mut i: usize) -> Res<usize> {
    loop {
        let n = *msg
            .get(i)
            .ok_or_else(|| "soar: malformed DNS message".to_owned())? as usize;
        if n == 0 {
            return Ok(i + 1);
        }
        if n & 0xC0 == 0xC0 {
            return Ok(i + 2);
        }
        if n > MAX_LABEL {
            return Err("soar: malformed DNS message".to_owned());
        }
        i += 1 + n;
    }
}
