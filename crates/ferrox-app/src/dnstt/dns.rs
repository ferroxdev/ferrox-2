//! DNSTT DNS wire format and base32.

use std::collections::HashMap;

pub(crate) const TYPE_TXT: u16 = 16;
pub(crate) const TYPE_OPT: u16 = 41;
pub(crate) const CLASS_IN: u16 = 1;
pub(crate) const RCODE_NOERROR: u16 = 0;
pub(crate) const RCODE_FORMAT: u16 = 1;
pub(crate) const RCODE_NAME: u16 = 3;
pub(crate) const RCODE_NOTIMPL: u16 = 4;
pub(crate) const EXTENDED_RCODE_BADVERS: u16 = 16;
const POINTER_LIMIT: usize = 10;

#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub(crate) struct Name(pub Vec<Vec<u8>>);

impl Name {
    pub(crate) fn new(labels: Vec<Vec<u8>>) -> Result<Self, String> {
        for label in &labels {
            if label.is_empty() {
                return Err("name contains a zero-length label".to_owned());
            }
            if label.len() > 63 {
                return Err("name contains a label longer than 63 octets".to_owned());
            }
        }
        if labels.iter().map(|label| label.len() + 1).sum::<usize>() + 1 > 255 {
            return Err("name is longer than 255 octets".to_owned());
        }
        Ok(Self(labels))
    }

    pub(crate) fn parse(text: &str) -> Result<Self, String> {
        let text = text.strip_suffix('.').unwrap_or(text);
        if text.is_empty() {
            return Ok(Self(Vec::new()));
        }
        Self::new(
            text.split('.')
                .map(|label| label.as_bytes().to_vec())
                .collect(),
        )
    }

    pub(crate) fn canonical(&self) -> String {
        if self.0.is_empty() {
            return ".".to_owned();
        }
        let mut out = String::new();
        for (i, label) in self.0.iter().enumerate() {
            if i > 0 {
                out.push('.');
            }
            for &byte in label {
                if byte == b'-' || byte.is_ascii_alphanumeric() {
                    out.push(char::from(byte));
                } else {
                    out.push_str(&format!("\\x{byte:02x}"));
                }
            }
        }
        out
    }

    pub(crate) fn prefix_before(&self, suffix: &Self) -> Option<&[Vec<u8>]> {
        if self.0.len() < suffix.0.len() {
            return None;
        }
        let split = self.0.len() - suffix.0.len();
        for (fore, aft) in self.0[split..].iter().zip(&suffix.0) {
            if !fore.eq_ignore_ascii_case(aft) {
                return None;
            }
        }
        Some(&self.0[..split])
    }

    #[cfg(test)]
    pub(crate) fn trim_suffix(&self, suffix: &Self) -> Option<Self> {
        self.prefix_before(suffix)
            .map(|prefix| Self(prefix.to_vec()))
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Question {
    pub(crate) name: Name,
    pub(crate) rtype: u16,
    pub(crate) class: u16,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Rr {
    pub(crate) name: Name,
    pub(crate) rtype: u16,
    pub(crate) class: u16,
    pub(crate) ttl: u32,
    pub(crate) data: Vec<u8>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Message {
    pub(crate) id: u16,
    pub(crate) flags: u16,
    pub(crate) question: Vec<Question>,
    pub(crate) answer: Vec<Rr>,
    pub(crate) authority: Vec<Rr>,
    pub(crate) additional: Vec<Rr>,
}

impl Message {
    pub(crate) fn opcode(&self) -> u16 {
        (self.flags >> 11) & 0xf
    }

    pub(crate) fn rcode(&self) -> u16 {
        self.flags & 0x000f
    }

    pub(crate) fn from_wire(bytes: &[u8]) -> Result<Self, String> {
        let mut message = Self::default();
        if bytes.len() < 12 {
            return Err("short DNS header".to_owned());
        }
        message.id = be16(bytes, 0)?;
        message.flags = be16(bytes, 2)?;
        let qd = be16(bytes, 4)? as usize;
        let an = be16(bytes, 6)? as usize;
        let ns = be16(bytes, 8)? as usize;
        let ar = be16(bytes, 10)? as usize;
        let mut pos = 12usize;
        for _ in 0..qd {
            message.question.push(read_question(bytes, &mut pos)?);
        }
        for _ in 0..an {
            message.answer.push(read_rr(bytes, &mut pos)?);
        }
        for _ in 0..ns {
            message.authority.push(read_rr(bytes, &mut pos)?);
        }
        for _ in 0..ar {
            message.additional.push(read_rr(bytes, &mut pos)?);
        }
        if pos != bytes.len() {
            return Err("trailing bytes after message".to_owned());
        }
        Ok(message)
    }

    pub(crate) fn to_wire(&self) -> Result<Vec<u8>, String> {
        let mut builder = Builder::default();
        builder.put_u16(self.id);
        builder.put_u16(self.flags);
        for count in [
            self.question.len(),
            self.answer.len(),
            self.authority.len(),
            self.additional.len(),
        ] {
            let count = u16::try_from(count).map_err(|_| "integer overflow".to_owned())?;
            builder.put_u16(count);
        }
        for question in &self.question {
            builder.put_name(&question.name);
            builder.put_u16(question.rtype);
            builder.put_u16(question.class);
        }
        for records in [&self.answer, &self.authority, &self.additional] {
            for rr in records {
                builder.put_name(&rr.name);
                builder.put_u16(rr.rtype);
                builder.put_u16(rr.class);
                builder.put_u32(rr.ttl);
                let len =
                    u16::try_from(rr.data.len()).map_err(|_| "integer overflow".to_owned())?;
                builder.put_u16(len);
                builder.out.extend_from_slice(&rr.data);
            }
        }
        Ok(builder.out)
    }
}

#[derive(Default)]
struct Builder {
    out: Vec<u8>,
    names: HashMap<String, usize>,
}

impl Builder {
    fn put_u16(&mut self, value: u16) {
        self.out.extend_from_slice(&value.to_be_bytes());
    }

    fn put_u32(&mut self, value: u32) {
        self.out.extend_from_slice(&value.to_be_bytes());
    }

    fn put_name(&mut self, name: &Name) {
        for (i, label) in name.0.iter().enumerate() {
            let suffix = Name(name.0[i..].to_vec()).canonical();
            if let Some(&offset) = self.names.get(&suffix)
                && offset & 0x3fff == offset
            {
                self.put_u16(0xc000 | offset as u16);
                return;
            }
            self.names.insert(suffix, self.out.len());
            self.out.push(label.len() as u8);
            self.out.extend_from_slice(label);
        }
        self.out.push(0);
    }
}

fn be16(bytes: &[u8], pos: usize) -> Result<u16, String> {
    let slice = bytes.get(pos..pos + 2).ok_or("unexpected EOF")?;
    Ok(u16::from_be_bytes([slice[0], slice[1]]))
}

fn read_name_parts<'a>(
    bytes: &'a [u8],
    pos: &mut usize,
    labels: &mut [&'a [u8]; 128],
) -> Result<(usize, bool), String> {
    let mut count = 0usize;
    let mut pointers = 0usize;
    let mut seek_to = 0usize;
    let mut used_pointer = false;
    let mut name_len = 0usize;
    loop {
        let label_type = *bytes.get(*pos).ok_or("unexpected EOF")?;
        *pos += 1;
        match label_type & 0xc0 {
            0x00 => {
                let length = usize::from(label_type & 0x3f);
                if length == 0 {
                    break;
                }
                let end = pos.checked_add(length).ok_or("unexpected EOF")?;
                let label = bytes.get(*pos..end).ok_or("unexpected EOF")?;
                if count == labels.len() {
                    return Err("name is longer than 255 octets".to_owned());
                }
                labels[count] = label;
                count += 1;
                name_len += length + 1;
                if name_len + 1 > 255 {
                    return Err("name is longer than 255 octets".to_owned());
                }
                *pos = end;
            }
            0xc0 => {
                let lower = *bytes.get(*pos).ok_or("unexpected EOF")?;
                *pos += 1;
                let offset = (usize::from(label_type & 0x3f) << 8) | usize::from(lower);
                if pointers == 0 {
                    seek_to = *pos;
                }
                used_pointer = true;
                pointers += 1;
                if pointers > POINTER_LIMIT {
                    return Err("too many compression pointers".to_owned());
                }
                *pos = offset;
            }
            _ => return Err("reserved label type".to_owned()),
        }
    }
    if pointers > 0 {
        *pos = seek_to;
    }
    Ok((count, used_pointer))
}

fn read_name(bytes: &[u8], pos: &mut usize) -> Result<Name, String> {
    let mut parts = [&[][..]; 128];
    let (count, _) = read_name_parts(bytes, pos, &mut parts)?;
    let labels = parts[..count].iter().map(|label| label.to_vec()).collect();
    Name::new(labels)
}

fn read_question(bytes: &[u8], pos: &mut usize) -> Result<Question, String> {
    let name = read_name(bytes, pos)?;
    let rtype = be16(bytes, *pos)?;
    let class = be16(bytes, *pos + 2)?;
    *pos += 4;
    Ok(Question { name, rtype, class })
}

fn read_rr(bytes: &[u8], pos: &mut usize) -> Result<Rr, String> {
    let name = read_name(bytes, pos)?;
    let rtype = be16(bytes, *pos)?;
    let class = be16(bytes, *pos + 2)?;
    let ttl = u32::from_be_bytes(
        bytes
            .get(*pos + 4..*pos + 8)
            .ok_or("unexpected EOF")?
            .try_into()
            .map_err(|_| "unexpected EOF")?,
    );
    let rd_length = usize::from(be16(bytes, *pos + 8)?);
    let data_start = (*pos).checked_add(10).ok_or("unexpected EOF")?;
    let data_end = data_start.checked_add(rd_length).ok_or("unexpected EOF")?;
    let data = bytes
        .get(data_start..data_end)
        .ok_or("unexpected EOF")?
        .to_vec();
    *pos = data_end;
    Ok(Rr {
        name,
        rtype,
        class,
        ttl,
        data,
    })
}

pub(crate) fn decode_rdata_txt_into(mut data: &[u8], out: &mut Vec<u8>) -> Result<(), String> {
    loop {
        let (&length, rest) = data.split_first().ok_or("unexpected EOF")?;
        let length = usize::from(length);
        let (chunk, rest) = rest.split_at_checked(length).ok_or("unexpected EOF")?;
        out.extend_from_slice(chunk);
        data = rest;
        if data.is_empty() {
            break;
        }
    }
    Ok(())
}

pub(crate) fn encode_rdata_txt(mut data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while data.len() > 255 {
        out.push(255);
        out.extend_from_slice(&data[..255]);
        data = &data[255..];
    }
    out.push(data.len() as u8);
    out.extend_from_slice(data);
    out
}

#[cfg(test)]
pub(crate) fn base32_encode(data: &[u8]) -> Vec<u8> {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = Vec::with_capacity(data.len().div_ceil(5) * 8);
    for chunk in data.chunks(5) {
        let mut buf = [0u8; 5];
        buf[..chunk.len()].copy_from_slice(chunk);
        let bits = u64::from(buf[0]) << 32
            | u64::from(buf[1]) << 24
            | u64::from(buf[2]) << 16
            | u64::from(buf[3]) << 8
            | u64::from(buf[4]);
        let chars = chunk.len() * 8;
        let out_len = chars.div_ceil(5);
        for i in 0..out_len {
            let shift = 35 - i * 5;
            out.push(ALPHABET[((bits >> shift) & 31) as usize]);
        }
    }
    out
}

#[cfg(test)]
pub(crate) fn base32_decode(data: &[u8]) -> Option<Vec<u8>> {
    decode_base32(data.iter().copied(), data.len() * 5 / 8, false)
}

pub(crate) fn base32_decode_labels(labels: &[Vec<u8>]) -> Option<Vec<u8>> {
    let len = labels.iter().map(Vec::len).sum::<usize>();
    decode_base32(labels.iter().flatten().copied(), len * 5 / 8, true)
}

fn decode_base32(
    data: impl Iterator<Item = u8>,
    capacity: usize,
    fold_case: bool,
) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    decode_base32_into(data, capacity, fold_case, &mut out)?;
    Some(out)
}

const fn decode_table(fold_case: bool) -> [u8; 256] {
    let mut table = [0xffu8; 256];
    let mut i = 0usize;
    while i < 26 {
        table[b'A' as usize + i] = i as u8;
        if fold_case {
            table[b'a' as usize + i] = i as u8;
        }
        i += 1;
    }
    i = 0;
    while i < 6 {
        table[b'2' as usize + i] = 26 + i as u8;
        i += 1;
    }
    table[b'\r' as usize] = 32;
    table[b'\n' as usize] = 32;
    table
}

const DECODE_UPPER: [u8; 256] = decode_table(false);
const DECODE_FOLD: [u8; 256] = decode_table(true);

fn decode_base32_into(
    data: impl Iterator<Item = u8>,
    capacity: usize,
    fold_case: bool,
    out: &mut Vec<u8>,
) -> Option<()> {
    let table = if fold_case {
        &DECODE_FOLD
    } else {
        &DECODE_UPPER
    };
    out.clear();
    out.reserve(capacity);
    let mut quantum = [0u8; 8];
    let mut filled = 0usize;
    for raw in data {
        let value = table[usize::from(raw)];
        if value >= 32 {
            if value == 32 {
                continue;
            }
            return None;
        }
        quantum[filled] = value;
        filled += 1;
        if filled == 8 {
            out.extend_from_slice(&[
                (quantum[0] << 3) | (quantum[1] >> 2),
                (quantum[1] << 6) | (quantum[2] << 1) | (quantum[3] >> 4),
                (quantum[3] << 4) | (quantum[4] >> 1),
                (quantum[4] << 7) | (quantum[5] << 2) | (quantum[6] >> 3),
                (quantum[6] << 5) | quantum[7],
            ]);
            filled = 0;
        }
    }
    if filled > 0 {
        push_base32_quantum(out, &quantum, filled);
    }
    Some(())
}

fn decode_base32_parts_into(labels: &[&[u8]], out: &mut Vec<u8>) -> Option<()> {
    let len = labels.iter().map(|label| label.len()).sum::<usize>();
    decode_base32_into(
        labels.iter().flat_map(|label| label.iter().copied()),
        len * 5 / 8,
        true,
        out,
    )
}

pub(crate) struct FastQuery<'a> {
    pub(crate) id: u16,
    pub(crate) question: &'a [u8],
}

pub(crate) fn parse_query_fast<'a>(
    bytes: &'a [u8],
    domain: &Name,
    payload: &mut Vec<u8>,
) -> Option<FastQuery<'a>> {
    payload.clear();
    if bytes.len() < 12 {
        return None;
    }
    let id = be16(bytes, 0).ok()?;
    let flags = be16(bytes, 2).ok()?;
    if flags & 0x8000 != 0 || (flags >> 11) & 0xf != 0 {
        return None;
    }
    if be16(bytes, 4).ok()? != 1
        || be16(bytes, 6).ok()? != 0
        || be16(bytes, 8).ok()? != 0
        || be16(bytes, 10).ok()? != 1
    {
        return None;
    }
    let mut pos = 12usize;
    let name_start = pos;
    let mut parts = [&[][..]; 128];
    let (count, used_pointer) = read_name_parts(bytes, &mut pos, &mut parts).ok()?;
    if used_pointer || count < domain.0.len() {
        return None;
    }
    let split = count - domain.0.len();
    for (label, suffix) in parts[split..count].iter().zip(&domain.0) {
        if !label.eq_ignore_ascii_case(suffix) {
            return None;
        }
    }
    decode_base32_parts_into(&parts[..split], payload)?;
    if payload.len() < 8 {
        return None;
    }
    let question_end = pos.checked_add(4)?;
    if question_end > bytes.len()
        || be16(bytes, pos).ok()? != TYPE_TXT
        || be16(bytes, pos + 2).ok()? != CLASS_IN
    {
        return None;
    }
    let question = &bytes[name_start..question_end];
    pos = question_end;
    if bytes.get(pos) != Some(&0) {
        return None;
    }
    pos += 1;
    if pos.checked_add(10)? != bytes.len() || be16(bytes, pos).ok()? != TYPE_OPT {
        return None;
    }
    let class = be16(bytes, pos + 2).ok()?;
    let ttl = u32::from_be_bytes(bytes.get(pos + 4..pos + 8)?.try_into().ok()?);
    if class < 1232 || (ttl >> 16) & 0xff != 0 || bytes[pos + 8] != 0 || bytes[pos + 9] != 0 {
        return None;
    }
    Some(FastQuery { id, question })
}

pub(crate) fn write_response_wire(
    id: u16,
    question: &[u8],
    payload: &[u8],
    wire: &mut Vec<u8>,
) -> Option<()> {
    let prefixes = payload.len().div_ceil(255).max(1);
    let txt_len = payload.len() + prefixes;
    let txt_len = u16::try_from(txt_len).ok()?;
    wire.clear();
    wire.reserve(12 + question.len() + 12 + usize::from(txt_len) + 11);
    wire.extend_from_slice(&id.to_be_bytes());
    wire.extend_from_slice(&[0x84, 0x00, 0, 1, 0, 1, 0, 0, 0, 1]);
    wire.extend_from_slice(question);
    wire.extend_from_slice(&[0xc0, 0x0c, 0, 16, 0, 1, 0, 0, 0, 60]);
    wire.extend_from_slice(&txt_len.to_be_bytes());
    let mut data = payload;
    while data.len() > 255 {
        wire.push(255);
        wire.extend_from_slice(&data[..255]);
        data = &data[255..];
    }
    wire.push(data.len() as u8);
    wire.extend_from_slice(data);
    wire.extend_from_slice(&[0, 0, 41, 16, 0, 0, 0, 0, 0, 0, 0]);
    Some(())
}

#[cfg(test)]
pub(crate) fn response_wire(id: u16, question: &[u8], payload: &[u8]) -> Option<Vec<u8>> {
    let mut wire = Vec::new();
    write_response_wire(id, question, payload, &mut wire)?;
    Some(wire)
}

pub(crate) enum ParsedResponse<'a> {
    Borrowed(&'a [u8]),
    Copied,
}

pub(crate) fn parse_response_fast<'a>(
    bytes: &'a [u8],
    zone: &Name,
    out: &mut Vec<u8>,
) -> Option<ParsedResponse<'a>> {
    out.clear();
    if bytes.len() < 12 {
        return None;
    }
    let flags = be16(bytes, 2).ok()?;
    if flags & 0x8000 == 0 || flags & 0x000f != 0 {
        return None;
    }
    if be16(bytes, 4).ok()? != 1
        || be16(bytes, 6).ok()? != 1
        || be16(bytes, 8).ok()? != 0
        || be16(bytes, 10).ok()? != 1
    {
        return None;
    }
    let mut pos = 12usize;
    let mut parts = [&[][..]; 128];
    let (question_count, used_pointer) = read_name_parts(bytes, &mut pos, &mut parts).ok()?;
    if used_pointer {
        return None;
    }
    let question_end = pos.checked_add(4)?;
    if question_end > bytes.len() {
        return None;
    }
    pos = question_end;
    if bytes
        .get(pos..)
        .is_some_and(|rest| rest.starts_with(&[0xc0, 0x0c]))
    {
        pos += 2;
        if question_count < zone.0.len() {
            return None;
        }
        let split = question_count - zone.0.len();
        for (label, suffix) in parts[split..question_count].iter().zip(&zone.0) {
            if !label.eq_ignore_ascii_case(suffix) {
                return None;
            }
        }
    } else {
        let mut answer = [&[][..]; 128];
        let (count, _) = read_name_parts(bytes, &mut pos, &mut answer).ok()?;
        if count < zone.0.len() {
            return None;
        }
        let split = count - zone.0.len();
        for (label, suffix) in answer[split..count].iter().zip(&zone.0) {
            if !label.eq_ignore_ascii_case(suffix) {
                return None;
            }
        }
    }
    let fields_end = pos.checked_add(10)?;
    let fields = bytes.get(pos..fields_end)?;
    if u16::from_be_bytes([fields[0], fields[1]]) != TYPE_TXT {
        return None;
    }
    let data_start = pos + 10;
    let data_end =
        data_start.checked_add(usize::from(u16::from_be_bytes([fields[8], fields[9]])))?;
    if data_end.checked_add(11) != Some(bytes.len()) || bytes[data_end] != 0 {
        return None;
    }
    if bytes[data_end + 9] != 0 || bytes[data_end + 10] != 0 {
        return None;
    }
    let data = &bytes[data_start..data_end];
    if let Some((&length, payload)) = data.split_first()
        && usize::from(length) == payload.len()
    {
        return Some(ParsedResponse::Borrowed(payload));
    }
    if decode_rdata_txt_into(data, out).is_err() {
        out.clear();
        return None;
    }
    Some(ParsedResponse::Copied)
}

pub(crate) const MAX_QUERY_WIRE: usize = 12 + 255 + 4 + 11;

const QUERY_ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
const QUERY_PAIRS: [[u8; 2]; 1024] = query_pairs();

const fn query_pairs() -> [[u8; 2]; 1024] {
    let mut table = [[0u8; 2]; 1024];
    let mut word = 0usize;
    while word < 1024 {
        table[word] = [QUERY_ALPHABET[word >> 5], QUERY_ALPHABET[word & 31]];
        word += 1;
    }
    table
}

pub(crate) fn write_query<'a>(
    id: u16,
    zone: &Name,
    decoded: &[u8],
    out: &'a mut [u8],
) -> Result<&'a [u8], String> {
    let encoded_len = (decoded.len() * 8).div_ceil(5);
    if encoded_len > 255 {
        return Err("name is longer than 255 octets".to_owned());
    }
    let encoded_labels = encoded_len.div_ceil(63);
    let name_len = encoded_len
        + encoded_labels
        + zone
            .0
            .iter()
            .try_fold(1usize, |sum, label| sum.checked_add(label.len() + 1))
            .ok_or_else(|| "name is longer than 255 octets".to_owned())?;
    if name_len > 255 {
        return Err("name is longer than 255 octets".to_owned());
    }
    let total = 12 + name_len + 4 + 11;
    let out = out
        .get_mut(..total)
        .ok_or_else(|| "name is longer than 255 octets".to_owned())?;
    let mut encoded = [0u8; 255];
    let mut encoded_at = 0usize;
    let (chunks, remainder) = decoded.as_chunks::<5>();
    for chunk in chunks {
        let bits = u64::from(chunk[0]) << 32
            | u64::from(chunk[1]) << 24
            | u64::from(chunk[2]) << 16
            | u64::from(chunk[3]) << 8
            | u64::from(chunk[4]);
        encoded[encoded_at..encoded_at + 2]
            .copy_from_slice(&QUERY_PAIRS[((bits >> 30) & 0x3ff) as usize]);
        encoded[encoded_at + 2..encoded_at + 4]
            .copy_from_slice(&QUERY_PAIRS[((bits >> 20) & 0x3ff) as usize]);
        encoded[encoded_at + 4..encoded_at + 6]
            .copy_from_slice(&QUERY_PAIRS[((bits >> 10) & 0x3ff) as usize]);
        encoded[encoded_at + 6..encoded_at + 8]
            .copy_from_slice(&QUERY_PAIRS[(bits & 0x3ff) as usize]);
        encoded_at += 8;
    }
    if !remainder.is_empty() {
        let mut buf = [0u8; 5];
        buf[..remainder.len()].copy_from_slice(remainder);
        let bits = u64::from(buf[0]) << 32
            | u64::from(buf[1]) << 24
            | u64::from(buf[2]) << 16
            | u64::from(buf[3]) << 8
            | u64::from(buf[4]);
        for i in 0..(remainder.len() * 8).div_ceil(5) {
            encoded[encoded_at] = QUERY_ALPHABET[((bits >> (35 - i * 5)) & 31) as usize];
            encoded_at += 1;
        }
    }
    debug_assert_eq!(encoded_at, encoded_len);
    out[..2].copy_from_slice(&id.to_be_bytes());
    out[2..12].copy_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 1]);
    let mut pos = 12usize;
    let mut left = &encoded[..encoded_len];
    while !left.is_empty() {
        let take = left.len().min(63);
        out[pos] = take as u8;
        pos += 1;
        out[pos..pos + take].copy_from_slice(&left[..take]);
        pos += take;
        left = &left[take..];
    }
    for label in &zone.0 {
        out[pos] = label.len() as u8;
        pos += 1;
        out[pos..pos + label.len()].copy_from_slice(label);
        pos += label.len();
    }
    out[pos] = 0;
    pos += 1;
    out[pos..pos + 2].copy_from_slice(&TYPE_TXT.to_be_bytes());
    pos += 2;
    out[pos..pos + 2].copy_from_slice(&CLASS_IN.to_be_bytes());
    pos += 2;
    out[pos..pos + 11].copy_from_slice(&[0, 0, 41, 16, 0, 0, 0, 0, 0, 0, 0]);
    pos += 11;
    debug_assert_eq!(pos, total);
    Ok(&out[..pos])
}

#[cfg(test)]
pub(crate) fn query_wire(id: u16, zone: &Name, decoded: &[u8]) -> Result<Vec<u8>, String> {
    let mut wire = [0u8; MAX_QUERY_WIRE];
    let encoded = write_query(id, zone, decoded, &mut wire)?;
    Ok(encoded.to_vec())
}

fn push_base32_quantum(out: &mut Vec<u8>, q: &[u8; 8], len: usize) {
    let bytes = match len {
        8 => 5,
        7 => 4,
        5 => 3,
        4 => 2,
        2 => 1,
        _ => 0,
    };
    if bytes >= 1 {
        out.push((q[0] << 3) | (q[1] >> 2));
    }
    if bytes >= 2 {
        out.push((q[1] << 6) | (q[2] << 1) | (q[3] >> 4));
    }
    if bytes >= 3 {
        out.push((q[3] << 4) | (q[4] >> 1));
    }
    if bytes >= 4 {
        out.push((q[4] << 7) | (q[5] << 2) | (q[6] >> 3));
    }
    if bytes >= 5 {
        out.push((q[6] << 5) | q[7]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base32_matches_go() {
        assert_eq!(base32_decode(b"A"), Some(vec![]));
        assert_eq!(base32_decode(b"AB"), Some(vec![0]));
        assert_eq!(base32_decode(b"ABC"), Some(vec![]));
        assert_eq!(base32_decode(b"ABCD"), Some(vec![0, 0x44]));
        assert_eq!(base32_decode(b"AAAAAA"), Some(vec![]));
        assert_eq!(base32_decode(b"AAAAAAA"), Some(vec![0, 0, 0, 0]));
        assert_eq!(base32_decode(b"abc"), None);
        assert_eq!(base32_decode(b"AA="), None);
        assert_eq!(base32_decode(b"A\r\nB"), Some(vec![0]));
        assert_eq!(base32_encode(b"\0\x44"), b"ABCA");
        assert_eq!(base32_encode(b"foobar"), b"MZXW6YTBOI");
    }

    fn legacy_query_wire(id: u16, zone: &Name, decoded: &[u8]) -> Result<Vec<u8>, String> {
        let mut encoded = base32_encode(decoded);
        for byte in &mut encoded {
            *byte = byte.to_ascii_lowercase();
        }
        let mut labels: Vec<Vec<u8>> = encoded.chunks(63).map(<[u8]>::to_vec).collect();
        labels.extend(zone.0.iter().cloned());
        let name = Name::new(labels)?;
        Message {
            id,
            flags: 0x0100,
            question: vec![Question {
                name,
                rtype: TYPE_TXT,
                class: CLASS_IN,
            }],
            additional: vec![Rr {
                name: Name::default(),
                rtype: TYPE_OPT,
                class: 4096,
                ttl: 0,
                data: Vec::new(),
            }],
            ..Message::default()
        }
        .to_wire()
    }

    #[test]
    fn query_wire_matches_message_builder() {
        let zones = [
            Name::parse(".").unwrap(),
            Name::parse("t.example").unwrap(),
            Name::parse(&format!("{}.example", "a".repeat(63))).unwrap(),
            Name::new(vec![vec![b'a'; 63]; 3]).unwrap(),
        ];
        let decoded: Vec<u8> = (0..241).map(|i| (i * 37 + 11) as u8).collect();
        for zone in &zones {
            for len in 0..=decoded.len() {
                let want = legacy_query_wire(0x1234, zone, &decoded[..len]);
                let got = query_wire(0x1234, zone, &decoded[..len]);
                assert_eq!(got.is_ok(), want.is_ok(), "len {len}");
                if let (Ok(got), Ok(want)) = (got, want) {
                    assert_eq!(got, want, "len {len} zone {}", zone.canonical());
                }
            }
        }
    }

    #[test]
    fn base32_labels_match_uppercased_decode() {
        let cases: &[&[&[u8]]] = &[
            &[b"mzxw6", b"ytboi"],
            &[b"mZXW6", b"ytBOI"],
            &[b"m\r\nz", b"xw6ytboi"],
            &[b"mzxw6", b"ytbo!"],
            &[b"a"],
        ];
        for labels in cases {
            let labels: Vec<Vec<u8>> = labels.iter().map(|label| label.to_vec()).collect();
            let encoded: Vec<u8> = labels
                .iter()
                .flatten()
                .map(|byte| byte.to_ascii_uppercase())
                .collect();
            assert_eq!(base32_decode_labels(&labels), base32_decode(&encoded));
        }
    }

    #[test]
    fn prefix_before_borrows_the_name_labels() {
        let name = Name::parse("payload.T.Example").unwrap();
        let suffix = Name::parse("t.example").unwrap();
        let prefix = name.prefix_before(&suffix).unwrap();
        assert!(std::ptr::eq(prefix.as_ptr(), name.0.as_ptr()));
        assert_eq!(prefix, &[b"payload".to_vec()]);
    }

    #[test]
    fn txt_roundtrip() {
        for len in [0, 1, 255, 256, 510, 511, 1024] {
            let data: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let wire = encode_rdata_txt(&data);
            let mut decoded = Vec::new();
            decode_rdata_txt_into(&wire, &mut decoded).unwrap();
            assert_eq!(decoded, data);
        }
        assert_eq!(encode_rdata_txt(&[]), vec![0]);
    }

    #[test]
    fn name_parsing_and_trim_suffix() {
        let name = Name::parse("Abc.Example.COM.").unwrap();
        let suffix = Name::parse("example.com").unwrap();
        let prefix = name.trim_suffix(&suffix).unwrap();
        assert_eq!(prefix, Name::parse("Abc").unwrap());
        assert_eq!(Name::parse(".").unwrap().canonical(), ".");
        assert_eq!(
            Name::new(vec![vec![b'a', 0], vec![b'b']])
                .unwrap()
                .canonical(),
            "a\\x00.b"
        );
    }

    #[test]
    fn fast_query_and_response_match_wire() {
        let zone = Name::parse("t.example.com").unwrap();
        for len in [8usize, 9, 17, 33, 100, 134] {
            let decoded: Vec<u8> = (0..len).map(|i| (i * 29 + 7) as u8).collect();
            let Ok(wire) = query_wire(0x1234, &zone, &decoded) else {
                continue;
            };
            let mut query_payload = Vec::new();
            let fast = parse_query_fast(&wire, &zone, &mut query_payload).unwrap();
            assert_eq!(fast.id, 0x1234);
            assert_eq!(query_payload, decoded);
            assert_eq!(fast.question, &wire[12..12 + fast.question.len()]);
            let payload: Vec<u8> = (0..len * 3).map(|i| (i * 31 + 3) as u8).collect();
            let response = response_wire(fast.id, fast.question, &payload).unwrap();
            let mut out = vec![1, 2, 3];
            match parse_response_fast(&response, &zone, &mut out).unwrap() {
                ParsedResponse::Borrowed(slice) => assert_eq!(slice, payload),
                ParsedResponse::Copied => assert_eq!(out, payload),
            }
        }
        let mut wire = query_wire(7, &zone, &[0u8; 8]).unwrap();
        wire[2] |= 0x80;
        assert!(parse_query_fast(&wire, &zone, &mut Vec::new()).is_none());
    }

    #[test]
    fn a_single_txt_chunk_is_borrowed_and_a_larger_reply_reuses_the_scratch() {
        let zone = Name::parse("t.example.com").unwrap();
        let query = query_wire(0x1234, &zone, &[0u8; 8]).unwrap();
        let fast = parse_query_fast(&query, &zone, &mut Vec::new()).unwrap();
        let small: Vec<u8> = (0..255).map(|i| (i * 7 + 1) as u8).collect();
        let response = response_wire(fast.id, fast.question, &small).unwrap();
        let mut scratch = Vec::new();
        let ParsedResponse::Borrowed(payload) =
            parse_response_fast(&response, &zone, &mut scratch).unwrap()
        else {
            panic!("a single TXT chunk must be borrowed");
        };
        let base = response.as_ptr() as usize;
        let ptr = payload.as_ptr() as usize;
        assert!(ptr >= base && ptr < base + response.len());
        assert_eq!(payload, small);
        assert!(scratch.is_empty());

        let large: Vec<u8> = (0..944).map(|i| (i * 11 + 3) as u8).collect();
        let response = response_wire(fast.id, fast.question, &large).unwrap();
        assert!(matches!(
            parse_response_fast(&response, &zone, &mut scratch).unwrap(),
            ParsedResponse::Copied
        ));
        let pointer = scratch.as_ptr();
        let capacity = scratch.capacity();
        assert_eq!(scratch, large);
        for _ in 0..3 {
            assert!(matches!(
                parse_response_fast(&response, &zone, &mut scratch).unwrap(),
                ParsedResponse::Copied
            ));
        }
        assert!(std::ptr::eq(scratch.as_ptr(), pointer));
        assert_eq!(scratch.capacity(), capacity);
    }

    #[test]
    fn server_query_and_reply_buffers_stay_fixed_across_repeats() {
        let zone = Name::parse("t.example.com").unwrap();
        let decoded = [0x5au8; 127];
        let query = query_wire(0x1234, &zone, &decoded).unwrap();
        let mut scratch = Vec::new();
        let fast = parse_query_fast(&query, &zone, &mut scratch).unwrap();
        let question = &query[12..12 + fast.question.len()];
        let scratch_ptr = scratch.as_ptr();
        let scratch_cap = scratch.capacity();
        assert_eq!(scratch, decoded);
        for _ in 0..3 {
            assert!(parse_query_fast(&query, &zone, &mut scratch).is_some());
        }
        assert!(std::ptr::eq(scratch.as_ptr(), scratch_ptr));
        assert_eq!(scratch.capacity(), scratch_cap);

        let reply: Vec<u8> = (0..944).map(|i| (i * 13 + 5) as u8).collect();
        let mut wire = Vec::new();
        write_response_wire(0x1234, question, &reply, &mut wire).unwrap();
        let wire_ptr = wire.as_ptr();
        let wire_cap = wire.capacity();
        let first = wire.clone();
        for _ in 0..3 {
            write_response_wire(0x1234, question, &reply, &mut wire).unwrap();
        }
        assert!(std::ptr::eq(wire.as_ptr(), wire_ptr));
        assert_eq!(wire.capacity(), wire_cap);
        assert_eq!(wire, first);
    }

    #[test]
    fn the_query_encode_probe_costs_the_encode_and_nothing_else() {
        let zone = Name::parse("t.example.com").unwrap();
        let decoded = [0x5au8; 127];
        let mut out = [0u8; MAX_QUERY_WIRE];
        let mut fold = 0u32;
        for _ in 0..64 {
            let wire = write_query(0x1234, &zone, &decoded, &mut out).unwrap();
            for &byte in wire {
                fold = fold.wrapping_mul(31).wrapping_add(u32::from(byte));
            }
        }
        assert_eq!(fold, 1_311_266_112, "64 queries of 127 bytes");
    }

    #[test]
    fn the_response_borrow_probe_costs_the_parse_and_nothing_else() {
        let zone = Name::parse("t.example.com").unwrap();
        let query = query_wire(0x1234, &zone, &[0u8; 8]).unwrap();
        let fast = parse_query_fast(&query, &zone, &mut Vec::new()).unwrap();
        let payload: Vec<u8> = (0..127).map(|i| (i * 7 + 1) as u8).collect();
        let response = response_wire(fast.id, fast.question, &payload).unwrap();
        let mut scratch = Vec::new();
        let mut fold = 0u32;
        for _ in 0..64 {
            let ParsedResponse::Borrowed(bytes) =
                parse_response_fast(&response, &zone, &mut scratch).unwrap()
            else {
                panic!("single TXT chunk is borrowed");
            };
            for &byte in bytes {
                fold = fold.wrapping_mul(31).wrapping_add(u32::from(byte));
            }
        }
        assert_eq!(fold, 2_124_683_264, "64 borrowed 127-byte responses");
    }

    #[test]
    fn a_query_is_written_into_the_callers_buffer() {
        let zone = Name::parse("t.example.com").unwrap();
        let decoded = [0x5au8; 127];
        let mut wire = vec![0u8; MAX_QUERY_WIRE];
        let pointer = wire.as_ptr();
        let capacity = wire.capacity();
        {
            let written = write_query(0x1234, &zone, &decoded, &mut wire).unwrap();
            assert!(std::ptr::eq(written.as_ptr(), pointer));
            assert_eq!(written, query_wire(0x1234, &zone, &decoded).unwrap());
        }
        assert!(std::ptr::eq(wire.as_ptr(), pointer));
        assert_eq!(wire.capacity(), capacity);
    }

    #[test]
    fn response_wire_matches_message_builder() {
        let zone = Name::parse("t.example.com").unwrap();
        let query = query_wire(0x4321, &zone, &[0u8; 8]).unwrap();
        let mut scratch = Vec::new();
        let fast = parse_query_fast(&query, &zone, &mut scratch).unwrap();
        let name = Message::from_wire(&query).unwrap().question[0].name.clone();
        for len in [0usize, 1, 254, 255, 256, 512, 944] {
            let payload: Vec<u8> = (0..len).map(|i| (i * 17 + 1) as u8).collect();
            let legacy = Message {
                id: 0x4321,
                flags: 0x8400,
                question: vec![Question {
                    name: name.clone(),
                    rtype: TYPE_TXT,
                    class: CLASS_IN,
                }],
                answer: vec![Rr {
                    name: name.clone(),
                    rtype: TYPE_TXT,
                    class: CLASS_IN,
                    ttl: 60,
                    data: encode_rdata_txt(&payload),
                }],
                additional: vec![Rr {
                    name: Name::default(),
                    rtype: TYPE_OPT,
                    class: 4096,
                    ttl: 0,
                    data: Vec::new(),
                }],
                ..Message::default()
            }
            .to_wire()
            .unwrap();
            assert_eq!(
                response_wire(0x4321, fast.question, &payload).unwrap(),
                legacy
            );
        }
    }

    #[test]
    fn message_roundtrip_compression() {
        let message = Message {
            id: 0x1234,
            flags: 0x0100,
            question: vec![Question {
                name: Name::parse("www.example.com").unwrap(),
                rtype: TYPE_TXT,
                class: CLASS_IN,
            }],
            answer: vec![Rr {
                name: Name::parse("www.example.com").unwrap(),
                rtype: TYPE_TXT,
                class: CLASS_IN,
                ttl: 60,
                data: encode_rdata_txt(b"hello"),
            }],
            authority: Vec::new(),
            additional: vec![Rr {
                name: Name::default(),
                rtype: TYPE_OPT,
                class: 1232,
                ttl: 0,
                data: Vec::new(),
            }],
        };
        let wire = message.to_wire().unwrap();
        assert!(wire.windows(2).any(|pair| pair == [0xc0, 0x0c]));
        assert_eq!(Message::from_wire(&wire).unwrap(), message);
    }
}
