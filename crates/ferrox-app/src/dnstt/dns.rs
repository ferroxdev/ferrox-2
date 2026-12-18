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

fn read_name(bytes: &[u8], pos: &mut usize) -> Result<Name, String> {
    let mut labels = Vec::new();
    let mut pointers = 0usize;
    let mut seek_to = 0usize;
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
                labels.push(label.to_vec());
                *pos = end;
            }
            0xc0 => {
                let lower = *bytes.get(*pos).ok_or("unexpected EOF")?;
                *pos += 1;
                let offset = (usize::from(label_type & 0x3f) << 8) | usize::from(lower);
                if pointers == 0 {
                    seek_to = *pos;
                }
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

pub(crate) fn decode_rdata_txt(mut data: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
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
    Ok(out)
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
    let mut out = Vec::with_capacity(capacity);
    let mut quantum = [0u8; 8];
    let mut filled = 0usize;
    for raw in data {
        if raw == b'\r' || raw == b'\n' {
            continue;
        }
        quantum[filled] = match raw {
            b'A'..=b'Z' => raw - b'A',
            b'a'..=b'z' if fold_case => raw - b'a',
            b'2'..=b'7' => raw - b'2' + 26,
            _ => return None,
        };
        filled += 1;
        if filled == 8 {
            push_base32_quantum(&mut out, &quantum, 8);
            filled = 0;
        }
    }
    if filled > 0 {
        push_base32_quantum(&mut out, &quantum, filled);
    }
    Some(out)
}

pub(crate) fn query_wire(id: u16, zone: &Name, decoded: &[u8]) -> Result<Vec<u8>, String> {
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
    let mut encoded = [0u8; 255];
    encode_base32_lower(decoded, &mut encoded[..encoded_len]);
    let mut wire = Vec::with_capacity(12 + name_len + 4 + 11);
    wire.extend_from_slice(&id.to_be_bytes());
    wire.extend_from_slice(&0x0100u16.to_be_bytes());
    wire.extend_from_slice(&1u16.to_be_bytes());
    wire.extend_from_slice(&0u16.to_be_bytes());
    wire.extend_from_slice(&0u16.to_be_bytes());
    wire.extend_from_slice(&1u16.to_be_bytes());
    for label in encoded[..encoded_len].chunks(63) {
        wire.push(label.len() as u8);
        wire.extend_from_slice(label);
    }
    for label in &zone.0 {
        wire.push(label.len() as u8);
        wire.extend_from_slice(label);
    }
    wire.push(0);
    wire.extend_from_slice(&TYPE_TXT.to_be_bytes());
    wire.extend_from_slice(&CLASS_IN.to_be_bytes());
    wire.push(0);
    wire.extend_from_slice(&TYPE_OPT.to_be_bytes());
    wire.extend_from_slice(&4096u16.to_be_bytes());
    wire.extend_from_slice(&0u32.to_be_bytes());
    wire.extend_from_slice(&0u16.to_be_bytes());
    Ok(wire)
}

fn encode_base32_lower(data: &[u8], out: &mut [u8]) {
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut pos = 0usize;
    for chunk in data.chunks(5) {
        let mut buf = [0u8; 5];
        buf[..chunk.len()].copy_from_slice(chunk);
        let bits = u64::from(buf[0]) << 32
            | u64::from(buf[1]) << 24
            | u64::from(buf[2]) << 16
            | u64::from(buf[3]) << 8
            | u64::from(buf[4]);
        let out_len = (chunk.len() * 8).div_ceil(5);
        for i in 0..out_len {
            let shift = 35 - i * 5;
            out[pos] = ALPHABET[((bits >> shift) & 31) as usize];
            pos += 1;
        }
    }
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
            assert_eq!(decode_rdata_txt(&wire).unwrap(), data);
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
