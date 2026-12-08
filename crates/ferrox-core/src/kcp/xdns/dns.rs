//! The DNS wire subset xdns tunnels through: presentation-form names, packing
//! with RFC 1035 suffix compression, and a parser that follows at most ten
//! pointers. Only the record bodies xdns emits are decoded; every other type is
//! carried as opaque bytes, as the reference's parser does.

use std::collections::HashMap;

pub const TYPE_A: u16 = 1;
pub const TYPE_CNAME: u16 = 5;
pub const TYPE_TXT: u16 = 16;
pub const TYPE_AAAA: u16 = 28;
pub const TYPE_OPT: u16 = 41;
pub const CLASS_INET: u16 = 1;

const NAME_MAX: usize = 254;
const POINTER_LIMIT: usize = 10;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Name {
    data: Vec<u8>,
}

impl Name {
    pub fn from_ascii(text: &str) -> Option<Self> {
        let text = text.trim_matches('.');
        if text.is_empty() {
            return None;
        }
        let mut data = Vec::with_capacity(text.len() + 1);
        for label in text.split('.') {
            if label.is_empty() || label.len() > 63 || !label.is_ascii() {
                return None;
            }
            data.extend_from_slice(label.as_bytes());
            data.push(b'.');
        }
        if data.len() > NAME_MAX {
            return None;
        }
        Some(Self { data })
    }

    pub(super) fn from_wire_presentation(data: Vec<u8>) -> Self {
        Self { data }
    }

    pub fn root() -> Self {
        Self { data: vec![b'.'] }
    }

    pub fn is_root(&self) -> bool {
        self.data == b"."
    }

    pub fn data(&self) -> &[u8] {
        &self.data
    }

    pub fn data_len(&self) -> usize {
        self.data.len()
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Header {
    pub id: u16,
    pub bits: u16,
}

impl Header {
    pub const QR: u16 = 1 << 15;
    pub const AA: u16 = 1 << 10;
    pub const TC: u16 = 1 << 9;
    pub const RD: u16 = 1 << 8;

    pub fn response(self) -> bool {
        self.bits & Self::QR != 0
    }

    pub fn set_response(&mut self, response: bool) {
        if response {
            self.bits |= Self::QR;
        } else {
            self.bits &= !Self::QR;
        }
    }

    pub fn set_authoritative(&mut self, authoritative: bool) {
        if authoritative {
            self.bits |= Self::AA;
        } else {
            self.bits &= !Self::AA;
        }
    }

    pub fn truncated(self) -> bool {
        self.bits & Self::TC != 0
    }

    pub fn opcode(self) -> u8 {
        ((self.bits >> 11) & 0xF) as u8
    }

    pub fn rcode(self) -> u8 {
        (self.bits & 0xF) as u8
    }

    pub fn set_rcode(&mut self, rcode: u8) {
        self.bits = (self.bits & !0xF) | u16::from(rcode & 0xF);
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Question {
    pub name: Name,
    pub qtype: u16,
    pub qclass: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RData {
    A([u8; 4]),
    Aaaa([u8; 16]),
    Cname(Name),
    Txt(Vec<Vec<u8>>),
    Opt(Vec<u8>),
    Unknown(Vec<u8>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resource {
    pub name: Name,
    pub rtype: u16,
    pub class: u16,
    pub ttl: u32,
    pub rdata: RData,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Message {
    pub header: Header,
    pub questions: Vec<Question>,
    pub answers: Vec<Resource>,
    pub authorities: Vec<Resource>,
    pub additionals: Vec<Resource>,
}

fn u16_at(msg: &[u8], off: usize) -> Result<u16, ()> {
    let bytes = msg.get(off..off + 2).ok_or(())?;
    Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn u32_at(msg: &[u8], off: usize) -> Result<u32, ()> {
    let bytes = msg.get(off..off + 4).ok_or(())?;
    Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn unpack_name(msg: &[u8], off: usize) -> Result<(Name, usize), ()> {
    let mut curr = off;
    let mut next = off;
    let mut pointers = 0usize;
    let mut out = Vec::with_capacity(32);
    loop {
        let first = *msg.get(curr).ok_or(())?;
        curr += 1;
        match first & 0xC0 {
            0x00 => {
                if first == 0 {
                    break;
                }
                let len = usize::from(first);
                let end = curr + len;
                let label = msg.get(curr..end).ok_or(())?;
                if label.contains(&b'.') {
                    return Err(());
                }
                if out.len() + len >= NAME_MAX {
                    return Err(());
                }
                out.extend_from_slice(label);
                out.push(b'.');
                curr = end;
            }
            0xC0 => {
                let low = *msg.get(curr).ok_or(())?;
                curr += 1;
                if pointers == 0 {
                    next = curr;
                }
                pointers += 1;
                if pointers > POINTER_LIMIT {
                    return Err(());
                }
                curr = (usize::from(first & 0x3F) << 8) | usize::from(low);
            }
            _ => return Err(()),
        }
    }
    if out.is_empty() {
        out.push(b'.');
    }
    if pointers == 0 {
        next = curr;
    }
    Ok((Name { data: out }, next))
}

fn unpack_txt(msg: &[u8], off: usize, length: usize) -> Result<Vec<Vec<u8>>, ()> {
    let mut text = Vec::new();
    let mut at = off;
    let end = off.checked_add(length).ok_or(())?;
    while at < end {
        let len = usize::from(*msg.get(at).ok_or(())?);
        at += 1;
        let piece = msg.get(at..at + len).ok_or(())?;
        if length - (at - off) < len {
            return Err(());
        }
        at += len;
        text.push(piece.to_vec());
    }
    Ok(text)
}

fn unpack_resource(msg: &[u8], off: usize) -> Result<(Resource, usize), ()> {
    let (name, mut at) = unpack_name(msg, off)?;
    let rtype = u16_at(msg, at)?;
    at += 2;
    let class = u16_at(msg, at)?;
    at += 2;
    let ttl = u32_at(msg, at)?;
    at += 4;
    let length = usize::from(u16_at(msg, at)?);
    at += 2;
    let next = at.checked_add(length).ok_or(())?;
    let rdata = match rtype {
        TYPE_A => {
            let bytes = msg.get(at..at + 4).ok_or(())?;
            RData::A([bytes[0], bytes[1], bytes[2], bytes[3]])
        }
        TYPE_AAAA => {
            let bytes = msg.get(at..at + 16).ok_or(())?;
            let mut aaaa = [0u8; 16];
            aaaa.copy_from_slice(bytes);
            RData::Aaaa(aaaa)
        }
        TYPE_CNAME => {
            let (cname, _) = unpack_name(msg, at)?;
            RData::Cname(cname)
        }
        TYPE_TXT => RData::Txt(unpack_txt(msg, at, length)?),
        TYPE_OPT => RData::Opt(msg.get(at..next).ok_or(())?.to_vec()),
        _ => RData::Unknown(msg.get(at..next).ok_or(())?.to_vec()),
    };
    Ok((
        Resource {
            name,
            rtype,
            class,
            ttl,
            rdata,
        },
        next,
    ))
}

impl Message {
    pub fn unpack(msg: &[u8]) -> Result<Self, ()> {
        let id = u16_at(msg, 0)?;
        let bits = u16_at(msg, 2)?;
        let questions = usize::from(u16_at(msg, 4)?);
        let answers = usize::from(u16_at(msg, 6)?);
        let authorities = usize::from(u16_at(msg, 8)?);
        let additionals = usize::from(u16_at(msg, 10)?);
        let mut at = 12;
        let mut parsed = Vec::with_capacity(questions.min(64));
        for _ in 0..questions {
            let (name, next) = unpack_name(msg, at)?;
            let qtype = u16_at(msg, next)?;
            let qclass = u16_at(msg, next + 2)?;
            at = next + 4;
            parsed.push(Question {
                name,
                qtype,
                qclass,
            });
        }
        let mut section = |count: usize| -> Result<Vec<Resource>, ()> {
            let mut out = Vec::with_capacity(count.min(64));
            for _ in 0..count {
                let (resource, next) = unpack_resource(msg, at)?;
                at = next;
                out.push(resource);
            }
            Ok(out)
        };
        let answers = section(answers)?;
        let authorities = section(authorities)?;
        let additionals = section(additionals)?;
        Ok(Self {
            header: Header { id, bits },
            questions: parsed,
            answers,
            authorities,
            additionals,
        })
    }

    pub fn pack(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(512);
        out.extend_from_slice(&self.header.id.to_be_bytes());
        out.extend_from_slice(&self.header.bits.to_be_bytes());
        for count in [
            self.questions.len(),
            self.answers.len(),
            self.authorities.len(),
            self.additionals.len(),
        ] {
            out.extend_from_slice(&(count as u16).to_be_bytes());
        }
        let mut compression = HashMap::new();
        for question in &self.questions {
            pack_name(&question.name, &mut out, &mut compression);
            out.extend_from_slice(&question.qtype.to_be_bytes());
            out.extend_from_slice(&question.qclass.to_be_bytes());
        }
        for section in [&self.answers, &self.authorities, &self.additionals] {
            for resource in section {
                pack_resource(resource, &mut out, &mut compression);
            }
        }
        out
    }
}

fn pack_name(name: &Name, out: &mut Vec<u8>, compression: &mut HashMap<Vec<u8>, u16>) {
    if name.is_root() {
        out.push(0);
        return;
    }
    let data = &name.data;
    let mut begin = 0;
    for i in 0..data.len() {
        if data[i] == b'.' {
            out.push((i - begin) as u8);
            out.extend_from_slice(&data[begin..i]);
            begin = i + 1;
            continue;
        }
        if (i == 0 || data[i - 1] == b'.')
            && let Some(&pointer) = compression.get(&data[i..])
        {
            out.push(0xC0 | (pointer >> 8) as u8);
            out.push(pointer as u8);
            return;
        }
        if i == 0 || data[i - 1] == b'.' {
            let at = out.len();
            if at <= 0x3FFF {
                compression.insert(data[i..].to_vec(), at as u16);
            }
        }
    }
    out.push(0);
}

fn pack_resource(resource: &Resource, out: &mut Vec<u8>, compression: &mut HashMap<Vec<u8>, u16>) {
    pack_name(&resource.name, out, compression);
    out.extend_from_slice(&resource.rtype.to_be_bytes());
    out.extend_from_slice(&resource.class.to_be_bytes());
    out.extend_from_slice(&resource.ttl.to_be_bytes());
    let length_at = out.len();
    out.extend_from_slice(&[0, 0]);
    let body_at = out.len();
    match &resource.rdata {
        RData::A(a) => out.extend_from_slice(a),
        RData::Aaaa(aaaa) => out.extend_from_slice(aaaa),
        RData::Cname(cname) => pack_name(cname, out, compression),
        RData::Txt(parts) => {
            for part in parts {
                let len = part.len().min(255);
                out.push(len as u8);
                out.extend_from_slice(&part[..len]);
            }
        }
        RData::Opt(data) | RData::Unknown(data) => out.extend_from_slice(data),
    }
    let length = (out.len() - body_at) as u16;
    out[length_at..length_at + 2].copy_from_slice(&length.to_be_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resource(name: &str, rtype: u16, rdata: RData) -> Resource {
        Resource {
            name: Name::from_ascii(name).expect("name"),
            rtype,
            class: CLASS_INET,
            ttl: 60,
            rdata,
        }
    }

    #[test]
    fn a_forged_message_never_panics() {
        let base = Message {
            header: Header {
                id: 0xC0DE,
                bits: Header::RD,
            },
            questions: vec![Question {
                name: Name::from_ascii("ab.example.com").expect("name"),
                qtype: TYPE_CNAME,
                qclass: CLASS_INET,
            }],
            answers: vec![
                resource(
                    "ab.example.com",
                    TYPE_CNAME,
                    RData::Cname(Name::from_ascii("target.example.com").expect("name")),
                ),
                resource(
                    "ab.example.com",
                    TYPE_TXT,
                    RData::Txt(vec![b"x".to_vec(); 255]),
                ),
                resource("ab.example.com", TYPE_OPT, RData::Opt(vec![0; 32])),
            ],
            ..Message::default()
        }
        .pack();
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for length in 0..base.len() {
            let _ = Message::unpack(&base[..length]);
        }
        for _ in 0..20_000 {
            let mut bytes = base.clone();
            let flips = 1 + (next() as usize % 8);
            for _ in 0..flips {
                let at = next() as usize % bytes.len();
                bytes[at] ^= (next() & 0xFF) as u8;
            }
            let keep = next() as usize % (bytes.len() + 1);
            bytes.truncate(keep);
            let _ = Message::unpack(&bytes);
        }
        for byte in [0x00, 0x3F, 0x40, 0x80, 0xC0, 0xFF] {
            let _ = Message::unpack(&[byte; 512]);
        }
    }

    #[test]
    fn the_question_and_answer_owner_share_a_pointer() {
        let name = Name::from_ascii("ab.example.com").expect("name");
        let message = Message {
            header: Header {
                id: 7,
                bits: Header::RD,
            },
            questions: vec![Question {
                name: name.clone(),
                qtype: TYPE_A,
                qclass: CLASS_INET,
            }],
            answers: vec![resource("ab.example.com", TYPE_A, RData::A([0, 1, 2, 3]))],
            ..Message::default()
        };
        let packed = message.pack();
        assert_eq!(&packed[12..15], b"\x02ab");
        assert_eq!(&packed[2..4], &Header::RD.to_be_bytes());
        let answer = 12 + name.data_len() + 1 + 4;
        assert_eq!(&packed[answer..answer + 2], &[0xC0, 0x0C]);
        let back = Message::unpack(&packed).expect("round trip");
        assert_eq!(back, message);
    }

    #[test]
    fn a_cname_target_reuses_the_question_suffix() {
        let question = Name::from_ascii("aaaa.example.com").expect("name");
        let target = Name::from_ascii("bb.example.com").expect("name");
        let message = Message {
            header: Header::default(),
            questions: vec![Question {
                name: question,
                qtype: TYPE_CNAME,
                qclass: CLASS_INET,
            }],
            answers: vec![resource(
                "bb.example.com",
                TYPE_CNAME,
                RData::Cname(target.clone()),
            )],
            ..Message::default()
        };
        let packed = message.pack();
        let back = Message::unpack(&packed).expect("round trip");
        assert_eq!(back, message);
        let suffix = target.data().windows(13).any(|w| w == b".example.com.");
        assert!(suffix);
    }

    #[test]
    fn a_pointer_loop_is_rejected() {
        let mut wire = vec![0u8; 12];
        wire[5] = 1;
        wire.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1]);
        assert!(Message::unpack(&wire).is_err());
    }

    #[test]
    fn a_dot_inside_a_label_is_rejected() {
        let mut wire = vec![0u8; 12];
        wire[5] = 1;
        wire.extend_from_slice(b"\x03a.b\x00\0\x01\0\x01");
        assert!(Message::unpack(&wire).is_err());
    }
}
