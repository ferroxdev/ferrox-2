//! The base32 domain codec: a payload becomes the leftmost labels of a name
//! under a configured domain, and a name under that domain decodes back.
//!
//! The reference runs the domain through `idna.ToASCII`; this tree punycodes
//! non-ASCII labels and validates label lengths, but carries no UTS #46 mapping
//! tables. A name that only differs by a width or case mapping is the divergence.

use super::dns::{Name, TYPE_A, TYPE_AAAA, TYPE_CNAME, TYPE_TXT};

const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

pub const TYPE_MAP: [(u16, u8); 4] = [(TYPE_A, 0), (TYPE_CNAME, 1), (TYPE_TXT, 2), (TYPE_AAAA, 3)];

pub fn type_code(qtype: u16) -> Option<u8> {
    TYPE_MAP
        .iter()
        .find_map(|(kind, code)| (*kind == qtype).then_some(*code))
}

pub fn type_from_code(code: u8) -> u16 {
    TYPE_MAP
        .iter()
        .find_map(|(kind, mapped)| (*mapped == code & 3).then_some(*kind))
        .unwrap_or(TYPE_A)
}

fn encoded_len(n: usize) -> usize {
    n / 5 * 8 + (n % 5 * 8).div_ceil(5)
}

fn decoded_len(n: usize) -> usize {
    n / 8 * 5 + n % 8 * 5 / 8
}

#[cfg(test)]
fn base32_encode(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(encoded_len(data.len()));
    let mut buffer: u32 = 0;
    let mut bits = 0u32;
    for &byte in data {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((buffer >> bits) & 31) as usize]);
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((buffer << (5 - bits)) & 31) as usize]);
    }
    out
}

fn base32_value(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a'),
        b'2'..=b'7' => Some(byte - b'2' + 26),
        _ => None,
    }
}

#[cfg(test)]
fn base32_decode(data: &[u8]) -> Option<Vec<u8>> {
    let mut out = vec![0u8; decoded_len(data.len())];
    let len = base32_decode_prefix_into(data, &mut out)?;
    out.truncate(len);
    Some(out)
}

fn base32_decode_prefix_into(prefix: &[u8], out: &mut [u8]) -> Option<usize> {
    let len = prefix.iter().filter(|&&byte| byte != b'.').count();
    let full = len / 8 * 8;
    let remainder = len % 8;
    let kept = match remainder {
        0 => 0,
        2 => 1,
        4 => 2,
        5 => 3,
        7 => 4,
        _ => return None,
    };
    let limit = decoded_len(full) + kept;
    let mut written = 0usize;
    let mut produced = 0usize;
    let mut buffer: u32 = 0;
    let mut bits = 0u32;
    for (index, &byte) in prefix.iter().filter(|&&byte| byte != b'.').enumerate() {
        let value = base32_value(byte)?;
        buffer = (buffer << 5) | u32::from(value);
        bits += 5;
        if bits >= 8 && (index < full || produced < limit) {
            bits -= 8;
            if written < out.len() {
                out[written] = (buffer >> bits) as u8;
                written += 1;
            }
            produced += 1;
        }
    }
    Some(written)
}

fn adapt(mut delta: u32, points: u32, first: bool) -> u32 {
    delta = if first { delta / 700 } else { delta / 2 };
    delta += delta / points.max(1);
    let mut k = 0;
    while delta > 455 {
        delta /= 35;
        k += 36;
    }
    k + 36 * delta / (delta + 38)
}

fn puny_digit(value: u32) -> char {
    if value < 26 {
        char::from(b'a' + value as u8)
    } else {
        char::from(b'0' + (value - 26) as u8)
    }
}

fn punycode(label: &str) -> Option<String> {
    let points: Vec<u32> = label.chars().map(u32::from).collect();
    let mut out: String = points
        .iter()
        .filter(|&&point| point < 0x80)
        .filter_map(|&point| char::from_u32(point))
        .collect();
    let basic = out.chars().count() as u32;
    if basic > 0 {
        out.push('-');
    }
    let mut handled = basic;
    let mut n: u32 = 128;
    let mut delta: u32 = 0;
    let mut bias: u32 = 72;
    let total = points.len() as u32;
    while handled < total {
        let next = *points.iter().filter(|&&point| point >= n).min()?;
        delta = delta.checked_add((next - n).checked_mul(handled + 1)?)?;
        n = next;
        for &point in &points {
            if point < n {
                delta = delta.checked_add(1)?;
            } else if point == n {
                let mut q = delta;
                let mut k: u32 = 36;
                loop {
                    let t = if k <= bias {
                        1
                    } else if k >= bias + 26 {
                        26
                    } else {
                        k - bias
                    };
                    if q < t {
                        break;
                    }
                    out.push(puny_digit(t + (q - t) % (36 - t)));
                    q = (q - t) / (36 - t);
                    k += 36;
                }
                out.push(puny_digit(q));
                bias = adapt(delta, handled + 1, handled == basic);
                delta = 0;
                handled += 1;
            }
        }
        delta = delta.checked_add(1)?;
        n = n.checked_add(1)?;
    }
    Some(out)
}

fn to_ascii(domain: &str) -> Option<String> {
    let mapped = domain.replace(['\u{3002}', '\u{FF0E}', '\u{FF61}'], ".");
    let mut out = String::with_capacity(mapped.len());
    for label in mapped.split('.') {
        if !out.is_empty() {
            out.push('.');
        }
        let lower = label.to_lowercase();
        if lower.is_ascii() || lower.starts_with("xn--") {
            out.push_str(&lower);
        } else {
            out.push_str("xn--");
            out.push_str(&punycode(&lower)?);
        }
    }
    Some(out)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Domain {
    pub(super) name: Name,
    pub(super) len_limit: usize,
    pub(super) label_limit: usize,
    pub(super) types: Vec<u16>,
    pub(super) edns0: u16,
    pub(super) cap: usize,
    pub(super) len_max: usize,
}

impl Domain {
    pub fn new(
        domain: &str,
        len_limit: i32,
        label_limit: i32,
        types: &[u16],
        edns0: u16,
    ) -> Result<Self, String> {
        if domain.contains("..") {
            return Err("invalid domain".to_owned());
        }
        if !(0..=255).contains(&len_limit) {
            return Err("lenLimit < 0 || lenLimit > 255".to_owned());
        }
        if !(0..=63).contains(&label_limit) {
            return Err("labelLimit < 0 || labelLimit > 63".to_owned());
        }
        if types.is_empty() {
            return Err("empty types".to_owned());
        }
        if types
            .iter()
            .any(|kind| !matches!(*kind, TYPE_A | TYPE_CNAME | TYPE_TXT | TYPE_AAAA))
        {
            return Err("unknown types".to_owned());
        }
        if edns0 != 0 && !(512..=4096).contains(&edns0) {
            return Err("edns0 != 0 && (edns0 < 512 || edns0 > 4096)".to_owned());
        }
        let ascii = to_ascii(domain).ok_or_else(|| "invalid domain".to_owned())?;
        let ascii = ascii.trim_matches('.');
        if ascii.is_empty() {
            return Err("empty domain".to_owned());
        }
        for label in ascii.split('.') {
            if label.is_empty() || label.len() > 63 {
                return Err("invalid domain".to_owned());
            }
        }
        let name = Name::from_ascii(ascii).ok_or_else(|| "invalid domain".to_owned())?;
        let len_limit = len_limit as usize;
        let label_limit = label_limit as usize;
        if len_limit < name.data_len() + 1 {
            return Err("lenLimit < int(name.Length)+1".to_owned());
        }
        let n = (len_limit - name.data_len() - 1) / (label_limit + 1);
        let left = (len_limit - name.data_len() - 1) % (label_limit + 1);
        let mut total = n * label_limit;
        if left > 1 {
            total += left - 1;
        }
        let cap = decoded_len(total);
        if cap < 17 {
            return Err("cap < 17".to_owned());
        }
        let total = encoded_len(cap);
        let mut len_max = name.data_len() + 1 + total + total / label_limit;
        if !total.is_multiple_of(label_limit) {
            len_max += 1;
        }
        Ok(Self {
            name,
            len_limit,
            label_limit,
            types: types.to_vec(),
            edns0,
            cap,
            len_max,
        })
    }

    pub fn is_domain(&self, name: &Name) -> bool {
        let ours = self.name.data();
        let theirs = name.data();
        if ours.len() >= theirs.len() {
            return false;
        }
        let start = theirs.len() - ours.len();
        theirs[start..]
            .iter()
            .zip(ours)
            .all(|(a, b)| a.eq_ignore_ascii_case(b))
    }

    pub fn has_type(&self, qtype: u16) -> bool {
        self.types.contains(&qtype)
    }

    pub fn encode(&self, data: &[u8]) -> Option<Name> {
        let label = self.label_limit.max(1);
        let encoded = encoded_len(data.len());
        let mut out = Vec::with_capacity(encoded + encoded / label + self.name.data_len() + 2);
        let mut buffer: u32 = 0;
        let mut bits = 0u32;
        let mut written = 0usize;
        for &byte in data {
            buffer = (buffer << 8) | u32::from(byte);
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                out.push(ALPHABET[((buffer >> bits) & 31) as usize].to_ascii_lowercase());
                written += 1;
                if written.is_multiple_of(label) {
                    out.push(b'.');
                }
            }
        }
        if bits > 0 {
            out.push(ALPHABET[((buffer << (5 - bits)) & 31) as usize].to_ascii_lowercase());
            written += 1;
            if written.is_multiple_of(label) {
                out.push(b'.');
            }
        }
        if written > 0 && !written.is_multiple_of(label) {
            out.push(b'.');
        }
        out.extend_from_slice(self.name.data());
        if out.len() > 254 {
            return None;
        }
        Some(Name::from_wire_presentation(out))
    }

    pub fn decode(&self, decoded: &mut [u8], name: &Name) -> usize {
        if !self.is_domain(name) {
            return 0;
        }
        let theirs = name.data();
        let prefix = &theirs[..theirs.len() - self.name.data_len()];
        base32_decode_prefix_into(prefix, decoded).unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base32_matches_the_reference_alphabet() {
        assert_eq!(base32_encode(b"hello world"), b"NBSWY3DPEB3W64TMMQ");
        assert_eq!(
            base32_decode(b"NBSWY3DPEB3W64TMMQ").as_deref(),
            Some(&b"hello world"[..])
        );
        assert!(base32_decode(b"NBSWY3DPEB3W64TMMQ======").is_none());
        assert!(base32_decode(b"N").is_none());
        assert!(base32_decode(b"NBS").is_none());
        assert!(base32_decode(b"NBSWY3").is_none());
    }

    #[test]
    fn base32_round_trips_every_length() {
        for len in 0..=255usize {
            let data: Vec<u8> = (0..len).map(|index| (index * 37 + len) as u8).collect();
            let encoded = base32_encode(&data);
            assert_eq!(encoded.len(), encoded_len(len));
            assert_eq!(base32_decode(&encoded).as_deref(), Some(&data[..]));
        }
    }

    #[test]
    fn a_domain_round_trips_a_payload() {
        let domain = Domain::new("example.com", 255, 63, &[TYPE_TXT], 0).expect("domain");
        let name = domain.encode(b"payload").expect("name");
        assert!(name.data().ends_with(b"example.com."));
        assert_eq!(name.data_len(), 12 + 1 + 12);
        let mut out = [0u8; 255];
        let len = domain.decode(&mut out, &name);
        assert_eq!(&out[..len], b"payload");
    }

    #[test]
    fn a_name_is_only_under_the_domain_when_it_is_longer() {
        let domain = Domain::new("example.com", 255, 63, &[TYPE_TXT], 0).expect("domain");
        let exact = Name::from_ascii("example.com").expect("name");
        assert!(!domain.is_domain(&exact));
        let child = Name::from_ascii("x.example.com").expect("name");
        assert!(domain.is_domain(&child));
    }

    #[test]
    fn the_capacity_needs_seventeen_decoded_bytes() {
        assert!(Domain::new("a.com", 12, 63, &[TYPE_A], 0).is_err());
    }

    #[test]
    fn punycode_matches_rfc_3492_example() {
        assert_eq!(punycode("münchen").as_deref(), Some("mnchen-3ya"));
        assert_eq!(to_ascii("münchen.de").as_deref(), Some("xn--mnchen-3ya.de"));
    }
}

#[cfg(test)]
mod math_order5_cost {
    use super::*;

    fn old_base32_decode(data: &[u8]) -> Option<Vec<u8>> {
        let full = data.len() / 8 * 8;
        let remainder = data.len() % 8;
        let kept = match remainder {
            0 => 0,
            2 => 1,
            4 => 2,
            5 => 3,
            7 => 4,
            _ => return None,
        };
        let mut out = Vec::with_capacity(decoded_len(data.len()));
        let mut buffer: u32 = 0;
        let mut bits = 0u32;
        for (index, &byte) in data.iter().enumerate() {
            let value = base32_value(byte)?;
            buffer = (buffer << 5) | u32::from(value);
            bits += 5;
            if bits >= 8 && (index < full || out.len() < decoded_len(full) + kept) {
                bits -= 8;
                out.push((buffer >> bits) as u8);
            }
        }
        Some(out)
    }

    fn old_decode(domain: &Domain, decoded: &mut [u8], name: &Name) -> usize {
        if !domain.is_domain(name) {
            return 0;
        }
        let theirs = name.data();
        let prefix = &theirs[..theirs.len() - domain.name.data_len()];
        let mut encoded = Vec::with_capacity(prefix.len());
        for byte in prefix {
            if *byte != b'.' {
                encoded.push(byte.to_ascii_uppercase());
            }
        }
        let Some(bytes) = old_base32_decode(&encoded) else {
            return 0;
        };
        let len = bytes.len().min(decoded.len());
        decoded[..len].copy_from_slice(&bytes[..len]);
        len
    }

    #[inline(never)]
    fn decode_old(domain: &Domain, decoded: &mut [u8], name: &Name, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total += old_decode(
                std::hint::black_box(domain),
                std::hint::black_box(&mut *decoded),
                std::hint::black_box(name),
            );
        }
        total
    }

    #[inline(never)]
    fn decode_fast(domain: &Domain, decoded: &mut [u8], name: &Name, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total += domain.decode(
                std::hint::black_box(&mut *decoded),
                std::hint::black_box(name),
            );
        }
        total
    }

    #[test]
    fn the_xdns_name_decodes_into_the_caller() {
        let domain = Domain::new("example.com", 255, 63, &[TYPE_TXT], 0).expect("domain");
        let payload: Vec<u8> = (0..64).map(|index| (index * 37 + 64) as u8).collect();
        let name = domain.encode(&payload).expect("name");
        for len in [0usize, 1, 8, 32, 255] {
            let mut old = [0u8; 255];
            let mut new = [0u8; 255];
            let old_len = old_decode(&domain, &mut old[..len], &name);
            let new_len = domain.decode(&mut new[..len], &name);
            assert_eq!(old_len, new_len, "{len}");
            assert_eq!(old[..old_len], new[..new_len], "{len}");
        }
        let other = Name::from_ascii("x.other.com").expect("name");
        let mut out = [0u8; 255];
        assert_eq!(domain.decode(&mut out, &other), 0);
        let malformed = Name::from_ascii("nbs.example.com").expect("name");
        assert_eq!(domain.decode(&mut out, &malformed), 0);
        assert_eq!(
            decode_fast(&domain, &mut [0u8; 255], &name, 64),
            decode_old(&domain, &mut [0u8; 255], &name, 64)
        );
    }
}

#[cfg(test)]
mod math_order6_cost {
    use super::*;

    fn old_encode(domain: &Domain, data: &[u8]) -> Option<Name> {
        let encoded = base32_encode(data);
        let mut out =
            Vec::with_capacity(encoded.len() + encoded.len() / domain.label_limit.max(1) + 64);
        for chunk in encoded.chunks(domain.label_limit.max(1)) {
            for byte in chunk {
                out.push(byte.to_ascii_lowercase());
            }
            out.push(b'.');
        }
        out.extend_from_slice(domain.name.data());
        if out.len() > 254 {
            return None;
        }
        Some(Name::from_wire_presentation(out))
    }

    #[inline(never)]
    fn encode_old(domain: &Domain, data: &[u8], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(
                old_encode(domain, std::hint::black_box(data))
                    .as_ref()
                    .map_or(0, Name::data_len),
            );
        }
        total
    }

    #[inline(never)]
    fn encode_fast(domain: &Domain, data: &[u8], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(
                domain
                    .encode(std::hint::black_box(data))
                    .as_ref()
                    .map_or(0, Name::data_len),
            );
        }
        total
    }

    #[test]
    fn the_xdns_name_encodes_into_the_caller() {
        let domain = Domain::new("example.com", 255, 63, &[TYPE_TXT], 0).expect("domain");
        for len in [0usize, 1, 7, 8, 31, 32, 64, 255] {
            let data: Vec<u8> = (0..len).map(|index| (index * 37 + 64) as u8).collect();
            assert_eq!(
                domain.encode(&data).as_ref().map(Name::data),
                old_encode(&domain, &data).as_ref().map(Name::data),
                "{len}"
            );
        }
        let data: Vec<u8> = (0..64).map(|index| (index * 37 + 64) as u8).collect();
        assert_eq!(
            encode_fast(&domain, &data, 64),
            encode_old(&domain, &data, 64)
        );
    }
}
