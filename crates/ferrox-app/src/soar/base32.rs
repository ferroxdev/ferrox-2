//! RFC 4648 base32 in the lower-case Soar alphabet, unpadded.

const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

pub(super) fn encode(data: &[u8]) -> String {
    let mut out = Vec::with_capacity((data.len() * 8).div_ceil(5));
    let mut chunks = data.chunks_exact(5);
    for chunk in &mut chunks {
        let n = (u64::from(chunk[0]) << 32)
            | (u64::from(chunk[1]) << 24)
            | (u64::from(chunk[2]) << 16)
            | (u64::from(chunk[3]) << 8)
            | u64::from(chunk[4]);
        out.extend_from_slice(&[
            ALPHABET[((n >> 35) & 0x1F) as usize],
            ALPHABET[((n >> 30) & 0x1F) as usize],
            ALPHABET[((n >> 25) & 0x1F) as usize],
            ALPHABET[((n >> 20) & 0x1F) as usize],
            ALPHABET[((n >> 15) & 0x1F) as usize],
            ALPHABET[((n >> 10) & 0x1F) as usize],
            ALPHABET[((n >> 5) & 0x1F) as usize],
            ALPHABET[(n & 0x1F) as usize],
        ]);
    }
    let rest = chunks.remainder();
    let mut buffer = 0u32;
    let mut bits = 0u32;
    for &byte in rest {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let index = ((buffer >> bits) & 0x1F) as usize;
            out.push(ALPHABET[index]);
        }
        buffer &= (1 << bits) - 1;
    }
    if bits > 0 {
        let index = ((buffer << (5 - bits)) & 0x1F) as usize;
        out.push(ALPHABET[index]);
    }
    String::from_utf8(out).expect("base32 alphabet is ASCII")
}

pub(super) fn decode(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() * 5 / 8);
    let mut chunks = bytes.chunks_exact(8);
    for chunk in &mut chunks {
        let mut n = 0u64;
        for &byte in chunk {
            n = (n << 5) | u64::from(value_of(byte)?);
        }
        out.extend_from_slice(&[
            (n >> 32) as u8,
            (n >> 24) as u8,
            (n >> 16) as u8,
            (n >> 8) as u8,
            n as u8,
        ]);
    }
    let mut buffer = 0u32;
    let mut bits = 0u32;
    for &byte in chunks.remainder() {
        buffer = (buffer << 5) | u32::from(value_of(byte)?);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
            buffer &= (1 << bits) - 1;
        }
    }
    Some(out)
}

fn value_of(byte: u8) -> Option<u8> {
    match byte {
        b'a'..=b'z' => Some(byte - b'a'),
        b'A'..=b'Z' => Some(byte - b'A'),
        b'2'..=b'7' => Some(byte - b'2' + 26),
        _ => None,
    }
}
