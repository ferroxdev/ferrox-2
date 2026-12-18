//! RFC 4648 base32 in the lower-case Soar alphabet, unpadded.

const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

const REV: [u8; 256] = {
    let mut table = [u8::MAX; 256];
    let mut i = 0;
    while i < 32 {
        let lower = ALPHABET[i];
        let upper = if lower.is_ascii_lowercase() {
            lower - (b'a' - b'A')
        } else {
            lower
        };
        table[lower as usize] = i as u8;
        table[upper as usize] = i as u8;
        i += 1;
    }
    table
};

pub(super) fn encode(data: &[u8]) -> String {
    let mut out = Vec::with_capacity((data.len() * 8).div_ceil(5));
    encode_each(data, |byte| out.push(byte));
    String::from_utf8(out).expect("base32 alphabet is ASCII")
}

pub(super) fn encode_labeled(data: &[u8], out: &mut Vec<u8>, max_label: usize) {
    assert!(
        (1..=(u8::MAX as usize)).contains(&max_label),
        "base32 label length must be 1..=255"
    );
    let mut label_start = 0;
    let mut label_len = 0;
    encode_each(data, |byte| {
        if label_len == max_label {
            out[label_start] = max_label as u8;
            label_len = 0;
        }
        if label_len == 0 {
            label_start = out.len();
            out.push(0);
        }
        out.push(byte);
        label_len += 1;
    });
    if label_len > 0 {
        out[label_start] = label_len as u8;
    }
}

fn encode_each(data: &[u8], mut emit: impl FnMut(u8)) {
    let (chunks, rest) = data.as_chunks::<5>();
    for chunk in chunks {
        let n = (u64::from(chunk[0]) << 32)
            | (u64::from(chunk[1]) << 24)
            | (u64::from(chunk[2]) << 16)
            | (u64::from(chunk[3]) << 8)
            | u64::from(chunk[4]);
        emit(ALPHABET[((n >> 35) & 0x1F) as usize]);
        emit(ALPHABET[((n >> 30) & 0x1F) as usize]);
        emit(ALPHABET[((n >> 25) & 0x1F) as usize]);
        emit(ALPHABET[((n >> 20) & 0x1F) as usize]);
        emit(ALPHABET[((n >> 15) & 0x1F) as usize]);
        emit(ALPHABET[((n >> 10) & 0x1F) as usize]);
        emit(ALPHABET[((n >> 5) & 0x1F) as usize]);
        emit(ALPHABET[(n & 0x1F) as usize]);
    }
    let mut buffer = 0u32;
    let mut bits = 0u32;
    for &byte in rest {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            emit(ALPHABET[((buffer >> bits) & 0x1F) as usize]);
        }
        buffer &= (1 << bits) - 1;
    }
    if bits > 0 {
        emit(ALPHABET[((buffer << (5 - bits)) & 0x1F) as usize]);
    }
}

pub(super) fn decode(text: &str) -> Option<Vec<u8>> {
    decode_in_place(text.as_bytes().to_vec())
}

pub(super) fn decode_in_place(mut text: Vec<u8>) -> Option<Vec<u8>> {
    let len = text.len();
    let mut pos = 0usize;
    let mut out = 0usize;
    while pos + 8 <= len {
        let mut n = 0u64;
        for &byte in &text[pos..pos + 8] {
            let value = REV[byte as usize] as u64;
            if value == u64::from(u8::MAX) {
                return None;
            }
            n = (n << 5) | value;
        }
        let bytes = [
            (n >> 32) as u8,
            (n >> 24) as u8,
            (n >> 16) as u8,
            (n >> 8) as u8,
            n as u8,
        ];
        text[out..out + 5].copy_from_slice(&bytes);
        out += 5;
        pos += 8;
    }
    let mut buffer = 0u32;
    let mut bits = 0u32;
    while pos < len {
        let value = u32::from(REV[text[pos] as usize]);
        if value == u32::from(u8::MAX) {
            return None;
        }
        pos += 1;
        buffer = (buffer << 5) | value;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            text[out] = (buffer >> bits) as u8;
            out += 1;
            buffer &= (1 << bits) - 1;
        }
    }
    text.truncate(out);
    Some(text)
}

pub(super) fn decode_labels<'a>(
    labels: impl IntoIterator<Item = &'a [u8]>,
    encoded_len: usize,
) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(encoded_len * 5 / 8);
    let mut buffer = 0u32;
    let mut bits = 0u32;
    for label in labels {
        for &byte in label {
            let value = u32::from(REV[byte as usize]);
            if value == u32::from(u8::MAX) {
                return None;
            }
            buffer = (buffer << 5) | value;
            bits += 5;
            if bits >= 8 {
                bits -= 8;
                out.push((buffer >> bits) as u8);
                buffer &= (1 << bits) - 1;
            }
        }
    }
    Some(out)
}
