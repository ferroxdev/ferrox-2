//! Lowercase hex: one nibble table for the encoders and one for the decoders.

const fn pairs() -> [u8; 512] {
    let mut table = [0u8; 512];
    let mut byte = 0usize;
    while byte < 256 {
        let hi = (byte >> 4) as u8;
        let lo = (byte & 0x0f) as u8;
        table[byte * 2] = if hi < 10 { b'0' + hi } else { b'a' + hi - 10 };
        table[byte * 2 + 1] = if lo < 10 { b'0' + lo } else { b'a' + lo - 10 };
        byte += 1;
    }
    table
}

const fn values() -> [u8; 256] {
    let mut table = [0xFFu8; 256];
    let mut digit = 0u8;
    while digit < 10 {
        table[(b'0' + digit) as usize] = digit;
        digit += 1;
    }
    let mut letter = 0u8;
    while letter < 6 {
        table[(b'a' + letter) as usize] = 10 + letter;
        table[(b'A' + letter) as usize] = 10 + letter;
        letter += 1;
    }
    table
}

const PAIRS: [u8; 512] = pairs();

const VALUES: [u8; 256] = values();

pub fn encode_into(bytes: &[u8], out: &mut Vec<u8>) {
    out.reserve(bytes.len() * 2);
    let len = out.len();
    // SAFETY: reserve holds room for two bytes per input, and PAIRS is ASCII.
    unsafe {
        let dst = out.as_mut_ptr().add(len);
        for (index, &byte) in bytes.iter().enumerate() {
            let src = PAIRS.as_ptr().add(usize::from(byte) * 2);
            std::ptr::copy_nonoverlapping(src, dst.add(index * 2), 2);
        }
        out.set_len(len + bytes.len() * 2);
    }
}

#[must_use]
pub fn encode(bytes: &[u8]) -> String {
    let mut out = Vec::with_capacity(bytes.len() * 2);
    encode_into(bytes, &mut out);
    // SAFETY: encode_into writes only the ASCII PAIRS table.
    unsafe { String::from_utf8_unchecked(out) }
}

#[must_use]
pub fn decode(text: &[u8]) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    let mut out: Vec<u8> = Vec::with_capacity(text.len() / 2);
    // SAFETY: capacity holds one slot per pair, bad pairs return before set_len, and u8 indexes VALUES.
    unsafe {
        let dst = out.as_mut_ptr();
        for (index, pair) in text.as_chunks::<2>().0.iter().enumerate() {
            let hi = *VALUES.get_unchecked(usize::from(pair[0]));
            let lo = *VALUES.get_unchecked(usize::from(pair[1]));
            if (hi | lo) == 0xFF {
                return None;
            }
            dst.add(index).write((hi << 4) | lo);
        }
        out.set_len(text.len() / 2);
    }
    Some(out)
}

#[must_use]
pub fn decode_into<const N: usize>(text: &[u8]) -> Option<[u8; N]> {
    if text.len() != N * 2 {
        return None;
    }
    let mut out = [0u8; N];
    for (slot, pair) in out.iter_mut().zip(text.as_chunks::<2>().0) {
        let hi = VALUES[usize::from(pair[0])];
        let lo = VALUES[usize::from(pair[1])];
        if (hi | lo) == 0xFF {
            return None;
        }
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

#[must_use]
pub const fn digit(byte: u8) -> Option<u8> {
    match VALUES[byte as usize] {
        0xFF => None,
        value => Some(value),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reference_encode(bytes: &[u8]) -> String {
        let mut out = String::with_capacity(bytes.len() * 2);
        for &byte in bytes {
            for nibble in [byte >> 4, byte & 0x0f] {
                out.push(char::from(if nibble < 10 {
                    b'0' + nibble
                } else {
                    b'a' + nibble - 10
                }));
            }
        }
        out
    }

    fn reference_digit(byte: u8) -> Option<u8> {
        match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            b'A'..=b'F' => Some(byte - b'A' + 10),
            _ => None,
        }
    }

    #[test]
    fn the_tables_agree_with_the_range_match_at_every_octet() {
        let all: Vec<u8> = (0..=255u8).collect();
        assert_eq!(encode(&all), reference_encode(&all));
        for byte in 0..=255u8 {
            assert_eq!(digit(byte), reference_digit(byte), "digit {byte}");
        }
        assert_eq!(decode(encode(&all).as_bytes()).as_deref(), Some(&all[..]));
        for hi in 0..=255u8 {
            for lo in 0..=255u8 {
                let expected = match (reference_digit(hi), reference_digit(lo)) {
                    (Some(hi), Some(lo)) => Some(vec![(hi << 4) | lo]),
                    _ => None,
                };
                assert_eq!(decode(&[hi, lo]), expected, "pair {hi:02x}{lo:02x}");
            }
        }
        assert_eq!(decode(b"0"), None);
        assert_eq!(decode(b"000"), None);
    }

    #[inline(never)]
    fn encode_table(buf: &[u8], rounds: usize) -> usize {
        let mut out = Vec::with_capacity(buf.len() * 2);
        let mut total = 0usize;
        for _ in 0..rounds {
            out.clear();
            encode_into(std::hint::black_box(buf), &mut out);
            total = total.wrapping_add(std::hint::black_box(&out).len());
        }
        total
    }

    #[inline(never)]
    fn encode_push(buf: &[u8], rounds: usize) -> usize {
        let mut out = String::with_capacity(buf.len() * 2);
        let mut total = 0usize;
        for _ in 0..rounds {
            out.clear();
            for &byte in std::hint::black_box(buf) {
                for nibble in [byte >> 4, byte & 0x0f] {
                    out.push(char::from(if nibble < 10 {
                        b'0' + nibble
                    } else {
                        b'a' + nibble - 10
                    }));
                }
            }
            total = total.wrapping_add(std::hint::black_box(&out).len());
        }
        total
    }

    #[inline(never)]
    fn decode_table(text: &[u8], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            if let Some(bytes) = decode_into::<128>(std::hint::black_box(text)) {
                total = total.wrapping_add(bytes.len());
            }
        }
        total
    }

    #[inline(never)]
    fn decode_branch(text: &[u8], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let text = std::hint::black_box(text);
            if text.len() == 256 {
                let mut ok = true;
                for pair in text.as_chunks::<2>().0 {
                    if reference_digit(pair[0]).is_none() || reference_digit(pair[1]).is_none() {
                        ok = false;
                        break;
                    }
                }
                if ok {
                    total = total.wrapping_add(128);
                }
            }
        }
        total
    }

    #[test]
    fn the_hex_tables_cost_one_load_a_byte() {
        let bytes: Vec<u8> = (0..128u8).collect();
        let text = encode(&bytes);
        assert_eq!(encode_table(&bytes, 8), encode_push(&bytes, 8));
        assert_eq!(
            decode_table(text.as_bytes(), 8),
            decode_branch(text.as_bytes(), 8)
        );
    }

    #[test]
    fn the_encode_fast_costs_the_validation() {
        let bytes: Vec<u8> = (0..128u8).collect();
        let mut total = 0usize;
        for _ in 0..8 {
            total = total
                .wrapping_add(std::hint::black_box(encode(std::hint::black_box(&bytes))).len());
        }
        assert_eq!(total, 2048);
    }

    #[test]
    fn the_encode_old_costs_the_validation() {
        let bytes: Vec<u8> = (0..128u8).collect();
        let mut total = 0usize;
        for _ in 0..8 {
            let mut out = Vec::with_capacity(256);
            for &byte in std::hint::black_box(&bytes) {
                out.extend_from_slice(&PAIRS[usize::from(byte) * 2..][..2]);
            }
            total = total
                .wrapping_add(std::hint::black_box(String::from_utf8(out).expect("hex")).len());
        }
        assert_eq!(total, 2048);
    }

    #[test]
    fn the_encode_into_fast_costs_the_capacity_check() {
        let bytes: Vec<u8> = (0..128u8).collect();
        let mut out = Vec::with_capacity(256);
        let mut total = 0usize;
        for _ in 0..8 {
            out.clear();
            encode_into(std::hint::black_box(&bytes), &mut out);
            total = total.wrapping_add(std::hint::black_box(&out).len());
        }
        assert_eq!(total, 2048);
    }

    #[test]
    fn the_encode_into_old_costs_the_capacity_check() {
        let bytes: Vec<u8> = (0..128u8).collect();
        let mut out = Vec::with_capacity(256);
        let mut total = 0usize;
        for _ in 0..8 {
            out.clear();
            for &byte in std::hint::black_box(&bytes) {
                out.extend_from_slice(&PAIRS[usize::from(byte) * 2..][..2]);
            }
            total = total.wrapping_add(std::hint::black_box(&out).len());
        }
        assert_eq!(total, 2048);
    }

    #[test]
    fn the_decode_fast_costs_the_push() {
        let text = encode(&(0..128u8).collect::<Vec<_>>());
        let mut total = 0usize;
        for _ in 0..8 {
            total = total.wrapping_add(
                std::hint::black_box(decode(std::hint::black_box(text.as_bytes())))
                    .unwrap()
                    .len(),
            );
        }
        assert_eq!(total, 1024);
    }

    #[test]
    fn the_decode_old_costs_the_push() {
        let text = encode(&(0..128u8).collect::<Vec<_>>());
        let mut total = 0usize;
        for _ in 0..8 {
            let mut out: Vec<u8> = Vec::with_capacity(text.len() / 2);
            for pair in std::hint::black_box(text.as_bytes()).as_chunks::<2>().0 {
                let hi = VALUES[usize::from(pair[0])];
                let lo = VALUES[usize::from(pair[1])];
                if (hi | lo) == 0xFF {
                    break;
                }
                out.push((hi << 4) | lo);
            }
            total = total.wrapping_add(std::hint::black_box(out).len());
        }
        assert_eq!(total, 1024);
    }
}
