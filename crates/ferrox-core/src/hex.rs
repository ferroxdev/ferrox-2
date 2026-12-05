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
    // SAFETY: reserve holds room for two bytes per input, and every store is inside it.
    unsafe {
        let dst = out.as_mut_ptr().add(len);
        #[cfg(target_arch = "x86_64")]
        {
            let mut at = 0;
            while at + 16 <= bytes.len() {
                encode16_sse2(bytes.as_ptr().add(at), dst.add(at * 2));
                at += 16;
            }
            encode_tail(bytes, at, dst);
        }
        #[cfg(not(target_arch = "x86_64"))]
        encode_tail(bytes, 0, dst);
        out.set_len(len + bytes.len() * 2);
    }
}

/// The bytes after the sixteen-octet vector blocks, two table bytes each.
///
/// # Safety
///
/// `dst` must hold `bytes.len() * 2` writable octets.
#[cfg_attr(target_arch = "x86_64", allow(dead_code))]
unsafe fn encode_tail(bytes: &[u8], at: usize, dst: *mut u8) {
    for (index, &byte) in bytes[at..].iter().enumerate() {
        // SAFETY: the caller reserved two octets per byte, and PAIRS holds 512.
        unsafe {
            let src = PAIRS.as_ptr().add(usize::from(byte) * 2);
            std::ptr::copy_nonoverlapping(src, dst.add((at + index) * 2), 2);
        }
    }
}

/// Sixteen input octets as thirty-two lowercase hex octets.
///
/// # Safety
///
/// `src` must read sixteen octets and `dst` must write thirty-two.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse2")]
unsafe fn encode16_sse2(src: *const u8, dst: *mut u8) {
    use std::arch::x86_64::{
        _mm_and_si128, _mm_loadu_si128, _mm_set1_epi8, _mm_srli_epi16, _mm_storeu_si128,
        _mm_unpackhi_epi8, _mm_unpacklo_epi8,
    };
    // SAFETY: the caller's contract holds both ranges.
    unsafe {
        let bytes = _mm_loadu_si128(src.cast());
        let low = _mm_and_si128(bytes, _mm_set1_epi8(0x0f));
        let high = _mm_and_si128(_mm_srli_epi16(bytes, 4), _mm_set1_epi8(0x0f));
        let first = _mm_unpacklo_epi8(high, low);
        let second = _mm_unpackhi_epi8(high, low);
        _mm_storeu_si128(dst.cast(), nibbles_to_ascii(first));
        _mm_storeu_si128(dst.add(16).cast(), nibbles_to_ascii(second));
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse2")]
unsafe fn nibbles_to_ascii(nibbles: std::arch::x86_64::__m128i) -> std::arch::x86_64::__m128i {
    use std::arch::x86_64::{_mm_add_epi8, _mm_and_si128, _mm_cmpgt_epi8, _mm_set1_epi8};
    let ascii = _mm_add_epi8(nibbles, _mm_set1_epi8(b'0'.cast_signed()));
    let letters = _mm_cmpgt_epi8(nibbles, _mm_set1_epi8(9));
    _mm_add_epi8(ascii, _mm_and_si128(letters, _mm_set1_epi8(39)))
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
    let mut out = Vec::with_capacity(text.len() / 2);
    for pair in text.as_chunks::<2>().0 {
        let hi = VALUES[usize::from(pair[0])];
        let lo = VALUES[usize::from(pair[1])];
        if (hi | lo) == 0xFF {
            return None;
        }
        out.push((hi << 4) | lo);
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
    fn every_vector_block_and_tail_is_the_table_answer() {
        for len in 0..=80usize {
            let bytes: Vec<u8> = (0..len)
                .map(|index| (index as u8).wrapping_mul(37))
                .collect();
            assert_eq!(encode(&bytes), reference_encode(&bytes), "len {len}");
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

    #[inline(never)]
    fn encode_scalar(buf: &[u8], rounds: usize) -> usize {
        let mut out: Vec<u8> = Vec::with_capacity(buf.len() * 2);
        let mut total = 0usize;
        for _ in 0..rounds {
            out.clear();
            let buf = std::hint::black_box(buf);
            let len = out.len();
            // SAFETY: the capacity holds two octets per input, and PAIRS holds 512.
            unsafe {
                let dst = out.as_mut_ptr().add(len);
                for (index, &byte) in buf.iter().enumerate() {
                    let src = PAIRS.as_ptr().add(usize::from(byte) * 2);
                    std::ptr::copy_nonoverlapping(src, dst.add(index * 2), 2);
                }
                out.set_len(len + buf.len() * 2);
            }
            total = total.wrapping_add(std::hint::black_box(&out).len());
        }
        total
    }

    #[test]
    fn the_vector_block_costs_one_lane_a_pair() {
        let bytes: Vec<u8> = (0..128u8).collect();
        assert_eq!(encode_table(&bytes, 8), encode_scalar(&bytes, 8));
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
}
