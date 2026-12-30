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

#[cfg(target_arch = "x86_64")]
mod x86 {
    #[allow(
        clippy::wildcard_imports,
        reason = "arch intrinsics: the module's whole API is register operations"
    )]
    use core::arch::x86_64::*;

    /// Thirty-two ASCII octets become sixteen decoded octets, or the whole block is refused.
    ///
    /// # Safety
    ///
    /// The caller has checked `ssse3`, reads thirty-two octets and writes sixteen.
    #[target_feature(enable = "ssse3")]
    pub(super) unsafe fn decode_prefix(text: &[u8], out: *mut u8) -> (usize, usize) {
        unsafe {
            let weights = _mm_set1_epi16(0x0110);
            let mut at = 0usize;
            let mut out_at = 0usize;
            while at + 32 <= text.len() {
                let first = _mm_loadu_si128(text.as_ptr().add(at).cast());
                let second = _mm_loadu_si128(text.as_ptr().add(at + 16).cast());
                let (low, first_valid) = nibbles(first);
                let (high, second_valid) = nibbles(second);
                if (_mm_movemask_epi8(first_valid) & _mm_movemask_epi8(second_valid)) != 0xFFFF {
                    break;
                }
                let low = _mm_packus_epi16(
                    _mm_maddubs_epi16(low, weights),
                    _mm_maddubs_epi16(high, weights),
                );
                _mm_storeu_si128(out.add(out_at).cast(), low);
                at += 32;
                out_at += 16;
            }
            (at, out_at)
        }
    }

    #[inline]
    #[target_feature(enable = "ssse3")]
    unsafe fn nibbles(raw: __m128i) -> (__m128i, __m128i) {
        let zero = _mm_set1_epi8(b'0'.cast_signed());
        let nine = _mm_set1_epi8(b'9'.cast_signed());
        let upper_a = _mm_set1_epi8(b'A'.cast_signed());
        let upper_f = _mm_set1_epi8(b'F'.cast_signed());
        let lower_a = _mm_set1_epi8(b'a'.cast_signed());
        let lower_f = _mm_set1_epi8(b'f'.cast_signed());
        let digit = _mm_and_si128(
            _mm_cmpgt_epi8(raw, _mm_sub_epi8(zero, _mm_set1_epi8(1))),
            _mm_cmpgt_epi8(_mm_add_epi8(nine, _mm_set1_epi8(1)), raw),
        );
        let upper = _mm_and_si128(
            _mm_cmpgt_epi8(raw, _mm_sub_epi8(upper_a, _mm_set1_epi8(1))),
            _mm_cmpgt_epi8(_mm_add_epi8(upper_f, _mm_set1_epi8(1)), raw),
        );
        let lower = _mm_and_si128(
            _mm_cmpgt_epi8(raw, _mm_sub_epi8(lower_a, _mm_set1_epi8(1))),
            _mm_cmpgt_epi8(_mm_add_epi8(lower_f, _mm_set1_epi8(1)), raw),
        );
        let valid = _mm_or_si128(digit, _mm_or_si128(upper, lower));
        let nine = _mm_and_si128(_mm_or_si128(upper, lower), _mm_set1_epi8(9));
        (
            _mm_add_epi8(_mm_and_si128(raw, _mm_set1_epi8(0x0f)), nine),
            valid,
        )
    }

    /// Thirty-two input octets become sixty-four lowercase hex octets.
    ///
    /// # Safety
    ///
    /// The caller has checked `avx2`, reads thirty-two octets and writes sixty-four.
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn encode_prefix_avx2(bytes: &[u8], out: *mut u8) -> (usize, usize) {
        unsafe {
            let mut at = 0usize;
            let mut out_at = 0usize;
            while at + 32 <= bytes.len() {
                let raw = _mm256_loadu_si256(bytes.as_ptr().add(at).cast());
                let low = _mm256_and_si256(raw, _mm256_set1_epi8(0x0f));
                let high = _mm256_and_si256(_mm256_srli_epi16(raw, 4), _mm256_set1_epi8(0x0f));
                let first = nibbles_to_ascii(_mm256_unpacklo_epi8(high, low));
                let second = nibbles_to_ascii(_mm256_unpackhi_epi8(high, low));
                _mm256_storeu_si256(
                    out.add(out_at).cast(),
                    _mm256_permute2x128_si256(first, second, 0x20),
                );
                _mm256_storeu_si256(
                    out.add(out_at + 32).cast(),
                    _mm256_permute2x128_si256(first, second, 0x31),
                );
                at += 32;
                out_at += 64;
            }
            (at, out_at)
        }
    }

    #[inline]
    #[target_feature(enable = "avx2")]
    unsafe fn nibbles_to_ascii(nibbles: __m256i) -> __m256i {
        let ascii = _mm256_add_epi8(nibbles, _mm256_set1_epi8(b'0'.cast_signed()));
        let letters = _mm256_cmpgt_epi8(nibbles, _mm256_set1_epi8(9));
        _mm256_add_epi8(ascii, _mm256_and_si256(letters, _mm256_set1_epi8(39)))
    }
}

#[cfg(target_arch = "aarch64")]
mod neon {
    #[allow(
        clippy::wildcard_imports,
        reason = "arch intrinsics: the module's whole API is register operations"
    )]
    use core::arch::aarch64::*;

    #[allow(clippy::inline_always)]
    #[inline(always)]
    fn nibbles_to_ascii(nibbles: uint8x16_t) -> uint8x16_t {
        unsafe {
            let ascii = vaddq_u8(nibbles, vdupq_n_u8(b'0'));
            let letters = vcgtq_u8(nibbles, vdupq_n_u8(9));
            vaddq_u8(ascii, vandq_u8(letters, vdupq_n_u8(39)))
        }
    }

    #[allow(clippy::inline_always)]
    #[inline(always)]
    fn nibbles(raw: uint8x16_t) -> (uint8x16_t, uint8x16_t) {
        unsafe {
            let digit = vsubq_u8(raw, vdupq_n_u8(b'0'));
            let digit_ok = vcleq_u8(digit, vdupq_n_u8(9));
            let lower = vorrq_u8(raw, vdupq_n_u8(0x20));
            let alpha = vsubq_u8(lower, vdupq_n_u8(b'a'));
            let alpha_ok = vcleq_u8(alpha, vdupq_n_u8(5));
            let valid = vorrq_u8(digit_ok, alpha_ok);
            let alpha_value = vaddq_u8(alpha, vdupq_n_u8(10));
            (vbslq_u8(digit_ok, digit, alpha_value), valid)
        }
    }

    /// Thirty-two ASCII octets become sixteen decoded octets, or the whole block is refused.
    pub(super) fn decode_prefix(text: &[u8], out: *mut u8) -> (usize, usize) {
        let mut at = 0usize;
        let mut out_at = 0usize;
        // SAFETY: NEON is mandatory on aarch64, every load stays inside `text`, and every store stays inside `out.len() / 2` octets.
        unsafe {
            while at + 32 <= text.len() {
                let first = vld1q_u8(text.as_ptr().add(at));
                let second = vld1q_u8(text.as_ptr().add(at + 16));
                let (low, first_valid) = nibbles(first);
                let (high, second_valid) = nibbles(second);
                if vminvq_u8(vandq_u8(first_valid, second_valid)) != 0xff {
                    break;
                }
                let even = vuzp1q_u8(low, high);
                let odd = vuzp2q_u8(low, high);
                vst1q_u8(out.add(out_at), vorrq_u8(vshlq_n_u8::<4>(even), odd));
                at += 32;
                out_at += 16;
            }
        }
        (at, out_at)
    }

    /// Sixteen input octets become thirty-two lowercase hex octets.
    pub(super) fn encode_prefix(bytes: &[u8], out: *mut u8) -> (usize, usize) {
        let mut at = 0usize;
        let mut out_at = 0usize;
        // SAFETY: NEON is mandatory on aarch64, every load stays inside `bytes`, and every store stays inside `bytes.len() * 2` octets.
        unsafe {
            while at + 16 <= bytes.len() {
                let raw = vld1q_u8(bytes.as_ptr().add(at));
                let low = vandq_u8(raw, vdupq_n_u8(0x0f));
                let high = vshrq_n_u8::<4>(raw);
                vst1q_u8(out.add(out_at), nibbles_to_ascii(vzip1q_u8(high, low)));
                vst1q_u8(out.add(out_at + 16), nibbles_to_ascii(vzip2q_u8(high, low)));
                at += 16;
                out_at += 32;
            }
        }
        (at, out_at)
    }
}

pub fn encode_into(bytes: &[u8], out: &mut Vec<u8>) {
    out.reserve(bytes.len() * 2);
    let len = out.len();
    // SAFETY: reserve holds room for two bytes per input, and every store is inside it.
    unsafe {
        let dst = out.as_mut_ptr().add(len);
        #[cfg(target_arch = "x86_64")]
        {
            let mut at = 0;
            if bytes.len() >= 32 && std::is_x86_feature_detected!("avx2") {
                // SAFETY: AVX2 is present; each block reads 32 and writes 64.
                let (done, _) = x86::encode_prefix_avx2(bytes, dst);
                at = done;
            }
            while at + 16 <= bytes.len() {
                encode16_sse2(bytes.as_ptr().add(at), dst.add(at * 2));
                at += 16;
            }
            encode_tail(bytes, at, dst);
        }
        #[cfg(target_arch = "aarch64")]
        {
            let at = if bytes.len() >= 16 {
                let (at, _) = neon::encode_prefix(bytes, dst);
                at
            } else {
                0
            };
            encode_tail(bytes, at, dst);
        }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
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
    let mut out: Vec<u8> = Vec::with_capacity(text.len() / 2);
    let ptr = out.as_mut_ptr();
    #[cfg(target_arch = "x86_64")]
    let (mut at, mut out_at) = if text.len() >= 32 && std::is_x86_feature_detected!("ssse3") {
        // SAFETY: SSSE3 is present; each block reads 32 and writes 16.
        unsafe { x86::decode_prefix(text, ptr) }
    } else {
        (0, 0)
    };
    #[cfg(target_arch = "aarch64")]
    let (mut at, mut out_at) = if text.len() >= 32 {
        neon::decode_prefix(text, ptr)
    } else {
        (0, 0)
    };
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    let (mut at, mut out_at) = (0usize, 0usize);
    while at < text.len() {
        let hi = VALUES[usize::from(text[at])];
        let lo = VALUES[usize::from(text[at + 1])];
        if (hi | lo) == 0xFF {
            return None;
        }
        // SAFETY: `out_at` stays below the capacity `text.len() / 2`.
        unsafe { ptr.add(out_at).write((hi << 4) | lo) };
        at += 2;
        out_at += 1;
    }
    // SAFETY: every octet up to `out_at` was written above.
    unsafe { out.set_len(out_at) };
    Some(out)
}

#[must_use]
pub fn decode_into<const N: usize>(text: &[u8]) -> Option<[u8; N]> {
    if text.len() != N * 2 {
        return None;
    }
    let mut out = [0u8; N];
    let ptr = out.as_mut_ptr();
    #[cfg(target_arch = "x86_64")]
    let (mut at, mut out_at) = if N >= 16 && std::is_x86_feature_detected!("ssse3") {
        // SAFETY: SSSE3 is present; each block reads 32 and writes 16.
        unsafe { x86::decode_prefix(text, ptr) }
    } else {
        (0, 0)
    };
    #[cfg(target_arch = "aarch64")]
    let (mut at, mut out_at) = if N >= 16 {
        neon::decode_prefix(text, ptr)
    } else {
        (0, 0)
    };
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    let (mut at, mut out_at) = (0usize, 0usize);
    while at < text.len() {
        let hi = VALUES[usize::from(text[at])];
        let lo = VALUES[usize::from(text[at + 1])];
        if (hi | lo) == 0xFF {
            return None;
        }
        // SAFETY: `out_at` stays below `N`, the array's exact length.
        unsafe { ptr.add(out_at).write((hi << 4) | lo) };
        at += 2;
        out_at += 1;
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
    fn an_invalid_octet_at_any_position_refuses_the_whole_block() {
        let bytes: Vec<u8> = (0..64u8).collect();
        let valid = encode(&bytes);
        for bad in [b'g', b'G', b'/', b':', b'@', b'`', 0x80, 0xff] {
            for pos in 0..valid.len() {
                let mut text = valid.clone().into_bytes();
                text[pos] = bad;
                assert_eq!(decode(&text), None, "pos {pos} bad {bad:02x}");
                if pos < 64 {
                    assert_eq!(
                        decode_into::<32>(&text[..64]),
                        None,
                        "pos {pos} bad {bad:02x}"
                    );
                }
                if pos < 32 {
                    assert_eq!(
                        decode_into::<16>(&text[..32]),
                        None,
                        "pos {pos} bad {bad:02x}"
                    );
                }
            }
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

    #[cfg(target_arch = "x86_64")]
    #[inline(never)]
    fn sample(bytes: &[u8]) -> usize {
        let bytes = std::hint::black_box(bytes);
        bytes[0] as usize ^ bytes[bytes.len() - 1] as usize ^ bytes.len()
    }

    #[cfg(target_arch = "x86_64")]
    #[inline(never)]
    fn decode_kernel(text: &[u8], rounds: usize) -> usize {
        let mut out = vec![0u8; text.len() / 2];
        let mut total = 0usize;
        for _ in 0..rounds {
            let written = unsafe {
                // SAFETY: the buffer holds `text.len() / 2` octets.
                x86::decode_prefix(std::hint::black_box(text), out.as_mut_ptr()).1
            };
            // SAFETY: the kernel wrote `written` octets.
            let out = unsafe { std::slice::from_raw_parts(out.as_ptr(), written) };
            total = total.wrapping_add(sample(out));
        }
        total
    }

    #[cfg(target_arch = "x86_64")]
    #[inline(never)]
    fn decode_scalar(text: &[u8], out: *mut u8) -> usize {
        let mut out_at = 0usize;
        for pair in text.as_chunks::<2>().0 {
            let hi = VALUES[usize::from(pair[0])];
            let lo = VALUES[usize::from(pair[1])];
            if (hi | lo) == 0xFF {
                return 0;
            }
            // SAFETY: the caller reserved `text.len() / 2` octets.
            unsafe { out.add(out_at).write((hi << 4) | lo) };
            out_at += 1;
        }
        out_at
    }

    #[cfg(target_arch = "x86_64")]
    #[inline(never)]
    fn decode_scalar_probe(text: &[u8], rounds: usize) -> usize {
        let mut out = vec![0u8; text.len() / 2];
        let mut total = 0usize;
        for _ in 0..rounds {
            let written = decode_scalar(std::hint::black_box(text), out.as_mut_ptr());
            // SAFETY: the kernel wrote `written` octets.
            let out = unsafe { std::slice::from_raw_parts(out.as_ptr(), written) };
            total = total.wrapping_add(sample(out));
        }
        total
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn the_decode_kernel_costs_the_nibble_table() {
        let bytes: Vec<u8> = (0..128u8).collect();
        let text = encode(&bytes);
        assert_eq!(decode(text.as_bytes()), Some(bytes));
        assert_eq!(
            decode_kernel(text.as_bytes(), 8),
            decode_scalar_probe(text.as_bytes(), 8)
        );
    }

    #[cfg(target_arch = "x86_64")]
    #[inline(never)]
    fn encode_table_kernel(bytes: &[u8], out: *mut u8) -> usize {
        for (index, &byte) in bytes.iter().enumerate() {
            // SAFETY: the caller reserved two octets per byte, and PAIRS holds 512.
            unsafe {
                let src = PAIRS.as_ptr().add(usize::from(byte) * 2);
                std::ptr::copy_nonoverlapping(src, out.add(index * 2), 2);
            }
        }
        bytes.len() * 2
    }

    #[cfg(target_arch = "x86_64")]
    #[inline(never)]
    fn encode_kernel(bytes: &[u8], rounds: usize) -> usize {
        let mut out = vec![0u8; bytes.len() * 2];
        let mut total = 0usize;
        for _ in 0..rounds {
            unsafe {
                // SAFETY: the buffer holds two octets per input.
                x86::encode_prefix_avx2(std::hint::black_box(bytes), out.as_mut_ptr());
            }
            total = total.wrapping_add(sample(&out));
        }
        total
    }

    #[cfg(target_arch = "x86_64")]
    #[inline(never)]
    fn encode_scalar_probe(bytes: &[u8], rounds: usize) -> usize {
        let mut out = vec![0u8; bytes.len() * 2];
        let mut total = 0usize;
        for _ in 0..rounds {
            let written = encode_table_kernel(std::hint::black_box(bytes), out.as_mut_ptr());
            // SAFETY: the kernel wrote `written` octets.
            let out = unsafe { std::slice::from_raw_parts(out.as_ptr(), written) };
            total = total.wrapping_add(sample(out));
        }
        total
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn the_wide_hex_kernel_costs_the_table() {
        let bytes: Vec<u8> = (0..128u8).collect();
        assert_eq!(encode_kernel(&bytes, 1), encode_scalar_probe(&bytes, 1));
        assert_eq!(encode_kernel(&bytes, 8), encode_scalar_probe(&bytes, 8));
    }
}
