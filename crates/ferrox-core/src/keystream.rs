//! A 32-byte keystream tiled over a datagram, the XOR both Hysteria masks share.

const WIDTH: usize = 32;
const STEP: usize = 16;

/// The 16-byte little-endian word at `at`.
#[cfg(any(not(target_arch = "x86_64"), test))]
#[inline]
fn wide(bytes: &[u8], at: usize) -> u128 {
    u128::from_le_bytes(bytes[at..at + STEP].try_into().unwrap())
}

/// Write `value` as the 16-byte little-endian word at `at`.
#[cfg(any(not(target_arch = "x86_64"), test))]
#[inline]
fn store(bytes: &mut [u8], at: usize, value: u128) {
    bytes[at..at + STEP].copy_from_slice(&value.to_le_bytes());
}

/// The key's two 16-byte words, loaded once per call.
#[cfg(any(not(target_arch = "x86_64"), test))]
fn key_words(key: &[u8; WIDTH]) -> [u128; 2] {
    [wide(key, 0), wide(key, STEP)]
}

/// `dst = src ^ keystream`, one whole key per step: the little-endian xor is the byte xor.
pub(crate) fn encrypt(dst: &mut [u8], src: &[u8], key: &[u8; WIDTH]) {
    debug_assert!(dst.len() >= src.len());
    #[cfg(target_arch = "x86_64")]
    unsafe {
        x86::encrypt(dst, src, key)
    };
    #[cfg(not(target_arch = "x86_64"))]
    encrypt_scalar(dst, src, key);
}

#[cfg(any(not(target_arch = "x86_64"), test))]
fn encrypt_scalar(dst: &mut [u8], src: &[u8], key: &[u8; WIDTH]) {
    let words = key_words(key);
    let mut at = 0usize;
    while at + WIDTH <= src.len() {
        store(dst, at, wide(src, at) ^ words[0]);
        store(dst, at + STEP, wide(src, at + STEP) ^ words[1]);
        at += WIDTH;
    }
    if at + STEP <= src.len() {
        store(dst, at, wide(src, at) ^ words[0]);
        at += STEP;
    }
    while at < src.len() {
        dst[at] = src[at] ^ key[at & (WIDTH - 1)];
        at += 1;
    }
}

/// In-place `bytes ^= keystream`.
pub(crate) fn apply(bytes: &mut [u8], key: &[u8; WIDTH]) {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        x86::apply(bytes, key)
    };
    #[cfg(not(target_arch = "x86_64"))]
    apply_scalar(bytes, key);
}

#[cfg(any(not(target_arch = "x86_64"), test))]
fn apply_scalar(bytes: &mut [u8], key: &[u8; WIDTH]) {
    let words = key_words(key);
    let mut at = 0usize;
    while at + WIDTH <= bytes.len() {
        store(bytes, at, wide(bytes, at) ^ words[0]);
        store(bytes, at + STEP, wide(bytes, at + STEP) ^ words[1]);
        at += WIDTH;
    }
    if at + STEP <= bytes.len() {
        store(bytes, at, wide(bytes, at) ^ words[0]);
        at += STEP;
    }
    while at < bytes.len() {
        bytes[at] ^= key[at & (WIDTH - 1)];
        at += 1;
    }
}

/// Drop `shift` salt bytes and unmask the payload to the front, in place. A step loads its source
/// into a register before the store below it, and every later source starts past that store, so
/// `shift >= 8` needs no scratch.
pub(crate) fn unshift(datagram: &mut [u8], shift: usize, key: &[u8; WIDTH]) -> usize {
    debug_assert!((8..WIDTH).contains(&shift));
    #[cfg(target_arch = "x86_64")]
    unsafe {
        x86::unshift(datagram, shift, key)
    }
    #[cfg(not(target_arch = "x86_64"))]
    unshift_scalar(datagram, shift, key)
}

#[cfg(any(not(target_arch = "x86_64"), test))]
fn unshift_scalar(datagram: &mut [u8], shift: usize, key: &[u8; WIDTH]) -> usize {
    let payload = datagram.len().saturating_sub(shift);
    let words = key_words(key);
    let mut at = 0usize;
    while at + WIDTH <= payload {
        let low = wide(datagram, at + shift) ^ words[0];
        let high = wide(datagram, at + STEP + shift) ^ words[1];
        store(datagram, at, low);
        store(datagram, at + STEP, high);
        at += WIDTH;
    }
    if at + STEP <= payload {
        store(datagram, at, wide(datagram, at + shift) ^ words[0]);
        at += STEP;
    }
    while at < payload {
        datagram[at] = datagram[at + shift] ^ key[at & (WIDTH - 1)];
        at += 1;
    }
    payload
}

#[cfg(target_arch = "x86_64")]
mod x86 {
    use super::{STEP, WIDTH};
    use std::arch::x86_64::{__m128i, _mm_loadu_si128, _mm_storeu_si128, _mm_xor_si128};

    #[target_feature(enable = "sse2")]
    pub(super) unsafe fn encrypt(dst: &mut [u8], src: &[u8], key: &[u8; WIDTH]) {
        let key0 = unsafe { _mm_loadu_si128(key.as_ptr().cast::<__m128i>()) };
        let key1 = unsafe { _mm_loadu_si128(key.as_ptr().add(STEP).cast::<__m128i>()) };
        let mut at = 0usize;
        while at + WIDTH <= src.len() {
            let low = unsafe { _mm_loadu_si128(src.as_ptr().add(at).cast::<__m128i>()) };
            let high = unsafe { _mm_loadu_si128(src.as_ptr().add(at + STEP).cast::<__m128i>()) };
            unsafe {
                _mm_storeu_si128(
                    dst.as_mut_ptr().add(at).cast::<__m128i>(),
                    _mm_xor_si128(low, key0),
                );
                _mm_storeu_si128(
                    dst.as_mut_ptr().add(at + STEP).cast::<__m128i>(),
                    _mm_xor_si128(high, key1),
                );
            }
            at += WIDTH;
        }
        if at + STEP <= src.len() {
            let low = unsafe { _mm_loadu_si128(src.as_ptr().add(at).cast::<__m128i>()) };
            unsafe {
                _mm_storeu_si128(
                    dst.as_mut_ptr().add(at).cast::<__m128i>(),
                    _mm_xor_si128(low, key0),
                );
            }
            at += STEP;
        }
        while at < src.len() {
            dst[at] = src[at] ^ key[at & (WIDTH - 1)];
            at += 1;
        }
    }

    #[target_feature(enable = "sse2")]
    pub(super) unsafe fn apply(bytes: &mut [u8], key: &[u8; WIDTH]) {
        let key0 = unsafe { _mm_loadu_si128(key.as_ptr().cast::<__m128i>()) };
        let key1 = unsafe { _mm_loadu_si128(key.as_ptr().add(STEP).cast::<__m128i>()) };
        let mut at = 0usize;
        while at + WIDTH <= bytes.len() {
            let low = unsafe { _mm_loadu_si128(bytes.as_ptr().add(at).cast::<__m128i>()) };
            let high = unsafe { _mm_loadu_si128(bytes.as_ptr().add(at + STEP).cast::<__m128i>()) };
            unsafe {
                _mm_storeu_si128(
                    bytes.as_mut_ptr().add(at).cast::<__m128i>(),
                    _mm_xor_si128(low, key0),
                );
                _mm_storeu_si128(
                    bytes.as_mut_ptr().add(at + STEP).cast::<__m128i>(),
                    _mm_xor_si128(high, key1),
                );
            }
            at += WIDTH;
        }
        if at + STEP <= bytes.len() {
            let low = unsafe { _mm_loadu_si128(bytes.as_ptr().add(at).cast::<__m128i>()) };
            unsafe {
                _mm_storeu_si128(
                    bytes.as_mut_ptr().add(at).cast::<__m128i>(),
                    _mm_xor_si128(low, key0),
                );
            }
            at += STEP;
        }
        while at < bytes.len() {
            bytes[at] ^= key[at & (WIDTH - 1)];
            at += 1;
        }
    }

    #[target_feature(enable = "sse2")]
    pub(super) unsafe fn unshift(datagram: &mut [u8], shift: usize, key: &[u8; WIDTH]) -> usize {
        let payload = datagram.len().saturating_sub(shift);
        let key0 = unsafe { _mm_loadu_si128(key.as_ptr().cast::<__m128i>()) };
        let key1 = unsafe { _mm_loadu_si128(key.as_ptr().add(STEP).cast::<__m128i>()) };
        let mut at = 0usize;
        while at + WIDTH <= payload {
            let low =
                unsafe { _mm_loadu_si128(datagram.as_ptr().add(at + shift).cast::<__m128i>()) };
            let high = unsafe {
                _mm_loadu_si128(datagram.as_ptr().add(at + STEP + shift).cast::<__m128i>())
            };
            unsafe {
                _mm_storeu_si128(
                    datagram.as_mut_ptr().add(at).cast::<__m128i>(),
                    _mm_xor_si128(low, key0),
                );
                _mm_storeu_si128(
                    datagram.as_mut_ptr().add(at + STEP).cast::<__m128i>(),
                    _mm_xor_si128(high, key1),
                );
            }
            at += WIDTH;
        }
        if at + STEP <= payload {
            let low =
                unsafe { _mm_loadu_si128(datagram.as_ptr().add(at + shift).cast::<__m128i>()) };
            unsafe {
                _mm_storeu_si128(
                    datagram.as_mut_ptr().add(at).cast::<__m128i>(),
                    _mm_xor_si128(low, key0),
                );
            }
            at += STEP;
        }
        while at < payload {
            datagram[at] = datagram[at + shift] ^ key[at & (WIDTH - 1)];
            at += 1;
        }
        payload
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> [u8; WIDTH] {
        core::array::from_fn(|i| (i as u8).wrapping_mul(37).wrapping_add(11))
    }

    #[test]
    fn every_length_unshifts_like_the_byte_walk() {
        let key = key();
        for shift in [8usize, 16] {
            for len in 0..=200usize {
                let mut datagram: Vec<u8> = (0..shift + len)
                    .map(|i| (i as u8).wrapping_mul(29).wrapping_add(3))
                    .collect();
                let want: Vec<u8> = (0..len)
                    .map(|i| datagram[shift + i] ^ key[i & (WIDTH - 1)])
                    .collect();
                assert_eq!(unshift(&mut datagram, shift, &key), len);
                assert_eq!(&datagram[..len], &want[..], "shift {shift} length {len}");
            }
        }
    }

    #[test]
    fn encrypt_and_apply_agree_at_every_length() {
        let key = key();
        for len in 0..=200usize {
            let src: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(17)).collect();
            let want: Vec<u8> = (0..len).map(|i| src[i] ^ key[i & (WIDTH - 1)]).collect();
            let mut dst = vec![0u8; len];
            encrypt(&mut dst, &src, &key);
            assert_eq!(dst, want, "length {len}");
            let mut in_place = src.clone();
            apply(&mut in_place, &key);
            assert_eq!(in_place, want, "length {len}");
        }
    }

    #[inline(never)]
    fn apply_fast(bytes: &mut [u8], key: &[u8; WIDTH], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            super::apply(bytes, std::hint::black_box(key));
            total = total.wrapping_add(usize::from(std::hint::black_box(bytes[0])));
        }
        total
    }

    #[inline(never)]
    fn apply_old(bytes: &mut [u8], key: &[u8; WIDTH], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            super::apply_scalar(bytes, std::hint::black_box(key));
            total = total.wrapping_add(usize::from(std::hint::black_box(bytes[0])));
        }
        total
    }

    #[inline(never)]
    fn encrypt_fast(dst: &mut [u8], src: &[u8], key: &[u8; WIDTH], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            super::encrypt(dst, std::hint::black_box(src), std::hint::black_box(key));
            total = total.wrapping_add(usize::from(std::hint::black_box(dst[dst.len() - 1])));
        }
        total
    }

    #[inline(never)]
    fn encrypt_old(dst: &mut [u8], src: &[u8], key: &[u8; WIDTH], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            super::encrypt_scalar(dst, std::hint::black_box(src), std::hint::black_box(key));
            total = total.wrapping_add(usize::from(std::hint::black_box(dst[dst.len() - 1])));
        }
        total
    }

    #[inline(never)]
    fn unshift_fast(datagram: &mut [u8], shift: usize, key: &[u8; WIDTH], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(super::unshift(
                datagram,
                std::hint::black_box(shift),
                std::hint::black_box(key),
            ));
            total = total.wrapping_add(usize::from(std::hint::black_box(datagram[0])));
        }
        total
    }

    #[inline(never)]
    fn unshift_old(datagram: &mut [u8], shift: usize, key: &[u8; WIDTH], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(super::unshift_scalar(
                datagram,
                std::hint::black_box(shift),
                std::hint::black_box(key),
            ));
            total = total.wrapping_add(usize::from(std::hint::black_box(datagram[0])));
        }
        total
    }

    #[test]
    fn the_keystream_xor_costs_the_words_it_covers() {
        let key = key();
        let src: Vec<u8> = (0..32 * 1024).map(|i| (i as u8).wrapping_mul(13)).collect();
        let mut fast = src.clone();
        let mut old = src.clone();
        assert_eq!(apply_fast(&mut fast, &key, 4), apply_old(&mut old, &key, 4));
        assert_eq!(fast, old);
        let mut fast = vec![0u8; src.len()];
        let mut old = vec![0u8; src.len()];
        assert_eq!(
            encrypt_fast(&mut fast, &src, &key, 4),
            encrypt_old(&mut old, &src, &key, 4)
        );
        assert_eq!(fast, old);
        for shift in [8usize, 16] {
            let mut fast: Vec<u8> = (0..32 * 1024 + shift)
                .map(|i| (i as u8).wrapping_mul(7))
                .collect();
            let mut old = fast.clone();
            assert_eq!(
                unshift_fast(&mut fast, shift, &key, 4),
                unshift_old(&mut old, shift, &key, 4)
            );
            assert_eq!(fast, old, "shift {shift}");
        }
    }
}
