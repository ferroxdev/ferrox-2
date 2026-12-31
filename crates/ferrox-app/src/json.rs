use std::collections::HashMap;
use std::fmt::Write as _;

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Json {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    pub(crate) fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Self::Obj(pairs) => pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub(crate) fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s),
            _ => None,
        }
    }

    pub(crate) fn as_u32(&self) -> Option<u32> {
        match self {
            Self::Num(n) if n.fract() == 0.0 && (0.0..=4_294_967_295.0).contains(n) => {
                Some(*n as u32)
            }
            _ => None,
        }
    }

    pub(crate) fn as_port(&self) -> Option<u16> {
        self.as_u32().and_then(|n| u16::try_from(n).ok())
    }

    /// The `i64` a JSON integer holds, which is the type a Go `int64` field unmarshals; a float is not one.
    pub(crate) fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Num(n)
                if n.fract() == 0.0
                    && (-9_223_372_036_854_775_808.0..9_223_372_036_854_775_808.0).contains(n) =>
            {
                Some(*n as i64)
            }
            _ => None,
        }
    }

    pub(crate) fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub(crate) fn as_arr(&self) -> Option<&[Json]> {
        match self {
            Self::Arr(items) => Some(items),
            _ => None,
        }
    }
}

/// xray's `conf.Config.Override`: a top-level block replaces whole, `inbounds` and `outbounds`
/// merge by tag (a new outbound prepends unless the file's name says `tail`), `env` merges by
/// key, and a null block overrides nothing.
pub(crate) fn merge(base: &mut Json, over: &Json, name: &str) {
    let (Json::Obj(base), Json::Obj(pairs)) = (base, over) else {
        return;
    };
    let tail = std::path::Path::new(name)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(name)
        .to_ascii_lowercase()
        .contains("tail");
    for (key, value) in pairs {
        if matches!(value, Json::Null) {
            continue;
        }
        match key.as_str() {
            "inbounds" => merge_tagged(base, key, value, false),
            "outbounds" => merge_tagged(base, key, value, tail),
            "env" => merge_env(base, key, value),
            _ => upsert(base, key, value.clone()),
        }
    }
}

/// The value a top-level key holds, inserted as null when this is the first config naming it.
fn slot<'a>(pairs: &'a mut Vec<(String, Json)>, key: &str) -> &'a mut Json {
    let Some(at) = pairs.iter().position(|(have, _)| have == key) else {
        let at = pairs.len();
        pairs.push((key.to_owned(), Json::Null));
        return &mut pairs[at].1;
    };
    &mut pairs[at].1
}

fn upsert(pairs: &mut Vec<(String, Json)>, key: &str, value: Json) {
    *slot(pairs, key) = value;
}

/// `env` is the one block the reference merges key by key instead of replacing whole.
fn merge_env(base: &mut Vec<(String, Json)>, key: &str, over: &Json) {
    let Json::Obj(entries) = over else {
        upsert(base, key, over.clone());
        return;
    };
    let Json::Obj(into) = slot(base, key) else {
        upsert(base, key, over.clone());
        return;
    };
    let mut index: HashMap<&str, usize> = HashMap::with_capacity(into.len() + entries.len());
    for (at, (name, _)) in into.iter().enumerate() {
        index.entry(name.as_str()).or_insert(at);
    }
    let mut added: Vec<(&str, &Json)> = Vec::new();
    let mut replaced: Vec<(usize, &Json)> = Vec::new();
    for (name, value) in entries {
        match index.entry(name.as_str()) {
            std::collections::hash_map::Entry::Occupied(at) => replaced.push((*at.get(), value)),
            std::collections::hash_map::Entry::Vacant(slot) => {
                slot.insert(into.len() + added.len());
                added.push((name, value));
            }
        }
    }
    drop(index);
    into.extend(
        added
            .into_iter()
            .map(|(name, value)| (name.to_owned(), value.clone())),
    );
    for (at, value) in replaced {
        into[at].1 = value.clone();
    }
}

fn merge_tagged(base: &mut Vec<(String, Json)>, key: &str, over: &Json, tail: bool) {
    let Json::Arr(items) = over else {
        upsert(base, key, over.clone());
        return;
    };
    if items.is_empty() {
        return;
    }
    let entry = slot(base, key);
    let Json::Arr(existing) = entry else {
        *entry = over.clone();
        return;
    };
    let base = existing.len();
    let mut index: HashMap<&str, usize> = HashMap::with_capacity(base + items.len());
    for (at, have) in existing.iter().enumerate() {
        let tag = have.get("tag").and_then(Json::as_str).unwrap_or_default();
        index.entry(tag).or_insert(at);
    }
    let mut added: Vec<&Json> = Vec::new();
    let mut replaced: Vec<(usize, &Json)> = Vec::new();
    for item in items {
        let tag = item.get("tag").and_then(Json::as_str).unwrap_or_default();
        match index.entry(tag) {
            std::collections::hash_map::Entry::Occupied(at) => replaced.push((*at.get(), item)),
            std::collections::hash_map::Entry::Vacant(slot) => {
                slot.insert(base + added.len());
                added.push(item);
            }
        }
    }
    drop(index);
    existing.extend(added.into_iter().cloned());
    for (at, item) in replaced {
        existing[at] = item.clone();
    }
    if !tail {
        let appended = existing.len() - base;
        existing.rotate_right(appended);
    }
}

/// The one writer for a value, so a built request never hand-writes a string; its output is what `parse` reads.
pub(crate) fn write(value: &Json, out: &mut String) {
    match value {
        Json::Null => out.push_str("null"),
        Json::Bool(true) => out.push_str("true"),
        Json::Bool(false) => out.push_str("false"),
        Json::Num(n) => {
            if n.fract() == 0.0 && n.abs() < 9.007_199_254_740_992e15 {
                push_i64(out, *n as i64);
            } else {
                let _ = write!(out, "{n}");
            }
        }
        Json::Str(s) => write_string(s, out),
        Json::Arr(items) => {
            out.push('[');
            for (at, item) in items.iter().enumerate() {
                if at > 0 {
                    out.push(',');
                }
                write(item, out);
            }
            out.push(']');
        }
        Json::Obj(pairs) => {
            out.push('{');
            for (at, (key, item)) in pairs.iter().enumerate() {
                if at > 0 {
                    out.push(',');
                }
                write_string(key, out);
                out.push(':');
                write(item, out);
            }
            out.push('}');
        }
    }
}

fn push_i64(out: &mut String, value: i64) {
    let negative = value < 0;
    let mut magnitude = value.unsigned_abs();
    let mut digits = [0u8; 20];
    let mut at = digits.len();
    loop {
        at -= 1;
        digits[at] = b'0' + (magnitude % 10) as u8;
        magnitude /= 10;
        if magnitude == 0 {
            break;
        }
    }
    if negative {
        at -= 1;
        digits[at] = b'-';
    }
    out.push_str(std::str::from_utf8(&digits[at..]).expect("decimal digits are ascii"));
}

/// Go's `encoding/json` map order and HTML escaping, the shape a signed server entry is verified over.
pub(crate) fn canonical(value: &Json) -> String {
    let mut out = String::new();
    write_canonical(value, &mut out);
    out
}

fn write_canonical(value: &Json, out: &mut String) {
    match value {
        Json::Str(text) => write_canonical_string(text, out),
        Json::Arr(items) => {
            out.push('[');
            for (at, item) in items.iter().enumerate() {
                if at > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        Json::Obj(pairs) => {
            out.push('{');
            if pairs.len() <= 1 {
                if let Some((key, item)) = pairs.first() {
                    write_canonical_string(key, out);
                    out.push(':');
                    write_canonical(item, out);
                }
            } else {
                let mut sorted: Vec<&(String, Json)> = pairs.iter().collect();
                sorted.sort_by(|left, right| left.0.cmp(&right.0));
                for (at, (key, item)) in sorted.into_iter().enumerate() {
                    if at > 0 {
                        out.push(',');
                    }
                    write_canonical_string(key, out);
                    out.push(':');
                    write_canonical(item, out);
                }
            }
            out.push('}');
        }
        Json::Num(number) => write_canonical_number(*number, out),
        other => write(other, out),
    }
}

fn write_canonical_number(number: f64, out: &mut String) {
    let magnitude = number.abs();
    if !number.is_finite() {
        out.push_str("null");
        return;
    }
    if magnitude != 0.0 && (magnitude < 1e-6 || magnitude >= 1e21) {
        let text = format!("{number:e}");
        // A caller may hand `canonical` a value the parser refuses; a signature over it must not abort the process.
        let Some((mantissa, exponent)) = text.split_once('e') else {
            out.push_str("null");
            return;
        };
        let _ = write!(out, "{mantissa}e");
        if !exponent.starts_with(['-', '+']) {
            out.push('+');
        }
        out.push_str(exponent);
    } else {
        let _ = write!(out, "{number}");
    }
}

fn write_canonical_string(text: &str, out: &mut String) {
    out.push('"');
    if text.bytes().all(|byte| {
        byte.is_ascii() && !matches!(byte, b'"' | b'\\' | b'<' | b'>' | b'&' | 0x00..=0x1f)
    }) {
        out.push_str(text);
        out.push('"');
        return;
    }
    for character in text.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            // Go's `encoding/json` short-escapes only `\n`, `\r` and `\t`; a signed entry with either of these must hash the same here.
            '\u{8}' => out.push_str("\\u0008"),
            '\u{c}' => out.push_str("\\u000c"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            character if character <= '\u{1f}' => {
                out.push_str("\\u00");
                let byte = character as u8;
                out.push(HEX[(byte >> 4) as usize] as char);
                out.push(HEX[(byte & 0x0f) as usize] as char);
            }
            character => out.push(character),
        }
    }
    out.push('"');
}

pub(crate) fn write_string(text: &str, out: &mut String) {
    out.push('"');
    write_string_content(text, out);
    out.push('"');
}

pub(crate) fn write_string_content(text: &str, out: &mut String) {
    let bytes = text.as_bytes();
    let mut at = 0usize;
    let mut copy = 0usize;
    while let Some((offset, byte)) = next_json_special(&bytes[at..]) {
        at += offset;
        out.push_str(&text[copy..at]);
        match byte {
            b'"' => out.push_str("\\\""),
            b'\\' => out.push_str("\\\\"),
            0x08 => out.push_str("\\b"),
            0x0c => out.push_str("\\f"),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            _ => {
                out.push_str("\\u00");
                out.push(HEX[(byte >> 4) as usize] as char);
                out.push(HEX[(byte & 0x0f) as usize] as char);
            }
        }
        at += 1;
        copy = at;
    }
    out.push_str(&text[copy..]);
}

#[cfg(target_arch = "aarch64")]
fn match_mask(matches: core::arch::aarch64::uint8x16_t) -> u32 {
    use core::arch::aarch64::{vaddv_u8, vandq_u8, vget_high_u8, vget_low_u8, vld1q_u8};
    const BITS: [u8; 16] = [1, 2, 4, 8, 16, 32, 64, 128, 1, 2, 4, 8, 16, 32, 64, 128];
    // SAFETY: NEON is mandatory on aarch64, and `BITS` holds one bit weight per lane.
    unsafe {
        let weighted = vandq_u8(matches, vld1q_u8(BITS.as_ptr()));
        u32::from(vaddv_u8(vget_low_u8(weighted)))
            | (u32::from(vaddv_u8(vget_high_u8(weighted))) << 8)
    }
}

/// The first byte a JSON string must escape: a quote, a backslash, or a control byte.
/// AVX2 walks 32 bytes per turn when the CPU has it; the SWAR tail keeps the same
/// unsigned-control test. Bytes at or above `0x80` are not special.
fn next_json_special(bytes: &[u8]) -> Option<(usize, u8)> {
    #[cfg(target_arch = "aarch64")]
    if bytes.len() >= 16 {
        return next_json_special_neon(bytes);
    }
    #[cfg(target_arch = "x86_64")]
    if bytes.len() >= 32 && std::is_x86_feature_detected!("avx2") {
        // SAFETY: the runtime feature test above proves AVX2 is available.
        return unsafe { next_json_special_avx2(bytes) };
    }
    next_json_special_swar(bytes)
}

#[cfg(target_arch = "aarch64")]
fn next_json_special_neon(bytes: &[u8]) -> Option<(usize, u8)> {
    use core::arch::aarch64::{vceqq_u8, vcleq_u8, vdupq_n_u8, vld1q_u8, vmaxvq_u8, vorrq_u8};
    let mut at = 0usize;
    while at + 16 <= bytes.len() {
        // SAFETY: `at + 16` is inside `bytes`, and NEON is mandatory on aarch64.
        let matched = unsafe {
            let block = vld1q_u8(bytes.as_ptr().add(at));
            let quote = vceqq_u8(block, vdupq_n_u8(b'"'));
            let slash = vceqq_u8(block, vdupq_n_u8(b'\\'));
            let control = vcleq_u8(block, vdupq_n_u8(0x1f));
            vorrq_u8(vorrq_u8(quote, slash), control)
        };
        if unsafe { vmaxvq_u8(matched) } != 0 {
            let marked = match_mask(matched);
            let found = at + marked.trailing_zeros() as usize;
            return Some((found, bytes[found]));
        }
        at += 16;
    }
    next_json_special_swar(&bytes[at..]).map(|(found, byte)| (at + found, byte))
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn next_json_special_avx2(bytes: &[u8]) -> Option<(usize, u8)> {
    use core::arch::x86_64::{
        _mm256_and_si256, _mm256_cmpeq_epi8, _mm256_cmpgt_epi8, _mm256_loadu_si256,
        _mm256_movemask_epi8, _mm256_or_si256, _mm256_set1_epi8,
    };
    let quote = _mm256_set1_epi8(b'"'.cast_signed());
    let slash = _mm256_set1_epi8(b'\\'.cast_signed());
    let control = _mm256_set1_epi8(0x20);
    let negative = _mm256_set1_epi8(-1);
    let mut at = 0usize;
    while at + 32 <= bytes.len() {
        // SAFETY: `at + 32` is inside `bytes`, and the load is unaligned.
        let marked = unsafe {
            let block = _mm256_loadu_si256(bytes.as_ptr().add(at).cast());
            let quote_or_slash = _mm256_or_si256(
                _mm256_cmpeq_epi8(block, quote),
                _mm256_cmpeq_epi8(block, slash),
            );
            let below_control = _mm256_and_si256(
                _mm256_cmpgt_epi8(control, block),
                _mm256_cmpgt_epi8(block, negative),
            );
            _mm256_movemask_epi8(_mm256_or_si256(quote_or_slash, below_control))
        };
        if marked != 0 {
            let found = at + marked.trailing_zeros() as usize;
            return Some((found, bytes[found]));
        }
        at += 32;
    }
    next_json_special_swar(&bytes[at..]).map(|(found, byte)| (at + found, byte))
}

/// The SWAR tail: two eight-byte blocks at a time, with the same zero-byte test the rest
/// of the tree uses and the standard "less than n" test for the control range; the
/// earliest marked lane is always a real one, so a borrow's false mark above it is never
/// the answer.
fn next_json_special_swar(bytes: &[u8]) -> Option<(usize, u8)> {
    const SPREAD: u64 = 0x0101_0101_0101_0101;
    const HIGH: u64 = 0x8080_8080_8080_8080;
    const CONTROL: u64 = 0x2020_2020_2020_2020;
    let quote = u64::from(b'"').wrapping_mul(SPREAD);
    let slash = u64::from(b'\\').wrapping_mul(SPREAD);
    let mark = |word: u64| {
        let q = word ^ quote;
        let s = word ^ slash;
        (q.wrapping_sub(SPREAD) & !q & HIGH)
            | (s.wrapping_sub(SPREAD) & !s & HIGH)
            | (word.wrapping_sub(CONTROL) & !word & HIGH)
    };
    let mut at = 0usize;
    while at + 16 <= bytes.len() {
        let low = u64::from_le_bytes(bytes[at..at + 8].try_into().expect("one eight-byte block"));
        let high = u64::from_le_bytes(
            bytes[at + 8..at + 16]
                .try_into()
                .expect("one eight-byte block"),
        );
        let low_mark = mark(low);
        if low_mark != 0 {
            let found = at + low_mark.trailing_zeros() as usize / 8;
            return Some((found, bytes[found]));
        }
        let high_mark = mark(high);
        if high_mark != 0 {
            let found = at + 8 + high_mark.trailing_zeros() as usize / 8;
            return Some((found, bytes[found]));
        }
        at += 16;
    }
    while at + 8 <= bytes.len() {
        let word = u64::from_le_bytes(bytes[at..at + 8].try_into().expect("one eight-byte block"));
        let marked = mark(word);
        if marked != 0 {
            let found = at + marked.trailing_zeros() as usize / 8;
            return Some((found, bytes[found]));
        }
        at += 8;
    }
    while at < bytes.len() {
        let byte = bytes[at];
        if byte == b'"' || byte == b'\\' || byte < 0x20 {
            return Some((at, byte));
        }
        at += 1;
    }
    None
}

const HEX: &[u8; 16] = b"0123456789abcdef";

/// The first byte of `needles` at or after the front: AVX2 walks 32 bytes per turn when the CPU
/// has it, NEON walks 16 on aarch64, and the SWAR tail takes two eight-byte words per turn,
/// marking each lane whose byte equals a needle once; the earliest mark is always a real lane.
/// The needle table's length is part of the type so every broadcast is built once before the
/// block loop and the compare chain unrolls to the exact needle count.
#[inline]
fn next_in<const N: usize>(bytes: &[u8], needles: &[u8; N]) -> Option<(usize, u8)> {
    if bytes.len() < 8 {
        return next_in_scalar(bytes, needles);
    }
    #[cfg(target_arch = "aarch64")]
    if bytes.len() >= 16 {
        return next_in_neon(bytes, needles);
    }
    #[cfg(target_arch = "x86_64")]
    if bytes.len() >= 32 && std::is_x86_feature_detected!("avx2") {
        // SAFETY: the runtime feature test above proves AVX2 is available.
        return unsafe { next_in_avx2(bytes, needles) };
    }
    next_in_swar(bytes, needles)
}

#[inline]
fn next_in_scalar<const N: usize>(bytes: &[u8], needles: &[u8; N]) -> Option<(usize, u8)> {
    let mut at = 0usize;
    while at < bytes.len() {
        let byte = bytes[at];
        if needles.contains(&byte) {
            return Some((at, byte));
        }
        at += 1;
    }
    None
}

#[cfg(target_arch = "aarch64")]
fn next_in_neon<const N: usize>(bytes: &[u8], needles: &[u8; N]) -> Option<(usize, u8)> {
    use core::arch::aarch64::{uint8x16_t, vceqq_u8, vdupq_n_u8, vld1q_u8, vmaxvq_u8, vorrq_u8};
    let broadcasts: [uint8x16_t; N] =
        core::array::from_fn(|index| unsafe { vdupq_n_u8(needles[index]) });
    let mut at = 0usize;
    while at + 16 <= bytes.len() {
        // SAFETY: `at + 16` is inside `bytes`, and NEON is mandatory on aarch64.
        let found = unsafe {
            let block = vld1q_u8(bytes.as_ptr().add(at));
            let mut found = vdupq_n_u8(0);
            for &lane in &broadcasts {
                found = vorrq_u8(found, vceqq_u8(block, lane));
            }
            found
        };
        if unsafe { vmaxvq_u8(found) } != 0 {
            let marked = match_mask(found);
            let found = at + marked.trailing_zeros() as usize;
            return Some((found, bytes[found]));
        }
        at += 16;
    }
    next_in_swar(&bytes[at..], needles).map(|(found, byte)| (at + found, byte))
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn next_in_avx2<const N: usize>(bytes: &[u8], needles: &[u8; N]) -> Option<(usize, u8)> {
    use core::arch::x86_64::{
        __m256i, _mm256_cmpeq_epi8, _mm256_loadu_si256, _mm256_movemask_epi8, _mm256_or_si256,
        _mm256_set1_epi8, _mm256_setzero_si256,
    };
    let broadcasts: [__m256i; N] =
        core::array::from_fn(|index| _mm256_set1_epi8(needles[index].cast_signed()));
    let mut at = 0usize;
    while at + 32 <= bytes.len() {
        // SAFETY: `at + 32` is inside `bytes`, and the load is unaligned.
        let marked = unsafe {
            let block = _mm256_loadu_si256(bytes.as_ptr().add(at).cast());
            let mut found = _mm256_setzero_si256();
            for &lane in &broadcasts {
                found = _mm256_or_si256(found, _mm256_cmpeq_epi8(block, lane));
            }
            _mm256_movemask_epi8(found)
        };
        if marked != 0 {
            let found = at + marked.trailing_zeros() as usize;
            return Some((found, bytes[found]));
        }
        at += 32;
    }
    next_in_swar(&bytes[at..], needles).map(|(found, byte)| (at + found, byte))
}

/// The SWAR tail: two eight-byte words per turn and one more before the scalar byte tail, with
/// the needle words folded once before the loop; the earliest mark is always a real lane.
#[inline]
fn next_in_swar<const N: usize>(bytes: &[u8], needles: &[u8; N]) -> Option<(usize, u8)> {
    const SPREAD: u64 = 0x0101_0101_0101_0101;
    const HIGH: u64 = 0x8080_8080_8080_8080;
    let repeated: [u64; N] =
        core::array::from_fn(|index| u64::from(needles[index]).wrapping_mul(SPREAD));
    let mark = |word: u64| {
        let mut marked = 0u64;
        for &needle in &repeated {
            let same = word ^ needle;
            marked |= same.wrapping_sub(SPREAD) & !same & HIGH;
        }
        marked
    };
    let mut at = 0usize;
    while at + 16 <= bytes.len() {
        let low = u64::from_le_bytes(bytes[at..at + 8].try_into().expect("one eight-byte block"));
        let low_mark = mark(low);
        if low_mark != 0 {
            let found = at + low_mark.trailing_zeros() as usize / 8;
            return Some((found, bytes[found]));
        }
        let high = u64::from_le_bytes(
            bytes[at + 8..at + 16]
                .try_into()
                .expect("one eight-byte block"),
        );
        let high_mark = mark(high);
        if high_mark != 0 {
            let found = at + 8 + high_mark.trailing_zeros() as usize / 8;
            return Some((found, bytes[found]));
        }
        at += 16;
    }
    if at + 8 <= bytes.len() {
        let word = u64::from_le_bytes(bytes[at..at + 8].try_into().expect("one eight-byte block"));
        let marked = mark(word);
        if marked != 0 {
            let found = at + marked.trailing_zeros() as usize / 8;
            return Some((found, bytes[found]));
        }
        at += 8;
    }
    next_in_scalar(&bytes[at..], needles).map(|(found, byte)| (at + found, byte))
}

/// What one walk finds: a comment or a comma that closes its array. A backslash outside a string
/// is the one byte where the two quote rules disagree, and the caller settles it with both walks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Shape {
    Clean,
    Comments,
    Comma,
    Diverged,
}

/// One walk answers both questions the strip asks, where two walks asked them one after the other.
/// The state machine is `has_comments`'s, so a comma is only read outside a string under that same
/// rule; the pass-2 answer differs only after an outside backslash, which returns `Diverged`.
fn classify(bytes: &[u8]) -> Shape {
    let mut at = 0usize;
    let mut quote = 0u8;
    let mut escaped = false;
    let mut comma = false;
    while at < bytes.len() {
        if quote != 0 {
            let escape = escaped;
            escaped = false;
            let Some((offset, special)) = next_in(&bytes[at..], &[quote, b'\\']) else {
                break;
            };
            at += offset;
            if escape && offset == 0 {
                at += 1;
                continue;
            }
            if special == b'\\' {
                escaped = true;
            } else {
                quote = 0;
            }
            at += 1;
            continue;
        }
        let Some((offset, special)) = next_in(&bytes[at..], b"\"'\\#/,") else {
            break;
        };
        at += offset;
        match special {
            b'"' | b'\'' => {
                quote = special;
                at += 1;
            }
            b'#' => return Shape::Comments,
            b'\\' => return Shape::Diverged,
            b'/' => {
                if matches!(bytes.get(at + 1), Some(b'/' | b'*')) {
                    return Shape::Comments;
                }
                at += 1;
            }
            _ => {
                if !comma {
                    let mut next = at + 1;
                    while next < bytes.len() && bytes[next].is_ascii_whitespace() {
                        next += 1;
                    }
                    comma = matches!(bytes.get(next), Some(b'}' | b']'));
                }
                at += 1;
            }
        }
    }
    if comma { Shape::Comma } else { Shape::Clean }
}

/// Whether a comment sits outside a string: read-only, and it stops at the first one.
fn has_comments(bytes: &[u8]) -> bool {
    let mut at = 0usize;
    let mut quote = 0u8;
    let mut escaped = false;
    while at < bytes.len() {
        if quote != 0 {
            let escape = escaped;
            escaped = false;
            let Some((offset, special)) = next_in(&bytes[at..], &[quote, b'\\']) else {
                return false;
            };
            at += offset;
            if escape && offset == 0 {
                at += 1;
                continue;
            }
            if special == b'\\' {
                escaped = true;
            } else {
                quote = 0;
            }
            at += 1;
            continue;
        }
        let Some((offset, special)) = next_in(&bytes[at..], b"\"'\\#/") else {
            return false;
        };
        at += offset;
        match special {
            b'"' | b'\'' => {
                quote = special;
                at += 1;
            }
            b'\\' => at = (at + 2).min(bytes.len()),
            b'#' => return true,
            _ => {
                if matches!(bytes.get(at + 1), Some(b'/' | b'*')) {
                    return true;
                }
                at += 1;
            }
        }
    }
    false
}

/// Whether a comma outside a string is followed by the byte that closes its array or object. This
/// is the trailing-comma pass's own quote rule, a backslash outside a string not escaping, so the
/// answer is the one that pass acts on.
fn has_trailing_comma(bytes: &[u8]) -> bool {
    let mut at = 0usize;
    let mut quote = 0u8;
    let mut escaped = false;
    while at < bytes.len() {
        if quote != 0 {
            let escape = escaped;
            escaped = false;
            let Some((offset, special)) = next_in(&bytes[at..], &[quote, b'\\']) else {
                return false;
            };
            at += offset;
            if escape && offset == 0 {
                at += 1;
                continue;
            }
            if special == b'\\' {
                escaped = true;
            } else {
                quote = 0;
            }
            at += 1;
            continue;
        }
        let Some((offset, special)) = next_in(&bytes[at..], b"\"',") else {
            return false;
        };
        at += offset;
        if special == b',' {
            let mut next = at + 1;
            while next < bytes.len() && bytes[next].is_ascii_whitespace() {
                next += 1;
            }
            if matches!(bytes.get(next), Some(b'}' | b']')) {
                return true;
            }
            at += 1;
        } else {
            quote = special;
            at += 1;
        }
    }
    false
}

/// The text with its comments gone: every run between specials is copied whole, and a block
/// comment keeps its newlines so the line shape the parser reports stays the file's.
fn strip_comments(bytes: &[u8], out: &mut Vec<u8>) {
    let mut at = 0usize;
    let mut copy = 0usize;
    let mut quote = 0u8;
    let mut escaped = false;
    while at < bytes.len() {
        if quote != 0 {
            let escape = escaped;
            escaped = false;
            let Some((offset, special)) = next_in(&bytes[at..], &[quote, b'\\']) else {
                break;
            };
            at += offset;
            if escape && offset == 0 {
                at += 1;
                continue;
            }
            if special == b'\\' {
                escaped = true;
            } else {
                quote = 0;
            }
            at += 1;
            continue;
        }
        let Some((offset, special)) = next_in(&bytes[at..], b"\"'\\#/") else {
            break;
        };
        at += offset;
        match special {
            b'"' | b'\'' => {
                quote = special;
                at += 1;
            }
            b'\\' => at = (at + 2).min(bytes.len()),
            b'#' => {
                out.extend_from_slice(&bytes[copy..at]);
                at += 1;
                at = ferrox_core::foxy::octet_either_in(bytes, at, b'\n', b'\r')
                    .unwrap_or(bytes.len());
                copy = at;
            }
            _ => match bytes.get(at + 1) {
                Some(b'/') => {
                    out.extend_from_slice(&bytes[copy..at]);
                    at += 2;
                    at = ferrox_core::foxy::octet_either_in(bytes, at, b'\n', b'\r')
                        .unwrap_or(bytes.len());
                    copy = at;
                }
                Some(b'*') => {
                    out.extend_from_slice(&bytes[copy..at]);
                    at += 2;
                    let mut closed = false;
                    while at + 1 < bytes.len() {
                        let Some((offset, special)) = next_in(&bytes[at..bytes.len() - 1], b"*\n")
                        else {
                            break;
                        };
                        at += offset;
                        if special == b'\n' {
                            out.push(b'\n');
                            at += 1;
                        } else if bytes[at + 1] == b'/' {
                            at += 2;
                            closed = true;
                            break;
                        } else {
                            at += 1;
                        }
                    }
                    if !closed {
                        at = bytes.len();
                    }
                    copy = at;
                }
                _ => at += 1,
            },
        }
    }
    out.extend_from_slice(&bytes[copy..]);
}

/// The trailing-comma pass compacts into the buffer it reads: a quoted run moves as one span and a
/// dropped comma frees its byte.
fn compact_trailing(out: &mut [u8]) -> usize {
    let mut write = 0usize;
    let mut at = 0usize;
    let mut quote = 0u8;
    let mut escaped = false;
    while at < out.len() {
        if quote != 0 {
            let escape = escaped;
            escaped = false;
            let Some((offset, special)) = next_in(&out[at..], &[quote, b'\\']) else {
                let rest = out.len() - at;
                if write != at {
                    out.copy_within(at..at + rest, write);
                }
                return write + rest;
            };
            if escape && offset == 0 {
                out[write] = out[at];
                write += 1;
                at += 1;
                continue;
            }
            if offset > 0 {
                if write != at {
                    out.copy_within(at..at + offset, write);
                }
                write += offset;
                at += offset;
            }
            if special == b'\\' {
                out[write] = b'\\';
                write += 1;
                at += 1;
                escaped = true;
            } else {
                out[write] = quote;
                write += 1;
                at += 1;
                quote = 0;
            }
            continue;
        }
        let Some((offset, special)) = next_in(&out[at..], b"\"',\\") else {
            let rest = out.len() - at;
            if write != at {
                out.copy_within(at..at + rest, write);
            }
            return write + rest;
        };
        if offset > 0 {
            if write != at {
                out.copy_within(at..at + offset, write);
            }
            write += offset;
            at += offset;
        }
        match special {
            b'"' | b'\'' => {
                out[write] = special;
                write += 1;
                at += 1;
                quote = special;
            }
            b',' => {
                let mut next = at + 1;
                while next < out.len() && out[next].is_ascii_whitespace() {
                    next += 1;
                }
                let mut before = write;
                while before > 0 && out[before - 1].is_ascii_whitespace() {
                    before -= 1;
                }
                let complete = before > 0 && !matches!(out[before - 1], b'[' | b'{' | b',' | b':');
                if complete && matches!(out.get(next), Some(b'}' | b']')) {
                    at += 1;
                } else {
                    out[write] = b',';
                    write += 1;
                    at += 1;
                }
            }
            _ => {
                out[write] = b'\\';
                write += 1;
                at += 1;
            }
        }
    }
    write
}

/// JSONC (also `.json5`): `//`, `/* */` and `#` comments and trailing commas, stripped outside
/// strings so the strict parser sees the JSON the reference's permissive reader would. One
/// read-only walk finds a comment or a comma that closes its array, and only a backslash outside a
/// string sends the text to both exact walks; a text with neither keeps its borrow, so an untouched
/// config is allocated or copied zero times.
pub(crate) fn strip_jsonc(text: &str) -> std::borrow::Cow<'_, str> {
    let bytes = text.as_bytes();
    let comments = match classify(bytes) {
        Shape::Clean => return std::borrow::Cow::Borrowed(text),
        Shape::Comments => true,
        Shape::Comma => false,
        Shape::Diverged => {
            let comments = has_comments(bytes);
            if !comments && !has_trailing_comma(bytes) {
                return std::borrow::Cow::Borrowed(text);
            }
            comments
        }
    };
    let mut out = if comments {
        let mut out = Vec::with_capacity(bytes.len());
        strip_comments(bytes, &mut out);
        out
    } else {
        bytes.to_vec()
    };
    let kept = compact_trailing(&mut out);
    out.truncate(kept);
    std::borrow::Cow::Owned(
        String::from_utf8(out)
            .unwrap_or_else(|error| String::from_utf8_lossy(error.as_bytes()).into_owned()),
    )
}

/// A merged config's `_priority` order: every array whose elements carry the marker is sorted
/// smallest first, ties keeping file order, and the marker is dropped before a handler reads it.
pub(crate) fn order_by_priority(value: &mut Json) {
    match value {
        Json::Arr(items) => {
            // One walk reads every key: an unmarked element costs nothing, and the recording starts at the first marker, whose predecessors are all unmarked and therefore key 0.
            let mut order: Vec<(f64, usize)> = Vec::new();
            for (at, item) in items.iter().enumerate() {
                let key = priority(item);
                if order.is_empty() {
                    let Some(key) = key else { continue };
                    order.reserve(items.len());
                    order.extend((0..at).map(|before| (0.0, before)));
                    order.push((key, at));
                } else {
                    order.push((key.unwrap_or(0.0), at));
                }
            }
            if !order.is_empty() {
                // The index tie-break keeps file order among equal keys, the drain moves each element once, and a finite key set lets the in-place sort skip the stable sort's scratch.
                if order.iter().all(|(key, _)| key.is_finite()) {
                    order.sort_unstable_by(|left, right| {
                        left.0
                            .partial_cmp(&right.0)
                            .expect("finite keys compare")
                            .then_with(|| left.1.cmp(&right.1))
                    });
                } else {
                    order.sort_by(|left, right| {
                        left.0
                            .partial_cmp(&right.0)
                            .unwrap_or(std::cmp::Ordering::Equal)
                    });
                }
                if order.iter().enumerate().any(|(at, (_, from))| at != *from) {
                    let mut slots: Vec<Option<Json>> = items.drain(..).map(Some).collect();
                    for &(_, at) in &order {
                        items.push(slots[at].take().expect("each element moves once"));
                    }
                }
            }
            for item in items.iter_mut() {
                if let Json::Obj(pairs) = item {
                    pairs.retain(|(key, _)| key != "_priority");
                }
                order_by_priority(item);
            }
        }
        Json::Obj(pairs) => {
            for (_, child) in pairs.iter_mut() {
                order_by_priority(child);
            }
        }
        _ => {}
    }
}

fn priority(item: &Json) -> Option<f64> {
    match item.get("_priority") {
        Some(Json::Num(number)) => Some(*number),
        _ => None,
    }
}

/// Go's `encoding/json` keeps the last value a repeated key carries, so collapse an object to that value once here and every later reader sees it.
fn last_key_wins(pairs: Vec<(String, Json)>) -> Vec<(String, Json)> {
    if pairs.len() < 2 {
        return pairs;
    }
    let mut out: Vec<(String, Json)> = Vec::with_capacity(pairs.len());
    for (key, value) in pairs {
        if let Some(at) = out
            .iter()
            .position(|(held, _)| held.as_str() == key.as_str())
        {
            out.remove(at);
        }
        out.push((key, value));
    }
    out
}

pub(crate) fn parse(text: &str) -> Result<Json, String> {
    parse_expanded(text, true)
}

/// Parse with `env:` expansion only when `expand` holds: a remotely fetched config must not resolve the serving process's environment into addresses (or print it under `-dump`).
pub(crate) fn parse_expanded(text: &str, expand: bool) -> Result<Json, String> {
    let mut cursor = Cursor {
        bytes: text.as_bytes(),
        pos: 0,
    };
    let mut value = cursor.value(0)?;
    cursor.gap();
    if cursor.pos != cursor.bytes.len() {
        return Err(format!("trailing bytes at offset {}", cursor.pos));
    }
    if expand {
        expand_env(&mut value);
    }
    Ok(value)
}

/// Resolve `env:NAME` in the fields xray reads as an address or a port list, once at config load.
fn expand_env(value: &mut Json) {
    match value {
        Json::Obj(pairs) => {
            for (key, child) in pairs {
                match key.as_str() {
                    "port" => expand_port(child),
                    "address" | "listen" | "ip" => expand_strings(child),
                    _ => {}
                }
                expand_env(child);
            }
        }
        Json::Arr(items) => items.iter_mut().for_each(expand_env),
        _ => {}
    }
}

fn expand_strings(value: &mut Json) {
    match value {
        Json::Str(text) => *text = env_value(text),
        Json::Arr(items) => {
            for item in items {
                if let Json::Str(text) = item {
                    *text = env_value(text);
                }
            }
        }
        _ => {}
    }
}

fn expand_port(value: &mut Json) {
    match value {
        Json::Str(text) => {
            let resolved = port_spec(text);
            *value = match resolved.parse::<u16>() {
                Ok(port) => Json::Num(f64::from(port)),
                Err(_) => Json::Str(resolved),
            };
        }
        Json::Arr(items) => {
            for item in items {
                if matches!(item, Json::Str(_)) {
                    expand_port(item);
                }
            }
        }
        _ => {}
    }
}

fn port_spec(text: &str) -> String {
    text.split(',')
        .map(|piece| env_value(piece.trim()))
        .collect::<Vec<_>>()
        .join(",")
}

fn env_value(text: &str) -> String {
    text.strip_prefix("env:").map_or_else(
        || text.to_owned(),
        |name| std::env::var(name).unwrap_or_default(),
    )
}

#[derive(Debug)]
struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl Cursor<'_> {
    fn gap(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn byte(&mut self, want: u8, what: &str) -> Result<(), String> {
        self.gap();
        if self.bytes.get(self.pos) == Some(&want) {
            self.pos += 1;
            Ok(())
        } else {
            Err(format!("expected {what} at offset {}", self.pos))
        }
    }

    fn value(&mut self, depth: usize) -> Result<Json, String> {
        if depth > 32 {
            return Err(format!("nesting past 32 at offset {}", self.pos));
        }
        self.gap();
        match self.bytes.get(self.pos) {
            Some(b'{') => self.object(depth),
            Some(b'[') => self.array(depth),
            Some(b'"') => Ok(Json::Str(self.string()?)),
            Some(c) if c.is_ascii_digit() || *c == b'-' => self.number(),
            Some(_) => self.word(),
            None => Err(format!("unexpected end at offset {}", self.pos)),
        }
    }

    fn object(&mut self, depth: usize) -> Result<Json, String> {
        self.pos += 1;
        let mut pairs = Vec::new();
        self.gap();
        if self.bytes.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            return Ok(Json::Obj(last_key_wins(pairs)));
        }
        loop {
            self.gap();
            if self.bytes.get(self.pos) != Some(&b'"') {
                return Err(format!("expected a key at offset {}", self.pos));
            }
            let key = self.string()?;
            self.byte(b':', "`:`")?;
            pairs.push((key, self.value(depth + 1)?));
            self.gap();
            match self.bytes.get(self.pos) {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(Json::Obj(last_key_wins(pairs)));
                }
                _ => return Err(format!("expected `,` or `}}` at offset {}", self.pos)),
            }
        }
    }

    fn array(&mut self, depth: usize) -> Result<Json, String> {
        self.pos += 1;
        let mut items = Vec::new();
        self.gap();
        if self.bytes.get(self.pos) == Some(&b']') {
            self.pos += 1;
            return Ok(Json::Arr(items));
        }
        loop {
            items.push(self.value(depth + 1)?);
            self.gap();
            match self.bytes.get(self.pos) {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(Json::Arr(items));
                }
                _ => return Err(format!("expected `,` or `]` at offset {}", self.pos)),
            }
        }
    }

    fn string(&mut self) -> Result<String, String> {
        self.pos += 1;
        let mut out = String::new();
        let mut copy = self.pos;
        loop {
            let Some((offset, byte)) = next_json_special(&self.bytes[self.pos..]) else {
                return Err(format!("unterminated string at offset {}", self.pos));
            };
            self.pos += offset;
            out.push_str(
                std::str::from_utf8(&self.bytes[copy..self.pos])
                    .map_err(|_| format!("invalid utf-8 at offset {copy}"))?,
            );
            match byte {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    out.push(self.escape()?);
                    copy = self.pos;
                }
                _ => {
                    self.pos += 1;
                    return Err(format!("raw control byte at offset {}", self.pos));
                }
            }
        }
    }

    fn escape(&mut self) -> Result<char, String> {
        let Some(&b) = self.bytes.get(self.pos) else {
            return Err(format!("dangling backslash at offset {}", self.pos));
        };
        self.pos += 1;
        match b {
            b'"' => Ok('"'),
            b'\\' => Ok('\\'),
            b'/' => Ok('/'),
            b'b' => Ok('\u{0008}'),
            b'f' => Ok('\u{000C}'),
            b'n' => Ok('\n'),
            b'r' => Ok('\r'),
            b't' => Ok('\t'),
            b'u' => {
                if self.pos + 4 > self.bytes.len() {
                    return Err(format!("short `\\u` escape at offset {}", self.pos));
                }
                let mut unit = 0u32;
                for i in 0..4 {
                    unit = unit * 16 + hex(self.bytes[self.pos + i], self.pos + i)?;
                }
                self.pos += 4;
                if (0xD800..=0xDBFF).contains(&unit) {
                    let low = self.low_surrogate()?;
                    let scalar = 0x10000 + ((unit - 0xD800) << 10) + (low - 0xDC00);
                    return char::from_u32(scalar)
                        .ok_or_else(|| format!("bad scalar at offset {}", self.pos));
                }
                char::from_u32(unit).ok_or_else(|| format!("bad scalar at offset {}", self.pos))
            }
            _ => Err(format!("bad escape at offset {}", self.pos)),
        }
    }

    fn low_surrogate(&mut self) -> Result<u32, String> {
        if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
            return Err(format!("unpaired high surrogate at offset {}", self.pos));
        }
        self.pos += 2;
        if self.pos + 4 > self.bytes.len() {
            return Err(format!("short `\\u` escape at offset {}", self.pos));
        }
        let mut unit = 0u32;
        for i in 0..4 {
            unit = unit * 16 + hex(self.bytes[self.pos + i], self.pos + i)?;
        }
        self.pos += 4;
        if !(0xDC00..=0xDFFF).contains(&unit) {
            return Err(format!("unpaired high surrogate at offset {}", self.pos));
        }
        Ok(unit)
    }

    #[allow(clippy::cast_precision_loss)]
    fn number(&mut self) -> Result<Json, String> {
        let from = self.pos;
        let mut integer = true;
        if self.bytes.get(self.pos) == Some(&b'-') {
            self.pos += 1;
        }
        let integer_start = self.pos;
        if self.bytes.get(self.pos) == Some(&b'0') {
            self.pos += 1;
            if self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
                return Err(format!("leading zero at offset {from}"));
            }
        } else {
            while self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
                self.pos += 1;
            }
            if self.pos == integer_start {
                return Err(format!("bad number at offset {from}"));
            }
        }
        if self.bytes.get(self.pos) == Some(&b'.') {
            integer = false;
            self.pos += 1;
            let fraction_start = self.pos;
            while self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
                self.pos += 1;
            }
            if self.pos == fraction_start {
                return Err(format!("bad number at offset {from}"));
            }
        }
        if matches!(self.bytes.get(self.pos), Some(b'e' | b'E')) {
            integer = false;
            self.pos += 1;
            if matches!(self.bytes.get(self.pos), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            let exponent_start = self.pos;
            while self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
                self.pos += 1;
            }
            if self.pos == exponent_start {
                return Err(format!("bad number at offset {from}"));
            }
        }
        let text = std::str::from_utf8(&self.bytes[from..self.pos])
            .map_err(|_| format!("bad number at offset {from}"))?;
        if integer {
            let negative = text.starts_with('-');
            let digits = text.strip_prefix('-').unwrap_or(text);
            if let Ok(value) = digits.parse::<u64>() {
                let value = value as f64;
                return Ok(Json::Num(if negative { -value } else { value }));
            }
        }
        text.parse::<f64>()
            .ok()
            .filter(|number| number.is_finite())
            .map(Json::Num)
            .ok_or_else(|| format!("bad number at offset {from}"))
    }

    fn word(&mut self) -> Result<Json, String> {
        for (word, value) in [
            ("true", Json::Bool(true)),
            ("false", Json::Bool(false)),
            ("null", Json::Null),
        ] {
            if self.bytes[self.pos..].starts_with(word.as_bytes()) {
                self.pos += word.len();
                return Ok(value);
            }
        }
        Err(format!("unexpected token at offset {}", self.pos))
    }
}

fn hex(byte: u8, at: usize) -> Result<u32, String> {
    match byte {
        b'0'..=b'9' => Ok(u32::from(byte - b'0')),
        b'a'..=b'f' => Ok(u32::from(byte - b'a') + 10),
        b'A'..=b'F' => Ok(u32::from(byte - b'A') + 10),
        _ => Err(format!("bad hex digit at offset {at}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item_tag(item: &Json) -> &str {
        item.get("tag").and_then(Json::as_str).expect("tag")
    }

    fn item_port(item: &Json) -> u32 {
        item.get("port").and_then(Json::as_u32).expect("port")
    }

    #[test]
    fn a_remote_parse_never_expands_the_process_environment() {
        let _env = crate::router::ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        unsafe {
            std::env::set_var("FERROX_REMOTE_SECRET", "s3cr3t-value");
        }
        let body = r#"{"listen":"env:FERROX_REMOTE_SECRET"}"#;
        let remote = parse_expanded(body, false).expect("parses");
        assert_eq!(
            remote.get("listen").and_then(Json::as_str),
            Some("env:FERROX_REMOTE_SECRET"),
            "an unexpanded parse keeps the placeholder, never the secret"
        );
        let local = parse_expanded(body, true).expect("parses");
        assert_eq!(
            local.get("listen").and_then(Json::as_str),
            Some("s3cr3t-value")
        );
        unsafe {
            std::env::remove_var("FERROX_REMOTE_SECRET");
        }
    }

    #[test]
    fn canonical_orders_keys_and_escapes_like_go() {
        let value =
            parse(r#"{"b":"<&>\u2028","a":{"d":1,"c":"\b\f"},"arr":[true,null]}"#).expect("parses");
        assert_eq!(
            canonical(&value),
            "{\"a\":{\"c\":\"\\u0008\\u000c\",\"d\":1},\"arr\":[true,null],\"b\":\"\\u003c\\u0026\\u003e\\u2028\"}"
        );
    }

    #[test]
    fn canonical_keys_are_escaped_from_the_borrowed_text() {
        let value = Json::Obj(vec![
            ("al<pha".to_owned(), Json::Str("one".to_owned())),
            ("be\u{8}ta".to_owned(), Json::Str("two".to_owned())),
            ("gamma".to_owned(), Json::Str("three".to_owned())),
        ]);
        let mut text = String::with_capacity(64);
        let ((), counts) = ferrox_core::alloc_count::measure(|| write_canonical(&value, &mut text));
        assert_eq!(
            text,
            r#"{"al\u003cpha":"one","be\u0008ta":"two","gamma":"three"}"#
        );
        assert_eq!(
            counts.allocs, 1,
            "only the sorted key borrows allocate: {counts:?}"
        );
    }

    #[test]
    fn a_single_key_canonical_object_builds_no_sort() {
        let value = Json::Obj(vec![("only".to_owned(), Json::Bool(true))]);
        let mut text = String::with_capacity(64);
        let ((), counts) = ferrox_core::alloc_count::measure(|| write_canonical(&value, &mut text));
        assert_eq!(text, r#"{"only":true}"#);
        assert_eq!(
            counts.allocs, 0,
            "a one-pair object has nothing to sort: {counts:?}"
        );
    }

    #[test]
    fn malformed_json_numbers_are_refused() {
        for bad in [
            "-", "--1", "+1", ".5", "-.5", "1.", "-1.", "1.e2", "1e", "1e+", "1e-", "01", "-01",
            "1e999", "[1.]", "[.5]", "1.2.3", "0x10", "truex", "nul",
        ] {
            assert!(parse(bad).is_err(), "{bad:?} was accepted");
        }
        for good in [
            "0", "-0", "1", "-1", "1.0", "-1.5", "1e2", "1E+2", "1e-2", "-0.5",
        ] {
            assert!(parse(good).is_ok(), "{good:?} was refused");
        }
    }

    #[test]
    fn a_non_finite_number_is_refused_and_rendered_without_a_panic() {
        assert!(parse("1e999").is_err());
        assert_eq!(canonical(&Json::Num(f64::INFINITY)), "null");
        assert_eq!(canonical(&Json::Num(f64::NAN)), "null");
    }

    #[test]
    fn a_whole_number_reaches_the_same_float_as_the_reference_parse() {
        for text in [
            "0",
            "-0",
            "1",
            "-1",
            "9007199254740993",
            "9223372036854775807",
            "-9223372036854775808",
            "18446744073709551615",
            "-18446744073709551615",
        ] {
            let expected: f64 = text.parse().expect("reference parses");
            let Json::Num(number) = parse(text).expect("parses") else {
                panic!("{text} is a number")
            };
            assert_eq!(number.to_bits(), expected.to_bits(), "{text}");
        }
    }

    #[test]
    fn canonical_numbers_match_go() {
        let value = parse("[1.5,1e-6,1e-7,1e21,1e20,1.23e21,1.23e-7,-1e-7]").expect("parses");
        assert_eq!(
            canonical(&value),
            "[1.5,0.000001,1e-7,1e+21,100000000000000000000,1.23e+21,1.23e-7,-1e-7]"
        );
    }

    #[derive(Debug, Clone)]
    struct Rng(u64);

    impl Rng {
        fn new(seed: u64) -> Self {
            Self(seed)
        }

        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }

        fn byte(&mut self) -> u8 {
            self.next_u64() as u8
        }

        fn below(&mut self, bound: usize) -> usize {
            if bound == 0 {
                return 0;
            }
            let bound = u32::try_from(bound).unwrap_or(u32::MAX);
            let zone = 256 - (256 % bound);
            loop {
                let draw = u32::from(self.byte());
                if draw < zone {
                    return (draw % bound) as usize;
                }
            }
        }
    }

    const SEED: u64 = 0x4528_21e6_38d0_1377;

    const CASES: usize = 4_096;

    const GOOD: &str = r#"{"inbounds":[{"protocol":"vless","port":443,"streamSettings":{"network":"ws","wsSettings":{"path":"/x"}}}],"outbounds":[{"protocol":"freedom"}]}"#;

    #[test]
    fn the_reader_survives_corrupted_configuration() {
        for case in 0..CASES {
            let seed = SEED.wrapping_add(case as u64);
            let mut rng = Rng::new(seed);

            let mut text = String::from(GOOD);
            match case % 5 {
                0 => {}
                1 => {
                    let at = rng.below(text.len());
                    text.replace_range(at..=at, "\u{fffd}");
                }
                2 => {
                    let at = rng.below(text.len());
                    text.remove(at);
                }
                3 => {
                    let at = rng.below(text.len());
                    text.insert(at, '\\');
                }
                _ => {
                    let at = rng.below(text.len());
                    text.insert(at, '"');
                }
            }

            let _ = parse(&text);
        }
    }

    #[test]
    fn a_truncated_configuration_is_refused_rather_than_partially_parsed() {
        for cut in 1..GOOD.len() {
            assert!(
                parse(&GOOD[..cut]).is_err(),
                "cut {cut} parsed a prefix of a valid document instead of refusing it"
            );
        }
        assert!(
            parse(GOOD).is_ok(),
            "the corpus must be valid to mean anything"
        );
    }

    #[test]
    fn reads_the_oracle_config_shape() {
        let doc = parse(
            r#"{"log": {"loglevel": "debug"}, "inbounds": [{"tag": "in",
            "listen": "127.0.0.1", "port": 41234, "protocol": "vless",
            "settings": {"clients": [{"id": "b831381d-6324-4d53-ad4f-8cda48b30811"}],
            "decryption": "none"}, "streamSettings": {"network": "tcp"}}],
            "outbounds": [{"protocol": "freedom"}]}"#,
        )
        .expect("parses");
        let inbound = &doc
            .get("inbounds")
            .expect("inbounds")
            .as_arr()
            .expect("array")[0];
        assert_eq!(
            inbound.get("protocol").expect("protocol").as_str(),
            Some("vless")
        );
        assert_eq!(inbound.get("port").expect("port").as_port(), Some(41234));
        let id = inbound
            .get("settings")
            .expect("settings")
            .get("clients")
            .expect("clients")
            .as_arr()
            .expect("array")[0]
            .get("id")
            .expect("id")
            .as_str()
            .expect("string");
        assert_eq!(id, "b831381d-6324-4d53-ad4f-8cda48b30811");
    }

    #[test]
    fn a_trailing_comma_without_a_comment_still_goes() {
        assert_eq!(strip_jsonc(r#"{"a":[1,2,],}"#), r#"{"a":[1,2]}"#);
        assert_eq!(strip_jsonc(r#"{"a":[,]}"#), r#"{"a":[,]}"#);
        assert_eq!(strip_jsonc(r#"{"a":[1,,]}"#), r#"{"a":[1,,]}"#);
        assert_eq!(strip_jsonc(r#"{"a":{}}"#), r#"{"a":{}}"#);
        let quoted = r#"{"a":",}"}"#;
        assert_eq!(strip_jsonc(quoted), quoted);
    }

    #[test]
    fn a_strip_keeps_one_buffer() {
        let text = r#"{"a":[1,2,],/* note */"b":3}"#;
        let (stripped, counts) =
            ferrox_core::alloc_count::measure(|| strip_jsonc(text).into_owned());
        assert_eq!(stripped, r#"{"a":[1,2],"b":3}"#);
        assert_eq!(
            counts.allocs, 1,
            "the strip copied its text {} times",
            counts.allocs
        );
    }

    #[test]
    fn a_clean_text_is_never_copied() {
        let text = r#"{"log":{"loglevel":"warning"},"inbounds":[{"port":1080,"protocol":"socks"}],"outbounds":[{"protocol":"freedom"}]}"#;
        let (stripped, counts) = ferrox_core::alloc_count::measure(|| strip_jsonc(text));
        assert!(matches!(stripped, std::borrow::Cow::Borrowed(_)));
        assert_eq!(stripped, text);
        assert_eq!(
            counts.allocs, 0,
            "a clean config was allocated {} times",
            counts.allocs
        );
        assert_eq!(
            counts.bytes, 0,
            "a clean config copied {} bytes",
            counts.bytes
        );
    }

    /// A 96-member array with no comment and no trailing comma; a const, so the frame is the pass.
    const CLEAN_ARRAY: &str = r#"[{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":443},{"type":"field","port":1}]"#;

    /// The same 96 members, each carrying a block comment, for the comment pass's frame.
    const COMMENTED_ARRAY: &str = r#"{"k0":0 /* note 0 */,"k1":1 /* note 1 */,"k2":2 /* note 2 */,"k3":3 /* note 3 */,"k4":4 /* note 4 */,"k5":5 /* note 5 */,"k6":6 /* note 6 */,"k7":7 /* note 7 */,"k8":8 /* note 8 */,"k9":9 /* note 9 */,"k10":10 /* note 10 */,"k11":11 /* note 11 */,"k12":12 /* note 12 */,"k13":13 /* note 13 */,"k14":14 /* note 14 */,"k15":15 /* note 15 */,"k16":16 /* note 16 */,"k17":17 /* note 17 */,"k18":18 /* note 18 */,"k19":19 /* note 19 */,"k20":20 /* note 20 */,"k21":21 /* note 21 */,"k22":22 /* note 22 */,"k23":23 /* note 23 */,"k24":24 /* note 24 */,"k25":25 /* note 25 */,"k26":26 /* note 26 */,"k27":27 /* note 27 */,"k28":28 /* note 28 */,"k29":29 /* note 29 */,"k30":30 /* note 30 */,"k31":31 /* note 31 */,"k32":32 /* note 32 */,"k33":33 /* note 33 */,"k34":34 /* note 34 */,"k35":35 /* note 35 */,"k36":36 /* note 36 */,"k37":37 /* note 37 */,"k38":38 /* note 38 */,"k39":39 /* note 39 */,"k40":40 /* note 40 */,"k41":41 /* note 41 */,"k42":42 /* note 42 */,"k43":43 /* note 43 */,"k44":44 /* note 44 */,"k45":45 /* note 45 */,"k46":46 /* note 46 */,"k47":47 /* note 47 */,"k48":48 /* note 48 */,"k49":49 /* note 49 */,"k50":50 /* note 50 */,"k51":51 /* note 51 */,"k52":52 /* note 52 */,"k53":53 /* note 53 */,"k54":54 /* note 54 */,"k55":55 /* note 55 */,"k56":56 /* note 56 */,"k57":57 /* note 57 */,"k58":58 /* note 58 */,"k59":59 /* note 59 */,"k60":60 /* note 60 */,"k61":61 /* note 61 */,"k62":62 /* note 62 */,"k63":63 /* note 63 */,"k64":64 /* note 64 */,"k65":65 /* note 65 */,"k66":66 /* note 66 */,"k67":67 /* note 67 */,"k68":68 /* note 68 */,"k69":69 /* note 69 */,"k70":70 /* note 70 */,"k71":71 /* note 71 */,"k72":72 /* note 72 */,"k73":73 /* note 73 */,"k74":74 /* note 74 */,"k75":75 /* note 75 */,"k76":76 /* note 76 */,"k77":77 /* note 77 */,"k78":78 /* note 78 */,"k79":79 /* note 79 */,"k80":80 /* note 80 */,"k81":81 /* note 81 */,"k82":82 /* note 82 */,"k83":83 /* note 83 */,"k84":84 /* note 84 */,"k85":85 /* note 85 */,"k86":86 /* note 86 */,"k87":87 /* note 87 */,"k88":88 /* note 88 */,"k89":89 /* note 89 */,"k90":90 /* note 90 */,"k91":91 /* note 91 */,"k92":92 /* note 92 */,"k93":93 /* note 93 */,"k94":94 /* note 94 */,"k95":95 /* note 95 */,"z":0}"#;

    /// The clean strip over a fixed buffer, kept out of line so `ops.yml` sees its frame.
    #[inline(never)]
    fn clean_strip_probe() -> usize {
        let mut total = 0usize;
        for _ in 0..64 {
            total += strip_jsonc(std::hint::black_box(CLEAN_ARRAY)).len();
        }
        total
    }

    /// The comment-bearing strip over a fixed buffer, kept out of line for `ops.yml`.
    #[inline(never)]
    fn comment_strip_probe() -> usize {
        let mut total = 0usize;
        for _ in 0..64 {
            total += strip_jsonc(std::hint::black_box(COMMENTED_ARRAY)).len();
        }
        total
    }

    /// Marks the clean strip's walk for the `ops.yml` report: one pass over a fixed buffer, no fixture.
    #[test]
    fn the_clean_strip_costs_no_walk() {
        std::hint::black_box(clean_strip_probe());
    }

    /// Marks the comment-bearing strip's walk for the `ops.yml` report, the same way.
    #[test]
    fn the_comment_strip_costs_one_walk() {
        std::hint::black_box(comment_strip_probe());
    }

    /// The byte walk this file carried before it scanned runs, so a sweep proves the spans copy
    /// the same bytes the one-at-a-time loop did.
    #[allow(clippy::too_many_lines)]
    fn slow_strip(text: &str) -> String {
        let bytes = text.as_bytes();
        let mut out = Vec::new();
        let mut at = 0;
        let mut quote = 0u8;
        let mut escaped = false;
        while at < bytes.len() {
            let byte = bytes[at];
            if quote != 0 {
                out.push(byte);
                if escaped {
                    escaped = false;
                } else if byte == b'\\' {
                    escaped = true;
                } else if byte == quote {
                    quote = 0;
                }
                at += 1;
            } else if byte == b'"' || byte == b'\'' {
                quote = byte;
                out.push(byte);
                at += 1;
            } else if byte == b'\\' {
                out.push(byte);
                if let Some(&next) = bytes.get(at + 1) {
                    out.push(next);
                    at += 2;
                } else {
                    at += 1;
                }
            } else if byte == b'#' {
                at += 1;
                while at < bytes.len() && bytes[at] != b'\n' && bytes[at] != b'\r' {
                    at += 1;
                }
            } else if byte == b'/' && bytes.get(at + 1) == Some(&b'/') {
                at += 2;
                while at < bytes.len() && bytes[at] != b'\n' && bytes[at] != b'\r' {
                    at += 1;
                }
            } else if byte == b'/' && bytes.get(at + 1) == Some(&b'*') {
                at += 2;
                while at + 1 < bytes.len() && !(bytes[at] == b'*' && bytes[at + 1] == b'/') {
                    if bytes[at] == b'\n' {
                        out.push(b'\n');
                    }
                    at += 1;
                }
                at = (at + 2).min(bytes.len());
            } else {
                out.push(byte);
                at += 1;
            }
        }
        let mut write = 0;
        let mut at = 0;
        let mut quote = 0u8;
        let mut escaped = false;
        while at < out.len() {
            let byte = out[at];
            if quote != 0 {
                out[write] = byte;
                write += 1;
                if escaped {
                    escaped = false;
                } else if byte == b'\\' {
                    escaped = true;
                } else if byte == quote {
                    quote = 0;
                }
                at += 1;
                continue;
            }
            if byte == b'"' || byte == b'\'' {
                quote = byte;
                out[write] = byte;
                write += 1;
                at += 1;
                continue;
            }
            if byte == b',' {
                let mut next = at + 1;
                while next < out.len() && out[next].is_ascii_whitespace() {
                    next += 1;
                }
                let mut before = write;
                while before > 0 && out[before - 1].is_ascii_whitespace() {
                    before -= 1;
                }
                let complete = before > 0 && !matches!(out[before - 1], b'[' | b'{' | b',' | b':');
                if complete && matches!(out.get(next), Some(b'}' | b']')) {
                    at += 1;
                    continue;
                }
            }
            out[write] = byte;
            write += 1;
            at += 1;
        }
        out.truncate(write);
        String::from_utf8_lossy(&out).into_owned()
    }

    #[test]
    fn one_walk_classifies_a_comment_a_comma_a_clean_text_and_a_divergence() {
        assert_eq!(classify(br#"{"a":1}"#), Shape::Clean);
        assert_eq!(classify(br#"{"a":1,}"#), Shape::Comma);
        assert_eq!(classify(br#"{"a":[1,2,],"b":3}"#), Shape::Comma);
        assert_eq!(classify(br#"{"a":","}"#), Shape::Clean);
        assert_eq!(classify(br#"{"a":"x,}"#), Shape::Clean);
        assert_eq!(classify(b"{} // note"), Shape::Comments);
        assert_eq!(classify(b"{} /* note */"), Shape::Comments);
        assert_eq!(classify(b"{}\n# note"), Shape::Comments);
        assert_eq!(classify(br#"{"a":1\,}"#), Shape::Diverged);
        assert_eq!(classify(b"{'a': ','}"), Shape::Clean);
    }

    #[test]
    fn a_repeated_key_keeps_its_last_value_as_the_reference_does() {
        let value = super::parse(r#"{"outbounds":1,"outbounds":2}"#).expect("parses");
        assert_eq!(value.get("outbounds"), Some(&Json::Num(2.0)));
        let Json::Obj(pairs) = &value else {
            panic!("the parse yields an object");
        };
        assert_eq!(
            pairs.iter().filter(|(key, _)| key == "outbounds").count(),
            1,
            "the earlier duplicate is collapsed, not shadowed"
        );
    }

    #[test]
    fn the_span_strip_is_the_byte_walk_on_every_shape() {
        let shapes = [
            "",
            "{}",
            "[]",
            r#"{"a":[1,2,],}"#,
            r#"{"a":[,]}"#,
            r#"{"a":[1,,]}"#,
            "{\n # one\n \"a\": 1 // two\n}",
            r##"{"a":"#not a comment","b":"//nor this"}"##,
            "{'a': '#x'}",
            "{\r# one\r\"a\": 1\r}",
            r#"{"a":"\\\"","b":"line\nbreak"}"#,
            r#"{"a":1,/* x */"b":[2,],}"#,
            "/*\n * a note\n */\n{}",
            r#"{"u":"\u00e9","t":"a\\b"}"#,
            r#"{"slashes":"a/b/c","hash":"a#b"}"#,
            r#"{"weird":"unterminated"#,
            r#"{"ends":"\\"#,
            r#"{"x":[1,2,3] # tail"#,
            "[*#b29/,\r:}1{*9b1\r ,2/\",\r2'\r\r/#.\"b '\\*.:\r,9 '1[],}'a'b/0/900\r{[*}0\r1}.\"",
            r#"{"a":1\,}"#,
            r#"{"a":"\n",}"#,
            r#"{/*x*/"a":"\n","b":",}"}"#,
            "\\\"a\\",
            r#"{"a":[1,\/* x */]}"#,
        ];
        for shape in shapes {
            assert_eq!(
                strip_jsonc(shape).as_ref(),
                slow_strip(shape),
                "shape {shape:?}"
            );
        }
        let alphabet = b"{},[]:\"'\\/#* \n\r0129ab.";
        let mut state = 0x2545_f491_4f6c_dd1du64;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for len in 0..2000usize {
            let mut text = String::new();
            for _ in 0..len {
                text.push(char::from(
                    alphabet[(next() % alphabet.len() as u64) as usize],
                ));
            }
            assert_eq!(
                strip_jsonc(&text).as_ref(),
                slow_strip(&text),
                "text {text:?}"
            );
        }
    }

    #[test]
    fn a_block_comment_scan_keeps_its_newlines_and_finds_the_close() {
        for shape in [
            "/*\n*/",
            "/*\n*\n*/",
            "/*",
            "/*\n",
            "/*\nab",
            "a/**/b",
            "/* **/ */",
            "/*\n* */\n{}",
            "/**/*/",
            "{/*\r\n*/\n\"a\":1,}",
        ] {
            assert_eq!(
                strip_jsonc(shape).as_ref(),
                slow_strip(shape),
                "shape {shape:?}"
            );
        }
        let long_comment = format!("{{{}/*{}*/\"a\":1,}}", "//x\n".repeat(64), "y".repeat(200));
        assert_eq!(
            strip_jsonc(&long_comment).as_ref(),
            slow_strip(&long_comment)
        );
    }

    #[test]
    fn the_permissive_reader_strips_python_and_java_comments_but_not_inside_strings() {
        assert_eq!(
            strip_jsonc("{\n # one\n \"a\": 1 // two\n}"),
            "{\n \n \"a\": 1 \n}"
        );
        assert_eq!(
            strip_jsonc(r##"{"a":"#not a comment","b":"//nor this"}"##),
            r##"{"a":"#not a comment","b":"//nor this"}"##
        );
        assert_eq!(strip_jsonc("{'a': '#x'}"), "{'a': '#x'}");
        assert_eq!(strip_jsonc("{\r# one\r\"a\": 1\r}"), "{\r\r\"a\": 1\r}");
        assert_eq!(strip_jsonc("{\r// one\r\"a\": 1\r}"), "{\r\r\"a\": 1\r}");
    }

    #[test]
    fn a_priority_marker_orders_a_late_rule_first_and_is_dropped() {
        let mut doc = parse(
            r#"{"routing":{"rules":[{"outboundTag":"a"},{"outboundTag":"b","_priority":-1}]}}"#,
        )
        .expect("parses");
        order_by_priority(&mut doc);
        let rules = doc
            .get("routing")
            .expect("routing")
            .get("rules")
            .expect("rules")
            .as_arr()
            .expect("array");
        assert_eq!(
            rules[0].get("outboundTag").and_then(Json::as_str),
            Some("b")
        );
        assert_eq!(
            rules[1].get("outboundTag").and_then(Json::as_str),
            Some("a")
        );
        assert!(rules.iter().all(|rule| rule.get("_priority").is_none()));
    }

    fn reference_order(mut items: Vec<Json>) -> Vec<Json> {
        let mut order: Vec<(f64, usize)> = items
            .iter()
            .enumerate()
            .map(|(at, item)| (priority(item).unwrap_or(0.0), at))
            .collect();
        order.sort_by(|left, right| {
            left.0
                .partial_cmp(&right.0)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        let mut slots: Vec<Option<Json>> = items.drain(..).map(Some).collect();
        for &(_, at) in &order {
            items.push(slots[at].take().expect("each element moves once"));
        }
        items
    }

    fn tagged(items: &[Json]) -> Vec<i64> {
        items
            .iter()
            .map(|item| item.get("tag").and_then(Json::as_i64).expect("tag"))
            .collect()
    }

    #[test]
    fn the_priority_order_is_the_reference_sort_on_every_shape() {
        let keys = [
            None,
            Some(-2.0),
            Some(-1.0),
            Some(0.0),
            Some(-0.0),
            Some(0.0),
            Some(0.5),
            Some(1.0),
            Some(1.0),
            Some(2.0),
        ];
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for len in 0..12u32 {
            for round in 0..6 {
                let items: Vec<Json> = (0..len)
                    .map(|tag| {
                        let mut pairs = vec![("tag".to_owned(), Json::Num(f64::from(tag)))];
                        let key = if round == 0 {
                            None
                        } else {
                            keys[(next() % keys.len() as u64) as usize]
                        };
                        if let Some(key) = key {
                            pairs.push(("_priority".to_owned(), Json::Num(key)));
                        }
                        Json::Obj(pairs)
                    })
                    .collect();
                let expected = tagged(&reference_order(items.clone()));
                let mut shaped = Json::Arr(items);
                order_by_priority(&mut shaped);
                let Json::Arr(ordered) = &shaped else {
                    panic!("an array stays an array")
                };
                assert_eq!(tagged(ordered), expected, "length {len}, round {round}");
                assert!(
                    ordered.iter().all(|item| item.get("_priority").is_none()),
                    "every marker is dropped"
                );
            }
        }
    }

    #[test]
    fn an_unmarked_array_orders_without_the_heap() {
        let mut doc = Json::Obj(vec![(
            "rules".to_owned(),
            Json::Arr(vec![
                Json::Obj(vec![("outboundTag".to_owned(), Json::Str("a".to_owned()))]),
                Json::Obj(vec![("outboundTag".to_owned(), Json::Str("b".to_owned()))]),
            ]),
        )]);
        let ((), counts) = ferrox_core::alloc_count::measure(|| order_by_priority(&mut doc));
        assert_eq!(counts.allocs, 0, "an array with no marker allocated");
        assert_eq!(counts.bytes, 0, "an array with no marker copied");
    }

    #[test]
    fn rejects_trailing_bytes_and_bad_words() {
        assert!(parse(r#"{"a": 1} trailing"#).is_err());
        assert!(parse(r#"{"a": tru}"#).is_err());
        assert!(parse(r#"{"a": [1,]}"#).is_err());
        assert_eq!(parse("null").expect("null"), Json::Null);
        assert_eq!(parse("  41234 ").expect("port").as_port(), Some(41234));
        assert!(parse("70000").expect("big").as_port().is_none());
    }

    #[test]
    fn a_written_value_reads_back_as_the_same_value() {
        for text in [
            "{\"a\":\"x\",\"b\":[1,2,null],\"c\":{\"d\":true},\"e\":\"q\\\\n\"}",
            r#"[{"ty":"pow"},{"ty":"pat"}]"#,
            r#"{"v":2,"w":-3,"x":4.5}"#,
            "[]",
            "{}",
        ] {
            let value = parse(text).expect(text);
            let mut out = String::new();
            write(&value, &mut out);
            assert_eq!(parse(&out).expect(&out), value, "{text} -> {out}");
        }
    }

    #[test]
    fn a_written_string_is_the_bytes_the_parser_reads() {
        for text in [
            "",
            "plain",
            "\u{0}\u{1f}\n\r\t\"\\",
            "é",
            "日本語",
            "😀",
            "a\u{0}é😀z",
        ] {
            let mut out = String::new();
            write(&Json::Str(text.to_owned()), &mut out);
            assert_eq!(
                parse(&out).expect(&out),
                Json::Str(text.to_owned()),
                "{text:?} -> {out}"
            );
        }
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        for _ in 0..20_000 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let mut text = String::new();
            for _ in 0..(state % 64) {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                let ch = match state % 10 {
                    0 => '"',
                    1 => '\\',
                    2 => '\n',
                    3 => '\r',
                    4 => '\t',
                    5 => '\u{0}',
                    6 => 'é',
                    7 => '😀',
                    8 => 'a',
                    _ => char::from((state >> 8) as u8),
                };
                text.push(ch);
            }
            let mut out = String::new();
            write(&Json::Str(text.clone()), &mut out);
            assert_eq!(
                parse(&out).expect(&out),
                Json::Str(text.clone()),
                "{text:?} -> {out}"
            );
        }
    }

    #[test]
    fn the_word_scan_is_the_byte_scan_for_a_json_string() {
        fn byte_scan(bytes: &[u8]) -> Option<(usize, u8)> {
            bytes
                .iter()
                .position(|byte| *byte == b'"' || *byte == b'\\' || *byte < 0x20)
                .map(|at| (at, bytes[at]))
        }
        let alphabet = [b'a', b'"', b'\\', b'\n', 0x1f, 0x20, 0x7f, 0x80];
        for len in 0..=4 {
            for mut case in 0..alphabet.len().pow(len as u32) {
                let mut bytes = Vec::with_capacity(len);
                for _ in 0..len {
                    bytes.push(alphabet[case % alphabet.len()]);
                    case /= alphabet.len();
                }
                assert_eq!(next_json_special(&bytes), byte_scan(&bytes), "{bytes:?}");
            }
        }
        let mut state = 0x2545_f491_4f6c_dd1du64;
        for pad in 0..40 {
            for len in 0..96 {
                let mut bytes = vec![b'a'; pad];
                for _ in 0..len {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    bytes.push(match state % 37 {
                        0 => b'"',
                        1 => b'\\',
                        2 => 0x1f,
                        3 => 0x7f,
                        4 => 0x80,
                        _ => b'x',
                    });
                }
                let tail = &bytes[pad..];
                assert_eq!(
                    next_json_special(tail),
                    byte_scan(tail),
                    "pad {pad}, len {len}"
                );
            }
        }
        let mut bytes = Vec::with_capacity(4096);
        for _ in 0..4096 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            bytes.push((state >> 8) as u8);
            assert_eq!(
                next_json_special(&bytes),
                byte_scan(&bytes),
                "{:?}",
                &bytes[bytes.len().saturating_sub(16)..]
            );
        }
    }

    #[test]
    fn a_written_number_is_an_integer_when_it_is_one() {
        let mut out = String::new();
        write(&Json::Num(2.0), &mut out);
        assert_eq!(out, "2");
        out.clear();
        write(&Json::Num(-3.0), &mut out);
        assert_eq!(out, "-3");
        out.clear();
        write(&Json::Num(4.5), &mut out);
        assert_eq!(out, "4.5");
        out.clear();
        write(&Json::Str("\u{1}\n\"".into()), &mut out);
        assert_eq!(out, "\"\\u0001\\n\\\"\"");
    }

    #[test]
    fn merge_keeps_a_block_the_later_file_leaves_null_or_empty() {
        let mut base =
            parse(r#"{"log":{"loglevel":"warning"},"inbounds":[{"tag":"in"}]}"#).expect("parses");
        let over = parse(r#"{"log":null,"inbounds":[]}"#).expect("parses");
        merge(&mut base, &over, "02-extra.json");
        let mut text = String::new();
        write(&base, &mut text);
        assert_eq!(
            text,
            r#"{"log":{"loglevel":"warning"},"inbounds":[{"tag":"in"}]}"#
        );
    }

    #[test]
    fn merge_joins_env_by_key() {
        let mut base = parse(r#"{"env":{"A":"1","B":"2"}}"#).expect("parses");
        let over = parse(r#"{"env":{"B":"3","C":"4"}}"#).expect("parses");
        merge(&mut base, &over, "02-extra.json");
        let mut text = String::new();
        write(&base, &mut text);
        assert_eq!(text, r#"{"env":{"A":"1","B":"3","C":"4"}}"#);
    }

    #[test]
    fn merge_replaces_a_tag_the_same_file_repeats() {
        let mut base = parse(r#"{"inbounds":[{"tag":"a","port":1}]}"#).expect("parses");
        let over =
            parse(r#"{"inbounds":[{"tag":"a","port":2},{"tag":"a","port":3}]}"#).expect("parses");
        merge(&mut base, &over, "02-extra.json");
        let mut text = String::new();
        write(&base, &mut text);
        assert_eq!(text, r#"{"inbounds":[{"tag":"a","port":3}]}"#);
    }

    #[test]
    fn merge_keeps_the_tag_order_across_a_large_prepend() {
        let row = |tag: usize, port: f64| {
            Json::Obj(vec![
                ("tag".to_owned(), Json::Str(format!("tag{tag}"))),
                ("port".to_owned(), Json::Num(port)),
            ])
        };
        let mut base = Json::Obj(vec![(
            "inbounds".to_owned(),
            Json::Arr((0..4096).map(|tag| row(tag, 0.0)).collect()),
        )]);
        let over = Json::Obj(vec![(
            "inbounds".to_owned(),
            Json::Arr((2048..6144).map(|tag| row(tag, 1.0)).collect()),
        )]);
        merge(&mut base, &over, "02-extra.json");
        let items = base.get("inbounds").and_then(Json::as_arr).expect("array");
        assert_eq!(
            items.len(),
            6144,
            "replaced tags stay in place, new ones prepend"
        );
        assert_eq!(item_tag(&items[0]), "tag4096");
        assert_eq!(item_tag(&items[2047]), "tag6143");
        assert_eq!(item_tag(&items[2048]), "tag0");
        assert_eq!(item_tag(&items[4095]), "tag2047");
        assert_eq!(item_tag(&items[4096]), "tag2048");
        assert_eq!(
            item_port(&items[4096]),
            1,
            "an existing tag is replaced in place"
        );
        assert_eq!(item_tag(&items[4095]), "tag2047");
        assert_eq!(
            item_port(&items[4095]),
            0,
            "an untouched tag keeps its value"
        );
    }
}

#[cfg(test)]
mod canonical_cost {
    #[inline(never)]
    fn canonical_fast(value: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let mut out = String::with_capacity(value.len() + 2);
            super::write_canonical_string(std::hint::black_box(value), &mut out);
            total = total.wrapping_add(out.len());
        }
        total
    }

    #[inline(never)]
    fn canonical_old(value: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let text = std::hint::black_box(value);
            let mut out = String::with_capacity(text.len() + 2);
            out.push('"');
            for character in text.chars() {
                match character {
                    '"' => out.push_str("\\\""),
                    '\\' => out.push_str("\\\\"),
                    '\u{8}' => out.push_str("\\u0008"),
                    '\u{c}' => out.push_str("\\u000c"),
                    '\n' => out.push_str("\\n"),
                    '\r' => out.push_str("\\r"),
                    '\t' => out.push_str("\\t"),
                    '<' => out.push_str("\\u003c"),
                    '>' => out.push_str("\\u003e"),
                    '&' => out.push_str("\\u0026"),
                    '\u{2028}' => out.push_str("\\u2028"),
                    '\u{2029}' => out.push_str("\\u2029"),
                    character if character <= '\u{1f}' => {
                        out.push_str("\\u00");
                        let byte = character as u8;
                        out.push(super::HEX[(byte >> 4) as usize] as char);
                        out.push(super::HEX[(byte & 0x0f) as usize] as char);
                    }
                    character => out.push(character),
                }
            }
            out.push('"');
            total = total.wrapping_add(out.len());
        }
        total
    }

    #[test]
    fn the_canonical_string_plain_path_costs_the_copy() {
        let plain = "the quick brown fox jumps over the lazy dog ".repeat(16);
        assert_eq!(canonical_fast(&plain, 4), canonical_old(&plain, 4));
        let escaped = "a\"b\\c<d>e&f\n".repeat(16);
        assert_eq!(canonical_fast(&escaped, 4), canonical_old(&escaped, 4));
    }
}

#[cfg(test)]
mod math_order2_cost {
    use std::fmt::Write as _;

    fn old_write(value: &super::Json, out: &mut String) {
        match value {
            super::Json::Null => out.push_str("null"),
            super::Json::Bool(true) => out.push_str("true"),
            super::Json::Bool(false) => out.push_str("false"),
            super::Json::Num(n) => {
                if n.fract() == 0.0 && n.abs() < 9.007_199_254_740_992e15 {
                    let _ = write!(out, "{}", *n as i64);
                } else {
                    let _ = write!(out, "{n}");
                }
            }
            super::Json::Str(s) => super::write_string(s, out),
            super::Json::Arr(items) => {
                out.push('[');
                for (at, item) in items.iter().enumerate() {
                    if at > 0 {
                        out.push(',');
                    }
                    old_write(item, out);
                }
                out.push(']');
            }
            super::Json::Obj(pairs) => {
                out.push('{');
                for (at, (key, item)) in pairs.iter().enumerate() {
                    if at > 0 {
                        out.push(',');
                    }
                    super::write_string(key, out);
                    out.push(':');
                    old_write(item, out);
                }
                out.push('}');
            }
        }
    }

    #[inline(never)]
    fn number_fast(value: &super::Json, rounds: usize) -> usize {
        let mut out = String::with_capacity(256);
        let mut total = 0usize;
        for _ in 0..rounds {
            out.clear();
            super::write(std::hint::black_box(value), &mut out);
            total = total.wrapping_add(out.len());
        }
        total
    }

    #[inline(never)]
    fn number_old(value: &super::Json, rounds: usize) -> usize {
        let mut out = String::with_capacity(256);
        let mut total = 0usize;
        for _ in 0..rounds {
            out.clear();
            old_write(std::hint::black_box(value), &mut out);
            total = total.wrapping_add(out.len());
        }
        total
    }

    #[test]
    fn the_api_integers_cost_the_decimal_write() {
        let value = super::Json::Arr(
            (0..32)
                .map(|index| super::Json::Num((index * 7 - 11) as f64))
                .collect(),
        );
        assert_eq!(number_fast(&value, 4), number_old(&value, 4));
        let mut fast = String::new();
        let mut old = String::new();
        super::write(&value, &mut fast);
        old_write(&value, &mut old);
        assert_eq!(fast, old);
    }
}
