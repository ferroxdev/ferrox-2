//! SSH wire primitives: length-prefixed fields, mpints, DER for RSA host keys, and the
//! one environment expansion the reference applies to a key path.

use std::io;

pub(super) fn put_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_be_bytes());
}

pub(super) fn put_str(out: &mut Vec<u8>, value: &[u8]) {
    put_u32(out, u32::try_from(value.len()).unwrap_or(0));
    out.extend_from_slice(value);
}

pub(super) fn take_u32(bytes: &[u8], at: &mut usize) -> io::Result<u32> {
    let end = at
        .checked_add(4)
        .ok_or_else(|| truncated("u32 length overflow"))?;
    let value = u32::from_be_bytes(
        bytes
            .get(*at..end)
            .ok_or_else(|| truncated("u32 past the end"))?
            .try_into()
            .map_err(|_| truncated("u32 width"))?,
    );
    *at = end;
    Ok(value)
}

pub(super) fn take_str<'a>(bytes: &'a [u8], at: &mut usize) -> io::Result<&'a [u8]> {
    let length = usize::try_from(take_u32(bytes, at)?).map_err(|_| truncated("string length"))?;
    let end = at
        .checked_add(length)
        .ok_or_else(|| truncated("string length overflow"))?;
    let value = bytes
        .get(*at..end)
        .ok_or_else(|| truncated("string past the end"))?;
    *at = end;
    Ok(value)
}

pub(super) fn take_bool(bytes: &[u8], at: &mut usize) -> io::Result<bool> {
    let byte = *bytes
        .get(*at)
        .ok_or_else(|| truncated("bool past the end"))?;
    *at += 1;
    Ok(byte != 0)
}

/// An SSH `mpint` from unsigned big-endian bytes: leading zeros trimmed, a zero byte prefixed
/// when the high bit is set so the value stays positive.
pub(super) fn mpint(value: &[u8]) -> Vec<u8> {
    let first = value
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(value.len());
    let value = &value[first..];
    if value.first().is_some_and(|byte| byte & 0x80 != 0) {
        let mut out = Vec::with_capacity(value.len() + 1);
        out.push(0);
        out.extend_from_slice(value);
        out
    } else {
        value.to_vec()
    }
}

/// The unsigned bytes behind an `mpint` field: the sign byte dropped, leading zeros gone.
pub(super) fn unsigned(value: &[u8]) -> &[u8] {
    let value = value.strip_prefix(b"\0").unwrap_or(value);
    let first = value
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(value.len());
    &value[first..]
}

pub(super) fn rsa_der(n: &[u8], e: &[u8]) -> Vec<u8> {
    let n = unsigned(n);
    let e = unsigned(e);
    let mut body = Vec::with_capacity(n.len() + e.len() + 8);
    der_integer(&mut body, n);
    der_integer(&mut body, e);
    let mut out = Vec::with_capacity(body.len() + 4);
    out.push(0x30);
    der_length(&mut out, body.len());
    out.extend_from_slice(&body);
    out
}

fn der_integer(out: &mut Vec<u8>, value: &[u8]) {
    let value = if value.first().is_some_and(|byte| byte & 0x80 != 0) {
        let mut signed = Vec::with_capacity(value.len() + 1);
        signed.push(0);
        signed.extend_from_slice(value);
        signed
    } else {
        value.to_vec()
    };
    out.push(0x02);
    der_length(out, value.len());
    out.extend_from_slice(&value);
}

fn der_length(out: &mut Vec<u8>, length: usize) {
    if length < 128 {
        out.push(u8::try_from(length).unwrap_or(0));
        return;
    }
    let bytes = length.to_be_bytes();
    let first = bytes
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(bytes.len() - 1);
    out.push(0x80 | u8::try_from(bytes.len() - first).unwrap_or(0));
    out.extend_from_slice(&bytes[first..]);
}

/// Go's `os.ExpandEnv`: `$name`, `${name}` and the shell special variables become the
/// environment value, an unset one becomes empty, and malformed syntax is eaten as Go eats it.
pub(super) fn expand_env(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut start = 0;
    let mut at = 0;
    while let Some(hit) = ferrox_core::foxy::octet_in(bytes, at, b'$') {
        if hit + 1 >= bytes.len() {
            break;
        }
        out.extend_from_slice(&bytes[start..hit]);
        let (name, width) = shell_name(&bytes[hit + 1..]);
        if name.is_empty() {
            if width == 0 {
                out.push(b'$');
            }
        } else {
            let name = std::str::from_utf8(name).unwrap_or("");
            out.extend_from_slice(std::env::var(name).unwrap_or_default().as_bytes());
        }
        start = hit + width + 1;
        at = start;
    }
    out.extend_from_slice(&bytes[start..]);
    match String::from_utf8(out) {
        Ok(text) => text,
        Err(error) => String::from_utf8_lossy(error.as_bytes()).into_owned(),
    }
}

fn shell_name(rest: &[u8]) -> (&[u8], usize) {
    match rest[0] {
        b'{' => {
            if rest.len() > 2 && is_shell_special(rest[1]) && rest[2] == b'}' {
                return (&rest[1..2], 3);
            }
            for (index, byte) in rest.iter().enumerate().skip(1) {
                if *byte == b'}' {
                    return if index == 1 {
                        (&[], 2)
                    } else {
                        (&rest[1..index], index + 1)
                    };
                }
            }
            (&[], 1)
        }
        byte if is_shell_special(byte) => (&rest[..1], 1),
        _ => {
            let length = rest
                .iter()
                .position(|byte| !(byte.is_ascii_alphanumeric() || *byte == b'_'))
                .unwrap_or(rest.len());
            (&rest[..length], length)
        }
    }
}

const fn is_shell_special(byte: u8) -> bool {
    matches!(
        byte,
        b'*' | b'#' | b'$' | b'@' | b'!' | b'?' | b'-' | b'0'..=b'9'
    )
}

pub(super) fn truncated(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod expand_env_cost {
    fn old_expand_env(text: &str) -> String {
        let bytes = text.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut start = 0;
        let mut at = 0;
        while at < bytes.len() {
            if bytes[at] == b'$' && at + 1 < bytes.len() {
                out.extend_from_slice(&bytes[start..at]);
                let (name, width) = super::shell_name(&bytes[at + 1..]);
                if name.is_empty() {
                    if width == 0 {
                        out.push(b'$');
                    }
                } else {
                    let name = std::str::from_utf8(name).unwrap_or("");
                    out.extend_from_slice(std::env::var(name).unwrap_or_default().as_bytes());
                }
                at += width;
                start = at + 1;
            }
            at += 1;
        }
        out.extend_from_slice(&bytes[start..]);
        String::from_utf8_lossy(&out).into_owned()
    }

    fn before_expand_env(text: &str) -> String {
        let bytes = text.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut start = 0;
        let mut at = 0;
        while at < bytes.len() {
            if bytes[at] == b'$' && at + 1 < bytes.len() {
                out.extend_from_slice(&bytes[start..at]);
                let (name, width) = super::shell_name(&bytes[at + 1..]);
                if name.is_empty() {
                    if width == 0 {
                        out.push(b'$');
                    }
                } else {
                    let name = std::str::from_utf8(name).unwrap_or("");
                    out.extend_from_slice(std::env::var(name).unwrap_or_default().as_bytes());
                }
                at += width;
                start = at + 1;
            }
            at += 1;
        }
        out.extend_from_slice(&bytes[start..]);
        match String::from_utf8(out) {
            Ok(text) => text,
            Err(error) => String::from_utf8_lossy(error.as_bytes()).into_owned(),
        }
    }

    #[inline(never)]
    fn expand_fast(text: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(super::expand_env(std::hint::black_box(text)).len());
        }
        total
    }

    #[inline(never)]
    fn expand_before(text: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(before_expand_env(std::hint::black_box(text)).len());
        }
        total
    }

    #[inline(never)]
    fn expand_old(text: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(old_expand_env(std::hint::black_box(text)).len());
        }
        total
    }

    #[test]
    fn the_remote_path_expand_costs_one_buffer() {
        let plain = "plain-path-no-variable-here-ключ".repeat(8);
        let fast = expand_fast(&plain, 4);
        assert_eq!(fast, expand_old(&plain, 4));
        assert_eq!(fast, expand_before(&plain, 4));
        let escaped = "/srv/$FERROX_SSH_TEST_UNSET/home/$FERROX_SSH_TEST_UNSET".repeat(4);
        assert_eq!(super::expand_env(&escaped), old_expand_env(&escaped));
        assert_eq!(super::expand_env(&escaped), before_expand_env(&escaped));
        for value in [
            "",
            "$",
            "$-",
            "${",
            "a$$b",
            "$FERROX_SSH_TEST_UNSET-x",
            "ключ$FERROX_SSH_TEST_UNSET",
            "$",
            "x$",
            "$A",
            "${A}",
            "${}",
            "a$%b",
            "$0$1",
            "$$$",
            "a$FERROX_SSH_TEST_UNSET$b",
        ] {
            assert_eq!(super::expand_env(value), old_expand_env(value), "{value:?}");
        }
        let (expanded, counts) = ferrox_core::alloc_count::measure(|| super::expand_env(&plain));
        assert_eq!(expanded, plain);
        assert_eq!(
            counts.allocs, 1,
            "one buffer moves into the string: {counts:?}"
        );
        assert_eq!(
            expanded.capacity(),
            plain.len(),
            "the input-sized buffer is kept"
        );
        let (_, old_counts) = ferrox_core::alloc_count::measure(|| old_expand_env(&plain));
        assert_eq!(
            old_counts.allocs, 2,
            "the old lossy copy allocated twice: {old_counts:?}"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_mpint_drops_zeros_and_protects_the_sign_bit() {
        assert_eq!(mpint(&[]), Vec::<u8>::new());
        assert_eq!(mpint(&[0, 0, 1]), vec![1]);
        assert_eq!(mpint(&[0x7f]), vec![0x7f]);
        assert_eq!(mpint(&[0x80]), vec![0, 0x80]);
        assert_eq!(mpint(&[0, 0x80]), vec![0, 0x80]);
        assert_eq!(unsigned(&[0, 0x80]), &[0x80]);
        assert_eq!(unsigned(&[0, 0, 1]), &[1]);
    }

    #[test]
    fn an_rsa_key_becomes_a_der_sequence() {
        assert_eq!(rsa_der(&[1, 2], &[3]), vec![0x30, 7, 2, 2, 1, 2, 2, 1, 3]);
        assert_eq!(
            rsa_der(&[0x80], &[0x80]),
            vec![0x30, 8, 2, 2, 0, 0x80, 2, 2, 0, 0x80]
        );
    }

    #[test]
    fn only_a_dollar_opens_an_environment_reference() {
        assert_eq!(expand_env("plain"), "plain");
        assert_eq!(expand_env("a$$b"), "ab");
        assert_eq!(expand_env("a$"), "a$");
        assert_eq!(expand_env("$-"), "");
        assert_eq!(expand_env("${}"), "");
        assert_eq!(expand_env("${"), "");
        assert_eq!(expand_env("ключ$FERROX_SSH_TEST_UNSET"), "ключ");
        assert_eq!(expand_env("${FERROX_SSH_TEST_UNSET}x"), "x");
        assert_eq!(expand_env("$FERROX_SSH_TEST_UNSET-tail"), "-tail");
    }
}
