//! QUIC variable-length integers (RFC 9000 §16).

pub(super) const MAX: u64 = (1 << 62) - 1;

pub(super) fn len(value: u64) -> usize {
    if value < 1 << 6 {
        1
    } else if value < 1 << 14 {
        2
    } else if value < 1 << 30 {
        4
    } else {
        8
    }
}

pub(super) fn put(out: &mut Vec<u8>, value: u64) {
    match len(value) {
        1 => out.push(value as u8),
        2 => {
            out.push(0x40 | (value >> 8) as u8);
            out.push(value as u8);
        }
        4 => {
            out.push(0x80 | (value >> 24) as u8);
            out.push((value >> 16) as u8);
            out.push((value >> 8) as u8);
            out.push(value as u8);
        }
        _ => {
            out.push(0xC0 | (value >> 56) as u8);
            for shift in (0..7).rev() {
                out.push((value >> (shift * 8)) as u8);
            }
        }
    }
}

pub(super) fn get(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let first = *buf.get(*pos)?;
    let width = 1usize << (first >> 6);
    if *pos + width > buf.len() {
        return None;
    }
    let mut value = u64::from(first & 0x3F);
    for index in 1..width {
        value = (value << 8) | u64::from(buf[*pos + index]);
    }
    *pos += width;
    Some(value)
}
