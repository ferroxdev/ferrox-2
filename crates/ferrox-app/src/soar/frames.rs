//! Frames, and the packet-number range set they acknowledge.

use super::Res;
use super::varint;

pub(super) const PADDING: u8 = 0x00;
pub(super) const PING: u8 = 0x01;
pub(super) const ACK: u8 = 0x02;
pub(super) const RESET: u8 = 0x03;
pub(super) const MAX_STREAM: u8 = 0x04;
pub(super) const CLOSE: u8 = 0x05;
pub(super) const LOST: u8 = 0x06;
pub(super) const OPENED: u8 = 0x07;
pub(super) const STREAM: u8 = 0x08;

const STREAM_FIN: u8 = 0x01;
const STREAM_LEN: u8 = 0x02;
const STREAM_OFF: u8 = 0x04;

pub(super) const MAX_ACK_RANGES: usize = 16;
pub(super) const MAX_LOST: usize = 32;

pub(super) type Ranges = Vec<(u64, u64)>;

pub(super) fn add(rs: &mut Ranges, lo: u64, hi: u64) {
    if lo >= hi {
        return;
    }
    let mut i = 0;
    while i < rs.len() && rs[i].1 < lo {
        i += 1;
    }
    let mut j = i;
    let (mut lo, mut hi) = (lo, hi);
    while j < rs.len() && rs[j].0 <= hi {
        lo = lo.min(rs[j].0);
        hi = hi.max(rs[j].1);
        j += 1;
    }
    if i == j {
        rs.insert(i, (lo, hi));
    } else {
        rs[i] = (lo, hi);
        rs.drain(i + 1..j);
    }
}

pub(super) fn remove(rs: &mut Ranges, lo: u64, hi: u64) {
    if lo >= hi {
        return;
    }
    let mut i = rs.len();
    while i > 0 {
        i -= 1;
        let (rlo, rhi) = rs[i];
        if rhi <= lo || rlo >= hi {
            continue;
        }
        if rlo < lo {
            if rhi > hi {
                rs[i] = (hi, rhi);
                rs.insert(i, (rlo, lo));
            } else {
                rs[i] = (rlo, lo);
            }
        } else if rhi > hi {
            rs[i] = (hi, rhi);
        } else {
            rs.remove(i);
        }
    }
}

pub(super) fn contains(rs: &[(u64, u64)], v: u64) -> bool {
    for &(lo, hi) in rs {
        if v < lo {
            return false;
        }
        if v < hi {
            return true;
        }
    }
    false
}

pub(super) fn covered_from(rs: &[(u64, u64)], v: u64) -> u64 {
    for &(lo, hi) in rs {
        if lo <= v && v < hi {
            return hi;
        }
    }
    v
}

pub(super) fn trim_below(rs: &mut Ranges, v: u64) {
    if v > 0 {
        remove(rs, 0, v);
    }
}

pub(super) enum Frame<'a> {
    Ping,
    Ack(Ranges),
    Reset {
        id: u64,
        code: u64,
    },
    MaxStream {
        id: u64,
        limit: u64,
    },
    Close {
        code: u64,
    },
    Lost(Vec<u64>),
    Opened {
        id: u64,
        code: u64,
    },
    Stream {
        id: u64,
        offset: u64,
        data: &'a [u8],
        fin: bool,
    },
}

pub(super) fn parse(buf: &[u8]) -> Res<Vec<Frame<'_>>> {
    let mut frames = Vec::new();
    let mut pos = 0;
    while pos < buf.len() {
        let typ = buf[pos];
        pos += 1;
        let frame = match typ {
            PADDING => return Ok(frames),
            PING => Frame::Ping,
            ACK => {
                let n = varint::get(buf, &mut pos).ok_or_else(bad)?;
                if n == 0 || n > (MAX_ACK_RANGES * 4) as u64 {
                    return Err(bad());
                }
                let mut ranges = Ranges::new();
                let mut lo = 0;
                for i in 0..n {
                    let hi = if i == 0 {
                        varint::get(buf, &mut pos).ok_or_else(bad)? + 1
                    } else {
                        let gap = varint::get(buf, &mut pos).ok_or_else(bad)?;
                        if gap + 1 >= lo {
                            return Err(bad());
                        }
                        lo - gap - 1
                    };
                    let len = varint::get(buf, &mut pos).ok_or_else(bad)? + 1;
                    if len > hi {
                        return Err(bad());
                    }
                    lo = hi - len;
                    ranges.push((lo, hi));
                }
                ranges.reverse();
                Frame::Ack(ranges)
            }
            RESET => {
                let id = varint::get(buf, &mut pos).ok_or_else(bad)?;
                let code = varint::get(buf, &mut pos).ok_or_else(bad)?;
                Frame::Reset { id, code }
            }
            MAX_STREAM => {
                let id = varint::get(buf, &mut pos).ok_or_else(bad)?;
                let limit = varint::get(buf, &mut pos).ok_or_else(bad)?;
                Frame::MaxStream { id, limit }
            }
            OPENED => {
                let id = varint::get(buf, &mut pos).ok_or_else(bad)?;
                let code = varint::get(buf, &mut pos).ok_or_else(bad)?;
                Frame::Opened { id, code }
            }
            CLOSE => Frame::Close {
                code: varint::get(buf, &mut pos).ok_or_else(bad)?,
            },
            LOST => {
                let n = varint::get(buf, &mut pos).ok_or_else(bad)?;
                if n > (MAX_LOST * 4) as u64 {
                    return Err(bad());
                }
                let mut lost = Vec::new();
                let mut prev = 0;
                for i in 0..n {
                    let mut v = varint::get(buf, &mut pos).ok_or_else(bad)?;
                    if i > 0 {
                        if v + 1 > prev {
                            return Err(bad());
                        }
                        v = prev - v - 1;
                    }
                    lost.push(v);
                    prev = v;
                }
                Frame::Lost(lost)
            }
            _ if typ & 0xF8 == STREAM => {
                let id = varint::get(buf, &mut pos).ok_or_else(bad)?;
                let offset = if typ & STREAM_OFF != 0 {
                    varint::get(buf, &mut pos).ok_or_else(bad)?
                } else {
                    0
                };
                let len = if typ & STREAM_LEN != 0 {
                    varint::get(buf, &mut pos).ok_or_else(bad)?
                } else {
                    (buf.len() - pos) as u64
                };
                let len = usize::try_from(len).map_err(|_| bad())?;
                if pos + len > buf.len() {
                    return Err(bad());
                }
                let data = &buf[pos..pos + len];
                pos += len;
                Frame::Stream {
                    id,
                    offset,
                    data,
                    fin: typ & STREAM_FIN != 0,
                }
            }
            _ => return Err(bad()),
        };
        frames.push(frame);
    }
    Ok(frames)
}

fn bad() -> String {
    "soar: malformed frame".to_owned()
}

pub(super) fn append_ack(b: &mut Vec<u8>, rs: &[(u64, u64)]) {
    let n = rs.len().min(MAX_ACK_RANGES);
    b.push(ACK);
    varint::put(b, n as u64);
    let mut prev_lo = 0;
    for i in 0..n {
        let (lo, hi) = rs[rs.len() - 1 - i];
        if i == 0 {
            varint::put(b, hi - 1);
        } else {
            varint::put(b, prev_lo - hi - 1);
        }
        varint::put(b, hi - lo - 1);
        prev_lo = lo;
    }
}

pub(super) fn ack_len(rs: &[(u64, u64)]) -> usize {
    let n = rs.len().min(MAX_ACK_RANGES);
    let mut len = 1 + varint::len(n as u64);
    let mut prev_lo = 0;
    for i in 0..n {
        let (lo, hi) = rs[rs.len() - 1 - i];
        if i == 0 {
            len += varint::len(hi - 1);
        } else {
            len += varint::len(prev_lo - hi - 1);
        }
        len += varint::len(hi - lo - 1);
        prev_lo = lo;
    }
    len
}

pub(super) fn append_lost(b: &mut Vec<u8>, pns: &[u64]) {
    b.push(LOST);
    varint::put(b, pns.len() as u64);
    for (i, &pn) in pns.iter().enumerate() {
        if i == 0 {
            varint::put(b, pn);
        } else {
            varint::put(b, pns[i - 1] - pn - 1);
        }
    }
}

pub(super) fn stream_header_len(id: u64, off: u64, n: usize) -> usize {
    let mut h = 1 + varint::len(id) + varint::len(n as u64);
    if off > 0 {
        h += varint::len(off);
    }
    h
}

pub(super) fn append_stream(
    b: &mut Vec<u8>,
    id: u64,
    off: u64,
    data: &[u8],
    fin: bool,
    last: bool,
) {
    let mut typ = STREAM;
    if off > 0 {
        typ |= STREAM_OFF;
    }
    if !last {
        typ |= STREAM_LEN;
    }
    if fin {
        typ |= STREAM_FIN;
    }
    b.push(typ);
    varint::put(b, id);
    if off > 0 {
        varint::put(b, off);
    }
    if !last {
        varint::put(b, data.len() as u64);
    }
    b.extend_from_slice(data);
}
