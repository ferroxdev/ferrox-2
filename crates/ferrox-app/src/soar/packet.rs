//! Upstream and downstream packet framing: the packet number is protected and its
//! low 16 bits travel on the wire.

use super::SAMPLE;
use super::TAG;
use super::crypto::{Cipher, decode_pn};

pub(super) fn seal_up(cipher: &Cipher, sid: u16, pn: u64, buf: &mut Vec<u8>) {
    let hdr = [
        sid.to_be_bytes()[0],
        sid.to_be_bytes()[1],
        (pn >> 8) as u8,
        pn as u8,
    ];
    let len = buf.len();
    buf.reserve(4 + TAG);
    buf.resize(len + 4 + TAG, 0);
    buf.copy_within(..len, 4);
    let tag = cipher.seal_in_place(pn, &hdr, &mut buf[4..4 + len]);
    buf[4 + len..].copy_from_slice(&tag[..TAG]);
    let m = cipher.mask(&buf[4..4 + SAMPLE]);
    buf[0] = hdr[0];
    buf[1] = hdr[1];
    buf[2] = hdr[2] ^ m[0];
    buf[3] = hdr[3] ^ m[1];
}

pub(super) fn open_up<'a>(
    cipher: &Cipher,
    packet: &'a mut [u8],
    largest: Option<u64>,
) -> Option<(u64, &'a mut [u8])> {
    if packet.len() < 4 + SAMPLE {
        return None;
    }
    let m = cipher.mask(&packet[4..4 + SAMPLE]);
    let hdr = [packet[0], packet[1], packet[2] ^ m[0], packet[3] ^ m[1]];
    let pn = decode_pn(largest, u16::from_be_bytes([hdr[2], hdr[3]]))?;
    let len = cipher.open_in_place(pn, &hdr, &mut packet[4..])?;
    Some((pn, &mut packet[4..4 + len]))
}

pub(super) fn seal_down(cipher: &Cipher, pn: u64, up_pn: u64, buf: &mut Vec<u8>) {
    let hdr = [(pn >> 8) as u8, pn as u8];
    let ad = down_ad(hdr, up_pn);
    let len = buf.len();
    buf.reserve(2 + TAG);
    buf.resize(len + 2 + TAG, 0);
    buf.copy_within(..len, 2);
    let tag = cipher.seal_in_place(pn, &ad, &mut buf[2..2 + len]);
    buf[2 + len..].copy_from_slice(&tag[..TAG]);
    let m = cipher.mask(&buf[2..2 + SAMPLE]);
    buf[0] = hdr[0] ^ m[0];
    buf[1] = hdr[1] ^ m[1];
}

pub(super) fn open_down<'a>(
    cipher: &Cipher,
    packet: &'a mut [u8],
    up_pn: u64,
    largest: Option<u64>,
) -> Option<(u64, &'a mut [u8])> {
    if packet.len() < 2 + SAMPLE {
        return None;
    }
    let m = cipher.mask(&packet[2..2 + SAMPLE]);
    let hdr = [packet[0] ^ m[0], packet[1] ^ m[1]];
    let pn = decode_pn(largest, u16::from_be_bytes(hdr))?;
    let len = cipher.open_in_place(pn, &down_ad(hdr, up_pn), &mut packet[2..])?;
    Some((pn, &mut packet[2..2 + len]))
}

fn down_ad(trunc: [u8; 2], up_pn: u64) -> [u8; 10] {
    let mut ad = [0u8; 10];
    ad[..2].copy_from_slice(&trunc);
    ad[2..].copy_from_slice(&up_pn.to_be_bytes());
    ad
}
