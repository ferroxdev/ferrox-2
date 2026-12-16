//! Upstream and downstream packet framing: the packet number is protected and its
//! low 16 bits travel on the wire.

use super::SAMPLE;
use super::crypto::{Cipher, decode_pn};

pub(super) fn seal_up(cipher: &Cipher, sid: u16, pn: u64, plain: &[u8]) -> Vec<u8> {
    let hdr = [
        sid.to_be_bytes()[0],
        sid.to_be_bytes()[1],
        (pn >> 8) as u8,
        pn as u8,
    ];
    let sealed = cipher.seal(pn, &hdr, plain);
    let m = cipher.mask(&sealed[..SAMPLE]);
    let mut out = Vec::with_capacity(4 + sealed.len());
    out.extend_from_slice(&[hdr[0], hdr[1], hdr[2] ^ m[0], hdr[3] ^ m[1]]);
    out.extend_from_slice(&sealed);
    out
}

pub(super) fn open_up(
    cipher: &Cipher,
    packet: &[u8],
    largest: Option<u64>,
) -> Option<(u64, Vec<u8>)> {
    if packet.len() < 4 + SAMPLE {
        return None;
    }
    let sealed = &packet[4..];
    let m = cipher.mask(&sealed[..SAMPLE]);
    let hdr = [packet[0], packet[1], packet[2] ^ m[0], packet[3] ^ m[1]];
    let pn = decode_pn(largest, u16::from_be_bytes([hdr[2], hdr[3]]))?;
    let plain = cipher.open(pn, &hdr, sealed)?;
    Some((pn, plain))
}

pub(super) fn seal_down(cipher: &Cipher, pn: u64, up_pn: u64, plain: &[u8]) -> Vec<u8> {
    let hdr = [(pn >> 8) as u8, pn as u8];
    let ad = down_ad(hdr, up_pn);
    let sealed = cipher.seal(pn, &ad, plain);
    let m = cipher.mask(&sealed[..SAMPLE]);
    let mut out = Vec::with_capacity(2 + sealed.len());
    out.extend_from_slice(&[hdr[0] ^ m[0], hdr[1] ^ m[1]]);
    out.extend_from_slice(&sealed);
    out
}

pub(super) fn open_down(
    cipher: &Cipher,
    packet: &[u8],
    up_pn: u64,
    largest: Option<u64>,
) -> Option<(u64, Vec<u8>)> {
    if packet.len() < 2 + SAMPLE {
        return None;
    }
    let sealed = &packet[2..];
    let m = cipher.mask(&sealed[..SAMPLE]);
    let hdr = [packet[0] ^ m[0], packet[1] ^ m[1]];
    let pn = decode_pn(largest, u16::from_be_bytes(hdr))?;
    let plain = cipher.open(pn, &down_ad(hdr, up_pn), sealed)?;
    Some((pn, plain))
}

fn down_ad(trunc: [u8; 2], up_pn: u64) -> [u8; 10] {
    let mut ad = [0u8; 10];
    ad[..2].copy_from_slice(&trunc);
    ad[2..].copy_from_slice(&up_pn.to_be_bytes());
    ad
}
