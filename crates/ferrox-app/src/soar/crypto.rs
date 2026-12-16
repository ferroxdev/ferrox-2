//! Soar packet protection: X25519, HKDF-SHA256, truncated ChaCha20-Poly1305,
//! QUIC-style packet numbers and header protection.

use hkdf::Hkdf;
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};

use super::{HELLO_REPLY, PUB, Res, SAMPLE, SIG, TAG};
use crate::soar::wrong;

pub(super) struct Cipher {
    key: [u8; 32],
    iv: [u8; 12],
    hp: [u8; 32],
}

pub(super) struct Keys {
    pub(super) up: Cipher,
    pub(super) down: Cipher,
}

impl Cipher {
    #[cfg(test)]
    pub(super) fn from_parts(key: [u8; 32], iv: [u8; 12], hp: [u8; 32]) -> Self {
        Cipher { key, iv, hp }
    }

    pub(super) fn nonce(&self, pn: u64) -> [u8; 12] {
        let mut nonce = self.iv;
        let xor = pn.to_be_bytes();
        for (slot, byte) in nonce[4..].iter_mut().zip(xor) {
            *slot ^= byte;
        }
        nonce
    }

    pub(super) fn mask(&self, sample: &[u8]) -> [u8; 2] {
        let mut out = [0u8; 2];
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&sample[..SAMPLE]);
        ferrox_core::record::fill_exact(&self.hp, &nonce, 0, &mut out);
        out
    }

    pub(super) fn seal(&self, pn: u64, ad: &[u8], plain: &[u8]) -> Vec<u8> {
        let nonce = self.nonce(pn);
        let mut sealed = plain.to_vec();
        let tag =
            ferrox_core::aead::chacha20_poly1305_seal_in_place(&self.key, &nonce, ad, &mut sealed);
        sealed.extend_from_slice(&tag[..TAG]);
        sealed
    }

    pub(super) fn open(&self, pn: u64, ad: &[u8], sealed: &[u8]) -> Option<Vec<u8>> {
        if sealed.len() < TAG {
            return None;
        }
        let split = sealed.len() - TAG;
        let (ciphertext, wire_tag) = sealed.split_at(split);
        let nonce = self.nonce(pn);
        let tag = ferrox_core::aead::chacha20_poly1305_tag(&self.key, &nonce, ad, ciphertext);
        let mut diff = 0u8;
        for (a, b) in tag[..TAG].iter().zip(wire_tag) {
            diff |= a ^ b;
        }
        if diff != 0 {
            return None;
        }
        let mut plain = ciphertext.to_vec();
        ferrox_core::record::fill_exact(&self.key, &nonce, 1, &mut plain);
        Some(plain)
    }
}

pub(super) fn public(secret: &StaticSecret) -> PublicKey {
    PublicKey::from(secret)
}

pub(super) fn diffie(secret: &StaticSecret, peer: &PublicKey) -> [u8; 32] {
    secret.diffie_hellman(peer).to_bytes()
}

pub(super) const SIG_CONTEXT: &[u8] = b"soar v1 hello";
pub(super) const UNKNOWN_CONTEXT: &[u8] = b"soar v1 unknown session";

pub(super) fn transcript(client: &[u8], server: &[u8], sid: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(SIG_CONTEXT.len() + 66);
    out.extend_from_slice(SIG_CONTEXT);
    out.extend_from_slice(&client[..32]);
    out.extend_from_slice(&server[..32]);
    out.extend_from_slice(&sid.to_be_bytes());
    out
}

pub(super) fn unknown_session_msg(question: &[u8]) -> Vec<u8> {
    let mut message = UNKNOWN_CONTEXT.to_vec();
    message.extend(question.iter().map(|&c| {
        if c.is_ascii_uppercase() {
            c + (b'a' - b'A')
        } else {
            c
        }
    }));
    message
}

pub(super) fn server_hello(
    seed: &[u8; 32],
    client_eph: &[u8; 32],
    sid: u16,
) -> Res<(Vec<u8>, Keys)> {
    let secret = StaticSecret::from(crate::psiphon_ssh::random::<32>());
    let server_eph = public(&secret);
    let peer = PublicKey::from(*client_eph);
    let ee = diffie(&secret, &peer);
    if ee.iter().all(|&byte| byte == 0) {
        return Err(wrong("soar: low-order client key"));
    }
    let tr = transcript(client_eph, server_eph.as_bytes(), sid);
    let keys = derive(&ee, &tr).ok_or_else(|| wrong("soar: key schedule"))?;
    let signature = sign(seed, &tr)?;
    let mut reply = Vec::with_capacity(HELLO_REPLY);
    reply.extend_from_slice(server_eph.as_bytes());
    reply.extend_from_slice(&sid.to_be_bytes());
    reply.extend_from_slice(&signature);
    Ok((reply, keys))
}

pub(super) fn client_finish(
    server_public: &[u8; 32],
    secret: &StaticSecret,
    reply: &[u8],
) -> Res<(u16, Keys)> {
    if reply.len() < HELLO_REPLY {
        return Err(wrong("soar: short hello reply"));
    }
    let mut server_eph = [0u8; PUB];
    server_eph.copy_from_slice(&reply[..PUB]);
    let sid = u16::from_be_bytes([reply[32], reply[33]]);
    let tr = transcript(public(secret).as_bytes(), &server_eph, sid);
    if !verify(server_public, &tr, &reply[PUB + 2..HELLO_REPLY]) {
        return Err(wrong("soar: server signature verification failed"));
    }
    let ee = diffie(secret, &PublicKey::from(server_eph));
    if ee.iter().all(|&byte| byte == 0) {
        return Err(wrong("soar: low-order server key"));
    }
    let keys = derive(&ee, &tr).ok_or_else(|| wrong("soar: key schedule"))?;
    Ok((sid, keys))
}

pub(super) fn derive(ee: &[u8; 32], transcript: &[u8]) -> Option<Keys> {
    let hk = Hkdf::<Sha256>::new(Some(transcript), ee);
    let mut material = [0u8; 32 + 12 + 32];
    let mut keys = Keys {
        up: Cipher {
            key: [0; 32],
            iv: [0; 12],
            hp: [0; 32],
        },
        down: Cipher {
            key: [0; 32],
            iv: [0; 12],
            hp: [0; 32],
        },
    };
    for (cipher, dir) in [(&mut keys.up, "up"), (&mut keys.down, "down")] {
        for (label, slot) in [("key", 0usize), ("iv", 1), ("hp", 2)] {
            let info = format!("soar v1 {dir} {label}");
            hk.expand(info.as_bytes(), &mut material).ok()?;
            match slot {
                0 => cipher.key.copy_from_slice(&material[..32]),
                1 => cipher.iv.copy_from_slice(&material[..12]),
                _ => cipher.hp.copy_from_slice(&material[..32]),
            }
        }
    }
    Some(keys)
}

pub(super) fn sign(seed: &[u8; 32], message: &[u8]) -> Res<[u8; SIG]> {
    let pair = ring::signature::Ed25519KeyPair::from_seed_unchecked(seed)
        .map_err(|_| wrong("soar: bad signing key"))?;
    let signature = pair.sign(message);
    let mut out = [0u8; SIG];
    out.copy_from_slice(signature.as_ref());
    Ok(out)
}

pub(super) fn verify(public: &[u8; 32], message: &[u8], signature: &[u8]) -> bool {
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, public)
        .verify(message, signature)
        .is_ok()
}

pub(super) fn decode_pn(largest: Option<u64>, truncated: u16) -> Option<u64> {
    let expected = match largest {
        Some(largest) => largest.checked_add(1)?,
        None => 0,
    };
    let candidate = (expected & !0xFFFF) | u64::from(truncated);
    if expected >= 0x8000 && candidate <= expected - 0x8000 && candidate < (1 << 62) - 0x10000 {
        return Some(candidate + 0x10000);
    }
    if candidate > expected + 0x8000 && candidate >= 0x10000 {
        return Some(candidate - 0x10000);
    }
    Some(candidate)
}

#[cfg(test)]
mod tests {
    use ring::signature::KeyPair as _;
    use x25519_dalek::StaticSecret;

    use super::*;

    #[test]
    fn low_order_ephemeral_keys_are_refused() {
        let seed = [7u8; 32];
        let signer = ring::signature::Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
        let mut server_public = [0u8; 32];
        server_public.copy_from_slice(signer.public_key().as_ref());
        assert!(server_hello(&seed, &[0u8; 32], 7).is_err());

        let secret = StaticSecret::from([3u8; 32]);
        let transcript = transcript(public(&secret).as_bytes(), &[0u8; 32], 7);
        let signature = sign(&seed, &transcript).unwrap();
        let mut reply = vec![0u8; PUB];
        reply.extend_from_slice(&7u16.to_be_bytes());
        reply.extend_from_slice(&signature);
        assert!(client_finish(&server_public, &secret, &reply).is_err());
    }
}
