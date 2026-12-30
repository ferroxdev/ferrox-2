use crate::aead::{chacha20_poly1305_decrypt_in_place, chacha20_poly1305_seal_in_place};

pub const TAG_LEN: usize = 16;
pub const NONCE_LEN: usize = 12;
pub const XNONCE_LEN: usize = 24;
pub const LENGTH_LEN: usize = 2;
pub const MAX_CHUNK: usize = 0xFFFF;
pub const BLOCK_LEN: usize = 16;
pub const TIMESTAMP_SKEW: u64 = 30;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Aes128Gcm,
    Aes256Gcm,
    Chacha20Poly1305,
}

impl Method {
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        let name = name.trim();
        if name.eq_ignore_ascii_case("2022-blake3-aes-128-gcm") {
            Some(Self::Aes128Gcm)
        } else if name.eq_ignore_ascii_case("2022-blake3-aes-256-gcm") {
            Some(Self::Aes256Gcm)
        } else if name.eq_ignore_ascii_case("2022-blake3-chacha20-poly1305") {
            Some(Self::Chacha20Poly1305)
        } else {
            None
        }
    }
    #[must_use]
    pub const fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm | Self::Chacha20Poly1305 => 32,
        }
    }
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Aes128Gcm => "2022-blake3-aes-128-gcm",
            Self::Aes256Gcm => "2022-blake3-aes-256-gcm",
            Self::Chacha20Poly1305 => "2022-blake3-chacha20-poly1305",
        }
    }
    #[must_use]
    pub const fn is_chacha(self) -> bool {
        matches!(self, Self::Chacha20Poly1305)
    }
}

impl std::fmt::Display for Method {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

#[must_use]
pub fn parse_psk(password: &str, key_len: usize) -> Option<Vec<u8>> {
    let clean = password.trim();
    let raw = clean.as_bytes();
    if raw.len() == key_len {
        return Some(raw.to_vec());
    }
    if let Some(decoded) = crate::b64::decode(raw)
        && decoded.len() == key_len
    {
        return Some(decoded);
    }
    None
}

#[must_use]
pub fn parse_psk_list(password: &str, key_len: usize) -> Option<Vec<Vec<u8>>> {
    let parts: Vec<Vec<u8>> = password
        .split(':')
        .map(|p| parse_psk(p, key_len))
        .collect::<Option<Vec<_>>>()?;
    if parts.is_empty() {
        return None;
    }
    Some(parts)
}

fn derive32(context: &str, psk: &[u8], salt: &[u8]) -> Option<[u8; 32]> {
    if psk.len() + salt.len() > 64 {
        return None;
    }
    let mut material = [0u8; 64];
    material[..psk.len()].copy_from_slice(psk);
    material[psk.len()..psk.len() + salt.len()].copy_from_slice(salt);
    Some(blake3::derive_key(
        context,
        &material[..psk.len() + salt.len()],
    ))
}

/// The whole 32-byte session subkey on the stack: a caller slices it to the method's key length before `Cipher::from_subkey`, so the derivation costs no heap buffer.
#[must_use]
pub fn session_subkey(psk: &[u8], salt: &[u8]) -> Option<[u8; 32]> {
    derive32("shadowsocks 2022 session subkey", psk, salt)
}

#[must_use]
pub fn user_hash(psk: &[u8]) -> [u8; BLOCK_LEN] {
    let digest = blake3::hash(psk);
    let mut out = [0u8; BLOCK_LEN];
    out.copy_from_slice(&digest.as_bytes()[..BLOCK_LEN]);
    out
}

/// One block key schedule, built once and reused: a relay loop blocks many datagrams under the
/// same relay and destination keys, and `block_encrypt`/`block_decrypt` rebuilt the schedule on
/// every call — three schedules per forwarded datagram. The one-shot helpers keep their direct
/// form (routing them through this type measured +98 Ir per seal in the ops artefact); this type
/// is the form a caller that blocks repeatedly holds onto.
pub struct BlockCipher {
    engine: BlockEngine,
}

enum BlockEngine {
    Aes128(aes::Aes128),
    Aes256(aes::Aes256),
}

impl std::fmt::Debug for BlockCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BlockCipher")
            .field("engine", &"<redacted schedule>")
            .finish()
    }
}

impl BlockCipher {
    #[must_use]
    pub fn new(key: &[u8]) -> Option<Self> {
        use aes::cipher::KeyInit;
        let engine = match key.len() {
            16 => BlockEngine::Aes128(aes::Aes128::new_from_slice(key).ok()?),
            32 => BlockEngine::Aes256(aes::Aes256::new_from_slice(key).ok()?),
            _ => return None,
        };
        Some(Self { engine })
    }

    #[must_use]
    pub fn encrypt(&self, block: &[u8; BLOCK_LEN]) -> [u8; BLOCK_LEN] {
        use aes::cipher::BlockCipherEncrypt;
        let mut out = (*block).into();
        match &self.engine {
            BlockEngine::Aes128(cipher) => cipher.encrypt_block(&mut out),
            BlockEngine::Aes256(cipher) => cipher.encrypt_block(&mut out),
        }
        out.into()
    }

    #[must_use]
    pub fn decrypt(&self, block: &[u8; BLOCK_LEN]) -> [u8; BLOCK_LEN] {
        use aes::cipher::BlockCipherDecrypt;
        let mut out = (*block).into();
        match &self.engine {
            BlockEngine::Aes128(cipher) => cipher.decrypt_block(&mut out),
            BlockEngine::Aes256(cipher) => cipher.decrypt_block(&mut out),
        }
        out.into()
    }
}

#[must_use]
pub fn block_encrypt(key: &[u8], block: &[u8; BLOCK_LEN]) -> Option<[u8; BLOCK_LEN]> {
    use aes::cipher::{BlockCipherEncrypt, KeyInit};
    let mut out = (*block).into();
    match key.len() {
        16 => aes::Aes128::new_from_slice(key)
            .ok()?
            .encrypt_block(&mut out),
        32 => aes::Aes256::new_from_slice(key)
            .ok()?
            .encrypt_block(&mut out),
        _ => return None,
    }
    Some(out.into())
}

#[must_use]
pub fn block_decrypt(key: &[u8], block: &[u8; BLOCK_LEN]) -> Option<[u8; BLOCK_LEN]> {
    use aes::cipher::{BlockCipherDecrypt, KeyInit};
    let mut out = (*block).into();
    match key.len() {
        16 => aes::Aes128::new_from_slice(key)
            .ok()?
            .decrypt_block(&mut out),
        32 => aes::Aes256::new_from_slice(key)
            .ok()?
            .decrypt_block(&mut out),
        _ => return None,
    }
    Some(out.into())
}

#[must_use]
pub fn encrypt_eih(
    method: Method,
    identity_psk: &[u8],
    salt: &[u8],
    user_psk: &[u8],
) -> Option<[u8; BLOCK_LEN]> {
    if method.is_chacha() {
        return None;
    }
    let full = derive32("shadowsocks 2022 identity subkey", identity_psk, salt)?;
    block_encrypt(&full[..method.key_len()], &user_hash(user_psk))
}

#[must_use]
pub fn decrypt_eih(
    method: Method,
    identity_psk: &[u8],
    salt: &[u8],
    eih: &[u8; BLOCK_LEN],
) -> Option<[u8; BLOCK_LEN]> {
    if method.is_chacha() {
        return None;
    }
    let full = derive32("shadowsocks 2022 identity subkey", identity_psk, salt)?;
    block_decrypt(&full[..method.key_len()], eih)
}

#[must_use]
pub fn encrypt_udp_eih(
    master: &[u8],
    raw: &[u8; BLOCK_LEN],
    hash: &[u8; BLOCK_LEN],
) -> Option<[u8; BLOCK_LEN]> {
    // The whole block is one 128-bit register: one exclusive-or weighs all sixteen octets.
    let plain = (u128::from_le_bytes(*hash) ^ u128::from_le_bytes(*raw)).to_le_bytes();
    block_encrypt(master, &plain)
}

/// `encrypt_udp_eih` under a schedule the caller already built.
#[must_use]
pub fn encrypt_udp_eih_with(
    cipher: &BlockCipher,
    raw: &[u8; BLOCK_LEN],
    hash: &[u8; BLOCK_LEN],
) -> Option<[u8; BLOCK_LEN]> {
    // The whole block is one 128-bit register: one exclusive-or weighs all sixteen octets.
    let plain = (u128::from_le_bytes(*hash) ^ u128::from_le_bytes(*raw)).to_le_bytes();
    Some(cipher.encrypt(&plain))
}

#[must_use]
pub fn decrypt_udp_eih(
    master: &[u8],
    raw: &[u8; BLOCK_LEN],
    eih: &[u8; BLOCK_LEN],
) -> Option<[u8; BLOCK_LEN]> {
    let plain = block_decrypt(master, eih)?;
    Some((u128::from_le_bytes(plain) ^ u128::from_le_bytes(*raw)).to_le_bytes())
}

/// `decrypt_udp_eih` under a schedule the caller already built.
#[must_use]
pub fn decrypt_udp_eih_with(
    cipher: &BlockCipher,
    raw: &[u8; BLOCK_LEN],
    eih: &[u8; BLOCK_LEN],
) -> Option<[u8; BLOCK_LEN]> {
    let plain = cipher.decrypt(eih);
    Some((u128::from_le_bytes(plain) ^ u128::from_le_bytes(*raw)).to_le_bytes())
}

pub struct Cipher {
    method: Method,
    key: [u8; 32],
    counter: u64,
    aead: Aead,
}

enum Aead {
    Aes128(crate::aesgcm::Aes128Gcm),
    Aes256(crate::aesgcm::Aes256Gcm),
    ChaCha,
}

impl std::fmt::Debug for Aead {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Aes128(_) => "2022-blake3-aes-128-gcm",
            Self::Aes256(_) => "2022-blake3-aes-256-gcm",
            Self::ChaCha => "2022-blake3-chacha20-poly1305",
        })
    }
}

impl std::fmt::Debug for Cipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Cipher")
            .field("method", &self.method)
            .field("key", &"<redacted>")
            .field("counter", &self.counter)
            .field("aead", &self.aead)
            .finish()
    }
}

impl Cipher {
    #[must_use]
    pub fn from_psk(method: Method, psk: &[u8], salt: &[u8]) -> Option<Self> {
        if psk.len() != method.key_len() || salt.len() != method.key_len() {
            return None;
        }
        let full = derive32("shadowsocks 2022 session subkey", psk, salt)?;
        Self::from_subkey(method, &full[..method.key_len()])
    }
    #[must_use]
    pub fn from_subkey(method: Method, subkey: &[u8]) -> Option<Self> {
        if subkey.len() != method.key_len() {
            return None;
        }
        let mut key = [0u8; 32];
        key[..subkey.len()].copy_from_slice(subkey);
        let aead = match method {
            Method::Aes128Gcm => {
                Aead::Aes128(crate::aesgcm::Aes128Gcm::new(key[..16].try_into().ok()?))
            }
            Method::Aes256Gcm => {
                Aead::Aes256(crate::aesgcm::Aes256Gcm::new(key[..32].try_into().ok()?))
            }
            Method::Chacha20Poly1305 => Aead::ChaCha,
        };
        Some(Self {
            method,
            key,
            counter: 0,
            aead,
        })
    }
    #[must_use]
    pub const fn method(&self) -> Method {
        self.method
    }
    #[must_use]
    pub const fn counter(&self) -> u64 {
        self.counter
    }
    fn nonce(&self) -> [u8; NONCE_LEN] {
        let mut nonce = [0u8; NONCE_LEN];
        nonce[..8].copy_from_slice(&self.counter.to_le_bytes());
        nonce
    }
    pub fn seal_into(&mut self, plaintext: &[u8], out: &mut Vec<u8>) -> Option<()> {
        if self.counter == u64::MAX {
            return None;
        }
        let at = out.len();
        out.extend_from_slice(plaintext);
        self.seal_tail_in_place(out, at)
    }
    pub fn seal_tail_in_place(&mut self, out: &mut Vec<u8>, at: usize) -> Option<()> {
        if self.counter == u64::MAX {
            return None;
        }
        let tag = self.seal_piece_in_place(&mut out[at..])?;
        out.extend_from_slice(&tag);
        Some(())
    }
    /// Seal one piece where it lies and hand back its tag, so a caller with
    /// no room for the tag (a full read buffer) can carry it beside the piece
    /// instead of staging the piece through a second buffer.
    pub fn seal_piece_in_place(&mut self, body: &mut [u8]) -> Option<[u8; TAG_LEN]> {
        if self.counter == u64::MAX {
            return None;
        }
        let nonce = self.nonce();
        let tag = match &self.aead {
            Aead::Aes128(c) => c.seal_in_place(&nonce, b"", body),
            Aead::Aes256(c) => c.seal_in_place(&nonce, b"", body),
            Aead::ChaCha => chacha20_poly1305_seal_in_place(&self.key, &nonce, b"", body),
        };
        self.advance()?;
        Some(tag)
    }
    pub fn open_in_place(&mut self, chunk: &mut [u8]) -> Option<usize> {
        if chunk.len() < TAG_LEN || self.counter == u64::MAX {
            return None;
        }
        let nonce = self.nonce();
        let split = chunk.len() - TAG_LEN;
        let (body, tag) = chunk.split_at_mut(split);
        let tag: &[u8; TAG_LEN] = (&*tag).try_into().ok()?;
        let opened: Option<()> = match &mut self.aead {
            Aead::Aes128(c) => c.open_in_place(&nonce, b"", body, tag).map(|_| ()),
            Aead::Aes256(c) => c.open_in_place(&nonce, b"", body, tag).map(|_| ()),
            Aead::ChaCha => {
                chacha20_poly1305_decrypt_in_place(&self.key, &nonce, b"", body, tag).map(|_| ())
            }
        };
        opened?;
        self.advance()?;
        Some(split)
    }
    fn advance(&mut self) -> Option<()> {
        self.counter = self.counter.checked_add(1)?;
        Some(())
    }
    pub fn seal_with_nonce(
        &self,
        nonce: &[u8; NONCE_LEN],
        plaintext: &[u8],
        out: &mut Vec<u8>,
    ) -> Option<()> {
        let at = out.len();
        out.extend_from_slice(plaintext);
        let tag = self.seal_piece_with_nonce(nonce, &mut out[at..]);
        out.extend_from_slice(&tag);
        Some(())
    }
    pub fn seal_tail_with_nonce(
        &self,
        nonce: &[u8; NONCE_LEN],
        out: &mut Vec<u8>,
        at: usize,
    ) -> Option<()> {
        let tag = self.seal_piece_with_nonce(nonce, out.get_mut(at..)?);
        out.extend_from_slice(&tag);
        Some(())
    }
    /// Seal one piece at an explicit nonce and hand back its tag, so a caller whose payload
    /// already sits in its own buffer can carry the tag after it without staging a copy.
    pub fn seal_piece_with_nonce(&self, nonce: &[u8; NONCE_LEN], body: &mut [u8]) -> [u8; TAG_LEN] {
        match &self.aead {
            Aead::Aes128(c) => c.seal_in_place(nonce, b"", body),
            Aead::Aes256(c) => c.seal_in_place(nonce, b"", body),
            Aead::ChaCha => chacha20_poly1305_seal_in_place(&self.key, nonce, b"", body),
        }
    }
    pub fn open_with_nonce(&self, nonce: &[u8; NONCE_LEN], chunk: &mut [u8]) -> Option<usize> {
        if chunk.len() < TAG_LEN {
            return None;
        }
        let split = chunk.len() - TAG_LEN;
        let (body, tag) = chunk.split_at_mut(split);
        let tag: &[u8; TAG_LEN] = (&*tag).try_into().ok()?;
        match &self.aead {
            Aead::Aes128(c) => c.open_in_place(nonce, b"", body, tag)?,
            Aead::Aes256(c) => c.open_in_place(nonce, b"", body, tag)?,
            Aead::ChaCha => chacha20_poly1305_decrypt_in_place(&self.key, nonce, b"", body, tag)?,
        };
        Some(split)
    }
    #[must_use]
    pub fn x_nonce(&self) -> [u8; XNONCE_LEN] {
        let mut nonce = [0u8; XNONCE_LEN];
        nonce[..8].copy_from_slice(&self.counter.to_le_bytes());
        nonce
    }
}

#[must_use]
pub fn x_seal(
    psk: &[u8],
    nonce: &[u8; XNONCE_LEN],
    plaintext: &[u8],
    out: &mut Vec<u8>,
) -> Option<()> {
    if psk.len() != 32 {
        return None;
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(psk);
    let sub = crate::chacha::hchacha(&key, &nonce[..16].try_into().ok()?);
    let mut inner = [0u8; NONCE_LEN];
    inner[4..].copy_from_slice(&nonce[16..]);
    let at = out.len();
    out.extend_from_slice(plaintext);
    let body = &mut out[at..];
    let tag = chacha20_poly1305_seal_in_place(&sub, &inner, b"", body);
    out.extend_from_slice(&tag);
    Some(())
}

#[must_use]
pub fn x_seal_tail(
    psk: &[u8],
    nonce: &[u8; XNONCE_LEN],
    out: &mut Vec<u8>,
    at: usize,
) -> Option<()> {
    let tag = x_seal_piece(psk, nonce, out.get_mut(at..)?)?;
    out.extend_from_slice(&tag);
    Some(())
}

/// Seal one piece under the `XChaCha` subkey and hand back its tag, so a payload that already
/// sits in the caller's buffer is sealed where it lies.
#[must_use]
pub fn x_seal_piece(
    psk: &[u8],
    nonce: &[u8; XNONCE_LEN],
    body: &mut [u8],
) -> Option<[u8; TAG_LEN]> {
    if psk.len() != 32 {
        return None;
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(psk);
    let sub = crate::chacha::hchacha(&key, nonce[..16].try_into().ok()?);
    let mut inner = [0u8; NONCE_LEN];
    inner[4..].copy_from_slice(&nonce[16..]);
    Some(chacha20_poly1305_seal_in_place(&sub, &inner, b"", body))
}

#[must_use]
pub fn x_open(psk: &[u8], nonce: &[u8; XNONCE_LEN], chunk: &mut [u8]) -> Option<usize> {
    if psk.len() != 32 || chunk.len() < TAG_LEN {
        return None;
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(psk);
    let sub = crate::chacha::hchacha(&key, &nonce[..16].try_into().ok()?);
    let mut inner = [0u8; NONCE_LEN];
    inner[4..].copy_from_slice(&nonce[16..]);
    let split = chunk.len() - TAG_LEN;
    let (body, tag) = chunk.split_at_mut(split);
    let tag: &[u8; TAG_LEN] = (&*tag).try_into().ok()?;
    chacha20_poly1305_decrypt_in_place(&sub, &inner, b"", body, tag)?;
    Some(split)
}

pub struct SlidingWindow {
    last: u64,
    ring: [u64; 128],
}

impl SlidingWindow {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            last: 0,
            ring: [0u64; 128],
        }
    }
    #[must_use]
    pub fn check(&self, id: u64) -> bool {
        if id > self.last {
            return true;
        }
        if self.last - id > 8128 {
            return false;
        }
        let block = ((id >> 6) & 127) as usize;
        let bit = id & 63;
        (self.ring[block] >> bit) & 1 == 0
    }
    pub fn add(&mut self, id: u64) {
        if id > self.last {
            let mut diff = (id >> 6).wrapping_sub(self.last >> 6);
            if diff > 128 {
                diff = 128;
            }
            let start = ((self.last >> 6) + 1) & 127;
            let count = diff as usize;
            if count == 128 {
                self.ring.fill(0);
            } else if count > 0 {
                let end = start as usize + count;
                if end <= 128 {
                    self.ring[start as usize..end].fill(0);
                } else {
                    self.ring[start as usize..].fill(0);
                    self.ring[..end - 128].fill(0);
                }
            }
            self.last = id;
        }
        let block = ((id >> 6) & 127) as usize;
        self.ring[block] |= 1 << (id & 63);
    }
    #[must_use]
    pub fn check_and_add(&mut self, id: u64) -> bool {
        if !self.check(id) {
            return false;
        }
        self.add(id);
        true
    }
}

impl Default for SlidingWindow {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for SlidingWindow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SlidingWindow")
            .field("last", &self.last)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes_gcm::KeyInit as _;
    use aes_gcm::aead::AeadInOut as _;

    #[test]
    fn the_method_table_is_the_2022_spellings() {
        for (name, want) in [
            ("2022-blake3-aes-128-gcm", Method::Aes128Gcm),
            ("2022-blake3-aes-256-gcm", Method::Aes256Gcm),
            ("2022-blake3-chacha20-poly1305", Method::Chacha20Poly1305),
        ] {
            assert_eq!(Method::parse(name), Some(want), "{name}");
            assert_eq!(
                Method::parse(&name.to_ascii_uppercase()),
                Some(want),
                "{name} shouted"
            );
        }
        for name in [
            "",
            "aes-128-gcm",
            "aes-256-gcm",
            "aes-192-gcm",
            "rc4-md5",
            "none",
            "aes-128-ctr",
            "aes-192-ctr",
            "aes-256-ctr",
            "aes-128-cfb",
            "aes-192-cfb",
            "aes-256-cfb",
            "chacha20-ietf",
            "xchacha20",
            "chacha20-ietf-poly1305",
            "xchacha20-ietf-poly1305",
        ] {
            assert_eq!(Method::parse(name), None, "{name}");
        }
    }

    #[test]
    fn psk_text_is_base64_or_raw_at_the_key_length() {
        let raw16 = "MDEyMzQ1Njc4OWFiY2RlZg==";
        assert_eq!(parse_psk(raw16, 16).expect("decodes").len(), 16);
        assert!(parse_psk("short", 16).is_none());
        assert_eq!(parse_psk("0123456789abcdef", 16).expect("raw").len(), 16);
        let list = parse_psk_list(&format!("{raw16}:{raw16}"), 16).expect("lists");
        assert_eq!(list.len(), 2);
    }

    #[test]
    fn every_method_round_trips_a_chunk_and_refuses_a_forged_tag() {
        for method in [
            Method::Aes128Gcm,
            Method::Aes256Gcm,
            Method::Chacha20Poly1305,
        ] {
            let psk = vec![0x77u8; method.key_len()];
            let salt = vec![0x5au8; method.key_len()];
            let mut sender = Cipher::from_psk(method, &psk, &salt).expect("derives");
            let mut receiver = Cipher::from_psk(method, &psk, &salt).expect("derives");
            for len in [0usize, 1, 63, 64, 1024, MAX_CHUNK] {
                let plain: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(37)).collect();
                let mut wire = Vec::new();
                sender.seal_into(&plain, &mut wire).expect("seals");
                assert_eq!(wire.len(), plain.len() + TAG_LEN, "{method} len {len}");
                let mut forged = wire.clone();
                forged[0] ^= 1;
                let as_sent = forged.clone();
                assert!(
                    receiver.open_in_place(&mut forged).is_none(),
                    "{method} len {len}"
                );
                assert_eq!(
                    forged, as_sent,
                    "{method} len {len}: refused input stays sealed"
                );
                let opened = receiver.open_in_place(&mut wire).expect("opens");
                assert_eq!(&wire[..opened], &plain[..], "{method} len {len}");
            }
        }
    }

    #[test]
    fn a_counter_at_the_ceiling_leaves_the_chunk_sealed() {
        let method = Method::Aes128Gcm;
        let psk = vec![0x77u8; method.key_len()];
        let salt = vec![0x5au8; method.key_len()];
        let sender = Cipher::from_psk(method, &psk, &salt).expect("derives");
        let mut receiver = Cipher::from_psk(method, &psk, &salt).expect("derives");
        receiver.counter = u64::MAX;
        let mut nonce = [0u8; NONCE_LEN];
        nonce[..8].copy_from_slice(&u64::MAX.to_le_bytes());
        let mut wire = Vec::new();
        sender
            .seal_with_nonce(&nonce, b"payload", &mut wire)
            .expect("seals");
        let as_sent = wire.clone();
        assert!(receiver.open_in_place(&mut wire).is_none());
        assert_eq!(wire, as_sent, "a spent counter leaves the chunk sealed");
    }

    #[test]
    fn a_counter_at_the_ceiling_does_not_seal_in_place() {
        let method = Method::Aes128Gcm;
        let psk = vec![0x77u8; method.key_len()];
        let salt = vec![0x5au8; method.key_len()];
        let mut sender = Cipher::from_psk(method, &psk, &salt).expect("derives");
        sender.counter = u64::MAX;
        let mut body = b"payload".to_vec();
        let as_sent = body.clone();
        assert!(sender.seal_piece_in_place(&mut body).is_none());
        assert_eq!(body, as_sent, "a spent counter leaves the body unsealed");
    }

    #[test]
    fn a_counter_at_the_ceiling_does_not_append_plaintext() {
        let method = Method::Aes128Gcm;
        let psk = vec![0x77u8; method.key_len()];
        let salt = vec![0x5au8; method.key_len()];
        let mut sender = Cipher::from_psk(method, &psk, &salt).expect("derives");
        sender.counter = u64::MAX;
        let mut out = Vec::new();
        assert!(sender.seal_into(b"payload", &mut out).is_none());
        assert!(out.is_empty(), "a spent counter does not leave plaintext");
    }

    #[test]
    fn seals_match_the_crates_they_replace() {
        let psk16 = [0x11u8; 16];
        let salt16 = [0x22u8; 16];
        let sub16 = session_subkey(&psk16, &salt16).expect("derives");
        let reference = aes_gcm::Aes128Gcm::new_from_slice(&sub16[..16]).expect("key");
        let mut ours = Cipher::from_psk(Method::Aes128Gcm, &psk16, &salt16).expect("derives");
        let mut wire = Vec::new();
        ours.seal_into(b"ping", &mut wire).expect("seals");
        let (ct, tag) = wire.split_at(4);
        let mut want = b"ping".to_vec();
        let want_tag = reference
            .encrypt_inout_detached(
                &aes_gcm::Nonce::try_from(&[0u8; 12][..]).expect("length"),
                b"",
                (&mut want[..]).into(),
            )
            .expect("seals");
        assert_eq!(ct, &want[..]);
        assert_eq!(tag, &want_tag[..]);
        let psk32 = [0x33u8; 32];
        let salt32 = [0x44u8; 32];
        let sub32 = session_subkey(&psk32, &salt32).expect("derives");
        let reference = aes_gcm::Aes256Gcm::new_from_slice(&sub32).expect("key");
        let mut ours = Cipher::from_psk(Method::Aes256Gcm, &psk32, &salt32).expect("derives");
        let mut wire = Vec::new();
        ours.seal_into(b"ping", &mut wire).expect("seals");
        let (ct, tag) = wire.split_at(4);
        let mut want = b"ping".to_vec();
        let want_tag = reference
            .encrypt_inout_detached(
                &aes_gcm::Nonce::try_from(&[0u8; 12][..]).expect("length"),
                b"",
                (&mut want[..]).into(),
            )
            .expect("seals");
        assert_eq!(ct, &want[..]);
        assert_eq!(tag, &want_tag[..]);
    }

    #[test]
    fn xchacha_udp_matches_the_crate_it_replaces() {
        use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
        let psk = [0x55u8; 32];
        let nonce = [0x66u8; 24];
        let reference = XChaCha20Poly1305::new_from_slice(&psk).expect("key");
        for len in [0usize, 1, 64, 300] {
            let plain: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(41)).collect();
            let mut wire = Vec::new();
            x_seal(&psk, &nonce, &plain, &mut wire).expect("seals");
            let (ct, tag) = wire.split_at(len);
            let mut want = plain.clone();
            let want_tag = reference
                .encrypt_inout_detached(
                    &XNonce::try_from(&nonce[..]).expect("length"),
                    b"",
                    (&mut want[..]).into(),
                )
                .expect("seals");
            assert_eq!(ct, &want[..], "len {len}");
            assert_eq!(tag, &want_tag[..], "len {len}");
            let mut opened = wire.clone();
            assert_eq!(x_open(&psk, &nonce, &mut opened), Some(len));
            assert_eq!(&opened[..len], &plain[..]);
        }
    }

    #[test]
    fn tail_seals_are_the_copies_they_replace() {
        for method in [
            Method::Aes128Gcm,
            Method::Aes256Gcm,
            Method::Chacha20Poly1305,
        ] {
            let psk = vec![0x5au8; method.key_len()];
            let salt = vec![0x6au8; method.key_len()];
            let cipher = Cipher::from_psk(method, &psk, &salt).expect("derives");
            for len in [0usize, 1, 64, 300] {
                let plain: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(53)).collect();
                let nonce = [0x77u8; NONCE_LEN];
                let mut copied = Vec::new();
                cipher
                    .seal_with_nonce(&nonce, &plain, &mut copied)
                    .expect("seals");
                let mut placed = vec![0x55u8; 7];
                let at = placed.len();
                placed.extend_from_slice(&plain);
                cipher
                    .seal_tail_with_nonce(&nonce, &mut placed, at)
                    .expect("seals");
                assert_eq!(placed[at..], copied[..], "{method} len {len}");
            }
        }
        let psk = [0x55u8; 32];
        let nonce = [0x66u8; XNONCE_LEN];
        for len in [0usize, 1, 64, 300] {
            let plain: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(41)).collect();
            let mut copied = Vec::new();
            x_seal(&psk, &nonce, &plain, &mut copied).expect("seals");
            let mut placed = vec![0x55u8; 24];
            let at = placed.len();
            placed.extend_from_slice(&plain);
            x_seal_tail(&psk, &nonce, &mut placed, at).expect("seals");
            assert_eq!(placed[at..], copied[..], "xchacha len {len}");
        }
    }

    #[test]
    fn eih_round_trips_through_the_identity_subkey() {
        for method in [Method::Aes128Gcm, Method::Aes256Gcm] {
            let master = vec![0x11u8; method.key_len()];
            let user = vec![0x22u8; method.key_len()];
            let salt = vec![0x33u8; method.key_len()];
            let eih = encrypt_eih(method, &master, &salt, &user).expect("seals");
            let back = decrypt_eih(method, &master, &salt, &eih).expect("opens");
            assert_eq!(back, user_hash(&user));
        }
        assert!(
            encrypt_eih(Method::Chacha20Poly1305, &[0u8; 32], &[0u8; 32], &[0u8; 32]).is_none()
        );
    }

    #[test]
    fn udp_eih_round_trips_through_the_raw_block() {
        for key_len in [16usize, 32] {
            let master = vec![0x11u8; key_len];
            let user = vec![0x22u8; key_len];
            let raw = [0x33u8; BLOCK_LEN];
            let eih = encrypt_udp_eih(&master, &raw, &user_hash(&user)).expect("seals");
            let back = decrypt_udp_eih(&master, &raw, &eih).expect("opens");
            assert_eq!(back, user_hash(&user));
        }
    }

    #[test]
    fn the_window_rejects_replays_and_far_behind_ids() {
        let mut window = SlidingWindow::new();
        assert!(window.check_and_add(1));
        assert!(!window.check_and_add(1));
        assert!(window.check_and_add(2));
        assert!(window.check_and_add(9000));
        assert!(!window.check(0));
        assert!(!window.check_and_add(9000));
    }

    /// A built schedule encrypts and decrypts exactly what the one-shot helpers do, for both
    /// key widths, and the `with` EIH arms match the keyed ones byte for byte.
    #[test]
    fn a_built_block_schedule_matches_the_one_shot_helpers() {
        let block = [0x5au8; BLOCK_LEN];
        let hash = [0xa5u8; BLOCK_LEN];
        for key in [&[0x11u8; 16][..], &[0x22u8; 32][..]] {
            let cipher = BlockCipher::new(key).expect("a schedule");
            assert_eq!(
                cipher.encrypt(&block),
                block_encrypt(key, &block).expect("encrypts"),
                "width {} encrypts as the helper",
                key.len()
            );
            assert_eq!(
                cipher.decrypt(&block),
                block_decrypt(key, &block).expect("decrypts"),
                "width {} decrypts as the helper",
                key.len()
            );
            assert_eq!(
                encrypt_udp_eih_with(&cipher, &block, &hash),
                encrypt_udp_eih(key, &block, &hash),
                "width {} seals the EIH as the helper",
                key.len()
            );
            let sealed = encrypt_udp_eih_with(&cipher, &block, &hash).expect("seals");
            assert_eq!(
                decrypt_udp_eih_with(&cipher, &block, &sealed),
                Some(hash),
                "width {} opens its own EIH",
                key.len()
            );
            assert_eq!(
                decrypt_udp_eih_with(&cipher, &block, &sealed),
                decrypt_udp_eih(key, &block, &sealed),
                "width {} opens the EIH as the helper",
                key.len()
            );
        }
        assert!(
            BlockCipher::new(&[0u8; 24]).is_none(),
            "no width, no schedule"
        );
    }

    #[test]
    fn deriving_a_session_subkey_costs_no_heap_buffer() {
        let psk = [0x11u8; 32];
        let salt = [0x22u8; 32];
        for salt_len in [8usize, 16, 32] {
            let (sub, counts) =
                crate::alloc_count::measure(|| session_subkey(&psk, &salt[..salt_len]));
            assert!(sub.is_some(), "derives at salt {salt_len}");
            assert_eq!(
                counts.allocs, 0,
                "the subkey stays in the caller's frame: {counts:?}"
            );
        }
    }

    #[test]
    fn the_session_subkey_probe_costs_the_derive_and_nothing_else() {
        // A repeated derive over one fixed input: the probe's only cost is the subkey, so ops.yml can price the KDF apart from the AEAD.
        let psk = [0x11u8; 32];
        let salt = [0x22u8; 8];
        let word = |sub: &[u8; 32]| u64::from_le_bytes(sub[..8].try_into().expect("eight bytes"));
        let one = word(&session_subkey(&psk, &salt).expect("derives"));
        let mut acc = 0u64;
        for _ in 0..4096 {
            acc = acc.wrapping_add(word(&session_subkey(&psk, &salt).expect("derives")));
        }
        assert_eq!(
            acc,
            one.wrapping_mul(4096),
            "the loop ran and the derive is stable"
        );
    }

    #[test]
    fn a_cipher_holds_one_heap_buffer_for_aes_and_none_for_chacha() {
        for (method, buffers) in [
            (Method::Aes128Gcm, 1usize),
            (Method::Aes256Gcm, 1),
            (Method::Chacha20Poly1305, 0),
        ] {
            let psk = vec![0x11u8; method.key_len()];
            let salt = vec![0x22u8; method.key_len()];
            let (cipher, counts) =
                crate::alloc_count::measure(|| Cipher::from_psk(method, &psk, &salt));
            assert!(cipher.is_some(), "{method} derives");
            assert_eq!(
                counts.allocs, buffers,
                "{method} holds {buffers} buffer(s), got {counts:?}"
            );
        }
    }

    #[inline(never)]
    fn eih_xor_word(raw: &mut [u8; BLOCK_LEN], hash: &[u8; BLOCK_LEN], rounds: usize) -> u32 {
        let mut fold = 0u32;
        for _ in 0..rounds {
            raw[0] = raw[0].wrapping_add(1);
            let plain = (u128::from_le_bytes(*std::hint::black_box(&*raw))
                ^ u128::from_le_bytes(*hash))
            .to_le_bytes();
            fold = fold.wrapping_mul(31).wrapping_add(u32::from(plain[0]));
        }
        fold
    }

    #[inline(never)]
    fn eih_xor_byte(raw: &mut [u8; BLOCK_LEN], hash: &[u8; BLOCK_LEN], rounds: usize) -> u32 {
        let mut fold = 0u32;
        for _ in 0..rounds {
            raw[0] = raw[0].wrapping_add(1);
            let mut plain = [0u8; BLOCK_LEN];
            for (p, (h, r)) in plain
                .iter_mut()
                .zip(hash.iter().zip(std::hint::black_box(&*raw).iter()))
            {
                *p = h ^ r;
            }
            fold = fold.wrapping_mul(31).wrapping_add(u32::from(plain[0]));
        }
        fold
    }

    /// The UDP EIH mask is one 128-bit register against the sixteen-octet byte walk; both answer the same block, so only the word is a claim.
    #[test]
    fn the_udp_eih_xor_costs_the_word_and_nothing_else() {
        let hash = [0xa5u8; BLOCK_LEN];
        let (mut word, mut byte) = ([0x5au8; BLOCK_LEN], [0x5au8; BLOCK_LEN]);
        assert_eq!(
            eih_xor_word(&mut word, &hash, 4096),
            eih_xor_byte(&mut byte, &hash, 4096)
        );
    }
}

#[cfg(test)]
mod window_fill_cost {
    use super::SlidingWindow;

    fn stepped(id: u64, round: usize) -> u64 {
        id.wrapping_add((round as u64) << 6)
    }

    #[inline(never)]
    fn window_fill(id: u64, rounds: usize) -> usize {
        let mut window = SlidingWindow::new();
        let mut total = 0usize;
        for round in 0..rounds {
            window.add(stepped(id, round));
            total = total.wrapping_add(window.ring[0] as usize);
        }
        total
    }

    #[inline(never)]
    fn window_loop(id: u64, rounds: usize) -> usize {
        let mut window = SlidingWindow::new();
        let mut total = 0usize;
        for round in 0..rounds {
            let id = stepped(id, round);
            if id > window.last {
                let mut diff = (id >> 6).wrapping_sub(window.last >> 6);
                if diff > 128 {
                    diff = 128;
                }
                let mut idx = window.last >> 6;
                for _ in 0..diff {
                    idx = (idx + 1) & 127;
                    window.ring[idx as usize] = 0;
                }
                window.last = id;
            }
            let block = ((id >> 6) & 127) as usize;
            window.ring[block] |= 1 << (id & 63);
            total = total.wrapping_add(window.ring[0] as usize);
        }
        total
    }

    #[test]
    fn the_window_clear_is_the_word_walk() {
        for id in [0u64, 64, 128, 1 << 13, (1 << 13) + 63, (1 << 13) + 64] {
            assert_eq!(window_fill(id, 8), window_loop(id, 8), "id {id}");
        }
        let mut filled = SlidingWindow::new();
        let mut walked = SlidingWindow::new();
        for round in 0..8 {
            filled.add(stepped(0, round));
            let id = stepped(0, round);
            if id > walked.last {
                let mut diff = (id >> 6).wrapping_sub(walked.last >> 6);
                if diff > 128 {
                    diff = 128;
                }
                let mut idx = walked.last >> 6;
                for _ in 0..diff {
                    idx = (idx + 1) & 127;
                    walked.ring[idx as usize] = 0;
                }
                walked.last = id;
            }
            walked.ring[((id >> 6) & 127) as usize] |= 1 << (id & 63);
        }
        assert_eq!(filled.ring, walked.ring);
        assert_eq!(filled.last, walked.last);
    }
}

#[cfg(test)]
mod method_parse_cost {
    use super::Method;

    fn parse_old(name: &str) -> Option<Method> {
        Some(match name.trim().to_ascii_lowercase().as_str() {
            "2022-blake3-aes-128-gcm" => Method::Aes128Gcm,
            "2022-blake3-aes-256-gcm" => Method::Aes256Gcm,
            "2022-blake3-chacha20-poly1305" => Method::Chacha20Poly1305,
            _ => return None,
        })
    }

    #[inline(never)]
    fn parse_fast(name: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(
                super::Method::parse(std::hint::black_box(name))
                    .map_or(0, |method| method as usize),
            );
        }
        total
    }

    #[inline(never)]
    fn parse_lower(name: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(
                parse_old(std::hint::black_box(name)).map_or(0, |method| method as usize),
            );
        }
        total
    }

    #[test]
    fn the_2022_method_name_costs_the_comparison_not_the_fold() {
        for name in [
            "2022-BLAKE3-AES-128-GCM",
            " 2022-blake3-aes-256-gcm ",
            "2022-blake3-chacha20-poly1305",
            " aes-128-gcm ",
        ] {
            assert_eq!(Method::parse(name), parse_old(name), "{name}");
        }
        let name = " 2022-BLAKE3-CHACHA20-POLY1305 ";
        assert_eq!(parse_fast(name, 512), parse_lower(name, 512));
    }
}

#[cfg(test)]
mod math_order12_psk_cost {
    use super::*;

    fn old_parse_psk(password: &str, key_len: usize) -> Option<Vec<u8>> {
        let clean = password.trim();
        if let Some(decoded) = crate::b64::decode(clean.as_bytes())
            && decoded.len() == key_len
        {
            return Some(decoded);
        }
        let raw = clean.as_bytes();
        if raw.len() == key_len {
            return Some(raw.to_vec());
        }
        None
    }

    #[inline(never)]
    fn psk_fast(password: &str, key_len: usize, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(
                parse_psk(
                    std::hint::black_box(password),
                    std::hint::black_box(key_len),
                )
                .map_or(0, |key| key.len()),
            );
        }
        total
    }

    #[inline(never)]
    fn psk_old(password: &str, key_len: usize, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(
                old_parse_psk(
                    std::hint::black_box(password),
                    std::hint::black_box(key_len),
                )
                .map_or(0, |key| key.len()),
            );
        }
        total
    }

    #[test]
    fn the_raw_key_skips_the_decoder() {
        let raw = "0123456789abcdef";
        assert_eq!(psk_fast(raw, 16, 8), psk_old(raw, 16, 8));
        for password in [
            raw,
            "MDEyMzQ1Njc4OWFiY2RlZg==",
            " MDEyMzQ1Njc4OWFiY2RlZg== ",
            "0123 4567 89ab cdef",
            "short",
            "",
        ] {
            assert_eq!(
                parse_psk(password, 16),
                old_parse_psk(password, 16),
                "{password}"
            );
            assert_eq!(
                parse_psk(password, 32),
                old_parse_psk(password, 32),
                "{password}"
            );
        }
        let (_, fast) = crate::alloc_count::measure(|| parse_psk(raw, 16));
        let (_, old) = crate::alloc_count::measure(|| old_parse_psk(raw, 16));
        assert_eq!(
            fast.allocs, 1,
            "the raw key is the only allocation: {fast:?}"
        );
        assert_eq!(
            old.allocs, 2,
            "the old path decoded and then copied: {old:?}"
        );
    }
}
