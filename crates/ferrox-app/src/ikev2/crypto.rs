use aes::cipher::{Array, BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use aes::{Aes128, Aes192, Aes256};
use aes_gcm::aead::AeadInOut as _;

type Aes192Gcm = aes_gcm::AesGcm<aes_gcm::aes::Aes192, aes_gcm::aead::consts::U12>;
use ferrox_core::aesgcm::{Aes128Gcm, Aes256Gcm};
use num_bigint::BigUint;
use ring::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::agreement::{self, EphemeralPrivateKey, UnparsedPublicKey};
use ring::hmac;
use ring::rand::SystemRandom;

use crate::ikev2::policy::{ChildSuite, IkeSuite};
use crate::ikev2::wire::{
    DH_CURVE25519, DH_ECP256, DH_ECP384, DH_ECP521, DH_MODP1024, DH_MODP2048, DH_MODP3072,
    DH_MODP4096, ENC_AES_CBC, ENC_AES_GCM_16, ENC_CHACHA20_POLY1305, INTEGRITY_HMAC_SHA1_96,
    INTEGRITY_HMAC_SHA256_128, INTEGRITY_HMAC_SHA384_192, INTEGRITY_HMAC_SHA512_256,
    INTEGRITY_NONE, KE_MLKEM768, KE_MLKEM1024, PRF_HMAC_SHA1, PRF_HMAC_SHA256, PRF_HMAC_SHA384,
    PRF_HMAC_SHA512,
};
use ml_kem::{
    B32, Decapsulate, DecapsulationKey768, DecapsulationKey1024, EncapsulationKey768,
    EncapsulationKey1024, KeyExport, Seed,
};

const MODP1024_PRIME: &str = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF";
const MODP3072_PRIME: &str = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E208E24FA074E5AB3143DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF";
const MODP4096_PRIME: &str = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E208E24FA074E5AB3143DB5BFCE0FD108E4B82D120A92108011A723C12A787E6D788719A10BDBA5B2699C327186AF4E23C1A946834B6150BDA2583E9CA2AD44CE8DBBBC2DB04DE8EF92E8EFC141FBECAA6287C59474E6BC05D99B2964FA090C3A2233BA186515BE7ED1F612970CEE2D7AFB81BDD762170481CD0069127D5B05AA993B4EA988D8FDDC186FFB7DC90A6C08F4DF435C934063199FFFFFFFFFFFFFFFF";
const MODP2048_PRIME: &str = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF";

fn prf_algorithm(id: u16) -> Result<hmac::Algorithm, String> {
    match id {
        PRF_HMAC_SHA1 => Ok(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY),
        PRF_HMAC_SHA256 => Ok(hmac::HMAC_SHA256),
        PRF_HMAC_SHA384 => Ok(hmac::HMAC_SHA384),
        PRF_HMAC_SHA512 => Ok(hmac::HMAC_SHA512),
        _ => Err(format!("unsupported PRF algorithm: {id}")),
    }
}

fn prf_len(id: u16) -> Result<usize, String> {
    match id {
        PRF_HMAC_SHA1 => Ok(20),
        PRF_HMAC_SHA256 => Ok(32),
        PRF_HMAC_SHA384 => Ok(48),
        PRF_HMAC_SHA512 => Ok(64),
        _ => Err(format!("unsupported PRF algorithm: {id}")),
    }
}

pub(crate) fn prf(id: u16, key: &[u8], data: &[u8]) -> Result<Vec<u8>, String> {
    let algorithm = prf_algorithm(id)?;
    let key = hmac::Key::new(algorithm, key);
    Ok(hmac::sign(&key, data).as_ref().to_vec())
}

fn integrity_algorithm(id: u16) -> Result<(hmac::Algorithm, usize), String> {
    match id {
        INTEGRITY_NONE => Err("integrity algorithm is not configured".to_owned()),
        INTEGRITY_HMAC_SHA1_96 => Ok((hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, 12)),
        INTEGRITY_HMAC_SHA256_128 => Ok((hmac::HMAC_SHA256, 16)),
        INTEGRITY_HMAC_SHA384_192 => Ok((hmac::HMAC_SHA384, 24)),
        INTEGRITY_HMAC_SHA512_256 => Ok((hmac::HMAC_SHA512, 32)),
        _ => Err(format!("unsupported integrity algorithm: {id}")),
    }
}

pub(crate) fn integrity_key_len(id: u16) -> Result<usize, String> {
    match id {
        INTEGRITY_HMAC_SHA1_96 => Ok(20),
        INTEGRITY_HMAC_SHA256_128 => Ok(32),
        INTEGRITY_HMAC_SHA384_192 => Ok(48),
        INTEGRITY_HMAC_SHA512_256 => Ok(64),
        INTEGRITY_NONE => Ok(0),
        _ => Err(format!("unsupported integrity algorithm: {id}")),
    }
}

fn hmac_raw(id: u16, key: &[u8], data: &[u8]) -> Result<Vec<u8>, String> {
    let (algorithm, _) = integrity_algorithm(id)?;
    let key = hmac::Key::new(algorithm, key);
    Ok(hmac::sign(&key, data).as_ref().to_vec())
}

fn hkdf_expand(
    prf_id: u16,
    pseudorandom_key: &[u8],
    info: &[u8],
    length: usize,
) -> Result<Vec<u8>, String> {
    let algorithm = prf_algorithm(prf_id)?;
    let key = hmac::Key::new(algorithm, pseudorandom_key);
    let mut out = Vec::with_capacity(length);
    let mut previous: Vec<u8> = Vec::new();
    let mut counter: u8 = 1;
    while out.len() < length {
        let mut input = Vec::with_capacity(previous.len() + info.len() + 1);
        input.extend_from_slice(&previous);
        input.extend_from_slice(info);
        input.push(counter);
        previous = hmac::sign(&key, &input).as_ref().to_vec();
        out.extend_from_slice(&previous);
        counter = counter.checked_add(1).ok_or("HKDF expansion is too long")?;
    }
    out.truncate(length);
    Ok(out)
}

#[derive(Clone, Debug)]
pub(crate) struct IkeKeys {
    pub(crate) suite: IkeSuite,
    pub(crate) sk_d: Vec<u8>,
    pub(crate) sk_ai: Vec<u8>,
    pub(crate) sk_ar: Vec<u8>,
    pub(crate) sk_ei: Vec<u8>,
    pub(crate) sk_er: Vec<u8>,
    pub(crate) sk_pi: Vec<u8>,
    pub(crate) sk_pr: Vec<u8>,
}

#[derive(Clone, Debug)]
pub(crate) struct ChildKeys {
    pub(crate) suite: ChildSuite,
    pub(crate) initiator_encryption: Vec<u8>,
    pub(crate) initiator_integrity: Vec<u8>,
    pub(crate) responder_encryption: Vec<u8>,
    pub(crate) responder_integrity: Vec<u8>,
}

pub(crate) fn derive_ike_keys(
    suite: &IkeSuite,
    initiator_nonce: &[u8],
    responder_nonce: &[u8],
    shared_secret: &[u8],
    initiator_spi: u64,
    responder_spi: u64,
) -> Result<IkeKeys, String> {
    let mut nonce_seed = Vec::with_capacity(initiator_nonce.len() + responder_nonce.len());
    nonce_seed.extend_from_slice(initiator_nonce);
    nonce_seed.extend_from_slice(responder_nonce);
    let skeyseed = prf(suite.prf, &nonce_seed, shared_secret)?;
    expand_ike_keys(
        suite,
        &skeyseed,
        initiator_nonce,
        responder_nonce,
        initiator_spi,
        responder_spi,
    )
}

pub(crate) fn derive_intermediate_ike_keys(
    previous: &IkeKeys,
    shared_secret: &[u8],
    initiator_nonce: &[u8],
    responder_nonce: &[u8],
    initiator_spi: u64,
    responder_spi: u64,
) -> Result<IkeKeys, String> {
    let mut material =
        Vec::with_capacity(shared_secret.len() + initiator_nonce.len() + responder_nonce.len());
    material.extend_from_slice(shared_secret);
    material.extend_from_slice(initiator_nonce);
    material.extend_from_slice(responder_nonce);
    let skeyseed = prf(previous.suite.prf, &previous.sk_d, &material)?;
    expand_ike_keys(
        &previous.suite,
        &skeyseed,
        initiator_nonce,
        responder_nonce,
        initiator_spi,
        responder_spi,
    )
}

fn expand_ike_keys(
    suite: &IkeSuite,
    skeyseed: &[u8],
    initiator_nonce: &[u8],
    responder_nonce: &[u8],
    initiator_spi: u64,
    responder_spi: u64,
) -> Result<IkeKeys, String> {
    let prf_key_length = prf_len(suite.prf)?;
    let integrity_length = integrity_key_len(suite.integrity)?;
    let encryption_length = suite.encryption_key_len + suite.salt_len();
    let mut seed = Vec::with_capacity(initiator_nonce.len() + responder_nonce.len() + 16);
    seed.extend_from_slice(initiator_nonce);
    seed.extend_from_slice(responder_nonce);
    seed.extend_from_slice(&initiator_spi.to_be_bytes());
    seed.extend_from_slice(&responder_spi.to_be_bytes());
    let total = 3 * prf_key_length + 2 * integrity_length + 2 * encryption_length;
    let expanded = hkdf_expand(suite.prf, skeyseed, &seed, total)?;
    let mut offset = 0;
    let mut take = |length: usize| {
        let value = expanded[offset..offset + length].to_vec();
        offset += length;
        value
    };
    Ok(IkeKeys {
        suite: suite.clone(),
        sk_d: take(prf_key_length),
        sk_ai: take(integrity_length),
        sk_ar: take(integrity_length),
        sk_ei: take(encryption_length),
        sk_er: take(encryption_length),
        sk_pi: take(prf_key_length),
        sk_pr: take(prf_key_length),
    })
}

pub(crate) fn derive_rekeyed_ike_keys(
    old: &IkeKeys,
    suite: &IkeSuite,
    material: &[u8],
    initiator_nonce: &[u8],
    responder_nonce: &[u8],
    initiator_spi: u64,
    responder_spi: u64,
) -> Result<IkeKeys, String> {
    let skeyseed = prf(old.suite.prf, &old.sk_d, material)?;
    expand_ike_keys(
        suite,
        &skeyseed,
        initiator_nonce,
        responder_nonce,
        initiator_spi,
        responder_spi,
    )
}

pub(crate) fn derive_child_keys(
    ike: &IkeKeys,
    suite: &ChildSuite,
    seed: &[u8],
) -> Result<ChildKeys, String> {
    let integrity_length = integrity_key_len(suite.integrity)?;
    let encryption_length = suite.encryption_key_len + suite.salt_len();
    let expanded = hkdf_expand(
        ike.suite.prf,
        &ike.sk_d,
        seed,
        2 * (encryption_length + integrity_length),
    )?;
    let mut offset = 0;
    let mut take = |length: usize| {
        let value = expanded[offset..offset + length].to_vec();
        offset += length;
        value
    };
    Ok(ChildKeys {
        suite: suite.clone(),
        initiator_encryption: take(encryption_length),
        initiator_integrity: take(integrity_length),
        responder_encryption: take(encryption_length),
        responder_integrity: take(integrity_length),
    })
}

pub(crate) enum DhExchange {
    Ring {
        group: u16,
        algorithm: &'static agreement::Algorithm,
        private: EphemeralPrivateKey,
        public: Vec<u8>,
        strip_prefix: bool,
    },
    Modp {
        group: u16,
        prime: BigUint,
        private: BigUint,
        public: Vec<u8>,
    },
    EcP521 {
        private: BigUint,
        public: Vec<u8>,
    },
}

fn p521_parameters() -> (BigUint, BigUint, BigUint, BigUint, BigUint, BigUint) {
    let p = (BigUint::from(1u8) << 521u32) - BigUint::from(1u8);
    let a = &p - BigUint::from(3u8);
    let b = BigUint::parse_bytes(
        b"0051953EB9618E1C9A1F929A21A0B68540EEA2DA725B99B315F3B8B489918EF109E156193951EC7E937B1652C0BD3BB1BF073573DF883D2C34F1EF451FD46B503F00",
        16,
    )
    .expect("valid P-521 b");
    let gx = BigUint::parse_bytes(
        b"00C6858E06B70404E9CD9E3ECB662395B4429C648139053FB521F828AF606B4D3DBAA14B5E77EFE75928FE1DC127A2FFA8DE3348B3C1856A429BF97E7E31C2E5BD66",
        16,
    )
    .expect("valid P-521 generator x");
    let gy = BigUint::parse_bytes(
        b"011839296A789A3BC0045C8A5FB42C7D1BD998F54449579B446817AFBD17273E662C97EE72995EF42640C550B9013FAD0761353C7086A272C24088BE94769FD16650",
        16,
    )
    .expect("valid P-521 generator y");
    let n = BigUint::parse_bytes(
        b"01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409",
        16,
    )
    .expect("valid P-521 order");
    (p, a, b, gx, gy, n)
}

#[derive(Clone)]
struct P521Point {
    x: BigUint,
    y: BigUint,
    z: BigUint,
}

impl P521Point {
    fn infinity() -> Self {
        Self {
            x: BigUint::from(0u8),
            y: BigUint::from(1u8),
            z: BigUint::from(0u8),
        }
    }

    fn is_infinity(&self) -> bool {
        self.z == BigUint::from(0u8)
    }

    fn base() -> Self {
        let (_, _, _, gx, gy, _) = p521_parameters();
        Self {
            x: gx,
            y: gy,
            z: BigUint::from(1u8),
        }
    }

    fn double(&self, p: &BigUint, a: &BigUint) -> Self {
        if self.is_infinity() || self.y == BigUint::from(0u8) {
            return Self::infinity();
        }
        let zz = (&self.z * &self.z) % p;
        let zzzz = (&zz * &zz) % p;
        let yy = (&self.y * &self.y) % p;
        let xyy = (&self.x * &yy) % p;
        let s = (BigUint::from(4u8) * xyy) % p;
        let m = ((BigUint::from(3u8) * ((&self.x * &self.x) % p)) + ((a * zzzz) % p)) % p;
        let x3 = ((&m * &m) % p + p - ((BigUint::from(2u8) * &s) % p)) % p;
        let yyyy = (&yy * &yy) % p;
        let y3 = (((&m * ((&s + p - &x3) % p)) % p) + p - ((BigUint::from(8u8) * yyyy) % p)) % p;
        let z3 = (BigUint::from(2u8) * &self.y * &self.z) % p;
        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    #[allow(clippy::many_single_char_names)]
    fn add_mixed(&self, x2: &BigUint, y2: &BigUint, p: &BigUint, a: &BigUint) -> Self {
        if self.is_infinity() {
            return Self {
                x: x2 % p,
                y: y2 % p,
                z: BigUint::from(1u8),
            };
        }
        let zz = (&self.z * &self.z) % p;
        let zzz = (&zz * &self.z) % p;
        let u2 = (x2 * &zz) % p;
        let s2 = (y2 * &zzz) % p;
        let h = (&u2 + p - &self.x) % p;
        let r = (&s2 + p - &self.y) % p;
        if h == BigUint::from(0u8) {
            if r == BigUint::from(0u8) {
                return self.double(p, a);
            }
            return Self::infinity();
        }
        let hh = (&h * &h) % p;
        let hhh = (&h * &hh) % p;
        let v = (&self.x * &hh) % p;
        let x3 = ((&r * &r) % p + p - &hhh + p - ((BigUint::from(2u8) * &v) % p)) % p;
        let y3 = (((&r * ((&v + p - &x3) % p)) % p) + p - ((&self.y * &hhh) % p)) % p;
        let z3 = (&self.z * &h) % p;
        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    fn mul(&self, scalar: &BigUint, p: &BigUint, a: &BigUint) -> Self {
        let mut result = Self::infinity();
        for bit in (0..scalar.bits()).rev() {
            result = result.double(p, a);
            if scalar.bit(bit) {
                result = result.add_mixed(&self.x, &self.y, p, a);
            }
        }
        result
    }

    fn affine(&self, p: &BigUint) -> Option<(BigUint, BigUint)> {
        if self.is_infinity() {
            return None;
        }
        let zinv = self.z.modpow(&(p - BigUint::from(2u8)), p);
        let zinv2 = (&zinv * &zinv) % p;
        let x = (&self.x * &zinv2) % p;
        let y = (&self.y * &zinv2 % p * &zinv) % p;
        Some((x, y))
    }
}

#[allow(clippy::many_single_char_names)]
fn p521_from_uncompressed(public: &[u8]) -> Result<(BigUint, BigUint), String> {
    if public.len() != 132 {
        return Err(format!("invalid P-521 public key length: {}", public.len()));
    }
    let (p, a, b, _, _, _) = p521_parameters();
    let x = BigUint::from_bytes_be(&public[..66]);
    let y = BigUint::from_bytes_be(&public[66..]);
    if x >= p || y >= p {
        return Err("P-521 public key is outside the field".to_owned());
    }
    let left = (&y * &y) % &p;
    let right = ((((&x * &x) % &p) * &x) % &p + ((&a * &x) % &p) + &b) % &p;
    if left != right {
        return Err("P-521 public key is not on the curve".to_owned());
    }
    Ok((x, y))
}

fn padded_bytes(value: &BigUint, length: usize) -> Vec<u8> {
    let raw = value.to_bytes_be();
    if raw.len() > length {
        return Vec::new();
    }
    let mut out = vec![0u8; length];
    out[length - raw.len()..].copy_from_slice(&raw);
    out
}

impl DhExchange {
    pub(crate) fn generate(group: u16) -> Result<Self, String> {
        let rng = SystemRandom::new();
        let ring_key = |algorithm: &'static agreement::Algorithm, strip_prefix: bool| {
            let private = EphemeralPrivateKey::generate(algorithm, &rng)
                .map_err(|_| "cannot generate DH key".to_owned())?;
            let mut public = private
                .compute_public_key()
                .map_err(|_| "cannot compute DH public key".to_owned())?
                .as_ref()
                .to_vec();
            if strip_prefix {
                if public.first() != Some(&4) {
                    return Err("invalid generated EC public key".to_owned());
                }
                public.remove(0);
            }
            Ok(Self::Ring {
                group,
                algorithm,
                private,
                public,
                strip_prefix,
            })
        };
        match group {
            DH_CURVE25519 => ring_key(&agreement::X25519, false),
            DH_ECP256 => ring_key(&agreement::ECDH_P256, true),
            DH_ECP384 => ring_key(&agreement::ECDH_P384, true),
            DH_ECP521 => {
                let (p, _, _, _, _, n) = p521_parameters();
                let mut scalar = BigUint::from(0u8);
                while scalar == BigUint::from(0u8) {
                    let mut bytes = [0u8; 66];
                    getrandom::fill(&mut bytes).map_err(|_| "cannot generate DH private key")?;
                    bytes[0] &= 0x01;
                    scalar = BigUint::from_bytes_be(&bytes) % (&n - BigUint::from(1u8))
                        + BigUint::from(1u8);
                }
                let point = P521Point::base().mul(&scalar, &p, &(&p - BigUint::from(3u8)));
                let (x, y) = point
                    .affine(&p)
                    .ok_or("P-521 generator produced infinity")?;
                let mut public = padded_bytes(&x, 66);
                public.extend_from_slice(&padded_bytes(&y, 66));
                Ok(Self::EcP521 {
                    private: scalar,
                    public,
                })
            }
            DH_MODP1024 | DH_MODP2048 | DH_MODP3072 | DH_MODP4096 => {
                let (prime_hex, width, private_len) = match group {
                    DH_MODP1024 => (MODP1024_PRIME, 128, 32),
                    DH_MODP2048 => (MODP2048_PRIME, 256, 48),
                    DH_MODP3072 => (MODP3072_PRIME, 384, 48),
                    DH_MODP4096 => (MODP4096_PRIME, 512, 64),
                    _ => unreachable!(),
                };
                let prime =
                    BigUint::parse_bytes(prime_hex.as_bytes(), 16).ok_or("invalid MODP prime")?;
                let mut bytes = vec![0u8; private_len];
                getrandom::fill(&mut bytes).map_err(|_| "cannot generate DH private key")?;
                bytes[0] |= 0x80;
                let private = BigUint::from_bytes_be(&bytes);
                let public = BigUint::from(2u8).modpow(&private, &prime).to_bytes_be();
                if public.len() > width {
                    return Err("invalid MODP public key".to_owned());
                }
                let mut padded = vec![0u8; width];
                padded[width - public.len()..].copy_from_slice(&public);
                Ok(Self::Modp {
                    group,
                    prime,
                    private,
                    public: padded,
                })
            }
            _ => Err(format!("unsupported DH group: {group}")),
        }
    }

    pub(crate) fn group(&self) -> u16 {
        match self {
            Self::Ring { group, .. } | Self::Modp { group, .. } => *group,
            Self::EcP521 { .. } => DH_ECP521,
        }
    }

    pub(crate) fn public_data(&self) -> &[u8] {
        match self {
            Self::Ring { public, .. } | Self::Modp { public, .. } | Self::EcP521 { public, .. } => {
                public
            }
        }
    }

    pub(crate) fn shared_secret(self, peer_public: &[u8]) -> Result<Vec<u8>, String> {
        match self {
            Self::Ring {
                algorithm,
                private,
                strip_prefix,
                ..
            } => {
                let mut encoded = peer_public.to_vec();
                if strip_prefix {
                    let mut prefixed = Vec::with_capacity(peer_public.len() + 1);
                    prefixed.push(4);
                    prefixed.extend_from_slice(peer_public);
                    encoded = prefixed;
                }
                let peer = UnparsedPublicKey::new(algorithm, encoded);
                agreement::agree_ephemeral(private, &peer, <[u8]>::to_vec)
                    .map_err(|_| "invalid DH peer public key".to_owned())
            }
            Self::Modp {
                group,
                prime,
                private,
                ..
            } => {
                let width = match group {
                    DH_MODP1024 => 128,
                    DH_MODP2048 => 256,
                    DH_MODP3072 => 384,
                    DH_MODP4096 => 512,
                    _ => return Err(format!("unsupported MODP group: {group}")),
                };
                if peer_public.len() != width {
                    return Err(format!(
                        "invalid MODP public key length: {}",
                        peer_public.len()
                    ));
                }
                let peer = BigUint::from_bytes_be(peer_public);
                let two = BigUint::from(2u8);
                if peer < two || peer > &prime - &two {
                    return Err("MODP public key is outside the valid range".to_owned());
                }
                let shared = peer.modpow(&private, &prime).to_bytes_be();
                if shared.len() > width {
                    return Err("invalid MODP shared secret".to_owned());
                }
                let mut padded = vec![0u8; width];
                let start = width - shared.len();
                padded[start..].copy_from_slice(&shared);
                Ok(padded)
            }
            Self::EcP521 { private, .. } => {
                let (x, y) = p521_from_uncompressed(peer_public)?;
                let (p, a, _, _, _, _) = p521_parameters();
                let peer = P521Point {
                    x,
                    y,
                    z: BigUint::from(1u8),
                };
                let shared = peer
                    .mul(&private, &p, &a)
                    .affine(&p)
                    .ok_or("P-521 shared secret is the point at infinity")?
                    .0;
                let bytes = padded_bytes(&shared, 66);
                if bytes.len() != 66 {
                    return Err("invalid P-521 shared secret".to_owned());
                }
                Ok(bytes)
            }
        }
    }
}

pub(crate) enum KemKey {
    Dh(DhExchange),
    MlKem768(DecapsulationKey768),
    MlKem1024(DecapsulationKey1024),
}

impl KemKey {
    pub(crate) fn generate(method: u16) -> Result<Self, String> {
        match method {
            KE_MLKEM768 => {
                let mut seed = [0u8; 64];
                getrandom::fill(&mut seed).map_err(|_| "cannot generate ML-KEM-768 seed")?;
                Ok(Self::MlKem768(DecapsulationKey768::from_seed(Seed::from(
                    seed,
                ))))
            }
            KE_MLKEM1024 => {
                let mut seed = [0u8; 64];
                getrandom::fill(&mut seed).map_err(|_| "cannot generate ML-KEM-1024 seed")?;
                Ok(Self::MlKem1024(DecapsulationKey1024::from_seed(
                    Seed::from(seed),
                )))
            }
            _ => Ok(Self::Dh(DhExchange::generate(method)?)),
        }
    }

    pub(crate) fn public_data(&self) -> Vec<u8> {
        match self {
            Self::Dh(key) => key.public_data().to_vec(),
            Self::MlKem768(key) => key.encapsulation_key().to_bytes().as_slice().to_vec(),
            Self::MlKem1024(key) => key.encapsulation_key().to_bytes().as_slice().to_vec(),
        }
    }

    pub(crate) fn shared_secret(self, peer: &[u8]) -> Result<Vec<u8>, String> {
        match self {
            Self::Dh(key) => key.shared_secret(peer),
            Self::MlKem768(key) => Ok(key
                .decapsulate_slice(peer)
                .map_err(|_| "invalid ML-KEM-768 ciphertext length")?
                .as_slice()
                .to_vec()),
            Self::MlKem1024(key) => Ok(key
                .decapsulate_slice(peer)
                .map_err(|_| "invalid ML-KEM-1024 ciphertext length")?
                .as_slice()
                .to_vec()),
        }
    }
}

pub(crate) fn respond_kem(method: u16, peer: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
    match method {
        KE_MLKEM768 => {
            let key = ml_kem::Key::<EncapsulationKey768>::try_from(peer)
                .map_err(|_| "invalid ML-KEM-768 encapsulation key length".to_owned())?;
            let key = EncapsulationKey768::new(&key)
                .map_err(|_| "invalid ML-KEM-768 encapsulation key".to_owned())?;
            let mut randomness = [0u8; 32];
            getrandom::fill(&mut randomness)
                .map_err(|_| "cannot generate ML-KEM-768 randomness".to_owned())?;
            let (ciphertext, shared) = key.encapsulate_deterministic(&B32::from(randomness));
            Ok((ciphertext.as_slice().to_vec(), shared.as_slice().to_vec()))
        }
        KE_MLKEM1024 => {
            let key = ml_kem::Key::<EncapsulationKey1024>::try_from(peer)
                .map_err(|_| "invalid ML-KEM-1024 encapsulation key length".to_owned())?;
            let key = EncapsulationKey1024::new(&key)
                .map_err(|_| "invalid ML-KEM-1024 encapsulation key".to_owned())?;
            let mut randomness = [0u8; 32];
            getrandom::fill(&mut randomness)
                .map_err(|_| "cannot generate ML-KEM-1024 randomness".to_owned())?;
            let (ciphertext, shared) = key.encapsulate_deterministic(&B32::from(randomness));
            Ok((ciphertext.as_slice().to_vec(), shared.as_slice().to_vec()))
        }
        _ => {
            let key = DhExchange::generate(method)?;
            let public = key.public_data().to_vec();
            let shared = key.shared_secret(peer)?;
            Ok((public, shared))
        }
    }
}

struct AesCbc {
    cipher: AesCbcCipher,
}

enum AesCbcCipher {
    Aes128(Aes128),
    Aes192(Aes192),
    Aes256(Aes256),
}

impl AesCbc {
    fn new(key: &[u8]) -> Result<Self, String> {
        let cipher = match key.len() {
            16 => {
                let bytes: [u8; 16] = key.try_into().unwrap();
                AesCbcCipher::Aes128(Aes128::new(&Array::from(bytes)))
            }
            24 => {
                let bytes: [u8; 24] = key.try_into().unwrap();
                AesCbcCipher::Aes192(Aes192::new(&Array::from(bytes)))
            }
            32 => {
                let bytes: [u8; 32] = key.try_into().unwrap();
                AesCbcCipher::Aes256(Aes256::new(&Array::from(bytes)))
            }
            _ => return Err("invalid AES-CBC key length".to_owned()),
        };
        Ok(Self { cipher })
    }

    fn encrypt_block(&self, block: &mut [u8; 16]) {
        let mut array = Array::from(*block);
        match &self.cipher {
            AesCbcCipher::Aes128(cipher) => cipher.encrypt_block(&mut array),
            AesCbcCipher::Aes192(cipher) => cipher.encrypt_block(&mut array),
            AesCbcCipher::Aes256(cipher) => cipher.encrypt_block(&mut array),
        }
        *block = array.into();
    }

    fn decrypt_block(&self, block: &mut [u8; 16]) {
        let mut array = Array::from(*block);
        match &self.cipher {
            AesCbcCipher::Aes128(cipher) => cipher.decrypt_block(&mut array),
            AesCbcCipher::Aes192(cipher) => cipher.decrypt_block(&mut array),
            AesCbcCipher::Aes256(cipher) => cipher.decrypt_block(&mut array),
        }
        *block = array.into();
    }
}

#[allow(clippy::large_enum_variant)]
enum AeadKey {
    Ring(LessSafeKey),
    Aes128(Aes128Gcm),
    Aes256(Aes256Gcm),
    Aes192(Box<Aes192Gcm>),
}

impl AeadKey {
    fn seal(&self, nonce: [u8; 12], aad: &[u8], buffer: &mut Vec<u8>) -> Result<(), String> {
        match self {
            Self::Ring(key) => key
                .seal_in_place_append_tag(
                    Nonce::assume_unique_for_key(nonce),
                    Aad::from(aad),
                    buffer,
                )
                .map_err(|_| "cannot seal IKE payload".to_owned()),
            Self::Aes128(key) => {
                let tag = key.seal_in_place(&nonce, aad, buffer.as_mut_slice());
                buffer.extend_from_slice(&tag);
                Ok(())
            }
            Self::Aes256(key) => {
                let tag = key.seal_in_place(&nonce, aad, buffer.as_mut_slice());
                buffer.extend_from_slice(&tag);
                Ok(())
            }
            Self::Aes192(key) => {
                let nonce = aes_gcm::Nonce::try_from(&nonce[..])
                    .map_err(|_| "invalid AES-GCM nonce".to_owned())?;
                let tag = key
                    .encrypt_inout_detached(&nonce, aad, buffer.as_mut_slice().into())
                    .map_err(|_| "cannot seal IKE payload".to_owned())?;
                buffer.extend_from_slice(tag.as_slice());
                Ok(())
            }
        }
    }

    fn seal_in_place(
        &self,
        nonce: [u8; 12],
        aad: &[u8],
        buffer: &mut [u8],
    ) -> Result<[u8; 16], String> {
        match self {
            Self::Ring(key) => {
                let tag = key
                    .seal_in_place_separate_tag(
                        Nonce::assume_unique_for_key(nonce),
                        Aad::from(aad),
                        buffer,
                    )
                    .map_err(|_| "cannot seal IKE payload".to_owned())?;
                let mut out = [0u8; 16];
                out.copy_from_slice(tag.as_ref());
                Ok(out)
            }
            Self::Aes128(key) => Ok(key.seal_in_place(&nonce, aad, buffer)),
            Self::Aes256(key) => Ok(key.seal_in_place(&nonce, aad, buffer)),
            Self::Aes192(key) => {
                let nonce = aes_gcm::Nonce::try_from(&nonce[..])
                    .map_err(|_| "invalid AES-GCM nonce".to_owned())?;
                let tag = key
                    .encrypt_inout_detached(&nonce, aad, buffer.into())
                    .map_err(|_| "cannot seal IKE payload".to_owned())?;
                let mut out = [0u8; 16];
                out.copy_from_slice(tag.as_slice());
                Ok(out)
            }
        }
    }

    fn open<'a>(
        &self,
        nonce: [u8; 12],
        aad: &[u8],
        buffer: &'a mut [u8],
    ) -> Result<&'a [u8], String> {
        match self {
            Self::Ring(key) => key
                .open_in_place(Nonce::assume_unique_for_key(nonce), Aad::from(aad), buffer)
                .map(|opened| &*opened)
                .map_err(|_| "cannot authenticate IKE encrypted payload".to_owned()),
            Self::Aes128(key) => {
                if buffer.len() < 16 {
                    return Err("truncated AES-GCM payload".to_owned());
                }
                let split = buffer.len() - 16;
                let (ciphertext, tag) = buffer.split_at_mut(split);
                let mut tag_array = [0u8; 16];
                tag_array.copy_from_slice(tag);
                key.open_in_place(&nonce, aad, ciphertext, &tag_array)
                    .map(|_| &*ciphertext)
                    .ok_or_else(|| "cannot authenticate IKE encrypted payload".to_owned())
            }
            Self::Aes256(key) => {
                if buffer.len() < 16 {
                    return Err("truncated AES-GCM payload".to_owned());
                }
                let split = buffer.len() - 16;
                let (ciphertext, tag) = buffer.split_at_mut(split);
                let mut tag_array = [0u8; 16];
                tag_array.copy_from_slice(tag);
                key.open_in_place(&nonce, aad, ciphertext, &tag_array)
                    .map(|_| &*ciphertext)
                    .ok_or_else(|| "cannot authenticate IKE encrypted payload".to_owned())
            }
            Self::Aes192(key) => {
                if buffer.len() < 16 {
                    return Err("truncated AES-GCM payload".to_owned());
                }
                let split = buffer.len() - 16;
                let (ciphertext, tag) = buffer.split_at_mut(split);
                let nonce = aes_gcm::Nonce::try_from(&nonce[..])
                    .map_err(|_| "invalid AES-GCM nonce".to_owned())?;
                let tag = aes_gcm::Tag::try_from(&tag[..])
                    .map_err(|_| "invalid AES-GCM tag".to_owned())?;
                key.decrypt_inout_detached(&nonce, aad, ciphertext.into(), &tag)
                    .map_err(|_| "cannot authenticate IKE encrypted payload".to_owned())?;
                Ok(ciphertext)
            }
        }
    }
}

fn new_aead(encryption: u16, key: &[u8]) -> Result<AeadKey, String> {
    match (encryption, key.len()) {
        (ENC_AES_GCM_16, 16) => {
            let mut array = [0u8; 16];
            array.copy_from_slice(key);
            Ok(AeadKey::Aes128(Aes128Gcm::new(&array)))
        }
        (ENC_AES_GCM_16, 32) => {
            let mut array = [0u8; 32];
            array.copy_from_slice(key);
            Ok(AeadKey::Aes256(Aes256Gcm::new(&array)))
        }
        (ENC_AES_GCM_16, 24) => {
            let key = aes_gcm::KeyInit::new_from_slice(key).map_err(|_| "invalid AEAD key")?;
            Ok(AeadKey::Aes192(Box::new(key)))
        }
        (ENC_AES_GCM_16, _) => Err("unsupported AES-GCM key length".to_owned()),
        (ENC_CHACHA20_POLY1305, 32) => {
            let key =
                UnboundKey::new(&aead::CHACHA20_POLY1305, key).map_err(|_| "invalid AEAD key")?;
            Ok(AeadKey::Ring(LessSafeKey::new(key)))
        }
        (ENC_CHACHA20_POLY1305, _) => Err("invalid ChaCha20-Poly1305 key length".to_owned()),
        _ => Err(format!(
            "unsupported AEAD encryption algorithm: {encryption}"
        )),
    }
}

enum CipherDirection {
    Aead {
        key: AeadKey,
        salt: [u8; 4],
    },
    Cbc {
        cipher: AesCbc,
        tag_id: u16,
        tag_icv_len: usize,
        integrity_key: Vec<u8>,
    },
}

impl CipherDirection {
    fn new(suite_encryption: u16, key: &[u8], tag_id: u16) -> Result<Self, String> {
        match suite_encryption {
            ENC_AES_GCM_16 | ENC_CHACHA20_POLY1305 => {
                let key_len = key.len() - 4;
                let mut salt = [0u8; 4];
                salt.copy_from_slice(&key[key_len..]);
                Ok(Self::Aead {
                    key: new_aead(suite_encryption, &key[..key_len])?,
                    salt,
                })
            }
            ENC_AES_CBC => {
                let (_, icv_len) = integrity_algorithm(tag_id)?;
                Ok(Self::Cbc {
                    cipher: AesCbc::new(key)?,
                    tag_id,
                    tag_icv_len: icv_len,
                    integrity_key: Vec::new(),
                })
            }
            _ => Err(format!(
                "unsupported encryption algorithm: {suite_encryption}"
            )),
        }
    }

    fn cbc_with_integrity(key: &[u8], tag_id: u16, integrity_key: &[u8]) -> Result<Self, String> {
        let (_, icv_len) = integrity_algorithm(tag_id)?;
        Ok(Self::Cbc {
            cipher: AesCbc::new(key)?,
            tag_id,
            tag_icv_len: icv_len,
            integrity_key: integrity_key.to_vec(),
        })
    }
}

fn cbc_encrypt(cipher: &AesCbc, iv: &[u8; 16], data: &mut [u8]) {
    let mut previous = *iv;
    for chunk in data.as_chunks_mut::<16>().0 {
        for (byte, xor) in chunk.iter_mut().zip(previous) {
            *byte ^= xor;
        }
        let mut block = *chunk;
        cipher.encrypt_block(&mut block);
        *chunk = block;
        previous = block;
    }
}

fn cbc_decrypt(cipher: &AesCbc, iv: &[u8; 16], data: &mut [u8]) {
    let mut previous = *iv;
    for chunk in data.as_chunks_mut::<16>().0 {
        let ciphertext = *chunk;
        let mut block = ciphertext;
        cipher.decrypt_block(&mut block);
        for (byte, xor) in block.iter_mut().zip(previous) {
            *byte ^= xor;
        }
        *chunk = block;
        previous = ciphertext;
    }
}

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    getrandom::fill(&mut out).expect("os random");
    out
}

pub(crate) struct IkeSkCipher {
    aead: bool,
    iv_len: usize,
    icv_len: usize,
    alignment: usize,
    inbound: CipherDirection,
    outbound: CipherDirection,
    outbound_iv: u64,
}

impl IkeSkCipher {
    pub(crate) fn new(keys: &IkeKeys, local_is_initiator: bool) -> Result<Self, String> {
        let (inbound_enc, inbound_int, outbound_enc, outbound_int) = if local_is_initiator {
            (&keys.sk_er, &keys.sk_ar, &keys.sk_ei, &keys.sk_ai)
        } else {
            (&keys.sk_ei, &keys.sk_ai, &keys.sk_er, &keys.sk_ar)
        };
        let suite = &keys.suite;
        let aead = suite.is_aead();
        let (nonce_len, tag_len, alignment) = if aead {
            (8, 16, 1)
        } else {
            let (_, icv) = integrity_algorithm(suite.integrity)?;
            (16, icv, 16)
        };
        let inbound = if aead {
            CipherDirection::new(suite.encryption, inbound_enc, suite.integrity)?
        } else {
            CipherDirection::cbc_with_integrity(inbound_enc, suite.integrity, inbound_int)?
        };
        let outbound = if aead {
            CipherDirection::new(suite.encryption, outbound_enc, suite.integrity)?
        } else {
            CipherDirection::cbc_with_integrity(outbound_enc, suite.integrity, outbound_int)?
        };
        Ok(Self {
            aead,
            iv_len: nonce_len,
            icv_len: tag_len,
            alignment,
            inbound,
            outbound,
            outbound_iv: 0,
        })
    }

    pub(crate) fn envelope_len(&self, prefix_len: usize, payload_len: usize) -> usize {
        prefix_len + self.iv_len + self.padded_len(payload_len) + self.icv_len
    }

    pub(crate) fn fragment_chunk_len(&self, fragment_size: usize) -> usize {
        let fixed = 36 + self.iv_len + self.icv_len;
        let capacity = fragment_size.saturating_sub(fixed);
        let usable = capacity - capacity % self.alignment;
        usable.saturating_sub(1)
    }

    fn padded_len(&self, payload_len: usize) -> usize {
        payload_len + 1 + (self.alignment - (payload_len + 1) % self.alignment) % self.alignment
    }

    pub(crate) fn seal(&mut self, prefix: &[u8], payload: &[u8]) -> Result<Vec<u8>, String> {
        let padded = self.padded_len(payload.len());
        let mut plaintext = vec![0u8; padded];
        plaintext[..payload.len()].copy_from_slice(payload);
        plaintext[padded - 1] = (padded - payload.len() - 1) as u8;
        if self.aead {
            let CipherDirection::Aead {
                key,
                salt: outbound_salt,
            } = &self.outbound
            else {
                unreachable!();
            };
            let mut iv = [0u8; 8];
            self.outbound_iv += 1;
            iv.copy_from_slice(&self.outbound_iv.to_be_bytes());
            let mut nonce = [0u8; 12];
            nonce[..4].copy_from_slice(outbound_salt);
            nonce[4..].copy_from_slice(&iv);
            let mut in_out = plaintext;
            key.seal(nonce, prefix, &mut in_out)?;
            let mut out = Vec::with_capacity(prefix.len() + 8 + in_out.len());
            out.extend_from_slice(prefix);
            out.extend_from_slice(&iv);
            out.extend_from_slice(&in_out);
            Ok(out)
        } else {
            let CipherDirection::Cbc {
                cipher,
                tag_id,
                tag_icv_len,
                integrity_key,
            } = &self.outbound
            else {
                unreachable!();
            };
            let iv = random_bytes::<16>();
            cbc_encrypt(cipher, &iv, &mut plaintext);
            let mut out = Vec::with_capacity(prefix.len() + 16 + plaintext.len() + *tag_icv_len);
            out.extend_from_slice(prefix);
            out.extend_from_slice(&iv);
            out.extend_from_slice(&plaintext);
            let tag = hmac_raw(*tag_id, integrity_key, &out)?;
            out.extend_from_slice(&tag[..*tag_icv_len]);
            Ok(out)
        }
    }

    pub(crate) fn open(&self, packet: &[u8], prefix_len: usize) -> Result<Vec<u8>, String> {
        let plaintext_start = prefix_len + self.iv_len;
        if packet.len() < plaintext_start + self.alignment + self.icv_len {
            return Err("truncated IKE encrypted payload".to_owned());
        }
        let iv = &packet[prefix_len..plaintext_start];
        let mut plaintext = if self.aead {
            let CipherDirection::Aead { key, salt } = &self.inbound else {
                unreachable!();
            };
            let mut nonce = [0u8; 12];
            nonce[..4].copy_from_slice(salt);
            nonce[4..].copy_from_slice(iv);
            let mut in_out = packet[plaintext_start..].to_vec();
            let opened = key.open(nonce, &packet[..prefix_len], &mut in_out)?;
            opened.to_vec()
        } else {
            let CipherDirection::Cbc {
                cipher,
                tag_id,
                tag_icv_len,
                integrity_key,
            } = &self.inbound
            else {
                unreachable!();
            };
            let authenticated = packet.len() - *tag_icv_len;
            let tag = hmac_raw(*tag_id, integrity_key, &packet[..authenticated])?;
            if !crate::proxy::constant_time_eq(&tag[..*tag_icv_len], &packet[authenticated..]) {
                return Err("invalid IKE integrity check".to_owned());
            }
            let ciphertext = &packet[plaintext_start..authenticated];
            if !ciphertext.len().is_multiple_of(16) {
                return Err("invalid IKE AES-CBC ciphertext length".to_owned());
            }
            let mut plaintext = ciphertext.to_vec();
            let mut iv_array = [0u8; 16];
            iv_array.copy_from_slice(iv);
            cbc_decrypt(cipher, &iv_array, &mut plaintext);
            plaintext
        };
        let padding_length = *plaintext.last().ok_or("empty IKE encrypted payload")? as usize;
        if padding_length > plaintext.len() - 1 {
            return Err("invalid IKE padding length".to_owned());
        }
        plaintext.truncate(plaintext.len() - padding_length - 1);
        Ok(plaintext)
    }
}

pub(crate) struct EspSa {
    inbound_spi: u32,
    outbound_spi: u32,
    aead: bool,
    iv_len: usize,
    icv_len: usize,
    alignment: usize,
    inbound: CipherDirection,
    outbound: CipherDirection,
    outbound_sequence: u32,
    inbound_highest: u32,
    replay_bitmap: [u64; 5],
}

impl EspSa {
    pub(crate) fn new(
        keys: &ChildKeys,
        local_is_initiator: bool,
        inbound_spi: u32,
        outbound_spi: u32,
    ) -> Result<Self, String> {
        let (in_enc, in_int, out_enc, out_int) = if local_is_initiator {
            (
                &keys.responder_encryption,
                &keys.responder_integrity,
                &keys.initiator_encryption,
                &keys.initiator_integrity,
            )
        } else {
            (
                &keys.initiator_encryption,
                &keys.initiator_integrity,
                &keys.responder_encryption,
                &keys.responder_integrity,
            )
        };
        let suite = &keys.suite;
        let aead = suite.is_aead();
        let (nonce_len, tag_len, alignment) = if aead {
            (8, 16, 4)
        } else {
            let (_, icv) = integrity_algorithm(suite.integrity)?;
            (16, icv, 16)
        };
        let inbound = if aead {
            CipherDirection::new(suite.encryption, in_enc, suite.integrity)?
        } else {
            CipherDirection::cbc_with_integrity(in_enc, suite.integrity, in_int)?
        };
        let outbound = if aead {
            CipherDirection::new(suite.encryption, out_enc, suite.integrity)?
        } else {
            CipherDirection::cbc_with_integrity(out_enc, suite.integrity, out_int)?
        };
        Ok(Self {
            inbound_spi,
            outbound_spi,
            aead,
            iv_len: nonce_len,
            icv_len: tag_len,
            alignment,
            inbound,
            outbound,
            outbound_sequence: 0,
            inbound_highest: 0,
            replay_bitmap: [0; 5],
        })
    }

    pub(crate) fn inbound_spi(&self) -> u32 {
        self.inbound_spi
    }

    pub(crate) fn outbound_spi(&self) -> u32 {
        self.outbound_spi
    }

    #[cfg(test)]
    pub(crate) fn seal(&mut self, inner: &[u8]) -> Result<Vec<u8>, String> {
        if inner.is_empty() {
            return Err("empty inner IP packet".to_owned());
        }
        let front_len = 8 + self.iv_len;
        let padding_length = (self.alignment - (inner.len() + 2) % self.alignment) % self.alignment;
        let mut out =
            Vec::with_capacity(front_len + inner.len() + padding_length + 2 + self.icv_len);
        out.resize(front_len, 0);
        out.extend_from_slice(inner);
        let (out, at) = self.seal_buffer(out, front_len)?;
        debug_assert_eq!(at, 0);
        Ok(out)
    }

    pub(crate) fn seal_packet(
        &mut self,
        packet: Vec<u8>,
        at: usize,
    ) -> Result<(Vec<u8>, usize), String> {
        self.seal_buffer(packet, at)
    }

    fn seal_buffer(&mut self, mut packet: Vec<u8>, at: usize) -> Result<(Vec<u8>, usize), String> {
        if at >= packet.len() {
            return Err("empty inner IP packet".to_owned());
        }
        let next_header = match packet[at] >> 4 {
            4 if packet.len() - at >= 10 => 4,
            6 if packet.len() - at >= 7 => 41,
            4 => return Err("truncated IPv4 packet".to_owned()),
            6 => return Err("truncated IPv6 packet".to_owned()),
            _ => return Err("unsupported inner IP version".to_owned()),
        };
        if self.outbound_sequence == u32::MAX {
            return Err("ESP outbound sequence exhausted".to_owned());
        }
        let inner_len = packet.len() - at;
        let padding_length = (self.alignment - (inner_len + 2) % self.alignment) % self.alignment;
        let front_len = 8 + self.iv_len;
        let start = at
            .checked_sub(front_len)
            .ok_or_else(|| "ESP headroom is too small".to_owned())?;
        self.outbound_sequence += 1;
        let sequence = self.outbound_sequence;
        let plain_end = packet.len() + padding_length + 2;
        let tag_end = plain_end + self.icv_len;
        packet.resize(tag_end, 0);
        let mut header = [0u8; 8];
        header[..4].copy_from_slice(&self.outbound_spi.to_be_bytes());
        header[4..].copy_from_slice(&sequence.to_be_bytes());
        packet[start..start + 8].copy_from_slice(&header);
        let iv_at = start + 8;
        let padding_at = plain_end - 2 - padding_length;
        for index in 0..padding_length {
            packet[padding_at + index] = (index + 1) as u8;
        }
        packet[plain_end - 2] = padding_length as u8;
        packet[plain_end - 1] = next_header;
        if self.aead {
            let CipherDirection::Aead { key, salt } = &self.outbound else {
                unreachable!();
            };
            let iv = u64::from(sequence).to_be_bytes();
            let mut nonce = [0u8; 12];
            nonce[..4].copy_from_slice(salt);
            nonce[4..].copy_from_slice(&iv);
            packet[iv_at..iv_at + 8].copy_from_slice(&iv);
            let tag = key.seal_in_place(nonce, &header, &mut packet[at..plain_end])?;
            packet[plain_end..tag_end].copy_from_slice(&tag);
        } else {
            let CipherDirection::Cbc {
                cipher,
                tag_id,
                tag_icv_len,
                integrity_key,
            } = &self.outbound
            else {
                unreachable!();
            };
            let iv = random_bytes::<16>();
            packet[iv_at..iv_at + 16].copy_from_slice(&iv);
            cbc_encrypt(cipher, &iv, &mut packet[at..plain_end]);
            let tag = hmac_raw(*tag_id, integrity_key, &packet[start..plain_end])?;
            packet[plain_end..tag_end].copy_from_slice(&tag[..*tag_icv_len]);
        }
        Ok((packet, start))
    }

    #[allow(clippy::too_many_lines)]
    fn open_in_place<'a>(&mut self, packet: &'a mut [u8]) -> Result<&'a [u8], String> {
        let front_len = 8 + self.iv_len;
        if packet.len() < front_len + self.alignment + self.icv_len {
            return Err("truncated ESP packet".to_owned());
        }
        if u32::from_be_bytes(packet[..4].try_into().unwrap()) != self.inbound_spi {
            return Err("invalid ESP SPI".to_owned());
        }
        let sequence = u32::from_be_bytes(packet[4..8].try_into().unwrap());
        if sequence == 0 {
            return Err("invalid ESP sequence: 0".to_owned());
        }
        let highest = self.inbound_highest;
        if sequence <= highest {
            if highest - sequence >= 256 {
                return Err("ESP sequence is outside the replay window".to_owned());
            }
            let word = (sequence / 64) as usize % 5;
            let bit = sequence % 64;
            if self.replay_bitmap[word] & (1u64 << bit) != 0 {
                return Err("duplicate ESP sequence".to_owned());
            }
        }
        let mut aad = [0u8; 8];
        aad.copy_from_slice(&packet[..8]);
        let plaintext_len = if self.aead {
            let CipherDirection::Aead { key, salt } = &self.inbound else {
                unreachable!();
            };
            let mut nonce = [0u8; 12];
            nonce[..4].copy_from_slice(salt);
            nonce[4..].copy_from_slice(&packet[8..front_len]);
            key.open(nonce, &aad, &mut packet[front_len..])?.len()
        } else {
            let CipherDirection::Cbc {
                cipher,
                tag_id,
                tag_icv_len,
                integrity_key,
            } = &self.inbound
            else {
                unreachable!();
            };
            let authenticated = packet.len() - *tag_icv_len;
            let tag = hmac_raw(*tag_id, integrity_key, &packet[..authenticated])?;
            if !crate::proxy::constant_time_eq(&tag[..*tag_icv_len], &packet[authenticated..]) {
                return Err("invalid ESP integrity check".to_owned());
            }
            let len = authenticated - front_len;
            if !len.is_multiple_of(16) {
                return Err("invalid ESP AES-CBC ciphertext length".to_owned());
            }
            let mut iv = [0u8; 16];
            iv.copy_from_slice(&packet[8..front_len]);
            cbc_decrypt(cipher, &iv, &mut packet[front_len..authenticated]);
            len
        };
        let plaintext = &packet[front_len..front_len + plaintext_len];
        if plaintext.len() < 2 {
            return Err("truncated ESP plaintext".to_owned());
        }
        let padding_length = *plaintext.get(plaintext.len() - 2).unwrap() as usize;
        if padding_length + 2 >= plaintext.len() {
            return Err("invalid ESP padding length".to_owned());
        }
        let inner_len = plaintext.len() - padding_length - 2;
        for index in 0..padding_length {
            if plaintext[inner_len + index] != (index + 1) as u8 {
                return Err("invalid ESP padding".to_owned());
            }
        }
        let next_header = plaintext[plaintext.len() - 1];
        let inner = &plaintext[..inner_len];
        let inner_len = inner_packet_len(inner)?;
        if inner_len == 0 {
            return Err("invalid inner IP packet".to_owned());
        }
        let actual_next = match inner[0] >> 4 {
            4 => 4,
            6 => 41,
            _ => return Err("invalid inner IP version".to_owned()),
        };
        if actual_next != next_header {
            return Err("invalid ESP next header".to_owned());
        }
        if sequence > highest {
            let highest_block = highest / 64;
            let clear_blocks = ((sequence / 64 - highest_block) as usize).min(5);
            for index in 1..=clear_blocks {
                self.replay_bitmap[(highest_block as usize + index) % 5] = 0;
            }
            self.inbound_highest = sequence;
        }
        let word = (sequence / 64) as usize % 5;
        self.replay_bitmap[word] |= 1u64 << (sequence % 64);
        Ok(&packet[front_len..front_len + inner_len])
    }

    pub(crate) fn open_vec(&mut self, mut packet: Vec<u8>) -> Result<(Vec<u8>, usize), String> {
        let front_len = 8 + self.iv_len;
        let len = self.open_in_place(&mut packet)?.len();
        packet.truncate(front_len + len);
        Ok((packet, front_len))
    }

    #[cfg(test)]
    pub(crate) fn open(&mut self, packet: &[u8]) -> Result<Vec<u8>, String> {
        let (packet, at) = self.open_vec(packet.to_vec())?;
        Ok(packet[at..].to_vec())
    }
}

fn inner_packet_len(packet: &[u8]) -> Result<usize, String> {
    if packet.is_empty() {
        return Err("empty inner packet".to_owned());
    }
    let length = match packet[0] >> 4 {
        4 => {
            if packet.len() < 20 {
                return Err("truncated IPv4 header".to_owned());
            }
            let ihl = usize::from(packet[0] & 0x0f) * 4;
            if ihl < 20 || packet.len() < ihl {
                return Err("invalid IPv4 header length".to_owned());
            }
            let total = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
            if total < ihl || total > packet.len() {
                return Err("invalid IPv4 total length".to_owned());
            }
            total
        }
        6 => {
            if packet.len() < 40 {
                return Err("truncated IPv6 header".to_owned());
            }
            let payload = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
            let total = 40 + payload;
            if total > packet.len() {
                return Err("invalid IPv6 payload length".to_owned());
            }
            total
        }
        _ => return Err("invalid inner IP version".to_owned()),
    };
    Ok(length)
}

pub(crate) fn generate_ike_spi() -> u64 {
    loop {
        let mut bytes = [0u8; 8];
        getrandom::fill(&mut bytes).expect("os random");
        let spi = u64::from_be_bytes(bytes);
        if spi != 0 {
            return spi;
        }
    }
}

pub(crate) fn generate_child_spi() -> u32 {
    loop {
        let mut bytes = [0u8; 4];
        getrandom::fill(&mut bytes).expect("os random");
        let spi = u32::from_be_bytes(bytes);
        if spi >= 256 {
            return spi;
        }
    }
}

pub(crate) fn generate_nonce() -> Vec<u8> {
    random_bytes::<32>().to_vec()
}

pub(crate) fn nat_hash_bytes(input: &[u8]) -> Vec<u8> {
    use sha1::{Digest, Sha1};
    Sha1::digest(input).to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ikev2::wire::Header;

    #[test]
    fn aes_192_gcm_round_trips_ike_and_esp() {
        let suite = IkeSuite {
            encryption: ENC_AES_GCM_16,
            encryption_key_len: 24,
            integrity: INTEGRITY_NONE,
            prf: PRF_HMAC_SHA256,
            dh: DH_CURVE25519,
            additional: Vec::new(),
        };
        let initiator_nonce = vec![1u8; 32];
        let responder_nonce = vec![2u8; 32];
        let keys = derive_ike_keys(
            &suite,
            &initiator_nonce,
            &responder_nonce,
            &[9u8; 32],
            7,
            11,
        )
        .expect("keys");
        let mut initiator = IkeSkCipher::new(&keys, true).expect("initiator cipher");
        let responder = IkeSkCipher::new(&keys, false).expect("responder cipher");
        let header = Header {
            initiator_spi: 7,
            responder_spi: 11,
            next_payload: 0,
            exchange: 35,
            flags: 8,
            message_id: 1,
        };
        let packet = super::super::session::protect(header, &[(40, vec![3u8; 32])], &mut initiator)
            .expect("seal");
        let opened = super::super::session::unprotect(&packet, &responder).expect("open");
        assert_eq!(opened.payloads, vec![(40, vec![3u8; 32])]);

        let child = ChildSuite {
            encryption: ENC_AES_GCM_16,
            encryption_key_len: 32,
            integrity: INTEGRITY_NONE,
            dh: DH_CURVE25519,
            additional: Vec::new(),
        };
        let child_keys = derive_child_keys(&keys, &child, b"seed").expect("child keys");
        let mut outbound = EspSa::new(&child_keys, true, 5, 6).expect("outbound ESP");
        let mut inbound = EspSa::new(&child_keys, false, 6, 5).expect("inbound ESP");
        let mut ip = vec![0u8; 28];
        ip[0] = 0x45;
        ip[2] = 0;
        ip[3] = 28;
        ip[8] = 64;
        ip[9] = 17;
        ip[12..16].copy_from_slice(&[10, 0, 0, 1]);
        ip[16..20].copy_from_slice(&[10, 0, 0, 2]);
        let packet = outbound.seal(&ip).expect("ESP seal");
        let base = packet.as_ptr();
        let capacity = packet.capacity();
        let front = 8 + inbound.iv_len;
        let (opened, at) = inbound.open_vec(packet).expect("ESP open");
        assert_eq!(opened.as_ptr(), base);
        assert_eq!(opened.capacity(), capacity);
        assert_eq!(at, front);
        assert_eq!(&opened[at..], ip.as_slice());
    }

    #[test]
    fn esp_seals_in_place_without_reallocating() {
        let root_suite = IkeSuite {
            encryption: ENC_AES_GCM_16,
            encryption_key_len: 32,
            integrity: INTEGRITY_NONE,
            prf: PRF_HMAC_SHA256,
            dh: DH_CURVE25519,
            additional: Vec::new(),
        };
        let root = derive_ike_keys(&root_suite, &[1u8; 32], &[2u8; 32], &[9u8; 32], 7, 11)
            .expect("root keys");
        let mut ip = vec![0u8; 48];
        ip[0] = 0x45;
        ip[3] = 48;
        ip[9] = 17;
        ip[12..16].copy_from_slice(&[10, 0, 0, 1]);
        ip[16..20].copy_from_slice(&[10, 0, 0, 2]);

        for (encryption, key_len, iv_len, integrity) in [
            (ENC_AES_GCM_16, 16, 8, INTEGRITY_NONE),
            (ENC_AES_GCM_16, 24, 8, INTEGRITY_NONE),
            (ENC_AES_GCM_16, 32, 8, INTEGRITY_NONE),
            (ENC_CHACHA20_POLY1305, 32, 8, INTEGRITY_NONE),
            (ENC_AES_CBC, 16, 16, INTEGRITY_HMAC_SHA1_96),
            (ENC_AES_CBC, 16, 16, INTEGRITY_HMAC_SHA256_128),
            (ENC_AES_CBC, 24, 16, INTEGRITY_HMAC_SHA384_192),
            (ENC_AES_CBC, 32, 16, INTEGRITY_HMAC_SHA512_256),
        ] {
            let child = ChildSuite {
                encryption,
                encryption_key_len: key_len,
                integrity,
                dh: DH_CURVE25519,
                additional: Vec::new(),
            };
            let child_keys = derive_child_keys(&root, &child, b"in-place").expect("child keys");
            let mut outbound = EspSa::new(&child_keys, true, 5, 6).expect("outbound ESP");
            let mut inbound = EspSa::new(&child_keys, false, 6, 5).expect("inbound ESP");
            let at = 24;
            // The exact budget QueueTx gives an IKEv2 client packet: 24 bytes headroom, 64 tailroom.
            let mut packet = Vec::with_capacity(at + ip.len() + 64);
            packet.resize(at, 0);
            packet.extend_from_slice(&ip);
            let base = packet.as_ptr();
            let capacity = packet.capacity();
            let (sealed, start) = outbound.seal_packet(packet, at).expect("ESP seal");
            assert_eq!(sealed.as_ptr(), base);
            assert_eq!(sealed.capacity(), capacity);
            let mut reference = EspSa::new(&child_keys, true, 5, 6).expect("reference ESP");
            let expected = reference.seal(&ip).expect("reference seal");
            assert_eq!(sealed.len() - start, expected.len());
            assert_eq!(&sealed[start..start + 8], &expected[..8]);
            if integrity == INTEGRITY_NONE {
                assert_eq!(&sealed[start..], expected.as_slice());
            }
            let front_expected = 8 + iv_len;
            assert_eq!(start, at - front_expected);
            let mut sealed = sealed;
            sealed.drain(..start);
            assert_eq!(sealed.as_ptr(), base);
            assert_eq!(sealed.capacity(), capacity);
            let (opened, front) = inbound.open_vec(sealed).expect("ESP open");
            assert_eq!(opened.as_ptr(), base);
            assert_eq!(opened.capacity(), capacity);
            assert_eq!(front, front_expected);
            assert_eq!(&opened[front..], ip.as_slice());
        }
    }

    #[test]
    fn aes_gcm_round_trips_every_key_length() {
        for key in [vec![7u8; 16], vec![7u8; 24], vec![7u8; 32]] {
            let cipher = new_aead(ENC_AES_GCM_16, &key).expect("cipher");
            let nonce = [9u8; 12];
            let mut sealed = b"payload".to_vec();
            cipher.seal(nonce, b"aad", &mut sealed).expect("seal");
            let mut tampered = sealed.clone();
            let last = tampered.len() - 1;
            tampered[last] ^= 1;
            assert!(cipher.open(nonce, b"aad", &mut tampered).is_err());
            let opened = cipher.open(nonce, b"aad", &mut sealed).expect("open");
            assert_eq!(opened, b"payload");
        }
    }

    #[test]
    fn ml_kem_chain_agrees() {
        for method in [KE_MLKEM768, KE_MLKEM1024] {
            let initiator = KemKey::generate(method).expect("initiator ML-KEM");
            let public = initiator.public_data();
            let (response, responder_shared) =
                respond_kem(method, &public).expect("responder encapsulate");
            let initiator_shared = initiator
                .shared_secret(&response)
                .expect("initiator decapsulate");
            assert_eq!(initiator_shared, responder_shared, "method {method}");
            assert_ne!(responder_shared, [] as [u8; 0]);
        }
    }

    #[test]
    fn dh_groups_agree() {
        for group in [
            DH_MODP1024,
            DH_MODP2048,
            DH_MODP3072,
            DH_MODP4096,
            DH_ECP256,
            DH_ECP384,
            DH_ECP521,
            DH_CURVE25519,
        ] {
            let initiator = DhExchange::generate(group).expect("initiator DH");
            let responder = DhExchange::generate(group).expect("responder DH");
            assert_eq!(initiator.group(), group);
            let initiator_public = initiator.public_data().to_vec();
            let responder_public = responder.public_data().to_vec();
            let initiator_shared = initiator
                .shared_secret(&responder_public)
                .expect("initiator secret");
            let responder_shared = responder
                .shared_secret(&initiator_public)
                .expect("responder secret");
            assert_eq!(initiator_shared, responder_shared, "group {group}");
            assert_ne!(initiator_shared, [] as [u8; 0]);
        }
    }
}
