//! Private keys for user authentication, the host-key verifier, and the parsers both read:
//! unencrypted OpenSSH and PKCS#1 RSA private keys, and one `authorized_keys` line as a pin.

use std::io;

use base64::Engine as _;
use num_bigint::BigUint;
use ring::rand::SystemRandom;
use ring::rsa::{KeyPair as RsaKeyPair, KeyPairComponents, PublicKeyComponents};
use ring::signature::{self, EcdsaKeyPair, Ed25519KeyPair, KeyPair};

use super::wire::{mpint, put_str, rsa_der, take_str, truncated, unsigned};

const OPENSSH_MAGIC: &[u8] = b"openssh-key-v1\0";

pub(super) enum PrivateKey {
    Ed25519 { seed: [u8; 32] },
    Rsa(RsaPrivate),
    EcdsaP256 { d: [u8; 32], q: Vec<u8> },
}

pub(super) struct RsaPrivate {
    n: Vec<u8>,
    e: Vec<u8>,
    d: Vec<u8>,
    p: Vec<u8>,
    q: Vec<u8>,
    q_inv: Vec<u8>,
}

impl PrivateKey {
    pub(super) fn from_ed25519_seed(seed: [u8; 32]) -> Self {
        Self::Ed25519 { seed }
    }

    pub(super) fn parse(text: &[u8]) -> io::Result<Self> {
        let text = std::str::from_utf8(text).map_err(|_| truncated("private key is not UTF-8"))?;
        if let Some(body) = pem_body(text, "OPENSSH PRIVATE KEY") {
            return parse_openssh(&decode_pem(body)?);
        }
        if text.contains("ENCRYPTED") {
            return Err(unsupported("an encrypted private key is not carried"));
        }
        if let Some(body) = pem_body(text, "RSA PRIVATE KEY") {
            return parse_pkcs1(&decode_pem(body)?);
        }
        if pem_body(text, "PRIVATE KEY").is_some() {
            return Err(unsupported(
                "a PKCS#8 private key is not carried; convert it to OpenSSH with ssh-keygen",
            ));
        }
        Err(truncated("private key is not in a carried format"))
    }

    pub(super) fn blob(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            Self::Ed25519 { seed } => {
                let key = Ed25519KeyPair::from_seed_unchecked(seed)
                    .expect("a 32-byte ed25519 seed is valid");
                put_str(&mut out, b"ssh-ed25519");
                put_str(&mut out, key.public_key().as_ref());
            }
            Self::Rsa(key) => {
                put_str(&mut out, b"ssh-rsa");
                put_str(&mut out, &mpint(&key.e));
                put_str(&mut out, &mpint(&key.n));
            }
            Self::EcdsaP256 { q, .. } => {
                put_str(&mut out, b"ecdsa-sha2-nistp256");
                put_str(&mut out, b"nistp256");
                put_str(&mut out, q);
            }
        }
        out
    }

    /// The signature algorithms this key can present, best first. RSA signs only with the
    /// SHA-2 forms: ring does not expose SHA-1 signing, so `ssh-rsa` auth is not carried.
    pub(super) fn algorithms(&self) -> &'static [&'static str] {
        match self {
            Self::Ed25519 { .. } => &["ssh-ed25519"],
            Self::Rsa(_) => &["rsa-sha2-512", "rsa-sha2-256"],
            Self::EcdsaP256 { .. } => &["ecdsa-sha2-nistp256"],
        }
    }

    pub(super) fn sign(&self, algorithm: &str, message: &[u8]) -> io::Result<Vec<u8>> {
        let mut blob = Vec::new();
        match self {
            Self::Ed25519 { seed } => {
                let key = Ed25519KeyPair::from_seed_unchecked(seed)
                    .map_err(|_| truncated("ed25519 seed is invalid"))?;
                put_str(&mut blob, b"ssh-ed25519");
                put_str(&mut blob, key.sign(message).as_ref());
            }
            Self::Rsa(key) => {
                let (padding, name): (&'static dyn signature::RsaEncoding, &[u8]) = match algorithm
                {
                    "rsa-sha2-512" => (&signature::RSA_PKCS1_SHA512, b"rsa-sha2-512"),
                    _ => (&signature::RSA_PKCS1_SHA256, b"rsa-sha2-256"),
                };
                let pair = key.pair()?;
                let mut signature = vec![0u8; pair.public().modulus_len()];
                pair.sign(padding, &SystemRandom::new(), message, &mut signature)
                    .map_err(|_| truncated("RSA signing failed"))?;
                put_str(&mut blob, name);
                put_str(&mut blob, &signature);
            }
            Self::EcdsaP256 { d, q } => {
                let pair = EcdsaKeyPair::from_private_key_and_public_key(
                    &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
                    d,
                    q,
                    &SystemRandom::new(),
                )
                .map_err(|_| truncated("P-256 private key is invalid"))?;
                let signature = pair
                    .sign(&SystemRandom::new(), message)
                    .map_err(|_| truncated("P-256 signing failed"))?;
                let fixed = signature.as_ref();
                let (r, s) = fixed.split_at(fixed.len() / 2);
                let mut ecdsa = Vec::new();
                put_str(&mut ecdsa, &mpint(r));
                put_str(&mut ecdsa, &mpint(s));
                put_str(&mut blob, b"ecdsa-sha2-nistp256");
                put_str(&mut blob, &ecdsa);
            }
        }
        Ok(blob)
    }
}

impl RsaPrivate {
    fn pair(&self) -> io::Result<RsaKeyPair> {
        let p = BigUint::from_bytes_be(&self.p);
        let q = BigUint::from_bytes_be(&self.q);
        let d = BigUint::from_bytes_be(&self.d);
        let d_p = crt_exponent(&d, &p)?;
        let d_q = crt_exponent(&d, &q)?;
        RsaKeyPair::from_components(&KeyPairComponents {
            public_key: PublicKeyComponents {
                n: self.n.as_slice(),
                e: self.e.as_slice(),
            },
            d: self.d.as_slice(),
            p: self.p.as_slice(),
            q: self.q.as_slice(),
            dP: d_p.as_slice(),
            dQ: d_q.as_slice(),
            qInv: self.q_inv.as_slice(),
        })
        .map_err(|_| truncated("RSA private key components are invalid"))
    }
}

fn crt_exponent(d: &BigUint, prime: &BigUint) -> io::Result<Vec<u8>> {
    if prime <= &BigUint::from(1u32) {
        return Err(truncated("RSA prime is not greater than one"));
    }
    let modulus = prime - BigUint::from(1u32);
    Ok((d % modulus).to_bytes_be())
}

fn decode_pem(body: &str) -> io::Result<Vec<u8>> {
    let compact: String = body
        .chars()
        .filter(|character| !character.is_ascii_whitespace())
        .collect();
    base64::engine::general_purpose::STANDARD
        .decode(compact)
        .map_err(|_| truncated("private key is not base64"))
}

fn pem_body<'a>(text: &'a str, label: &str) -> Option<&'a str> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let start = text.find(&begin)? + begin.len();
    let stop = text[start..].find(&end)? + start;
    Some(text[start..stop].trim())
}

fn parse_openssh(der: &[u8]) -> io::Result<PrivateKey> {
    let Some(rest) = der.strip_prefix(OPENSSH_MAGIC) else {
        return Err(truncated("not an OpenSSH private key"));
    };
    let mut at = 0;
    let cipher = take_str(rest, &mut at)?;
    let kdf = take_str(rest, &mut at)?;
    let _options = take_str(rest, &mut at)?;
    if cipher != b"none" || kdf != b"none" {
        return Err(unsupported(
            "an encrypted OpenSSH private key is not carried; decrypt it with ssh-keygen",
        ));
    }
    let count = super::wire::take_u32(rest, &mut at)?;
    if count != 1 {
        return Err(truncated("OpenSSH private key holds more than one key"));
    }
    let _public = take_str(rest, &mut at)?;
    let private = take_str(rest, &mut at)?;
    let mut at = 0;
    let check = super::wire::take_u32(private, &mut at)?;
    if super::wire::take_u32(private, &mut at)? != check {
        return Err(truncated("OpenSSH private key check bytes differ"));
    }
    let kind = take_str(private, &mut at)?.to_vec();
    match kind.as_slice() {
        b"ssh-ed25519" => {
            let _public = take_str(private, &mut at)?;
            let secret = take_str(private, &mut at)?;
            let seed: [u8; 32] = secret
                .get(..32)
                .ok_or_else(|| truncated("ed25519 secret is short"))?
                .try_into()
                .map_err(|_| truncated("ed25519 secret width"))?;
            Ok(PrivateKey::Ed25519 { seed })
        }
        b"ssh-rsa" => Ok(PrivateKey::Rsa(RsaPrivate {
            n: unsigned(take_str(private, &mut at)?).to_vec(),
            e: unsigned(take_str(private, &mut at)?).to_vec(),
            d: unsigned(take_str(private, &mut at)?).to_vec(),
            q_inv: unsigned(take_str(private, &mut at)?).to_vec(),
            p: unsigned(take_str(private, &mut at)?).to_vec(),
            q: unsigned(take_str(private, &mut at)?).to_vec(),
        })),
        b"ecdsa-sha2-nistp256" => {
            let _curve = take_str(private, &mut at)?;
            let q = take_str(private, &mut at)?.to_vec();
            let d = left_pad(unsigned(take_str(private, &mut at)?), 32)?;
            Ok(PrivateKey::EcdsaP256 { d, q })
        }
        other => Err(unsupported_owned(format!(
            "the private key type {} is not carried",
            String::from_utf8_lossy(other)
        ))),
    }
}

fn left_pad(value: &[u8], width: usize) -> io::Result<[u8; 32]> {
    let mut out = [0u8; 32];
    if value.len() > width {
        return Err(truncated("P-256 secret is longer than its field"));
    }
    out[width - value.len()..].copy_from_slice(value);
    Ok(out)
}

#[allow(clippy::many_single_char_names)]
fn parse_pkcs1(der: &[u8]) -> io::Result<PrivateKey> {
    let (tag, body, _) = der_item(der)?;
    if tag != 0x30 {
        return Err(truncated("PKCS#1 key is not a sequence"));
    }
    let mut at = 0;
    let (version_tag, version, used) = der_item(body)?;
    if version_tag != 0x02 || version != [0u8].as_slice() {
        return Err(truncated("PKCS#1 key is not version zero"));
    }
    at += used;
    let field = |at: &mut usize| -> io::Result<Vec<u8>> {
        let (tag, value, used) = der_item(&body[*at..])?;
        if tag != 0x02 {
            return Err(truncated("PKCS#1 key holds a non-integer"));
        }
        *at += used;
        Ok(unsigned(value).to_vec())
    };
    let n = field(&mut at)?;
    let e = field(&mut at)?;
    let d = field(&mut at)?;
    let p = field(&mut at)?;
    let q = field(&mut at)?;
    let _d_p = field(&mut at)?;
    let _d_q = field(&mut at)?;
    let q_inv = field(&mut at)?;
    Ok(PrivateKey::Rsa(RsaPrivate {
        n,
        e,
        d,
        p,
        q,
        q_inv,
    }))
}

/// One DER TLV: the tag, its contents, and how many bytes the whole item spans.
fn der_item(bytes: &[u8]) -> io::Result<(u8, &[u8], usize)> {
    let tag = *bytes
        .first()
        .ok_or_else(|| truncated("DER item is empty"))?;
    let first = *bytes
        .get(1)
        .ok_or_else(|| truncated("DER length is missing"))?;
    let (length, header) = if first & 0x80 == 0 {
        (usize::from(first), 2)
    } else {
        let count = usize::from(first & 0x7f);
        let mut length = 0usize;
        for index in 0..count {
            let byte = *bytes
                .get(2 + index)
                .ok_or_else(|| truncated("DER length is short"))?;
            length = length
                .checked_mul(256)
                .and_then(|length| length.checked_add(usize::from(byte)))
                .ok_or_else(|| truncated("DER length overflows"))?;
        }
        (length, 2 + count)
    };
    let end = header
        .checked_add(length)
        .ok_or_else(|| truncated("DER length overflows"))?;
    let body = bytes
        .get(header..end)
        .ok_or_else(|| truncated("DER body is short"))?;
    Ok((tag, body, end))
}

/// The wire blob of every `authorized_keys` line, or a refusal naming the line.
pub(super) fn authorized_keys(text: &str) -> Result<Vec<Vec<u8>>, String> {
    let mut keys = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields = authorized_key_fields(line);
        let mut encoded = None;
        for (at, token) in fields.iter().enumerate() {
            if is_key_type(token) {
                encoded = Some(
                    fields
                        .get(at + 1)
                        .copied()
                        .ok_or_else(|| format!("host key line names {token} with no key"))?,
                );
                break;
            }
        }
        let encoded = encoded.ok_or_else(|| "host key line names no key type".to_owned())?;
        let blob = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .map_err(|_| "host key is not base64".to_owned())?;
        keys.push(blob);
    }
    if keys.is_empty() {
        return Err("host_key carries no key".to_owned());
    }
    Ok(keys)
}

/// Split an `authorized_keys` line on whitespace outside double quotes, so a quoted option keeps its spaces.
fn authorized_key_fields(line: &str) -> Vec<&str> {
    let bytes = line.as_bytes();
    let mut fields = Vec::new();
    let mut start = 0;
    let mut quoted = false;
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'"' => quoted = !quoted,
            b'\\' if quoted => index += 1,
            b' ' | b'\t' if !quoted => {
                if start < index {
                    fields.push(&line[start..index]);
                }
                start = index + 1;
            }
            _ => {}
        }
        index += 1;
    }
    if start < line.len() {
        fields.push(&line[start..]);
    }
    fields
}

fn is_key_type(token: &str) -> bool {
    token.starts_with("ssh-") || token.starts_with("ecdsa-") || token.starts_with("sk-")
}

/// Check one server host key and its signature over the exchange hash.
pub(super) fn verify_host_key(
    key: &[u8],
    algorithm: &str,
    signature_blob: &[u8],
    message: &[u8],
) -> io::Result<()> {
    let mut at = 0;
    let key_type = take_str(key, &mut at)?;
    let (public, verifier): (Vec<u8>, &'static dyn signature::VerificationAlgorithm) =
        match key_type {
            b"ssh-rsa" => {
                let e = take_str(key, &mut at)?;
                let n = take_str(key, &mut at)?;
                let verifier = match algorithm {
                    "rsa-sha2-512" => &signature::RSA_PKCS1_2048_8192_SHA512,
                    "rsa-sha2-256" => &signature::RSA_PKCS1_2048_8192_SHA256,
                    "ssh-rsa" => &signature::RSA_PKCS1_2048_8192_SHA1_FOR_LEGACY_USE_ONLY,
                    other => {
                        return Err(unsupported_owned(format!(
                            "the host key algorithm {other} does not match an RSA key"
                        )));
                    }
                };
                (rsa_der(n, e), verifier)
            }
            b"ssh-ed25519" => (take_str(key, &mut at)?.to_vec(), &signature::ED25519),
            b"ecdsa-sha2-nistp256" => {
                let _curve = take_str(key, &mut at)?;
                (
                    take_str(key, &mut at)?.to_vec(),
                    &signature::ECDSA_P256_SHA256_FIXED,
                )
            }
            other => {
                return Err(unsupported_owned(format!(
                    "the host key type {} is not carried",
                    String::from_utf8_lossy(other)
                )));
            }
        };
    let mut at = 0;
    let signed_algorithm = take_str(signature_blob, &mut at)?;
    let signature = take_str(signature_blob, &mut at)?;
    if signed_algorithm != algorithm.as_bytes() {
        return Err(truncated("the host key signature names another algorithm"));
    }
    let signature = if algorithm == "ecdsa-sha2-nistp256" {
        ecdsa_ssh_to_fixed(signature)?
    } else {
        signature.to_vec()
    };
    signature::UnparsedPublicKey::new(verifier, public)
        .verify(message, &signature)
        .map_err(|_| truncated("the host key signature is invalid"))
}

fn ecdsa_ssh_to_fixed(blob: &[u8]) -> io::Result<Vec<u8>> {
    let mut at = 0;
    let r = unsigned(take_str(blob, &mut at)?);
    let s = unsigned(take_str(blob, &mut at)?);
    let mut out = vec![0u8; 64];
    if r.len() > 32 || s.len() > 32 {
        return Err(truncated("P-256 signature is wider than its field"));
    }
    out[32 - r.len()..32].copy_from_slice(r);
    out[64 - s.len()..].copy_from_slice(s);
    Ok(out)
}

pub(super) fn unsupported(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, message)
}

pub(super) fn unsupported_owned(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, message)
}

#[cfg(test)]
mod tests {
    use super::super::wire::{put_str, put_u32};
    use super::*;
    use ring::signature::KeyPair;
    use std::io;

    fn openssh_key(cipher: &str, kdf: &str) -> (Vec<u8>, Vec<u8>) {
        let key = Ed25519KeyPair::from_seed_unchecked(&[9u8; 32]).expect("seed");
        let mut public = Vec::new();
        put_str(&mut public, b"ssh-ed25519");
        put_str(&mut public, key.public_key().as_ref());
        let mut private = Vec::new();
        let check = 0x1122_3344u32;
        put_u32(&mut private, check);
        put_u32(&mut private, check);
        put_str(&mut private, b"ssh-ed25519");
        put_str(&mut private, key.public_key().as_ref());
        let mut secret = Vec::new();
        secret.extend_from_slice(&[9u8; 32]);
        secret.extend_from_slice(key.public_key().as_ref());
        put_str(&mut private, &secret);
        let mut blob = Vec::new();
        blob.extend_from_slice(OPENSSH_MAGIC);
        put_str(&mut blob, cipher.as_bytes());
        put_str(&mut blob, kdf.as_bytes());
        put_str(&mut blob, b"");
        put_u32(&mut blob, 1);
        put_str(&mut blob, &public);
        put_str(&mut blob, &private);
        (blob, public)
    }

    fn pem(body: &[u8]) -> String {
        let encoded = base64::engine::general_purpose::STANDARD.encode(body);
        let dashes = "-----";
        let mut out = String::new();
        out.push_str(dashes);
        out.push_str("BEGIN OPENSSH PRIVATE KEY");
        out.push_str(dashes);
        out.push('\n');
        for chunk in encoded.as_bytes().chunks(64) {
            out.push_str(std::str::from_utf8(chunk).expect("base64 is ASCII"));
            out.push('\n');
        }
        out.push_str(dashes);
        out.push_str("END OPENSSH PRIVATE KEY");
        out.push_str(dashes);
        out.push('\n');
        out
    }

    fn ed25519() -> (Ed25519KeyPair, Vec<u8>) {
        let key = Ed25519KeyPair::from_seed_unchecked(&[7u8; 32]).expect("seed");
        let mut blob = Vec::new();
        put_str(&mut blob, b"ssh-ed25519");
        put_str(&mut blob, key.public_key().as_ref());
        (key, blob)
    }

    fn signature(algorithm: &[u8], bytes: &[u8]) -> Vec<u8> {
        let mut blob = Vec::new();
        put_str(&mut blob, algorithm);
        put_str(&mut blob, bytes);
        blob
    }

    #[test]
    fn an_unencrypted_openssh_key_parses_to_its_public_blob() {
        let (body, public) = openssh_key("none", "none");
        let key = PrivateKey::parse(pem(&body).as_bytes()).expect("parses");
        assert_eq!(key.blob(), public);
        let message = b"userauth signature";
        let signed = key.sign("ssh-ed25519", message).expect("signs");
        verify_host_key(&public, "ssh-ed25519", &signed, message).expect("verifies");
    }

    #[test]
    fn an_encrypted_openssh_key_is_refused() {
        let (body, _) = openssh_key("aes256-ctr", "bcrypt");
        let Err(error) = PrivateKey::parse(pem(&body).as_bytes()) else {
            panic!("encrypted key parsed");
        };
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
        assert!(error.to_string().contains("encrypted"));
    }

    #[test]
    fn an_authorized_keys_line_drops_options_and_keeps_the_key() {
        let (_, blob) = ed25519();
        let encoded = base64::engine::general_purpose::STANDARD.encode(&blob);
        let text = format!("# pinned\nno-pty,no-agent-forwarding ssh-ed25519 {encoded} comment\n");
        assert_eq!(authorized_keys(&text), Ok(vec![blob]));
        assert!(authorized_keys("ssh-ed25519\n").is_err());
        assert!(authorized_keys(&format!("{encoded}\n")).is_err());
    }

    #[test]
    fn a_quoted_option_keeps_its_spaces_and_its_key_type_word() {
        let (_, blob) = ed25519();
        let encoded = base64::engine::general_purpose::STANDARD.encode(&blob);
        let text = format!("command=\"echo ssh-ed25519\",no-pty ssh-ed25519 {encoded} comment\n");
        assert_eq!(authorized_keys(&text), Ok(vec![blob]));
    }

    #[test]
    fn an_ed25519_host_key_signature_verifies() {
        let (key, blob) = ed25519();
        let message = b"the exchange hash";
        let signed = signature(b"ssh-ed25519", key.sign(message).as_ref());
        verify_host_key(&blob, "ssh-ed25519", &signed, message).expect("verifies");
        assert!(verify_host_key(&blob, "ssh-ed25519", &signed, b"another hash").is_err());
    }

    #[test]
    fn a_wrong_host_key_algorithm_is_refused() {
        let (_, blob) = ed25519();
        let signed = signature(b"ssh-ed25519", &[0u8; 64]);
        assert_eq!(
            verify_host_key(&blob, "ecdsa-sha2-nistp256", &signed, b"hash")
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
    }
}
