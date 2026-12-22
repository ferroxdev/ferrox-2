#![allow(clippy::many_single_char_names, clippy::similar_names)]

use super::{
    AccessConfig, OriginReader, access_issuer_url, copy_chunked_body_with, edge_roots, header_value,
    read_http_response_head,
};
use crate::json::Json;
use crate::proxy::{Destination, Outbound};
use base64::Engine as _;
use ferrox_core::tls::TlsProvider as _;
use num_bigint::BigUint;
use ring::signature::{self, UnparsedPublicKey};
use std::io::{Read, Write};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

const JWKS_FETCH_TIMEOUT: Duration = Duration::from_secs(10);
const JWKS_REFRESH_COOLDOWN: Duration = Duration::from_secs(10);
const MAX_JWKS_BYTES: usize = 1024 * 1024;

#[derive(Clone)]
enum JwkPublicKey {
    Rsa(Vec<u8>),
    P256(Vec<u8>),
    P384(Vec<u8>),
    P521 { x: BigUint, y: BigUint },
}

#[derive(Clone)]
struct JwkKey {
    kid: String,
    alg: Option<String>,
    key: JwkPublicKey,
}

struct KeyCache {
    keys: Vec<JwkKey>,
    fetched: Option<Instant>,
}

pub(super) struct AccessValidator {
    issuer: String,
    aud_tags: Vec<String>,
    cache: Mutex<KeyCache>,
}

impl AccessValidator {
    pub(super) fn new(access: &AccessConfig) -> Self {
        Self {
            issuer: access_issuer_url(&access.team_name, &access.environment),
            aud_tags: access.aud_tag.clone(),
            cache: Mutex::new(KeyCache {
                keys: Vec::new(),
                fetched: None,
            }),
        }
    }

    pub(super) fn validate(&self, token: &str, outbound: &Outbound) -> Result<(), String> {
        let (header_part, rest) = token
            .split_once('.')
            .ok_or_else(|| "access token is malformed".to_owned())?;
        let (payload_part, signature_part) = rest
            .split_once('.')
            .ok_or_else(|| "access token is malformed".to_owned())?;
        if header_part.is_empty()
            || payload_part.is_empty()
            || signature_part.is_empty()
            || signature_part.contains('.')
        {
            return Err("access token is malformed".to_owned());
        }
        let header_bytes = decode_b64url(header_part)?;
        let header = parse_json_bytes(&header_bytes)?;
        let alg = header
            .get("alg")
            .and_then(Json::as_str)
            .ok_or_else(|| "access token has no algorithm".to_owned())?;
        if !matches!(
            alg,
            "RS256" | "RS384" | "RS512" | "ES256" | "ES384" | "ES512" | "PS256" | "PS384" | "PS512"
        ) {
            return Err("access token algorithm is unsupported".to_owned());
        }
        let kid = header.get("kid").and_then(Json::as_str);
        let payload_bytes = decode_b64url(payload_part)?;
        let payload = parse_json_bytes(&payload_bytes)?;
        if payload.get("iss").and_then(Json::as_str) != Some(self.issuer.as_str()) {
            return Err("access token issuer does not match".to_owned());
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |duration| duration.as_secs());
        let now = i64::try_from(now).unwrap_or(i64::MAX);
        let Some(exp) = payload.get("exp").and_then(Json::as_i64) else {
            return Err("access token has no expiry".to_owned());
        };
        if exp <= now {
            return Err("access token has expired".to_owned());
        }
        if let Some(nbf) = payload.get("nbf").and_then(Json::as_i64)
            && nbf > now
        {
            return Err("access token is not valid yet".to_owned());
        }
        let audiences: Vec<&str> = match payload.get("aud") {
            Some(Json::Str(aud)) => vec![aud.as_str()],
            Some(Json::Arr(items)) => {
                let mut audiences = Vec::with_capacity(items.len());
                for item in items {
                    let Some(aud) = item.as_str() else {
                        return Err("access token audience is malformed".to_owned());
                    };
                    audiences.push(aud);
                }
                audiences
            }
            _ => Vec::new(),
        };
        if !audiences
            .iter()
            .any(|aud| self.aud_tags.iter().any(|tag| tag.as_str() == *aud))
        {
            return Err("access token audience does not match".to_owned());
        }
        let signature = decode_b64url(signature_part)?;
        let signing_input = &token[..header_part.len() + 1 + payload_part.len()];
        self.verify_signature(alg, kid, signing_input.as_bytes(), &signature, outbound)
    }

    fn verify_signature(
        &self,
        alg: &str,
        kid: Option<&str>,
        message: &[u8],
        signature: &[u8],
        outbound: &Outbound,
    ) -> Result<(), String> {
        let mut cache = self
            .cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut refreshed = false;
        if cache.fetched.is_none() {
            cache.keys = fetch_jwks(&self.issuer, outbound)?;
            cache.fetched = Some(Instant::now());
            refreshed = true;
        }
        match verify_keys(&cache.keys, alg, kid, message, signature) {
            Ok(()) => return Ok(()),
            Err(VerifyFailure::BadSignature) => {
                return Err("access token signature is invalid".to_owned());
            }
            Err(VerifyFailure::NoKey) if refreshed => {
                return Err("access token signing key is missing".to_owned());
            }
            Err(VerifyFailure::NoKey) => {}
        }
        let can_refresh = cache
            .fetched
            .is_none_or(|at| at.elapsed() >= JWKS_REFRESH_COOLDOWN);
        if !can_refresh {
            return Err("access token signing key is missing".to_owned());
        }
        cache.keys = fetch_jwks(&self.issuer, outbound)?;
        cache.fetched = Some(Instant::now());
        verify_keys(&cache.keys, alg, kid, message, signature)
            .map_err(|_| "access token signature is invalid".to_owned())
    }
}

fn parse_json_bytes(bytes: &[u8]) -> Result<Json, String> {
    let text = std::str::from_utf8(bytes).map_err(|_| "access token is not utf-8".to_owned())?;
    crate::json::parse(text)
}

fn decode_b64url(value: &str) -> Result<Vec<u8>, String> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(value)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(value))
        .map_err(|_| "access token is not base64url".to_owned())
}

fn fetch_jwks(issuer: &str, outbound: &Outbound) -> Result<Vec<JwkKey>, String> {
    let host = issuer
        .strip_prefix("https://")
        .filter(|host| !host.is_empty())
        .ok_or_else(|| "access issuer is not https".to_owned())?;
    let target = Destination::Name(host.to_owned(), 443);
    let connect = crate::proxy::cloudflared_dial_tcp(outbound, &target, JWKS_FETCH_TIMEOUT)?;
    let _ = connect.set_read_timeout(Some(JWKS_FETCH_TIMEOUT));
    let _ = connect.set_write_timeout(Some(JWKS_FETCH_TIMEOUT));
    let config = ferrox_core::tls::TlsConfig {
        server_name: host.to_owned(),
        alpn: std::sync::Arc::from([b"http/1.1".to_vec()]),
        roots: edge_roots(),
        ..Default::default()
    };
    let mut session = ferrox_core::tls::connect(&config, connect)
        .map_err(|error| format!("access JWKS TLS: {error:?}"))?;
    session
        .handshake()
        .map_err(|error| format!("access JWKS handshake: {error:?}"))?;
    let request = format!(
        "GET /cdn-cgi/access/certs HTTP/1.1\r\nHost: {host}\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
    );
    session
        .write_all(request.as_bytes())
        .map_err(|error| format!("access JWKS request: {error}"))?;
    let mut reader = OriginReader::new(&mut session);
    let (status, headers) = read_http_response_head(&mut reader)?;
    if status != 200 {
        return Err(format!("access JWKS status {status}"));
    }
    let body = read_limited_body(&mut reader, &headers)?;
    parse_jwks(&body)
}

fn read_limited_body(
    reader: &mut OriginReader<'_>,
    headers: &[(String, String)],
) -> Result<Vec<u8>, String> {
    if header_value(headers, "transfer-encoding")
        .is_some_and(|value| value.to_ascii_lowercase().contains("chunked"))
    {
        let mut body = Vec::new();
        let complete = copy_chunked_body_with(reader, |data| {
            if body.len().saturating_add(data.len()) > MAX_JWKS_BYTES {
                return false;
            }
            body.extend_from_slice(data);
            true
        });
        if !complete {
            return Err("access JWKS body is invalid".to_owned());
        }
        return Ok(body);
    }
    if let Some(length) = header_value(headers, "content-length") {
        let length = length
            .trim()
            .parse::<u64>()
            .map_err(|_| "access JWKS length is invalid".to_owned())?;
        let length = usize::try_from(length).map_err(|_| "access JWKS is too large".to_owned())?;
        if length > MAX_JWKS_BYTES {
            return Err("access JWKS is too large".to_owned());
        }
        let mut body = vec![0u8; length];
        reader
            .read_exact(&mut body)
            .map_err(|error| format!("access JWKS body: {error}"))?;
        return Ok(body);
    }
    let mut body = Vec::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => return Ok(body),
            Ok(read) => {
                if body.len().saturating_add(read) > MAX_JWKS_BYTES {
                    return Err("access JWKS is too large".to_owned());
                }
                body.extend_from_slice(&buf[..read]);
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Err(format!("access JWKS body: {error}")),
        }
    }
}

fn parse_jwks(body: &[u8]) -> Result<Vec<JwkKey>, String> {
    let text = std::str::from_utf8(body).map_err(|_| "access JWKS is not utf-8".to_owned())?;
    let root = crate::json::parse(text)?;
    let raw = root
        .get("keys")
        .and_then(Json::as_arr)
        .ok_or_else(|| "access JWKS has no keys".to_owned())?;
    let keys: Vec<JwkKey> = raw.iter().filter_map(parse_jwk).collect();
    if keys.is_empty() {
        return Err("access JWKS has no usable keys".to_owned());
    }
    Ok(keys)
}

fn parse_jwk(value: &Json) -> Option<JwkKey> {
    let kty = value.get("kty")?.as_str()?;
    if value
        .get("use")
        .and_then(Json::as_str)
        .is_some_and(|usage| usage != "sig")
    {
        return None;
    }
    let kid = value
        .get("kid")
        .and_then(Json::as_str)
        .unwrap_or_default()
        .to_owned();
    let alg = value.get("alg").and_then(Json::as_str).map(str::to_owned);
    let key = match kty {
        "RSA" => {
            let n = decode_b64url(value.get("n")?.as_str()?).ok()?;
            let e = decode_b64url(value.get("e")?.as_str()?).ok()?;
            if n.is_empty() || e.is_empty() {
                return None;
            }
            JwkPublicKey::Rsa(rsa_pkcs1_der(&n, &e))
        }
        "EC" => {
            let crv = value.get("crv")?.as_str()?;
            let x = decode_b64url(value.get("x")?.as_str()?).ok()?;
            let y = decode_b64url(value.get("y")?.as_str()?).ok()?;
            match crv {
                "P-256" => JwkPublicKey::P256(ec_point(&x, &y, 32)?),
                "P-384" => JwkPublicKey::P384(ec_point(&x, &y, 48)?),
                "P-521" => {
                    let x = pad_coordinate(&x, 66)?;
                    let y = pad_coordinate(&y, 66)?;
                    let x = BigUint::from_bytes_be(&x);
                    let y = BigUint::from_bytes_be(&y);
                    if !p521_point_on_curve(&x, &y) {
                        return None;
                    }
                    JwkPublicKey::P521 { x, y }
                }
                _ => return None,
            }
        }
        _ => return None,
    };
    Some(JwkKey { kid, alg, key })
}

fn ec_point(x: &[u8], y: &[u8], size: usize) -> Option<Vec<u8>> {
    let x = pad_coordinate(x, size)?;
    let y = pad_coordinate(y, size)?;
    let mut point = Vec::with_capacity(1 + size * 2);
    point.push(4);
    point.extend_from_slice(&x);
    point.extend_from_slice(&y);
    Some(point)
}

fn pad_coordinate(value: &[u8], size: usize) -> Option<Vec<u8>> {
    if value.len() > size {
        return None;
    }
    let mut padded = vec![0u8; size];
    padded[size - value.len()..].copy_from_slice(value);
    Some(padded)
}

fn der_length(length: usize, out: &mut Vec<u8>) {
    if length < 128 {
        out.push(length as u8);
        return;
    }
    let bytes = (length as u64).to_be_bytes();
    let first = bytes.iter().position(|byte| *byte != 0).unwrap_or(7);
    out.push(0x80 | (bytes.len() - first) as u8);
    out.extend_from_slice(&bytes[first..]);
}

fn der_integer(value: &[u8]) -> Vec<u8> {
    let value = value
        .iter()
        .position(|byte| *byte != 0)
        .map_or(&[][..], |at| &value[at..]);
    let value = if value.is_empty() { &[0u8][..] } else { value };
    let pad = value[0] & 0x80 != 0;
    let mut out = Vec::with_capacity(value.len() + 4);
    out.push(0x02);
    der_length(value.len() + usize::from(pad), &mut out);
    if pad {
        out.push(0);
    }
    out.extend_from_slice(value);
    out
}

fn rsa_pkcs1_der(n: &[u8], e: &[u8]) -> Vec<u8> {
    let mut body = der_integer(n);
    body.extend_from_slice(&der_integer(e));
    let mut out = Vec::with_capacity(body.len() + 4);
    out.push(0x30);
    der_length(body.len(), &mut out);
    out.extend_from_slice(&body);
    out
}

enum VerifyFailure {
    NoKey,
    BadSignature,
}

fn verify_keys(
    keys: &[JwkKey],
    alg: &str,
    kid: Option<&str>,
    message: &[u8],
    signature: &[u8],
) -> Result<(), VerifyFailure> {
    let mut matched = false;
    for key in keys {
        if kid.is_some_and(|kid| !key.kid.is_empty() && key.kid != kid) {
            continue;
        }
        if key.alg.as_deref().is_some_and(|key_alg| key_alg != alg) {
            continue;
        }
        matched = true;
        if verify_key(key, alg, message, signature) {
            return Ok(());
        }
    }
    if matched {
        Err(VerifyFailure::BadSignature)
    } else {
        Err(VerifyFailure::NoKey)
    }
}

fn verify_key(key: &JwkKey, alg: &str, message: &[u8], signature: &[u8]) -> bool {
    match (&key.key, alg) {
        (JwkPublicKey::Rsa(pkcs1), "RS256") => verify_ring(
            &signature::RSA_PKCS1_2048_8192_SHA256,
            pkcs1,
            message,
            signature,
        ),
        (JwkPublicKey::Rsa(pkcs1), "RS384") => verify_ring(
            &signature::RSA_PKCS1_2048_8192_SHA384,
            pkcs1,
            message,
            signature,
        ),
        (JwkPublicKey::Rsa(pkcs1), "RS512") => verify_ring(
            &signature::RSA_PKCS1_2048_8192_SHA512,
            pkcs1,
            message,
            signature,
        ),
        (JwkPublicKey::Rsa(pkcs1), "PS256") => verify_ring(
            &signature::RSA_PSS_2048_8192_SHA256,
            pkcs1,
            message,
            signature,
        ),
        (JwkPublicKey::Rsa(pkcs1), "PS384") => verify_ring(
            &signature::RSA_PSS_2048_8192_SHA384,
            pkcs1,
            message,
            signature,
        ),
        (JwkPublicKey::Rsa(pkcs1), "PS512") => verify_ring(
            &signature::RSA_PSS_2048_8192_SHA512,
            pkcs1,
            message,
            signature,
        ),
        (JwkPublicKey::P256(point), "ES256") if signature.len() == 64 => verify_ring(
            &signature::ECDSA_P256_SHA256_FIXED,
            point,
            message,
            signature,
        ),
        (JwkPublicKey::P384(point), "ES384") if signature.len() == 96 => verify_ring(
            &signature::ECDSA_P384_SHA384_FIXED,
            point,
            message,
            signature,
        ),
        (JwkPublicKey::P521 { x, y }, "ES512") if signature.len() == 132 => {
            verify_p521(x, y, message, signature)
        }
        _ => false,
    }
}

fn verify_ring(
    algorithm: &'static dyn signature::VerificationAlgorithm,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> bool {
    UnparsedPublicKey::new(algorithm, public_key)
        .verify(message, signature)
        .is_ok()
}

struct P521Curve {
    p: BigUint,
    a: BigUint,
    b: BigUint,
    n: BigUint,
    gx: BigUint,
    gy: BigUint,
}

fn p521_curve() -> &'static P521Curve {
    static CURVE: OnceLock<P521Curve> = OnceLock::new();
    CURVE.get_or_init(|| {
        let p = (BigUint::from(1u8) << 521u32) - BigUint::from(1u8);
        let a = &p - BigUint::from(3u8);
        let b = BigUint::parse_bytes(
            b"0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00",
            16,
        )
        .expect("P-521 b");
        let n = BigUint::parse_bytes(
            b"01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409",
            16,
        )
        .expect("P-521 n");
        let gx = BigUint::parse_bytes(
            b"00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66",
            16,
        )
        .expect("P-521 gx");
        let gy = BigUint::parse_bytes(
            b"011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650",
            16,
        )
        .expect("P-521 gy");
        P521Curve { p, a, b, n, gx, gy }
    })
}

fn p521_point_on_curve(x: &BigUint, y: &BigUint) -> bool {
    let curve = p521_curve();
    if x >= &curve.p || y >= &curve.p {
        return false;
    }
    let lhs = (y * y) % &curve.p;
    let x2 = (x * x) % &curve.p;
    let x3 = (&x2 * x) % &curve.p;
    let ax = (&curve.a * x) % &curve.p;
    let rhs = (x3 + ax + &curve.b) % &curve.p;
    lhs == rhs
}

fn sub_mod(a: &BigUint, b: &BigUint, p: &BigUint) -> BigUint {
    if a >= b {
        (a - b) % p
    } else {
        p - ((b - a) % p)
    }
}

#[derive(Clone)]
struct Jacobian {
    x: BigUint,
    y: BigUint,
    z: BigUint,
}

fn p521_infinity() -> Jacobian {
    Jacobian {
        x: BigUint::from(0u8),
        y: BigUint::from(1u8),
        z: BigUint::from(0u8),
    }
}

fn p521_double(point: &Jacobian, p: &BigUint) -> Jacobian {
    if point.z == BigUint::from(0u8) || point.y == BigUint::from(0u8) {
        return p521_infinity();
    }
    let z2 = (&point.z * &point.z) % p;
    let gamma = (&point.y * &point.y) % p;
    let beta = (&point.x * &gamma) % p;
    let x_minus = sub_mod(&point.x, &z2, p);
    let x_plus = (&point.x + &z2) % p;
    let alpha = (BigUint::from(3u8) * x_minus % p) * x_plus % p;
    let x3 = sub_mod(
        &((&alpha * &alpha) % p),
        &((BigUint::from(8u8) * &beta) % p),
        p,
    );
    let z3 = (BigUint::from(2u8) * &point.y % p) * &point.z % p;
    let four_beta = (BigUint::from(4u8) * &beta) % p;
    let term = sub_mod(&four_beta, &x3, p);
    let gamma2 = (&gamma * &gamma) % p;
    let y3 = sub_mod(
        &((&alpha * term) % p),
        &((BigUint::from(8u8) * gamma2) % p),
        p,
    );
    Jacobian {
        x: x3,
        y: y3,
        z: z3,
    }
}

fn p521_add(first: &Jacobian, second: &Jacobian, p: &BigUint) -> Jacobian {
    if first.z == BigUint::from(0u8) {
        return second.clone();
    }
    if second.z == BigUint::from(0u8) {
        return first.clone();
    }
    let z1z1 = (&first.z * &first.z) % p;
    let z2z2 = (&second.z * &second.z) % p;
    let u1 = (&first.x * &z2z2) % p;
    let u2 = (&second.x * &z1z1) % p;
    let s1 = ((&first.y * &second.z) % p * &z2z2) % p;
    let s2 = ((&second.y * &first.z) % p * &z1z1) % p;
    if u1 == u2 {
        if s1 == s2 {
            return p521_double(first, p);
        }
        return p521_infinity();
    }
    let h = sub_mod(&u2, &u1, p);
    let i = (BigUint::from(2u8) * &h) % p;
    let i = (&i * &i) % p;
    let j = (&h * &i) % p;
    let r = (BigUint::from(2u8) * sub_mod(&s2, &s1, p)) % p;
    let v = (&u1 * &i) % p;
    let r2 = (&r * &r) % p;
    let two_v = (BigUint::from(2u8) * &v) % p;
    let x3 = sub_mod(&sub_mod(&r2, &j, p), &two_v, p);
    let v_minus_x3 = sub_mod(&v, &x3, p);
    let first_term = (&r * v_minus_x3) % p;
    let second_term = ((BigUint::from(2u8) * &s1) % p * &j) % p;
    let y3 = sub_mod(&first_term, &second_term, p);
    let z_sum = (&first.z + &second.z) % p;
    let z3 = (sub_mod(&sub_mod(&((&z_sum * &z_sum) % p), &z1z1, p), &z2z2, p) * &h) % p;
    Jacobian {
        x: x3,
        y: y3,
        z: z3,
    }
}

fn p521_mul(base: &Jacobian, scalar: &BigUint, p: &BigUint) -> Jacobian {
    let mut result = p521_infinity();
    for byte in scalar.to_bytes_be() {
        for shift in (0..8).rev() {
            result = p521_double(&result, p);
            if (byte >> shift) & 1 == 1 {
                result = p521_add(&result, base, p);
            }
        }
    }
    result
}

fn p521_affine(point: &Jacobian, p: &BigUint) -> Option<(BigUint, BigUint)> {
    if point.z == BigUint::from(0u8) {
        return None;
    }
    let inverse = point.z.modpow(&(p - BigUint::from(2u8)), p);
    let inverse2 = (&inverse * &inverse) % p;
    let inverse3 = (&inverse2 * &inverse) % p;
    Some(((&point.x * &inverse2) % p, (&point.y * &inverse3) % p))
}

fn verify_p521(x: &BigUint, y: &BigUint, message: &[u8], signature: &[u8]) -> bool {
    if signature.len() != 132 || !p521_point_on_curve(x, y) {
        return false;
    }
    let curve = p521_curve();
    let r = BigUint::from_bytes_be(&signature[..66]);
    let s = BigUint::from_bytes_be(&signature[66..]);
    let zero = BigUint::from(0u8);
    if r == zero || r >= curve.n || s == zero || s >= curve.n {
        return false;
    }
    let digest = ring::digest::digest(&ring::digest::SHA512, message);
    let z = BigUint::from_bytes_be(digest.as_ref());
    let w = s.modpow(&(&curve.n - BigUint::from(2u8)), &curve.n);
    let u1 = (&z * &w) % &curve.n;
    let u2 = (&r * &w) % &curve.n;
    let generator = Jacobian {
        x: curve.gx.clone(),
        y: curve.gy.clone(),
        z: BigUint::from(1u8),
    };
    let public = Jacobian {
        x: x.clone(),
        y: y.clone(),
        z: BigUint::from(1u8),
    };
    let first = p521_mul(&generator, &u1, &curve.p);
    let second = p521_mul(&public, &u2, &curve.p);
    let sum = p521_add(&first, &second, &curve.p);
    let Some((result_x, _)) = p521_affine(&sum, &curve.p) else {
        return false;
    };
    (result_x % &curve.n) == r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn p521_verifies_a_jws_signature() {
        let x = BigUint::parse_bytes(
            b"0177d2123547781cd5405a7bcf0356360977cc3f22b2d86052b123030610d9ff35bc6cf1b631ec5b59f4838b6e83898e330dc5f4514383b049c5bb5428e736949f5a",
            16,
        )
        .expect("x");
        let y = BigUint::parse_bytes(
            b"00a8ec6ea7bab58381b3afe8511ef3e396c37791a0ea3d9ad74071f1c372405ee78222dc5c0fcea45273347a77aeca62a97c41cd43a77828e4b78ec640f1705afae8",
            16,
        )
        .expect("y");
        let signature = hex_bytes(
            "007f74cfedae367b3d89572071315e21bbe2390541d23d6f0f490258077a6bb10228f55eb2c5a55d6cebdc70db282f0ece53cb65b6b8093399503c0f3d0ae96ec67c0070a7d17b018a91f465a71e30fcb41cb4b60dc002e0362eca48149103cb3698dd75509272091e514fe879de6350afa2421b9aa83c0cf7e029484728276012b9bddd",
        );
        assert!(verify_p521(&x, &y, b"header.payload", &signature));
        assert!(!verify_p521(&x, &y, b"header.payloaX", &signature));
    }

    #[test]
    fn rsa_jwk_builds_pkcs1_der() {
        let der = rsa_pkcs1_der(&[0x80, 0x01], &[0x01, 0x00, 0x01]);
        assert_eq!(der[0], 0x30);
        assert_eq!(&der[1..5], &[10, 0x02, 3, 0]);
    }

    #[test]
    fn p256_jwk_pads_coordinates() {
        let point = ec_point(&[1], &[2], 32).expect("point");
        assert_eq!(point.len(), 65);
        assert_eq!(&point[1..32], &[0u8; 31]);
        assert_eq!(point[32], 1);
        assert_eq!(point[64], 2);
    }

    fn hex_bytes(text: &str) -> Vec<u8> {
        text.as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| {
                let text = std::str::from_utf8(pair).expect("hex");
                u8::from_str_radix(text, 16).expect("hex")
            })
            .collect()
    }
}
