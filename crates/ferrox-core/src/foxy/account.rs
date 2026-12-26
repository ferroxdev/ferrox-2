//! Foxy's account authorisation — Firefox Accounts in, a Guardian proxy pass out — as arithmetic over bytes (stretched password, Hawk MAC, request bodies, expiry) provable against the RFCs without a socket, and nothing here formats or prints a credential.

use std::borrow::Cow;
use std::sync::OnceLock;

use crate::b64;
use crate::foxy::inline::{InlineBytes, InlineWriter};
use ring::{digest, hmac, pbkdf2};

/// The OAuth origin serves the same account routes without the Fastly pat wall the API origin now answers with a bare 406.
pub const FXA_SERVER: &str = "https://oauth.accounts.firefox.com/v1";
pub const GUARDIAN_SERVER: &str = "https://vpn.mozilla.org";
pub const FXA_CLIENT_ID: &str = "5882386c6d801776";
pub const OAUTH_SCOPE: &str = "profile https://identity.mozilla.com/apps/vpn";
pub const PROTOCOL: &str = "identity.mozilla.com/picl/v1/";

/// Mozilla raised the `FxA` stretch after 2023, so a client sending 1000 may stop working and the round count is named once here rather than at each call.
pub const STRETCH_ROUNDS: u32 = 1_000;
pub const STRETCH_LEN: usize = 32;
pub const HAWK_KEY_LEN: usize = 32;

/// The stretched password the login carries: PBKDF2 over the password salted with the account and protocol, then HKDF to a fixed width.
#[must_use]
pub fn auth_pw(email: &str, password: &str) -> String {
    const PREFIX: &[u8] = b"quickStretch:";
    let mut quick = [0u8; STRETCH_LEN];
    let needed = PROTOCOL.len() + PREFIX.len() + email.len();
    let mut stack = [0u8; 512];
    let salt: Cow<'_, [u8]> = if needed <= stack.len() {
        let mut at = 0usize;
        stack[at..at + PROTOCOL.len()].copy_from_slice(PROTOCOL.as_bytes());
        at += PROTOCOL.len();
        stack[at..at + PREFIX.len()].copy_from_slice(PREFIX);
        at += PREFIX.len();
        stack[at..at + email.len()].copy_from_slice(email.as_bytes());
        Cow::Borrowed(&stack[..needed])
    } else {
        let mut salt = Vec::with_capacity(needed);
        salt.extend_from_slice(PROTOCOL.as_bytes());
        salt.extend_from_slice(PREFIX);
        salt.extend_from_slice(email.as_bytes());
        Cow::Owned(salt)
    };
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        core::num::NonZeroU32::new(STRETCH_ROUNDS).unwrap_or(core::num::NonZeroU32::MIN),
        salt.as_ref(),
        password.as_bytes(),
        &mut quick,
    );
    let prk = hkdf_extract_no_salt(&quick);
    hex_encode(&hkdf_expand_array::<32>(&prk, AUTH_PW))
}

const NO_SALT: [u8; 32] = [0u8; 32];
const AUTH_PW: &[u8] = b"identity.mozilla.com/picl/v1/authPW";
const SESSION_TOKEN: &[u8] = b"identity.mozilla.com/picl/v1/sessionToken";
static NO_SALT_KEY: OnceLock<hmac::Key> = OnceLock::new();

/// HKDF-SHA256 extract: one HMAC, because that is all it is.
#[must_use]
pub fn hkdf_extract(ikm: &[u8], salt: &[u8]) -> [u8; 32] {
    let key = hmac::Key::new(hmac::HMAC_SHA256, salt);
    let tag = hmac::sign(&key, ikm);
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

#[inline]
fn no_salt_key() -> &'static hmac::Key {
    NO_SALT_KEY.get_or_init(|| hmac::Key::new(hmac::HMAC_SHA256, &NO_SALT))
}

fn hkdf_extract_no_salt(ikm: &[u8]) -> [u8; 32] {
    let tag = hmac::sign(no_salt_key(), ikm);
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

/// Hawk credentials from a session token: the id is the expansion's first half in hex, the MAC key its second half.
#[must_use]
pub fn hawk_credentials(session_token: &str) -> Option<(String, [u8; HAWK_KEY_LEN])> {
    let bytes = session_token.as_bytes();
    match bytes.len() {
        64 => {
            if let Some(raw) = crate::hex::decode_into::<32>(bytes) {
                return hawk_credentials_from(&raw);
            }
        }
        128 => {
            if let Some(raw) = crate::hex::decode_into::<64>(bytes) {
                return hawk_credentials_from(&raw);
            }
        }
        256 => {
            if let Some(raw) = crate::hex::decode_into::<128>(bytes) {
                return hawk_credentials_from(&raw);
            }
        }
        _ => {}
    }
    if bytes.len() / 2 > 256 {
        let mut ctx = hmac::Context::with_key(no_salt_key());
        let mut chunk = [0u8; 64];
        let mut filled = 0usize;
        let mut len = 0usize;
        for pair in bytes.as_chunks::<2>().0 {
            if let (Some(hi), Some(lo)) = (crate::hex::digit(pair[0]), crate::hex::digit(pair[1])) {
                chunk[filled] = (hi << 4) | lo;
                filled += 1;
                len += 1;
                if filled == chunk.len() {
                    ctx.update(&chunk);
                    filled = 0;
                }
            }
        }
        if filled != 0 {
            ctx.update(&chunk[..filled]);
        }
        if len < 32 {
            return None;
        }
        let tag = ctx.sign();
        let mut prk = [0u8; 32];
        prk.copy_from_slice(tag.as_ref());
        return hawk_credentials_from_prk(&prk);
    }
    let mut raw = [std::mem::MaybeUninit::<u8>::uninit(); 256];
    let mut len = 0usize;
    for pair in bytes.as_chunks::<2>().0 {
        let (Some(hi), Some(lo)) = (crate::hex::digit(pair[0]), crate::hex::digit(pair[1])) else {
            continue;
        };
        raw[len] = std::mem::MaybeUninit::new((hi << 4) | lo);
        len += 1;
    }
    let raw = unsafe { std::slice::from_raw_parts(raw.as_ptr().cast::<u8>(), len) };
    hawk_credentials_from(raw)
}

fn hawk_credentials_from(raw: &[u8]) -> Option<(String, [u8; HAWK_KEY_LEN])> {
    if raw.len() < 32 {
        return None;
    }
    let prk = hkdf_extract_no_salt(raw);
    hawk_credentials_from_prk(&prk)
}

fn hawk_credentials_from_prk(prk: &[u8; 32]) -> Option<(String, [u8; HAWK_KEY_LEN])> {
    let expanded = hkdf_expand_array::<64>(prk, SESSION_TOKEN);
    Some((
        hex_encode(&expanded[..32]),
        <[u8; HAWK_KEY_LEN]>::try_from(&expanded[32..]).ok()?,
    ))
}

#[must_use]
pub fn hex_to_bytes(hex: &str) -> Vec<u8> {
    let bytes = hex.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        if let (Some(hi), Some(lo)) = (crate::hex::digit(pair[0]), crate::hex::digit(pair[1])) {
            out.push((hi << 4) | lo);
        }
    }
    out
}

#[must_use]
pub fn hex_encode(bytes: &[u8]) -> String {
    crate::hex::encode(bytes)
}

macro_rules! hkdf_tag {
    ($key:expr, $chained:expr, $previous:expr, $info:expr, $index:expr) => {{
        let key: &hmac::Key = $key;
        let chained: bool = $chained;
        let previous: &mut [u8; 32] = $previous;
        let info: &[u8] = $info;
        let index: u8 = $index;
        let needed = info.len() + 1;
        if needed + 32 <= 256 {
            let mut block = [std::mem::MaybeUninit::<u8>::uninit(); 256];
            let ptr = block.as_mut_ptr().cast::<u8>();
            let at = if chained {
                unsafe {
                    std::ptr::copy_nonoverlapping(previous.as_ptr(), ptr, 32);
                }
                32
            } else {
                0
            };
            unsafe {
                std::ptr::copy_nonoverlapping(info.as_ptr(), ptr.add(at), info.len());
                *ptr.add(at + needed - 1) = index;
                let data = std::slice::from_raw_parts(ptr, at + needed);
                previous.copy_from_slice(hmac::sign(key, data).as_ref());
            }
        } else {
            hkdf_tag_heap(key, chained, previous, info, index);
        }
    }};
}

/// HKDF-SHA256 expand: one HMAC per output block, chained.
#[must_use]
pub fn hkdf_expand(prk: &[u8], info: &[u8], want: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(want);
    let key = hmac::Key::new(hmac::HMAC_SHA256, prk);
    // `T(0)` is empty, not a block of zeros: only the blocks after the first carry the one before them.
    let mut previous = [0u8; 32];
    let full = want / 32;
    let remainder = want % 32;
    for index in 1..=full {
        hkdf_tag!(
            &key,
            index > 1,
            &mut previous,
            info,
            u8::try_from(index).unwrap_or(255)
        );
        out.extend_from_slice(&previous);
    }
    if remainder > 0 {
        let index = full + 1;
        hkdf_tag!(
            &key,
            index > 1,
            &mut previous,
            info,
            u8::try_from(index).unwrap_or(255)
        );
        out.extend_from_slice(&previous[..remainder]);
    }
    out
}

fn hkdf_expand_array<const N: usize>(prk: &[u8], info: &[u8]) -> [u8; N] {
    let mut out = std::mem::MaybeUninit::<[u8; N]>::uninit();
    let ptr = out.as_mut_ptr().cast::<u8>();
    let key = hmac::Key::new(hmac::HMAC_SHA256, prk);
    let mut previous = [0u8; 32];
    let mut at = 0usize;
    for index in 1..=N.div_ceil(32) {
        hkdf_tag!(
            &key,
            index > 1,
            &mut previous,
            info,
            u8::try_from(index).unwrap_or(255)
        );
        let take = if N - at >= 32 { 32 } else { N - at };
        unsafe {
            std::ptr::copy_nonoverlapping(previous.as_ptr(), ptr.add(at), take);
        }
        at += take;
    }
    unsafe { out.assume_init() }
}

#[cold]
fn hkdf_tag_heap(key: &hmac::Key, chained: bool, previous: &mut [u8; 32], info: &[u8], index: u8) {
    let mut ctx = hmac::Context::with_key(key);
    if chained {
        ctx.update(previous);
    }
    ctx.update(info);
    ctx.update(&[index]);
    previous.copy_from_slice(ctx.sign().as_ref());
}

/// The Hawk header: `body` hashes under a fixed prefix into it only when there is a body — a hash field versus none, the difference the two grants rely on.
#[must_use]
pub fn hawk_payload_hash(body: &[u8]) -> String {
    if body.is_empty() {
        return String::new();
    }
    let mut encoded = [0u8; 44];
    hawk_payload_hash_into(body, &mut encoded).to_owned()
}

fn hawk_payload_hash_into<'a>(body: &[u8], out: &'a mut [u8; 44]) -> &'a str {
    if body.is_empty() {
        return "";
    }
    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(b"hawk.1.payload\napplication/json\n");
    ctx.update(body);
    ctx.update(b"\n");
    let digest = ctx.finish();
    let bytes: &[u8] = digest.as_ref();
    let length = b64::encode_parts_into(&[bytes], &mut out[..])
        .expect("44 bytes hold a 32-byte SHA-256 digest");
    std::str::from_utf8(&out[..length]).expect("base64 output is ASCII")
}

/// The normalised string the MAC signs: ten lines, the last of them empty, and the payload hash empty or not.
#[must_use]
pub fn hawk_normalised(
    method: &str,
    path: &str,
    host: &str,
    port: u16,
    body: &[u8],
    timestamp: u64,
    nonce: &str,
) -> String {
    let mut encoded = [0u8; 44];
    let hash = hawk_payload_hash_into(body, &mut encoded);
    hawk_normalised_with_hash(method, path, host, port, timestamp, nonce, hash)
}

fn hawk_normalised_with_hash(
    method: &str,
    path: &str,
    host: &str,
    port: u16,
    timestamp: u64,
    nonce: &str,
    hash: &str,
) -> String {
    let mut out = String::with_capacity(
        "hawk.1.header\n".len()
            + decimal_len(timestamp)
            + 1
            + nonce.len()
            + 1
            + method.len()
            + 1
            + path.len()
            + 1
            + host.len()
            + 1
            + decimal_len(u64::from(port))
            + 1
            + hash.len()
            + 2,
    );
    out.push_str("hawk.1.header\n");
    push_u64(&mut out, timestamp);
    out.push('\n');
    out.push_str(nonce);
    out.push('\n');
    push_ascii_upper(&mut out, method);
    out.push('\n');
    out.push_str(path);
    out.push('\n');
    push_ascii_lower(&mut out, host);
    out.push('\n');
    push_u64(&mut out, u64::from(port));
    out.push('\n');
    out.push_str(hash);
    out.push_str("\n\n");
    out
}

const fn decimal_len(mut value: u64) -> usize {
    let mut digits = 1;
    while value >= 10 {
        value /= 10;
        digits += 1;
    }
    digits
}

fn decimal_digits(mut value: u64, digits: &mut [u8; 20]) -> &[u8] {
    let mut at = digits.len();
    loop {
        at -= 1;
        digits[at] = b'0' + u8::try_from(value % 10).unwrap_or(0);
        value /= 10;
        if value == 0 {
            break;
        }
    }
    &digits[at..]
}

fn push_u64(out: &mut String, value: u64) {
    let mut digits = [0u8; 20];
    out.push_str(
        std::str::from_utf8(decimal_digits(value, &mut digits)).expect("decimal digits are ASCII"),
    );
}

fn update_u64(ctx: &mut hmac::Context, value: u64) {
    let mut digits = [0u8; 20];
    ctx.update(decimal_digits(value, &mut digits));
}

fn push_ascii_upper(out: &mut String, value: &str) {
    if !value.bytes().any(|byte| byte.is_ascii_lowercase()) {
        out.push_str(value);
        return;
    }
    for ch in value.chars() {
        out.push(ch.to_ascii_uppercase());
    }
}

fn push_ascii_lower(out: &mut String, value: &str) {
    if !value.bytes().any(|byte| byte.is_ascii_uppercase()) {
        out.push_str(value);
        return;
    }
    for ch in value.chars() {
        out.push(ch.to_ascii_lowercase());
    }
}

fn update_ascii_upper(ctx: &mut hmac::Context, value: &str) {
    if !value.bytes().any(|byte| byte.is_ascii_lowercase()) {
        ctx.update(value.as_bytes());
        return;
    }
    update_ascii_case(ctx, value, true);
}

fn update_ascii_lower(ctx: &mut hmac::Context, value: &str) {
    if !value.bytes().any(|byte| byte.is_ascii_uppercase()) {
        ctx.update(value.as_bytes());
        return;
    }
    update_ascii_case(ctx, value, false);
}

fn update_ascii_case(ctx: &mut hmac::Context, value: &str, upper: bool) {
    let mut buf = [0u8; 64];
    let mut at = 0usize;
    if value.is_ascii() {
        for &byte in value.as_bytes() {
            buf[at] = if upper {
                byte.to_ascii_uppercase()
            } else {
                byte.to_ascii_lowercase()
            };
            at += 1;
            if at == buf.len() {
                ctx.update(&buf);
                at = 0;
            }
        }
    } else {
        for ch in value.chars() {
            let mapped = if upper {
                ch.to_ascii_uppercase()
            } else {
                ch.to_ascii_lowercase()
            };
            let mut encoded = [0u8; 4];
            let bytes = mapped.encode_utf8(&mut encoded).as_bytes();
            if at + bytes.len() > buf.len() {
                ctx.update(&buf[..at]);
                at = 0;
            }
            buf[at..at + bytes.len()].copy_from_slice(bytes);
            at += bytes.len();
        }
    }
    if at > 0 {
        ctx.update(&buf[..at]);
    }
}

/// One request's worth of what Hawk signs: where it went and what it carried.
#[derive(Debug, Clone)]
pub struct Signed<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub host: &'a str,
    pub port: u16,
    pub body: &'a [u8],
    pub timestamp: u64,
    pub nonce: &'a str,
}

impl Signed<'_> {
    #[must_use]
    pub fn normalised(&self) -> String {
        hawk_normalised(
            self.method,
            self.path,
            self.host,
            self.port,
            self.body,
            self.timestamp,
            self.nonce,
        )
    }

    fn hawk_mac(&self, hash: &str, key: &hmac::Key) -> hmac::Tag {
        let mut ctx = hmac::Context::with_key(key);
        ctx.update(b"hawk.1.header\n");
        update_u64(&mut ctx, self.timestamp);
        ctx.update(b"\n");
        ctx.update(self.nonce.as_bytes());
        ctx.update(b"\n");
        update_ascii_upper(&mut ctx, self.method);
        ctx.update(b"\n");
        ctx.update(self.path.as_bytes());
        ctx.update(b"\n");
        update_ascii_lower(&mut ctx, self.host);
        ctx.update(b"\n");
        update_u64(&mut ctx, u64::from(self.port));
        ctx.update(b"\n");
        ctx.update(hash.as_bytes());
        ctx.update(b"\n\n");
        ctx.sign()
    }

    #[must_use]
    pub fn header(&self, token_id: &str, mac_key: &[u8; HAWK_KEY_LEN]) -> String {
        let mut encoded = [0u8; 44];
        let hash = hawk_payload_hash_into(self.body, &mut encoded);
        let key = hmac::Key::new(hmac::HMAC_SHA256, mac_key);
        let tag = self.hawk_mac(hash, &key);
        let tag_bytes: &[u8] = tag.as_ref();
        let mut mac_buf = [0u8; 44];
        let mac_len = b64::encode_into(tag_bytes, &mut mac_buf).expect("HMAC fits in 44 bytes");
        // SAFETY: the base64 encoder wrote ASCII bytes 0..mac_len.
        let mac = unsafe { std::str::from_utf8_unchecked(&mac_buf[..mac_len]) };
        let mut header = String::with_capacity(
            "Hawk id=\"\", ts=\"\", nonce=\"\", mac=\"\"".len()
                + token_id.len()
                + decimal_len(self.timestamp)
                + self.nonce.len()
                + mac.len()
                + if hash.is_empty() {
                    0
                } else {
                    ", hash=\"\"".len() + hash.len()
                },
        );
        header.push_str("Hawk id=\"");
        header.push_str(token_id);
        header.push_str("\", ts=\"");
        push_u64(&mut header, self.timestamp);
        header.push_str("\", nonce=\"");
        header.push_str(self.nonce);
        header.push_str("\", mac=\"");
        header.push_str(mac);
        header.push('"');
        if !hash.is_empty() {
            header.push_str(", hash=\"");
            header.push_str(hash);
            header.push('"');
        }
        header
    }
}

/// The login body; `verification_method` asks for the two-factor code, which the account may not have enrolled, so the caller retries without it.
#[must_use]
pub fn login_body(
    email: &str,
    auth_pw: &str,
    verification_method: Option<&str>,
) -> InlineBytes<96> {
    body_buffer::<96>(&[
        ("email", email),
        ("authPW", auth_pw),
        ("verificationMethod", verification_method.unwrap_or("")),
    ])
}

/// The two-factor body, the one call a username and a password cannot make on their own.
#[must_use]
pub fn code_body(code: &str) -> InlineBytes<24> {
    body_buffer::<24>(&[("code", code)])
}

/// The token-exchange body, whose grant distinguishes a first login from a refresh: one is signed with Hawk, the other is not.
#[must_use]
pub fn token_body(grant: &str, refresh_token: Option<&str>) -> InlineBytes<184> {
    let refresh = refresh_token.unwrap_or("");
    let access = if grant == "fxa-credentials" {
        "offline"
    } else {
        ""
    };
    body_buffer::<184>(&[
        ("client_id", FXA_CLIENT_ID),
        ("grant_type", grant),
        ("scope", OAUTH_SCOPE),
        ("refresh_token", refresh),
        ("access_type", access),
    ])
}

/// A JSON object with the fields in the order the reference writes them, so a request's Hawk payload hash is reproducible from the same field list.
#[must_use]
pub fn body(fields: &[(&str, &str)]) -> InlineBytes<96> {
    body_buffer::<96>(fields)
}

#[inline]
fn body_capacity(fields: &[(&str, &str)]) -> usize {
    let mut included = 0usize;
    let mut capacity = 2usize;
    for (key, value) in fields {
        if value.is_empty() {
            continue;
        }
        let value_len = if needs_escape(value) {
            escaped_len(value).unwrap_or(value.len())
        } else {
            value.len()
        };
        capacity += key.len() + 5 + value_len;
        included += 1;
    }
    if included > 1 {
        capacity += included - 1;
    }
    capacity
}

#[inline]
fn body_buffer<const N: usize>(fields: &[(&str, &str)]) -> InlineBytes<N> {
    let mut out = InlineWriter::<N>::new();
    if try_write_body(fields, &mut out) {
        return out.finish();
    }
    let capacity = body_capacity(fields);
    let mut out = String::with_capacity(capacity);
    write_body(fields, &mut out);
    InlineBytes::from_owned(out)
}

fn try_write_body<const N: usize>(fields: &[(&str, &str)], out: &mut InlineWriter<N>) -> bool {
    if !out.try_push_byte(b'{') {
        return false;
    }
    let mut first = true;
    for (key, value) in fields {
        if value.is_empty() {
            continue;
        }
        if !first && !out.try_push_byte(b',') {
            return false;
        }
        first = false;
        if !out.try_push_byte(b'"')
            || !out.try_push_str(key)
            || !out.try_push_str("\":\"")
            || !try_escape_into(value, out)
            || !out.try_push_byte(b'"')
        {
            return false;
        }
    }
    out.try_push_byte(b'}')
}

fn try_escape_into<const N: usize>(value: &str, out: &mut InlineWriter<N>) -> bool {
    if !needs_escape(value) {
        return out.try_push_str(value);
    }
    for ch in value.chars() {
        let ok = match ch {
            '"' => out.try_push_str("\\\""),
            '\\' => out.try_push_str("\\\\"),
            '\n' => out.try_push_str("\\n"),
            '\r' => out.try_push_str("\\r"),
            '\t' => out.try_push_str("\\t"),
            '\u{00}'..='\u{1f}' => {
                out.try_push_str("\\u00")
                    && out.try_push_char(char::from_digit(ch as u32 >> 4, 16).unwrap_or('0'))
                    && out.try_push_char(char::from_digit(ch as u32 & 0x0f, 16).unwrap_or('0'))
            }
            _ => out.try_push_char(ch),
        };
        if !ok {
            return false;
        }
    }
    true
}

fn write_body<S: TextSink>(fields: &[(&str, &str)], out: &mut S) {
    out.push_byte(b'{');
    let mut first = true;
    for (key, value) in fields {
        if value.is_empty() {
            continue;
        }
        if !first {
            out.push_byte(b',');
        }
        first = false;
        out.push_byte(b'"');
        out.push_str(key);
        out.push_str("\":\"");
        escape_into(value, out);
        out.push_byte(b'"');
    }
    out.push_byte(b'}');
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EscapeKind {
    None,
    Sparse,
    Dense,
}

#[inline(never)]
fn escape_scan(value: &str) -> (EscapeKind, Option<usize>) {
    let bytes = value.as_bytes();
    if bytes.len() < 16 {
        let mut escapes = 0u32;
        let mut first = None;
        for (at, &byte) in bytes.iter().enumerate() {
            if byte < 0x20 || byte == b'"' || byte == b'\\' {
                if first.is_none() {
                    first = Some(at);
                }
                escapes += 1;
            }
        }
        return match escapes {
            0 => (EscapeKind::None, None),
            1..=3 => (EscapeKind::Sparse, first),
            _ => (EscapeKind::Dense, None),
        };
    }
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        let count = first_escape_count(bytes);
        if count >= 4 {
            return (EscapeKind::Dense, None);
        }
        if count != 0 {
            return (EscapeKind::Sparse, next_escape(bytes, 0));
        }
        match next_escape(bytes, 16) {
            Some(hit) => (EscapeKind::Sparse, Some(hit)),
            None => (EscapeKind::None, None),
        }
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        let mut escapes = 0u32;
        let mut first = None;
        for (at, &byte) in bytes.iter().enumerate() {
            if byte < 0x20 || byte == b'"' || byte == b'\\' {
                if first.is_none() {
                    first = Some(at);
                }
                escapes += 1;
                if escapes >= 4 {
                    return (EscapeKind::Dense, None);
                }
            }
        }
        match escapes {
            0 => (EscapeKind::None, None),
            _ => (EscapeKind::Sparse, first),
        }
    }
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[inline]
fn first_escape_count(bytes: &[u8]) -> u32 {
    let mut count = 0u32;
    for &byte in &bytes[..16] {
        if byte < 0x20 || byte == b'"' || byte == b'\\' {
            count += 1;
            if count >= 4 {
                break;
            }
        }
    }
    count
}

/// Escapes one value into a JSON string body, without the quotes, under the same rules the app's writer uses.
#[must_use]
#[inline]
pub fn escape_json(value: &str) -> String {
    let (kind, first) = escape_scan(value);
    if kind == EscapeKind::None {
        return value.to_owned();
    }
    let capacity = if kind == EscapeKind::Sparse {
        value.len().saturating_add(value.len() / 8 + 16)
    } else {
        value.len().saturating_mul(2)
    };
    let mut out = String::with_capacity(capacity);
    match kind {
        EscapeKind::Sparse => {
            // SAFETY: `escape_string_bytes` copies UTF-8 runs and appends only ASCII escapes.
            escape_string_bytes(value, unsafe { out.as_mut_vec() }, first);
        }
        EscapeKind::Dense => escape_string_dense(value, &mut out),
        EscapeKind::None => {}
    }
    out
}

const ESCAPE_LEN: [u8; 256] = {
    let mut table = [1u8; 256];
    let mut byte = 0usize;
    while byte < 0x20 {
        table[byte] = 6;
        byte += 1;
    }
    table[b'"' as usize] = 2;
    table[b'\\' as usize] = 2;
    table[b'\n' as usize] = 2;
    table[b'\r' as usize] = 2;
    table[b'\t' as usize] = 2;
    table
};

const CONTROL_ESCAPES: [[u8; 6]; 32] = {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut table = [[0u8; 6]; 32];
    let mut byte = 0usize;
    while byte < 32 {
        table[byte] = [b'\\', b'u', b'0', b'0', HEX[byte >> 4], HEX[byte & 0x0f]];
        byte += 1;
    }
    table
};

fn escaped_len(value: &str) -> Option<usize> {
    let bytes = value.as_bytes();
    let mut len = 0usize;
    let (chunks, remainder) = bytes.as_chunks::<8>();
    for chunk in chunks {
        len += usize::from(ESCAPE_LEN[usize::from(chunk[0])])
            + usize::from(ESCAPE_LEN[usize::from(chunk[1])])
            + usize::from(ESCAPE_LEN[usize::from(chunk[2])])
            + usize::from(ESCAPE_LEN[usize::from(chunk[3])])
            + usize::from(ESCAPE_LEN[usize::from(chunk[4])])
            + usize::from(ESCAPE_LEN[usize::from(chunk[5])])
            + usize::from(ESCAPE_LEN[usize::from(chunk[6])])
            + usize::from(ESCAPE_LEN[usize::from(chunk[7])]);
    }
    for &byte in remainder {
        len += usize::from(ESCAPE_LEN[usize::from(byte)]);
    }
    (len != bytes.len()).then_some(len)
}

#[inline]
fn needs_escape(value: &str) -> bool {
    const ONES: u64 = 0x0101_0101_0101_0101;
    const HIGHS: u64 = 0x8080_8080_8080_8080;
    let bytes = value.as_bytes();
    if bytes.len() < 8 {
        return bytes
            .iter()
            .any(|&byte| byte == b'"' || byte == b'\\' || byte < 0x20);
    }
    let quotes = u64::from(b'"').wrapping_mul(ONES);
    let slashes = u64::from(b'\\').wrapping_mul(ONES);
    let controls = 0x20u64.wrapping_mul(ONES);
    let mut at = 0usize;
    while at + 8 <= bytes.len() {
        let mut chunk = [0u8; 8];
        chunk.copy_from_slice(&bytes[at..at + 8]);
        let word = u64::from_ne_bytes(chunk);
        let q = word ^ quotes;
        let s = word ^ slashes;
        let fixed = (q.wrapping_sub(ONES) & !q) | (s.wrapping_sub(ONES) & !s);
        let control = word.wrapping_sub(controls) & !word;
        if ((fixed | control) & HIGHS) != 0 {
            return true;
        }
        at += 8;
    }
    bytes[at..]
        .iter()
        .any(|&byte| byte == b'"' || byte == b'\\' || byte < 0x20)
}

/// The escaped value written into an output that is already building JSON.
#[inline]
pub fn escape_json_into(value: &str, out: &mut String) {
    let (kind, first) = escape_scan(value);
    match kind {
        EscapeKind::None => out.push_str(value),
        EscapeKind::Sparse => {
            out.reserve(escaped_len(value).unwrap_or(value.len()));
            // SAFETY: `escape_string_bytes` copies UTF-8 runs and appends only ASCII escapes.
            escape_string_bytes(value, unsafe { out.as_mut_vec() }, first);
        }
        EscapeKind::Dense => escape_string_dense(value, out),
    }
}

trait TextSink {
    fn push_str(&mut self, text: &str);
    fn push_byte(&mut self, byte: u8);
}

impl TextSink for String {
    fn push_str(&mut self, text: &str) {
        String::push_str(self, text);
    }

    fn push_byte(&mut self, byte: u8) {
        if byte.is_ascii() {
            // SAFETY: an ASCII byte keeps the string UTF-8.
            unsafe { self.as_mut_vec().push(byte) };
        } else {
            self.push(char::from(byte));
        }
    }
}

impl<const N: usize> TextSink for InlineBytes<N> {
    fn push_str(&mut self, text: &str) {
        self.extend_from_slice(text.as_bytes());
    }

    fn push_byte(&mut self, byte: u8) {
        InlineBytes::push_byte(self, byte);
    }
}

fn escape_into<S: TextSink>(value: &str, out: &mut S) {
    if !needs_escape(value) {
        out.push_str(value);
        return;
    }
    escape_chars(value, out);
}

#[cfg(target_arch = "x86_64")]
#[inline(never)]
fn next_escape(bytes: &[u8], mut at: usize) -> Option<usize> {
    use core::arch::x86_64::{
        _mm_cmpeq_epi8, _mm_loadu_si128, _mm_min_epu8, _mm_movemask_epi8, _mm_or_si128,
        _mm_set1_epi8,
    };
    let (quote, slash, control) = unsafe {
        (
            _mm_set1_epi8(b'"'.cast_signed()),
            _mm_set1_epi8(b'\\'.cast_signed()),
            _mm_set1_epi8(0x1f),
        )
    };
    while at + 16 <= bytes.len() {
        // SAFETY: every load stays within `bytes`, and SSE2 is part of the x86-64 baseline.
        let block = unsafe { _mm_loadu_si128(bytes.as_ptr().add(at).cast()) };
        let matched = unsafe {
            let quoted = _mm_cmpeq_epi8(block, quote);
            let slashed = _mm_cmpeq_epi8(block, slash);
            let controlled = _mm_cmpeq_epi8(_mm_min_epu8(block, control), block);
            _mm_movemask_epi8(_mm_or_si128(_mm_or_si128(quoted, slashed), controlled))
        };
        if matched != 0 {
            return Some(at + matched.trailing_zeros() as usize);
        }
        at += 16;
    }
    bytes[at..]
        .iter()
        .position(|&byte| byte < 0x20 || byte == b'"' || byte == b'\\')
        .map(|offset| at + offset)
}

#[cfg(target_arch = "aarch64")]
#[inline(never)]
fn next_escape(bytes: &[u8], mut at: usize) -> Option<usize> {
    use core::arch::aarch64::{vceqq_u8, vcleq_u8, vdupq_n_u8, vld1q_u8, vmaxvq_u8, vorrq_u8};
    let (quote, slash, control) =
        unsafe { (vdupq_n_u8(b'"'), vdupq_n_u8(b'\\'), vdupq_n_u8(0x1f)) };
    while at + 16 <= bytes.len() {
        // SAFETY: NEON is mandatory on aarch64, and every load stays inside `bytes`.
        let matched = unsafe {
            let block = vld1q_u8(bytes.as_ptr().add(at));
            vorrq_u8(
                vorrq_u8(vceqq_u8(block, quote), vceqq_u8(block, slash)),
                vcleq_u8(block, control),
            )
        };
        if unsafe { vmaxvq_u8(matched) } != 0 {
            return bytes[at..at + 16]
                .iter()
                .position(|&byte| byte < 0x20 || byte == b'"' || byte == b'\\')
                .map(|offset| at + offset);
        }
        at += 16;
    }
    bytes[at..]
        .iter()
        .position(|&byte| byte < 0x20 || byte == b'"' || byte == b'\\')
        .map(|offset| at + offset)
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
fn next_escape(bytes: &[u8], at: usize) -> Option<usize> {
    bytes[at..]
        .iter()
        .position(|&byte| byte < 0x20 || byte == b'"' || byte == b'\\')
        .map(|offset| at + offset)
}

fn escape_string_bytes(value: &str, out: &mut Vec<u8>, first: Option<usize>) {
    let bytes = value.as_bytes();
    let base = out.len();
    let mut dst = out.as_mut_ptr();
    let mut available = out.capacity() - base;
    let mut written = 0usize;
    let mut start = 0usize;
    let mut pending = first;
    while let Some(hit) = pending {
        let byte = bytes[hit];
        let width = if byte < 0x20 && byte != b'\n' && byte != b'\r' && byte != b'\t' {
            6usize
        } else {
            2usize
        };
        let run = hit - start;
        let needed = written + run + width;
        if needed > available {
            // SAFETY: bytes in `base..base + written` were written above.
            unsafe { out.set_len(base + written) };
            out.reserve(needed - written);
            dst = out.as_mut_ptr();
            available = out.capacity() - base;
        }
        // SAFETY: capacity covers `written + run + width`, and the source bytes are valid.
        unsafe {
            if run != 0 {
                let place = dst.add(base + written);
                let src = bytes.as_ptr().add(start);
                if run <= 16 && start + 16 <= bytes.len() && written + 16 <= available {
                    let block = std::ptr::read_unaligned(src.cast::<[u8; 16]>());
                    std::ptr::write_unaligned(place.cast::<[u8; 16]>(), block);
                } else {
                    std::ptr::copy_nonoverlapping(src, place, run);
                }
                written += run;
            }
            let escape = dst.add(base + written);
            match byte {
                b'"' | b'\\' => {
                    *escape = b'\\';
                    *escape.add(1) = byte;
                }
                b'\n' => {
                    *escape = b'\\';
                    *escape.add(1) = b'n';
                }
                b'\r' => {
                    *escape = b'\\';
                    *escape.add(1) = b'r';
                }
                b'\t' => {
                    *escape = b'\\';
                    *escape.add(1) = b't';
                }
                0..=0x1f => {
                    std::ptr::write_unaligned(escape.cast::<[u8; 4]>(), *b"\\u00");
                    let hex = b"0123456789abcdef";
                    let pair = [hex[usize::from(byte >> 4)], hex[usize::from(byte & 0x0f)]];
                    std::ptr::write_unaligned(escape.add(4).cast::<[u8; 2]>(), pair);
                }
                _ => {}
            }
            written += width;
        }
        start = hit + 1;
        pending = next_escape(bytes, start);
    }
    let run = bytes.len() - start;
    let needed = written + run;
    if needed > available {
        // SAFETY: bytes in `base..base + written` were written above.
        unsafe { out.set_len(base + written) };
        out.reserve(run);
        dst = out.as_mut_ptr();
    }
    // SAFETY: capacity covers `written + run`, and the source bytes are valid.
    unsafe {
        if run != 0 {
            std::ptr::copy_nonoverlapping(bytes.as_ptr().add(start), dst.add(base + written), run);
            written += run;
        }
        out.set_len(base + written);
    }
}

fn escape_string_dense(value: &str, out: &mut String) {
    let bytes = value.as_bytes();
    let base = out.len();
    let needed = escaped_len(value).unwrap_or(bytes.len());
    out.reserve(needed);
    // SAFETY: `out` is uniquely borrowed and only the bytes written below are exposed.
    let vec = unsafe { out.as_mut_vec() };
    let dst = vec.as_mut_ptr();
    let mut written = 0usize;
    for &byte in bytes {
        // SAFETY: the full escaped length was reserved and each arm writes its own width.
        unsafe {
            let slot = dst.add(base + written);
            match byte {
                b'"' => {
                    *slot = b'\\';
                    *slot.add(1) = b'"';
                    written += 2;
                }
                b'\\' => {
                    *slot = b'\\';
                    *slot.add(1) = b'\\';
                    written += 2;
                }
                b'\n' => {
                    *slot = b'\\';
                    *slot.add(1) = b'n';
                    written += 2;
                }
                b'\r' => {
                    *slot = b'\\';
                    *slot.add(1) = b'r';
                    written += 2;
                }
                b'\t' => {
                    *slot = b'\\';
                    *slot.add(1) = b't';
                    written += 2;
                }
                0..=0x1f => {
                    std::ptr::copy_nonoverlapping(
                        CONTROL_ESCAPES[usize::from(byte)].as_ptr(),
                        slot,
                        6,
                    );
                    written += 6;
                }
                _ => {
                    *slot = byte;
                    written += 1;
                }
            }
        }
    }
    // SAFETY: copied runs are UTF-8 and escapes are ASCII, all written before the length is set.
    unsafe {
        vec.set_len(base + written);
    }
}

#[inline]
fn escape_chars<S: TextSink>(value: &str, out: &mut S) {
    let bytes = value.as_bytes();
    let mut start = 0usize;
    for (at, &byte) in bytes.iter().enumerate() {
        let escaped = match byte {
            b'"' => "\\\"",
            b'\\' => "\\\\",
            b'\n' => "\\n",
            b'\r' => "\\r",
            b'\t' => "\\t",
            0..=0x1f => {
                if at > start {
                    if at - start == 1 {
                        out.push_byte(bytes[start]);
                    } else {
                        out.push_str(&value[start..at]);
                    }
                }
                // SAFETY: `CONTROL_ESCAPES` holds ASCII JSON escapes.
                let control =
                    unsafe { std::str::from_utf8_unchecked(&CONTROL_ESCAPES[usize::from(byte)]) };
                out.push_str(control);
                start = at + 1;
                continue;
            }
            _ => continue,
        };
        if at > start {
            if at - start == 1 {
                out.push_byte(bytes[start]);
            } else {
                out.push_str(&value[start..at]);
            }
        }
        out.push_str(escaped);
        start = at + 1;
    }
    if bytes.len() > start {
        if bytes.len() - start == 1 {
            out.push_byte(bytes[start]);
        } else {
            out.push_str(&value[start..]);
        }
    }
}

#[cfg(test)]
mod escape_cost {
    #[inline(never)]
    fn escape_fast(text: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(super::escape_json(std::hint::black_box(text)).len());
        }
        total
    }

    #[inline(never)]
    fn escape_byte(text: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let text = std::hint::black_box(text);
            let mut out = String::with_capacity(text.len());
            for ch in text.chars() {
                match ch {
                    '"' => out.push_str("\\\""),
                    '\\' => out.push_str("\\\\"),
                    '\n' => out.push_str("\\n"),
                    '\r' => out.push_str("\\r"),
                    '\t' => out.push_str("\\t"),
                    '\u{00}'..='\u{1f}' => {
                        out.push_str("\\u00");
                        out.push(char::from_digit(ch as u32 >> 4, 16).unwrap_or('0'));
                        out.push(char::from_digit(ch as u32 & 0x0f, 16).unwrap_or('0'));
                    }
                    _ => out.push(ch),
                }
            }
            total = total.wrapping_add(out.len());
        }
        total
    }

    fn escape_old(text: &str) -> String {
        let mut out = String::with_capacity(text.len());
        for ch in text.chars() {
            match ch {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                '\u{00}'..='\u{1f}' => {
                    out.push_str("\\u00");
                    out.push(char::from_digit(ch as u32 >> 4, 16).unwrap_or('0'));
                    out.push(char::from_digit(ch as u32 & 0x0f, 16).unwrap_or('0'));
                }
                _ => out.push(ch),
            }
        }
        out
    }

    #[test]
    fn the_plain_identity_costs_the_copy() {
        let plain = "a".repeat(512);
        assert_eq!(escape_fast(&plain, 4), escape_byte(&plain, 4));
        let controls: String = (0u8..0x20).map(char::from).collect();
        let unicode = "é\u{1f}\"😀\\\n\t".repeat(9);
        let mixed = format!("{}é\u{0}{}", "a".repeat(31), "😀".repeat(7));
        for value in [
            "",
            "a\"b",
            "a\\b",
            "a\nb",
            "\u{1}",
            "€",
            "a😀b",
            controls.as_str(),
            unicode.as_str(),
            mixed.as_str(),
            plain.as_str(),
        ] {
            assert_eq!(super::escape_json(value), escape_old(value));
            let mut appended = String::from("prefix:");
            appended.push_str(value);
            super::escape_json_into(value, &mut appended);
            assert_eq!(appended, format!("prefix:{value}{}", escape_old(value)));
        }
    }
}

/// The pass's own expiry, read from the JWT when the response omits it; a token that does not parse has no expiry rather than a wrong one.
#[must_use]
pub fn jwt_expiry(token: &str) -> Option<u64> {
    let payload = token.split('.').nth(1)?;
    let mut stack = [std::mem::MaybeUninit::<u8>::uninit(); 512];
    let owned: Vec<u8>;
    let raw = if let Some(raw) = b64::decode_canonical_into(payload.as_bytes(), &mut stack) {
        raw
    } else {
        owned = b64::decode(payload.as_bytes())?;
        owned.as_slice()
    };
    let json = std::str::from_utf8(raw).ok()?;
    top_level_exp(json.as_bytes())
}

/// The `exp` member of the payload's top-level object, read by walking its depth rather than materialising the document: a nested `exp` is a different claim, and the token's own sits beside keys of either shape. A name that repeats is refused, because two claims of one name are not one expiry.
fn top_level_exp(bytes: &[u8]) -> Option<u64> {
    let mut at = json_space(bytes, 0);
    if *bytes.get(at)? != b'{' {
        return None;
    }
    at = json_space(bytes, at + 1);
    if *bytes.get(at)? == b'}' {
        return None;
    }
    let mut expiry = None;
    loop {
        if *bytes.get(at)? != b'"' {
            return None;
        }
        let name_end = json_string_end(bytes, at)?;
        let is_exp = json_name_is(bytes, at + 1, name_end - 1, b"exp");
        at = json_space(bytes, name_end);
        if *bytes.get(at)? != b':' {
            return None;
        }
        at = json_space(bytes, at + 1);
        let end = json_skip(bytes, at)?;
        if is_exp {
            if expiry.is_some() {
                return None;
            }
            expiry = Some(json_exp_value(&bytes[at..end])?);
        }
        at = json_space(bytes, end);
        match *bytes.get(at)? {
            b',' => at = json_space(bytes, at + 1),
            b'}' => {
                // The object is the whole payload: a byte after it is not a claim this reader can trust.
                if json_space(bytes, at + 1) != bytes.len() {
                    return None;
                }
                return expiry;
            }
            _ => return None,
        }
    }
}

/// Whether the string body `bytes[from..to]` decodes to `name`: an escape that spells the name is the name.
fn json_name_is(bytes: &[u8], from: usize, to: usize, name: &[u8]) -> bool {
    let mut at = from;
    let mut want = 0;
    while at < to {
        let Some(ch) = json_char(bytes, &mut at, to) else {
            return false;
        };
        if want >= name.len() || ch != u32::from(name[want]) {
            return false;
        }
        want += 1;
    }
    want == name.len()
}

/// One decoded JSON string character: an escaped byte, `\uXXXX`, or a surrogate pair joined into its code point.
fn json_char(bytes: &[u8], at: &mut usize, to: usize) -> Option<u32> {
    let byte = *bytes.get(*at)?;
    if byte != b'\\' {
        *at += 1;
        return Some(u32::from(byte));
    }
    let escape = *bytes.get(*at + 1)?;
    *at += 2;
    Some(match escape {
        b'"' => u32::from(b'"'),
        b'\\' => u32::from(b'\\'),
        b'/' => u32::from(b'/'),
        b'b' => 0x08,
        b'f' => 0x0c,
        b'n' => u32::from(b'\n'),
        b'r' => u32::from(b'\r'),
        b't' => u32::from(b'\t'),
        b'u' => {
            if *at + 4 > to {
                return None;
            }
            let mut first = json_hex4(bytes, *at)?;
            *at += 4;
            if (0xd800..0xdc00).contains(&first) {
                if *at + 6 > to
                    || bytes.get(*at) != Some(&b'\\')
                    || bytes.get(*at + 1) != Some(&b'u')
                {
                    return None;
                }
                let second = json_hex4(bytes, *at + 2)?;
                if !(0xdc00..0xe000).contains(&second) {
                    return None;
                }
                *at += 6;
                first = 0x10000 + ((first - 0xd800) << 10) + (second - 0xdc00);
            } else if (0xdc00..0xe000).contains(&first) {
                return None;
            }
            first
        }
        _ => return None,
    })
}

fn json_hex4(bytes: &[u8], at: usize) -> Option<u32> {
    let mut value = 0;
    for offset in 0..4 {
        value = (value << 4) | char::from(*bytes.get(at + offset)?).to_digit(16)?;
    }
    Some(value)
}

/// The `exp` value as whole seconds: a JSON number, integer or fractional, truncated toward zero. The digits and the exponent are read as integers, because a `f64` rounds `1735689600.99999999` up to the next second and treats the top of the `u64` range as the rejection threshold.
fn json_exp_value(token: &[u8]) -> Option<u64> {
    json_number_ok(token)?;
    // Only the leading significant digits can reach a `u64`: the rest are place value, counted rather than stored.
    let mut head = [0u8; 39];
    let mut head_len = 0usize;
    let mut digits = 0usize;
    let mut fraction = 0i64;
    let mut seen = false;
    let mut dotted = false;
    let mut at = 0usize;
    while let Some(byte) = token.get(at).copied() {
        match byte {
            b'0'..=b'9' => {
                if byte != b'0' {
                    seen = true;
                }
                if seen {
                    digits += 1;
                    if head_len < head.len() {
                        head[head_len] = byte - b'0';
                        head_len += 1;
                    }
                }
                if dotted {
                    fraction = fraction.saturating_add(1);
                }
            }
            b'.' => dotted = true,
            b'e' | b'E' => break,
            _ => {}
        }
        at += 1;
    }
    let mut exponent = 0i64;
    if matches!(token.get(at), Some(b'e' | b'E')) {
        at += 1;
        let negative = token.get(at) == Some(&b'-');
        if matches!(token.get(at), Some(b'+' | b'-')) {
            at += 1;
        }
        while let Some(byte) = token.get(at).copied() {
            if !byte.is_ascii_digit() {
                break;
            }
            exponent = exponent
                .saturating_mul(10)
                .saturating_add(i64::from(byte - b'0'));
            at += 1;
        }
        if negative {
            exponent = -exponent;
        }
    }
    if at != token.len() {
        return None;
    }
    if !seen {
        return Some(0);
    }
    let shift = exponent.saturating_sub(fraction);
    // A negative shift drops that many trailing digits, so only the leading digits are kept; a positive one scales every digit, so the whole number has to fit.
    let kept = if shift >= 0 {
        if i64::try_from(digits).ok()? > 20i64.saturating_sub(shift) {
            return None;
        }
        digits
    } else {
        let drop = shift.unsigned_abs();
        if drop >= u64::try_from(digits).ok()? {
            return Some(0);
        }
        digits - usize::try_from(drop).ok()?
    };
    if kept > 20 || kept > head_len {
        return None;
    }
    let mut value = 0u64;
    for digit in head.iter().take(kept) {
        value = value.checked_mul(10)?.checked_add(u64::from(*digit))?;
    }
    if shift >= 0 {
        for _ in 0..shift {
            value = value.checked_mul(10)?;
        }
    }
    Some(value)
}

/// Validates a JSON number's grammar; `parse` alone would take a sign and a leading zero JSON does not.
fn json_number_ok(token: &[u8]) -> Option<()> {
    let mut at = match token.first()? {
        b'0' => 1,
        b'1'..=b'9' => {
            let mut at = 1;
            while matches!(token.get(at), Some(b'0'..=b'9')) {
                at += 1;
            }
            at
        }
        _ => return None,
    };
    if token.get(at) == Some(&b'.') {
        at += 1;
        let start = at;
        while matches!(token.get(at), Some(b'0'..=b'9')) {
            at += 1;
        }
        if at == start {
            return None;
        }
    }
    if matches!(token.get(at), Some(b'e' | b'E')) {
        at += 1;
        if matches!(token.get(at), Some(b'+' | b'-')) {
            at += 1;
        }
        let start = at;
        while matches!(token.get(at), Some(b'0'..=b'9')) {
            at += 1;
        }
        if at == start {
            return None;
        }
    }
    (at == token.len()).then_some(())
}

fn json_space(bytes: &[u8], mut at: usize) -> usize {
    while matches!(bytes.get(at), Some(b' ' | b'\t' | b'\n' | b'\r')) {
        at += 1;
    }
    at
}

/// The offset just past the string that opens at `at`, so a brace or comma inside a value is never mistaken for structure.
fn json_string_end(bytes: &[u8], at: usize) -> Option<usize> {
    let mut at = at + 1;
    while at < bytes.len() {
        match bytes[at] {
            b'\\' => at += 2,
            b'"' => return Some(at + 1),
            _ => at += 1,
        }
    }
    None
}

/// The offset just past any JSON value, nested structures included.
fn json_skip(bytes: &[u8], at: usize) -> Option<usize> {
    let at = json_space(bytes, at);
    match *bytes.get(at)? {
        b'"' => json_string_end(bytes, at),
        b'{' | b'[' => {
            let mut depth = 0usize;
            let mut off = at;
            while off < bytes.len() {
                match bytes[off] {
                    b'"' => {
                        off = json_string_end(bytes, off)?;
                        continue;
                    }
                    b'{' | b'[' => depth += 1,
                    b'}' | b']' => {
                        depth -= 1;
                        if depth == 0 {
                            return Some(off + 1);
                        }
                    }
                    _ => {}
                }
                off += 1;
            }
            None
        }
        _ => {
            let mut off = at;
            while off < bytes.len()
                && !matches!(
                    bytes[off],
                    b',' | b'}' | b']' | b' ' | b'\t' | b'\n' | b'\r'
                )
            {
                off += 1;
            }
            Some(off)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 5869 test case 1, the pair this is two functions of.
    #[test]
    fn hkdf_matches_rfc5869_case_one() {
        let ikm = [0x0bu8; 22];
        let salt: Vec<u8> = (0u8..=0x0c).collect();
        let info: Vec<u8> = (0xf0u8..=0xf9).collect();
        let prk = hkdf_extract(&ikm, &salt);
        assert_eq!(
            hex_encode(&prk),
            "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
        );
        assert_eq!(
            hex_encode(&hkdf_expand(&prk, &info, 42)),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
    }

    #[test]
    fn an_expansion_is_the_same_prefix_however_much_is_asked_for() {
        let prk = hkdf_extract(b"ikm", b"salt");
        let one = hkdf_expand(&prk, b"info", 32);
        let two = hkdf_expand(&prk, b"info", 64);
        assert_eq!(&two[..32], &one[..]);
        assert_ne!(&two[..32], &two[32..]);
        assert_eq!(two.len(), 64);
        assert_eq!(hkdf_expand(&prk, b"other", 32).len(), 32);
        for want in [
            0usize, 1, 31, 32, 33, 63, 64, 65, 95, 96, 97, 255, 256, 257, 1_000,
        ] {
            let mut reference = Vec::with_capacity(want);
            let key = hmac::Key::new(hmac::HMAC_SHA256, &prk);
            let mut previous = [0u8; 32];
            let mut chained = false;
            while reference.len() < want {
                let mut data = Vec::new();
                if chained {
                    data.extend_from_slice(&previous);
                }
                data.extend_from_slice(b"info");
                data.push(u8::try_from(reference.len() / 32 + 1).unwrap_or(255));
                let tag = hmac::sign(&key, &data);
                previous.copy_from_slice(tag.as_ref());
                chained = true;
                reference.extend_from_slice(&previous);
            }
            reference.truncate(want);
            assert_eq!(hkdf_expand(&prk, b"info", want), reference, "want {want}");
        }
    }

    #[test]
    fn hawk_credentials_are_two_halves_of_one_expansion() {
        for repeat in 0..=17usize {
            let token = "0123456789abcdef".repeat(repeat);
            let raw = hex_to_bytes(&token);
            let got = hawk_credentials(&token);
            if raw.len() < 32 {
                assert!(got.is_none(), "token repeat {repeat} is too short");
                continue;
            }
            let (id, mac) = got.expect("token expands");
            assert_eq!(id.len(), 64, "32 bytes as hex");
            let prk = hkdf_extract(&raw, &[0u8; 32]);
            let expanded = hkdf_expand(&prk, b"identity.mozilla.com/picl/v1/sessionToken", 64);
            assert_eq!(id, hex_encode(&expanded[..32]), "repeat {repeat}");
            assert_eq!(mac.to_vec(), expanded[32..], "repeat {repeat}");
        }
        assert!(hawk_credentials("zzzz").is_none());
        assert!(hawk_credentials("00").is_none(), "too short to be a token");
        assert!(hawk_credentials(&format!("{}zz", "0".repeat(62))).is_none());
    }

    #[test]
    fn the_normalised_string_is_ten_lines_and_the_mac_is_over_it() {
        let mac = [7u8; 32];
        assert_eq!(
            hawk_normalised(
                "get",
                "/v1/oauth/token",
                "api.accounts.firefox.com",
                443,
                b"",
                9,
                "abc"
            ),
            "hawk.1.header\n9\nabc\nGET\n/v1/oauth/token\napi.accounts.firefox.com\n443\n\n\n"
        );
        let signed = Signed {
            method: "POST",
            path: "/v1/account/login",
            host: "api.accounts.firefox.com",
            port: 443,
            body: b"{}",
            timestamp: 1,
            nonce: "n1",
        };
        let with_body = signed.header("id", &mac);
        assert!(with_body.starts_with("Hawk id=\"id\", ts=\"1\", nonce=\"n1\", mac=\""));
        assert!(with_body.contains(", hash=\""), "{with_body}");
        let empty = Signed {
            body: b"",
            ..signed
        };
        let without = empty.header("id", &mac);
        assert!(!without.contains("hash="), "{without}");
        let key = hmac::Key::new(hmac::HMAC_SHA256, &mac);
        let want = b64::encode(hmac::sign(&key, empty.normalised().as_bytes()).as_ref());
        assert!(without.contains(&want), "{without} should carry {want}");
    }

    #[test]
    fn the_hawk_mac_matches_the_normalised_string_on_short_and_long_fields() {
        let mac = [7u8; 32];
        let key = hmac::Key::new(hmac::HMAC_SHA256, &mac);
        let long_host = "H".repeat(600);
        for (method, path, host, port, timestamp, nonce, body) in [
            (
                "pOsT",
                "/é/😀",
                "ÄPi.Example.COM",
                443,
                1,
                "n",
                b"" as &[u8],
            ),
            (
                "GET",
                "/p",
                long_host.as_str(),
                443,
                u64::MAX,
                "n",
                b"" as &[u8],
            ),
            ("POST", "/p", "h", 1, 0, "", b"body" as &[u8]),
        ] {
            let signed = Signed {
                method,
                path,
                host,
                port,
                body,
                timestamp,
                nonce,
            };
            let want = b64::encode(hmac::sign(&key, signed.normalised().as_bytes()).as_ref());
            assert!(signed.header("id", &mac).contains(&want), "{method} {host}");
        }
    }

    #[test]
    fn a_hawk_header_changes_with_every_input_it_signs() {
        let mac = [7u8; 32];
        let one = Signed {
            method: "POST",
            path: "/p",
            host: "h",
            port: 443,
            body: b"b",
            timestamp: 1,
            nonce: "n",
        };
        assert!(one.header("i", &mac).contains("mac=\""));
        for other in [
            Signed {
                method: "GET",
                ..one
            }
            .normalised(),
            Signed { path: "/q", ..one }.normalised(),
            Signed { port: 444, ..one }.normalised(),
            Signed { body: b"c", ..one }.normalised(),
            Signed {
                timestamp: 2,
                ..one
            }
            .normalised(),
            Signed { nonce: "m", ..one }.normalised(),
        ] {
            assert_ne!(one.normalised(), other);
        }
    }

    #[test]
    fn a_login_body_asks_for_two_factor_only_when_it_is_asked_for() {
        let plain = String::from_utf8(login_body("a@b.c", "pw", None).to_vec()).expect("ascii");
        assert_eq!(plain, r#"{"email":"a@b.c","authPW":"pw"}"#);
        let two = String::from_utf8(login_body("a@b.c", "pw", Some("email-2fa")).to_vec())
            .expect("ascii");
        assert_eq!(
            two,
            r#"{"email":"a@b.c","authPW":"pw","verificationMethod":"email-2fa"}"#
        );
    }

    #[test]
    fn a_two_factor_body_carries_the_code_and_nothing_else() {
        assert_eq!(
            String::from_utf8(code_body("123456").to_vec()).expect("ascii"),
            r#"{"code":"123456"}"#
        );
    }

    #[test]
    fn the_two_grants_are_different_bodies_and_only_one_is_hawked() {
        let first = String::from_utf8(token_body("fxa-credentials", None).to_vec()).expect("ascii");
        assert_eq!(
            first,
            format!(
                r#"{{"client_id":"{FXA_CLIENT_ID}","grant_type":"fxa-credentials","scope":"{OAUTH_SCOPE}","access_type":"offline"}}"#
            )
        );
        assert!(!first.contains("refresh_token"));
        let refresh =
            String::from_utf8(token_body("refresh_token", Some("rt")).to_vec()).expect("ascii");
        assert!(refresh.contains(r#""grant_type":"refresh_token""#));
        assert!(!refresh.contains("access_type"));
    }

    #[test]
    fn a_body_escapes_what_json_would_not_carry_raw() {
        assert_eq!(
            String::from_utf8(body(&[("k", "a\"b\\c\nd"), ("e", "")]).to_vec()).expect("ascii"),
            r#"{"k":"a\"b\\c\nd"}"#
        );
    }

    #[test]
    fn a_body_keeps_a_non_ascii_value_whole() {
        assert_eq!(
            String::from_utf8(body(&[("email", "ï@example.com")]).to_vec()).expect("utf-8"),
            "{\"email\":\"ï@example.com\"}"
        );
    }

    #[test]
    fn the_host_is_signed_lowercased_the_way_mozilla_signs_it() {
        let lower = hawk_normalised(
            "GET",
            "/v1/oauth/token",
            "api.accounts.firefox.com",
            443,
            b"",
            9,
            "abc",
        );
        let mixed = hawk_normalised(
            "GET",
            "/v1/oauth/token",
            "API.Accounts.Firefox.COM",
            443,
            b"",
            9,
            "abc",
        );
        assert_eq!(mixed, lower, "the host is lowercased before it is signed");
    }

    #[test]
    fn a_jwt_expiry_is_the_top_level_member() {
        let token = |claims: &[u8]| {
            format!(
                "aaa.{}.bbb",
                b64::encode(claims).replace('+', "-").replace('/', "_")
            )
        };
        assert_eq!(
            jwt_expiry(&token(br#"{"exp": 1735689600}"#)),
            Some(1_735_689_600),
            "whitespace before the value is legal"
        );
        assert_eq!(
            jwt_expiry(&token(
                br#"{"metadata":{"exp":4102444800},"exp":1735689600}"#
            )),
            Some(1_735_689_600),
            "a nested exp is a different claim"
        );
        assert_eq!(
            jwt_expiry(&token(br#"{"metadata":{"exp":4102444800}}"#)),
            None,
            "a token with no top-level exp has no expiry"
        );
        assert_eq!(
            jwt_expiry(&token(br#"{"exp":1735689600,"metadata":{}}"#)),
            Some(1_735_689_600),
            "the object closes after the claim"
        );
        assert_eq!(
            jwt_expiry(&token(br#"{"exp":1735689600.75}"#)),
            Some(1_735_689_600),
            "a fractional expiry truncates to whole seconds"
        );
        assert_eq!(
            jwt_expiry(&token(br#"{"exp":1.7356896e9}"#)),
            Some(1_735_689_600),
            "an exponent is a number"
        );
        assert_eq!(
            jwt_expiry(&token(br#"{"e\u0078p":1735689600}"#)),
            Some(1_735_689_600),
            "an escaped name is the name"
        );
        assert_eq!(
            jwt_expiry(&token(br#"{"exp":1735689600,"exp":1735689601}"#)),
            None,
            "two claims of one name are not one expiry"
        );
        assert_eq!(
            jwt_expiry(&token(br#"{"exp":1735689600.99999999}"#)),
            Some(1_735_689_600),
            "a decimal rounds nowhere before it is truncated"
        );
        assert_eq!(
            jwt_expiry(&token(br#"{"exp":18446744073709551615.0}"#)),
            Some(u64::MAX),
            "the top of the range is a number, not a threshold"
        );
        assert_eq!(
            jwt_expiry(&token(br#"{"exp":18446744073709551616.0}"#)),
            None,
            "one past the range is no expiry"
        );
        assert_eq!(
            jwt_expiry(&token(br#"{"exp":0.0e400}"#)),
            Some(0),
            "a zero is zero whatever the exponent"
        );
        assert_eq!(
            jwt_expiry(&token(br#"{"exp":1e-400}"#)),
            Some(0),
            "a value below a second truncates to zero"
        );
        for claims in [
            br#"{"exp":1735689600}x"#.as_slice(),
            br#"{"exp":1735689600} {}"#.as_slice(),
        ] {
            assert_eq!(jwt_expiry(&token(claims)), None, "{claims:?}");
        }
        assert_eq!(
            jwt_expiry(&token(br#"{"exp":1735689600} "#)),
            Some(1_735_689_600),
            "whitespace after the payload is not a claim"
        );
        for claims in [
            br#"{"exp":-1}"#.as_slice(),
            br#"{"exp":+5}"#.as_slice(),
            br#"{"exp":01}"#.as_slice(),
            br#"{"exp":1e400}"#.as_slice(),
            br#"{"exp":18446744073709551616}"#.as_slice(),
        ] {
            assert_eq!(jwt_expiry(&token(claims)), None, "{claims:?}");
        }
    }

    #[test]
    fn the_stretched_password_is_thirty_two_bytes_and_is_not_the_password() {
        let short = auth_pw("a@b.c", "pw");
        assert_eq!(short.len(), 64, "32 bytes as hex");
        assert_ne!(short, "pw");
        assert_ne!(short, auth_pw("a@b.c", "pw2"));
        assert_ne!(short, auth_pw("d@e.f", "pw"), "the account is in the salt");
    }

    #[test]
    fn the_stretched_password_uses_the_account_and_protocol_as_its_salt() {
        let password = "pw";
        let long = format!("{}@example.com", "a".repeat(300));
        for email in ["a@b.c", long.as_str()] {
            let (fast, fast_counts) = crate::alloc_count::measure(|| auth_pw(email, password));
            let (old, old_counts) = crate::alloc_count::measure(|| {
                let mut salt = Vec::with_capacity(PROTOCOL.len() + 14 + email.len());
                salt.extend_from_slice(PROTOCOL.as_bytes());
                salt.extend_from_slice(b"quickStretch:");
                salt.extend_from_slice(email.as_bytes());
                let mut quick = [0u8; STRETCH_LEN];
                pbkdf2::derive(
                    pbkdf2::PBKDF2_HMAC_SHA256,
                    core::num::NonZeroU32::new(STRETCH_ROUNDS)
                        .unwrap_or(core::num::NonZeroU32::MIN),
                    &salt,
                    password.as_bytes(),
                    &mut quick,
                );
                let prk = hkdf_extract(&quick, &NO_SALT);
                hex_encode(&hkdf_expand(&prk, AUTH_PW, 32))
            });
            assert_eq!(fast, old);
            assert!(
                fast_counts.allocs < old_counts.allocs,
                "{email}: {} allocations against {}",
                fast_counts.allocs,
                old_counts.allocs
            );
            assert!(
                fast_counts.bytes < old_counts.bytes,
                "{email}: {} bytes against {}",
                fast_counts.bytes,
                old_counts.bytes
            );
        }
    }

    #[test]
    fn a_jwt_expiry_is_read_from_the_payload_and_nowhere_else() {
        let claims = br#"{"sub":"x","exp":1735689600}"#;
        let token = format!(
            "aaa.{}.bbb",
            b64::encode(claims).replace('+', "-").replace('/', "_")
        );
        assert_eq!(jwt_expiry(&token), Some(1_735_689_600));
        assert_eq!(jwt_expiry("aaa.bbb"), None);
        assert_eq!(jwt_expiry(""), None);
        assert_eq!(
            jwt_expiry(&format!("aaa.{}.bbb", b64::encode(b"{\"exp\":}"))),
            None
        );
    }
}
