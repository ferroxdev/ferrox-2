//! A sign-in the real browser finishes: Guardian's PKCE flow, no password sent by this binary.

use std::io::{IsTerminal as _, Write as _};
use std::process::Command;

use crate::foxy_account::{Auth, Denied, Endpoint, TokenFile};
use crate::foxy_challenge::Jar;
use crate::json::{self, Json};
use sha2::Digest as _;

const LOGIN_PATH: &str = "/api/v2/vpn/login/android";
const VERIFY_PATH: &str = "/api/v2/vpn/login/verify";
const VERIFIER_LEN: usize = 128;
const VERIFIER_ALPHABET: &[u8] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~";
const LANGUAGE: &str = "en-US,en;q=0.5";

fn verifier() -> Option<String> {
    // Rejection sampling: 256 is not a multiple of the 66-char alphabet, so plain modulo would bias the first 58 symbols ~1.5x — material for a PKCE secret refreshed per sign-in.
    let alphabet = VERIFIER_ALPHABET.len();
    let limit = (256 / alphabet) * alphabet;
    let mut out = String::with_capacity(VERIFIER_LEN);
    while out.len() < VERIFIER_LEN {
        let mut raw = [0u8; VERIFIER_LEN];
        getrandom::fill(&mut raw).ok()?;
        for byte in raw {
            if out.len() >= VERIFIER_LEN {
                break;
            }
            let value = usize::from(byte);
            if value < limit {
                out.push(char::from(VERIFIER_ALPHABET[value % alphabet]));
            }
        }
    }
    Some(out)
}

fn challenge(verifier: &str) -> String {
    let digest = sha2::Sha256::digest(verifier.as_bytes());
    let mut bytes = ferrox_core::b64::encode(&digest).into_bytes();
    let len = bytes
        .iter()
        .rposition(|byte| *byte != b'=')
        .map_or(0, |at| at + 1);
    bytes.truncate(len);
    for byte in &mut bytes {
        match *byte {
            b'+' => *byte = b'-',
            b'/' => *byte = b'_',
            _ => {}
        }
    }
    String::from_utf8(bytes).expect("base64 is ASCII")
}

fn login_path(challenge: &str) -> String {
    format!(
        "{LOGIN_PATH}?code_challenge={challenge}&code_challenge_method=S256&user_agent={}\
         &utm_medium=vpn-client&utm_source=cli&iap=true",
        crate::foxy_challenge::encode(crate::foxy_account::USER_AGENT)
    )
}

fn verify_body(code: &str, verifier: &str) -> String {
    let body = Json::Obj(vec![
        ("code".to_owned(), Json::Str(code.to_owned())),
        ("code_verifier".to_owned(), Json::Str(verifier.to_owned())),
    ]);
    let mut out = String::new();
    json::write(&body, &mut out);
    out
}

fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let Some(mut hit) = ferrox_core::foxy::octet_in(bytes, 0, b'%') else {
        return text.to_owned();
    };
    let mut out = Vec::with_capacity(bytes.len());
    let ptr: *mut u8 = out.as_mut_ptr();
    let mut written = 0usize;
    let mut at = 0;
    loop {
        let run = hit - at;
        // SAFETY: `written <= at` and `hit <= bytes.len()`, so both windows lie inside the input and the reserved output.
        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr().add(at), ptr.add(written), run);
        }
        written += run;
        if let Some(pair) = bytes.get(hit + 1..hit + 3)
            && let (Some(high), Some(low)) = (
                ferrox_core::hex::digit(pair[0]),
                ferrox_core::hex::digit(pair[1]),
            )
        {
            // SAFETY: `written <= hit < bytes.len()`, so the slot is inside the reserved window.
            unsafe { ptr.add(written).write(high << 4 | low) };
            written += 1;
            at = hit + 3;
        } else {
            // SAFETY: `written <= hit < bytes.len()`, so the slot is inside the reserved window.
            unsafe { ptr.add(written).write(b'%') };
            written += 1;
            at = hit + 1;
        }
        let Some(next) = ferrox_core::foxy::octet_in(bytes, at, b'%') else {
            break;
        };
        hit = next;
    }
    let tail = bytes.len() - at;
    // SAFETY: `written <= at` and `at + tail == bytes.len()`, so both windows lie inside the input and the reserved output.
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr().add(at), ptr.add(written), tail);
    }
    written += tail;
    // SAFETY: every written byte came from the input or a decoded escape, and the capacity is the input length.
    unsafe { out.set_len(written) };
    match String::from_utf8(out) {
        Ok(text) => text,
        Err(error) => String::from_utf8_lossy(error.as_bytes()).into_owned(),
    }
}

fn exact_code(query: &str) -> Option<&str> {
    query.split('&').find_map(|pair| {
        let (key, value) = pair.split_once('=')?;
        (key == "code").then_some(value)
    })
}

fn code_in(part: &str) -> Option<&str> {
    exact_code(part).or_else(|| {
        part.split_once('?')
            .map(|(_, query)| query)
            .and_then(exact_code)
    })
}

fn parse_code(input: &str) -> Option<String> {
    let text = input.trim();
    let coded = if let Some((_, query)) = text.split_once('?') {
        code_in(query).or_else(|| {
            text.split_once('#')
                .map(|(_, fragment)| fragment)
                .and_then(code_in)
        })?
    } else if let Some((_, fragment)) = text.split_once('#') {
        code_in(fragment)?
    } else if let Some((key, value)) = text.split_once('=') {
        (key == "code").then_some(value)?
    } else {
        text
    };
    let coded = coded
        .split(['&', '#', ' ', '\n', '\r', '\t'])
        .next()
        .unwrap_or("")
        .trim_matches(['"', '\'']);
    let clean: String = percent_decode(coded)
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.' | '~'))
        .collect();
    (clean.len() >= 8).then_some(clean)
}

fn open_command(url: &str) -> Command {
    let mut command = if cfg!(target_os = "macos") {
        Command::new("open")
    } else if cfg!(target_os = "windows") {
        Command::new("explorer")
    } else {
        Command::new("xdg-open")
    };
    command.arg(url);
    command
}

fn open(url: &str) {
    if open_command(url).spawn().is_err() {
        println!("open this in a browser: {url}");
    }
}

fn ask(prompt: &str) -> Option<String> {
    if !std::io::stdin().is_terminal() {
        return None;
    }
    print!("{prompt}");
    std::io::stdout().flush().ok()?;
    let mut line = String::new();
    std::io::stdin().read_line(&mut line).ok()?;
    Some(line)
}

/// Signs in through Guardian's PKCE flow and writes the grant the lane resumes, without sending a password from here.
pub(crate) fn login(email: &str, token_file: &str, code: Option<&str>, no_open: bool) -> ! {
    let Some(endpoint) = Endpoint::parse(
        ferrox_core::foxy::account::GUARDIAN_SERVER,
        crate::quic::system_roots(),
    ) else {
        exit("the Guardian endpoint did not parse");
    };
    let jar = std::sync::Mutex::new(Jar::default());
    let Some(verifier) = verifier() else {
        exit("no randomness for the sign-in verifier");
    };
    let Some(tokens) = TokenFile::new(token_file, email) else {
        exit("the browser sign-in needs an account email and a token file path");
    };
    let location = start_url(&endpoint, &verifier);
    if no_open {
        println!("open this in a browser: {location}");
    } else {
        println!("opening the Firefox sign-in in your browser");
        open(&location);
    }
    let code =
        match code.filter(|code| !code.is_empty()) {
            Some(code) => code.to_owned(),
            None => ask("after signing in, paste the code from the address bar: ").unwrap_or_else(
                || exit("no terminal to ask for the code: pass --code or run from a terminal"),
            ),
        };
    let Some(code) = parse_code(&code) else {
        exit("the sign-in did not hand over a usable authorization code");
    };
    let body = verify_body(&code, &verifier);
    let reply = crate::foxy_challenge::send_with_challenge(
        &endpoint,
        &jar,
        "POST",
        VERIFY_PATH,
        &[
            ("Content-Type", crate::foxy_account::JSON_ACCEPT),
            ("Accept-Language", LANGUAGE),
        ],
        body.as_bytes(),
    )
    .unwrap_or_else(|denied: Denied| exit(&format!("the sign-in could not be verified: {denied}")));
    if reply.status != 200 {
        let text = String::from_utf8_lossy(&reply.body);
        exit(&format!(
            "the sign-in was not verified: HTTP {} {}",
            reply.status,
            text.chars().take(200).collect::<String>()
        ));
    }
    let Some(token) = reply.field("token").filter(|token| !token.is_empty()) else {
        exit("the sign-in returned no access token");
    };
    let expires_at = ferrox_core::foxy::account::jwt_expiry(&token)
        .unwrap_or_else(|| crate::foxy_account::epoch() + 86_400);
    let auth = Auth {
        access_token: token,
        refresh_token: String::new(),
        expires_at,
    };
    if !tokens.save(Some(&auth), None) {
        exit("the grant could not be written to the token file");
    }
    println!("signed in; the grant is stored in {token_file}, expires_at={expires_at}");
    std::process::exit(0);
}

/// The Guardian start page the browser itself must load, so the session that registers the code is the browser's own.
fn start_url(endpoint: &Endpoint, verifier: &str) -> String {
    format!(
        "https://{}{}",
        endpoint.host,
        login_path(&challenge(verifier))
    )
}

fn exit(message: &str) -> ! {
    eprintln!("browser-login: {message}");
    std::process::exit(1);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "windows")]
    #[test]
    fn the_windows_opener_keeps_the_url_out_of_a_shell() {
        let url = "https://example.test/login?a=1&b=2";
        let command = open_command(url);
        assert_ne!(command.get_program(), std::ffi::OsStr::new("cmd"));
        let args: Vec<_> = command.get_args().collect();
        assert_eq!(args, [std::ffi::OsStr::new(url)]);
    }

    #[test]
    fn the_challenge_is_the_rfc_vector() {
        assert_eq!(
            challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
        assert_eq!(verifier().expect("randomness").len(), VERIFIER_LEN);
    }

    #[test]
    fn a_pasted_code_is_read_from_a_url_or_a_bare_value() {
        assert_eq!(
            parse_code("https://vpn.mozilla.org/oauth/success?code=abcDEF123&state=pkce-x")
                .as_deref(),
            Some("abcDEF123")
        );
        assert_eq!(parse_code("abcDEF123").as_deref(), Some("abcDEF123"));
        assert_eq!(parse_code("abc%2DDEF123").as_deref(), Some("abc-DEF123"));
        assert_eq!(parse_code("  "), None);
    }

    #[test]
    fn a_code_query_is_the_exact_parameter() {
        assert_eq!(
            parse_code(
                "https://vpn.mozilla.org/oauth/success?response_code=wrongCODE&code=abcDEF123&state=x"
            )
            .as_deref(),
            Some("abcDEF123")
        );
        assert_eq!(
            parse_code("https://vpn.mozilla.org/oauth/success?response_code=abcDEF123"),
            None
        );
        assert_eq!(
            parse_code("vpn.mozilla.org/oauth/success?response_code=abcDEF123"),
            None
        );
        assert_eq!(
            parse_code("vpn.mozilla.org/oauth/success?response_code=wrongCODE&code=abcDEF123")
                .as_deref(),
            Some("abcDEF123")
        );
    }

    #[test]
    fn a_bare_or_fragment_code_keeps_its_value() {
        assert_eq!(parse_code("code=abcDEF123").as_deref(), Some("abcDEF123"));
        assert_eq!(parse_code("?code=abcDEF123").as_deref(), Some("abcDEF123"));
        assert_eq!(
            parse_code("https://vpn.mozilla.org/oauth/success?state=x#code=abcDEF123").as_deref(),
            Some("abcDEF123")
        );
        assert_eq!(
            parse_code("https://vpn.mozilla.org/oauth/success#/cb?code=abcDEF123").as_deref(),
            Some("abcDEF123")
        );
        assert_eq!(
            parse_code("https://vpn.mozilla.org/oauth/success?state=x#/cb?code=abcDEF123")
                .as_deref(),
            Some("abcDEF123")
        );
        assert_eq!(parse_code("state=x"), None);
    }

    #[test]
    fn the_start_url_names_the_method_and_the_agent() {
        let path = login_path("ch");
        assert!(path.contains("code_challenge=ch"), "{path}");
        assert!(path.contains("code_challenge_method=S256"), "{path}");
        assert!(path.contains("MozillaVPN%2F2.35.0"), "{path}");
    }

    #[test]
    fn a_verify_body_carries_the_code_and_its_verifier() {
        let body = verify_body("c", "v");
        assert!(body.contains(r#""code":"c""#), "{body}");
        assert!(body.contains(r#""code_verifier":"v""#), "{body}");
    }
}

#[cfg(test)]
mod percent_cost {
    fn before_decode(text: &str) -> String {
        let bytes = text.as_bytes();
        if !bytes.contains(&b'%') {
            return text.to_owned();
        }
        let mut out = Vec::with_capacity(bytes.len());
        let mut at = 0;
        while at < bytes.len() {
            let Some(hit) = ferrox_core::foxy::octet_in(bytes, at, b'%') else {
                out.extend_from_slice(&bytes[at..]);
                break;
            };
            out.extend_from_slice(&bytes[at..hit]);
            let high = bytes
                .get(hit + 1)
                .copied()
                .and_then(ferrox_core::hex::digit);
            let low = bytes
                .get(hit + 2)
                .copied()
                .and_then(ferrox_core::hex::digit);
            if let (Some(high), Some(low)) = (high, low) {
                out.push(high << 4 | low);
                at = hit + 3;
            } else {
                out.push(b'%');
                at = hit + 1;
            }
        }
        match String::from_utf8(out) {
            Ok(text) => text,
            Err(error) => String::from_utf8_lossy(error.as_bytes()).into_owned(),
        }
    }

    #[inline(never)]
    fn percent_fast(text: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(super::percent_decode(std::hint::black_box(text)).len());
        }
        total
    }

    #[inline(never)]
    fn percent_before(text: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(before_decode(std::hint::black_box(text)).len());
        }
        total
    }

    #[inline(never)]
    fn percent_old(text: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let bytes = std::hint::black_box(text).as_bytes();
            let mut out = Vec::with_capacity(bytes.len());
            let mut at = 0;
            while at < bytes.len() {
                if bytes[at] == b'%' && at + 2 < bytes.len() {
                    let hex = std::str::from_utf8(&bytes[at + 1..at + 3]).ok();
                    if let Some(byte) = hex.and_then(|hex| u8::from_str_radix(hex, 16).ok()) {
                        out.push(byte);
                        at += 3;
                        continue;
                    }
                }
                out.push(bytes[at]);
                at += 1;
            }
            total = total.wrapping_add(String::from_utf8_lossy(&out).into_owned().len());
        }
        total
    }

    #[test]
    fn the_callback_percent_decode_costs_the_run() {
        let plain = "a-plain-code-with-no-escape".repeat(8);
        let fast_plain = percent_fast(&plain, 4);
        assert_eq!(fast_plain, percent_old(&plain, 4));
        assert_eq!(fast_plain, percent_before(&plain, 4));
        let escaped = "a%20b%2Fc%3Dd".repeat(16);
        let fast_escaped = percent_fast(&escaped, 4);
        assert_eq!(fast_escaped, percent_old(&escaped, 4));
        assert_eq!(fast_escaped, percent_before(&escaped, 4));
        let (decoded, counts) =
            ferrox_core::alloc_count::measure(|| super::percent_decode(&escaped));
        assert_eq!(decoded, "a b/c=d".repeat(16));
        assert_eq!(
            counts.allocs, 1,
            "one buffer moves into the string: {counts:?}"
        );
        assert_eq!(
            decoded.capacity(),
            escaped.len(),
            "the input-sized buffer is kept"
        );
        let (_, old_counts) = ferrox_core::alloc_count::measure(|| percent_old(&escaped, 1));
        assert_eq!(
            old_counts.allocs, 2,
            "the old lossy copy allocated twice: {old_counts:?}"
        );
        for value in ["", "%", "%2", "%2G", "a%2fb", "%FF"] {
            assert_eq!(percent_fast(value, 1), percent_old(value, 1), "{value}");
        }
    }
}
