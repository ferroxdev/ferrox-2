//! A Foxy account as a pasteable link, in the two spellings people type — `foxy://username=…` and `foxy://host:port?username=…` — with the account read as `email` then `username` so a link from either client works.

use std::fmt;
use std::mem::MaybeUninit;

use crate::foxy::inline::InlineString;

pub const SCHEME: &str = "foxy://";
/// The Guardian origin a link gets when it names no other.
pub const DEFAULT_GUARDIAN: &str = "https://vpn.mozilla.org";

#[derive(Clone, Default, PartialEq, Eq)]
pub struct FoxyLink {
    /// The authority, empty when the parameters follow the scheme directly.
    pub authority: InlineString<16>,
    pub params: Vec<(InlineString<32>, InlineString<32>)>,
    pub name: InlineString<16>,
}

struct Params<'a>(&'a [(InlineString<32>, InlineString<32>)]);

impl fmt::Debug for Params<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut map = f.debug_map();
        for (key, value) in self.0 {
            map.entry(key, value);
        }
        map.finish()
    }
}

impl fmt::Debug for FoxyLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FoxyLink")
            .field("authority", &self.authority)
            .field("params", &Params(&self.params[..]))
            .field("name", &self.name)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FoxyLinkError {
    Scheme,
    Port,
}

impl fmt::Display for FoxyLinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Scheme => f.write_str("link must start with foxy://"),
            Self::Port => f.write_str("link port must be a non-zero port number"),
        }
    }
}

impl std::error::Error for FoxyLinkError {}

impl FoxyLink {
    pub fn parse(link: &str) -> Result<Self, FoxyLinkError> {
        let rest = link.strip_prefix(SCHEME).ok_or(FoxyLinkError::Scheme)?;
        let (rest, name_enc) = match rest.split_once('#') {
            Some((head, tail)) => (head, tail),
            None => (rest, ""),
        };
        let (authority, query) = match rest.split_once('?') {
            Some((head, tail)) => (head, tail),
            None => ("", rest),
        };
        let count = query.split('&').filter(|pair| !pair.is_empty()).count();
        let mut params: Vec<(InlineString<32>, InlineString<32>)> = Vec::with_capacity(count);
        let mut bad_port = false;
        for pair in query.split('&').filter(|pair| !pair.is_empty()) {
            let (key, value) = match pair.split_once('=') {
                Some((key, value)) => (key, value),
                None => (pair, ""),
            };
            let mut decoded = (InlineString::new(), InlineString::new());
            percent_decode_into(key, &mut decoded.0);
            percent_decode_into(value, &mut decoded.1);
            if decoded.0.as_bytes() == b"port" {
                let port_text = decoded.1.as_str();
                bad_port = port_text.parse::<u16>().map_or(true, |port| port == 0);
            }
            match params
                .last()
                .map(|(known, _)| known.as_bytes().cmp(decoded.0.as_bytes()))
            {
                None | Some(std::cmp::Ordering::Less) => params.push(decoded),
                Some(std::cmp::Ordering::Equal) => {
                    params.last_mut().expect("just compared").1 = decoded.1;
                }
                Some(std::cmp::Ordering::Greater) => {
                    match params
                        .binary_search_by(|(known, _)| known.as_bytes().cmp(decoded.0.as_bytes()))
                    {
                        Ok(at) => params[at].1 = decoded.1,
                        Err(at) => params.insert(at, decoded),
                    }
                }
            }
        }
        if bad_port {
            return Err(FoxyLinkError::Port);
        }
        let mut link = Self {
            authority: InlineString::new(),
            params,
            name: InlineString::new(),
        };
        percent_decode_into(authority, &mut link.authority);
        percent_decode_into(name_enc, &mut link.name);
        Ok(link)
    }

    #[must_use]
    pub fn param(&self, key: &str) -> &str {
        match self
            .params
            .binary_search_by(|(known, _)| known.as_bytes().cmp(key.as_bytes()))
        {
            Ok(at) => self.params[at].1.as_str(),
            Err(_) => "",
        }
    }

    /// The first of `keys` that carries something, which gives one field two spellings without two parsers.
    #[must_use]
    pub fn first(&self, keys: &[&str]) -> &str {
        keys.iter()
            .map(|key| self.param(key))
            .find(|value| !value.is_empty())
            .unwrap_or("")
    }

    /// The account, under either spelling.
    #[must_use]
    pub fn email(&self) -> &str {
        self.first(&["email", "username", "user"])
    }

    #[must_use]
    pub fn password(&self) -> &str {
        self.first(&["password", "passwd"])
    }

    /// The Guardian origin, the link's own authority when it names one.
    #[must_use]
    pub fn guardian(&self) -> &str {
        if self.authority.is_empty() {
            DEFAULT_GUARDIAN
        } else {
            self.authority.as_str()
        }
    }

    #[must_use]
    pub fn carrier(&self) -> &str {
        self.first(&["carrier", "type"])
    }

    /// The country to pin the dial at, under either spelling; `REC` is a value like any other, not a mode the lane must know.
    #[must_use]
    pub fn country(&self) -> &str {
        self.first(&["country", "cc", "loc"])
    }

    /// The city inside the country: a failover tier, never a filter, so naming a city does not refuse the country.
    #[must_use]
    pub fn city(&self) -> &str {
        self.first(&["city", "cityCode", "city_code"])
    }

    /// An upstream proxy the edge dial chains through, so a proxy-egress-only network can still start the lane; empty means direct.
    #[must_use]
    pub fn upstream_proxy(&self) -> &str {
        self.first(&["upstreamProxy", "upstream_proxy", "via"])
    }

    /// An edge the link names outright, for a link without a catalogue to read; empty lets the catalogue decide.
    #[must_use]
    pub fn host(&self) -> &str {
        self.first(&["host", "edge", "server", "hostname"])
    }

    #[must_use]
    pub fn port(&self) -> u16 {
        self.param("port").parse().unwrap_or(443)
    }
}

#[cfg(test)]
fn percent_decode(text: &str) -> InlineString<32> {
    let mut out = InlineString::new();
    percent_decode_into(text, &mut out);
    out
}

#[inline]
fn percent_decode_into<const N: usize>(text: &str, out: &mut InlineString<N>) {
    let bytes = text.as_bytes();
    if bytes.len() < 64 {
        if !has_percent_or_plus_swar(bytes) {
            out.push_str(text);
            return;
        }
    } else if !needs_percent_decode_long(bytes) {
        out.push_str(text);
        return;
    }
    percent_decode_escaped_into(bytes, out);
}

#[inline]
fn has_percent_or_plus_swar(bytes: &[u8]) -> bool {
    const ONES: u64 = 0x0101_0101_0101_0101;
    const HIGHS: u64 = 0x8080_8080_8080_8080;
    if matches!(bytes.first(), Some(b'%' | b'+')) {
        return true;
    }
    if bytes.len() < 8 {
        return bytes.iter().any(|&byte| byte == b'%' || byte == b'+');
    }
    let percent = u64::from(b'%').wrapping_mul(ONES);
    let plus = u64::from(b'+').wrapping_mul(ONES);
    let mut at = 0usize;
    while at + 8 <= bytes.len() {
        let mut chunk = [0u8; 8];
        chunk.copy_from_slice(&bytes[at..at + 8]);
        let word = u64::from_ne_bytes(chunk);
        let p = word ^ percent;
        let q = word ^ plus;
        if (((p.wrapping_sub(ONES) & !p) | (q.wrapping_sub(ONES) & !q)) & HIGHS) != 0 {
            return true;
        }
        at += 8;
    }
    bytes[at..].iter().any(|&byte| byte == b'%' || byte == b'+')
}

#[cfg(target_arch = "x86_64")]
#[inline(never)]
fn needs_percent_decode_long(bytes: &[u8]) -> bool {
    use core::arch::x86_64::{
        _mm_cmpeq_epi8, _mm_loadu_si128, _mm_movemask_epi8, _mm_or_si128, _mm_set1_epi8,
    };
    let mut at = 0usize;
    let (percent, plus) = unsafe {
        (
            _mm_set1_epi8(b'%'.cast_signed()),
            _mm_set1_epi8(b'+'.cast_signed()),
        )
    };
    while at + 16 <= bytes.len() {
        // SAFETY: every load stays within `bytes`, and SSE2 is part of the x86-64 baseline.
        let block = unsafe { _mm_loadu_si128(bytes.as_ptr().add(at).cast()) };
        let matched =
            unsafe { _mm_or_si128(_mm_cmpeq_epi8(block, percent), _mm_cmpeq_epi8(block, plus)) };
        if unsafe { _mm_movemask_epi8(matched) } != 0 {
            return true;
        }
        at += 16;
    }
    bytes[at..].iter().any(|&byte| byte == b'%' || byte == b'+')
}

#[cfg(target_arch = "aarch64")]
#[inline(never)]
fn needs_percent_decode_long(bytes: &[u8]) -> bool {
    use core::arch::aarch64::{vceqq_u8, vdupq_n_u8, vld1q_u8, vmaxvq_u8, vorrq_u8};
    let mut at = 0usize;
    // SAFETY: NEON is mandatory on aarch64, and every load stays inside `bytes`.
    unsafe {
        let percent = vdupq_n_u8(b'%');
        let plus = vdupq_n_u8(b'+');
        while at + 16 <= bytes.len() {
            let block = vld1q_u8(bytes.as_ptr().add(at));
            let matched = vorrq_u8(vceqq_u8(block, percent), vceqq_u8(block, plus));
            if vmaxvq_u8(matched) != 0 {
                return true;
            }
            at += 16;
        }
    }
    bytes[at..].iter().any(|&byte| byte == b'%' || byte == b'+')
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
#[inline]
fn needs_percent_decode_long(bytes: &[u8]) -> bool {
    bytes.iter().any(|&byte| byte == b'%' || byte == b'+')
}

fn percent_decode_escaped_into<const N: usize>(bytes: &[u8], out: &mut InlineString<N>) {
    if bytes.len() <= 128 {
        let mut buf = [MaybeUninit::<u8>::uninit(); 128];
        let base = buf.as_mut_ptr().cast::<u8>();
        let mut len = 0;
        let mut at = 0;
        let mut high = 0u8;
        while at < bytes.len() {
            let byte = if let Some(decoded) = escape_byte(bytes, at) {
                at += 3;
                decoded
            } else {
                let raw = bytes[at];
                at += 1;
                if raw == b'+' { b' ' } else { raw }
            };
            high |= byte;
            // SAFETY: every output consumes at least one input, so len < bytes.len() <= 128.
            unsafe { base.add(len).write(byte) };
            len += 1;
        }
        // SAFETY: the loop initialised bytes 0..len.
        let decoded = unsafe { std::slice::from_raw_parts(base, len) };
        if high & 0x80 != 0 && std::str::from_utf8(decoded).is_err() {
            *out = InlineString::from_owned(String::from_utf8_lossy(decoded).into_owned());
            return;
        }
        // SAFETY: ASCII output is UTF-8, and non-ASCII output was validated above.
        out.push_str(unsafe { std::str::from_utf8_unchecked(decoded) });
        return;
    }
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut at = 0usize;
    while at < bytes.len() {
        let (byte, step) = decode_next(bytes, at);
        decoded.push(byte);
        at += step;
    }
    match String::from_utf8(decoded) {
        Ok(text) => *out = InlineString::from_owned(text),
        Err(err) => {
            *out = InlineString::from_owned(String::from_utf8_lossy(err.as_bytes()).into_owned());
        }
    }
}

#[inline]
fn escape_byte(bytes: &[u8], at: usize) -> Option<u8> {
    if bytes[at] == b'%'
        && at + 2 < bytes.len()
        && let (Some(hi), Some(lo)) = (hex(bytes[at + 1]), hex(bytes[at + 2]))
    {
        return Some(hi << 4 | lo);
    }
    None
}

#[inline]
fn decode_next(bytes: &[u8], at: usize) -> (u8, usize) {
    if let Some(byte) = escape_byte(bytes, at) {
        return (byte, 3);
    }
    if bytes[at] == b'+' {
        return (b' ', 1);
    }
    (bytes[at], 1)
}

const fn hex(byte: u8) -> Option<u8> {
    crate::hex::digit(byte)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credentials_go_in_after_the_scheme_or_after_an_authority() {
        for link in [
            "foxy://username=a@b.c&password=pw",
            "foxy://?username=a@b.c&password=pw",
            "foxy://vpn.mozilla.org?username=a@b.c&password=pw",
        ] {
            let parsed = FoxyLink::parse(link).expect(link);
            assert_eq!(parsed.email(), "a@b.c", "{link}");
            assert_eq!(parsed.password(), "pw", "{link}");
        }
        assert_eq!(
            FoxyLink::parse("foxy://username=a@b.c")
                .expect("parses")
                .guardian(),
            DEFAULT_GUARDIAN
        );
        assert_eq!(
            FoxyLink::parse("foxy://vpn.example.org?username=a@b.c")
                .expect("parses")
                .guardian(),
            "vpn.example.org"
        );
    }

    #[test]
    fn an_account_is_called_email_or_username_and_not_both() {
        assert_eq!(
            FoxyLink::parse("foxy://email=e@f.gh&username=u@f.gh")
                .expect("parses")
                .email(),
            "e@f.gh"
        );
        assert_eq!(
            FoxyLink::parse("foxy://username=u%40f.gh&password=p%26w")
                .expect("parses")
                .email(),
            "u@f.gh"
        );
        assert_eq!(
            FoxyLink::parse("foxy://username=u@f.gh&password=p%26w")
                .expect("parses")
                .password(),
            "p&w"
        );
    }

    #[test]
    fn the_carrier_the_lane_carries_and_the_name_it_is_given_are_not_the_pass() {
        let parsed = FoxyLink::parse("foxy://username=a@b.c&password=pw&carrier=h3&pass=t#home")
            .expect("parses");
        assert_eq!(parsed.carrier(), "h3");
        assert_eq!(parsed.param("pass"), "t");
        assert_eq!(parsed.password(), "pw", "the pass is not the password");
        assert_eq!(parsed.name, "home");
    }

    #[test]
    fn a_link_carries_the_whole_lane_not_just_the_credentials() {
        let link = FoxyLink::parse(
            "foxy://vpn.example.org?email=a%40b.c&password=pw&code=424242&country=us&city=SFO&carrier=auto&spkiPins=sha256%2FAAA%2C-sha256%2FBBB&exitProbe=cloudflare.com%2Fcdn-cgi%2Ftrace&directPorts=22%2C53&directDomains=lan.example&edge=edge.example&port=8443#home",
        )
        .expect("parses");
        assert_eq!(link.email(), "a@b.c");
        assert_eq!(link.password(), "pw");
        assert_eq!(link.param("code"), "424242");
        assert_eq!(
            link.country(),
            "us",
            "the lane upper-cases it, not the parser"
        );
        assert_eq!(link.city(), "SFO");
        assert_eq!(link.carrier(), "auto");
        assert_eq!(link.param("spkiPins"), "sha256/AAA,-sha256/BBB");
        assert_eq!(link.param("exitProbe"), "cloudflare.com/cdn-cgi/trace");
        assert_eq!(link.param("directPorts"), "22,53");
        assert_eq!(link.param("directDomains"), "lan.example");
        assert_eq!(link.host(), "edge.example");
        assert_eq!(link.port(), 8443);
        assert_eq!(link.name, "home");
    }

    #[test]
    fn an_upstream_proxy_rides_the_link_under_three_names_or_not_at_all() {
        assert_eq!(
            FoxyLink::parse("foxy://username=a@b.c&upstreamProxy=http%3A%2F%2Fp%3A8080")
                .expect("parses")
                .upstream_proxy(),
            "http://p:8080"
        );
        assert_eq!(
            FoxyLink::parse("foxy://username=a@b.c&via=socks5%3A%2F%2Fp%3A1080")
                .expect("parses")
                .upstream_proxy(),
            "socks5://p:1080"
        );
        assert_eq!(
            FoxyLink::parse("foxy://username=a@b.c")
                .expect("parses")
                .upstream_proxy(),
            ""
        );
    }

    #[test]
    fn an_edge_the_link_does_not_name_is_not_invented() {
        let link = FoxyLink::parse("foxy://email=a@b.c&password=pw").expect("parses");
        assert_eq!(link.host(), "");
        assert_eq!(link.port(), 443);
        assert_eq!(link.country(), "");
        assert_eq!(link.city(), "");
    }

    #[test]
    fn a_link_that_is_not_a_foxy_link_is_refused_rather_than_guessed() {
        assert_eq!(FoxyLink::default().guardian(), DEFAULT_GUARDIAN);
        assert_eq!(FoxyLink::parse("vless://x"), Err(FoxyLinkError::Scheme));
        assert_eq!(
            FoxyLink::parse("https://vpn.mozilla.org"),
            Err(FoxyLinkError::Scheme)
        );
        assert_eq!(FoxyLink::parse("foxy://").expect("parses").email(), "");
    }

    #[test]
    fn a_bare_key_and_a_lost_escape_are_both_read_as_they_are() {
        assert_eq!(
            FoxyLink::parse("foxy://username&password")
                .expect("parses")
                .password(),
            ""
        );
        assert_eq!(
            FoxyLink::parse("foxy://username=a@b.c&password=p%")
                .expect("parses")
                .password(),
            "p%"
        );
        assert_eq!(
            FoxyLink::parse("foxy://username=a%2Bb&password=x")
                .expect("parses")
                .email(),
            "a+b"
        );
    }
}

#[cfg(test)]
mod percent_cost {
    const fn old_hex(byte: u8) -> Option<u8> {
        match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            b'A'..=b'F' => Some(byte - b'A' + 10),
            _ => None,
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
    fn percent_old(text: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let bytes = std::hint::black_box(text).as_bytes();
            let mut out = Vec::with_capacity(bytes.len());
            let mut at = 0;
            while at < bytes.len() {
                if bytes[at] == b'%'
                    && at + 2 < bytes.len()
                    && let (Some(hi), Some(lo)) = (old_hex(bytes[at + 1]), old_hex(bytes[at + 2]))
                {
                    out.push(hi << 4 | lo);
                    at += 3;
                    continue;
                }
                if bytes[at] == b'+' {
                    out.push(b' ');
                    at += 1;
                    continue;
                }
                out.push(bytes[at]);
                at += 1;
            }
            total = total.wrapping_add(String::from_utf8_lossy(&out).len());
        }
        total
    }

    #[test]
    fn the_link_percent_decode_costs_the_run() {
        let plain = "a-plain-link-value-with-no-escape".repeat(4);
        assert_eq!(percent_fast(&plain, 4), percent_old(&plain, 4));
        let escaped = "a%20b%2Fc+d".repeat(16);
        assert_eq!(percent_fast(&escaped, 4), percent_old(&escaped, 4));
    }
}
