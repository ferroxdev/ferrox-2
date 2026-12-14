use crate::sockopt::SocketOptions;
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

const DNS_CNAME: u16 = 5;
const DNS_HTTPS: u16 = 65;
const DNS_CLASS_IN: u16 = 1;
const EDNS_OPT: u16 = 41;
const ECH_PARAM: u16 = 5;
const TIMEOUT: Duration = Duration::from_secs(5);
const MAX_ALIASES: usize = 8;

type Cache = HashMap<String, (Instant, Vec<u8>)>;

enum Answer {
    Found(Vec<u8>, u32, usize),
    Alias(String, u32),
}

static CACHE: OnceLock<Mutex<Cache>> = OnceLock::new();

thread_local! {
    static CACHE_KEY: RefCell<String> = const { RefCell::new(String::new()) };
}

pub(crate) fn resolve(
    text: &str,
    server_name: &str,
    options: Option<&SocketOptions>,
) -> Result<Vec<u8>, String> {
    if !text.contains("://") {
        let bytes = ferrox_core::tls::decode_ech_config(text)?;
        return ferrox_core::tls::normalize_ech_config_list(bytes);
    }
    let (name, server) = split(text, server_name)?;
    let cache = CACHE.get_or_init(Default::default);
    let stale = {
        let kept = cache.lock().map_err(|_| "ech: cache poisoned")?;
        with_cache_key(server, &name, options, |key| kept.get(key).cloned())
    };
    if let Some((expires, bytes)) = &stale
        && *expires > Instant::now()
    {
        return Ok(bytes.clone());
    }
    let queried = query(&name, server, options).and_then(|(bytes, ttl)| {
        ferrox_core::tls::normalize_ech_config_list(bytes).map(|list| (list, ttl))
    });
    match queried {
        Ok((bytes, ttl)) => {
            let expires = Instant::now() + Duration::from_secs(u64::from(ttl.max(1)));
            let mut kept = cache.lock().map_err(|_| "ech: cache poisoned")?;
            with_cache_key(server, &name, options, |key| {
                cache_store(&mut kept, key.to_owned(), expires, bytes.clone());
            });
            Ok(bytes)
        }
        Err(why) => stale
            .filter(|(expires, _)| {
                expires
                    .checked_add(Duration::from_secs(STALE_GRACE_SECS))
                    .is_some_and(|until| Instant::now() < until)
            })
            .map(|(_, bytes)| bytes)
            .ok_or_else(|| format!("ech: {why}")),
    }
}

fn with_cache_key<R>(
    server: &str,
    name: &str,
    options: Option<&SocketOptions>,
    use_key: impl FnOnce(&str) -> R,
) -> R {
    CACHE_KEY.with_borrow_mut(|key| {
        key.clear();
        key.push_str(server);
        key.push('|');
        key.push_str(name);
        if let Some(options) = options {
            key.push('|');
            let _ = write!(key, "{options:?}");
        }
        use_key(key)
    })
}

/// How long past expiry a refresh failure may still serve the stale config: bounded, so suppressing the DNS endpoint cannot pin a rotated-out key forever.
const STALE_GRACE_SECS: u64 = 3600;
/// Entries the process-global ECH cache holds before expired ones are swept and the rest cleared.
const ECH_CACHE_CAP: usize = 1024;

/// Insert one refreshed config, sweeping expired entries (and clearing outright if still full) so unique names cannot grow the cache without bound.
fn cache_store(
    kept: &mut HashMap<String, (Instant, Vec<u8>)>,
    key: String,
    expires: Instant,
    bytes: Vec<u8>,
) {
    if !kept.contains_key(&key) && kept.len() >= ECH_CACHE_CAP {
        let now = Instant::now();
        kept.retain(|_, (until, _)| *until > now);
        if kept.len() >= ECH_CACHE_CAP {
            kept.clear();
        }
    }
    kept.insert(key, (expires, bytes));
}

fn split<'a>(text: &'a str, server_name: &str) -> Result<(String, &'a str), String> {
    let (name, server) = match text.find("://") {
        Some(scheme) => match text[..scheme].split_once('+') {
            Some((name, _)) => (name, &text[name.len() + 1..]),
            None => (server_name, text),
        },
        None => (server_name, text),
    };
    if name.is_empty() || name.parse::<std::net::IpAddr>().is_ok() {
        return Err(
            "Using DNS for ECH Config needs serverName or use Server format example.com+https://192.0.2.53/dns-query"
                .to_owned(),
        );
    }
    Ok((name.to_owned(), server))
}

fn query(
    name: &str,
    server: &str,
    options: Option<&SocketOptions>,
) -> Result<(Vec<u8>, u32), String> {
    // The installed resolver is authoritative when one is configured: the ECH name rides its transports (routed/encrypted per operator DNS) instead of a direct local dial that bypasses routing and leaks the name to the configured ECH endpoint's network path. Its miss falls through to the configured ECH server transports below.
    if let Some(resolver) = crate::dnsapp::installed()
        && let Some(records) = resolver.query_records(name, DNS_HTTPS)
        && let Some(ech) = records.iter().find_map(|rdata| ech_from_rdata(rdata))
    {
        return Ok((ech, 300));
    }
    if let Some(rest) = server.strip_prefix("https://") {
        let (authority_text, path) = rest
            .split_once('/')
            .map(|(authority, path)| (authority, format!("/{path}")))
            .unwrap_or((rest, "/dns-query".to_owned()));
        let (host, port) = authority(authority_host(authority_text), 443);
        return doh(&host, port, &path, name, false, options);
    }
    if let Some(rest) = server.strip_prefix("h2c://") {
        let (authority_text, path) = rest
            .split_once('/')
            .map(|(authority, path)| (authority, format!("/{path}")))
            .unwrap_or((rest, "/dns-query".to_owned()));
        let (host, port) = authority(authority_host(authority_text), 80);
        return doh(&host, port, &path, name, true, options);
    }
    if let Some(rest) = server.strip_prefix("udp://") {
        let (host, port) = authority(authority_host(rest), 53);
        return udp(&host, port, name, options);
    }
    if let Some(rest) = server.strip_prefix("tcp://") {
        let (host, port) = authority(authority_host(rest), 53);
        return tcp(&host, port, name, options);
    }
    Err(format!("unsupported ECH DNS server {server}"))
}

/// The `ech` parameter of one HTTPS record's rdata (priority + target + params), bounds-checked; a compression pointer in the target ends the name walk (its pointee cannot be followed without the packet, which `query_records` does not retain).
fn ech_from_rdata(rdata: &[u8]) -> Option<Vec<u8>> {
    if rdata.len() < 2 || u16::from_be_bytes([rdata[0], rdata[1]]) == 0 {
        return None;
    }
    let mut pos = 2usize;
    loop {
        let len = usize::from(*rdata.get(pos)?);
        pos += 1;
        if len == 0 {
            break;
        }
        if len & 0xc0 == 0xc0 {
            pos += 1;
            if pos > rdata.len() {
                return None;
            }
            break;
        }
        pos = pos.checked_add(len)?;
    }
    while pos + 4 <= rdata.len() {
        let key = u16::from_be_bytes([rdata[pos], rdata[pos + 1]]);
        let length = usize::from(u16::from_be_bytes([rdata[pos + 2], rdata[pos + 3]]));
        let start = pos + 4;
        let end = start.checked_add(length)?;
        if end > rdata.len() {
            return None;
        }
        if key == ECH_PARAM {
            return Some(rdata[start..end].to_vec());
        }
        pos = end;
    }
    None
}

fn authority_host(text: &str) -> &str {
    text.split('/').next().unwrap_or(text)
}

fn authority(text: &str, default_port: u16) -> (String, u16) {
    match text.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') || host.ends_with(']') => match port.parse() {
            Ok(port) => (host.trim_matches(['[', ']']).to_owned(), port),
            Err(_) => (text.trim_matches(['[', ']']).to_owned(), default_port),
        },
        _ => (text.trim_matches(['[', ']']).to_owned(), default_port),
    }
}

fn question(name: &str, id: u16, edns: bool) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(64 + name.len());
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&u16::from(edns).to_be_bytes());
    let name = name.strip_suffix('.').unwrap_or(name);
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(format!("ech: invalid DNS name {name}"));
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&DNS_HTTPS.to_be_bytes());
    out.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
    if edns {
        out.push(0);
        out.extend_from_slice(&EDNS_OPT.to_be_bytes());
        out.extend_from_slice(&4096u16.to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
    }
    Ok(out)
}

fn random_id() -> Result<u16, String> {
    let mut raw = [0u8; 2];
    crate::entropy::fill(&mut raw).ok_or_else(|| "ech: no randomness".to_owned())?;
    Ok(u16::from_be_bytes(raw))
}

fn follow<F>(mut ask: F, name: &str) -> Result<(Vec<u8>, u32), String>
where
    F: FnMut(&str) -> Result<Answer, String>,
{
    let mut name = name.to_owned();
    let mut seen: Vec<String> = Vec::new();
    let mut hops = 0;
    let mut ttl = u32::MAX;
    loop {
        if seen.iter().any(|seen| seen.eq_ignore_ascii_case(&name)) {
            return Err("ech: alias loop".to_owned());
        }
        seen.push(name.clone());
        match ask(&name)? {
            Answer::Found(ech, found, local) => {
                if hops + local > MAX_ALIASES {
                    return Err("ech: alias chain too long".to_owned());
                }
                return Ok((ech, ttl.min(found)));
            }
            Answer::Alias(next, alias_ttl) => {
                hops += 1;
                if hops > MAX_ALIASES {
                    return Err("ech: alias chain too long".to_owned());
                }
                ttl = ttl.min(alias_ttl);
                name = next;
            }
        }
    }
}

fn udp(
    host: &str,
    port: u16,
    name: &str,
    options: Option<&SocketOptions>,
) -> Result<(Vec<u8>, u32), String> {
    follow(|name| udp_once(host, port, name, options), name)
}

fn udp_once(
    host: &str,
    port: u16,
    name: &str,
    options: Option<&SocketOptions>,
) -> Result<Answer, String> {
    let id = random_id()?;
    let packet = question(name, id, true)?;
    let response = crate::dnsnet::udp(host, port, &packet, None, options, TIMEOUT, true)?;
    // A UDP answer over the 512-byte limit carries the truncation bit, so the question moves to TCP — but only once the id proves the datagram is the answer to this question.
    let id_matches = response
        .get(0..2)
        .is_some_and(|head| u16::from_be_bytes([head[0], head[1]]) == id);
    if id_matches && response.get(2).is_some_and(|byte| byte & 0x02 != 0) {
        return tcp_once(host, port, name, options);
    }
    parse_answer(&response, Some(id), name)
}

fn tcp(
    host: &str,
    port: u16,
    name: &str,
    options: Option<&SocketOptions>,
) -> Result<(Vec<u8>, u32), String> {
    follow(|name| tcp_once(host, port, name, options), name)
}

fn tcp_once(
    host: &str,
    port: u16,
    name: &str,
    options: Option<&SocketOptions>,
) -> Result<Answer, String> {
    let id = random_id()?;
    let packet = question(name, id, false)?;
    let response = crate::dnsnet::tcp(host, port, &packet, None, options, TIMEOUT, true)?;
    parse_answer(&response, Some(id), name)
}

fn doh(
    host: &str,
    port: u16,
    path: &str,
    name: &str,
    cleartext: bool,
    options: Option<&SocketOptions>,
) -> Result<(Vec<u8>, u32), String> {
    follow(
        |name| doh_once(host, port, path, name, cleartext, options),
        name,
    )
}

fn doh_once(
    host: &str,
    port: u16,
    path: &str,
    name: &str,
    cleartext: bool,
    options: Option<&SocketOptions>,
) -> Result<Answer, String> {
    let packet = question(name, 0, true)?;
    let body = crate::dnsnet::doh(
        host, port, path, cleartext, &packet, None, options, TIMEOUT, true,
    )?;
    parse_answer(&body, None, name)
}

#[cfg(test)]
fn parse_response(packet: &[u8], id: Option<u16>, name: &str) -> Result<(Vec<u8>, u32), String> {
    match parse_answer(packet, id, name)? {
        Answer::Found(ech, ttl, _) => Ok((ech, ttl)),
        Answer::Alias(alias, _) => Err(format!("ech: alias {alias} carried no ECH config")),
    }
}

/// Walk the question section, requiring the first question to echo the name, HTTPS type and IN class that was asked; returns the offset just past it.
fn check_echoed_question(packet: &[u8], name: &str) -> Result<usize, String> {
    let questions = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
    if questions == 0 {
        return Err("ech: DNS response carries no question".to_owned());
    }
    let mut at = 12;
    for index in 0..questions {
        let echoed = read_name(packet, &mut at)?;
        let kind = take_u16(packet, &mut at)?;
        let class = take_u16(packet, &mut at)?;
        if index == 0
            && (!echoed.eq_ignore_ascii_case(name) || kind != DNS_HTTPS || class != DNS_CLASS_IN)
        {
            return Err("ech: DNS question changed".to_owned());
        }
    }
    Ok(at)
}

fn parse_answer(packet: &[u8], id: Option<u16>, name: &str) -> Result<Answer, String> {
    let name = name.strip_suffix('.').unwrap_or(name);
    if packet.len() < 12 {
        return Err("ech: short DNS response".to_owned());
    }
    let got_id = u16::from_be_bytes([packet[0], packet[1]]);
    if let Some(id) = id
        && got_id != id
    {
        return Err("ech: DNS response id mismatch".to_owned());
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    if flags & 0x8000 == 0 {
        return Err("ech: DNS response is not an answer".to_owned());
    }
    if flags & 0x000f != 0 {
        return Err(format!("ech: DNS rcode {}", flags & 0x000f));
    }
    let answers = usize::from(u16::from_be_bytes([packet[6], packet[7]]));
    let mut at = check_echoed_question(packet, name)?;
    let mut records = Vec::new();
    for _ in 0..answers {
        let owner = read_name(packet, &mut at)?;
        let kind = take_u16(packet, &mut at)?;
        let class = take_u16(packet, &mut at)?;
        if class != DNS_CLASS_IN {
            return Err("ech: DNS answer carries another class".to_owned());
        }
        let ttl = take_u32(packet, &mut at)?;
        let length = usize::from(take_u16(packet, &mut at)?);
        let end = at
            .checked_add(length)
            .filter(|end| *end <= packet.len())
            .ok_or("ech: answer past the end")?;
        records.push((owner, kind, ttl, at, end));
        at = end;
    }
    let redirected = redirected_owners(packet, &records);
    let mut names = vec![name.to_ascii_lowercase()];
    let mut alias_ttl = u32::MAX;
    loop {
        let before = names.len();
        for (owner, kind, ttl, start, end) in &records {
            if !names.iter().any(|seen| seen.eq_ignore_ascii_case(owner)) {
                continue;
            }
            let mut next = *start;
            let target = match *kind {
                DNS_CNAME => read_name(packet, &mut next)?,
                DNS_HTTPS => {
                    let priority = take_u16(packet, &mut next)?;
                    if priority != 0 {
                        continue;
                    }
                    read_name(packet, &mut next)?
                }
                _ => continue,
            };
            if next > *end {
                return Err("ech: alias name past its record".to_owned());
            }
            if target.is_empty()
                || target == "."
                || names.iter().any(|seen| seen.eq_ignore_ascii_case(&target))
            {
                continue;
            }
            if names.len() > MAX_ALIASES {
                return Err("ech: alias chain too long".to_owned());
            }
            alias_ttl = alias_ttl.min(*ttl);
            names.push(target.to_ascii_lowercase());
        }
        if names.len() == before {
            break;
        }
    }
    for (owner, kind, ttl, start, end) in &records {
        if *kind == DNS_HTTPS
            && names.iter().any(|seen| seen.eq_ignore_ascii_case(owner))
            && !redirected
                .iter()
                .any(|seen| seen.eq_ignore_ascii_case(owner))
            && let Some(ech) = svcb_ech(packet, *start, *end)?
        {
            return Ok(Answer::Found(ech, (*ttl).min(alias_ttl), names.len() - 1));
        }
    }
    if let Some(alias) = names.into_iter().nth(1) {
        return Ok(Answer::Alias(alias, alias_ttl));
    }
    Err(format!("ech: no ECH config in the HTTPS record for {name}"))
}

fn redirected_owners(
    packet: &[u8],
    records: &[(String, u16, u32, usize, usize)],
) -> HashSet<String> {
    let mut owners = HashSet::new();
    for (owner, kind, _, start, _) in records {
        let mut at = *start;
        if *kind == DNS_HTTPS && matches!(take_u16(packet, &mut at), Ok(0)) {
            owners.insert(owner.to_ascii_lowercase());
        }
    }
    owners
}

fn svcb_ech(packet: &[u8], start: usize, end: usize) -> Result<Option<Vec<u8>>, String> {
    let mut at = start;
    let priority = take_u16(packet, &mut at)?;
    if priority == 0 {
        return Ok(None);
    }
    skip_name(packet, &mut at)?;
    if at > end {
        return Err("ech: SVCB target past the end".to_owned());
    }
    while at + 4 <= end {
        let key = take_u16(packet, &mut at)?;
        let length = usize::from(take_u16(packet, &mut at)?);
        let value_end = at
            .checked_add(length)
            .filter(|value_end| *value_end <= end)
            .ok_or("ech: SVCB parameter past the end")?;
        if key == ECH_PARAM {
            return Ok(Some(packet[at..value_end].to_vec()));
        }
        at = value_end;
    }
    Ok(None)
}

fn skip_name(packet: &[u8], at: &mut usize) -> Result<(), String> {
    read_name(packet, at).map(|_| ())
}

fn read_name(packet: &[u8], at: &mut usize) -> Result<String, String> {
    let mut pos = *at;
    let mut resume = None;
    let mut hops = 0;
    let mut out = String::new();
    loop {
        let length = *packet.get(pos).ok_or("ech: name past the end")?;
        if length == 0 {
            *at = resume.unwrap_or(pos + 1);
            return Ok(out);
        }
        if length & 0xc0 == 0xc0 {
            let low = *packet.get(pos + 1).ok_or("ech: short pointer")?;
            if resume.is_none() {
                resume = Some(pos + 2);
            }
            pos = (usize::from(length & 0x3f) << 8) | usize::from(low);
            hops += 1;
            if hops > 32 {
                return Err("ech: name pointer loop".to_owned());
            }
            continue;
        }
        let length = usize::from(length);
        let end = pos
            .checked_add(1 + length)
            .filter(|end| *end <= packet.len())
            .ok_or("ech: label past the end")?;
        if !out.is_empty() {
            out.push('.');
        }
        out.push_str(std::str::from_utf8(&packet[pos + 1..end]).unwrap_or(""));
        pos = end;
    }
}

fn take_u16(packet: &[u8], at: &mut usize) -> Result<u16, String> {
    let end = at
        .checked_add(2)
        .filter(|end| *end <= packet.len())
        .ok_or("ech: short u16")?;
    let value = u16::from_be_bytes([packet[*at], packet[*at + 1]]);
    *at = end;
    Ok(value)
}

fn take_u32(packet: &[u8], at: &mut usize) -> Result<u32, String> {
    let end = at
        .checked_add(4)
        .filter(|end| *end <= packet.len())
        .ok_or("ech: short u32")?;
    let value = u32::from_be_bytes([
        packet[*at],
        packet[*at + 1],
        packet[*at + 2],
        packet[*at + 3],
    ]);
    *at = end;
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_id_rides_the_shared_pool() {
        crate::entropy::drain_to_boundary();
        let start = crate::entropy::fills();
        for _ in 0..1024 {
            let _ = random_id().expect("draws");
        }
        assert_eq!(
            crate::entropy::fills() - start,
            1,
            "2048 id bytes ride one fill"
        );
    }

    fn response(packet: &mut Vec<u8>, name: &str, ech: &[u8], id: u16) {
        packet.extend_from_slice(&id.to_be_bytes());
        packet.extend_from_slice(&0x8180u16.to_be_bytes());
        packet.extend_from_slice(&1u16.to_be_bytes());
        packet.extend_from_slice(&1u16.to_be_bytes());
        packet.extend_from_slice(&0u16.to_be_bytes());
        packet.extend_from_slice(&0u16.to_be_bytes());
        for label in name.split('.') {
            packet.push(label.len() as u8);
            packet.extend_from_slice(label.as_bytes());
        }
        packet.push(0);
        packet.extend_from_slice(&DNS_HTTPS.to_be_bytes());
        packet.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        packet.extend_from_slice(&[0xc0, 0x0c]);
        packet.extend_from_slice(&DNS_HTTPS.to_be_bytes());
        packet.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        packet.extend_from_slice(&300u32.to_be_bytes());
        let mut rdata = Vec::new();
        rdata.extend_from_slice(&1u16.to_be_bytes());
        rdata.push(0);
        rdata.extend_from_slice(&ECH_PARAM.to_be_bytes());
        rdata.extend_from_slice(&(ech.len() as u16).to_be_bytes());
        rdata.extend_from_slice(ech);
        packet.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        packet.extend_from_slice(&rdata);
    }

    #[test]
    fn a_header_claiming_answers_allocates_nothing_for_them() {
        let mut packet = Vec::new();
        packet.extend_from_slice(&7u16.to_be_bytes());
        packet.extend_from_slice(&0x8180u16.to_be_bytes());
        packet.extend_from_slice(&0u16.to_be_bytes());
        packet.extend_from_slice(&u16::MAX.to_be_bytes());
        packet.extend_from_slice(&0u16.to_be_bytes());
        packet.extend_from_slice(&0u16.to_be_bytes());
        let (got, counts) =
            ferrox_core::alloc_count::measure(|| parse_answer(&packet, Some(7), "example.com"));
        assert!(got.is_err(), "answers with no body refuse");
        assert!(
            counts.bytes < 64 * 1024,
            "a 12-byte header claiming 65535 answers allocated {} bytes",
            counts.bytes
        );
    }

    #[test]
    fn a_response_echoing_another_question_is_refused() {
        let mut packet = Vec::new();
        response(&mut packet, "other.test", &[1, 2, 3, 4], 0);
        let error = parse_response(&packet, Some(0), "example.com")
            .expect_err("the echoed question is not the one asked");
        assert!(error.contains("question changed"), "{error}");
    }

    #[test]
    fn an_answer_in_another_class_is_refused() {
        let mut packet = Vec::new();
        response(&mut packet, "example.com", &[1, 2, 3, 4], 0);
        // header(12) + question wire(13) + qtype/qclass(4) + owner pointer(2) + kind(2) puts the answer class at 33.
        packet[33] = 0;
        packet[34] = 3;
        let error = parse_response(&packet, Some(0), "example.com")
            .expect_err("a CH-class answer is not an ECH source");
        assert!(error.contains("another class"), "{error}");
    }

    #[test]
    fn the_ech_cache_sweeps_and_clears_at_its_cap() {
        let mut kept: HashMap<String, (Instant, Vec<u8>)> = HashMap::new();
        let future = Instant::now() + Duration::from_secs(60);
        for at in 0..2000 {
            cache_store(&mut kept, format!("k{at}"), future, vec![1]);
            assert!(kept.len() <= ECH_CACHE_CAP, "the cache outgrew its cap");
        }
    }

    #[test]
    fn an_https_answer_carries_the_ech_parameter() {
        let mut packet = Vec::new();
        response(&mut packet, "example.com", &[1, 2, 3, 4], 0);
        let (ech, ttl) = parse_response(&packet, Some(0), "example.com").unwrap();
        assert_eq!(ech, [1, 2, 3, 4]);
        assert_eq!(ttl, 300);
    }

    fn cname(packet: &mut Vec<u8>, target: &str) {
        packet.extend_from_slice(&[0xc0, 0x0c]);
        packet.extend_from_slice(&DNS_CNAME.to_be_bytes());
        packet.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        packet.extend_from_slice(&300u32.to_be_bytes());
        let mut rdata = Vec::new();
        name(&mut rdata, target);
        packet.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        packet.extend_from_slice(&rdata);
    }

    #[test]
    fn eight_aliases_still_reach_the_ech_parameter() {
        let mut packet = Vec::new();
        packet.extend_from_slice(&0u16.to_be_bytes());
        packet.extend_from_slice(&0x8180u16.to_be_bytes());
        packet.extend_from_slice(&1u16.to_be_bytes());
        packet.extend_from_slice(&9u16.to_be_bytes());
        packet.extend_from_slice(&0u16.to_be_bytes());
        packet.extend_from_slice(&0u16.to_be_bytes());
        name(&mut packet, "example.com");
        packet.extend_from_slice(&DNS_HTTPS.to_be_bytes());
        packet.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        for index in 0..MAX_ALIASES {
            cname(&mut packet, &format!("alias{index}.test"));
        }
        record(&mut packet, 1, "", Some(&[9, 8, 7, 6]));
        let answer = parse_answer(&packet, Some(0), "example.com").expect("eight aliases fit");
        assert!(matches!(answer, Answer::Found(_, _, 8)));
    }

    fn name(packet: &mut Vec<u8>, value: &str) {
        if value.is_empty() {
            packet.push(0);
            return;
        }
        for label in value.split('.') {
            packet.push(label.len() as u8);
            packet.extend_from_slice(label.as_bytes());
        }
        packet.push(0);
    }

    fn record(packet: &mut Vec<u8>, priority: u16, target: &str, ech: Option<&[u8]>) {
        packet.extend_from_slice(&[0xc0, 0x0c]);
        packet.extend_from_slice(&DNS_HTTPS.to_be_bytes());
        packet.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        packet.extend_from_slice(&300u32.to_be_bytes());
        let mut rdata = Vec::new();
        rdata.extend_from_slice(&priority.to_be_bytes());
        name(&mut rdata, target);
        if let Some(ech) = ech {
            rdata.extend_from_slice(&ECH_PARAM.to_be_bytes());
            rdata.extend_from_slice(&(ech.len() as u16).to_be_bytes());
            rdata.extend_from_slice(ech);
        }
        packet.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        packet.extend_from_slice(&rdata);
    }

    #[test]
    fn an_alias_mode_owner_does_not_supply_ech() {
        let mut packet = Vec::new();
        packet.extend_from_slice(&0u16.to_be_bytes());
        packet.extend_from_slice(&0x8180u16.to_be_bytes());
        packet.extend_from_slice(&1u16.to_be_bytes());
        packet.extend_from_slice(&2u16.to_be_bytes());
        packet.extend_from_slice(&0u16.to_be_bytes());
        packet.extend_from_slice(&0u16.to_be_bytes());
        name(&mut packet, "example.com");
        packet.extend_from_slice(&DNS_HTTPS.to_be_bytes());
        packet.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        record(&mut packet, 0, "alias.test", None);
        record(&mut packet, 1, "", Some(&[1, 2, 3, 4]));
        assert!(matches!(
            parse_answer(&packet, Some(0), "example.com"),
            Ok(Answer::Alias(alias, _)) if alias == "alias.test"
        ));
    }

    #[test]
    fn a_dns_query_names_https_and_edns() {
        let query = question("example.com", 0, true).unwrap();
        assert_eq!(&query[..2], &[0, 0]);
        assert!(query.windows(2).any(|pair| pair == DNS_HTTPS.to_be_bytes()));
        assert_eq!(
            &query[query.len() - 11..],
            &[0, 0, 41, 0x10, 0, 0, 0, 0, 0, 0, 0]
        );
    }

    #[test]
    fn the_server_form_separates_the_query_name() {
        let (name, server) =
            split("example.com+https://192.0.2.53/dns-query", "edge.test").unwrap();
        assert_eq!(name, "example.com");
        assert_eq!(server, "https://192.0.2.53/dns-query");
        let (name, server) = split("https://192.0.2.53/dns-query", "edge.test").unwrap();
        assert_eq!(name, "edge.test");
        assert_eq!(server, "https://192.0.2.53/dns-query");
        let (name, server) = split("https://192.0.2.53/dns-query?a=1+2", "edge.test").unwrap();
        assert_eq!(name, "edge.test");
        assert_eq!(server, "https://192.0.2.53/dns-query?a=1+2");
        assert!(split("https://192.0.2.53/dns-query", "192.0.2.53").is_err());
    }

    #[test]
    fn a_trailing_dot_in_the_query_name_matches_the_owner() {
        let mut packet = Vec::new();
        response(&mut packet, "example.com", &[1, 2, 3, 4], 0);
        let (ech, _) = parse_response(&packet, Some(0), "example.com.").expect("the owner matches");
        assert_eq!(ech, [1, 2, 3, 4]);
    }

    #[test]
    fn a_compressed_owner_is_followed() {
        let mut packet = vec![0u8; 12];
        packet.extend_from_slice(&[
            7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0,
        ]);
        let mut at = 12;
        assert_eq!(read_name(&packet, &mut at).unwrap(), "example.com");
        assert_eq!(at, packet.len());
    }

    #[test]
    fn an_ech_query_carries_the_socket_options() {
        let server = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = server.local_addr().unwrap();
        let worker = std::thread::spawn(move || {
            let mut packet = [0u8; 512];
            let (read, from) = server.recv_from(&mut packet).unwrap();
            let id = u16::from_be_bytes([packet[0], packet[1]]);
            let mut answer = Vec::new();
            response(&mut answer, "example.test", &[9, 8, 7], id);
            server.send_to(&answer, from).unwrap();
            read
        });
        let settings =
            crate::json::parse(r#"{"domainStrategy":"useipv4","tcpFastOpen":false}"#).unwrap();
        let options = crate::sockopt::parse(Some(&settings)).unwrap();
        let (ech, ttl) = udp("127.0.0.1", addr.port(), "example.test", options.as_ref()).unwrap();
        assert_eq!(ech, [9, 8, 7]);
        assert_eq!(ttl, 300);
        assert!(worker.join().unwrap() > 2);
    }
}

#[cfg(test)]
mod math_order6_cost {
    use super::{SocketOptions, with_cache_key};

    fn old_key(server: &str, name: &str, options: Option<&SocketOptions>) -> String {
        match options {
            Some(options) => {
                let options = format!("{options:?}");
                format!("{server}|{name}|{options}")
            }
            None => format!("{server}|{name}"),
        }
    }

    #[inline(never)]
    fn key_old(server: &str, name: &str, options: Option<&SocketOptions>, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(
                old_key(
                    std::hint::black_box(server),
                    std::hint::black_box(name),
                    std::hint::black_box(options),
                )
                .len(),
            );
        }
        total
    }

    #[inline(never)]
    fn key_fast(server: &str, name: &str, options: Option<&SocketOptions>, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(with_cache_key(
                std::hint::black_box(server),
                std::hint::black_box(name),
                std::hint::black_box(options),
                str::len,
            ));
        }
        total
    }

    #[test]
    fn the_ech_cache_key_reuses_one_buffer() {
        let settings =
            crate::json::parse(r#"{"domainStrategy":"useipv4","tcpFastOpen":false}"#).unwrap();
        let options = crate::sockopt::parse(Some(&settings)).unwrap();
        let default = SocketOptions::default();
        for options in [None, Some(&default), options.as_ref()] {
            assert_eq!(
                with_cache_key(
                    "https://192.0.2.53/dns-query",
                    "example.test",
                    options,
                    str::to_owned,
                ),
                old_key("https://192.0.2.53/dns-query", "example.test", options)
            );
        }
        assert_eq!(
            key_fast(
                "https://192.0.2.53/dns-query",
                "example.test",
                options.as_ref(),
                64
            ),
            key_old(
                "https://192.0.2.53/dns-query",
                "example.test",
                options.as_ref(),
                64
            )
        );
    }
}
