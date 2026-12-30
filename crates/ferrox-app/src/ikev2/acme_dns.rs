use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs as _, UdpSocket};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

const DEFAULT_NAMESERVERS: [&str; 4] = ["8.8.8.8:53", "8.8.4.4:53", "1.1.1.1:53", "1.0.0.1:53"];
const QUERY_TIMEOUT: Duration = Duration::from_secs(10);
const PROPAGATION_INTERVAL: Duration = Duration::from_secs(2);
const DEFAULT_PROPAGATION_TIMEOUT: Duration = Duration::from_secs(120);
const HEADER_LEN: usize = 12;
const POINTERS_MAX: u32 = 10;
const TYPE_NS: u16 = 2;
const TYPE_CNAME: u16 = 5;
const TYPE_SOA: u16 = 6;
const TYPE_TXT: u16 = 16;
const RCODE_SUCCESS: u16 = 0;
const RCODE_SERVFAIL: u16 = 2;
const RCODE_NXDOMAIN: u16 = 3;

struct Record {
    owner: String,
    kind: u16,
    txt: Option<String>,
    target: Option<String>,
    refresh: Option<u32>,
}

struct Response {
    id: u16,
    rcode: u16,
    records: Vec<Record>,
}

enum UdpOutcome {
    Response(Response),
    Truncated,
    Timeout,
    Failed(String),
}

struct SoaEntry {
    zone: String,
    expires: Instant,
}

struct SoaAnswer {
    zone: String,
    refresh: u32,
}

static SOA_CACHE: OnceLock<Mutex<HashMap<String, SoaEntry>>> = OnceLock::new();

pub(crate) fn wait_for_txt(
    fqdn: &str,
    expected: &str,
    custom_resolvers: &[String],
    propagation_delay: Duration,
    propagation_timeout: Option<Duration>,
) -> Result<(), String> {
    wait_with(
        fqdn,
        expected,
        custom_resolvers,
        propagation_delay,
        propagation_timeout,
        PROPAGATION_INTERVAL,
    )
}

fn wait_with(
    fqdn: &str,
    expected: &str,
    custom_resolvers: &[String],
    propagation_delay: Duration,
    propagation_timeout: Option<Duration>,
    interval: Duration,
) -> Result<(), String> {
    if !propagation_delay.is_zero() {
        std::thread::sleep(propagation_delay);
    }
    let Some(timeout) = propagation_timeout else {
        return Ok(());
    };
    let timeout = if timeout.is_zero() {
        DEFAULT_PROPAGATION_TIMEOUT
    } else {
        timeout
    };
    let check_authoritative = custom_resolvers.is_empty();
    let resolvers = nameserver_addresses(custom_resolvers)?;
    let start = Instant::now();
    while start.elapsed() < timeout {
        std::thread::sleep(interval);
        match check_propagation(fqdn, expected, check_authoritative, &resolvers) {
            Ok(true) => return Ok(()),
            Ok(false) => {}
            Err(error) => {
                return Err(format!(
                    "checking DNS propagation of {fqdn} (resolvers={resolvers:?}): {error}"
                ));
            }
        }
    }
    Err(format!(
        "timed out waiting for TXT record {fqdn} to propagate with resolvers {resolvers:?}"
    ))
}

fn nameserver_addresses(custom: &[String]) -> Result<Vec<SocketAddr>, String> {
    if custom.is_empty() {
        let system = crate::address_port::system_servers();
        if system.is_empty() {
            return DEFAULT_NAMESERVERS
                .iter()
                .map(|server| parse_nameserver(server))
                .collect();
        }
        return Ok(system);
    }
    custom
        .iter()
        .map(|server| parse_nameserver(server))
        .collect()
}

fn parse_nameserver(text: &str) -> Result<SocketAddr, String> {
    let text = text.trim();
    let text = if text.len() > 1 {
        text.strip_suffix('.').unwrap_or(text)
    } else {
        text
    };
    if text.is_empty() {
        return Err("empty ACME DNS resolver".to_owned());
    }
    if let Ok(address) = text.parse::<SocketAddr>() {
        return Ok(address);
    }
    if let Ok(ip) = text.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, 53));
    }
    if let Some(rest) = text.strip_prefix('[')
        && let Some((ip, port)) = rest.split_once(']')
        && let Ok(ip) = ip.parse::<IpAddr>()
    {
        let port = match port {
            "" => 53,
            rest => rest
                .strip_prefix(':')
                .and_then(|port| port.parse::<u16>().ok())
                .ok_or_else(|| format!("invalid ACME DNS resolver: {text}"))?,
        };
        return Ok(SocketAddr::new(ip, port));
    }
    let with_port = if text.contains(':') {
        text.to_owned()
    } else {
        format!("{text}:53")
    };
    with_port
        .to_socket_addrs()
        .map_err(|error| format!("resolve ACME DNS resolver {text}: {error}"))?
        .next()
        .ok_or_else(|| format!("resolve ACME DNS resolver {text}: no address"))
}

fn check_propagation(
    fqdn: &str,
    expected: &str,
    check_authoritative: bool,
    resolvers: &[SocketAddr],
) -> Result<bool, String> {
    let mut fqdn = absolute_name(fqdn);
    let initial = dns_query(&fqdn, TYPE_TXT, resolvers)?;
    if initial.rcode == RCODE_SUCCESS {
        fqdn = update_with_cname(&initial, &fqdn);
    }
    let authoritative;
    let servers = if check_authoritative {
        authoritative = lookup_nameservers(&fqdn, resolvers)?;
        &authoritative[..]
    } else {
        resolvers
    };
    check_authoritative_servers(&fqdn, expected, servers)
}

fn check_authoritative_servers(
    fqdn: &str,
    expected: &str,
    servers: &[SocketAddr],
) -> Result<bool, String> {
    for server in servers {
        let response = dns_query(fqdn, TYPE_TXT, &[*server])
            .map_err(|error| format!("query authoritative nameserver {server}: {error}"))?;
        if response.rcode != RCODE_SUCCESS {
            if matches!(response.rcode, RCODE_SERVFAIL | RCODE_NXDOMAIN) {
                return Ok(false);
            }
            return Err(format!(
                "authoritative nameserver {server} returned DNS response code {} for {fqdn}",
                response.rcode
            ));
        }
        for record in &response.records {
            if record.kind == TYPE_TXT && record.txt.as_deref() == Some(expected) {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

fn update_with_cname(response: &Response, fqdn: &str) -> String {
    for record in &response.records {
        if record.kind == TYPE_CNAME
            && record.owner.eq_ignore_ascii_case(fqdn)
            && let Some(target) = &record.target
        {
            return target.clone();
        }
    }
    fqdn.to_owned()
}

fn lookup_nameservers(fqdn: &str, resolvers: &[SocketAddr]) -> Result<Vec<SocketAddr>, String> {
    let zone = find_zone_by_fqdn(fqdn, resolvers)
        .map_err(|error| format!("could not determine the zone for {fqdn}: {error}"))?;
    let response = dns_query(&zone, TYPE_NS, resolvers)
        .map_err(|error| format!("querying NS for zone {zone}: {error}"))?;
    let names: Vec<String> = response
        .records
        .into_iter()
        .filter(|record| record.kind == TYPE_NS)
        .filter_map(|record| record.target)
        .map(|name| name.to_ascii_lowercase())
        .collect();
    if names.is_empty() {
        return Err(format!(
            "could not determine authoritative nameservers for {zone}"
        ));
    }
    names.iter().map(|name| parse_nameserver(name)).collect()
}

fn find_zone_by_fqdn(fqdn: &str, resolvers: &[SocketAddr]) -> Result<String, String> {
    let fqdn = absolute_name(fqdn);
    if let Some(zone) = cached_zone(&fqdn) {
        return Ok(zone);
    }
    let answer = fetch_soa(&fqdn, resolvers)?;
    cache_zone(fqdn, answer.zone.clone(), answer.refresh);
    Ok(answer.zone)
}

fn fetch_soa(fqdn: &str, resolvers: &[SocketAddr]) -> Result<SoaAnswer, String> {
    for domain in label_suffixes(fqdn) {
        let Ok(response) = dns_query(&domain, TYPE_SOA, resolvers) else {
            continue;
        };
        match response.rcode {
            RCODE_SUCCESS => {
                if response.records.is_empty()
                    || response
                        .records
                        .iter()
                        .any(|record| record.kind == TYPE_CNAME)
                {
                    continue;
                }
                for record in response.records {
                    if record.kind == TYPE_SOA {
                        return Ok(SoaAnswer {
                            zone: record.owner,
                            refresh: record.refresh.unwrap_or(0),
                        });
                    }
                }
            }
            RCODE_NXDOMAIN => {}
            other => {
                return Err(format!("unexpected DNS response code {other} for {domain}"));
            }
        }
    }
    Err(format!("could not find the start of authority for {fqdn}"))
}

fn cached_zone(fqdn: &str) -> Option<String> {
    let cache = SOA_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let mut cache = cache
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let entry = cache.get(fqdn)?;
    if Instant::now() >= entry.expires {
        cache.remove(fqdn);
        return None;
    }
    Some(entry.zone.clone())
}

fn cache_zone(fqdn: String, zone: String, refresh: u32) {
    let now = Instant::now();
    let expires = now
        .checked_add(Duration::from_secs(u64::from(refresh)))
        .unwrap_or(now);
    let cache = SOA_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let mut cache = cache
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if cache.len() >= 1000
        && let Some(key) = cache.keys().next().cloned()
    {
        cache.remove(&key);
    }
    cache.insert(fqdn, SoaEntry { zone, expires });
}

fn dns_query(fqdn: &str, query_type: u16, nameservers: &[SocketAddr]) -> Result<Response, String> {
    if nameservers.is_empty() {
        return Err("no DNS nameservers configured".to_owned());
    }
    let mut id = [0u8; 2];
    crate::entropy::fill(&mut id).ok_or_else(|| "generate DNS query id".to_owned())?;
    let id = u16::from_be_bytes(id);
    let query =
        build_query(id, fqdn, query_type).ok_or_else(|| format!("build DNS query for {fqdn}"))?;
    let mut last = None;
    for server in nameservers {
        let result = exchange_with_fallback(*server, id, &query);
        match result {
            Ok(response) if !response.records.is_empty() => return Ok(response),
            other => last = Some(other),
        }
    }
    last.unwrap_or_else(|| Err("no DNS nameserver answered".to_owned()))
}

fn exchange_with_fallback(server: SocketAddr, id: u16, query: &[u8]) -> Result<Response, String> {
    match ask_udp(server, id, query) {
        UdpOutcome::Response(response) => Ok(response),
        UdpOutcome::Truncated | UdpOutcome::Timeout => ask_tcp(server, id, query),
        UdpOutcome::Failed(error) => Err(error),
    }
}

fn ask_udp(server: SocketAddr, id: u16, query: &[u8]) -> UdpOutcome {
    let bind = if server.is_ipv6() {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    };
    let socket = match UdpSocket::bind(bind) {
        Ok(socket) => socket,
        Err(error) => return UdpOutcome::Failed(format!("bind UDP DNS socket: {error}")),
    };
    if let Err(error) = socket.connect(server) {
        return UdpOutcome::Failed(format!("connect UDP DNS server {server}: {error}"));
    }
    let deadline = Instant::now() + QUERY_TIMEOUT;
    if let Err(error) = socket.send(query) {
        return UdpOutcome::Failed(format!("send UDP DNS query to {server}: {error}"));
    }
    let mut buffer = vec![0u8; 4096];
    let read = loop {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return UdpOutcome::Timeout;
        };
        if remaining.is_zero() {
            return UdpOutcome::Timeout;
        }
        if socket.set_read_timeout(Some(remaining)).is_err() {
            return UdpOutcome::Failed("set UDP DNS read timeout".to_owned());
        }
        match socket.recv(&mut buffer) {
            Ok(read) => break read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return UdpOutcome::Timeout;
            }
            Err(error) => {
                return UdpOutcome::Failed(format!("read UDP DNS response from {server}: {error}"));
            }
        }
    };
    let raw = &buffer[..read];
    if raw.len() < HEADER_LEN {
        return UdpOutcome::Failed(format!("invalid DNS response from {server}"));
    }
    if u16::from_be_bytes([raw[0], raw[1]]) != id {
        return UdpOutcome::Failed(format!("DNS response id mismatch from {server}"));
    }
    let flags = u16::from_be_bytes([raw[2], raw[3]]);
    if flags & 0x8000 == 0 {
        return UdpOutcome::Failed(format!("invalid DNS response from {server}"));
    }
    if flags & 0x0200 != 0 {
        return UdpOutcome::Truncated;
    }
    let Some(response) = parse_response(raw) else {
        return UdpOutcome::Failed(format!("invalid DNS response from {server}"));
    };
    UdpOutcome::Response(response)
}

fn ask_tcp(server: SocketAddr, id: u16, query: &[u8]) -> Result<Response, String> {
    let timeout = Some(QUERY_TIMEOUT);
    let mut stream = TcpStream::connect_timeout(&server, QUERY_TIMEOUT)
        .map_err(|error| format!("connect TCP DNS server {server}: {error}"))?;
    stream
        .set_read_timeout(timeout)
        .map_err(|error| format!("set TCP DNS read timeout: {error}"))?;
    stream
        .set_write_timeout(timeout)
        .map_err(|error| format!("set TCP DNS write timeout: {error}"))?;
    let length =
        u16::try_from(query.len()).map_err(|_| "DNS query is too large for TCP".to_owned())?;
    let mut framed = Vec::with_capacity(2 + query.len());
    framed.extend_from_slice(&length.to_be_bytes());
    framed.extend_from_slice(query);
    std::io::Write::write_all(&mut stream, &framed)
        .map_err(|error| format!("write TCP DNS query to {server}: {error}"))?;
    let mut head = [0u8; 2];
    std::io::Read::read_exact(&mut stream, &mut head)
        .map_err(|error| format!("read TCP DNS length from {server}: {error}"))?;
    let mut answer = vec![0u8; usize::from(u16::from_be_bytes(head))];
    std::io::Read::read_exact(&mut stream, &mut answer)
        .map_err(|error| format!("read TCP DNS response from {server}: {error}"))?;
    let response =
        parse_response(&answer).ok_or_else(|| format!("invalid DNS response from {server}"))?;
    if response.id != id {
        return Err(format!("DNS response id mismatch from {server}"));
    }
    Ok(response)
}

fn build_query(id: u16, fqdn: &str, query_type: u16) -> Option<Vec<u8>> {
    let mut query = ferrox_core::dns::build_query(id, fqdn.as_bytes(), query_type, None)?;
    query.get_mut(10..12)?.copy_from_slice(&1u16.to_be_bytes());
    query.extend_from_slice(&[0, 0, 41, 0x04, 0xD0, 0, 0, 0, 0, 0, 0]);
    Some(query)
}

fn parse_response(message: &[u8]) -> Option<Response> {
    if message.len() < HEADER_LEN {
        return None;
    }
    let id = u16::from_be_bytes([message[0], message[1]]);
    let flags = u16::from_be_bytes([message[2], message[3]]);
    if flags & 0x8000 == 0 {
        return None;
    }
    let questions = usize::from(u16::from_be_bytes([message[4], message[5]]));
    let answers = usize::from(u16::from_be_bytes([message[6], message[7]]));
    let mut at = HEADER_LEN;
    for _ in 0..questions {
        read_name(message, &mut at)?;
        at = at.checked_add(4).filter(|end| *end <= message.len())?;
    }
    let max_records = message.len().saturating_sub(at) / 11;
    let mut records = Vec::with_capacity(answers.min(max_records));
    for _ in 0..answers {
        let owner = read_name(message, &mut at)?;
        let kind = read_u16(message, at)?;
        let _class = read_u16(message, at.checked_add(2)?)?;
        let _ttl = read_u32(message, at.checked_add(4)?)?;
        let length = usize::from(read_u16(message, at.checked_add(8)?)?);
        let start = at.checked_add(10).filter(|start| *start <= message.len())?;
        let end = start
            .checked_add(length)
            .filter(|end| *end <= message.len())?;
        let mut txt = None;
        let mut target = None;
        let mut refresh = None;
        match kind {
            TYPE_NS | TYPE_CNAME => {
                let mut name_at = start;
                target = Some(read_name(message, &mut name_at)?);
            }
            TYPE_TXT => {
                txt = Some(txt_text(message, start, end)?);
            }
            TYPE_SOA => {
                refresh = Some(soa_refresh(message, start, end)?);
            }
            _ => {}
        }
        records.push(Record {
            owner,
            kind,
            txt,
            target,
            refresh,
        });
        at = end;
    }
    Some(Response {
        id,
        rcode: flags & 0x000f,
        records,
    })
}

fn txt_text(message: &[u8], start: usize, end: usize) -> Option<String> {
    let mut at = start;
    let mut out = String::new();
    while at < end {
        let length = usize::from(*message.get(at)?);
        at += 1;
        let chunk_end = at
            .checked_add(length)
            .filter(|chunk_end| *chunk_end <= end)?;
        out.push_str(&String::from_utf8_lossy(message.get(at..chunk_end)?));
        at = chunk_end;
    }
    Some(out)
}

fn soa_refresh(message: &[u8], start: usize, end: usize) -> Option<u32> {
    let mut at = start;
    read_name(message, &mut at)?;
    read_name(message, &mut at)?;
    if at.checked_add(20)? > end {
        return None;
    }
    read_u32(message, at.checked_add(4)?)
}

fn read_name(message: &[u8], at: &mut usize) -> Option<String> {
    let mut out = String::new();
    let mut cursor = *at;
    let mut after = None;
    let mut pointers = 0u32;
    loop {
        let start = *message.get(cursor)?;
        if start & 0xC0 == 0xC0 {
            let low = *message.get(cursor.checked_add(1)?)?;
            pointers += 1;
            if pointers > POINTERS_MAX {
                return None;
            }
            after.get_or_insert(cursor + 2);
            let target = (((start & 0x3F) as usize) << 8) | usize::from(low);
            if target >= message.len() {
                return None;
            }
            cursor = target;
            continue;
        }
        if start & 0xC0 != 0 {
            return None;
        }
        let span = usize::from(start);
        if span == 0 {
            *at = after.unwrap_or(cursor + 1);
            if out.is_empty() {
                out.push('.');
            }
            return Some(out);
        }
        let end = cursor.checked_add(span + 1)?;
        let label = message.get(cursor + 1..end)?;
        if label.contains(&b'.') {
            return None;
        }
        out.push_str(&String::from_utf8_lossy(label));
        out.push('.');
        cursor = end;
    }
}

fn read_u16(message: &[u8], at: usize) -> Option<u16> {
    let bytes = message.get(at..at.checked_add(2)?)?;
    Some(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn read_u32(message: &[u8], at: usize) -> Option<u32> {
    let bytes = message.get(at..at.checked_add(4)?)?;
    Some(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn absolute_name(name: &str) -> String {
    if name.ends_with('.') {
        name.to_owned()
    } else {
        format!("{name}.")
    }
}

fn label_suffixes(fqdn: &str) -> Vec<String> {
    let labels: Vec<&str> = fqdn.trim_end_matches('.').split('.').collect();
    (0..labels.len())
        .map(|index| format!("{}.", labels[index..].join(".")))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::UdpSocket;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread::JoinHandle;

    fn encode_name(name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        let labels = name.trim_end_matches('.');
        if !labels.is_empty() {
            for label in labels.split('.') {
                out.push(u8::try_from(label.len()).expect("label"));
                out.extend_from_slice(label.as_bytes());
            }
        }
        out.push(0);
        out
    }

    fn question_parts(query: &[u8]) -> (String, u16, usize) {
        let mut at = HEADER_LEN;
        let name = read_name(query, &mut at).expect("question name");
        let query_type = read_u16(query, at).expect("question type");
        (name, query_type, at + 4)
    }

    fn response_for_query(query: &[u8], rcode: u16, records: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let (_, _, question_end) = question_parts(query);
        let request_flags = u16::from_be_bytes([query[2], query[3]]);
        let flags = 0x8080u16 | (request_flags & 0x0100) | rcode;
        let mut out = Vec::new();
        out.extend_from_slice(&query[..2]);
        out.extend_from_slice(&flags.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&u16::try_from(records.len()).unwrap().to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&query[HEADER_LEN..question_end]);
        for (kind, rdata) in records {
            out.extend_from_slice(&[0xC0, 0x0C]);
            out.extend_from_slice(&kind.to_be_bytes());
            out.extend_from_slice(&1u16.to_be_bytes());
            out.extend_from_slice(&60u32.to_be_bytes());
            out.extend_from_slice(&u16::try_from(rdata.len()).unwrap().to_be_bytes());
            out.extend_from_slice(rdata);
        }
        out
    }

    fn txt_rdata(chunks: &[&str]) -> Vec<u8> {
        let mut out = Vec::new();
        for chunk in chunks {
            out.push(u8::try_from(chunk.len()).expect("chunk"));
            out.extend_from_slice(chunk.as_bytes());
        }
        out
    }

    fn soa_rdata(refresh: u32) -> Vec<u8> {
        let mut out = encode_name("ns.example.com.");
        out.extend_from_slice(&encode_name("hostmaster.example.com."));
        out.extend_from_slice(&1u32.to_be_bytes());
        out.extend_from_slice(&refresh.to_be_bytes());
        out.extend_from_slice(&2u32.to_be_bytes());
        out.extend_from_slice(&3u32.to_be_bytes());
        out.extend_from_slice(&4u32.to_be_bytes());
        out
    }

    fn spawn_responder(
        queries: usize,
        handler: impl Fn(&[u8]) -> Option<Vec<u8>> + Send + 'static,
    ) -> (SocketAddr, JoinHandle<()>) {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("bind responder");
        let address = socket.local_addr().expect("responder address");
        let handle = std::thread::spawn(move || {
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .expect("responder timeout");
            let mut buffer = vec![0u8; 4096];
            for _ in 0..queries {
                let (read, from) = socket.recv_from(&mut buffer).expect("query");
                if let Some(answer) = handler(&buffer[..read]) {
                    socket.send_to(&answer, from).expect("answer");
                }
            }
        });
        (address, handle)
    }

    #[test]
    fn query_carries_certmagic_edns_settings() {
        let query =
            build_query(0x1234, "_acme-challenge.example.com.", TYPE_TXT).expect("build query");
        assert_eq!(&query[..2], &0x1234u16.to_be_bytes());
        assert_eq!(query[2] & 0x01, 1);
        assert_eq!(u16::from_be_bytes([query[4], query[5]]), 1);
        assert_eq!(u16::from_be_bytes([query[10], query[11]]), 1);
        assert_eq!(
            &query[query.len() - 11..],
            &[0, 0, 41, 0x04, 0xD0, 0, 0, 0, 0, 0, 0]
        );
    }

    #[test]
    fn nameservers_gain_the_default_port() {
        assert_eq!(
            parse_nameserver("2001:db8::1").expect("v6"),
            SocketAddr::new("2001:db8::1".parse().expect("ip"), 53)
        );
        assert_eq!(
            parse_nameserver("192.0.2.1:5353").expect("port"),
            "192.0.2.1:5353".parse().expect("addr")
        );
        assert_eq!(
            parse_nameserver("127.0.0.1.").expect("trailing dot"),
            "127.0.0.1:53".parse().expect("addr")
        );
    }

    #[test]
    fn txt_propagation_joins_chunks_and_checks_the_resolver() {
        let hits = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&hits);
        let (address, handle) = spawn_responder(2, move |query| {
            let (_, query_type, _) = question_parts(query);
            assert_eq!(query_type, TYPE_TXT);
            seen.fetch_add(1, Ordering::Relaxed);
            Some(response_for_query(
                query,
                RCODE_SUCCESS,
                &[(TYPE_TXT, txt_rdata(&["abc", "def"]))],
            ))
        });
        wait_with(
            "_acme-challenge.example.com",
            "abcdef",
            &[address.to_string()],
            Duration::ZERO,
            Some(Duration::from_secs(1)),
            Duration::from_millis(1),
        )
        .expect("propagated");
        handle.join().expect("responder");
        assert_eq!(hits.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn nxdomain_is_not_ready_and_servfail_is_not_an_error() {
        let (address, handle) = spawn_responder(2, |query| {
            Some(response_for_query(query, RCODE_NXDOMAIN, &[]))
        });
        let ready = check_propagation("_acme-challenge.example.com", "value", false, &[address])
            .expect("nxdomain is not fatal");
        handle.join().expect("responder");
        assert!(!ready);

        let (address, handle) = spawn_responder(1, |query| {
            Some(response_for_query(query, RCODE_SERVFAIL, &[]))
        });
        let ready =
            check_authoritative_servers("_acme-challenge.example.com.", "value", &[address])
                .expect("servfail is not fatal");
        handle.join().expect("responder");
        assert!(!ready);
    }

    #[test]
    fn find_zone_walks_labels_and_caches_the_soa() {
        let fqdn = "_acme-challenge.zone-cache.example.";
        let hits = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&hits);
        let (address, handle) = spawn_responder(2, move |query| {
            let (name, query_type, _) = question_parts(query);
            assert_eq!(query_type, TYPE_SOA);
            seen.fetch_add(1, Ordering::Relaxed);
            if name.eq_ignore_ascii_case("zone-cache.example.")
                || name.eq_ignore_ascii_case("example.")
            {
                return Some(response_for_query(
                    query,
                    RCODE_SUCCESS,
                    &[(TYPE_SOA, soa_rdata(60))],
                ));
            }
            Some(response_for_query(query, RCODE_NXDOMAIN, &[]))
        });
        let zone = find_zone_by_fqdn(fqdn, &[address]).expect("zone");
        assert_eq!(zone, "zone-cache.example.");
        assert_eq!(
            find_zone_by_fqdn(fqdn, &[address]).expect("cached zone"),
            "zone-cache.example."
        );
        handle.join().expect("responder");
        assert_eq!(hits.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn lookup_nameservers_reads_ns_records() {
        let (address, handle) = spawn_responder(2, |query| {
            let (_, query_type, _) = question_parts(query);
            if query_type == TYPE_SOA {
                return Some(response_for_query(
                    query,
                    RCODE_SUCCESS,
                    &[(TYPE_SOA, soa_rdata(60))],
                ));
            }
            assert_eq!(query_type, TYPE_NS);
            Some(response_for_query(
                query,
                RCODE_SUCCESS,
                &[(TYPE_NS, encode_name("127.0.0.1."))],
            ))
        });
        let servers = lookup_nameservers("ns-lookup.example.", &[address]).expect("ns");
        handle.join().expect("responder");
        assert_eq!(servers, vec!["127.0.0.1:53".parse().expect("addr")]);
    }

    #[test]
    fn cname_answers_update_the_checked_name() {
        let query = build_query(1, "_acme-challenge.example.com.", TYPE_TXT).expect("query");
        let packet = response_for_query(
            &query,
            RCODE_SUCCESS,
            &[(TYPE_CNAME, encode_name("_acme-challenge.cdn.example."))],
        );
        let parsed = parse_response(&packet).expect("response");
        assert_eq!(
            update_with_cname(&parsed, "_acme-challenge.example.com."),
            "_acme-challenge.cdn.example."
        );
    }

    #[test]
    fn disabled_propagation_timeout_skips_dns_queries() {
        wait_with(
            "_acme-challenge.example.com",
            "value",
            &["192.0.2.1:53".to_owned()],
            Duration::ZERO,
            None,
            Duration::from_millis(1),
        )
        .expect("disabled");
    }
}
